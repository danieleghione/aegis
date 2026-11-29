"""Centro di cybersecurity: la parte del TEAM DI SICUREZZA. Configurare i motori di analisi incorporati e gli strumenti esterni (rapporti SARIF, Trivy, Grype, generico),
vedere da quali repository e pipeline arrivano i rapporti, tenere il feed delle vulnerabilità (CVE) e misurarne l'impatto, definire i criteri di sicurezza di codice e artefatti
(policy), i tempi di rientro (SLA) e le regole delle deroghe, gestire le richieste di deroga. La pagina «Sicurezza» resta la parte di chi usa la piattaforma."""
import datetime as dt, re, urllib.parse
import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now, project_of
from .db import J
from .iam import jsonable
from . import sec, secparse
from .secparse import FORMATS, KINDS, SEVERITIES, ReportError

router = APIRouter(route_class=AegisRoute)
JOB_PREFIX = "sec-"
ENV_KINDS = ("dev", "test", "prod")
TOOL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,40}$")
RULE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
FEED_MAX_MB = 500
SEV4 = ("critical", "high", "medium", "low")

CRITERIA = [
    {"type": "tests_passed", "label": "Test superati", "help": "La pipeline che ha costruito il rilascio deve essere riuscita, con tutti i test.", "params": []},
    {"type": "min_coverage_new_code", "label": "Copertura dei test sul codice nuovo", "help": "Percentuale minima di righe nuove coperte da test.", "params": [{"name": "value", "label": "Minimo (%)", "type": "number", "default": 80}]},
    {"type": "max_open_findings", "label": "Vulnerabilità aperte", "help": "Quante vulnerabilità aperte (senza deroga valida) di una gravità, o più grave, si accettano. Si può limitare a certi tipi di rilievo.",
     "params": [{"name": "severity", "label": "Da questa gravità in su", "type": "select", "options": SEV4, "default": "critical"}, {"name": "value", "label": "Massimo ammesso", "type": "number", "default": 0},
                {"name": "kinds", "label": "Tipi di rilievo (vuoto = tutti)", "type": "multi", "options": ["dependency", "secret", "config", "sast", "dast"], "default": []}]},
    {"type": "feed_max_age_hours", "label": "Feed delle vulnerabilità aggiornato", "help": "Il feed delle CVE non deve essere più vecchio di così: una scansione con un feed vecchio non dice nulla.", "params": [{"name": "value", "label": "Ore al massimo", "type": "number", "default": 24}]},
    {"type": "sbom_present", "label": "SBOM presente", "help": "Ogni artefatto deve avere l'elenco dei suoi componenti.", "params": []},
    {"type": "provenance_verified", "label": "Artefatto firmato e provenienza verificata", "help": "Costruito da una pipeline fidata, con firma valida e SBOM coerente.", "params": []},
    {"type": "image_non_root", "label": "Immagine non eseguita come root", "help": "L'immagine deve dichiarare un utente diverso da root.", "params": []},
    {"type": "required_scans", "label": "Scansioni obbligatorie", "help": "Questi strumenti devono aver analizzato l'artefatto prima del rilascio.", "params": [{"name": "tools", "label": "Strumenti richiesti", "type": "tools", "default": [sec.ENGINE]}]},
    {"type": "distinct_approver", "label": "Approvatore diverso dal proponente", "help": "Chi approva non può essere chi ha chiesto il rilascio (quattro occhi).", "params": []},
]

def describe_rule(r):
    t = r.get("type"); v = r.get("value")
    if t == "tests_passed": return "i test devono essere superati"
    if t == "min_coverage_new_code": return f"copertura dei test sul codice nuovo almeno {v}%"
    if t == "max_open_findings":
        k = f" di tipo {', '.join(r['kinds'])}" if r.get("kinds") else ""
        sv = {"critical": "critica", "high": "alta", "medium": "media", "low": "bassa"}.get(r.get("severity", "critical"), r.get("severity"))
        return f"nessuna vulnerabilità {sv} o più grave{k} aperta senza deroga" if not v else f"al massimo {v} vulnerabilità {sv} o più gravi{k} aperte"
    if t == "feed_max_age_hours": return f"feed delle vulnerabilità aggiornato da meno di {v} ore"
    if t == "sbom_present": return "SBOM presente"
    if t == "provenance_verified": return "artefatto firmato, provenienza verificata"
    if t == "image_non_root": return "immagine non eseguita come root"
    if t == "required_scans": return "scansioni obbligatorie: " + ", ".join(r.get("tools") or [sec.ENGINE])
    if t == "distinct_approver": return "approvatore diverso dal proponente"
    return t or "?"

def _sev_ok(s):
    if s not in SEVERITIES: raise HTTPException(422, f"gravità non valida: {s}")
    return s

def _tool_stats(ctx, name):
    st = ctx.one("select count(*) n, max(created_at) last from scans where tenant_id=%s and engine=%s", (ctx.tenant_id, name))
    op = ctx.one("""select count(distinct f.id) n from findings f join occurrences o on o.finding_id=f.id join scans s on s.id=o.scan_id where f.tenant_id=%s and s.engine=%s and f.status in ('open','assigned')""", (ctx.tenant_id, name))["n"]
    return {"reports": st["n"], "last_report_at": st["last"], "open_findings": op}

# ======================================================================= catalogo e motori incorporati
@router.get("/v1/secops/catalog")
def catalog(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read")
    return {"formats": FORMATS, "kinds": KINDS, "severities": list(SEVERITIES), "criteria": CRITERIA, "presets": secparse.PRESETS,
            "engines": [{"id": "sca", "name": "Dipendenze e CVE", "desc": "Confronta i componenti dell'SBOM con il feed delle vulnerabilità (CVE) e le rivaluta ad ogni aggiornamento del feed, anche su ciò che sta già girando."},
                        {"id": "secrets", "name": "Segreti nel codice", "desc": "Cerca chiavi, password e token scritti nei file. Il valore trovato non viene mai conservato.", "rules": [{"id": i, "title": t, "severity": s} for i, t, s in sec.SECRET_CATALOG]},
                        {"id": "config", "name": "Configurazione e infrastruttura", "desc": "Controlla Dockerfile e manifest Kubernetes.", "rules": [{"id": i, "title": t, "severity": s} for i, t, s in sec.CONFIG_CATALOG]}]}

@router.get("/v1/secops/engines")
def get_engines(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); return sec.engine_cfg(ctx)

class EnginesIn(BaseModel):
    sca: dict | None = None; secrets: dict | None = None; config: dict | None = None

def _validate_custom(c):
    if not isinstance(c, dict) or not RULE_RE.match(str(c.get("id", ""))): raise HTTPException(422, "regola personalizzata: «id» di 2-41 caratteri (minuscole, cifre, trattini)")
    if c["id"] in [i for i, _, _ in sec.SECRET_CATALOG]: raise HTTPException(422, f"l'id {c['id']} è già di una regola incorporata")
    rx = str(c.get("regex", ""))
    if not 3 <= len(rx) <= 200: raise HTTPException(422, "l'espressione regolare deve avere 3-200 caratteri")
    if sec.safe_re:                                                       # RE2: tempo lineare garantito; non ammette look-around né backreference
        try: sec.safe_re.compile(rx)
        except Exception as e: raise HTTPException(422, f"espressione non ammessa (motore RE2: niente look-around né backreference, tempo di ricerca garantito): {e}")
    else:
        if re.search(r"\([^()]*[+*][^()]*\)[+*{]", rx): raise HTTPException(422, "espressione troppo rischiosa (ripetizioni annidate): potrebbe bloccare la scansione")
        try: re.compile(rx)
        except re.error as e: raise HTTPException(422, f"espressione regolare non valida: {e}")
    return {"id": c["id"], "regex": rx, "severity": _sev_ok(c.get("severity", "high")), "title": str(c.get("title") or f"segreto esposto ({c['id']})")[:120]}

@router.put("/v1/secops/engines")
def put_engines(b: EnginesIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("sectool:manage"); cur = sec.engine_cfg(ctx); sid = {i for i, _, _ in sec.SECRET_CATALOG}; cid = {i for i, _, _ in sec.CONFIG_CATALOG}
    if b.sca is not None: cur["sca"] = {"enabled": bool(b.sca.get("enabled", True))}
    if b.secrets is not None:
        x = b.secrets; dis = [r for r in x.get("disabled_rules", []) if r in sid]; custom = [_validate_custom(c) for c in x.get("custom", [])]
        if len(custom) > 20: raise HTTPException(422, "massimo 20 regole personalizzate")
        if len({c["id"] for c in custom}) != len(custom): raise HTTPException(422, "id di regole personalizzate duplicati")
        cur["secrets"] = {"enabled": bool(x.get("enabled", True)), "disabled_rules": dis, "severity": {k: _sev_ok(v) for k, v in (x.get("severity") or {}).items() if k in sid}, "custom": custom}
    if b.config is not None:
        x = b.config; cur["config"] = {"enabled": bool(x.get("enabled", True)), "disabled_rules": [r for r in x.get("disabled_rules", []) if r in cid], "severity": {k: _sev_ok(v) for k, v in (x.get("severity") or {}).items() if k in cid}}
    ctx.x("insert into tenant_settings values (%s,'secops.engines',%s) on conflict (tenant_id,key) do update set value=excluded.value", (ctx.tenant_id, J(cur)))
    ctx.audit("secops.engines", "settings", "engines", detail={"sca": cur["sca"]["enabled"], "secrets": cur["secrets"]["enabled"], "config": cur["config"]["enabled"], "custom_rules": len(cur["secrets"]["custom"])}, durable=True)
    return cur

# ======================================================================= strumenti esterni
class ToolIn(BaseModel):
    name: str; kind: str; format: str; description: str | None = None; enabled: bool = True; severity_map: dict[str, str] = {}; min_severity: str = "low"; projects: list[str] | None = None
    command: str | None = None; autorun: str = "off"; network: str = "none"; timeout_s: int = 300; binary: str | None = None

def _tool_view(ctx, t):
    pids = t["project_ids"]; slugs = [r["slug"] for r in ctx.q("select slug from projects where tenant_id=%s and id = any(%s)", (ctx.tenant_id, pids))] if pids else None
    last = ctx.one("""select r.created_at at, a.status, a.exit_code, a.log from run_jobs j join runs r on r.id=j.run_id left join lateral (select * from job_attempts x where x.job_id=j.id order by n desc limit 1) a on true
                      where j.tenant_id=%s and j.name=%s order by r.created_at desc limit 1""", (ctx.tenant_id, JOB_PREFIX + t["name"])) if t["autorun"] != "off" else None
    lr = {"at": last["at"], "status": last["status"], "unavailable": "STRUMENTO_NON_DISPONIBILE" in (last["log"] or "")} if last else None
    return {**{k: t[k] for k in ("id", "name", "kind", "format", "enabled", "description", "severity_map", "min_severity", "created_at", "command", "autorun", "network", "timeout_s")}, "binary": t["bin_name"], "projects": slugs, "builtin": False, "last_run": lr, **_tool_stats(ctx, t["name"])}

@router.get("/v1/secops/tools")
def list_tools(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); eng = sec.engine_cfg(ctx); st = _tool_stats(ctx, sec.ENGINE)
    builtin = {"id": "builtin", "name": sec.ENGINE, "kind": "sca+secret+config", "format": "incorporato", "enabled": any(eng[k].get("enabled", True) for k in eng), "builtin": True,
               "description": f"Motore della piattaforma: dipendenze/CVE, segreti, configurazione (versione {sec.ENGINE_VERSION}, regole {sec.RULES_VERSION}).", **st}
    return [builtin] + [_tool_view(ctx, t) for t in ctx.q("select * from sec_tools where tenant_id=%s order by name", (ctx.tenant_id,))]

def _binary(b):
    return (b.binary or "").strip() or ((b.command or "").split() or [None])[0]

def _tool_fields(ctx, b: ToolIn):
    if not TOOL_RE.match(b.name) or b.name == sec.ENGINE: raise HTTPException(422, "nome: 2-41 caratteri (minuscole, cifre, . _ -), diverso da «aegis-scan»")
    if b.kind not in KINDS: raise HTTPException(422, f"tipo: {', '.join(KINDS)}")
    if b.format not in FORMATS: raise HTTPException(422, f"formato: {', '.join(FORMATS)}")
    _sev_ok(b.min_severity); smap = {str(k).lower(): _sev_ok(v) for k, v in b.severity_map.items()}
    if b.autorun not in ("off", "trusted", "all"): raise HTTPException(422, "esecuzione automatica: off | trusted | all")
    if b.network not in ("none", "egress"): raise HTTPException(422, "rete: none | egress")
    if not 10 <= b.timeout_s <= 3600: raise HTTPException(422, "tempo massimo: da 10 a 3600 secondi")
    if b.command is not None and (len(b.command) > 1500 or "\n" in b.command.strip() or "\0" in b.command): raise HTTPException(422, "il comando deve stare su una riga (max 1500 caratteri)")
    if b.autorun != "off" and not (b.command or "").strip(): raise HTTPException(422, "per l'esecuzione automatica serve il comando da lanciare")
    pids = [str(project_of(ctx, p)["id"]) for p in b.projects] if b.projects else None
    return smap, pids

@router.post("/v1/secops/tools", status_code=201)
def create_tool(b: ToolIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("sectool:manage"); smap, pids = _tool_fields(ctx, b)
    if ctx.one("select 1 from sec_tools where tenant_id=%s and name=%s", (ctx.tenant_id, b.name)): raise HTTPException(409, "esiste già uno strumento con questo nome")
    t = ctx.one("insert into sec_tools(tenant_id,name,kind,format,enabled,description,severity_map,min_severity,project_ids,created_by,command,bin_name,autorun,network,timeout_s) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *",
                (ctx.tenant_id, b.name, b.kind, b.format, b.enabled, b.description, J(smap), b.min_severity, pids, ctx.uid, (b.command or "").strip() or None, _binary(b), b.autorun, b.network, b.timeout_s))
    ctx.audit("secops.tool_create", "sec_tool", t["id"], detail={"name": b.name, "kind": b.kind, "format": b.format}, durable=True); return jsonable(_tool_view(ctx, t))

def _tool(ctx, tid):
    try: t = ctx.one("select * from sec_tools where id=%s and tenant_id=%s", (tid, ctx.tenant_id))
    except Exception: t = None
    if not t: ctx.not_found("strumento")
    return t

@router.put("/v1/secops/tools/{tid}")
def update_tool(tid: str, b: ToolIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("sectool:manage"); t = _tool(ctx, tid); smap, pids = _tool_fields(ctx, b)
    if b.name != t["name"]: raise HTTPException(422, "il nome non si cambia (i rapporti già caricati lo citano): crea un nuovo strumento")
    t = ctx.one("update sec_tools set kind=%s, format=%s, enabled=%s, description=%s, severity_map=%s, min_severity=%s, project_ids=%s, command=%s, bin_name=%s, autorun=%s, network=%s, timeout_s=%s where id=%s returning *",
                (b.kind, b.format, b.enabled, b.description, J(smap), b.min_severity, pids, (b.command or "").strip() or None, _binary(b), b.autorun, b.network, b.timeout_s, tid))
    ctx.audit("secops.tool_update", "sec_tool", tid, detail={"name": b.name, "enabled": b.enabled}, durable=True); return jsonable(_tool_view(ctx, t))

@router.delete("/v1/secops/tools/{tid}")
def delete_tool(tid: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("sectool:manage"); t = _tool(ctx, tid); ctx.x("delete from sec_tools where id=%s", (tid,))
    ctx.audit("secops.tool_delete", "sec_tool", tid, detail={"name": t["name"]}, durable=True); return {"ok": True}

class ReportIn(BaseModel):
    report: dict | list | str; project: str | None = None; digest: str | None = None; run_id: str | None = None

def _parse(t, report):
    try: return secparse.parse_report(t["format"], report, t["kind"], t["severity_map"])
    except ReportError as e: raise HTTPException(422, str(e))

def _summary(items):
    by = {s: 0 for s in SEVERITIES}
    for i in items: by[i["severity"]] += 1
    return by

@router.post("/v1/secops/tools/{tid}/test")
def test_tool(tid: str, b: ReportIn, ctx: Ctx = Depends(ctx_dep)):
    """Prova di un rapporto: dice che cosa verrebbe registrato, senza scrivere nulla."""
    ctx.require("sectool:manage"); t = _tool(ctx, tid); items = _parse(t, b.report); rank = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    kept = [i for i in items if rank[i["severity"]] >= rank[t["min_severity"]]]
    return {"received": len(items), "recorded": len(kept), "ignored_below_minimum": len(items) - len(kept), "by_severity": _summary(kept), "sample": [{k: v for k, v in i.items() if k != "fp"} for i in kept[:15]]}

def ingest(ctx, t, project, items, digest=None, run_id=None):
    rank = {s: i for i, s in enumerate(reversed(SEVERITIES))}; kept = [i for i in items if rank[i["severity"]] >= rank[t["min_severity"]]]
    digs = [digest] if digest else ([r["digest"] for r in ctx.q("select digest from build_outputs where tenant_id=%s and run_id=%s", (ctx.tenant_id, run_id))] if run_id else [])
    scan = ctx.one("insert into scans(tenant_id,project_id,digest,run_id,kind,engine,engine_version,rules_version,feed_version,scope) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *",
                   (ctx.tenant_id, project["id"], digs[0] if digs else None, run_id, "external", t["name"], "esterno", None, None, t["kind"]))
    sec.record(ctx, project["id"], scan, kept, digs[0] if digs else None)
    ctx.x("update sec_tools set reports=reports+1, last_report_at=now() where id=%s", (t["id"],))
    ctx.audit("secops.report_ingested", "sec_tool", t["id"], detail={"tool": t["name"], "received": len(items), "recorded": len(kept), "digest": digs[0] if digs else None, "run": run_id}, scope=str(project["id"]))
    ctx.emit("security.report_ingested", scan["id"], {"tool": t["name"], "recorded": len(kept), "by_severity": _summary(kept)}, project_id=project["id"])
    return {"scan_id": str(scan["id"]), "received": len(items), "recorded": len(kept), "by_severity": _summary(kept), "digest": digs[0] if digs else None}

@router.post("/v1/secops/tools/{tid}/ingest")
def ingest_manual(tid: str, b: ReportIn, ctx: Ctx = Depends(ctx_dep)):
    """Importazione manuale (es. il rapporto di un penetration test)."""
    ctx.require("sectool:manage"); t = _tool(ctx, tid)
    if not b.project: raise HTTPException(422, "indica il progetto a cui appartiene il rapporto")
    p = project_of(ctx, b.project); return ingest(ctx, t, p, _parse(t, b.report), b.digest, b.run_id)

class RunReportIn(BaseModel):
    tool: str; report: dict | list | str; digest: str | None = None

@router.post("/v1/runs/{rid}/security-report")
def run_report(rid: str, b: RunReportIn, ctx: Ctx = Depends(ctx_dep)):
    """Chiamata da un job della pipeline (`aegis security-report`): il rapporto di uno strumento registrato entra tra i finding del progetto."""
    run = ctx.one("select * from runs where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not run: ctx.not_found("run")
    ctx.require("scan:upload", run["project_id"]); meta = (ctx.token or {}).get("meta", {})
    if meta.get("run_id") and meta["run_id"] != str(run["id"]): raise HTTPException(403, "il token appartiene a un altro run")
    t = ctx.one("select * from sec_tools where tenant_id=%s and name=%s", (ctx.tenant_id, b.tool))
    if not t: raise HTTPException(404, f"strumento «{b.tool}» non registrato: lo registra il team di sicurezza dalla pagina Cybersecurity")
    if not t["enabled"]: raise HTTPException(409, f"lo strumento «{b.tool}» è disattivato")
    if t["project_ids"] and run["project_id"] not in t["project_ids"]: raise HTTPException(403, f"lo strumento «{b.tool}» non è abilitato per questo progetto")
    p = ctx.one("select * from projects where id=%s", (run["project_id"],)); return ingest(ctx, t, p, _parse(t, b.report), b.digest, str(run["id"]))

# ======================================================================= rapporti e sorgenti
@router.get("/v1/secops/reports")
def reports(project: str | None = None, tool: str | None = None, stale_days: int = 14, limit: int = 100, ctx: Ctx = Depends(ctx_dep)):
    """I rapporti ricevuti e le loro SORGENTI: da quale repository, da quale pipeline, con quale strumento; più i repository senza rapporti recenti."""
    ctx.require("secops:read"); pid = project_of(ctx, project)["id"] if project else None; limit = max(1, min(limit, 500))
    rows = ctx.q("""select s.id, s.created_at, s.engine tool, s.kind, s.scope, s.digest, s.run_id, p.slug project, r.commit, rp.name repo, r.trigger from scans s join projects p on p.id=s.project_id
                    left join runs r on r.id=s.run_id left join repos rp on rp.id=r.repo_id where s.tenant_id=%s and (%s::uuid is null or s.project_id=%s) and (%s::text is null or s.engine=%s)
                    order by s.created_at desc limit %s""", (ctx.tenant_id, pid, pid, tool, tool, limit))
    sevs = {}
    if rows:
        for x in ctx.q("""select o.scan_id, f.severity, count(distinct f.id) n from occurrences o join findings f on f.id=o.finding_id where o.tenant_id=%s and o.scan_id = any(%s) group by 1,2""", (ctx.tenant_id, [r["id"] for r in rows])):
            sevs.setdefault(x["scan_id"], {})[x["severity"]] = x["n"]
    out = [{**r, "findings": sum(sevs.get(r["id"], {}).values()), "by_severity": {s: sevs.get(r["id"], {}).get(s, 0) for s in SEVERITIES}} for r in rows]
    src = {}
    for r in ctx.q("""select p.slug project, coalesce(rp.name, '(senza repository)') repo, s.engine tool, count(*) n, max(s.created_at) last from scans s join projects p on p.id=s.project_id left join runs r on r.id=s.run_id
                      left join repos rp on rp.id=r.repo_id where s.tenant_id=%s and (%s::uuid is null or s.project_id=%s) group by 1,2,3""", (ctx.tenant_id, pid, pid)):
        e = src.setdefault((r["project"], r["repo"]), {"project": r["project"], "repo": r["repo"], "tools": [], "last": None})
        e["tools"].append({"tool": r["tool"], "reports": r["n"], "last": r["last"]}); e["last"] = max(filter(None, [e["last"], r["last"]]))
    gaps = []
    for r in ctx.q("""select p.slug project, rp.name repo, (select max(s.created_at) from scans s join runs ru on ru.id=s.run_id where ru.repo_id=rp.id) last from repos rp join projects p on p.id=rp.project_id
                      where rp.tenant_id=%s and (%s::uuid is null or rp.project_id=%s) order by p.slug, rp.name""", (ctx.tenant_id, pid, pid)):
        if not r["last"] or r["last"] < now() - dt.timedelta(days=stale_days): gaps.append({"project": r["project"], "repo": r["repo"], "last": r["last"]})
    return jsonable({"reports": out, "sources": sorted(src.values(), key=lambda e: e["last"], reverse=True), "gaps": gaps, "stale_days": stale_days})

# ======================================================================= feed delle vulnerabilità (CVE)
def _feeds(ctx): return sec._setting(ctx, "secops.feeds", {}).get("sources", [])
def _save_feeds(ctx, src): ctx.x("insert into tenant_settings values (%s,'secops.feeds',%s) on conflict (tenant_id,key) do update set value=excluded.value", (ctx.tenant_id, J({"sources": src})))

@router.get("/v1/secops/feed")
def get_feed(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); fi = sec.feed_info(ctx)
    by_sev = {r["severity"]: r["n"] for r in ctx.q("select severity, count(*) n from advisories where tenant_id=%s group by 1", (ctx.tenant_id,))}
    by_eco = {(r["ecosystem"] or "tutti"): r["n"] for r in ctx.q("select ecosystem, count(*) n from advisories where tenant_id=%s group by 1", (ctx.tenant_id,))}
    al = ctx.one("select value from tenant_settings where tenant_id=%s and key='egress_allowlist'", (ctx.tenant_id,))
    return jsonable({"version": fi["version"], "updated_at": fi["updated_at"], "age_hours": round((now() - fi["updated_at"]).total_seconds() / 3600, 1) if fi["updated_at"] else None,
                     "advisories": sum(by_sev.values()), "by_severity": by_sev, "by_ecosystem": by_eco, "sources": _feeds(ctx), "egress_allowlist": al["value"] if al and isinstance(al["value"], list) else []})

class FeedSource(BaseModel):
    id: str; name: str; url: str; format: str = "aegis"; enabled: bool = True; interval_hours: int = 0; ca_pem: str | None = None; ecosystems: list[str] | None = None; max_mb: int = 100

@router.put("/v1/secops/feed/sources")
def put_sources(b: list[FeedSource], ctx: Ctx = Depends(ctx_dep)):
    ctx.require("feed:manage"); out = []
    for s in b:
        if not RULE_RE.match(s.id): raise HTTPException(422, "id della sorgente: 2-41 caratteri (minuscole, cifre, trattini)")
        if s.format not in ("aegis", "osv"): raise HTTPException(422, "formato del feed: aegis | osv")
        if urllib.parse.urlparse(s.url).scheme != "https": raise HTTPException(422, "l'indirizzo del feed deve essere https")
        if not 0 <= s.interval_hours <= 24 * 30: raise HTTPException(422, "intervallo di aggiornamento: da 0 (a mano) a 720 ore")
        if not 1 <= s.max_mb <= FEED_MAX_MB: raise HTTPException(422, f"dimensione massima del feed: da 1 a {FEED_MAX_MB} MB")
        if s.ca_pem and "BEGIN CERTIFICATE" not in s.ca_pem: raise HTTPException(422, "il certificato della CA deve essere in formato PEM")
        old = next((x for x in _feeds(ctx) if x["id"] == s.id), {}); out.append({**s.model_dump(), "ca_pem": s.ca_pem if s.ca_pem is not None else old.get("ca_pem"), **{k: old.get(k) for k in ("last_sync", "last_status", "etag", "last_modified")}})
    _save_feeds(ctx, out); ctx.audit("secops.feed_sources", "settings", "feeds", detail={"sources": [s["id"] for s in out]}, durable=True); return out

class FeedImport(BaseModel):
    format: str = "aegis"; document: dict | list; version: str | None = None

def _advisories(fmt, doc, ecosystems=None):
    try:
        if fmt == "osv": adv = secparse.parse_osv(doc)
        elif fmt == "aegis": adv = doc.get("advisories") if isinstance(doc, dict) else doc
        else: raise HTTPException(422, "formato del feed: aegis | osv")
    except ReportError as e: raise HTTPException(422, str(e))
    if not isinstance(adv, list): raise HTTPException(422, "il feed deve contenere un elenco di avvisi")
    out = []
    for a in adv:
        if not isinstance(a, dict) or not a.get("package") or not a.get("identifier"): raise HTTPException(422, "ogni avviso richiede «package» e «identifier»")
        out.append({**a, "severity": _sev_ok(str(a.get("severity", "medium")).lower())})
    if ecosystems: wanted = {e.lower() for e in ecosystems}; out = [a for a in out if (a.get("ecosystem") or "").lower() in wanted]
    return out

@router.post("/v1/secops/feed/import")
def import_feed(b: FeedImport, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("feed:manage"); adv = _advisories(b.format, b.document)
    version = b.version or (b.document.get("version") if isinstance(b.document, dict) and b.document.get("version") else "import-" + now().strftime("%Y%m%d-%H%M"))
    return sec.apply_feed(ctx, version, adv, source="import")

def _fetch_feed(src):
    """Scarica la sorgente su un file temporaneo (mai tutta in memoria): https, CA propria se indicata, limite di dimensione e di tempo, richieste condizionali.
    Restituisce (percorso, etag, last_modified) oppure None se non è cambiata."""
    import ssl, tempfile
    verify = True
    if src.get("ca_pem"):
        ctx_ = ssl.create_default_context(); ctx_.load_verify_locations(cadata=src["ca_pem"]); verify = ctx_
    hdr = {}
    if src.get("etag"): hdr["If-None-Match"] = src["etag"]
    if src.get("last_modified"): hdr["If-Modified-Since"] = src["last_modified"]
    limit = int(src.get("max_mb") or 100) * 1_000_000
    with httpx.stream("GET", src["url"], timeout=httpx.Timeout(60, read=120), follow_redirects=False, verify=verify, headers=hdr) as r:
        if r.status_code == 304: return None
        if r.status_code != 200: raise HTTPException(502, f"la sorgente ha risposto HTTP {r.status_code}")
        fd, path = tempfile.mkstemp(prefix="aegis-feed-"); size = 0
        try:
            with open(fd, "wb") as f:
                for chunk in r.iter_bytes(1 << 20):
                    size += len(chunk)
                    if size > limit: raise HTTPException(422, f"feed troppo grande (più di {limit // 1_000_000} MB): alza il limite della sorgente se è voluto")
                    f.write(chunk)
        except BaseException:
            import os; os.unlink(path); raise
        return path, r.headers.get("etag"), r.headers.get("last-modified")

def _feed_documents(path, fmt, ecosystems=None):
    """Il file scaricato → avvisi (un generatore). JSON (un avviso, un elenco, {advisories}/{vulns}) oppure un archivio ZIP di avvisi OSV (come gli `all.zip` per ecosistema di osv.dev), letto voce per voce."""
    import json, zipfile
    with open(path, "rb") as f: magic = f.read(2)
    if magic == b"PK":
        def gen():
            with zipfile.ZipFile(path) as z:
                for info in z.infolist():
                    if not info.filename.endswith(".json") or info.file_size > 5_000_000: continue
                    try: doc = json.loads(z.read(info))
                    except Exception: continue
                    try: yield from _advisories("osv", doc, ecosystems)
                    except HTTPException: continue
        return gen(), None
    try: doc = json.load(open(path, "rb"))
    except Exception: raise HTTPException(422, "il feed scaricato non è né un JSON né un archivio ZIP")
    return iter(_advisories(fmt, doc, ecosystems)), (doc.get("version") if isinstance(doc, dict) else None)

def run_sync(ctx, sid, force=False):
    src = _feeds(ctx); s = next((x for x in src if x["id"] == sid), None)
    if not s: ctx.not_found("sorgente del feed")
    host = urllib.parse.urlparse(s["url"]).hostname or ""; al = ctx.one("select value from tenant_settings where tenant_id=%s and key='egress_allowlist'", (ctx.tenant_id,))
    if not al or not isinstance(al["value"], list) or host not in al["value"]: raise HTTPException(422, f"destinazione «{host}» non ammessa: aggiungila alle «Destinazioni ammesse» (Cybersecurity → CVE e feed) prima di scaricare il feed")
    if force: s = {**s, "etag": None, "last_modified": None}
    try: got = _fetch_feed(s)
    except HTTPException as e: _mark_sync(ctx, src, sid, f"errore: {e.detail}"); raise
    except Exception as e: _mark_sync(ctx, src, sid, f"errore: {str(e)[:120]}"); raise HTTPException(502, f"download del feed non riuscito: {str(e)[:160]}")
    if got is None:
        _mark_sync(ctx, src, sid, "ok · invariato"); return {"unchanged": True, "advisories": 0}
    path, etag, lm = got
    import os
    try:
        try: adv, ver = _feed_documents(path, s["format"], s.get("ecosystems"))
        except HTTPException as e: _mark_sync(ctx, src, sid, f"errore: {e.detail}"); raise
        res = sec.apply_feed(ctx, ver or (s["id"] + "-" + now().strftime("%Y%m%d-%H%M")), adv, source=sid)
    finally: os.unlink(path)
    _mark_sync(ctx, src, sid, f"ok · {res['advisories']} avvisi", etag=etag, last_modified=lm); return res

@router.post("/v1/secops/feed/sync/{sid}")
def sync_feed(sid: str, ctx: Ctx = Depends(ctx_dep)):
    """Scarica il feed da una sorgente registrata. Solo https e solo verso le «Destinazioni ammesse» (allowlist di uscita); CA propria facoltativa."""
    ctx.require("feed:manage"); return run_sync(ctx, sid, force=True)

def feed_tick(ctx):
    """Compito del worker: aggiorna da sole le sorgenti con un intervallo (se è passato)."""
    done = []
    for s in _feeds(ctx):
        if not s.get("enabled", True) or not s.get("interval_hours"): continue
        last = dt.datetime.fromisoformat(s["last_sync"]) if s.get("last_sync") else None
        if last and (now() - last).total_seconds() < s["interval_hours"] * 3600: continue
        try: run_sync(ctx, s["id"]); done.append(s["id"])
        except HTTPException: pass                                          # l'esito è già nello stato della sorgente
        except Exception: pass
    return {"synced": done} if done else "nulla da aggiornare"

def _mark_sync(ctx, src, sid, status, etag=None, last_modified=None):
    if status.startswith("errore") and getattr(ctx, "request", None) is not None: ctx.request.state.commit_on_error = True      # l'errore resta scritto nello stato della sorgente anche se la richiesta fallisce
    for x in src:
        if x["id"] == sid:
            x["last_sync"] = now().isoformat(); x["last_status"] = status
            if etag is not None or last_modified is not None: x["etag"] = etag; x["last_modified"] = last_modified
    _save_feeds(ctx, src)

@router.get("/v1/secops/advisories")
def advisories(q: str | None = None, severity: str | None = None, ecosystem: str | None = None, limit: int = 100, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); limit = max(1, min(limit, 500)); like = f"%{q.lower()}%" if q else None; exact = q.strip().lower() if q else None      # prima il pacchetto o la CVE esatti, poi quelli che lo contengono, poi il resto
    rows = ctx.q("""select a.identifier, a.package, a.ecosystem, a.introduced, a.fixed, a.severity, a.summary,
          (select count(distinct c.subject_digest) from sbom_components c where c.tenant_id=a.tenant_id and lower(c.name)=lower(a.package)) as components
        from advisories a where a.tenant_id=%s and (%s::text is null or lower(a.identifier) like %s or lower(a.package) like %s or lower(coalesce(a.summary,'')) like %s)
        and (%s::text is null or a.severity=%s) and (%s::text is null or a.ecosystem=%s)
        order by (case when %s::text is not null and (lower(a.package)=%s or lower(a.identifier)=%s) then 0 when %s::text is not null and lower(a.package) like %s then 1 else 2 end),
                 case a.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end, a.identifier limit %s""",
                 (ctx.tenant_id, like, like, like, like, severity, severity, ecosystem, ecosystem, exact, exact, exact, like, like, limit))
    return jsonable(rows)

@router.get("/v1/secops/advisories/{identifier}")
def advisory_impact(identifier: str, ctx: Ctx = Depends(ctx_dep)):
    """Impatto di una CVE: quali artefatti la contengono, in quali progetti e dove stanno girando."""
    ctx.require("secops:read"); adv = ctx.q("select * from advisories where tenant_id=%s and identifier=%s", (ctx.tenant_id, identifier))
    if not adv: ctx.not_found("avviso")
    in_use = sec.digests_in_use(ctx); hits = []
    for a in adv:
        for c in ctx.q("select * from sbom_components where tenant_id=%s and lower(name)=lower(%s) and (%s::text is null or ecosystem=%s)", (ctx.tenant_id, a["package"], a["ecosystem"], a["ecosystem"])):
            if c["version"] and sec.affected(c["version"], a["introduced"], a["fixed"]):
                m = ctx.one("select repo from oci_manifests where tenant_id=%s and digest=%s limit 1", (ctx.tenant_id, c["subject_digest"]))
                pr = ctx.one("select p.slug from build_outputs b join runs r on r.id=b.run_id join projects p on p.id=r.project_id where b.tenant_id=%s and b.digest=%s limit 1", (ctx.tenant_id, c["subject_digest"]))
                tags = [t["tag"] for t in ctx.q("select tag from oci_tags where tenant_id=%s and digest=%s", (ctx.tenant_id, c["subject_digest"]))]
                envs = sorted({e["name"] for (pid, d), es in in_use.items() if d == c["subject_digest"] for e in es})
                hits.append({"digest": c["subject_digest"], "repo": m["repo"] if m else None, "project": pr["slug"] if pr else None, "tags": tags, "component": c["name"], "version": c["version"], "fixed": a["fixed"], "environments": envs})
    return jsonable({"identifier": identifier, "advisories": adv, "affected": hits, "in_production": sum(1 for h in hits if h["environments"])})

# ======================================================================= tempi e regole delle deroghe
@router.get("/v1/secops/settings")
def get_settings(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); return {"sla": sec.sla_days(ctx), "waivers": sec.waiver_cfg(ctx)}

class SettingsIn(BaseModel):
    sla: dict[str, int] | None = None; waivers: dict | None = None

@router.put("/v1/secops/settings")
def put_settings(b: SettingsIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("sectool:manage")
    if b.sla is not None:
        sla = {k: int(v) for k, v in b.sla.items() if k in sec.DEFAULT_SLA}
        if any(not 1 <= v <= 365 for v in sla.values()): raise HTTPException(422, "i giorni di rientro vanno da 1 a 365")
        cur = sec.sla_days(ctx); cur.update(sla); ctx.x("insert into tenant_settings values (%s,'secops.sla',%s) on conflict (tenant_id,key) do update set value=excluded.value", (ctx.tenant_id, J(cur)))
    if b.waivers is not None:
        w = sec.waiver_cfg(ctx); md = int(b.waivers.get("max_days", w["max_days"]))
        if not 1 <= md <= 365: raise HTTPException(422, "durata massima delle deroghe: da 1 a 365 giorni")
        w = {"max_days": md, "require_compensating": bool(b.waivers.get("require_compensating", w["require_compensating"]))}
        ctx.x("insert into tenant_settings values (%s,'secops.waivers',%s) on conflict (tenant_id,key) do update set value=excluded.value", (ctx.tenant_id, J(w)))
    ctx.audit("secops.settings", "settings", "sla-waivers", detail={"sla": b.sla, "waivers": b.waivers}, durable=True); return {"sla": sec.sla_days(ctx), "waivers": sec.waiver_cfg(ctx)}

# ======================================================================= criteri (policy) in forma leggibile
@router.get("/v1/secops/criteria")
def criteria(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); names = list(ENV_KINDS) + [r["name"] for r in ctx.q("select distinct name from policies where tenant_id=%s and name <> all(%s)", (ctx.tenant_id, list(ENV_KINDS)))]; out = []
    for n in names:
        act = ctx.one("""select p.*, u.username reviewer, a.username author from policies p left join users u on u.id=p.reviewed_by left join users a on a.id=p.authored_by where p.tenant_id=%s and p.name=%s and p.scope='org' and p.status='active'
                         and p.effective_from<=now() order by p.version desc limit 1""", (ctx.tenant_id, n))
        pend = ctx.q("select p.id, p.version, p.rules, p.created_at, a.username author from policies p left join users a on a.id=p.authored_by where p.tenant_id=%s and p.name=%s and p.status='pending_review' order by p.version desc", (ctx.tenant_id, n))
        proj = ctx.q("""select p.version, pr.slug project, p.rules from policies p join projects pr on pr.id=p.project_id where p.tenant_id=%s and p.name=%s and p.scope='project' and p.status='active'""", (ctx.tenant_id, n))
        envs = ctx.q("select name, kind, project_id from environments where tenant_id=%s and coalesce(policy_name, kind)=%s", (ctx.tenant_id, n))
        out.append({"name": n, "active": {"id": act["id"], "version": act["version"], "reviewer": act["reviewer"], "author": act["author"], "effective_from": act["effective_from"], "rules": act["rules"].get("rules", []),
                                           "summary": [describe_rule(r) for r in act["rules"].get("rules", []) if r.get("enabled") is not False]} if act else None,
                    "pending": [{"id": x["id"], "version": x["version"], "author": x["author"], "created_at": x["created_at"], "rules": x["rules"].get("rules", []), "summary": [describe_rule(r) for r in x["rules"].get("rules", [])]} for x in pend],
                    "project_overrides": [{"project": x["project"], "version": x["version"], "summary": [describe_rule(r) for r in x["rules"].get("rules", [])]} for x in proj], "environments": len(envs)})
    return jsonable({"policies": out, "catalog": CRITERIA, "sla": sec.sla_days(ctx), "waivers": sec.waiver_cfg(ctx)})

# ======================================================================= finding dell'organizzazione e deroghe
@router.get("/v1/secops/findings")
def org_findings(project: str | None = None, severity: str | None = None, status: str | None = None, kind: str | None = None, q: str | None = None, limit: int = 200, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); limit = max(1, min(limit, 500)); pid = project_of(ctx, project)["id"] if project else None; like = f"%{q.lower()}%" if q else None
    rows = ctx.q("""select f.id, f.identifier, f.severity, f.kind, f.component, f.version, f.status, f.title, f.first_seen, p.slug project, (select count(*) from occurrences o where o.finding_id=f.id) observations,
          (select count(*) from waivers w where w.object_type='finding' and w.object_id=f.id::text and w.expires_at>now()) waivers
        from findings f join projects p on p.id=f.project_id where f.tenant_id=%s and (%s::uuid is null or f.project_id=%s) and (%s::text is null or f.severity=%s) and (%s::text is null or f.status=%s)
          and (%s::text is null or f.kind=%s) and (%s::text is null or lower(f.identifier) like %s or lower(f.component) like %s or lower(coalesce(f.title,'')) like %s)
        order by case f.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 when 'low' then 3 else 4 end, f.first_seen desc limit %s""",
                (ctx.tenant_id, pid, pid, severity, severity, status, status, kind, kind, like, like, like, like, limit))
    return jsonable(rows)

class WaiverReqIn(BaseModel):
    finding_id: str; env_name: str; days: int = 7; reason: str; compensating: str = ""

@router.post("/v1/waiver-requests", status_code=201)
def request_waiver(b: WaiverReqIn, ctx: Ctx = Depends(ctx_dep)):
    """Chi usa la piattaforma chiede una deroga; la concede (o rifiuta) il team di sicurezza."""
    try: f = ctx.one("select * from findings where id=%s and tenant_id=%s", (b.finding_id, ctx.tenant_id))
    except Exception: f = None
    if not f: ctx.not_found("finding")
    ctx.require("finding:read", f["project_id"]); wc = sec.waiver_cfg(ctx)
    if f["status"] not in ("open", "assigned"): raise HTTPException(409, "il finding non è aperto")
    if len(b.reason.strip()) < 10: raise HTTPException(422, "motivazione obbligatoria (almeno 10 caratteri)")
    if wc.get("require_compensating", True) and not b.compensating.strip(): raise HTTPException(422, "indica la misura compensativa che riduce il rischio nel frattempo")
    if not 1 <= b.days <= int(wc["max_days"]): raise HTTPException(422, f"durata della deroga: da 1 a {wc['max_days']} giorni")
    if not ctx.one("select 1 from environments where tenant_id=%s and project_id=%s and name=%s", (ctx.tenant_id, f["project_id"], b.env_name)): raise HTTPException(422, "ambiente inesistente in questo progetto (nome esatto)")
    if ctx.one("select 1 from waiver_requests where finding_id=%s and env_name=%s and status='pending'", (f["id"], b.env_name)): raise HTTPException(409, "c'è già una richiesta in attesa per questo finding e ambiente")
    r = ctx.one("insert into waiver_requests(tenant_id,project_id,finding_id,env_name,days,reason,compensating,requested_by) values (%s,%s,%s,%s,%s,%s,%s,%s) returning *",
                (ctx.tenant_id, f["project_id"], f["id"], b.env_name, b.days, b.reason.strip(), b.compensating.strip(), ctx.uid))
    ctx.audit("waiver.requested", "finding", f["id"], detail={"env": b.env_name, "days": b.days}, scope=str(f["project_id"]))
    ctx.emit("security.waiver_requested", r["id"], {"identifier": f["identifier"], "severity": f["severity"], "env": b.env_name}, project_id=f["project_id"]); return jsonable(r)

@router.get("/v1/waiver-requests")
def list_requests(status: str | None = None, ctx: Ctx = Depends(ctx_dep)):
    allv = ctx.can("secops:read")
    rows = ctx.q("""select r.*, f.identifier, f.severity, f.component, f.version, p.slug project, u.username requester, d.username decider from waiver_requests r join findings f on f.id=r.finding_id join projects p on p.id=r.project_id
                    join users u on u.id=r.requested_by left join users d on d.id=r.decided_by where r.tenant_id=%s and (%s or r.requested_by=%s) and (%s::text is null or r.status=%s) order by r.created_at desc limit 300""",
                 (ctx.tenant_id, allv, ctx.uid, status, status))
    return jsonable([r for r in rows if allv or ctx.can("finding:read", r["project_id"])])

class DecideIn(BaseModel):
    decision: str; note: str = ""

@router.post("/v1/waiver-requests/{rid}/decide")
def decide_request(rid: str, b: DecideIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("waiver:manage")
    try: r = ctx.one("select * from waiver_requests where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    except Exception: r = None
    if not r: ctx.not_found("richiesta")
    if b.decision not in ("approve", "reject"): raise HTTPException(422, "decisione: approve | reject")
    if r["status"] != "pending": raise HTTPException(409, "richiesta già decisa")
    if r["requested_by"] == ctx.uid: raise HTTPException(403, "non puoi decidere una richiesta fatta da te")
    if b.decision == "reject" and len(b.note.strip()) < 5: raise HTTPException(422, "spiega il motivo del rifiuto")
    wid = None
    if b.decision == "approve":
        pr = ctx.one("select owner from projects where id=%s", (r["project_id"],))
        w = ctx.one("insert into waivers(tenant_id,rule,object_type,object_id,target_env,owner,reason,compensating,expires_at,created_by) values (%s,'findings','finding',%s,%s,%s,%s,%s,%s,%s) returning id",
                    (ctx.tenant_id, str(r["finding_id"]), r["env_name"], pr["owner"] or "", r["reason"], r["compensating"] or "", now() + dt.timedelta(days=r["days"]), ctx.uid)); wid = w["id"]
    ctx.x("update waiver_requests set status=%s, decided_by=%s, decided_at=now(), decision_note=%s, waiver_id=%s where id=%s", ("approved" if b.decision == "approve" else "rejected", ctx.uid, b.note.strip(), wid, rid))
    ctx.audit(f"waiver.request_{b.decision}", "finding", r["finding_id"], detail={"request": rid, "env": r["env_name"], "days": r["days"], "note": b.note.strip()}, scope=str(r["project_id"]), durable=True)
    return {"ok": True, "status": "approved" if b.decision == "approve" else "rejected", "waiver_id": str(wid) if wid else None}

@router.delete("/v1/waivers/{wid}")
def revoke_waiver(wid: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("waiver:manage")
    try: w = ctx.one("select * from waivers where id=%s and tenant_id=%s", (wid, ctx.tenant_id))
    except Exception: w = None
    if not w: ctx.not_found("deroga")
    ctx.x("update waivers set expires_at=now() where id=%s", (wid,)); ctx.audit("waiver.revoke", "waiver", wid, detail={"object": w["object_id"], "env": w["target_env"]}, durable=True); return {"ok": True}

# ======================================================================= panoramica
@router.get("/v1/secops/overview")
def overview(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); t = ctx.tenant_id; openq = "f.status in ('open','assigned')"
    by_sev = {s: 0 for s in SEV4}; by_kind = {}
    for r in ctx.q(f"select f.severity, f.kind, count(*) n from findings f where f.tenant_id=%s and {openq} group by 1,2", (t,)):
        if r["severity"] in by_sev: by_sev[r["severity"]] += r["n"]
        by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + r["n"]
    cases = ctx.one("select count(*) filter (where status<>'closed') open, count(*) filter (where status<>'closed' and due<now()) overdue from vuln_cases where tenant_id=%s", (t,))
    projects = []
    for p in ctx.q("select id, slug, name from projects where tenant_id=%s order by name", (t,)):
        sv = {s: 0 for s in SEV4}
        for r in ctx.q(f"select f.severity, count(*) n from findings f where f.project_id=%s and {openq} group by 1", (p["id"],)):
            if r["severity"] in sv: sv[r["severity"]] = r["n"]
        last = ctx.one("select max(created_at) m from scans where project_id=%s", (p["id"],))["m"]
        rp = ctx.one("select count(*) n, count(*) filter (where exists (select 1 from scans s join runs ru on ru.id=s.run_id where ru.repo_id=repos.id and s.created_at>now()-interval '14 days')) cov from repos where project_id=%s", (p["id"],))
        projects.append({"slug": p["slug"], "name": p["name"], "open": sv, "last_scan": last, "repos": rp["n"], "repos_scanned": rp["cov"]})
    fi = sec.feed_info(ctx); tools = list_tools(ctx)
    pol = {n: ctx.one("select version from policies where tenant_id=%s and name=%s and scope='org' and status='active' order by version desc limit 1", (t, n)) for n in ENV_KINDS}
    pend = ctx.one("select count(*) n from policies where tenant_id=%s and status='pending_review'", (t,))["n"]
    wv = ctx.one("select count(*) filter (where expires_at>now()) active, count(*) filter (where expires_at>now() and expires_at<now()+interval '7 days') expiring from waivers where tenant_id=%s", (t,))
    reqs = ctx.one("select count(*) n from waiver_requests where tenant_id=%s and status='pending'", (t,))["n"]
    return jsonable({"open": by_sev, "by_kind": by_kind, "cases": cases, "projects": projects,
                     "feed": {"version": fi["version"], "updated_at": fi["updated_at"], "age_hours": round((now() - fi["updated_at"]).total_seconds() / 3600, 1) if fi["updated_at"] else None, "advisories": ctx.one("select count(*) n from advisories where tenant_id=%s", (t,))["n"]},
                     "tools": [{"name": x["name"], "enabled": x["enabled"], "kind": x["kind"], "last_report_at": x["last_report_at"], "open_findings": x["open_findings"]} for x in tools],
                     "policies": {n: (v["version"] if v else None) for n, v in pol.items()}, "policies_pending": pend, "waivers": wv, "waiver_requests_pending": reqs})


# ======================================================================= esecuzione degli strumenti da parte della piattaforma
def scan_job(t):
    """Il job che la piattaforma aggiunge alla pipeline: controlla che lo strumento ci sia nel runner, lo lancia (senza rete se non ne ha bisogno), consegna il rapporto."""
    binary = t["bin_name"] or (t["command"] or "").split()[0]
    run = 'sh -c "$SCAN_CMD"'
    lines = [f'command -v {binary} >/dev/null 2>&1 || {{ echo "STRUMENTO_NON_DISPONIBILE: {binary} non è installato in questo runner"; exit 3; }}']
    lines.append(f'if unshare -rn true 2>/dev/null; then unshare -rn {run}; else {run}; fi' if t["network"] == "none" else run)
    lines.append(f'aegis security-report "$REPORT" --tool {t["name"]}')
    return {"image": "local", "script": lines, "needs": [], "inputs": [], "outputs": [], "timeout": int(t["timeout_s"]), "retry": 0, "required": False, "resources": {"cpu": 1, "memory_mb": 1024},
            "network": "none", "pool": "untrusted", "secrets": [], "profile": "review", "cache": None, "kind": "scan", "env": {"SCAN_CMD": t["command"], "REPORT": f".aegis-report-{t['name']}.json"}}

def inject_scan_jobs(ctx, repo, definition, trust):
    """Aggiunge alla pipeline i job degli strumenti con esecuzione automatica (non bloccanti). Chiamata alla creazione di ogni run."""
    for t in ctx.q("select * from sec_tools where tenant_id=%s and enabled and autorun<>'off' and command is not null order by name", (ctx.tenant_id,)):
        if t["autorun"] == "trusted" and trust != "trusted": continue
        if t["project_ids"] and repo["project_id"] not in t["project_ids"]: continue
        name = JOB_PREFIX + t["name"]
        if name not in definition["jobs"]: definition["jobs"][name] = scan_job(t)
    return definition

@router.get("/v1/secops/tools/{tid}/runs")
def tool_runs(tid: str, ctx: Ctx = Depends(ctx_dep)):
    """Le ultime esecuzioni automatiche di uno strumento: dove è girato, com'è andata, se mancava nel runner."""
    ctx.require("secops:read"); t = _tool(ctx, tid)
    rows = ctx.q("""select r.id run_id, r.commit, r.trigger, r.trust, r.created_at, p.slug project, rp.name repo, a.status, a.exit_code, a.finished_at, right(coalesce(a.log,''), 600) log
                    from run_jobs j join runs r on r.id=j.run_id join projects p on p.id=r.project_id left join repos rp on rp.id=r.repo_id
                    left join lateral (select * from job_attempts x where x.job_id=j.id order by n desc limit 1) a on true where j.tenant_id=%s and j.name=%s order by r.created_at desc limit 20""", (ctx.tenant_id, JOB_PREFIX + t["name"]))
    return jsonable([{**{k: v for k, v in r.items() if k != "log"}, "unavailable": "STRUMENTO_NON_DISPONIBILE" in (r["log"] or ""), "log_tail": (r["log"] or "")[-300:]} for r in rows])


# ======================================================================= destinazioni ammesse (allowlist di uscita)
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

def _egress(ctx):
    r = ctx.one("select value from tenant_settings where tenant_id=%s and key='egress_allowlist'", (ctx.tenant_id,))
    return list(r["value"]) if r and isinstance(r["value"], list) else []

@router.get("/v1/secops/egress")
def get_egress(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secops:read"); return {"hosts": _egress(ctx)}

class EgressIn(BaseModel):
    hosts: list[str]

@router.put("/v1/secops/egress")
def put_egress(b: EgressIn, ctx: Ctx = Depends(ctx_dep)):
    """I server verso cui la piattaforma può uscire (feed delle CVE, connettori in uscita). Solo nomi di server: niente indirizzi, percorsi o porte; gli indirizzi IP di rete locale, link-local o loopback non sono ammessi."""
    import ipaddress
    ctx.require("sectool:manage"); hosts = sorted({h.strip().lower() for h in b.hosts if h.strip()})
    if len(hosts) > 50: raise HTTPException(422, "al massimo 50 destinazioni")
    for h in hosts:
        try:
            ip = ipaddress.ip_address(h)
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved: raise HTTPException(422, f"«{h}»: indirizzo non ammesso (loopback, link-local o riservato)")
        except ValueError:
            if not HOST_RE.match(h): raise HTTPException(422, f"«{h}» non è un nome di server valido (solo il nome, es. mirror.esempio.it: senza https://, percorso o porta)")
    ctx.x("insert into tenant_settings values (%s,'egress_allowlist',%s) on conflict (tenant_id,key) do update set value=excluded.value", (ctx.tenant_id, J(hosts)))
    ctx.audit("secops.egress", "settings", "egress_allowlist", detail={"hosts": hosts}, durable=True); return {"hosts": hosts}
