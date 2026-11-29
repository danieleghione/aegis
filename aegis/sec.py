"""Security scanning, findings & triage, advisory feed, post-release re-evaluation (SEC-01/02)."""
import datetime as dt, hashlib, re, uuid
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, project_of, now
from .db import J
from .iam import jsonable
from .security import sha256
from .scm import git

router = APIRouter(route_class=AegisRoute)
ENGINE, ENGINE_VERSION, RULES_VERSION = "aegis-scan", "1.0.0", "2026.11"
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SLA_DAYS = {"critical": 3, "high": 14, "medium": 45, "low": 90}

def vkey(v):
    return [int(x) if x.isdigit() else x for x in re.split(r"[.\-+]", str(v))]
def vlt(a, b):
    try: return vkey(a) < vkey(b)
    except TypeError: return str(a) < str(b)
def affected(version, introduced, fixed):
    if introduced and vlt(version, introduced): return False
    return fixed is None or vlt(version, fixed)

SECRET_CATALOG = [("aws-access-key", "Chiave di accesso AWS", "high"), ("private-key", "Chiave privata", "high"), ("generic-password", "Password o token scritti nel codice", "high")]
CONFIG_CATALOG = [("DF001", "Dockerfile: immagine base non fissata (latest o senza tag)", "medium"), ("DF002", "Dockerfile: container eseguito come root", "high"), ("K8S001", "Kubernetes: container privilegiato", "critical"),
                  ("K8S002", "Kubernetes: hostNetwork abilitato", "high"), ("K8S003", "Kubernetes: esecuzione come uid 0", "high")]
DEFAULT_ENGINES = {"sca": {"enabled": True}, "secrets": {"enabled": True, "disabled_rules": [], "severity": {}, "custom": []}, "config": {"enabled": True, "disabled_rules": [], "severity": {}}}
DEFAULT_SLA = dict(SLA_DAYS)
DEFAULT_WAIVERS = {"max_days": 90, "require_compensating": True}
MAX_LINE = 2000

def _setting(ctx, key, default):
    r = ctx.one("select value from tenant_settings where tenant_id=%s and key=%s", (ctx.tenant_id, key))
    return r["value"] if r and isinstance(r["value"], dict) else default

def engine_cfg(ctx):
    v = _setting(ctx, "secops.engines", {}); out = {}
    for k, d in DEFAULT_ENGINES.items(): out[k] = {**d, **(v.get(k) or {})}
    return out
def sla_days(ctx): return {**DEFAULT_SLA, **{k: int(x) for k, x in _setting(ctx, "secops.sla", {}).items() if k in DEFAULT_SLA}}
def waiver_cfg(ctx): return {**DEFAULT_WAIVERS, **_setting(ctx, "secops.waivers", {})}

try: import re2 as safe_re                                 # RE2: tempo di ricerca LINEARE per costruzione (nessuna espressione può bloccare la scansione)
except ImportError: safe_re = None                        # senza RE2 si ricade su `re` e su un controllo euristico nel salvataggio delle regole

SECRET_RULES = [("aws-access-key", r"AKIA[0-9A-Z]{16}"), ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
                ("generic-password", r"""(?i)(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*["'][^"'\s]{8,}["']""")]
def scan_secrets(files, cfg=None):
    cfg = cfg or DEFAULT_ENGINES["secrets"]
    if not cfg.get("enabled", True): return []
    rules = [(r, re.compile(rx), cfg.get("severity", {}).get(r, "high"), f"segreto esposto ({r})") for r, rx in SECRET_RULES if r not in cfg.get("disabled_rules", [])]
    for c in cfg.get("custom", []):                                       # regole aggiunte dal team di sicurezza
        try: rules.append((c["id"], (safe_re or re).compile(c["regex"]), c.get("severity", "high"), c.get("title") or f"segreto esposto ({c['id']})"))
        except Exception: continue
    out = []
    for fn, text in files.items():
        for i, ln in enumerate(text.splitlines(), 1):
            ln = ln[:MAX_LINE]
            for rule, rx, sv, title in rules:
                m = rx.search(ln)
                if m: out.append({"kind": "secret", "component": fn, "version": None, "identifier": rule, "severity": sv, "title": title, "path": fn, "line": i,
                                  "fp": hashlib.sha256(m.group(0).encode()).hexdigest()[:12]})   # value is never stored
    return out

def scan_config(files, cfg=None):
    cfg = cfg or DEFAULT_ENGINES["config"]
    if not cfg.get("enabled", True): return []
    out = []
    for fn, text in files.items():
        base = fn.rsplit("/", 1)[-1]
        if base == "Dockerfile" or base.startswith("Dockerfile."):
            if re.search(r"(?im)^FROM\s+\S+:latest", text) or re.search(r"(?im)^FROM\s+[^\s:@]+\s*$", text): out.append(("DF001", fn, "immagine base non fissata (latest/senza tag)", "medium"))
            if not re.search(r"(?im)^USER\s+(?!root)", text): out.append(("DF002", fn, "container eseguito come root", "high"))
        if fn.endswith((".yml", ".yaml")):
            if re.search(r"privileged:\s*true", text): out.append(("K8S001", fn, "container privilegiato", "critical"))
            if re.search(r"hostNetwork:\s*true", text): out.append(("K8S002", fn, "hostNetwork abilitato", "high"))
            if re.search(r"runAsUser:\s*0\b", text): out.append(("K8S003", fn, "esecuzione come uid 0", "high"))
    return [{"kind": "config", "component": fn, "version": None, "identifier": r, "severity": cfg.get("severity", {}).get(r, s), "title": t, "path": fn, "line": 0} for r, fn, t, s in out if r not in cfg.get("disabled_rules", [])]

def feed_info(ctx):
    return ctx.one("select * from feed_state where tenant_id=%s", (ctx.tenant_id,)) or {"version": None, "updated_at": None}

def match_components(ctx, digest):
    out = []
    for c in ctx.q("select * from sbom_components where tenant_id=%s and subject_digest=%s", (ctx.tenant_id, digest)):
        for a in ctx.q("select * from advisories where tenant_id=%s and lower(package)=lower(%s) and (ecosystem is null or ecosystem=%s)", (ctx.tenant_id, c["name"], c["ecosystem"])):
            if c["version"] and affected(c["version"], a["introduced"], a["fixed"]):
                out.append({"kind": "dependency", "component": c["name"], "version": c["version"], "identifier": a["identifier"], "severity": a["severity"], "title": a["summary"] or a["identifier"], "path": None, "line": 0, "fixed": a["fixed"]})
    return out

def record(ctx, project_id, scan, items, digest):
    """Dedupe by stable identity (project, kind, component, identifier[, secret fingerprint+path]); one occurrence per observation."""
    ids = set()
    for it in items:
        ident = sha256("|".join([it["kind"], it["component"], it["identifier"], it.get("fp") or "", it["path"] or ""] if it["kind"] != "dependency" else [it["kind"], it["component"], it["identifier"]]))
        f = ctx.one("""insert into findings(tenant_id,project_id,identity,kind,component,version,identifier,severity,title) values (%s,%s,%s,%s,%s,%s,%s,%s,%s)
            on conflict (tenant_id,project_id,identity) do update set version=excluded.version, severity=excluded.severity returning *""",
                    (ctx.tenant_id, project_id, ident, it["kind"], it["component"], it["version"], it["identifier"], it["severity"], it["title"]))
        if f["status"] == "fixed": ctx.x("update findings set status='open' where id=%s", (f["id"],))   # regression
        ctx.x("insert into occurrences(tenant_id,finding_id,scan_id,digest,component,version,path,line) values (%s,%s,%s,%s,%s,%s,%s,%s)", (ctx.tenant_id, f["id"], scan["id"], digest, it["component"], it["version"], it["path"], it["line"]))
        ids.add(f["id"])
    return ids

def new_scan(ctx, project_id, digest, run_id, kind, scope):
    fi = feed_info(ctx)
    return ctx.one("insert into scans(tenant_id,project_id,digest,run_id,kind,engine,engine_version,rules_version,feed_version,feed_updated_at,scope) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *",
                   (ctx.tenant_id, project_id, digest, run_id, kind, ENGINE, ENGINE_VERSION, RULES_VERSION, fi["version"], fi["updated_at"], scope))

def scan_digest(ctx, project_id, digest, run_id=None, commit_run=None):
    cfg = engine_cfg(ctx); items = match_components(ctx, digest) if cfg["sca"].get("enabled", True) else []; scope = "lockfile,sbom,image" if cfg["sca"].get("enabled", True) else ""
    if commit_run:
        r = ctx.one("select * from repos where id=%s", (commit_run["repo_id"],))
        files = {}
        for f in git(r["path"], "ls-tree", "-r", "--name-only", commit_run["commit"]).splitlines():
            if f.rsplit(".", 1)[-1] in ("py", "js", "ts", "yml", "yaml", "env", "txt", "json", "cfg", "ini", "sh", "tf") or f.rsplit("/", 1)[-1].startswith("Dockerfile"):
                files[f] = git(r["path"], "show", f"{commit_run['commit']}:{f}", check=False)
        items += scan_secrets(files, cfg["secrets"]) + scan_config(files, cfg["config"]); scope = (scope + ",sources,secrets,manifests").strip(",")
    scan = new_scan(ctx, project_id, digest, run_id, "build", scope)
    record(ctx, project_id, scan, items, digest)
    ctx.audit("scan.completed", "artifact", digest, detail={"findings": len(items), "feed": scan["feed_version"]}, scope=str(project_id))
    return scan

def open_blocking(ctx, digests, project_id, severities=("critical",), env_name=None, kinds=None, run_ids=None):
    """Open findings for given digests at given severities (and, if given, kinds), minus valid waivers for env.
    Contano anche i rilievi dei rapporti consegnati dalle pipeline (run) che hanno costruito il rilascio, anche se non sono collegati a un'immagine (es. analisi statica del codice)."""
    rows = ctx.q("""select distinct f.* from findings f join occurrences o on o.finding_id=f.id left join scans s on s.id=o.scan_id where f.tenant_id=%s and f.project_id=%s
        and (o.digest = any(%s) or s.run_id = any(%s::uuid[])) and f.status in ('open','assigned') and f.severity = any(%s) and (%s::text[] is null or f.kind = any(%s))""",
                 (ctx.tenant_id, project_id, list(digests), [str(x) for x in (run_ids or [])], list(severities), list(kinds) if kinds else None, list(kinds) if kinds else None))
    out = []
    for f in rows:
        w = ctx.one("""select 1 from waivers where tenant_id=%s and object_type='finding' and object_id=%s and target_env=%s and expires_at>now()""", (ctx.tenant_id, str(f["id"]), env_name or ""))
        if not w: out.append(f)
    return out

# ---------- feed & post-release re-evaluation
class AdvIn(BaseModel):
    ecosystem: str | None = None; package: str; introduced: str | None = None; fixed: str | None = None; identifier: str; severity: str; summary: str | None = None
class FeedIn(BaseModel):
    version: str; advisories: list[AdvIn]; published_at: str | None = None

def apply_feed(ctx, version, advisories, published_at=None, source=None):
    """Carica gli avvisi (dict con ecosystem, package, introduced, fixed, identifier, severity, summary; anche un generatore: un feed vero ha centinaia di migliaia di voci, si inseriscono a blocchi),
    aggiorna la versione del feed e rivaluta ciò che sta girando."""
    sql = """insert into advisories(tenant_id,ecosystem,package,introduced,fixed,identifier,severity,summary) values (%s,%s,%s,%s,%s,%s,%s,%s)
        on conflict (tenant_id,identifier,package) do update set introduced=excluded.introduced, fixed=excluded.fixed, severity=excluded.severity, summary=excluded.summary"""
    n = 0; batch = []
    def flush():
        if batch:
            with ctx.conn.cursor() as cur: cur.executemany(sql, batch)
            batch.clear()
    for a in advisories:
        batch.append((ctx.tenant_id, a.get("ecosystem"), a["package"], a.get("introduced"), a.get("fixed"), a["identifier"], a["severity"], a.get("summary"))); n += 1
        if len(batch) >= 2000: flush()
    flush()
    ts = dt.datetime.fromisoformat(published_at) if published_at else now()
    ctx.x("insert into feed_state values (%s,%s,%s) on conflict (tenant_id) do update set version=excluded.version, updated_at=excluded.updated_at", (ctx.tenant_id, version, ts))
    ctx.audit("feed.update", "feed", version, detail={"advisories": n, **({"source": source} if source else {})})
    return {"version": version, "advisories": n, "reevaluated": rescan_in_use(ctx)}

@router.put("/v1/feed")
def put_feed(b: FeedIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("feed:manage")
    r = apply_feed(ctx, b.version, [a.model_dump() for a in b.advisories], b.published_at); return {"version": r["version"], "reevaluated": r["reevaluated"]}

def digests_in_use(ctx):
    """Latest valid observation per environment → digests + env."""
    out = {}
    for e in ctx.q("select * from environments where tenant_id=%s", (ctx.tenant_id,)):
        o = ctx.one("select * from observations where tenant_id=%s and env_id=%s order by observed_at desc limit 1", (ctx.tenant_id, e["id"]))
        if o and o["digests"]:
            for d in (o["digests"] if isinstance(o["digests"], list) else list(o["digests"].values())): out.setdefault((e["project_id"], d), []).append(e)
    return out

def rescan_in_use(ctx):
    n = 0; touched = []
    for (pid, digest), envs in digests_in_use(ctx).items():
        items = match_components(ctx, digest)
        scan = new_scan(ctx, pid, digest, None, "post_release", "sbom,in-use")
        ids = record(ctx, pid, scan, items, digest)
        for fid in ids:
            f = ctx.one("select * from findings where id=%s", (fid,))
            if not ctx.one("select 1 from vuln_cases where finding_id=%s and status<>'closed'", (fid,)):
                proj = ctx.one("select owner from projects where id=%s", (pid,))
                due = now() + dt.timedelta(days=sla_days(ctx).get(f["severity"], 45))
                ctx.x("insert into vuln_cases(tenant_id,finding_id,owner,due,envs) values (%s,%s,%s,%s,%s)", (ctx.tenant_id, fid, proj["owner"], due, J([{"env": e["name"], "env_id": str(e["id"])} for e in envs])))
                ctx.emit("security.finding_in_production", fid, {"identifier": f["identifier"], "severity": f["severity"], "envs": [e["name"] for e in envs], "digest": digest}, project_id=pid, severity=f["severity"])
                touched.append(str(fid))
        ctx.audit("release.reevaluated", "artifact", digest, detail={"feed": scan["feed_version"], "findings": len(ids), "envs": [e["name"] for e in envs]}, scope=str(pid))
        n += 1
    return {"digests": n, "new_cases": len(touched)}

@router.post("/v1/security/rescan")
def api_rescan(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("scan:run"); return rescan_in_use(ctx)

@router.get("/v1/projects/{pref}/findings")
def list_findings(pref: str, status: str | None = None, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("finding:read", p["id"])
    return jsonable(ctx.q("""select f.*, (select count(*) from occurrences o where o.finding_id=f.id) as observations from findings f where f.tenant_id=%s and f.project_id=%s and (%s::text is null or f.status=%s)
        order by case f.severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 else 3 end, f.first_seen""", (ctx.tenant_id, p["id"], status, status)))

@router.get("/v1/findings/{fid}")
def get_finding(fid: str, ctx: Ctx = Depends(ctx_dep)):
    f = ctx.one("select * from findings where id=%s and tenant_id=%s", (fid, ctx.tenant_id))
    if not f: ctx.not_found("finding")
    ctx.require("finding:read", f["project_id"])
    occ = ctx.q("select o.*, s.engine, s.engine_version, s.rules_version, s.feed_version, s.feed_updated_at, s.scope from occurrences o join scans s on s.id=o.scan_id where o.finding_id=%s order by o.observed_at", (fid,))
    return {**jsonable(f), "occurrences": jsonable(occ)}

class TriageIn(BaseModel):
    action: str; assignee: str | None = None; reason: str | None = None
@router.post("/v1/findings/{fid}/triage")
def triage(fid: str, b: TriageIn, ctx: Ctx = Depends(ctx_dep)):
    f = ctx.one("select * from findings where id=%s and tenant_id=%s", (fid, ctx.tenant_id))
    if not f: ctx.not_found("finding")
    ctx.require("finding:triage", f["project_id"])
    if b.action == "assign":
        ctx.x("update findings set assignee=%s, status='assigned' where id=%s", (b.assignee or ctx.uid, fid))
    elif b.action == "false_positive":
        if not b.reason or len(b.reason.strip()) < 10: raise HTTPException(422, "il falso positivo richiede una motivazione")
        ctx.x("update findings set status='false_positive', fp_reason=%s where id=%s", (b.reason, fid))
    elif b.action == "verify_fix":
        last = ctx.one("select max(observed_at) m from occurrences where finding_id=%s", (fid,))["m"]
        newer = ctx.one("select count(*) c from scans s where s.tenant_id=%s and s.project_id=%s and s.created_at>%s", (ctx.tenant_id, f["project_id"], last))["c"]
        if not newer: raise HTTPException(409, "nessuna nuova scansione successiva all'ultima osservazione: la correzione non è verificabile")
        ctx.x("update findings set status='fixed', fixed_verified_at=now() where id=%s", (fid,))
    elif b.action == "reopen": ctx.x("update findings set status='open' where id=%s", (fid,))
    else: raise HTTPException(422, "azione sconosciuta")
    ctx.audit(f"finding.{b.action}", "finding", fid, detail={"reason": b.reason}, scope=str(f["project_id"])); return {"ok": True}

@router.get("/v1/vulnerability-cases")
def cases(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("finding:read")
    return jsonable(ctx.q("select c.*, f.identifier, f.severity, f.component, f.version from vuln_cases c join findings f on f.id=c.finding_id where c.tenant_id=%s order by c.due", (ctx.tenant_id,)))
