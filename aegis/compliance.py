"""Compliance catalogue kept as DATA (not code) + incident handling (section 11)."""
import datetime as dt, json
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now
from .db import J
from .iam import jsonable

router = APIRouter(route_class=AegisRoute)
SEED = [
 ("NIS2", "2022/2555", "art. 20 (D.Lgs. 138/2024 art. 23)", "Governance", ["POL-01", "AUD-02"], 180),
 ("NIS2", "2022/2555", "art. 21 (D.Lgs. 138/2024 art. 24) — supply chain e sviluppo sicuro", "Supply chain e sviluppo sicuro", ["SCM-02", "REG-02", "SEC-01", "SEC-02"], 90),
 ("NIS2", "2022/2555", "art. 21 — continuità e verifica di efficacia", "Continuità e verifica di efficacia", ["NFR-03", "NFR-05"], 180),
 ("NIS2", "2022/2555", "art. 23 (D.Lgs. 138/2024 art. 25) — incidenti significativi", "Gestione incidenti", ["SEC-02", "AUD-02"], 180),
 ("ISO/IEC 27001", "2022", "§§ 6, 8, 9, 10 — SGSI", "SGSI: rischio, esercizio, valutazione, miglioramento", ["POL-01", "AUD-01"], 365),
 ("ISO/IEC 27001", "2022", "A.8.4 — accesso al codice sorgente", "Accesso al codice", ["SCM-02"], 90),
 ("ISO/IEC 27001", "2022", "A.8.8 — gestione delle vulnerabilità tecniche", "Vulnerabilità", ["SEC-01", "SEC-02"], 30),
 ("ISO/IEC 27001", "2022", "A.8.15 — logging", "Logging", ["AUD-01"], 30),
 ("ISO/IEC 27001", "2022", "A.8.25 — ciclo di vita dello sviluppo sicuro", "Sviluppo sicuro", ["CI-03", "REG-02"], 90),
 ("ISO/IEC 27001", "2022", "A.8.29 — test di sicurezza", "Test", ["CI-03", "SEC-01"], 90),
 ("ISO/IEC 27001", "2022", "A.8.32 — gestione dei cambiamenti", "Cambiamenti", ["SCM-02", "CD-01"], 90)]

def probe(ctx, kind):
    """Latest automatic evidence timestamp for a platform source."""
    q = {"POL-01": "select max(created_at) t from policies where tenant_id=%s and status in ('active','superseded') and reviewed_by is not null",
         "AUD-02": "select max(created_at) t from evidence where tenant_id=%s and kind='dossier'",
         "AUD-01": "select max(created_at) t from audit_manifests where tenant_id=%s",
         "SCM-02": "select max(created_at) t from mr_reviews where tenant_id=%s",
         "REG-02": "select max(created_at) t from attestations where tenant_id=%s",
         "SEC-01": "select max(created_at) t from scans where tenant_id=%s",
         "SEC-02": "select max(created_at) t from scans where tenant_id=%s and kind='post_release'",
         "CI-03": "select max(finished_at) t from runs where tenant_id=%s and status is not null",
         "CD-01": "select max(started_at) t from deployments where tenant_id=%s",
         "NFR-03": "select max(taken_at) t from backups where (tenant_id=%s or tenant_id is null) and kind='restore-test'",
         "NFR-05": "select max(created_at) t from outbox where tenant_id=%s and type='agent.absent'"}.get(kind)
    if not q: return None
    return ctx.one(q, (ctx.tenant_id,))["t"]

def control_state(ctx, c):
    days = c["frequency_days"]; items = []
    for kind in c["expected_evidence"]:
        t = probe(ctx, kind)
        manual = ctx.one("select max(collected_at) t from control_evidence where control_id=%s and kind=%s", (c["id"], kind))["t"]
        t = max([x for x in (t, manual) if x], default=None)
        st = "missing" if not t else ("expired" if (now() - t).days > days else "present")
        items.append({"evidence": kind, "state": st, "last": t.isoformat() if t else None})
    reviewed = c["reviewed_at"] and (now() - c["reviewed_at"]).days <= days
    assessed = "assessed" if (c["applicability"] in ("applicable", "not_applicable") and reviewed) else ("review_due" if c["reviewed_at"] else "not_assessed")
    return {"id": str(c["id"]), "framework": c["framework"], "edition": c["edition"], "reference": c["reference"], "title": c["title"], "owner": c["owner"], "applicability": c["applicability"],
            "rationale": c["rationale"], "frequency_days": days, "evidence": items, "evaluation": assessed, "human_reviewed_by": c["reviewed_by"], "evidence_complete": all(i["state"] == "present" for i in items) if items else False}

class CtlIn(BaseModel):
    framework: str; edition: str | None = None; reference: str; title: str | None = None; owner: str | None = None; applicability: str = "pending"; rationale: str | None = None; frequency_days: int = 90; expected_evidence: list[str] = []

@router.post("/v1/compliance/controls", status_code=201)
def add_control(b: CtlIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("compliance:manage")
    r = ctx.one("""insert into compliance_controls(tenant_id,framework,edition,reference,title,owner,applicability,rationale,frequency_days,expected_evidence) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        on conflict (tenant_id,framework,reference) do update set title=excluded.title, owner=excluded.owner, frequency_days=excluded.frequency_days, expected_evidence=excluded.expected_evidence returning id""",
                (ctx.tenant_id, b.framework, b.edition, b.reference, b.title, b.owner, b.applicability, b.rationale, b.frequency_days, J(b.expected_evidence)))
    ctx.audit("compliance.control.put", "control", r["id"], detail=b.model_dump()); return {"id": str(r["id"])}

@router.post("/v1/compliance/seed")
def seed(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("compliance:manage")
    for fw, ed, ref, title, ev, days in SEED:
        ctx.x("insert into compliance_controls(tenant_id,framework,edition,reference,title,frequency_days,expected_evidence) values (%s,%s,%s,%s,%s,%s,%s) on conflict do nothing", (ctx.tenant_id, fw, ed, ref, title, days, J(ev)))
    ctx.audit("compliance.seed", "tenant", ctx.tenant_id); return {"controls": len(SEED), "note": "mappatura iniziale: applicabilità e proprietario vanno validati dal responsabile (revisione umana)"}

class RevIn(BaseModel):
    applicability: str; rationale: str; owner: str | None = None
@router.post("/v1/compliance/controls/{cid}/review")
def review(cid: str, b: RevIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("compliance:manage")
    if b.applicability not in ("applicable", "not_applicable"): raise HTTPException(422, "applicability: applicable|not_applicable")
    if len(b.rationale.strip()) < 10: raise HTTPException(422, "motivazione obbligatoria")
    ctx.x("update compliance_controls set applicability=%s, rationale=%s, owner=coalesce(%s,owner), reviewed_by=%s, reviewed_at=now() where id=%s and tenant_id=%s", (b.applicability, b.rationale, b.owner, ctx.user["username"], cid, ctx.tenant_id))
    ctx.audit("compliance.control.review", "control", cid, detail=b.model_dump()); return {"ok": True}

class EvIn(BaseModel):
    kind: str; ref: str | None = None; valid_days: int = 365
@router.post("/v1/compliance/controls/{cid}/evidence", status_code=201)
def attach(cid: str, b: EvIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("compliance:manage")
    ctx.x("insert into control_evidence(tenant_id,control_id,kind,ref,valid_until) values (%s,%s,%s,%s,now()+make_interval(days=>%s))", (ctx.tenant_id, cid, b.kind, b.ref, b.valid_days)); ctx.audit("compliance.evidence.attach", "control", cid, detail=b.model_dump()); return {"ok": True}

@router.get("/v1/compliance/status")
def status(framework: str | None = None, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("compliance:read") if not ctx.can("compliance:manage") else None
    return [control_state(ctx, c) for c in ctx.q("select * from compliance_controls where tenant_id=%s and (%s::text is null or framework=%s) order by framework, reference", (ctx.tenant_id, framework, framework))]

# ---------------------------------------------------------------- incidents (NIS2 art. 23)
def profile(ctx):
    r = ctx.one("select value from tenant_settings where tenant_id=%s and key='incident_profile'", (ctx.tenant_id,))
    return (r["value"] if r else None) or {"early_warning_h": 24, "notification_h": 72, "final_days": 30, "csirt": "CSIRT Italia"}

@router.put("/v1/incidents/profile")
def set_profile(p: dict, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("compliance:manage"); ctx.x("insert into tenant_settings values (%s,'incident_profile',%s) on conflict (tenant_id,key) do update set value=excluded.value", (ctx.tenant_id, J(p))); ctx.audit("incident.profile", "tenant", ctx.tenant_id, detail=p); return p

class IncIn(BaseModel):
    title: str; aware_at: str | None = None; release_ids: list[str] = []

def inc_view(ctx, i):
    pr = profile(ctx); a = i["aware_at"]; notes = i["notifications"] or []
    sent = {n["kind"]: n for n in notes}
    dl = {"early_warning": a + dt.timedelta(hours=pr["early_warning_h"]), "notification": a + dt.timedelta(hours=pr["notification_h"]), "final_report": a + dt.timedelta(days=pr["final_days"])}
    items = [{"kind": k, "due": v.isoformat(), "state": "submitted" if k in sent else ("overdue" if v < now() else "pending"), "receipt": sent.get(k, {}).get("receipt")} for k, v in dl.items()] if i["significant"] else []
    return {**jsonable({k: v for k, v in i.items() if k not in ("notifications",)}), "deadlines": items, "notifications": i["notifications"], "csirt": pr["csirt"]}

@router.post("/v1/incidents", status_code=201)
def open_incident(b: IncIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("incident:manage") if not ctx.can("compliance:manage") else None
    aw = dt.datetime.fromisoformat(b.aware_at) if b.aware_at else now()
    if aw.tzinfo is None: aw = aw.replace(tzinfo=dt.timezone.utc)
    i = ctx.one("insert into incidents(tenant_id,title,aware_at,release_ids,timeline) values (%s,%s,%s,%s,%s) returning *", (ctx.tenant_id, b.title, aw, J(b.release_ids), J([{"at": now().isoformat(), "event": "presa di conoscenza registrata", "by": ctx.actor}])))
    ctx.audit("incident.open", "incident", i["id"], detail={"aware_at": aw.isoformat()}); return inc_view(ctx, i)

class AssessIn(BaseModel):
    significant: bool; rationale: str
@router.post("/v1/incidents/{iid}/assess")
def assess(iid: str, b: AssessIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("incident:manage") if not ctx.can("compliance:manage") else None
    i = ctx.one("select * from incidents where id=%s and tenant_id=%s", (iid, ctx.tenant_id))
    if not i: ctx.not_found("incidente")
    tl = i["timeline"] + [{"at": now().isoformat(), "event": f"valutazione: {'significativo' if b.significant else 'non significativo'} — {b.rationale}", "by": ctx.actor}]
    ctx.x("update incidents set significant=%s, timeline=%s where id=%s", (b.significant, J(tl), iid)); ctx.audit("incident.assess", "incident", iid, detail=b.model_dump())
    return inc_view(ctx, ctx.one("select * from incidents where id=%s", (iid,)))

class NotifIn(BaseModel):
    kind: str; receipt: str | None = None; content: str = ""
@router.post("/v1/incidents/{iid}/notifications", status_code=201)
def notify(iid: str, b: NotifIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("incident:manage") if not ctx.can("compliance:manage") else None
    if b.kind not in ("early_warning", "notification", "update", "final_report"): raise HTTPException(422, "tipo di notifica non valido")
    i = ctx.one("select * from incidents where id=%s and tenant_id=%s", (iid, ctx.tenant_id))
    if not i: ctx.not_found("incidente")
    if not i["significant"]: raise HTTPException(409, "incidente non valutato come significativo")
    n = (i["notifications"] or []) + [{"kind": b.kind, "receipt": b.receipt, "submitted_at": now().isoformat(), "by": ctx.actor, "content": b.content}]
    ctx.x("update incidents set notifications=%s where id=%s", (J(n), iid)); ctx.audit("incident.notify", "incident", iid, detail={"kind": b.kind, "receipt": b.receipt}); return inc_view(ctx, ctx.one("select * from incidents where id=%s", (iid,)))

@router.get("/v1/incidents/{iid}")
def get_inc(iid: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("incident:manage") if not (ctx.can("compliance:manage") or ctx.can("audit:read")) else None
    i = ctx.one("select * from incidents where id=%s and tenant_id=%s", (iid, ctx.tenant_id))
    if not i: ctx.not_found("incidente")
    return inc_view(ctx, i)

@router.get("/v1/incidents/{iid}/report")
def report(iid: str, ctx: Ctx = Depends(ctx_dep)):
    """Exportable report: timeline, affected services/releases, deadlines, receipts."""
    ctx.require("incident:manage") if not (ctx.can("compliance:manage") or ctx.can("audit:read")) else None
    i = ctx.one("select * from incidents where id=%s and tenant_id=%s", (iid, ctx.tenant_id))
    if not i: ctx.not_found("incidente")
    rels = [jsonable(ctx.one("select r.id, r.version, p.slug service, p.owner from releases r join projects p on p.id=r.project_id where r.id=%s and r.tenant_id=%s", (rid, ctx.tenant_id))) for rid in i["release_ids"]]
    ctx.audit("incident.report_export", "incident", iid); return {"incident": inc_view(ctx, i), "affected_releases": rels, "generated_at": now().isoformat()}
