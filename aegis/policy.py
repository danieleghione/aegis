"""Versioned policy engine, waivers (POL-01/02)."""
import datetime as dt
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now, project_of
from .db import J
from .iam import jsonable
from . import attest, sec, qa

router = APIRouter(route_class=AegisRoute)
RESOLVER = {"tests_passed": "developer", "min_coverage_new_code": "developer", "max_open_findings": "security", "feed_max_age_hours": "security", "sbom_present": "release_manager",
            "provenance_verified": "release_manager", "distinct_approver": "release_manager", "itsm_approval": "operations", "no_expired_waivers": "security", "image_non_root": "developer", "required_scans": "security"}
# direction in which a value gets STRICTER
STRICTER = {"min_coverage_new_code": "higher", "max_open_findings": "lower", "feed_max_age_hours": "lower"}

DEFAULT_PROD = {"rules": [
    {"id": "tests", "type": "tests_passed", "mandatory": True},
    {"id": "coverage", "type": "min_coverage_new_code", "value": 80, "mandatory": True},
    {"id": "critical-findings", "type": "max_open_findings", "severity": "critical", "value": 0, "mandatory": True},
    {"id": "feed-fresh", "type": "feed_max_age_hours", "value": 24, "mandatory": True},
    {"id": "sbom", "type": "sbom_present", "mandatory": True},
    {"id": "provenance", "type": "provenance_verified", "mandatory": True},
    {"id": "approver", "type": "distinct_approver", "mandatory": True}]}

def active_policy(ctx, name, project_id=None):
    q = "select * from policies where tenant_id=%s and name=%s and status='active' and effective_from<=now() and (scope='org' or project_id=%s) order by version desc limit 1"
    return ctx.one(q, (ctx.tenant_id, name, project_id))

def merged_rules(ctx, name, project_id):
    org = ctx.one("select * from policies where tenant_id=%s and name=%s and scope='org' and status='active' and effective_from<=now() order by version desc limit 1", (ctx.tenant_id, name))
    if not org: return None, []
    rules = {r["id"]: dict(r) for r in org["rules"]["rules"]}; vers = [{"name": name, "scope": "org", "version": org["version"]}]
    for p in ctx.q("select * from policies where tenant_id=%s and name=%s and scope='project' and project_id=%s and status='active' and effective_from<=now() order by precedence, version", (ctx.tenant_id, name, project_id)):
        vers.append({"name": name, "scope": "project", "version": p["version"]})
        for r in p["rules"]["rules"]:
            rules[r["id"]] = {**rules.get(r["id"], {}), **r} if r["id"] in rules else dict(r)
    return rules, vers

def check_tightening(org_rules, proj_rules):
    errs = []
    for r in proj_rules:
        o = org_rules.get(r["id"])
        if not o: continue
        if o.get("type") != r.get("type") and r.get("type"): errs.append(f"{r['id']}: il tipo non può cambiare"); continue
        if o.get("mandatory") and "enabled" in r and not r["enabled"]: errs.append(f"{r['id']}: regola obbligatoria non disattivabile")
        d = STRICTER.get(o["type"])
        if d and "value" in r:
            if (d == "higher" and r["value"] < o["value"]) or (d == "lower" and r["value"] > o["value"]):
                errs.append(f"{r['id']}: il valore {r['value']} allenta il minimo aziendale ({o['value']})")
    return errs

class PolicyIn(BaseModel):
    name: str; scope: str = "org"; project_id: str | None = None; rules: dict; owner: str | None = None; effective_from: str | None = None; precedence: int = 0

@router.post("/v1/policies", status_code=201)
def create_policy(b: PolicyIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("policy:manage", b.project_id)
    if b.scope == "project":
        if not b.project_id: raise HTTPException(422, "project_id richiesto")
        org = ctx.one("select * from policies where tenant_id=%s and name=%s and scope='org' and status='active' order by version desc limit 1", (ctx.tenant_id, b.name))
        if org:
            errs = check_tightening({r["id"]: r for r in org["rules"]["rules"]}, b.rules.get("rules", []))
            if errs: raise HTTPException(422, {"message": "il profilo di progetto può solo irrigidire il minimo aziendale", "errors": errs})
    v = ctx.one("select coalesce(max(version),0)+1 v from policies where tenant_id=%s and name=%s and scope=%s and coalesce(project_id::text,'')=coalesce(%s::text,'')", (ctx.tenant_id, b.name, b.scope, b.project_id))["v"]
    eff = dt.datetime.fromisoformat(b.effective_from) if b.effective_from else now()
    r = ctx.one("insert into policies(tenant_id,name,scope,project_id,version,rules,owner,authored_by,status,effective_from,precedence) values (%s,%s,%s,%s,%s,%s,%s,%s,'pending_review',%s,%s) returning *",
                (ctx.tenant_id, b.name, b.scope, b.project_id, v, J(b.rules), b.owner, ctx.uid, eff, b.precedence))
    ctx.audit("policy.propose", "policy", r["id"], detail={"name": b.name, "version": v}); return jsonable(r)

@router.post("/v1/policies/{pid}/review")
def review_policy(pid: str, ctx: Ctx = Depends(ctx_dep)):
    p = ctx.one("select * from policies where id=%s and tenant_id=%s", (pid, ctx.tenant_id))
    if not p: ctx.not_found("policy")
    ctx.require("policy:manage", p["project_id"])
    if p["authored_by"] == ctx.uid: raise HTTPException(403, "la revisione deve essere indipendente dall'autore")
    ctx.x("update policies set status='active', reviewed_by=%s where id=%s", (ctx.uid, pid))
    ctx.x("update policies set status='superseded' where tenant_id=%s and name=%s and scope=%s and coalesce(project_id::text,'')=coalesce(%s::text,'') and version<%s and status='active'", (ctx.tenant_id, p["name"], p["scope"], p["project_id"], p["version"]))
    ctx.audit("policy.activate", "policy", pid, detail={"name": p["name"], "version": p["version"]}); return {"ok": True}

@router.get("/v1/policies")
def list_policies(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("policy:manage") if not ctx.can("release:read") else None
    return jsonable(ctx.q("select * from policies where tenant_id=%s order by name, scope, version desc", (ctx.tenant_id,)))

class WaiverIn(BaseModel):
    rule: str; object_type: str = "finding"; object_id: str; target_env: str; owner: str; reason: str; compensating: str = ""; expires_at: str

@router.post("/v1/waivers", status_code=201)
def create_waiver(b: WaiverIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("waiver:manage")
    exp = dt.datetime.fromisoformat(b.expires_at)
    if exp.tzinfo is None: exp = exp.replace(tzinfo=dt.timezone.utc)
    if exp <= now(): raise HTTPException(422, "la scadenza deve essere futura")
    wc = sec.waiver_cfg(ctx)
    if exp > now() + dt.timedelta(days=int(wc["max_days"])): raise HTTPException(422, f"durata massima della deroga: {wc['max_days']} giorni")
    if wc.get("require_compensating", True) and not (b.compensating or "").strip(): raise HTTPException(422, "serve la misura compensativa")
    r = ctx.one("insert into waivers(tenant_id,rule,object_type,object_id,target_env,owner,reason,compensating,expires_at,created_by) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *",
                (ctx.tenant_id, b.rule, b.object_type, b.object_id, b.target_env, b.owner, b.reason, b.compensating, exp, ctx.uid))
    ctx.audit("waiver.create", "waiver", r["id"], detail=b.model_dump()); return jsonable(r)

@router.get("/v1/waivers")
def list_waivers(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("finding:read"); return jsonable(ctx.q("select *, expires_at>now() as valid from waivers where tenant_id=%s order by created_at desc", (ctx.tenant_id,)))

# ---------------- evaluation
def release_info(ctx, release):
    items = ctx.q("select * from release_items where release_id=%s", (release["id"],))
    return items

def evaluate(ctx, release, env, requester_id=None, approver_id=None, rules_override=None):
    """Returns {outcome: allow|deny|pending, reasons:[...], input:{...}, versions:[...]}. 'pending' when the policy engine can't decide (no policy / error)."""
    pid = release["project_id"]; name = env["policy_name"] or env["kind"]
    try:
        rules, vers = merged_rules(ctx, name, pid)
    except Exception as e:
        return {"outcome": "pending", "reasons": [{"rule": "policy-engine", "status": "indeterminate", "detail": f"motore di policy non disponibile: {e}", "resolver": "admin"}], "input": {}, "versions": []}
    if rules is None:
        if env["kind"] == "prod": return {"outcome": "pending", "reasons": [{"rule": "policy-engine", "status": "indeterminate", "detail": f"nessuna policy attiva '{name}': promozione protetta in attesa", "resolver": "security"}], "input": {}, "versions": []}
        return {"outcome": "allow", "reasons": [], "input": {}, "versions": []}
    items = release_info(ctx, release); digests = [i["digest"] for i in items]
    reasons, inp = [], {"release": str(release["id"]), "env": env["name"], "digests": digests}
    for rid, r in rules.items():
        if r.get("enabled") is False: continue
        t = r["type"]; st, detail, proof = "pass", "", {}
        if t == "tests_passed":
            run_ids = {i for i in [release["run_id"]] if i} | {x["run_id"] for x in ctx.q("select distinct b.run_id from build_outputs b where b.tenant_id=%s and b.digest=any(%s)", (ctx.tenant_id, digests))}
            bad = []
            for rid_ in run_ids:
                run = ctx.one("select status from runs where id=%s", (rid_,))
                if not run or run["status"] != "succeeded": bad.append(str(rid_))
            if not run_ids or bad: st, detail = "fail", f"run non riuscito o assente: {bad or 'nessun run'}"
            proof = {"runs": [str(x) for x in run_ids]}
        elif t == "min_coverage_new_code":
            res = []
            for rid_ in {release["run_id"]} - {None}:
                q = qa.latest_gate(ctx, rid_)
                if not q: st, detail = "indeterminate", "valutazione qualità assente"
                else:
                    cc = q["coverage"]; res.append(cc)
                    if cc["state"] == "indeterminate": st, detail = "indeterminate", cc["reason"]
                    elif cc["percent"] is None: st = "pass" if cc["state"] == "pass" else "fail"; detail = cc["reason"]
                    elif cc["percent"] < r["value"]: st, detail = "fail", f"copertura sul nuovo codice {cc['percent']}% < {r['value']}%"
            if not release["run_id"]: st, detail = "indeterminate", "release senza run"
            proof = {"coverage": res}
        elif t == "max_open_findings":
            f = sec.open_blocking(ctx, digests, pid, severities=_sev_ge(r.get("severity", "critical")), env_name=env["name"], kinds=r.get("kinds") or None, run_ids=_release_runs(ctx, release, digests))
            what = f"{r.get('severity','critical')}" + (f" di tipo {'/'.join(r['kinds'])}" if r.get("kinds") else "")
            if len(f) > r.get("value", 0): st, detail = "fail", f"{len(f)} finding {what} aperti senza deroga valida: {[x['identifier'] for x in f][:5]}"
            proof = {"findings": [str(x["id"]) for x in f]}
        elif t == "feed_max_age_hours":
            fi = sec.feed_info(ctx)
            if not fi["updated_at"]: st, detail = "fail", "feed vulnerabilità mai aggiornato"
            else:
                age = (now() - fi["updated_at"]).total_seconds() / 3600
                if age > r["value"]: st, detail = "fail", f"feed vulnerabilità vecchio di {age:.1f}h (max {r['value']}h)"
                proof = {"feed_version": fi["version"], "feed_updated_at": fi["updated_at"].isoformat(), "age_h": round(age, 2)}
        elif t == "sbom_present":
            miss = [d for d in digests if not ctx.one("select 1 from sboms where tenant_id=%s and subject_digest=%s", (ctx.tenant_id, d))]
            if miss: st, detail = "fail", f"SBOM assente per {miss}"
        elif t == "provenance_verified":
            fails = []
            for d in digests: fails += [{"digest": d, **x} for x in attest.verify_digest(ctx, d, pid)]
            if fails: st, detail = "fail", "; ".join(f"{x['check']}: {x['reason']}" for x in fails); proof = {"failures": fails}
        elif t == "image_non_root":
            from .artifacts import _image_info
            bad = []
            for d in digests:
                us = (((_image_info(ctx, d) or {}).get("config")) or {}).get("user")
                if not us or str(us).split(":")[0] in ("", "0", "root"): bad.append(d[:19])
            if bad: st, detail = "fail", f"l'immagine gira come root (o senza utente dichiarato): {bad}"
        elif t == "required_scans":
            need = r.get("tools") or [sec.ENGINE]; miss = []
            for d in digests:
                for tool in need:
                    if not ctx.one("select 1 from scans where tenant_id=%s and digest=%s and engine=%s", (ctx.tenant_id, d, tool)): miss.append(f"{tool}: {d[:19]}")
            if miss: st, detail = "fail", f"scansione mancante: {miss[:4]}"
            proof = {"required": need}
        elif t == "distinct_approver": st, detail = "pass", "verificato al momento dell'approvazione"
        elif t == "itsm_approval": st, detail = "pass", "verificato dal gate ITSM"
        if st in ("fail", "indeterminate") and t != "distinct_approver":
            w = waiver_for(ctx, rid, release, env, r)
            if w: st, detail = "waived", f"deroga {w['id']} valida fino a {w['expires_at'].isoformat()}"
        reasons.append({"rule": rid, "type": t, "status": st, "detail": detail, "proof": proof, "resolver": RESOLVER.get(t, "admin"), "mandatory": bool(r.get("mandatory"))})
    outcome = "allow"
    if any(x["status"] in ("fail",) for x in reasons): outcome = "deny"
    elif any(x["status"] == "indeterminate" for x in reasons): outcome = "deny"   # indeterminate blocks (QA-01)
    return {"outcome": outcome, "reasons": reasons, "input": inp, "versions": vers}

def _release_runs(ctx, release, digests):
    """I run che hanno costruito il rilascio e gli altri run sullo STESSO commit dello stesso repository: i rapporti di sicurezza consegnati da lì valgono per il rilascio."""
    ids = {release["run_id"]} - {None}
    ids |= {x["run_id"] for x in ctx.q("select distinct run_id from build_outputs where tenant_id=%s and digest = any(%s)", (ctx.tenant_id, list(digests)))}
    for rid in list(ids):
        for x in ctx.q("select o.id from runs r join runs o on o.repo_id=r.repo_id and o.commit=r.commit and o.tenant_id=r.tenant_id where r.id=%s", (rid,)): ids.add(x["id"])
    return ids

def _sev_ge(s):
    order = ["low", "medium", "high", "critical"]; return tuple(order[order.index(s):])

def waiver_for(ctx, rule_id, release, env, rule):
    """Waiver valid only for the exact target env; waivers reference findings, so a rule is waived only when ALL blockers are waived (open_blocking already excludes waived findings)."""
    if rule["type"] == "max_open_findings": return None  # handled inside open_blocking per finding
    return ctx.one("select * from waivers where tenant_id=%s and rule=%s and object_type='release' and object_id=%s and target_env=%s and expires_at>now()", (ctx.tenant_id, rule_id, str(release["id"]), env["name"]))

def record_decision(ctx, subject_type, subject_id, dec):
    r = ctx.one("insert into policy_decisions(tenant_id,subject_type,subject_id,policy_versions,input,outcome,reasons) values (%s,%s,%s,%s,%s,%s,%s) returning id",
                (ctx.tenant_id, subject_type, str(subject_id), J(dec["versions"]), J({**dec["input"], "feed": _feed_snapshot(ctx)}), dec["outcome"], J(dec["reasons"])))
    return r["id"]

def _feed_snapshot(ctx):
    fi = sec.feed_info(ctx); return {"version": fi["version"], "updated_at": fi["updated_at"].isoformat() if fi["updated_at"] else None}

@router.get("/v1/policy-decisions")
def decisions(subject_id: str | None = None, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("release:read")
    return jsonable(ctx.q("select * from policy_decisions where tenant_id=%s and (%s::text is null or subject_id=%s) order by created_at desc limit 200", (ctx.tenant_id, subject_id, subject_id)))
