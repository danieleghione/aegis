"""Tamper-evident audit (AUD-01), evidence dossier (AUD-02), bidirectional traceability (section 8)."""
import datetime as dt, hashlib, io, json, os, pathlib, secrets, zipfile
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now, project_of, audit_hash_input
from .db import J
from .config import settings
from .iam import jsonable
from .security import sha256, canon
from . import attest

router = APIRouter(route_class=AegisRoute)

# ---------------------------------------------------------------- audit manifests
def make_manifest(ctx):
    last = ctx.one("select * from audit_manifests where tenant_id=%s order by id desc limit 1", (ctx.tenant_id,))
    frm = (last["to_id"] + 1) if last else 1
    row = ctx.one("select min(id) a, max(id) b, count(*) c from audit_events where tenant_id=%s and id>=%s", (ctx.tenant_id, frm))
    if not row["c"]: return None
    head = ctx.one("select hash from audit_events where id=%s", (row["b"],))["hash"]
    doc = {"tenant_id": str(ctx.tenant_id), "from_id": row["a"], "to_id": row["b"], "count": row["c"], "head_hash": head, "created_at": now().isoformat(), "previous_manifest_hash": last["head_hash"] if last else None}
    kid, sig = attest.sign_doc(ctx, doc)
    pub = ctx.one("select public_key from signing_keys where key_id=%s", (kid,))["public_key"]
    m = ctx.one("insert into audit_manifests(tenant_id,from_id,to_id,head_hash,signature,key_id) values (%s,%s,%s,%s,%s,%s) returning id", (ctx.tenant_id, doc["from_id"], doc["to_id"], head, sig, kid))
    # copy to a separate administrative domain (escrow). In production this path is a different host/WORM bucket.
    d = settings.escrow_dir / str(ctx.tenant_id); d.mkdir(parents=True, exist_ok=True)
    p = d / f"manifest-{m['id']}.json"; p.write_text(json.dumps({"manifest": doc, "signature": sig, "key_id": kid, "public_key": pub}, indent=2)); os.chmod(p, 0o440)
    ctx.x("update audit_manifests set escrow_path=%s where id=%s", (str(p), m["id"]))
    return {"id": m["id"], **doc}

@router.post("/v1/audit/manifests", status_code=201)
def post_manifest(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage") if not ctx.can("audit:read") else None
    m = make_manifest(ctx)
    if not m: raise HTTPException(409, "nessun nuovo evento da firmare")
    return m

@router.get("/v1/audit/events")
def events(object_type: str | None = None, object_id: str | None = None, action: str | None = None, limit: int = 200, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("audit:read")
    ctx.audit("audit.read", "audit", None, detail={"filters": {"object_type": object_type, "object_id": object_id, "action": action}})
    return jsonable(ctx.q("select id,ts,actor,action,object_type,object_id,scope,outcome,detail,correlation_id,hash from audit_events where tenant_id=%s and (%s::text is null or object_type=%s) and (%s::text is null or object_id=%s) and (%s::text is null or action like %s) order by id desc limit %s",
                          (ctx.tenant_id, object_type, object_type, object_id, object_id, action, (action or "") + "%", min(limit, 1000))))

@router.get("/v1/audit/export")
def export_audit(from_id: int = 1, to_id: int | None = None, ctx: Ctx = Depends(ctx_dep)):
    """Self-contained, offline-verifiable export: events (with chain hashes) + signed manifests + public keys."""
    ctx.require("audit:read")
    rows = ctx.q("select * from audit_events where tenant_id=%s and id>=%s and (%s::bigint is null or id<=%s) order by id", (ctx.tenant_id, from_id, to_id, to_id))
    prev = ctx.one("select hash from audit_events where tenant_id=%s and id<%s order by id desc limit 1", (ctx.tenant_id, from_id))
    evs = [{"id": r["id"], "tenant_id": str(r["tenant_id"]), "ts": r["ts"].astimezone(dt.timezone.utc).isoformat(), "actor": r["actor"], "action": r["action"], "object_type": r["object_type"], "object_id": r["object_id"], "scope": r["scope"],
            "outcome": r["outcome"], "detail": r["detail"], "correlation_id": r["correlation_id"], "prev_hash": r["prev_hash"], "hash": r["hash"]} for r in rows]
    ms = []
    for m in ctx.q("select * from audit_manifests where tenant_id=%s order by id", (ctx.tenant_id,)):
        p = pathlib.Path(m["escrow_path"]) if m["escrow_path"] else None
        if p and p.exists(): ms.append(json.loads(p.read_text()))
    ctx.audit("audit.export", "audit", None, detail={"from": from_id, "to": to_id, "events": len(evs)})
    return {"format": "aegis-audit-export/1", "tenant_id": str(ctx.tenant_id), "starts_after_hash": prev["hash"] if prev else "0" * 64, "events": evs, "manifests": ms}

def verify_chain(ctx):
    """Online integrity check (admin tooling); the offline verifier does the same without database access."""
    prev, bad = "0" * 64, []
    for r in ctx.q("select * from audit_events where tenant_id=%s order by id", (ctx.tenant_id,)):
        if r["prev_hash"] != prev or audit_hash_input(r, r["prev_hash"]) != r["hash"]: bad.append(r["id"])
        prev = r["hash"]
    return bad

@router.get("/v1/audit/verify")
def api_verify(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("audit:read"); bad = verify_chain(ctx); return {"ok": not bad, "corrupt_event_ids": bad}

# ---------------------------------------------------------------- traceability
def trace_digest(ctx, digest):
    out = {"digest": digest, "targets": [], "releases": [], "approvals": [], "changes": [], "builds": [], "checks": {}}
    rels = ctx.q("select r.* from releases r join release_items i on i.release_id=r.id where r.tenant_id=%s and i.digest=%s order by r.created_at desc", (ctx.tenant_id, digest))
    for r in rels:
        out["releases"].append({"id": str(r["id"]), "version": r["version"], "project_id": str(r["project_id"]), "commits": r["commits"], "created_by": str(r["created_by"])})
        if r["change_id"]:
            ch = ctx.one("select * from changes where id=%s", (r["change_id"],))
            mrs = ctx.q("select m.id, m.head_commit, m.base_commit, m.merged_commit, m.source_branch, m.title from merge_requests m where m.change_id=%s", (r["change_id"],))
            for m in mrs: m["reviews"] = jsonable(ctx.q("select reviewer_id, decision, head_commit, created_at from mr_reviews where mr_id=%s", (m["id"],)))
            out["changes"].append({"id": str(ch["id"]), "title": ch["title"], "reason": ch["reason"], "itsm": ch["itsm"], "merge_requests": jsonable(mrs)})
        for a in ctx.q("select a.*, p.env_id, p.state from approvals a join promotions p on p.id=a.promotion_id where a.release_id=%s order by a.created_at", (r["id"],)):
            out["approvals"].append({"approver": a["subject_name"], "approver_id": str(a["subject_id"]), "issuer": a["subject_issuer"], "decision": a["decision"], "valid": a["valid"], "env_id": str(a["env_id"]), "at": a["created_at"].isoformat(), "input_hash": a["input_hash"], "promotion_state": a["state"]})
    for b in ctx.q("select b.run_id, r.commit, r.repo_id, r.pipeline_def->'jobs' jobs, r.status, r.trigger from build_outputs b join runs r on r.id=b.run_id where b.tenant_id=%s and b.digest=%s", (ctx.tenant_id, digest)):
        out["builds"].append({"run_id": str(b["run_id"]), "commit": b["commit"], "repo_id": str(b["repo_id"]), "status": b["status"], "jobs": list(b["jobs"] or {})})
    out["checks"] = {"attestations": jsonable(ctx.q("select key_id, created_at, statement->'predicate'->'builder' builder from attestations where tenant_id=%s and subject_digest=%s", (ctx.tenant_id, digest))),
                     "policy_decisions": jsonable(ctx.q("select id, outcome, created_at, policy_versions from policy_decisions where tenant_id=%s and input->'digests' ? %s order by created_at", (ctx.tenant_id, digest))),
                     "findings": jsonable(ctx.q("select f.identifier, f.severity, f.status, f.component from findings f join occurrences o on o.finding_id=f.id where f.tenant_id=%s and o.digest=%s group by f.id", (ctx.tenant_id, digest)))}
    for e in ctx.q("select * from environments where tenant_id=%s", (ctx.tenant_id,)):
        o = ctx.one("select * from observations where env_id=%s order by observed_at desc limit 1", (e["id"],))
        if o and o["digests"] and digest in o["digests"]:
            ag = ctx.one("select last_contact from agents where env_id=%s order by last_contact desc nulls last limit 1", (e["id"],))
            out["targets"].append({"env": e["name"], "env_id": str(e["id"]), "health": o["health"], "observed_at": o["observed_at"].isoformat(), "last_contact": ag["last_contact"].isoformat() if ag and ag["last_contact"] else None, "revision": o["observed_revision"]})
    return out

@router.get("/v1/trace/digest/{digest}")
def api_trace_digest(digest: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("release:read"); ctx.audit("trace.digest", "artifact", digest); return trace_digest(ctx, digest)

@router.get("/v1/trace/component")
def trace_component(name: str, version: str, ctx: Ctx = Depends(ctx_dep)):
    """SBOM dependency version → releases and targets, owner, last contact; active vs historical vs stale observations."""
    ctx.require("release:read")
    digs = [r["subject_digest"] for r in ctx.q("select distinct subject_digest from sbom_components where tenant_id=%s and lower(name)=lower(%s) and version=%s", (ctx.tenant_id, name, version))]
    releases, targets = [], {"active": [], "historical": [], "stale": []}
    if not digs: return {"component": f"{name}@{version}", "releases": [], "targets": targets}
    for r in ctx.q("select distinct r.*, p.owner from releases r join release_items i on i.release_id=r.id join projects p on p.id=r.project_id where r.tenant_id=%s and i.digest=any(%s)", (ctx.tenant_id, digs)):
        releases.append({"release_id": str(r["id"]), "version": r["version"], "project_id": str(r["project_id"]), "owner": r["owner"]})
    for e in ctx.q("select e.*, p.owner from environments e join projects p on p.id=e.project_id where e.tenant_id=%s", (ctx.tenant_id,)):
        o = ctx.one("select * from observations where env_id=%s order by observed_at desc limit 1", (e["id"],))
        ag = ctx.one("select last_contact, interval_s from agents where env_id=%s order by last_contact desc nulls last limit 1", (e["id"],))
        item = {"env": e["name"], "project_id": str(e["project_id"]), "owner": e["owner"], "last_contact": ag["last_contact"].isoformat() if ag and ag["last_contact"] else None}
        if o and o["digests"] and set(o["digests"]) & set(digs):
            stale = (not ag) or (not ag["last_contact"]) or (now() - ag["last_contact"]).total_seconds() > e["agent_stale_after"]
            (targets["stale"] if stale else targets["active"]).append({**item, "digests": [d for d in o["digests"] if d in digs], "observed_at": o["observed_at"].isoformat()})
        else:
            hist = ctx.one("select d.* from deployments d join desired_states s on s.env_id=d.env_id and s.revision=d.desired_revision where d.env_id=%s and s.digests ?| %s limit 1", (e["id"], digs))
            if hist: targets["historical"].append({**item, "last_deployed": hist["started_at"].isoformat()})
    return {"component": f"{name}@{version}", "releases": releases, "targets": targets}

@router.get("/v1/trace/service/{pref}")
def trace_service(pref: str, ctx: Ctx = Depends(ctx_dep)):
    """Everything an auditor needs from the service identifier alone: running digests → trace."""
    p = project_of(ctx, pref); ctx.require("release:read", p["id"]); res = []
    for e in ctx.q("select * from environments where tenant_id=%s and project_id=%s", (ctx.tenant_id, p["id"])):
        o = ctx.one("select * from observations where env_id=%s order by observed_at desc limit 1", (e["id"],))
        for d in (o["digests"] if o and o["digests"] else []): res.append({"env": e["name"], **trace_digest(ctx, d)})
    return {"project": p["slug"], "running": res}

# ---------------------------------------------------------------- evidence dossier
REQUIRED = [("attestation", "REG-02", "attestazione di provenienza firmata"), ("sbom", "REG-02", "SBOM CycloneDX"), ("tests", "CI-03", "esiti dei test"), ("policy_decision", "POL-01", "decisione di policy"),
            ("approval", "IAM-01", "approvazione di produzione"), ("change", "SCM-02", "change / merge request con revisione"), ("scan", "SEC-01", "scansione di sicurezza"), ("observation", "CD-02", "osservazione del target")]

def build_dossier(ctx, rel):
    items = ctx.q("select * from release_items where release_id=%s", (rel["id"],)); digests = [i["digest"] for i in items]
    files, missing, unavailable = {}, [], []
    def put(path, obj):
        if isinstance(obj, bytes): files[path] = obj
        elif isinstance(obj, str): files[path] = obj.encode()
        else: files[path] = json.dumps(obj, indent=2, default=str, sort_keys=True).encode()
    put("release.json", {**rel, "items": items})
    atts = ctx.q("select * from attestations where tenant_id=%s and subject_digest=any(%s)", (ctx.tenant_id, digests)); put("provenance/attestations.json", atts)
    sb = ctx.q("select subject_digest, doc from sboms where tenant_id=%s and subject_digest=any(%s)", (ctx.tenant_id, digests))
    for s in sb: put(f"sbom/{s['subject_digest'].split(':')[1][:16]}.cdx.json", s["doc"])
    decs = ctx.q("select * from policy_decisions where tenant_id=%s and (subject_id=any(%s) or input->>'release'=%s)", (ctx.tenant_id, [str(p["id"]) for p in ctx.q("select id from promotions where release_id=%s", (rel["id"],))], str(rel["id"]))); put("policy/decisions.json", decs)
    appr = ctx.q("select * from approvals where release_id=%s order by created_at", (rel["id"],)); put("approvals.json", appr)
    runs = ctx.q("select id,commit,trust,status,trigger,created_at,finished_at from runs where tenant_id=%s and id in (select run_id from build_outputs where tenant_id=%s and digest=any(%s))", (ctx.tenant_id, ctx.tenant_id, digests)); put("builds/runs.json", runs)
    tests = ctx.q("select run_id, junit from test_results where run_id=any(%s) and junit is not null", ([r["id"] for r in runs],)); put("builds/tests.json", tests)
    qual = ctx.q("select * from quality_results where run_id=any(%s)", ([r["id"] for r in runs],)); put("quality/results.json", qual)
    scans = ctx.q("select * from scans where tenant_id=%s and digest=any(%s)", (ctx.tenant_id, digests)); put("security/scans.json", scans)
    find = ctx.q("select f.*, o.digest from findings f join occurrences o on o.finding_id=f.id where f.tenant_id=%s and o.digest=any(%s)", (ctx.tenant_id, digests)); put("security/findings.json", find)
    waivers = ctx.q("select * from waivers where tenant_id=%s and (object_id=%s or object_id in (select f.id::text from findings f join occurrences o on o.finding_id=f.id where o.digest=any(%s)))", (ctx.tenant_id, str(rel["id"]), digests)); put("policy/waivers.json", waivers)
    chg = None
    if rel["change_id"]:
        chg = trace_digest(ctx, digests[0])["changes"]; put("change/change.json", chg)
    deps = ctx.q("select d.*, e.name env_name from deployments d join environments e on e.id=d.env_id where d.release_id=%s", (rel["id"],)); put("deploy/deployments.json", deps)
    obs = []
    for d in deps:
        for o in ctx.q("select * from observations where env_id=%s and observed_at>=%s order by observed_at limit 20", (d["env_id"], d["started_at"])): obs.append({**o, "env": d["env_name"]})
    put("deploy/observations.json", obs)
    itsm = ctx.q("select * from itsm_links where tenant_id=%s and release_id=%s", (ctx.tenant_id, rel["id"])); put("itsm/links.json", itsm)
    for l in itsm:
        if l["decision"] is None: unavailable.append({"source": f"ITSM {l['system']} {l['external_key']}", "reason": "decisione non ricevuta"})
    emerg = ctx.q("select * from emergency_access where tenant_id=%s and created_at>=%s", (ctx.tenant_id, rel["created_at"])); put("governance/emergency_access.json", emerg)
    prom = ctx.q("select * from promotions where release_id=%s", (rel["id"],)); put("deploy/promotions.json", prom)
    ae = ctx.q("select id,ts,actor,action,object_type,object_id,outcome,detail,hash from audit_events where tenant_id=%s and (object_id=any(%s) or object_id=%s) order by id", (ctx.tenant_id, [str(x["id"]) for x in prom] + digests, str(rel["id"]))); put("audit/events.json", ae)
    # missing proofs: by name and requirement
    have = {"attestation": bool(atts), "sbom": bool(sb), "tests": bool(tests), "policy_decision": bool(decs), "approval": any(a["decision"] == "approve" for a in appr), "change": bool(chg), "scan": bool(scans), "observation": bool(obs)}
    for k, req, desc in REQUIRED:
        if not have[k]: missing.append({"evidence": k, "requirement": req, "description": desc})
    tl = [(rel["created_at"], f"Release {rel['version']} creata")] + [(p["created_at"], f"Promozione {p['id']} → {p['state']}") for p in prom] \
         + [(a["created_at"], f"{a['decision']} di {a['subject_name']} (hash {a['input_hash'][:12]})") for a in appr] + [(d["started_at"], f"Deployment su {d['env_name']} rev {d['desired_revision']}: {d['state']}") for d in deps]
    put("timeline.md", "# Timeline di rilascio\n\n" + "\n".join(f"- {t.isoformat()} — {txt}" for t, txt in sorted(tl, key=lambda x: x[0])) + "\n")
    status = "complete" if not missing and not unavailable else "incomplete"
    manifest = {"format": "aegis-dossier/1", "release_id": str(rel["id"]), "version": rel["version"], "tenant_id": str(ctx.tenant_id), "generated_at": now().isoformat(), "status": status, "missing_evidence": missing, "external_unavailable": unavailable,
                "digests": digests, "files": {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}}
    kid, sig = attest.sign_doc(ctx, manifest); pub = ctx.one("select public_key from signing_keys where key_id=%s", (kid,))["public_key"]
    files["manifest.json"] = json.dumps({"manifest": manifest, "signature": sig, "key_id": kid, "public_key": pub}, indent=2).encode()
    return files, manifest

@router.post("/v1/releases/{rid}/evidence", status_code=201)
def create_dossier(rid: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("evidence:read")
    rel = ctx.one("select * from releases where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not rel: ctx.not_found("release")
    ctx.require("evidence:read", rel["project_id"])
    files, manifest = build_dossier(ctx, rel)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in files.items(): z.writestr(k, v)
    data = buf.getvalue(); d = settings.evidence_dir / str(ctx.tenant_id); d.mkdir(parents=True, exist_ok=True)
    name = f"{rel['version']}-{now().strftime('%Y%m%dT%H%M%S%f')}.zip"; (d / name).write_bytes(data)
    days = (ctx.one("select days from retention_rules where tenant_id=%s and class='evidence'", (ctx.tenant_id,)) or {"days": 3650})["days"]
    e = ctx.one("insert into evidence(tenant_id,release_id,kind,hash,issuer,scope,retention_until,blob_ptr) values (%s,%s,'dossier',%s,'aegis',%s,%s,%s) returning id",
                (ctx.tenant_id, rid, hashlib.sha256(data).hexdigest(), str(rel["project_id"]), now() + dt.timedelta(days=days), str(d / name)))
    ctx.audit("evidence.create", "release", rid, detail={"status": manifest["status"], "missing": [m["evidence"] for m in manifest["missing_evidence"]], "hash": hashlib.sha256(data).hexdigest()}, scope=str(rel["project_id"]))
    return {"evidence_id": str(e["id"]), "status": manifest["status"], "missing_evidence": manifest["missing_evidence"], "external_unavailable": manifest["external_unavailable"], "hash": hashlib.sha256(data).hexdigest()}

_DL = {}
@router.get("/v1/releases/{rid}/evidence")
def get_dossier(rid: str, ctx: Ctx = Depends(ctx_dep)):
    rel = ctx.one("select * from releases where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not rel: ctx.not_found("release")
    ctx.require("evidence:read", rel["project_id"])
    e = ctx.one("select * from evidence where release_id=%s and kind='dossier' order by created_at desc limit 1", (rid,))
    if not e: return {"status": "not_prepared"}
    z = zipfile.ZipFile(e["blob_ptr"]); m = json.loads(z.read("manifest.json"))["manifest"]
    tok = secrets.token_urlsafe(24); _DL[tok] = (str(ctx.tenant_id), e["blob_ptr"], now() + dt.timedelta(minutes=10))
    ctx.audit("evidence.access", "release", rid, detail={"evidence": str(e["id"]), "requester": ctx.actor, "scope": str(rel["project_id"])}, scope=str(rel["project_id"]))
    return {"status": m["status"], "manifest": m, "evidence_id": str(e["id"]), "download": f"/v1/evidence/download/{tok}", "expires_in": 600}

@router.get("/v1/evidence/download/{tok}")
def download(tok: str, ctx: Ctx = Depends(ctx_dep)):
    t = _DL.get(tok)
    if not t or t[0] != str(ctx.tenant_id) or t[2] < now(): raise HTTPException(404, "link scaduto o non valido")
    ctx.require("evidence:read"); ctx.audit("evidence.download", "evidence", t[1])
    return Response(pathlib.Path(t[1]).read_bytes(), media_type="application/zip")
