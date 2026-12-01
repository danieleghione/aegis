"""Delivery: environments, releases, promotions, approvals, desired state, agent protocol, drift, rollback (CD-01..04)."""
import base64, datetime as dt, json, os, subprocess, tempfile, uuid
from fastapi import APIRouter, Depends, HTTPException, Header
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, project_of, now
from .db import J
from .iam import jsonable, mk_token, create_user
from .security import sha256, canon, check_totp
from . import attest, policy
from .scm import git, resolve

router = APIRouter(route_class=AegisRoute)
TERMINAL = ("verified", "rejected", "expired", "failed", "cancelled", "to_reconcile")

# ---------------------------------------------------------------- environments
class EnvIn(BaseModel):
    name: str; kind: str = "dev"; namespace: str | None = None; owner: str | None = None; config_repo_id: str | None = None; config_path: str = "."
    drift_mode: str = "observe"; itsm_required: bool = False; policy_name: str | None = None; rollout_timeout_s: int = 600; agent_stale_after: int = 180; driver: str = "agent"

@router.post("/v1/projects/{pref}/environments", status_code=201)
def create_env(pref: str, b: EnvIn, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref)
    if not (ctx.can("env:manage", p["id"]) or ctx.can("env:create", p["id"])): ctx.require("env:manage", p["id"])
    if b.kind not in ("dev", "test", "prod"): raise HTTPException(422, "kind: dev|test|prod")
    if b.drift_mode not in ("observe", "manual", "auto"): raise HTTPException(422, "drift_mode: observe|manual|auto")
    if b.driver not in ("agent", "builtin-sim", "kubernetes"): raise HTTPException(422, "driver: kubernetes (cluster reale, la piattaforma usa il kubeconfig cifrato nel vault) | agent (agente esterno nel cluster) | builtin-sim (cluster simulato, per prove e formazione)")
    e = ctx.one("""insert into environments(tenant_id,project_id,name,kind,namespace,owner,config_repo_id,config_path,drift_mode,itsm_required,policy_name,rollout_timeout_s,agent_stale_after,driver)
        values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *""", (ctx.tenant_id, p["id"], b.name, b.kind, b.namespace or f"{p['slug']}-{b.name}", b.owner, b.config_repo_id, b.config_path, b.drift_mode, b.itsm_required, b.policy_name, b.rollout_timeout_s, b.agent_stale_after, b.driver))
    ctx.audit("env.create", "environment", e["id"], scope=str(p["id"])); return jsonable(e)

def env_by(ctx, ref, perm=None, project=None):
    try: e = ctx.one("select * from environments where tenant_id=%s and id=%s", (ctx.tenant_id, ref))
    except Exception: e = None
    if not e: ctx.not_found("ambiente")
    if perm: ctx.require(perm, e["project_id"])
    return e

def _endpoints(o):
    """Where the deployed service can be reached: LoadBalancer address from the cluster (MetalLB…), or a note when it is still pending / NodePort only."""
    out = []
    for s in ((o or {}).get("detail") or {}).get("services", []):
        port = (s.get("ports") or [{}])[0].get("port")
        if s["type"] == "LoadBalancer":
            if s.get("external"): out += [{"service": s["name"], "type": "LoadBalancer", "address": a, "url": f"http://{a}:{port}/" if port else None, "status": "assegnato"} for a in s["external"]]
            else: out.append({"service": s["name"], "type": "LoadBalancer", "address": None, "url": None, "status": "in attesa che il cluster (es. MetalLB) assegni l'indirizzo"})
        elif s["type"] == "NodePort": out.append({"service": s["name"], "type": "NodePort", "address": None, "url": None, "status": f"porta {(s.get('ports') or [{}])[0].get('node_port')} su ogni nodo"})
        else: out.append({"service": s["name"], "type": "ClusterIP", "address": s.get("cluster_ip"), "url": None, "status": "solo interno al cluster"})
    return out

def env_status(ctx, e):
    o = ctx.one("select * from observations where tenant_id=%s and env_id=%s order by observed_at desc limit 1", (ctx.tenant_id, e["id"]))
    ag = ctx.one("select * from agents where tenant_id=%s and env_id=%s order by last_contact desc nulls last limit 1", (ctx.tenant_id, e["id"]))
    lc = ag["last_contact"] if ag else None
    stale = (not lc) or (now() - lc).total_seconds() > e["agent_stale_after"]
    ds = ctx.one("select * from desired_states where env_id=%s and revision=%s", (e["id"], e["desired_revision"]))
    return {"id": str(e["id"]), "name": e["name"], "kind": e["kind"], "driver": e["driver"], "rollout_timeout_s": e["rollout_timeout_s"], "namespace": e["namespace"], "owner": e["owner"], "drift_mode": e["drift_mode"], "desired_revision": e["desired_revision"],
            "desired_digests": ds["digests"] if ds else [], "observed_revision": o["observed_revision"] if o else None, "observed_digests": o["digests"] if o else [], "sync": o["sync"] if o else "Unknown",
            "health": ("Unknown" if stale else (o["health"] if o else "Unknown")), "last_health_reported": o["health"] if o else None, "endpoints": _endpoints(o), "problems": sorted({x for w in ((o["detail"] or {}).get("workloads") or []) for x in w.get("problems", [])}) if o else [], "observed_at": o["observed_at"].isoformat() if o else None,
            "last_contact": lc.isoformat() if lc else None, "agent_stale": stale, "observation_age_s": int((now() - o["observed_at"]).total_seconds()) if o else None}

@router.get("/v1/projects/{pref}/environments")
def list_envs(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("env:read", p["id"])
    return [env_status(ctx, e) for e in ctx.q("select * from environments where tenant_id=%s and project_id=%s order by kind, name", (ctx.tenant_id, p["id"]))]

@router.get("/v1/environments/{eid}")
def get_env(eid: str, ctx: Ctx = Depends(ctx_dep)):
    e = env_by(ctx, eid, "env:read"); return env_status(ctx, e)

class AgentIn(BaseModel):
    name: str; interval_s: int = 30
@router.post("/v1/environments/{eid}/agents", status_code=201)
def register_agent(eid: str, b: AgentIn, ctx: Ctx = Depends(ctx_dep)):
    e = env_by(ctx, eid, "agent:manage")
    u, _ = create_user(ctx, f"agent-{b.name}", kind="machine", mfa=False)
    ctx.x("insert into role_bindings(tenant_id,user_id,role,project_id) values (%s,%s,'agent',%s)", (ctx.tenant_id, u["id"], e["project_id"]))
    a = ctx.one("insert into agents(tenant_id,name,env_id,user_id,interval_s) values (%s,%s,%s,%s,%s) returning id", (ctx.tenant_id, b.name, eid, u["id"], b.interval_s))
    tok = mk_token(ctx, u["id"], "agent", ttl=86400 * 365, env_id=eid, project_id=e["project_id"], scopes=["agent:sync", "project:read", "env:read"])
    ctx.audit("agent.register", "agent", a["id"], detail={"env": e["name"]}, scope=str(e["project_id"])); return {"agent_id": str(a["id"]), "token": tok}

# ---------------------------------------------------------------- releases
class ItemIn(BaseModel):
    digest: str; role: str = "service"; run_id: str | None = None
class ReleaseIn(BaseModel):
    version: str; run_id: str; items: list[ItemIn] = []; change_id: str | None = None

@router.post("/v1/projects/{pref}/releases", status_code=201)
def create_release(pref: str, b: ReleaseIn, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("release:create", p["id"])
    run = ctx.one("select * from runs where id=%s and tenant_id=%s and project_id=%s", (b.run_id, ctx.tenant_id, p["id"]))
    if not run: ctx.not_found("run")
    if run["trust"] != "trusted": raise HTTPException(422, "le release derivano solo da run su codice integrato")
    items = [i.model_dump() for i in b.items] or [{"digest": o["digest"], "role": o["kind"] or "service", "run_id": None} for o in ctx.q("select * from build_outputs where tenant_id=%s and run_id=%s", (ctx.tenant_id, b.run_id))]
    if not items: raise HTTPException(422, "nessun artefatto pubblicato dal run")
    if ctx.one("select 1 from releases where tenant_id=%s and project_id=%s and version=%s", (ctx.tenant_id, p["id"], b.version)): raise HTTPException(409, f"la versione {b.version} esiste già in questo progetto: le release sono immutabili, usa un nuovo numero di versione")
    commits, rows = {}, []
    for it in items:
        rid = it.get("run_id") or b.run_id
        bo = ctx.one("select b.*, r.repo_id, r.commit, r.trust from build_outputs b join runs r on r.id=b.run_id where b.tenant_id=%s and b.run_id=%s and b.digest=%s", (ctx.tenant_id, rid, it["digest"]))
        if not bo or bo["trust"] != "trusted": raise HTTPException(422, f"digest {it['digest']} non pubblicato da un run fidato")
        commits[str(bo["repo_id"])] = bo["commit"]; rows.append((it, bo))
    cid = b.change_id
    if not cid:
        mr = ctx.one("select change_id from merge_requests where tenant_id=%s and merged_commit=%s", (ctx.tenant_id, run["commit"]))
        cid = mr["change_id"] if mr else None
    rel = ctx.one("insert into releases(tenant_id,project_id,version,change_id,run_id,commits,created_by) values (%s,%s,%s,%s,%s,%s,%s) returning *", (ctx.tenant_id, p["id"], b.version, cid, b.run_id, J(commits), ctx.uid))
    for it, bo in rows: ctx.x("insert into release_items values (%s,%s,%s,%s,%s,%s)", (rel["id"], ctx.tenant_id, it["digest"], it["role"], bo["repo_id"], bo["repo"]))
    ctx.audit("release.create", "release", rel["id"], detail={"version": b.version, "digests": [i["digest"] for i, _ in rows]}, scope=str(p["id"]))
    ctx.emit("release.created", rel["id"], {"version": b.version}, project_id=p["id"]); return jsonable(rel)

def release_by(ctx, rid, perm="release:read"):
    try: r = ctx.one("select * from releases where tenant_id=%s and id=%s", (ctx.tenant_id, rid))
    except Exception: r = None
    if not r: ctx.not_found("release")
    ctx.require(perm, r["project_id"]); return r

@router.get("/v1/releases/{rid}")
def get_release(rid: str, ctx: Ctx = Depends(ctx_dep)):
    r = release_by(ctx, rid); items = ctx.q("select digest,role,repo_id,oci_repo from release_items where release_id=%s", (rid,))
    return {**jsonable(r), "items": jsonable(items)}

@router.get("/v1/projects/{pref}/releases")
def list_releases(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("release:read", p["id"])
    return jsonable(ctx.q("select * from releases where tenant_id=%s and project_id=%s order by created_at desc", (ctx.tenant_id, p["id"])))

class MigIn(BaseModel):
    classification: str; procedure_ref: str | None = None
@router.post("/v1/releases/{rid}/migration")
def classify_migration(rid: str, b: MigIn, ctx: Ctx = Depends(ctx_dep)):
    r = release_by(ctx, rid, "release:create")
    if b.classification not in ("none", "reversible", "irreversible"): raise HTTPException(422, "classificazione non valida")
    ctx.x("delete from migrations_class where release_id=%s", (rid,))
    ctx.x("insert into migrations_class(tenant_id,release_id,classification,procedure_ref) values (%s,%s,%s,%s)", (ctx.tenant_id, rid, b.classification, b.procedure_ref))
    ctx.audit("release.migration_class", "release", rid, detail=b.model_dump()); return {"ok": True}

# ---------------------------------------------------------------- git (config repo) commit
def git_write_file(repo_path, branch, filepath, content, message):
    ref = f"refs/heads/{branch}"
    env = {**os.environ, "GIT_INDEX_FILE": tempfile.mktemp(prefix="aegis-idx-"), "GIT_AUTHOR_NAME": "aegis", "GIT_AUTHOR_EMAIL": "aegis@localhost", "GIT_COMMITTER_NAME": "aegis", "GIT_COMMITTER_EMAIL": "aegis@localhost"}
    def g(*a, inp=None): return subprocess.run(["git", "-C", repo_path, *a], capture_output=True, text=True, env=env, input=inp).stdout.strip()
    parent = resolve(repo_path, ref)
    if parent: g("read-tree", parent)
    blob = g("hash-object", "-w", "--stdin", inp=content)
    g("update-index", "--add", "--cacheinfo", f"100644,{blob},{filepath}")
    tree = g("write-tree"); args = ["commit-tree", tree, "-m", message] + (["-p", parent] if parent else [])
    c = g(*args); g("update-ref", ref, c)
    try: os.unlink(env["GIT_INDEX_FILE"])
    except OSError: pass
    return c

# ---------------------------------------------------------------- promotions
def input_hash(release, env, digests, base_revision):
    return sha256(canon({"release": str(release["id"]), "env": str(env["id"]), "digests": sorted(digests), "config_revision": env["config_revision"], "base": base_revision, "project": str(env["project_id"])}))

def promo_view(ctx, p):
    ap = ctx.q("select a.id, a.decision, a.valid, a.subject_name, a.created_at from approvals a where a.promotion_id=%s order by created_at", (p["id"],))
    return {**jsonable(p), "approvals": jsonable(ap)}

class PromoIn(BaseModel):
    release_id: str; env_id: str; base_revision: int | None = None

@router.post("/v1/promotions", status_code=202)
def request_promotion(b: PromoIn, ctx: Ctx = Depends(ctx_dep), idempotency_key: str | None = Header(None)):
    rel = release_by(ctx, b.release_id, "promote:request"); env = env_by(ctx, b.env_id)
    if env["project_id"] != rel["project_id"]: raise HTTPException(422, "release e ambiente appartengono a progetti diversi")
    if idempotency_key:
        c = ctx.idem(idempotency_key, "POST /v1/promotions", b.model_dump())
        if c: return c[1]
    ctx.x("select 1 from environments where id=%s for update", (env["id"],))
    base = b.base_revision if b.base_revision is not None else env["desired_revision"]
    dup = ctx.one("select * from promotions where tenant_id=%s and release_id=%s and env_id=%s and base_revision=%s and requested_by=%s and state <> all(%s)",
                  (ctx.tenant_id, rel["id"], env["id"], base, ctx.uid, list(TERMINAL)))
    if dup: return {"id": str(dup["id"]), "state": dup["state"], "pending": dup["pending"]}
    digests = [i["digest"] for i in ctx.q("select digest from release_items where release_id=%s", (rel["id"],))]
    p = ctx.one("""insert into promotions(tenant_id,project_id,release_id,env_id,base_revision,state,requested_by,idem_key,config_revision,input_hash) values (%s,%s,%s,%s,%s,'requested',%s,%s,%s,%s) returning *""",
                (ctx.tenant_id, env["project_id"], rel["id"], env["id"], base, ctx.uid, idempotency_key, env["config_revision"], input_hash(rel, env, digests, base)))
    ctx.audit("promotion.request", "promotion", p["id"], detail={"release": str(rel["id"]), "env": env["name"], "base": base}, scope=str(env["project_id"]))
    p = advance(ctx, p["id"])
    resp = {"id": str(p["id"]), "state": p["state"], "pending": p["pending"], "input_hash": p["input_hash"]}
    if idempotency_key: ctx.idem_store(idempotency_key, "POST /v1/promotions", b.model_dump(), 202, resp)
    return resp

def _set(ctx, pid, state, pending=None, reason=None):
    ctx.x("update promotions set state=%s, pending=%s, reason=coalesce(%s,reason), version=version+1, updated_at=now() where id=%s", (state, J(pending if pending is not None else []), reason, pid))
    pr = ctx.one("select * from promotions where id=%s", (pid,))
    ctx.emit("promotion.state_changed", pid, {"state": state, "pending": pending or []}, project_id=pr["project_id"], severity="high" if state in ("failed", "rejected") else "info")
    ctx.audit(f"promotion.{state}", "promotion", pid, detail={"pending": pending or [], "reason": reason}, scope=str(pr["project_id"]))
    return pr

def _approvals_ok(ctx, p, rel):
    return ctx.q("select * from approvals where promotion_id=%s and valid and decision='approve' and subject_id not in (%s,%s)", (p["id"], p["requested_by"], rel["created_by"]))

def itsm_state(ctx, p):
    l = ctx.one("select * from itsm_links where tenant_id=%s and promotion_id=%s order by decided_at desc nulls last limit 1", (ctx.tenant_id, p["id"]))
    return l

def advance(ctx, pid):
    """Drive a promotion forward as far as its checks allow. Idempotent — safe to call on callbacks/retries."""
    p = ctx.one("select * from promotions where id=%s for update", (pid,))
    if p["state"] in TERMINAL or p["state"] in ("deploying", "blocked_decision"): return p
    rel = ctx.one("select * from releases where id=%s", (p["release_id"],)); env = ctx.one("select * from environments where id=%s for update", (p["env_id"],))
    if p["state"] == "requested": p = _set(ctx, pid, "verifying", [])
    dec = policy.evaluate(ctx, rel, env)
    did = policy.record_decision(ctx, "promotion", pid, dec)
    blocks = [{"rule": r["rule"], "evidence": r["detail"], "proof": r.get("proof"), "resolver_role": r["resolver"]} for r in dec["reasons"] if r["status"] in ("fail", "indeterminate")]
    if dec["outcome"] == "pending": return _set(ctx, pid, "verifying", blocks, "motore di policy non disponibile")
    if dec["outcome"] == "deny": return _set(ctx, pid, "rejected", blocks, "policy non soddisfatta")
    requires_appr = any(r["type"] == "distinct_approver" for r in dec["reasons"])
    pend = []
    if env["itsm_required"]:
        l = itsm_state(ctx, p)
        if not l or l["decision"] != "approved":
            pend.append({"rule": "itsm_approval", "evidence": "approvazione del change ITSM in attesa" if not l else f"decisione ITSM: {l['decision']}", "resolver_role": "operations"})
            if l and l["decision"] == "rejected": return _set(ctx, pid, "rejected", pend, "change ITSM rifiutato")
    appr = _approvals_ok(ctx, p, rel)
    if requires_appr and not appr: pend.append({"rule": "approval", "evidence": "serve l'approvazione di un responsabile del rilascio diverso dal proponente", "resolver_role": "release_manager"})
    if pend:
        if p["state"] != "awaiting_approval" or p["pending"] != pend: return _set(ctx, pid, "awaiting_approval", pend)
        return p
    if env["desired_revision"] != p["base_revision"]:
        ctx.x("update approvals set valid=false where promotion_id=%s", (pid,))
        return _set(ctx, pid, "awaiting_approval", [{"rule": "base_revision", "evidence": f"la base è cambiata ({p['base_revision']} → {env['desired_revision']}): rivalutare con /rebase", "resolver_role": "release_manager"}])
    return start_deploy(ctx, p, rel, env, did, [a["id"] for a in appr])

def create_desired(ctx, p, rel, env, decision_id, approval_ids, rollback_of=None):
    rev = env["desired_revision"] + 1
    items = ctx.q("select digest, role, oci_repo from release_items where release_id=%s order by digest", (rel["id"],))
    manifest = {"tenant_id": str(ctx.tenant_id), "environment": {"id": str(env["id"]), "name": env["name"], "namespace": env["namespace"]}, "revision": rev, "release": {"id": str(rel["id"]), "version": rel["version"]},
                "items": [{"digest": i["digest"], "role": i["role"], "repository": i["oci_repo"]} for i in items], "promotion_id": str(p["id"]), "approvals": [str(a) for a in approval_ids], "decision_id": str(decision_id),
                "drift_mode": env["drift_mode"], "prune": False, "workload": env["workload_spec"] or {}, "rollout_timeout_s": env["rollout_timeout_s"], "base_revision": p["base_revision"], "issued_at": now().isoformat(), "rollback_of": str(rollback_of) if rollback_of else None}
    if env["config_repo_id"]:
        cr = ctx.one("select * from repos where id=%s", (env["config_repo_id"],))
        path = f"{env['config_path'].rstrip('/')}/{env['name']}/release.json".lstrip("./")
        from .storage import ensure_repo_local; ensure_repo_local(cr)
        manifest["config_revision"] = git_write_file(cr["path"], cr["default_branch"], path, json.dumps({k: v for k, v in manifest.items() if k != "config_revision"}, indent=2, sort_keys=True),
                                                      f"promote {rel['version']} to {env['name']} (rev {rev}) [promotion {p['id']}]")
        manifest["config_repo_id"] = str(cr["id"])
    if env["driver"] == "kubernetes" and not (manifest["workload"] or {}).get("workloads"):
        from .defaults import default_workload_spec                                     # first deployment: nobody had to write the service settings, they follow from the image
        spec = default_workload_spec(ctx, env, rel["id"])
        if spec: manifest["workload"] = spec; ctx.x("update environments set workload_spec=%s where id=%s", (J(spec), env["id"])); ctx.audit("env.workload_spec_default", "environment", env["id"], detail={"spec": spec}, scope=str(env["project_id"]))
    key_id, sig = attest.sign_doc(ctx, manifest)
    ctx.x("insert into desired_states(tenant_id,env_id,revision,release_id,promotion_id,digests,config_revision,manifest,signature,key_id) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
          (ctx.tenant_id, env["id"], rev, rel["id"], p["id"], J([i["digest"] for i in items]), manifest.get("config_revision"), J(manifest), sig, key_id))
    ctx.x("update environments set desired_revision=%s, config_revision=coalesce(%s, config_revision) where id=%s", (rev, manifest.get("config_revision"), env["id"]))
    return rev

def start_deploy(ctx, p, rel, env, decision_id, approval_ids):
    _set(ctx, p["id"], "authorized", [])
    rev = create_desired(ctx, p, rel, env, decision_id, approval_ids, p["rollback_of"])
    dep = ctx.one("insert into deployments(tenant_id,env_id,release_id,promotion_id,desired_revision,rollback_of) values (%s,%s,%s,%s,%s,%s) returning id", (ctx.tenant_id, env["id"], rel["id"], p["id"], rev, p["rollback_of"]))
    ctx.x("update promotions set desired_revision=%s where id=%s", (rev, p["id"]))
    ctx.x("update releases set status='deploying' where id=%s", (rel["id"],))
    ctx.emit("deployment.started", dep["id"], {"env": env["name"], "revision": rev, "release": rel["version"]}, project_id=env["project_id"])
    return _set(ctx, p["id"], "deploying", [])

@router.get("/v1/promotions/{pid}")
def get_promotion(pid: str, ctx: Ctx = Depends(ctx_dep)):
    p = ctx.one("select * from promotions where id=%s and tenant_id=%s", (pid, ctx.tenant_id))
    if not p: ctx.not_found("promozione")
    ctx.require("release:read", p["project_id"]); return promo_view(ctx, p)

@router.get("/v1/projects/{pref}/promotions")
def list_promotions(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("release:read", p["id"])
    return jsonable(ctx.q("select * from promotions where tenant_id=%s and project_id=%s order by created_at desc limit 100", (ctx.tenant_id, p["id"])))

@router.post("/v1/promotions/{pid}/rebase")
def rebase(pid: str, ctx: Ctx = Depends(ctx_dep)):
    p = ctx.one("select * from promotions where id=%s and tenant_id=%s for update", (pid, ctx.tenant_id))
    if not p: ctx.not_found("promozione")
    ctx.require("promote:request", p["project_id"])
    if p["state"] in TERMINAL or p["state"] in ("deploying",): raise HTTPException(409, f"promozione {p['state']}")
    env = ctx.one("select * from environments where id=%s", (p["env_id"],)); rel = ctx.one("select * from releases where id=%s", (p["release_id"],))
    digests = [i["digest"] for i in ctx.q("select digest from release_items where release_id=%s", (rel["id"],))]
    ctx.x("update approvals set valid=false where promotion_id=%s", (pid,))
    ctx.x("update promotions set base_revision=%s, input_hash=%s, config_revision=%s where id=%s", (env["desired_revision"], input_hash(rel, env, digests, env["desired_revision"]), env["config_revision"], pid))
    ctx.audit("promotion.rebase", "promotion", pid, detail={"base": env["desired_revision"]})
    return promo_view(ctx, advance(ctx, pid))

@router.post("/v1/promotions/{pid}/cancel")
def cancel(pid: str, ctx: Ctx = Depends(ctx_dep)):
    p = ctx.one("select * from promotions where id=%s and tenant_id=%s for update", (pid, ctx.tenant_id))
    if not p: ctx.not_found("promozione")
    if not (ctx.uid == p["requested_by"] or ctx.can("env:manage", p["project_id"])): ctx.require("promote:approve", p["project_id"])
    if p["state"] in TERMINAL or p["state"] == "deploying": raise HTTPException(409, f"non annullabile in stato {p['state']}")
    return promo_view(ctx, _set(ctx, pid, "cancelled", [], "annullata dall'utente"))

class ApprovalIn(BaseModel):
    promotion_id: str; input_hash: str; decision: str = "approve"; otp: str | None = None

@router.post("/v1/approvals", status_code=201)
def approve(b: ApprovalIn, ctx: Ctx = Depends(ctx_dep)):
    p = ctx.one("select * from promotions where id=%s and tenant_id=%s for update", (b.promotion_id, ctx.tenant_id))
    if not p: ctx.not_found("promozione")
    ctx.require("promote:approve", p["project_id"])
    rel = ctx.one("select * from releases where id=%s", (p["release_id"],)); env = ctx.one("select * from environments where id=%s", (p["env_id"],))
    if ctx.uid in (p["requested_by"], rel["created_by"]):
        ctx.audit("approval.segregation_denied", "promotion", p["id"], outcome="denied", detail={"reason": "approvatore coincide con proponente"}, durable=True)
        raise HTTPException(403, "separazione dei compiti: l'approvatore deve essere diverso dal proponente")
    if env["kind"] == "prod" and ctx.user["mfa_enabled"] and not check_totp(ctx.user["mfa_secret"], b.otp or ""): raise HTTPException(401, "MFA richiesta per approvare in produzione")
    if p["state"] != "awaiting_approval" or b.input_hash != p["input_hash"] or env["desired_revision"] != p["base_revision"]:
        ctx.audit("approval.stale", "promotion", p["id"], outcome="denied", durable=True)
        raise HTTPException(409, {"message": "oggetto superato", "state": p["state"], "current_input_hash": p["input_hash"], "base_revision": p["base_revision"], "env_revision": env["desired_revision"]})
    if b.decision not in ("approve", "reject"): raise HTTPException(422, "decisione non valida")
    ap = ctx.one("insert into approvals(tenant_id,promotion_id,release_id,env_id,subject_id,subject_issuer,subject_name,decision,input_hash) values (%s,%s,%s,%s,%s,%s,%s,%s,%s) returning id",
                 (ctx.tenant_id, p["id"], p["release_id"], p["env_id"], ctx.uid, ctx.user["issuer"], ctx.user["display_name"] or ctx.user["username"], b.decision, b.input_hash))
    ctx.audit(f"approval.{b.decision}", "promotion", p["id"], detail={"approval": str(ap["id"]), "emergency": ctx.emergency, "digests": [i["digest"] for i in ctx.q("select digest from release_items where release_id=%s", (rel["id"],))], "input_hash": b.input_hash}, scope=str(p["project_id"]))
    if b.decision == "reject": return {"approval_id": str(ap["id"]), "promotion": promo_view(ctx, _set(ctx, p["id"], "rejected", [], "rifiutata dall'approvatore"))}
    return {"approval_id": str(ap["id"]), "promotion": promo_view(ctx, advance(ctx, p["id"]))}

# ---------------------------------------------------------------- agent protocol
def compute_health(workloads, desired_digests):
    """Deployment health: observed generation current, available replicas == desired, and container digests match desired."""
    if not workloads: return "Unknown", "Unknown", []
    health, diffs = "Healthy", []
    seen = set()
    for w in workloads:
        for c in w.get("containers", []):
            seen.add(c.get("digest"))
            if desired_digests and c.get("digest") not in desired_digests: diffs.append({"workload": w["name"], "kind": "digest", "observed": c.get("digest")})
        if w.get("kind", "Deployment") == "Deployment":
            if w.get("failed"): health = "Degraded"                                   # real clusters: ImagePullBackOff, CrashLoopBackOff, ProgressDeadlineExceeded
            elif w.get("observed_generation", 0) < w.get("generation", 0) or w.get("progressing"): health = "Progressing" if health == "Healthy" else health
            elif w.get("available", 0) < w.get("replicas", 0): health = "Degraded"
            if w.get("replicas") != w.get("desired_replicas", w.get("replicas")): diffs.append({"workload": w["name"], "kind": "replicas", "observed": w.get("replicas"), "desired": w.get("desired_replicas")})
    return health, ("Synced" if not diffs else "OutOfSync"), diffs

def agent_env(ctx):
    if not ctx.token.get("env_id"): raise HTTPException(403, "token non legato a un ambiente")
    env = ctx.one("select * from environments where id=%s and tenant_id=%s", (ctx.token["env_id"], ctx.tenant_id))
    if not env: raise HTTPException(403, "ambiente non valido")
    ctx.require("agent:sync", env["project_id"]); return env

def touch_agent(ctx, env, version=None):
    ctx.x("update agents set last_contact=now(), alerted_at=null, version=coalesce(%s,version) where tenant_id=%s and user_id=%s", (version, ctx.tenant_id, ctx.uid))

@router.get("/v1/agent/desired")
def agent_desired(ctx: Ctx = Depends(ctx_dep)):
    env = agent_env(ctx); touch_agent(ctx, env)
    ds = ctx.one("select * from desired_states where env_id=%s and revision=%s", (env["id"], env["desired_revision"]))
    k = ds and ctx.one("select public_key from signing_keys where key_id=%s", (ds["key_id"],))
    return {"environment": env["name"], "revision": env["desired_revision"], "drift_mode": env["drift_mode"], "manifest": ds["manifest"] if ds else None, "signature": ds["signature"] if ds else None,
            "key_id": ds["key_id"] if ds else None, "public_key": k["public_key"] if k else None}

class ObsIn(BaseModel):
    observed_revision: int | None = None; workloads: list[dict] = []; diff: list[dict] = []; version: str | None = None; services: list[dict] = []

@router.post("/v1/agent/observations")
def agent_observe(b: ObsIn, ctx: Ctx = Depends(ctx_dep)):
    env = agent_env(ctx); touch_agent(ctx, env, b.version)
    return ingest_observation(ctx, env, b)

def ingest_observation(ctx, env, b):
    """Single place where an observation (from an external agent or the built-in simulator) is judged and recorded."""
    ds = ctx.one("select * from desired_states where env_id=%s and revision=%s", (env["id"], env["desired_revision"]))
    desired = set(ds["digests"]) if ds else set()
    health, sync, diffs = compute_health(b.workloads, desired)
    diffs += b.diff
    if b.observed_revision != env["desired_revision"]: sync = "OutOfSync"
    obs_digests = sorted({c.get("digest") for w in b.workloads for c in w.get("containers", []) if c.get("digest")})
    prev = ctx.one("select * from observations where env_id=%s order by observed_at desc limit 1", (env["id"],))
    ctx.x("insert into observations(tenant_id,env_id,agent_id,observed_revision,digests,health,sync,diff,detail) values (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
          (ctx.tenant_id, env["id"], None, b.observed_revision, J(obs_digests), health, sync, J(diffs), J({"workloads": b.workloads, "services": b.services})))
    # drift: the target claims the current revision but differs
    if b.observed_revision == env["desired_revision"] and diffs and not (prev and prev["diff"] and prev["observed_revision"] == b.observed_revision):
        ctx.audit("env.drift_detected", "environment", env["id"], outcome="drift", detail={"diff": diffs[:20], "mode": env["drift_mode"]}, scope=str(env["project_id"]))
        ctx.emit("cd.drift_detected", env["id"], {"env": env["name"], "diff": diffs[:20], "mode": env["drift_mode"]}, project_id=env["project_id"], severity="medium")
    # deployment verification: success requires coherent target observation
    dep = ctx.one("select * from deployments where env_id=%s and state='in_progress' order by started_at desc limit 1", (env["id"],))
    if dep and b.observed_revision == dep["desired_revision"] and health == "Healthy" and sync == "Synced" and set(obs_digests) == desired:
        ctx.x("update deployments set state='succeeded', finished_at=now() where id=%s", (dep["id"],))
        ctx.x("update releases set status='deployed' where id=%s", (dep["release_id"],))
        pr = ctx.one("select * from promotions where id=%s", (dep["promotion_id"],))
        if pr and pr["state"] == "deploying": _set(ctx, pr["id"], "verified", [])
        ctx.emit("deployment.succeeded", dep["id"], {"env": env["name"], "revision": dep["desired_revision"]}, project_id=env["project_id"])
    elif not dep and b.observed_revision == env["desired_revision"] and health == "Healthy" and sync == "Synced" and obs_digests and set(obs_digests) == desired:
        # late convergence: the rollout was declared overdue (failed / to_reconcile) but the target has meanwhile reached EXACTLY the authorised revision and is healthy
        late = ctx.one("select * from deployments where env_id=%s order by started_at desc limit 1", (env["id"],))
        if late and late["state"] in ("failed", "to_reconcile") and late["desired_revision"] == env["desired_revision"]:
            ctx.x("update deployments set state='succeeded', finished_at=now() where id=%s", (late["id"],))
            ctx.x("update releases set status='deployed' where id=%s", (late["release_id"],))
            pr = ctx.one("select * from promotions where id=%s", (late["promotion_id"],))
            if pr and pr["state"] in ("failed", "to_reconcile"): _set(ctx, pr["id"], "verified", [], "convergenza tardiva: il target ha raggiunto la revisione autorizzata dopo la scadenza del rollout")
            ctx.audit("deployment.recovered_after_timeout", "deployment", late["id"], detail={"env": env["name"], "revision": late["desired_revision"], "was": late["state"]}, scope=str(env["project_id"]), durable=True)
            ctx.emit("deployment.recovered", late["id"], {"env": env["name"], "revision": late["desired_revision"]}, project_id=env["project_id"])
    return {"ack": True, "desired_revision": env["desired_revision"], "drift_mode": env["drift_mode"], "health": health, "sync": sync}

def sweep(ctx, now_ts=None):
    """Periodic: fail overdue rollouts, flag unreconcilable ones, alert on absent agents (NFR-05)."""
    out = {"failed": 0, "to_reconcile": 0, "agents_absent": 0}
    for d in ctx.q("select d.*, e.rollout_timeout_s, e.name env_name, e.project_id from deployments d join environments e on e.id=d.env_id where d.tenant_id=%s and d.state='in_progress'", (ctx.tenant_id,)):
        if (now() - d["started_at"]).total_seconds() < d["rollout_timeout_s"]: continue
        ag = ctx.one("select * from agents where env_id=%s order by last_contact desc nulls last limit 1", (d["env_id"],))
        o = ctx.one("select * from observations where env_id=%s order by observed_at desc limit 1", (d["env_id"],))
        lost = (not ag) or not ag["last_contact"] or (now() - ag["last_contact"]).total_seconds() > 3 * ag["interval_s"]
        st = "to_reconcile" if (lost and (not o or o["observed_revision"] != d["desired_revision"])) else "failed"
        ctx.x("update deployments set state=%s, finished_at=now() where id=%s", (st, d["id"]))
        pr = ctx.one("select * from promotions where id=%s", (d["promotion_id"],))
        if pr and pr["state"] == "deploying": _set(ctx, pr["id"], "to_reconcile" if st == "to_reconcile" else "failed", [], "rollout non completato entro il timeout")
        ctx.emit(f"deployment.{st}", d["id"], {"env": d["env_name"]}, project_id=d["project_id"], severity="high")
        out["failed" if st == "failed" else "to_reconcile"] += 1
    for a in ctx.q("select a.*, e.name env_name, e.project_id from agents a join environments e on e.id=a.env_id where a.tenant_id=%s", (ctx.tenant_id,)):
        if a["last_contact"] and (now() - a["last_contact"]).total_seconds() > 3 * a["interval_s"] and not a["alerted_at"]:
            ctx.x("update agents set alerted_at=now() where id=%s", (a["id"],))
            ctx.emit("agent.absent", a["id"], {"agent": a["name"], "target": a["env_name"], "last_contact": a["last_contact"].isoformat()}, project_id=a["project_id"], severity="high")
            ctx.audit("agent.absent", "agent", a["id"], outcome="alert", detail={"target": a["env_name"], "last_contact": a["last_contact"].isoformat()}); out["agents_absent"] += 1
    return out

@router.post("/v1/ops/sweep")
def api_sweep(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage") if not ctx.can("env:manage") else None
    return sweep(ctx)

@router.get("/v1/deployments")
def list_deployments(env: str | None = None, digest: str | None = None, since: str | None = None, until: str | None = None, cursor: str | None = None, limit: int = 50, ctx: Ctx = Depends(ctx_dep)):
    limit = min(max(limit, 1), 200)
    cur_ts, cur_id = (None, None)
    if cursor:
        try: cur_ts, cur_id = base64.urlsafe_b64decode(cursor.encode()).decode().split("|")
        except Exception: raise HTTPException(422, "cursore non valido")
    rows = ctx.q("""select d.*, e.name env_name, e.project_id, e.kind, r.version from deployments d join environments e on e.id=d.env_id left join releases r on r.id=d.release_id where d.tenant_id=%s
        and (%s::text is null or e.name=%s or e.id::text=%s) and (%s::timestamptz is null or d.started_at>=%s) and (%s::timestamptz is null or d.started_at<=%s)
        and (%s::text is null or (select digests from desired_states s where s.env_id=d.env_id and s.revision=d.desired_revision) ? %s)
        and (%s::text is null or (d.started_at, d.id::text) < (%s::timestamptz, %s)) order by d.started_at desc, d.id desc limit %s""",
                  (ctx.tenant_id, env, env, env, since, since, until, until, digest, digest, cur_ts, cur_ts, cur_id, limit + 1))
    rows = [r for r in rows if ctx.can("env:read", r["project_id"])]
    nxt = None
    if len(rows) > limit:
        rows = rows[:limit]; nxt = base64.urlsafe_b64encode(f"{rows[-1]['started_at'].isoformat()}|{rows[-1]['id']}".encode()).decode()
    out = []
    for d in rows:
        ds = ctx.one("select digests from desired_states where env_id=%s and revision=%s", (d["env_id"], d["desired_revision"]))
        o = ctx.one("select * from observations where env_id=%s order by observed_at desc limit 1", (d["env_id"],))
        out.append({"id": str(d["id"]), "target": d["env_name"], "kind": d["kind"], "release": d["version"], "state": d["state"], "desired": {"revision": d["desired_revision"], "digests": ds["digests"] if ds else []},
                    "observed": {"revision": o["observed_revision"], "digests": o["digests"], "health": o["health"], "sync": o["sync"]} if o else None,
                    "observation_age_s": int((now() - o["observed_at"]).total_seconds()) if o else None, "started_at": d["started_at"].isoformat(), "rollback_of": str(d["rollback_of"]) if d["rollback_of"] else None})
    return {"items": out, "next_cursor": nxt}

# ---------------------------------------------------------------- rollback (CD-04)
class RollbackIn(BaseModel):
    release_id: str | None = None; reason: str = ""

@router.post("/v1/environments/{eid}/rollback", status_code=202)
def rollback(eid: str, b: RollbackIn, ctx: Ctx = Depends(ctx_dep)):
    env = env_by(ctx, eid); ctx.require("rollback", env["project_id"])
    ctx.x("select 1 from environments where id=%s for update", (eid,)); env = env_by(ctx, eid)
    cur = ctx.one("select * from deployments where env_id=%s order by started_at desc limit 1", (eid,))
    if not cur: raise HTTPException(409, "nessun deployment da cui tornare indietro")
    if b.release_id: target = release_by(ctx, b.release_id)
    else:
        prev = ctx.one("select release_id from deployments where env_id=%s and state='succeeded' and release_id<>%s order by started_at desc limit 1", (eid, cur["release_id"]))
        if not prev: raise HTTPException(409, "nessuna release precedente verificata")
        target = release_by(ctx, prev["release_id"])
    digests = [i["digest"] for i in ctx.q("select digest from release_items where release_id=%s", (target["id"],))]
    # 1. signature / provenance 2. availability 3. current policy
    fails = []
    for d in digests: fails += [{"digest": d, **x} for x in attest.verify_digest(ctx, d, env["project_id"])]
    from .registry import bpath
    for d in digests:
        from .storage import blob_exists
        if not blob_exists(ctx.tenant_id, d, bpath(ctx.tenant_id, d, fetch=False)): fails.append({"digest": d, "check": "availability", "reason": "artefatto non più disponibile"})
    if fails:
        ctx.audit("rollback.blocked", "environment", eid, outcome="denied", detail={"failures": fails}, durable=True); raise HTTPException(409, {"message": "rollback bloccato dalla verifica", "failures": fails})
    dec = policy.evaluate(ctx, target, env); did = policy.record_decision(ctx, "rollback", eid, dec)
    bad = [r for r in dec["reasons"] if r["status"] in ("fail", "indeterminate") and r["type"] != "distinct_approver"]
    if bad and not ctx.emergency:
        ctx.audit("rollback.policy_denied", "environment", eid, outcome="denied", detail={"reasons": bad}, durable=True); raise HTTPException(409, {"message": "policy attuale non soddisfatta", "blocks": [{"rule": r["rule"], "evidence": r["detail"], "resolver_role": r["resolver"]} for r in bad]})
    # migrations
    mig = ctx.one("select * from migrations_class where release_id=%s", (cur["release_id"],)) if cur["release_id"] else None
    p = ctx.one("""insert into promotions(tenant_id,project_id,release_id,env_id,base_revision,state,requested_by,config_revision,input_hash,rollback_of,reason) values (%s,%s,%s,%s,%s,'verifying',%s,%s,%s,%s,%s) returning *""",
                (ctx.tenant_id, env["project_id"], target["id"], env["id"], env["desired_revision"], ctx.uid, env["config_revision"], input_hash(target, env, digests, env["desired_revision"]), cur["id"], b.reason or "rollback"))
    ctx.audit("rollback.request", "promotion", p["id"], detail={"to": target["version"], "from_deployment": str(cur["id"]), "emergency": ctx.emergency}, scope=str(env["project_id"]))
    if mig and mig["classification"] == "irreversible" and not mig["approved_by"]:
        p = _set(ctx, p["id"], "blocked_decision", [{"rule": "irreversible_migration", "evidence": f"la release corrente contiene una migrazione irreversibile (procedura: {mig['procedure_ref']})", "resolver_role": "operations"}], "serve decisione operativa")
        ctx.emit("rollback.decision_required", p["id"], {"env": env["name"]}, project_id=env["project_id"], severity="high")
        return {"id": str(p["id"]), "state": p["state"], "pending": p["pending"]}
    if cur["state"] == "in_progress": ctx.x("update deployments set state='failed', finished_at=now() where id=%s", (cur["id"],))
    p = start_deploy(ctx, p, target, env, did, [])
    return {"id": str(p["id"]), "state": p["state"], "pending": []}

class DecisionIn(BaseModel):
    procedure_ref: str; approve: bool = True
@router.post("/v1/promotions/{pid}/decision")
def operational_decision(pid: str, b: DecisionIn, ctx: Ctx = Depends(ctx_dep)):
    p = ctx.one("select * from promotions where id=%s and tenant_id=%s for update", (pid, ctx.tenant_id))
    if not p: ctx.not_found("promozione")
    ctx.require("rollback", p["project_id"])
    if p["state"] != "blocked_decision": raise HTTPException(409, "nessuna decisione pendente")
    if ctx.uid == p["requested_by"]: raise HTTPException(403, "la decisione operativa richiede un'identità diversa dal richiedente")
    if not b.approve: return promo_view(ctx, _set(ctx, pid, "rejected", [], "decisione operativa: non procedere"))
    rel = ctx.one("select * from releases where id=%s", (p["release_id"],)); env = ctx.one("select * from environments where id=%s for update", (p["env_id"],))
    ctx.audit("rollback.irreversible_approved", "promotion", pid, detail={"procedure": b.procedure_ref}, scope=str(p["project_id"]))
    ctx.x("update promotions set base_revision=%s where id=%s", (env["desired_revision"], pid)); p = ctx.one("select * from promotions where id=%s", (pid,))
    return promo_view(ctx, start_deploy(ctx, p, rel, env, None, []))
