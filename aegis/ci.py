"""CI: pipeline definition/validation, scheduler with leases, runner protocol, attempts (CI-01..03)."""
import datetime as dt, json, re, secrets, uuid, subprocess
import yaml
from fastapi import APIRouter, Depends, HTTPException, Header, Request
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, project_of, now, system_ctx
from .db import J
from .config import settings
from .security import sha256, canon, redact, new_token
from .iam import jsonable, mk_token, create_user
from .scm import repo_by_id, git, resolve

router = APIRouter(route_class=AegisRoute)
DIGEST_IMG = re.compile(r"^[\w./:-]+@sha256:[0-9a-f]{64}$")
JOB_KEYS = {"only", "image", "script", "needs", "inputs", "outputs", "timeout", "retry", "required", "resources", "network", "pool", "secrets", "profile", "cache", "kind", "env"}

class PipelineError(Exception):
    def __init__(self, errors): self.errors = errors; super().__init__("; ".join(errors))

def load_includes(ctx, repo, doc, errors):
    jobs = dict(doc.get("jobs") or {})
    for inc in doc.get("include", []) or []:
        rev = str(inc.get("rev", ""))
        if not re.fullmatch(r"[0-9a-f]{40}", rev): errors.append(f"template {inc.get('path')}: revisione non fissata (serve un commit SHA a 40 caratteri)"); continue
        if not (ctx and repo): continue
        trepo = ctx.one("select * from repos where tenant_id=%s and project_id=%s and name=%s", (ctx.tenant_id, repo["project_id"], inc.get("repo", repo["name"])))
        if not trepo: errors.append(f"template: repository {inc.get('repo')} sconosciuto"); continue
        txt = git(trepo["path"], "show", f"{rev}:{inc['path']}", check=False)
        if not txt: errors.append(f"template {inc['path']}@{rev[:8]} non trovato"); continue
        for k, v in (yaml.safe_load(txt).get("jobs") or {}).items(): jobs.setdefault(k, v)
    return jobs

def validate_pipeline(text, trust="proposed", ctx=None, repo=None):
    errors = []
    try: doc = yaml.safe_load(text)
    except yaml.YAMLError as e: raise PipelineError([f"YAML non valido: {e}"])
    if not isinstance(doc, dict): raise PipelineError(["la pipeline deve essere una mappa YAML"])
    if doc.get("version") != 1: errors.append("version deve essere 1")
    unknown = set(doc) - {"version", "trigger", "jobs", "include", "profile"}
    if unknown: errors.append(f"chiavi sconosciute: {sorted(unknown)}")
    jobs = {n: j for n, j in load_includes(ctx, repo, doc, errors).items() if not isinstance(j, dict) or trust in (j.get("only") or ["trusted", "proposed"])}
    if not jobs: errors.append("nessun job definito")
    norm = {}
    for name, j in jobs.items():
        if not isinstance(j, dict): errors.append(f"job {name}: definizione non valida"); continue
        bad = set(j) - JOB_KEYS
        if bad: errors.append(f"job {name}: chiavi sconosciute {sorted(bad)}")
        img = j.get("image", "local")
        if img != "local" and not DIGEST_IMG.match(str(img)): errors.append(f"job {name}: l'immagine deve essere riferita per digest (@sha256:...)")
        if not isinstance(j.get("script", []), list) or not all(isinstance(s, str) for s in j.get("script", [])): errors.append(f"job {name}: script deve essere una lista di stringhe")
        needs = j.get("needs", [])
        for n in needs:
            if n not in jobs: errors.append(f"job {name}: dipendenza inesistente '{n}'")
        t = j.get("timeout", 600)
        if not isinstance(t, int) or not 1 <= t <= 7200: errors.append(f"job {name}: timeout non valido")
        r = j.get("retry", 0)
        if not isinstance(r, int) or not 0 <= r <= 5: errors.append(f"job {name}: retry non valido")
        pool = j.get("pool", "trusted" if j.get("kind") == "publish" else "untrusted")
        profile = j.get("profile") or doc.get("profile") or "review"
        sec = j.get("secrets", [])
        if trust != "trusted":
            if profile == "production" or pool == "trusted" or j.get("kind") == "publish" or sec:
                errors.append(f"job {name}: una pipeline di revisione (codice proposto) non può richiedere profilo di produzione, pool fidato, pubblicazione o segreti")
        norm[name] = {"image": img, "script": j.get("script", []), "needs": needs, "inputs": j.get("inputs", []), "outputs": j.get("outputs", []), "timeout": t, "retry": r,
                      "required": j.get("required", True), "resources": {"cpu": 1, "memory_mb": 512, **(j.get("resources") or {})}, "network": j.get("network", "none"),
                      "pool": pool, "secrets": sec, "profile": profile, "cache": j.get("cache"), "kind": j.get("kind", "job"), "env": j.get("env", {})}
    # cycle detection (Kahn)
    indeg = {n: len([d for d in j["needs"] if d in norm]) for n, j in norm.items()}
    ready = [n for n, d in indeg.items() if d == 0]; seen = 0
    while ready:
        n = ready.pop(); seen += 1
        for m, j in norm.items():
            if n in j["needs"]:
                indeg[m] -= 1
                if indeg[m] == 0: ready.append(m)
    if seen != len(norm): errors.append("il grafo dei job contiene un ciclo")
    if errors: raise PipelineError(errors)
    return {"version": 1, "trigger": doc.get("trigger", ["push", "merge_request"]), "jobs": norm}

class ValIn(BaseModel):
    yaml: str; trust: str = "proposed"
@router.post("/v1/pipelines/validate")
def api_validate(b: ValIn, ctx: Ctx = Depends(ctx_dep)):
    try: return {"valid": True, "definition": validate_pipeline(b.yaml, b.trust)}
    except PipelineError as e: return {"valid": False, "errors": e.errors}

def determine_trust(r, commit, trigger):
    if trigger == "merge_request": return "proposed"
    for ref in r["protected"]:
        tip = resolve(r["path"], ref)
        if tip and subprocess.run(["git", "-C", r["path"], "merge-base", "--is-ancestor", commit, tip], capture_output=True).returncode == 0: return "trusted"
    return "proposed"

def create_run(ctx, r, commit, trigger="api", trust=None, mr_id=None, event_key=None, pipeline_path=".aegis.yml", pipeline_ref=None):
    if event_key:
        ex = ctx.one("select * from runs where tenant_id=%s and event_key=%s", (ctx.tenant_id, event_key))
        if ex: return ex
    trust = trust or determine_trust(r, commit, trigger)
    text = git(r["path"], "show", f"{pipeline_ref or commit}:{pipeline_path}", check=False)
    if not text: raise HTTPException(422, f"pipeline {pipeline_path} non trovata nel commit")
    try: d = validate_pipeline(text, trust, ctx, r)
    except PipelineError as e: raise HTTPException(422, {"message": "pipeline non valida", "errors": e.errors})
    from . import secops
    secops.inject_scan_jobs(ctx, r, d, trust)                  # gli strumenti di analisi con esecuzione automatica entrano in ogni pipeline, senza toccare .aegis.yml
    run = ctx.one("""insert into runs(tenant_id,project_id,repo_id,commit,pipeline_path,pipeline_def,trigger,trust,event_key,mr_id,created_by,status)
        values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'running') returning *""", (ctx.tenant_id, r["project_id"], r["id"], commit, pipeline_path, J(d), trigger, trust, event_key, mr_id, ctx.uid))
    for name, j in d["jobs"].items():
        jid = ctx.one("insert into run_jobs(tenant_id,run_id,name,spec,needs,status,retries_left) values (%s,%s,%s,%s,%s,%s,%s) returning id",
                      (ctx.tenant_id, run["id"], name, J(j), j["needs"], "queued" if not j["needs"] else "blocked", j["retry"]))["id"]
        if not j["needs"]: new_attempt(ctx, run, jid, j)
    ctx.audit("run.create", "run", run["id"], detail={"commit": commit, "trigger": trigger, "trust": trust}, scope=str(r["project_id"]))
    ctx.emit("ci.run_created", run["id"], {"commit": commit, "trust": trust}, project_id=r["project_id"])
    return run

def new_attempt(ctx, run, job_id, spec):
    n = ctx.one("select coalesce(max(n),0)+1 as n from job_attempts where job_id=%s", (job_id,))["n"]
    pool = spec["pool"] if run["trust"] == "trusted" else "untrusted"
    return ctx.one("insert into job_attempts(tenant_id,run_id,job_id,n,pool) values (%s,%s,%s,%s,%s) returning *", (ctx.tenant_id, run["id"], job_id, n, pool))

def on_push(ctx, r, ref, new):
    if new == "0" * 40 or not ref.startswith("refs/heads/"): return None
    if not git(r["path"], "show", f"{new}:.aegis.yml", check=False): return None
    try: return create_run(ctx, r, new, trigger="push", event_key=f"push:{r['id']}:{ref}:{new}")
    except HTTPException: return None

class RunIn(BaseModel):
    repo_id: str; commit: str; pipeline: str = ".aegis.yml"

@router.post("/v1/runs", status_code=202)
def post_run(b: RunIn, ctx: Ctx = Depends(ctx_dep), idempotency_key: str | None = Header(None)):
    if not idempotency_key: raise HTTPException(400, "Idempotency-Key obbligatoria")
    r = repo_by_id(ctx, b.repo_id, "run:create")
    c = ctx.idem(idempotency_key, "POST /v1/runs", b.model_dump())
    if c: return c[1]
    commit = resolve(r["path"], b.commit) if not re.fullmatch(r"[0-9a-f]{40}", b.commit) else b.commit
    if not commit: raise HTTPException(422, "commit inesistente")
    run = create_run(ctx, r, commit, trigger="api", pipeline_path=b.pipeline)
    resp = {"run_id": str(run["id"]), "status": run["status"]}
    ctx.idem_store(idempotency_key, "POST /v1/runs", b.model_dump(), 202, resp); return resp

@router.get("/v1/runs/{rid}")
def get_run(rid: str, ctx: Ctx = Depends(ctx_dep)):
    run = ctx.one("select * from runs where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not run: ctx.not_found("run")
    ctx.require("run:read", run["project_id"])
    jobs = ctx.q("select * from run_jobs where run_id=%s order by name", (rid,))
    out = []
    for j in jobs:
        att = ctx.q("select id,n,status,exit_cause,exit_code,runner_id,runner_image,started_at,finished_at from job_attempts where job_id=%s order by n", (j["id"],))
        out.append({"name": j["name"], "status": j["status"], "needs": j["needs"], "attempts": jsonable(att)})
    return {**jsonable({k: v for k, v in run.items() if k != "pipeline_def"}), "jobs": out}

@router.get("/v1/projects/{pref}/runs")
def list_runs(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("run:read", p["id"])
    return jsonable(ctx.q("select id,commit,trigger,trust,status,created_at,finished_at from runs where tenant_id=%s and project_id=%s order by created_at desc limit 100", (ctx.tenant_id, p["id"])))

@router.get("/v1/attempts/{aid}/log")
def attempt_log(aid: str, ctx: Ctx = Depends(ctx_dep)):
    a = ctx.one("select a.*, r.project_id from job_attempts a join runs r on r.id=a.run_id where a.id=%s and a.tenant_id=%s", (aid, ctx.tenant_id))
    if not a: ctx.not_found("tentativo")
    ctx.require("run:read", a["project_id"]); return {"log": a["log"], "status": a["status"], "exit_cause": a["exit_cause"]}

@router.post("/v1/runs/{rid}/jobs/{name}/retry", status_code=202)
def retry_job(rid: str, name: str, ctx: Ctx = Depends(ctx_dep)):
    run = ctx.one("select * from runs where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not run: ctx.not_found("run")
    ctx.require("run:create", run["project_id"])
    j = ctx.one("select * from run_jobs where run_id=%s and name=%s", (rid, name))
    if not j: ctx.not_found("job")
    if j["status"] in ("queued", "running"): raise HTTPException(409, "job in corso")
    ctx.x("update run_jobs set status='queued' where id=%s", (j["id"],)); ctx.x("update runs set status='running', finished_at=null where id=%s", (rid,))
    a = new_attempt(ctx, run, j["id"], j["spec"]); ctx.audit("job.retry", "run", rid, detail={"job": name, "attempt": a["n"]}); return {"attempt": a["n"]}

# ---------------- scheduler / runner protocol
def reap(ctx):
    """Expire leases: attempt -> lost; retry or fail the job."""
    for a in ctx.q("select * from job_attempts where tenant_id=%s and status='running' and lease_expires<now() for update", (ctx.tenant_id,)):
        ctx.x("update job_attempts set status='lost', exit_cause='lease_expired', finished_at=now() where id=%s", (a["id"],))
        j = ctx.one("select * from run_jobs where id=%s", (a["job_id"],)); run = ctx.one("select * from runs where id=%s", (a["run_id"],))
        ctx.audit("job.lease_expired", "attempt", a["id"], outcome="failed", detail={"runner": a["runner_id"]}, scope=str(run["project_id"]))
        if j["retries_left"] > 0:
            ctx.x("update run_jobs set retries_left=retries_left-1, status='queued' where id=%s", (j["id"],)); new_attempt(ctx, run, j["id"], j["spec"])
        else: settle_job(ctx, run, j, "failed")

def settle_job(ctx, run, job, status):
    ctx.x("update run_jobs set status=%s where id=%s", (status, job["id"]))
    jobs = {j["name"]: j for j in ctx.q("select * from run_jobs where run_id=%s", (run["id"],))}
    changed = True
    while changed:
        changed = False
        for n, j in jobs.items():
            if j["status"] == "blocked":
                st = [jobs[d]["status"] if d != job["name"] else status for d in j["needs"]]
                if any(s in ("failed", "skipped", "cancelled") for s in st):
                    ctx.x("update run_jobs set status='skipped' where id=%s", (j["id"],)); j["status"] = "skipped"; changed = True
                elif all(s == "succeeded" for s in st):
                    ctx.x("update run_jobs set status='queued' where id=%s", (j["id"],)); j["status"] = "queued"; new_attempt(ctx, run, j["id"], j["spec"]); changed = True
        if job["name"] in jobs: jobs[job["name"]]["status"] = status
    sts = [ctx.one("select status from run_jobs where id=%s", (j["id"],))["status"] for j in jobs.values()]
    if all(s in ("succeeded", "failed", "skipped", "cancelled") for s in sts):
        req_failed = any(jobs[n]["spec"].get("required", True) and s != "succeeded" for n, s in zip(jobs, sts))
        final = "failed" if req_failed else "succeeded"
        ctx.x("update runs set status=%s, finished_at=now() where id=%s", (final, run["id"]))
        from . import scm
        scm.record_check(ctx, run, "success" if final == "succeeded" else "failure")
        try:
            from . import qa
            qa.evaluate_run(ctx, ctx.one("select * from runs where id=%s", (run["id"],)))
        except Exception as e: ctx.audit("qa.evaluation_failed", "run", run["id"], outcome="failed", detail={"error": str(e)[:200]})
        ctx.emit(f"ci.run_{final}", run["id"], {"commit": run["commit"]}, project_id=run["project_id"], severity="info" if final == "succeeded" else "high")
        ctx.audit(f"run.{final}", "run", run["id"], scope=str(run["project_id"]))

class LeaseIn(BaseModel):
    pool: str = "untrusted"; runner_id: str; image: str = "host"

def _job_user(ctx, run, a, trusted):
    name = f"job-{str(a['id'])[:12]}"
    u, _ = create_user(ctx, name, kind="machine", mfa=False)
    ctx.x("insert into role_bindings(tenant_id,user_id,role,project_id) values (%s,%s,%s,%s)", (ctx.tenant_id, u["id"], "job-trusted" if trusted else "job-untrusted", run["project_id"]))
    return u

@router.post("/v1/runner/lease")
def lease(b: LeaseIn, ctx: Ctx = Depends(ctx_dep)):
    need = {"untrusted": "runner:untrusted", "trusted": "runner:trusted", "infra": "runner:infra"}.get(b.pool)
    if not need: raise HTTPException(422, "pool sconosciuto")
    ctx.require(need)   # a runner may only pull from its own pool
    reap(ctx)
    a = ctx.one("""select * from job_attempts where tenant_id=%s and status='queued' and pool=%s order by created_at for update skip locked limit 1""", (ctx.tenant_id, b.pool))
    if not a: return {"job": None}
    j = ctx.one("select * from run_jobs where id=%s", (a["job_id"],)); run = ctx.one("select * from runs where id=%s", (a["run_id"],)); repo = ctx.one("select * from repos where id=%s", (run["repo_id"],))
    ltok = new_token("lse")
    ctx.x("update job_attempts set status='running', runner_id=%s, runner_image=%s, lease_expires=now()+make_interval(secs=>%s), lease_token=%s, started_at=now() where id=%s",
          (b.runner_id, b.image, settings.lease_seconds, sha256(ltok), a["id"]))
    ctx.x("update run_jobs set status='running' where id=%s", (j["id"],))
    ctx.x("update runs set started_at=coalesce(started_at,now()) where id=%s", (run["id"],))
    trusted = run["trust"] == "trusted" and b.pool != "untrusted"
    u = _job_user(ctx, run, a, trusted)
    jt = mk_token(ctx, u["id"], "job", ttl=j["spec"]["timeout"] + 120, project_id=run["project_id"], meta={"run_id": str(run["id"]), "attempt_id": str(a["id"]), "trust": run["trust"]})
    tn = ctx.one("select name from tenants where id=%s", (ctx.tenant_id,))["name"]; pr = ctx.one("select slug from projects where id=%s", (run["project_id"],))
    spec = dict(j["spec"])
    env = dict(spec.get("env") or {})
    secret_values = []
    if trusted:
        for sname in spec.get("secrets", []):
            s = ctx.one("select * from secrets where tenant_id=%s and name=%s and env_name is null and (project_id is null or project_id=%s)", (ctx.tenant_id, sname, run["project_id"]))
            if s:
                from .security import decrypt
                val = decrypt(s["ciphertext"]).decode(); env[sname.upper().replace("/", "_")] = val; secret_values.append(val)
    ctx.audit("job.lease", "attempt", a["id"], detail={"runner": b.runner_id, "pool": b.pool}, scope=str(run["project_id"]))
    return {"job": {"attempt_id": str(a["id"]), "run_id": str(run["id"]), "name": j["name"], "n": a["n"], "spec": {**spec, "env": env}, "commit": run["commit"], "trust": run["trust"],
            "repo_url": f"{settings.internal_url}/git/{tn}/{pr['slug']}/{repo['name']}.git", "job_token": jt, "lease_token": ltok, "lease_seconds": settings.lease_seconds,
            "cache_prefix": f"{run['trust']}", "project_id": str(run["project_id"])}}

def _attempt_for(ctx, aid, lease_token):
    a = ctx.one("select * from job_attempts where id=%s and tenant_id=%s", (aid, ctx.tenant_id))
    if not a: ctx.not_found("tentativo")
    if not a["lease_token"] or a["lease_token"] != sha256(lease_token): raise HTTPException(403, "lease token errato")
    return a

class HbIn(BaseModel):
    lease_token: str
@router.post("/v1/runner/attempts/{aid}/heartbeat")
def heartbeat(aid: str, b: HbIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("runner:untrusted") if not (ctx.can("runner:trusted") or ctx.can("runner:infra")) else None
    a = _attempt_for(ctx, aid, b.lease_token)
    if a["status"] != "running": raise HTTPException(409, f"tentativo {a['status']}")
    ctx.x("update job_attempts set lease_expires=now()+make_interval(secs=>%s) where id=%s", (settings.lease_seconds, aid)); return {"ok": True}

class CompleteIn(BaseModel):
    lease_token: str; exit_code: int; log: str = ""; timed_out: bool = False; junit: str | None = None; coverage: str | None = None; coverage_format: str | None = None; analyzers: list[dict] = []; outputs: list[dict] = []

@router.post("/v1/runner/attempts/{aid}/complete")
def complete(aid: str, b: CompleteIn, ctx: Ctx = Depends(ctx_dep)):
    if not (ctx.can("runner:untrusted") or ctx.can("runner:trusted") or ctx.can("runner:infra")): ctx.require("runner:untrusted")
    a = _attempt_for(ctx, aid, b.lease_token)
    run = ctx.one("select * from runs where id=%s", (a["run_id"],)); j = ctx.one("select * from run_jobs where id=%s", (a["job_id"],))
    if a["status"] != "running":
        ctx.audit("job.late_result_ignored", "attempt", aid, outcome="ignored", detail={"status": a["status"], "exit": b.exit_code}, durable=True, scope=str(run["project_id"]))
        ctx.x("update job_attempts set result=result || %s where id=%s", (J({"late_result": {"exit_code": b.exit_code}}), aid)) if False else None
        raise HTTPException(409, "tentativo non più valido: il risultato tardivo non sostituisce quello valido")
    log = redact(b.log)
    ok = b.exit_code == 0 and not b.timed_out
    cause = "timeout" if b.timed_out else ("ok" if ok else "script_failed")
    ctx.x("update job_attempts set status=%s, exit_code=%s, exit_cause=%s, log=%s, finished_at=now(), lease_token=null where id=%s", ("succeeded" if ok else "failed", b.exit_code, cause, log, aid))
    from . import qa
    qa.ingest(ctx, run, a, b.junit, b.coverage, b.coverage_format, b.analyzers)
    # retry on failure
    if not ok and j["retries_left"] > 0:
        ctx.x("update run_jobs set retries_left=retries_left-1, status='queued' where id=%s", (j["id"],)); new_attempt(ctx, run, j["id"], j["spec"])
    else: settle_job(ctx, run, j, "succeeded" if ok else "failed")
    ctx.x("update users set active=false where tenant_id=%s and username=%s", (ctx.tenant_id, f"job-{str(aid)[:12]}"))
    ctx.x("update tokens set revoked_at=now() where user_id in (select id from users where tenant_id=%s and username=%s)", (ctx.tenant_id, f"job-{str(aid)[:12]}"))
    ctx.audit("job.complete", "attempt", aid, outcome="ok" if ok else "failed", detail={"exit": b.exit_code, "cause": cause}, scope=str(run["project_id"]))
    return {"status": "succeeded" if ok else "failed"}

# ---------------- publish (trusted jobs only)
class PublishIn(BaseModel):
    digest: str; repo: str; kind: str = "oci"

@router.post("/v1/runs/{rid}/publish", status_code=201)
def publish(rid: str, b: PublishIn, ctx: Ctx = Depends(ctx_dep)):
    run = ctx.one("select * from runs where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not run: ctx.not_found("run")
    ctx.require("run:publish", run["project_id"])
    if (ctx.token or {}).get("meta", {}).get("run_id") != str(run["id"]): raise HTTPException(403, "il token appartiene a un altro run")
    if run["trust"] != "trusted": raise HTTPException(403, "solo run su codice integrato (fidato) possono pubblicare")
    bad = ctx.q("select name,status from run_jobs where run_id=%s and status in ('failed','skipped','cancelled') and (spec->>'required')::bool is not false", (rid,))
    tests = ctx.q("select name,status from run_jobs where run_id=%s and spec->>'kind'='test' and status<>'succeeded'", (rid,))
    if bad or tests:
        ctx.audit("run.publish_blocked", "run", rid, outcome="denied", detail={"jobs": [dict(x) for x in bad + tests]}, durable=True, scope=str(run["project_id"]))
        raise HTTPException(409, {"message": "pubblicazione bloccata: job obbligatori non riusciti", "jobs": [dict(x) for x in bad + tests]})
    if not ctx.one("select 1 from blobs where tenant_id=%s and digest=%s", (ctx.tenant_id, b.digest)): raise HTTPException(422, "digest non presente nel registry")
    ctx.x("insert into build_outputs values (%s,%s,%s,%s,%s) on conflict do nothing", (ctx.tenant_id, rid, b.digest, b.repo, b.kind))
    from . import attest, sec
    att = attest.create_attestation(ctx, run, b.digest)
    sec.scan_digest(ctx, run["project_id"], b.digest, run_id=run["id"], commit_run=run)
    ctx.x("update occurrences set digest=%s where digest is null and scan_id in (select id from scans where run_id=%s)", (b.digest, run["id"]))      # rapporti di strumenti esterni arrivati prima della pubblicazione
    ctx.audit("artifact.publish", "artifact", b.digest, detail={"run": str(rid), "repo": b.repo}, scope=str(run["project_id"]))
    ctx.emit("registry.candidate_published", b.digest, {"digest": b.digest, "run": str(rid)}, project_id=run["project_id"])
    return {"digest": b.digest, "attestation_builder": att["predicate"]["builder"]["id"]}

# ---------------- secrets
class SecretIn(BaseModel):
    name: str; value: str; project_id: str | None = None; env_name: str | None = None
@router.post("/v1/secrets", status_code=201)
def put_secret(b: SecretIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("secret:manage")
    from .security import encrypt
    ctx.x("insert into secrets(tenant_id,name,ciphertext,project_id,env_name) values (%s,%s,%s,%s,%s) on conflict (tenant_id,name) do update set ciphertext=excluded.ciphertext, project_id=excluded.project_id, env_name=excluded.env_name",
          (ctx.tenant_id, b.name, encrypt(b.value), b.project_id, b.env_name))
    ctx.audit("secret.put", "secret", b.name, detail={"env": b.env_name}); return {"ok": True}

@router.get("/v1/secrets/{name:path}")
def get_secret(name: str, ctx: Ctx = Depends(ctx_dep)):
    s = ctx.one("select * from secrets where tenant_id=%s and name=%s", (ctx.tenant_id, name))
    if not s: ctx.not_found("segreto")
    ok = False
    if s["env_name"]:
        env = ctx.token.get("env_id") and ctx.one("select name from environments where id=%s", (ctx.token["env_id"],))
        ok = bool(env and env["name"] == s["env_name"] and ctx.can("agent:sync", ctx.token.get("project_id")))
    else: ok = ctx.can("secret:build", ctx.token.get("project_id")) and (s["project_id"] is None or s["project_id"] == ctx.token.get("project_id"))
    if not ok:
        ctx.audit("secret.denied", "secret", name, outcome="denied", durable=True); raise HTTPException(403, "accesso al segreto negato")
    from .security import decrypt
    ctx.audit("secret.read", "secret", name); return {"value": decrypt(s["ciphertext"]).decode()}
