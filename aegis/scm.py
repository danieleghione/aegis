"""Source control: Git smart-HTTP/SSH, branch protection, merge requests bound to Git revisions (SCM-01/02)."""
import base64, hashlib, os, pathlib, re, subprocess, tempfile, uuid
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
from .core import AegisRoute, Ctx, ctx_dep, project_of, now
from .db import J
from .config import settings
from .iam import jsonable

router = APIRouter(route_class=AegisRoute)
ZERO = "0" * 40
HOOK = """#!/bin/sh
zero=0000000000000000000000000000000000000000
empty=0; [ -z "$(git for-each-ref --count=1 refs/heads)" ] && empty=1
while read old new ref; do
  case " $AEGIS_PROTECTED " in *" $ref "*)
    if [ "$old" = "$zero" ] && [ "$empty" = 1 ]; then :; else
      echo "aegis: il ramo $ref e' protetto: push diretto, force push e cancellazione non consentiti (usare una merge request)" >&2; exit 1; fi;;
  esac
  case "$ref" in refs/tags/*) if [ "$old" != "$zero" ]; then echo "aegis: i tag esistenti sono immutabili" >&2; exit 1; fi;; esac
  [ -n "$AEGIS_PUSHLOG" ] && echo "$old $new $ref" >> "$AEGIS_PUSHLOG"
done
exit 0
"""

def git(path, *args, check=True, env=None, input=None):
    e = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", **(env or {})}
    r = subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True, env=e, input=input)
    if check and r.returncode != 0: raise HTTPException(422, f"git {args[0]}: {r.stderr.strip()[:300]}")
    return r.stdout.strip()

def init_bare(path):
    pathlib.Path(path).mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(path)], check=True)
    git(path, "config", "http.receivepack", "true"); git(path, "config", "uploadpack.allowAnySHA1InWant", "true")
    h = pathlib.Path(path) / "hooks" / "pre-receive"; h.write_text(HOOK); h.chmod(0o755)

def repo_by_id(ctx, rid, perm=None):
    try: r = ctx.one("select * from repos where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    except Exception: r = None
    if not r: ctx.not_found("repository")
    if perm: ctx.require(perm, r["project_id"])
    from .storage import ensure_repo_local
    ensure_repo_local(r)                                  # repository directory lost (new host, lost volume)? rebuilt from its encrypted bundle in S3
    return r

class RepoIn(BaseModel):
    name: str; default_branch: str = "main"; mirror_url: str | None = None

@router.post("/v1/projects/{pref}/repos", status_code=201)
def create_repo(pref: str, b: RepoIn, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("repo:create", p["id"]) if not ctx.can("repo:write", p["id"]) else None
    if not re.match(r"^[A-Za-z0-9_.-]+$", b.name): raise HTTPException(422, "nome repository non valido")
    path = settings.repos_dir / str(ctx.tenant_id) / f"{uuid.uuid4()}.git"
    if b.mirror_url:
        if b.mirror_url.startswith("-"): raise HTTPException(422, "url non valido")
        scheme = b.mirror_url.split("://", 1)[0].lower() if "://" in b.mirror_url else "local"
        if scheme not in ("https", "ssh", "git") and not (scheme in ("local", "file") and os.environ.get("AEGIS_ALLOW_LOCAL_MIRROR") == "1"):
            raise HTTPException(422, "sorgente di importazione non ammessa: usare https/ssh/git (i percorsi locali del server sono vietati)")
        path.parent.mkdir(parents=True, exist_ok=True)
        r = subprocess.run(["git", "clone", "-q", "--mirror", "--", b.mirror_url, str(path)], capture_output=True, text=True)
        if r.returncode: raise HTTPException(422, f"importazione fallita: {r.stderr[:200]}")
        git(path, "config", "http.receivepack", "true"); git(path, "config", "uploadpack.allowAnySHA1InWant", "true")
        h = path / "hooks" / "pre-receive"; h.write_text(HOOK); h.chmod(0o755)
    else: init_bare(path)
    row = ctx.one("insert into repos(tenant_id,project_id,name,path,default_branch,protected,mirror_of) values (%s,%s,%s,%s,%s,%s,%s) returning *",
                  (ctx.tenant_id, p["id"], b.name, str(path), b.default_branch, [f"refs/heads/{b.default_branch}"], b.mirror_url))
    ctx.audit("repo.create", "repo", row["id"], detail={"name": b.name, "mirror": bool(b.mirror_url)}, scope=str(p["id"]))
    return jsonable(row)

@router.get("/v1/projects/{pref}/repos")
def list_repos(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("project:read", p["id"])      # names are metadata: whoever sees the project sees its repositories (not their content)
    return jsonable(ctx.q("select id,name,default_branch,protected,mirror_of,project_id from repos where tenant_id=%s and project_id=%s", (ctx.tenant_id, p["id"])))

@router.get("/v1/repos/{rid}/refs")
def refs(rid: str, ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read")
    out = git(r["path"], "for-each-ref", "--format=%(refname) %(objectname)", check=False)
    return {ln.split()[0]: ln.split()[1] for ln in out.splitlines() if ln}

@router.get("/v1/repos/{rid}/diff")
def diff(rid: str, base: str, head: str, ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read")
    if base.startswith("-") or head.startswith("-"): raise HTTPException(422, "rif non valido")
    return {"diff": git(r["path"], "diff", f"{base}...{head}", "--")}

@router.get("/v1/repos/{rid}/log")
def log(rid: str, ref: str = "HEAD", n: int = 50, ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read")
    if ref.startswith("-"): raise HTTPException(422, "rif non valido")
    out = git(r["path"], "log", f"-{min(n,500)}", "--format=%H%x09%an%x09%ae%x09%aI%x09%s", ref, "--", check=False)
    return [dict(zip(("sha", "author", "email", "date", "subject"), l.split("\t"))) for l in out.splitlines()]

@router.get("/v1/repos/{rid}/pushes")
def pushes(rid: str, ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read")
    return jsonable(ctx.q("select p.*, u.username as pusher from push_log p left join users u on u.id=p.pusher_id where p.repo_id=%s order by p.id desc limit 200", (r["id"],)))

@router.post("/v1/repos/{rid}/protect")
def protect(rid: str, branches: list[str], ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read"); ctx.require("policy:manage", r["project_id"]) if not ctx.can("user:manage") else None
    ctx.x("update repos set protected=%s where id=%s", ([f"refs/heads/{b}" if not b.startswith("refs/") else b for b in branches], rid)); ctx.audit("repo.protect", "repo", rid, detail={"branches": branches}); return {"ok": True}

class SshKeyIn(BaseModel):
    title: str; public_key: str
@router.post("/v1/ssh-keys", status_code=201)
def add_ssh_key(b: SshKeyIn, ctx: Ctx = Depends(ctx_dep)):
    parts = b.public_key.split()
    if len(parts) < 2: raise HTTPException(422, "chiave pubblica non valida")
    fp = hashlib.sha256(base64.b64decode(parts[1])).hexdigest()
    ctx.x("insert into ssh_keys(tenant_id,user_id,title,public_key,fingerprint) values (%s,%s,%s,%s,%s)", (ctx.tenant_id, ctx.uid, b.title, " ".join(parts[:2]), fp))
    ctx.audit("sshkey.add", "user", ctx.uid, detail={"fp": fp}); return {"fingerprint": fp}

# ---------- smart HTTP
def authorize_git(ctx, repo, write):
    ctx.require("repo:write" if write else "repo:read", repo["project_id"])

@router.api_route("/git/{tenant_name}/{pslug}/{rname}.git/{rest:path}", methods=["GET", "POST"])
async def git_http(tenant_name: str, pslug: str, rname: str, rest: str, request: Request, ctx: Ctx = Depends(ctx_dep)):
    tn = ctx.one("select name from tenants where id=%s", (ctx.tenant_id,))["name"]
    p = ctx.one("select * from projects where tenant_id=%s and slug=%s", (ctx.tenant_id, pslug))
    r = p and ctx.one("select * from repos where tenant_id=%s and project_id=%s and name=%s", (ctx.tenant_id, p["id"], rname))
    if tn != tenant_name or not r: raise HTTPException(404, "repository non trovato")
    from .storage import ensure_repo_local
    ensure_repo_local(r)                                  # clone/fetch/push of a repository whose directory was lost: rebuilt from S3 first
    write = rest.endswith("git-receive-pack") or request.query_params.get("service") == "git-receive-pack"
    authorize_git(ctx, r, write)
    body = await request.body()
    pushlog = tempfile.mktemp(prefix="aegis-push-")
    env = {"GIT_PROJECT_ROOT": str(pathlib.Path(r["path"]).parent), "GIT_HTTP_EXPORT_ALL": "1", "PATH_INFO": f"/{pathlib.Path(r['path']).name}/{rest}",
           "REQUEST_METHOD": request.method, "QUERY_STRING": request.url.query, "CONTENT_TYPE": request.headers.get("content-type", ""), "CONTENT_LENGTH": str(len(body)),
           "REMOTE_USER": ctx.user["username"], "REMOTE_ADDR": request.client.host if request.client else "", "AEGIS_PROTECTED": " ".join(r["protected"]), "AEGIS_PUSHLOG": pushlog,
           "HTTP_GIT_PROTOCOL": request.headers.get("git-protocol", ""), "PATH": os.environ["PATH"], "GIT_COMMITTER_NAME": "aegis", "GIT_COMMITTER_EMAIL": "aegis@localhost"}
    if request.headers.get("content-encoding"): env["HTTP_CONTENT_ENCODING"] = request.headers["content-encoding"]
    def run():
        return subprocess.run(["git", "http-backend"], input=body, capture_output=True, env=env)
    res = await run_in_threadpool(run)
    head, _, payload = res.stdout.partition(b"\r\n\r\n")
    if not _: head, _, payload = res.stdout.partition(b"\n\n")
    status, hdrs = 200, {}
    for ln in head.decode(errors="replace").splitlines():
        k, _, v = ln.partition(":")
        if k.lower() == "status": status = int(v.strip().split()[0])
        elif k.lower() not in ("content-length",): hdrs[k] = v.strip()
    if write and os.path.exists(pushlog):
        for ln in open(pushlog).read().splitlines():
            old, new, ref = ln.split(" ", 2)
            author = git(r["path"], "log", "-1", "--format=%an <%ae>", new, check=False) if new != ZERO else ""
            ctx.x("insert into push_log(tenant_id,repo_id,pusher_id,ref,old,new,commit_author) values (%s,%s,%s,%s,%s,%s,%s)", (ctx.tenant_id, r["id"], ctx.uid, ref, old, new, author))
            ctx.audit("git.push", "repo", r["id"], detail={"ref": ref, "old": old, "new": new, "declared_author": author}, scope=str(r["project_id"]))
            ctx.emit("scm.push", r["id"], {"ref": ref, "new": new, "pusher": ctx.user["username"]}, project_id=r["project_id"])
            from . import ci
            ci.on_push(ctx, r, ref, new)
        os.unlink(pushlog)
    elif write and res.returncode == 0 and request.method == "POST" and b"report-status" in body[:2000] and b"ng " in payload:
        ctx.audit("git.push_rejected", "repo", r["id"], outcome="denied", durable=True)
    request.state.commit_on_error = True
    return Response(content=payload, status_code=status, headers=hdrs)

# ---------- merge requests
class ChangeIn(BaseModel):
    title: str; reason: str | None = None; itsm: dict = {}
@router.post("/v1/projects/{pref}/changes", status_code=201)
def new_change(pref: str, b: ChangeIn, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("change:write", p["id"])
    r = ctx.one("insert into changes(tenant_id,project_id,title,reason,itsm,created_by) values (%s,%s,%s,%s,%s,%s) returning *", (ctx.tenant_id, p["id"], b.title, b.reason, J(b.itsm), ctx.uid))
    ctx.audit("change.create", "change", r["id"]); return jsonable(r)

class MRIn(BaseModel):
    title: str; source_branch: str; target_branch: str = "main"; change_id: str | None = None; reason: str | None = None; required_checks: list[str] = ["ci"]; auto_merge: bool = False; auto_validate: bool = True

def resolve(path, ref):
    return git(path, "rev-parse", "--verify", "-q", ref + "^{commit}", check=False)

@router.post("/v1/repos/{rid}/merge-requests", status_code=201)
def create_mr(rid: str, b: MRIn, ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "mr:create")
    if not b.change_id and not b.reason: raise HTTPException(422, "la merge request richiede un ticket/change o una motivazione")
    if b.change_id:
        if not ctx.one("select 1 from changes where id=%s and tenant_id=%s", (b.change_id, ctx.tenant_id)): ctx.not_found("change")
    elif b.reason:
        c = ctx.one("insert into changes(tenant_id,project_id,title,reason,created_by) values (%s,%s,%s,%s,%s) returning id", (ctx.tenant_id, r["project_id"], b.title, b.reason, ctx.uid)); b.change_id = str(c["id"])
    head, base = resolve(r["path"], f"refs/heads/{b.source_branch}"), resolve(r["path"], f"refs/heads/{b.target_branch}")
    if not head or not base: raise HTTPException(422, "ramo sorgente o destinazione inesistente")
    m = ctx.one("""insert into merge_requests(tenant_id,repo_id,change_id,title,source_branch,target_branch,head_commit,base_commit,author_id,required_checks,auto_merge)
        values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *""", (ctx.tenant_id, rid, b.change_id, b.title, b.source_branch, b.target_branch, head, base, ctx.uid, b.required_checks, b.auto_merge))
    ctx.audit("mr.create", "merge_request", m["id"], detail={"auto_merge": b.auto_merge}, scope=str(r["project_id"])); ctx.emit("scm.mr_opened", m["id"], {"title": b.title, "head": head}, project_id=r["project_id"])
    out = jsonable(m)
    if b.auto_validate and ctx.can("run:create", r["project_id"]):             # the checks start by themselves: nobody has to remember to press «Valida»
        try: out["validation"] = validate(str(m["id"]), ctx)
        except HTTPException as e: out["validation_error"] = str(e.detail)
    return out

def refresh_mr(ctx, m, r):
    """Re-resolve head/base; a new head invalidates previous approvals and checks."""
    head, base = resolve(r["path"], f"refs/heads/{m['source_branch']}"), resolve(r["path"], f"refs/heads/{m['target_branch']}")
    if head and head != m["head_commit"]:
        ctx.x("update merge_requests set head_commit=%s, base_commit=%s, version=version+1 where id=%s", (head, base, m["id"]))
        ctx.audit("mr.head_changed", "merge_request", m["id"], detail={"old": m["head_commit"], "new": head}, scope=str(r["project_id"]))
        m = ctx.one("select * from merge_requests where id=%s", (m["id"],))
    elif base and base != m["base_commit"] and m["state"] == "open":
        ctx.x("update merge_requests set base_commit=%s, version=version+1 where id=%s", (base, m["id"])); m = ctx.one("select * from merge_requests where id=%s", (m["id"],))
    return m

def mr_state(ctx, m, r):
    reviews = ctx.q("select * from mr_reviews where mr_id=%s order by created_at", (m["id"],))
    latest = {}
    for v in reviews: latest[v["reviewer_id"]] = v
    valid_appr = [v for v in latest.values() if v["decision"] == "approve" and v["head_commit"] == m["head_commit"] and v["reviewer_id"] != m["author_id"]]
    checks = {}
    for c in ctx.q("select * from mr_checks where mr_id=%s order by created_at", (m["id"],)): checks[c["name"]] = c
    missing = []
    for name in m["required_checks"]:
        c = checks.get(name)
        if not c: missing.append({"check": name, "reason": "assente"})
        elif c["head_commit"] != m["head_commit"]: missing.append({"check": name, "reason": "riferito a una testa obsoleta"})
        elif c["base_commit"] != m["base_commit"]: missing.append({"check": name, "reason": "base cambiata: rieseguire sul risultato integrato"})
        elif c["status"] != "success": missing.append({"check": name, "reason": f"stato {c['status']}"})
    return {"approvals": len(valid_appr), "stale_reviews": len(latest) - len(valid_appr), "blocking": missing}

@router.get("/v1/merge-requests/{mid}")
def get_mr(mid: str, ctx: Ctx = Depends(ctx_dep)):
    m = ctx.one("select * from merge_requests where id=%s and tenant_id=%s", (mid, ctx.tenant_id))
    if not m: ctx.not_found("merge request")
    r = repo_by_id(ctx, m["repo_id"], "repo:read"); m = refresh_mr(ctx, m, r)
    return {**jsonable(m), "state_detail": mr_state(ctx, m, r)}

@router.get("/v1/projects/{pref}/merge-requests")
def list_mrs(pref: str, state: str | None = None, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("repo:read", p["id"])
    return jsonable(ctx.q("select m.* from merge_requests m join repos r on r.id=m.repo_id where m.tenant_id=%s and r.project_id=%s and (%s::text is null or m.state=%s) order by m.created_at desc", (ctx.tenant_id, p["id"], state, state)))

class ReviewIn(BaseModel):
    decision: str
@router.post("/v1/merge-requests/{mid}/reviews", status_code=201)
def review(mid: str, b: ReviewIn, ctx: Ctx = Depends(ctx_dep)):
    m = ctx.one("select * from merge_requests where id=%s and tenant_id=%s", (mid, ctx.tenant_id))
    if not m: ctx.not_found("merge request")
    r = repo_by_id(ctx, m["repo_id"]); ctx.require("mr:approve", r["project_id"])
    if b.decision not in ("approve", "reject"): raise HTTPException(422, "decisione non valida")
    if m["author_id"] == ctx.uid: ctx.audit("mr.self_review_denied", "merge_request", mid, outcome="denied", durable=True); raise HTTPException(403, "l'autore non può approvare la propria modifica")
    m = refresh_mr(ctx, m, r)
    ctx.x("insert into mr_reviews(tenant_id,mr_id,reviewer_id,decision,head_commit) values (%s,%s,%s,%s,%s)", (ctx.tenant_id, mid, ctx.uid, b.decision, m["head_commit"]))
    ctx.audit(f"mr.review.{b.decision}", "merge_request", mid, detail={"head": m["head_commit"]}, scope=str(r["project_id"])); return {"head_commit": m["head_commit"]}

def integrate(r, m):
    """Compute integrated merge result (tree + commit) of head onto the current target tip, without a worktree."""
    base = resolve(r["path"], f"refs/heads/{m['target_branch']}")
    mt = subprocess.run(["git", "-C", r["path"], "merge-tree", "--write-tree", base, m["head_commit"]], capture_output=True, text=True)
    if mt.returncode != 0: return None, base, mt.stdout.strip()[:500]
    tree = mt.stdout.splitlines()[0].strip()
    # DETERMINISTIC: same head + same base always give the same integrated commit (date = the later parent's), so repeating «validate» can never invalidate a run already made
    ts = max(int(git(r["path"], "show", "-s", "--format=%ct", x).strip() or 0) for x in (base, m["head_commit"])); stamp = f"{ts} +0000"
    env = {**os.environ, "GIT_AUTHOR_NAME": "aegis", "GIT_AUTHOR_EMAIL": "aegis@localhost", "GIT_COMMITTER_NAME": "aegis", "GIT_COMMITTER_EMAIL": "aegis@localhost", "GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp}
    c = subprocess.run(["git", "-C", r["path"], "commit-tree", tree, "-p", base, "-p", m["head_commit"], "-m", f"Merge {m['source_branch']} into {m['target_branch']} (MR {m['id']})"], capture_output=True, text=True, env=env)
    return c.stdout.strip(), base, None

@router.post("/v1/merge-requests/{mid}/validate", status_code=202)
def validate(mid: str, ctx: Ctx = Depends(ctx_dep)):
    """Create a CI run on the *integrated result* (head merged on current base)."""
    m = ctx.one("select * from merge_requests where id=%s and tenant_id=%s", (mid, ctx.tenant_id))
    if not m: ctx.not_found("merge request")
    r = repo_by_id(ctx, m["repo_id"]); ctx.require("run:create", r["project_id"])
    m = refresh_mr(ctx, m, r)
    commit, base, err = integrate(r, m)
    if not commit: raise HTTPException(409, f"conflitto di integrazione con la base: {err}")
    git(r["path"], "update-ref", f"refs/aegis/merge/{m['id']}", commit)
    ctx.x("update merge_requests set base_commit=%s where id=%s", (base, mid))
    from . import ci
    run = ci.create_run(ctx, r, commit, trigger="merge_request", trust="proposed", mr_id=m["id"], event_key=f"mr:{mid}:{m['head_commit']}:{base}", pipeline_ref=m["head_commit"])
    return {"run_id": str(run["id"]), "integrated_commit": commit, "base": base}

def record_check(ctx, run, status):
    if not run["mr_id"]: return
    m = ctx.one("select * from merge_requests where id=%s", (run["mr_id"],))
    r = ctx.one("select * from repos where id=%s", (m["repo_id"],))
    integ = resolve(r["path"], f"refs/aegis/merge/{m['id']}")
    if integ != run["commit"]: return   # run was for an older integration
    # recover which (head, base) the integrated commit was built from: parents
    parents = git(r["path"], "rev-list", "--parents", "-n1", run["commit"]).split()[1:]
    ctx.x("insert into mr_checks(tenant_id,mr_id,name,head_commit,base_commit,status,run_id) values (%s,%s,'ci',%s,%s,%s,%s)", (m["tenant_id"], m["id"], parents[1], parents[0], status, run["id"]))

@router.post("/v1/merge-requests/{mid}/merge")
def merge(mid: str, ctx: Ctx = Depends(ctx_dep)):
    m = ctx.one("select * from merge_requests where id=%s and tenant_id=%s", (mid, ctx.tenant_id))
    if not m: ctx.not_found("merge request")
    r = repo_by_id(ctx, m["repo_id"]); ctx.require("mr:approve", r["project_id"]) if not ctx.can("repo:write", r["project_id"]) else None
    return _merge_core(ctx, m, r)

def _merge_core(ctx, m, r, auto=False):
    mid = str(m["id"])
    if m["state"] != "open": raise HTTPException(409, "merge request non aperta")
    m = refresh_mr(ctx, m, r)
    st = mr_state(ctx, m, r)
    block = list(st["blocking"])
    if st["approvals"] < 1: block.append({"check": "review", "reason": "nessuna approvazione valida sulla testa corrente"})
    integ = resolve(r["path"], f"refs/aegis/merge/{m['id']}")
    tip = resolve(r["path"], f"refs/heads/{m['target_branch']}")
    if not integ: block.append({"check": "ci", "reason": "risultato integrato non ancora validato"})
    else:
        parents = git(r["path"], "rev-list", "--parents", "-n1", integ).split()[1:]
        if parents[0] != tip or parents[1] != m["head_commit"]: block.append({"check": "ci", "reason": "il risultato validato non corrisponde a testa/base correnti"})
    if block:
        ctx.audit("mr.merge_blocked", "merge_request", mid, outcome="denied", detail={"blocking": block}, durable=True)
        raise HTTPException(409, {"message": "merge bloccato", "blocking": block})
    # compare-and-swap fast-forward to exactly the validated commit
    res = subprocess.run(["git", "-C", r["path"], "update-ref", f"refs/heads/{m['target_branch']}", integ, tip], capture_output=True, text=True)
    if res.returncode: raise HTTPException(409, "il ramo di destinazione è cambiato durante il merge")
    ctx.x("update merge_requests set state='merged', merged_commit=%s, version=version+1 where id=%s", (integ, mid))
    ctx.audit("mr.merge", "merge_request", mid, detail={"commit": integ, "head": m["head_commit"], "approvers": st["approvals"], "automatic": auto}, scope=str(r["project_id"]))
    ctx.emit("scm.mr_merged", mid, {"commit": integ}, project_id=r["project_id"])
    out = {"merged_commit": integ}
    try:                                                                          # the trusted pipeline (build, SBOM, provenance) starts by itself on the merged code
        from . import ci
        run = ci.create_run(ctx, r, integ, trigger="merge", event_key=f"merge:{mid}"); out["run_id"] = str(run["id"])
    except HTTPException as e: ctx.audit("mr.post_merge_run_failed", "merge_request", mid, outcome="failed", detail={"reason": str(e.detail)[:300]}, scope=str(r["project_id"]))
    return out

def auto_merge_tick(ctx):
    """Worker duty: open requests flagged auto_merge are validated again if the base moved and merged as soon as they are approved and green."""
    done = 0
    for m in ctx.q("select * from merge_requests where tenant_id=%s and state='open' and auto_merge", (ctx.tenant_id,)):
        r = ctx.one("select * from repos where id=%s", (m["repo_id"],))
        try:
            m = refresh_mr(ctx, m, r); st = mr_state(ctx, m, r)
            integ = resolve(r["path"], f"refs/aegis/merge/{m['id']}"); tip = resolve(r["path"], f"refs/heads/{m['target_branch']}")
            fresh = False
            if integ:
                parents = git(r["path"], "rev-list", "--parents", "-n1", integ).split()[1:]; fresh = parents[0] == tip and parents[1] == m["head_commit"]
            if not fresh and not ctx.one("select 1 from runs where mr_id=%s and status='running'", (m["id"],)):
                if not ctx.one("select 1 from runs where mr_id=%s and event_key like %s", (m["id"], f"mr:{m['id']}:{m['head_commit']}:{tip}")):
                    commit, base, err = integrate(r, m)
                    if commit:
                        git(r["path"], "update-ref", f"refs/aegis/merge/{m['id']}", commit); ctx.x("update merge_requests set base_commit=%s where id=%s", (base, m["id"]))
                        from . import ci
                        ci.create_run(ctx, r, commit, trigger="merge_request", trust="proposed", mr_id=m["id"], event_key=f"mr:{m['id']}:{m['head_commit']}:{base}", pipeline_ref=m["head_commit"])
                continue
            if st["approvals"] >= 1 and not st["blocking"] and fresh: _merge_core(ctx, m, r, auto=True); done += 1
        except HTTPException: continue
    return done

# ---------- web editor: browse + commit from the browser (same rules as a push)
import tempfile as _tf
PATH_RE = re.compile(r"^[A-Za-z0-9._][A-Za-z0-9._/ -]{0,199}$")

@router.get("/v1/repos/{rid}/tree")
def tree(rid: str, ref: str = "main", ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read")
    if ref.startswith("-"): raise HTTPException(422, "rif non valido")
    out = git(r["path"], "ls-tree", "-r", "--name-only", ref, check=False)
    return {"ref": ref, "files": [f for f in out.splitlines() if f]}

@router.get("/v1/repos/{rid}/file")
def file_content(rid: str, path: str, ref: str = "main", ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read")
    if ref.startswith("-") or ".." in path.split("/"): raise HTTPException(422, "percorso o rif non valido")
    p = subprocess.run(["git", "-C", r["path"], "show", f"{ref}:{path}"], capture_output=True)
    if p.returncode: raise HTTPException(404, "file non trovato")
    return {"path": path, "ref": ref, "content": p.stdout.decode("utf-8", errors="replace")}

class CommitIn(BaseModel):
    branch: str; message: str; files: dict[str, str | None]; from_branch: str | None = None

@router.post("/v1/repos/{rid}/commits", status_code=201)
def web_commit(rid: str, b: CommitIn, ctx: Ctx = Depends(ctx_dep)):
    """Create a commit from the browser. Rules identical to `git push`: protected branches only via merge request (except the very first commit of an empty repository)."""
    r = repo_by_id(ctx, rid, "repo:write")
    if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", b.branch) or b.branch.startswith(("-", "/")) or ".." in b.branch: raise HTTPException(422, "nome ramo non valido")
    if not b.message.strip(): raise HTTPException(422, "messaggio di commit obbligatorio")
    if not b.files: raise HTTPException(422, "nessun file da salvare")
    ref = f"refs/heads/{b.branch}"; path = r["path"]
    empty = not git(path, "for-each-ref", "--count=1", "refs/heads", check=False)
    tip = resolve(path, ref)
    if ref in r["protected"] and not (empty and b.branch == r["default_branch"]):
        ctx.audit("git.push_rejected", "repo", rid, outcome="denied", detail={"ref": ref, "via": "web"}, durable=True)
        raise HTTPException(403, f"il ramo {b.branch} è protetto: crea un ramo e apri una merge request")
    parent = tip
    if not tip and not empty:
        src = b.from_branch or r["default_branch"]; parent = resolve(path, f"refs/heads/{src}")
        if not parent: raise HTTPException(422, f"ramo di partenza '{src}' inesistente")
    ident = ctx.user["display_name"] or ctx.user["username"]
    env = {**os.environ, "GIT_INDEX_FILE": _tf.mktemp(prefix="aegis-web-"), "GIT_AUTHOR_NAME": ident, "GIT_AUTHOR_EMAIL": f"{ctx.user['username']}@aegis.local", "GIT_COMMITTER_NAME": ident, "GIT_COMMITTER_EMAIL": f"{ctx.user['username']}@aegis.local"}
    def g(*a, inp=None): 
        x = subprocess.run(["git", "-C", path, *a], capture_output=True, text=True, env=env, input=inp)
        if x.returncode: raise HTTPException(422, f"git {a[0]}: {x.stderr.strip()[:200]}")
        return x.stdout.strip()
    try:
        if parent: g("read-tree", parent)
        for p, content in b.files.items():
            if not PATH_RE.match(p) or ".." in p.split("/") or p.split("/")[0] == ".git" or p.endswith("/"): raise HTTPException(422, f"percorso non valido: {p}")
            if content is None: g("update-index", "--index-info", inp=f"0 {'0' * 40}\t{p}\n")      # mode 0 = remove (works in a bare repository)
            else:
                if len(content) > 1_000_000: raise HTTPException(422, f"{p}: file troppo grande (max 1 MB)")
                blob = g("hash-object", "-w", "--stdin", inp=content); g("update-index", "--add", "--cacheinfo", f"100644,{blob},{p}")
        tree_ = g("write-tree")
        new = g(*(["commit-tree", tree_, "-m", b.message] + (["-p", parent] if parent else [])))
        subprocess.run(["git", "-C", path, "update-ref", ref, new, tip or ZERO], check=True, capture_output=True)
    finally:
        try: os.unlink(env["GIT_INDEX_FILE"])
        except OSError: pass
    ctx.x("insert into push_log(tenant_id,repo_id,pusher_id,ref,old,new,commit_author) values (%s,%s,%s,%s,%s,%s,%s)", (ctx.tenant_id, rid, ctx.uid, ref, tip or ZERO, new, f"{ident} <{ctx.user['username']}@aegis.local>"))
    ctx.audit("git.push", "repo", rid, detail={"ref": ref, "old": tip or ZERO, "new": new, "via": "web-editor", "declared_author": ident}, scope=str(r["project_id"]))
    ctx.emit("scm.push", rid, {"ref": ref, "new": new, "pusher": ctx.user["username"]}, project_id=r["project_id"])
    from . import ci
    run = ci.on_push(ctx, r, ref, new)
    return {"commit": new, "branch": b.branch, "run_id": str(run["id"]) if run else None}
