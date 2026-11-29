"""«Easy» layer: the few things a person actually needs to do next, and one-button versions of multi-step procedures.
Nothing here bypasses a control: every action calls the same functions (and the same permission/segregation checks) as the detailed screens."""
import re
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, project_of
from . import cd, scm, kubetarget, kube

router = APIRouter(route_class=AegisRoute)

# ---------------------------------------------------------------- «Oggi»: what needs YOU, with the button to do it
def _task(kind, title, detail, label, method=None, path=None, body=None, goto=None, otp=False, tone="todo"):
    return {"kind": kind, "title": title, "detail": detail, "tone": tone, "action": {"label": label, "method": method, "path": path, "body": body, "goto": goto, "needs_otp": otp}}

def _next_version(ctx, pid):
    best = (0, 0, 0)
    for r in ctx.q("select version from releases where tenant_id=%s and project_id=%s", (ctx.tenant_id, pid)):
        m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", r["version"])
        if m: best = max(best, tuple(int(x) for x in m.groups()))
    return "1.0.0" if best == (0, 0, 0) else f"{best[0]}.{best[1]}.{best[2] + 1}"

@router.get("/v1/projects/{pref}/today")
def today(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); pid = p["id"]; T = []
    can = lambda perm: ctx.can(perm, pid)
    # --- niente repository: il primo passo
    if can("repo:create") and not ctx.one("select 1 from repos where tenant_id=%s and project_id=%s", (ctx.tenant_id, pid)):
        T.append(_task("repo", "Crea il repository dove scrivere il codice", "Un progetto ha bisogno di almeno un repository: lo chiamo «app».", "Crea il repository", "POST", f"/v1/projects/{pref}/repos", {"name": "app"}))
    # --- revisione del codice
    if can("mr:approve"):
        for m in ctx.q("select m.*, r.name rname, u.username author from merge_requests m join repos r on r.id=m.repo_id left join users u on u.id=m.author_id where m.tenant_id=%s and r.project_id=%s and m.state='open' and m.author_id is distinct from %s order by m.created_at", (ctx.tenant_id, pid, ctx.uid)):
            mine = ctx.one("select 1 from mr_reviews where mr_id=%s and reviewer_id=%s and head_commit=%s and decision='approve'", (m["id"], ctx.uid, m["head_commit"]))
            if not mine: T.append(_task("review", f"Revisiona «{m['title']}»", f"{m['author'] or 'qualcuno'} propone di portare {m['source_branch']} in {m['target_branch']} ({m['rname']}).", "Approva", "POST", f"/v1/merge-requests/{m['id']}/reviews", {"decision": "approve"}))
    # --- le mie modifiche
    if can("mr:create"):
        for m in ctx.q("select m.*, r.name rname from merge_requests m join repos r on r.id=m.repo_id where m.tenant_id=%s and r.project_id=%s and m.state='open' and m.author_id=%s order by m.created_at", (ctx.tenant_id, pid, ctx.uid)):
            rr = ctx.one("select * from repos where id=%s", (m["repo_id"],)); st = scm.mr_state(ctx, scm.refresh_mr(ctx, m, rr), rr)
            if m["auto_merge"]: T.append(_task("waiting", f"«{m['title']}» si unirà da sola", "È in attesa di approvazione e controlli verdi: l'unione avviene automaticamente.", "Apri", goto="mr", tone="wait"))
            elif st["approvals"] >= 1 and not st["blocking"]: T.append(_task("merge", f"«{m['title']}» è approvata", "Controlli verdi e approvazione presente: si può unire.", "Unisci", "POST", f"/v1/merge-requests/{m['id']}/merge"))
            elif any(b["check"] == "ci" and b["reason"] in ("assente", "risultato integrato non ancora validato") for b in st["blocking"]): T.append(_task("validate", f"Avvia i controlli di «{m['title']}»", "Non sono ancora partiti sul risultato dell'unione.", "Avvia controlli", "POST", f"/v1/merge-requests/{m['id']}/validate"))
            else: T.append(_task("waiting", f"«{m['title']}» attende la revisione", "; ".join(f"{b['check']}: {b['reason']}" for b in st["blocking"]) or "In attesa di una persona che la approvi.", "Apri", goto="mr", tone="wait"))
    # --- dal codice alla release
    envs = ctx.q("select * from environments where tenant_id=%s and project_id=%s order by case kind when 'test' then 0 when 'dev' then 1 else 2 end, name", (ctx.tenant_id, pid))
    if can("release:create"):
        for run in ctx.q("select r.* from runs r where r.tenant_id=%s and r.project_id=%s and r.trust='trusted' and r.status='succeeded' and not exists (select 1 from releases x where x.run_id=r.id) and exists (select 1 from build_outputs b where b.run_id=r.id) order by r.created_at desc limit 1", (ctx.tenant_id, pid)):
            first = next((e for e in envs if e["kind"] in ("test", "dev")), None)
            T.append(_task("release", f"Il codice {run['commit'][:7]} è pronto per essere rilasciato", f"Crea la release {_next_version(ctx, pid)}" + (f" e portala in «{first['name']}»." if first and can("promote:request") else "."), f"Rilascia{(' in ' + first['name']) if first else ''}", "POST", f"/v1/projects/{pref}/quick-release", {"run_id": str(run["id"]), "env_id": str(first["id"]) if first else None}))
    # --- promozioni da approvare (non le mie)
    if can("promote:approve"):
        for pr in ctx.q("select p.*, r.version, e.name env from promotions p join releases r on r.id=p.release_id join environments e on e.id=p.env_id where p.tenant_id=%s and p.project_id=%s and p.state='awaiting_approval' and p.requested_by is distinct from %s", (ctx.tenant_id, pid, ctx.uid)):
            T.append(_task("approve", f"Autorizza la release {pr['version']} in «{pr['env']}»", "Serve il codice a 6 cifre della tua app: chi l'ha richiesta non può autorizzarla.", "Autorizza", "POST", "/v1/approvals", {"promotion_id": str(pr["id"]), "input_hash": pr["input_hash"], "decision": "approve"}, otp=True))
    # --- ambienti
    if can("env:manage") or can("cluster:manage"):
        for e in envs:
            if e["driver"] == "kubernetes":
                kc = ctx.one("select 1 from vault_secrets where env_id=%s and kind='kubeconfig'", (e["id"],))
                if not kc: T.append(_task("connect", f"Collega «{e['name']}» al cluster", "Incolla il kubeconfig del cluster: il resto lo fa la piattaforma.", "Collega il cluster", goto="envs"))
            o = ctx.one("select health from observations where env_id=%s order by observed_at desc limit 1", (e["id"],))
            if o and o["health"] == "Degraded": T.append(_task("problem", f"«{e['name']}» ha un problema", "Il servizio non è sano: apri l'ambiente per vedere la causa.", "Apri", goto="envs", tone="bad"))
    # --- sicurezza
    if can("policy:manage"):
        for po in ctx.q("select * from policies where tenant_id=%s and status='pending_review' and authored_by is distinct from %s", (ctx.tenant_id, ctx.uid)):
            T.append(_task("policy", f"Attiva la policy «{po['name']}»", "È stata scritta da un'altra persona: la tua revisione la rende attiva.", "Attiva", "POST", f"/v1/policies/{po['id']}/review"))
    if can("finding:read") and (can("finding:triage") or can("waiver:manage")):
        n = ctx.one("select count(*) c from findings where tenant_id=%s and project_id=%s and severity='critical' and status in ('open','assigned')", (ctx.tenant_id, pid))
        if n and n["c"]: T.append(_task("security", f"{n['c']} vulnerabilità critiche aperte", "Blocca la produzione finché non vengono corrette o motivate con una deroga.", "Apri", goto="security", tone="bad"))
    return {"project": p["slug"], "tasks": T, "me": {"username": ctx.user["username"] if ctx.user else None}}

# ---------------------------------------------------------------- one-button release (+ optional promotion)
class QuickReleaseIn(BaseModel):
    run_id: str | None = None; version: str | None = None; env_id: str | None = None

@router.post("/v1/projects/{pref}/quick-release", status_code=201)
def quick_release(pref: str, b: QuickReleaseIn, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("release:create", p["id"])
    run = ctx.one("select * from runs where id=%s and tenant_id=%s and project_id=%s", (b.run_id, ctx.tenant_id, p["id"])) if b.run_id else ctx.one(
        "select r.* from runs r where r.tenant_id=%s and r.project_id=%s and r.trust='trusted' and r.status='succeeded' and not exists (select 1 from releases x where x.run_id=r.id) order by r.created_at desc limit 1", (ctx.tenant_id, p["id"]))
    if not run: raise HTTPException(409, "non c'è codice pronto da rilasciare: serve una pipeline riuscita sul codice integrato")
    ver = b.version or _next_version(ctx, p["id"])
    rel = cd.create_release(pref, cd.ReleaseIn(version=ver, run_id=str(run["id"])), ctx); out = {"release": rel}
    if b.env_id and ctx.can("promote:request", p["id"]):
        out["promotion"] = cd.request_promotion(cd.PromoIn(release_id=str(rel["id"]), env_id=b.env_id), ctx, None)
    return out

@router.post("/v1/environments/{eid}/release-latest", status_code=202)
def release_latest(eid: str, ctx: Ctx = Depends(ctx_dep)):
    """«Rilascia qui l'ultima release»: one click from the environment row."""
    env = cd.env_by(ctx, eid); ctx.require("promote:request", env["project_id"])
    rel = ctx.one("select * from releases where tenant_id=%s and project_id=%s order by created_at desc limit 1", (ctx.tenant_id, env["project_id"]))
    if not rel: raise HTTPException(409, "nessuna release: creane una dalla pagina «Rilasci»")
    return cd.request_promotion(cd.PromoIn(release_id=str(rel["id"]), env_id=eid), ctx, None)

# ---------------------------------------------------------------- one-button cluster connection
class ConnectIn(kubetarget.AdminIn):
    fix_nodes: bool = True; runtime: str = "auto"

def _default_spec(ctx, env):
    from .defaults import default_workload_spec
    return default_workload_spec(ctx, env)

@router.post("/v1/environments/{eid}/cluster/connect")
def connect_cluster(eid: str, b: ConnectIn, ctx: Ctx = Depends(ctx_dep)):
    """Everything the guided procedure does, in one request: limited access → pull identity → check → (fix the nodes if asked) → sensible workload settings."""
    env = kubetarget._env(ctx, eid, "cluster:manage"); steps = []
    admin = kubetarget.AdminIn(admin_kubeconfig=b.admin_kubeconfig, context=b.context, server=b.server)
    r = kubetarget.bootstrap_cluster(eid, admin, ctx); steps += r["steps"]
    if not r["ok"]: return {"ok": False, "steps": steps}
    reg = kubetarget.registry_auto(eid, ctx); steps.append({"step": "credenziali per scaricare le immagini", "ok": True, "detail": f"identità {reg['meta']['username']}"})
    chk = kubetarget.prepare_cluster(eid, ctx)
    ca_problem = any((not s["ok"]) and "CA interna" in s["detail"] for s in chk["steps"])
    if not chk["ok"] and ca_problem and b.fix_nodes:
        n = kubetarget.node_setup_apply(eid, kubetarget.NodeApplyIn(admin_kubeconfig=b.admin_kubeconfig, context=b.context, server=b.server, runtime=b.runtime), ctx)
        steps.append({"step": "nodi configurati per fidarsi del registry", "ok": n["ok"], "detail": "; ".join(s["detail"] for s in n["steps"] if s["step"] == "nodi configurati")[:600] or "—"})
        chk = kubetarget.prepare_cluster(eid, ctx)
    steps += [{**s, "step": "verifica: " + s["step"]} for s in chk["steps"]]
    env = kubetarget._env(ctx, eid, "cluster:manage")
    if not (env["workload_spec"] or {}).get("workloads"):
        spec = _default_spec(ctx, env)
        if spec:
            from .db import J
            ctx.x("update environments set workload_spec=%s where id=%s", (J(kube.validate_spec(spec)), env["id"]))
            w = next(iter(spec["workloads"].items())); steps.append({"step": "impostazioni del servizio", "ok": True, "detail": f"«{w[0]}» sulla porta {w[1]['port']}, esposto con LoadBalancer, {w[1]['replicas']} repliche (modificabili)"})
    ok = all(s["ok"] for s in steps)
    return {"ok": ok, "steps": steps, "next": "Rilascia l'ultima release dall'ambiente" if ok else "Leggi il punto con ✘: dice cosa fare"}

class SimpleSpecIn(BaseModel):
    service: str | None = None; port: int | None = None; replicas: int | None = None; exposure: str | None = None

@router.put("/v1/environments/{eid}/workload-simple")
def workload_simple(eid: str, b: SimpleSpecIn, ctx: Ctx = Depends(ctx_dep)):
    """Port / replicas / exposure without writing JSON; touches only these three fields of the service."""
    env = cd.env_by(ctx, eid, "env:manage") if not ctx.can("cluster:manage") else cd.env_by(ctx, eid, "cluster:manage")
    spec = dict(env["workload_spec"] or {}); wl = dict(spec.get("workloads") or {})
    name = b.service or (next(iter(wl)) if wl else None)
    if not name:
        d = _default_spec(ctx, env); name = next(iter(d["workloads"])) if d else None
        if not name: raise HTTPException(409, "indica il nome del servizio (o crea prima una release)")
        wl = d["workloads"]
    cur = dict(wl.get(name) or {})
    if b.port is not None: cur["port"] = b.port
    if b.replicas is not None: cur["replicas"] = b.replicas
    if b.exposure is not None:
        m = {"loadbalancer": "LoadBalancer", "nodeport": "NodePort", "interno": "ClusterIP"}.get(b.exposure.lower())
        if not m: raise HTTPException(422, "esposizione: loadbalancer | nodeport | interno")
        cur["service"] = m
        if m != "NodePort": cur.pop("node_port", None)
        elif "node_port" not in cur: cur["node_port"] = 30080
    cur.setdefault("probe_path", "/"); wl[name] = cur; spec["workloads"] = wl
    try: clean = kube.validate_spec(spec)
    except kube.KubeError as e: raise HTTPException(422, str(e))
    from .db import J
    ctx.x("update environments set workload_spec=%s where id=%s", (J(clean), env["id"]))
    ctx.audit("env.workload_spec", "environment", env["id"], detail={"spec": clean}, scope=str(env["project_id"]), durable=True)
    return {"workload": clean, "note": "vale dalla prossima promozione: usa «Rilascia l'ultima release»"}
