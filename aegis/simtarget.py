"""Built-in simulated targets: environments with driver 'builtin-sim' are operated by the control plane itself (no external agent).
Same logic as the external agent + SimDriver, state kept in the database. For trials and training: the UI/API offer fault/drift controls."""
import json
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now
from .db import J
from .agent import SimDriver
from . import cd

router = APIRouter(route_class=AegisRoute)

class DbSimDriver(SimDriver):
    def __init__(self, ctx, env_id): self.ctx, self.env_id = ctx, env_id; self.load()
    def load(self):
        r = self.ctx.one("select state from sim_targets where env_id=%s", (self.env_id,))
        self.s = r["state"] if r else {"workloads": {}, "fail_rollout": False}
    def save(self):
        self.ctx.x("""insert into sim_targets(env_id,tenant_id,state,updated_at) values (%s,%s,%s,now()) on conflict (env_id) do update set state=excluded.state, updated_at=now()""", (self.env_id, self.ctx.tenant_id, J(self.s)))

def _virtual_agent(ctx, env):
    a = ctx.one("select id from agents where tenant_id=%s and name=%s", (ctx.tenant_id, f"builtin-{env['name']}-{str(env['id'])[:8]}"))
    if a: ctx.x("update agents set last_contact=now(), alerted_at=null, version='builtin-sim' where id=%s", (a["id"],))
    else: ctx.x("insert into agents(tenant_id,name,env_id,last_contact,version,interval_s) values (%s,%s,%s,now(),'builtin-sim',5)", (ctx.tenant_id, f"builtin-{env['name']}-{str(env['id'])[:8]}", env["id"]))

def tick_env(ctx, env):
    drv = DbSimDriver(ctx, env["id"])
    row = ctx.one("select * from sim_targets where env_id=%s", (env["id"],))
    last = row["last_revision"] if row else 0
    ds = ctx.one("select * from desired_states where env_id=%s and revision=%s", (env["id"], env["desired_revision"]))
    ns = env["namespace"]
    if ds:
        items = ds["manifest"]["items"]; want = {i["digest"] for i in items}
        observed = drv.observe(ns)
        drift = ({c["digest"] for w in observed for c in w["containers"]} != want or any(w["replicas"] != w.get("desired_replicas", w["replicas"]) for w in observed) or len(observed) != len(items))
        changed = last != env["desired_revision"]
        if drift and not changed and env["drift_mode"] == "auto":      # report the deviation FIRST (event + audit), then correct it
            cd.ingest_observation(ctx, env, cd.ObsIn(observed_revision=last, workloads=observed, diff=[], version="builtin-sim"))
        if changed or (drift and env["drift_mode"] == "auto"):
            drv.apply(ns, items); last = env["desired_revision"]
            ctx.x("update sim_targets set last_revision=%s where env_id=%s", (last, env["id"]))
    _virtual_agent(ctx, env)
    cd.ingest_observation(ctx, env, cd.ObsIn(observed_revision=last, workloads=drv.observe(ns) if ds else [], diff=[], version="builtin-sim"))

def tick(ctx):
    n = 0
    for env in ctx.q("select * from environments where tenant_id=%s and driver='builtin-sim'", (ctx.tenant_id,)):
        env = ctx.one("select * from environments where id=%s for update", (env["id"],))
        tick_env(ctx, env); n += 1
    return n

class SimAction(BaseModel):
    action: str; replicas: int = 7

@router.post("/v1/environments/{eid}/sim")
def sim_control(eid: str, b: SimAction, ctx: Ctx = Depends(ctx_dep)):
    """Training controls for built-in simulated targets: break the rollout, heal it, change replicas by hand (drift), add a foreign resource."""
    env = cd.env_by(ctx, eid, "env:manage")
    if env["driver"] != "builtin-sim": raise HTTPException(409, "controlli disponibili solo per ambienti con driver builtin-sim")
    drv = DbSimDriver(ctx, env["id"])
    if b.action == "fail_rollout": drv.s["fail_rollout"] = True
    elif b.action == "heal": drv.s["fail_rollout"] = False
    elif b.action == "scale":
        for w in drv.s["workloads"].values():
            if w.get("managed"): w["replicas"] = b.replicas; w["available"] = b.replicas
    elif b.action == "add_foreign": drv.s["workloads"]["monitoraggio-esterno"] = {"name": "monitoraggio-esterno", "kind": "Deployment", "replicas": 1, "available": 1, "containers": [], "generation": 1, "observed_generation": 1}
    else: raise HTTPException(422, "azioni: fail_rollout | heal | scale | add_foreign")
    drv.save(); ctx.audit("sim.control", "environment", eid, detail=b.model_dump(), scope=str(env["project_id"]))
    return {"ok": True, "action": b.action, "state": {"fail_rollout": drv.s["fail_rollout"], "workloads": {k: {"replicas": v["replicas"], "managed": bool(v.get("managed"))} for k, v in drv.s["workloads"].items()}}}

@router.get("/v1/environments/{eid}/sim")
def sim_state(eid: str, ctx: Ctx = Depends(ctx_dep)):
    env = cd.env_by(ctx, eid, "env:read")
    if env["driver"] != "builtin-sim": raise HTTPException(409, "non è un ambiente builtin-sim")
    drv = DbSimDriver(ctx, env["id"])
    return {"fail_rollout": drv.s["fail_rollout"], "workloads": {k: {"replicas": v["replicas"], "available": v["available"], "managed": bool(v.get("managed"))} for k, v in drv.s["workloads"].items()}}
