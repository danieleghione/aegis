"""Infrastructure as Code: workspaces, plan/approve/apply, state, drift (IAC-01..03)."""
import datetime as dt, json, os, re, shutil, subprocess, tempfile, pathlib
import yaml
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, project_of, now
from .db import J
from .config import settings
from .iam import jsonable
from .security import sha256, canon, encrypt, decrypt
from .scm import git

router = APIRouter(route_class=AegisRoute)

# ------------------------------------------------------------ engines
class BuiltinEngine:
    """Deterministic declarative engine over a simulated provider ("world" file). Same plan/apply contract a Terraform adapter fulfils."""
    name = "builtin"
    def __init__(self, ws): self.world_path = settings.data / "iac-world" / f"{ws['id']}.json"; self.world_path.parent.mkdir(parents=True, exist_ok=True)
    def read_world(self):
        if not self.world_path.exists(): return {}
        w = json.loads(self.world_path.read_text())
        if w.get("__unavailable__"): raise ConnectionError("provider non raggiungibile")
        return w
    def write_world(self, w): tmp = self.world_path.with_suffix(".tmp"); tmp.write_text(json.dumps(w)); tmp.replace(self.world_path)
    def desired(self, cfg_text, inputs):
        for k, v in inputs.items(): cfg_text = cfg_text.replace("${var.%s}" % k, str(v))
        doc = yaml.safe_load(cfg_text) or {}
        res = {}
        for name, r in (doc.get("resources") or {}).items(): res[f"{r['type']}.{name}"] = {"attrs": r.get("attrs", {}), "force_new": r.get("force_new", []), "sensitive": [k for k, v in r.get("attrs", {}).items() if isinstance(v, dict) and v.get("sensitive")]}
        return res, doc.get("outputs") or {}
    @staticmethod
    def flat(a): return {k: (v["value"] if isinstance(v, dict) and "value" in v and v.get("sensitive") else v) for k, v in a.items()}
    def plan(self, desired, state_res):
        acts = []
        for addr, d in desired.items():
            cur = state_res.get(addr); da = self.flat(d["attrs"])
            if cur is None: acts.append({"addr": addr, "action": "create", "after": da, "sensitive": d["sensitive"]})
            elif cur["attrs"] != da:
                repl = any(cur["attrs"].get(k) != da.get(k) for k in d["force_new"])
                acts.append({"addr": addr, "action": "replace" if repl else "update", "before": cur["attrs"], "after": da, "sensitive": d["sensitive"]})
        for addr, cur in state_res.items():
            if addr not in desired: acts.append({"addr": addr, "action": "delete", "before": cur["attrs"], "sensitive": cur.get("sensitive", [])})
        return acts
    def apply_action(self, world, act):
        a = act["action"]
        if a in ("create", "update"): world[act["addr"]] = act["after"]
        elif a == "delete": world.pop(act["addr"], None)
        elif a == "replace": world.pop(act["addr"], None); world[act["addr"]] = act["after"]

def engine_for(ws):
    if ws["engine"] == "builtin": return BuiltinEngine(ws)
    if ws["engine"] == "terraform":
        if not shutil.which("terraform"): raise HTTPException(422, "motore terraform non installato su questo server (installare il pacchetto motore qualificato)")
        raise HTTPException(501, "adattatore terraform: richiede il pacchetto motore qualificato (vedi la wiki del progetto)")
    raise HTTPException(422, "motore sconosciuto")

def redact_plan(acts):
    out = []
    for a in acts:
        red = lambda d: {k: ("(sensitive)" if k in a.get("sensitive", []) else v) for k, v in (d or {}).items()}
        out.append({"addr": a["addr"], "action": a["action"], "before": red(a.get("before")), "after": red(a.get("after"))})
    return out

# ------------------------------------------------------------ workspace
class WsIn(BaseModel):
    name: str; engine: str = "builtin"; backend: str = "local"; providers: dict = {}; lockfile: str | None = None; module_rev: str; repo_id: str; path: str = "main.yml"; inputs: dict = {}
    allowed_outputs: list[str] = []

def ws_by(ctx, wid, perm=None):
    try: w = ctx.one("select * from iac_workspaces where id=%s and tenant_id=%s", (wid, ctx.tenant_id))
    except Exception: w = None
    if not w: ctx.not_found("workspace")
    if perm: ctx.require(perm, w["project_id"])
    return w

@router.post("/v1/projects/{pref}/iac/workspaces", status_code=201)
def create_ws(pref: str, b: WsIn, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("infra:plan", p["id"])
    if not re.fullmatch(r"[0-9a-f]{40}", b.module_rev): raise HTTPException(422, "module_rev deve essere un commit SHA fisso")
    if b.engine == "terraform" and not b.lockfile: raise HTTPException(422, "lockfile dei provider obbligatorio")
    if not ctx.one("select 1 from repos where id=%s and tenant_id=%s", (b.repo_id, ctx.tenant_id)): ctx.not_found("repository")
    w = ctx.one("insert into iac_workspaces(tenant_id,project_id,name,engine,backend,providers,lockfile,module_rev,repo_id,path,inputs) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *",
                (ctx.tenant_id, p["id"], b.name, b.engine, b.backend, J(b.providers), b.lockfile, b.module_rev, b.repo_id, b.path, J({**b.inputs, "__allowed_outputs": b.allowed_outputs})))
    ctx.audit("iac.workspace.create", "workspace", w["id"], scope=str(p["id"])); return jsonable(w)

@router.get("/v1/projects/{pref}/iac/workspaces")
def list_ws(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("infra:read", p["id"]); return jsonable(ctx.q("select * from iac_workspaces where tenant_id=%s and project_id=%s", (ctx.tenant_id, p["id"])))

def inputs_hash(ws): return sha256(canon({"module_rev": ws["module_rev"], "inputs": ws["inputs"], "providers": ws["providers"], "lockfile": ws["lockfile"], "backend": ws["backend"], "engine": ws["engine"], "path": ws["path"]}))

def load_state(ctx, ws):
    if ws["state_serial"] == 0: return {"serial": 0, "resources": {}, "outputs": {}}
    r = ctx.one("select ciphertext from iac_state_versions where workspace_id=%s and serial=%s", (ws["id"], ws["state_serial"]))
    return json.loads(decrypt(r["ciphertext"]))

def save_state(ctx, ws, st):
    serial = ws["state_serial"] + 1; st["serial"] = serial
    ctx.x("insert into iac_state_versions(tenant_id,workspace_id,serial,ciphertext) values (%s,%s,%s,%s)", (ctx.tenant_id, ws["id"], serial, encrypt(json.dumps(st))))
    ctx.x("update iac_workspaces set state_serial=%s where id=%s", (serial, ws["id"])); return serial

def make_plan(ctx, ws, state):
    repo = ctx.one("select * from repos where id=%s", (ws["repo_id"],)); eng = engine_for(ws)
    txt = git(repo["path"], "show", f"{ws['module_rev']}:{ws['path']}", check=False)
    if not txt: raise HTTPException(422, "modulo non trovato alla revisione fissata")
    desired, outputs = eng.desired(txt, {k: v for k, v in ws["inputs"].items() if not k.startswith("__")})
    try: world = eng.read_world()          # refresh: plan against what the provider actually holds
    except Exception as e: raise HTTPException(503, f"errore di osservazione del provider: {e}")
    refreshed = {a: {**r, "attrs": world[a]} for a, r in state["resources"].items() if a in world}
    return eng.plan(desired, refreshed), outputs, desired

@router.post("/v1/iac/workspaces/{wid}/plan", status_code=201)
def plan(wid: str, ctx: Ctx = Depends(ctx_dep)):
    ws = ws_by(ctx, wid, "infra:plan")
    if ws["status"] == "uncertain": raise HTTPException(409, "workspace in stato incerto: eseguire la riconciliazione prima di pianificare/applicare")
    st = load_state(ctx, ws); acts, outputs, desired = make_plan(ctx, ws, st)
    body = {"actions": acts, "outputs": outputs}
    ph = sha256(canon(body) + str(ws["state_serial"]) + inputs_hash(ws))
    destructive = any(a["action"] in ("delete", "replace") for a in acts)
    r = ctx.one("insert into iac_plans(tenant_id,workspace_id,state_serial,inputs_hash,plan_cipher,plan_hash,summary,destructive,created_by) values (%s,%s,%s,%s,%s,%s,%s,%s,%s) returning id",
                (ctx.tenant_id, wid, ws["state_serial"], inputs_hash(ws), encrypt(json.dumps(body)), ph, J(redact_plan(acts)), destructive, ctx.uid))
    counts = {k: sum(1 for a in acts if a["action"] == k) for k in ("create", "update", "replace", "delete")}
    ctx.audit("iac.plan", "plan", r["id"], detail={"counts": counts, "plan_hash": ph}, scope=str(ws["project_id"]))
    return {"plan_id": str(r["id"]), "plan_hash": ph, "state_serial": ws["state_serial"], "destructive": destructive, "counts": counts, "changes": redact_plan(acts)}

@router.get("/v1/iac/plans/{pid}")
def get_plan(pid: str, ctx: Ctx = Depends(ctx_dep)):
    p = ctx.one("select * from iac_plans where id=%s and tenant_id=%s", (pid, ctx.tenant_id))
    if not p: ctx.not_found("piano")
    ws = ws_by(ctx, p["workspace_id"], "infra:read"); d = jsonable({k: v for k, v in p.items() if k != "plan_cipher"}); d["current_valid"] = plan_valid(ws, p)[0]; return d

def plan_valid(ws, p):
    if p["state_serial"] != ws["state_serial"]: return False, "la versione dello stato è cambiata dopo il piano"
    if p["inputs_hash"] != inputs_hash(ws): return False, "gli input del workspace sono cambiati dopo il piano"
    return True, ""

class ApprIn(BaseModel):
    confirm_destructive: bool = False; window_start: str | None = None; window_end: str | None = None

@router.post("/v1/iac/plans/{pid}/approve")
def approve_plan(pid: str, b: ApprIn, ctx: Ctx = Depends(ctx_dep)):
    p = ctx.one("select * from iac_plans where id=%s and tenant_id=%s for update", (pid, ctx.tenant_id))
    if not p: ctx.not_found("piano")
    ws = ws_by(ctx, p["workspace_id"], "infra:approve")
    if p["created_by"] == ctx.uid: raise HTTPException(403, "l'approvatore deve essere diverso dall'autore del piano")
    ok, why = plan_valid(ws, p)
    if not ok:
        ctx.x("update iac_plans set status='stale' where id=%s", (pid,)); raise HTTPException(409, f"piano non più valido: {why}")
    if p["destructive"] and not (b.confirm_destructive and b.window_start and b.window_end): raise HTTPException(422, "piano distruttivo: servono conferma esplicita e finestra autorizzata")
    ah = sha256(p["plan_hash"] + str(ws["state_serial"]) + inputs_hash(ws))
    ctx.x("update iac_plans set status='approved', approved_by=%s, approval_hash=%s, window_ok=%s, approval_window=%s where id=%s", (ctx.uid, ah, bool(b.window_start), J({"start": b.window_start, "end": b.window_end}) if b.window_start else None, pid))
    ctx.audit("iac.plan.approve", "plan", pid, detail={"approval_hash": ah, "destructive": p["destructive"], "window": [b.window_start, b.window_end]}, scope=str(ws["project_id"]))
    return {"approved": True, "approval_hash": ah}

@router.post("/v1/iac/plans/{pid}/apply")
def apply_plan(pid: str, request: Request, crash_after: int | None = None, ctx: Ctx = Depends(ctx_dep)):
    """crash_after: test hook simulating runner death after N provider operations."""
    p = ctx.one("select * from iac_plans where id=%s and tenant_id=%s for update", (pid, ctx.tenant_id))
    if not p: ctx.not_found("piano")
    ws = ctx.one("select * from iac_workspaces where id=%s for update", (p["workspace_id"],)); ctx.require("infra:apply", ws["project_id"])
    if crash_after is not None and not os.environ.get("AEGIS_TEST_HOOKS"): crash_after = None
    if ws["status"] == "uncertain": raise HTTPException(409, "esito incerto di un'applicazione precedente: nuovi apply bloccati finché non si riconcilia")
    if ws["locked_by"]: raise HTTPException(409, f"workspace bloccato da {ws['locked_by']}")
    if p["status"] != "approved": raise HTTPException(409, f"piano {p['status']}: serve un piano approvato")
    ok, why = plan_valid(ws, p)
    if not ok: ctx.x("update iac_plans set status='stale' where id=%s", (pid,)); request.state.commit_on_error = True; raise HTTPException(409, f"piano non più valido: {why}")
    if p["approval_hash"] != sha256(p["plan_hash"] + str(ws["state_serial"]) + inputs_hash(ws)): raise HTTPException(409, "l'approvazione non corrisponde al piano")
    if p["destructive"]:
        w = p["approval_window"]
        if not w: raise HTTPException(409, "finestra autorizzata mancante")
        n = now(); s, e = dt.datetime.fromisoformat(w["start"]), dt.datetime.fromisoformat(w["end"])
        s, e = (x if x.tzinfo else x.replace(tzinfo=dt.timezone.utc) for x in (s, e))
        if not (s <= n <= e): raise HTTPException(409, "fuori dalla finestra autorizzata per operazioni distruttive")
    body = json.loads(decrypt(p["plan_cipher"])); eng = engine_for(ws); st = load_state(ctx, ws)
    ctx.x("update iac_workspaces set locked_by=%s, lock_since=now() where id=%s", (ctx.actor, ws["id"]))
    run = ctx.one("insert into iac_runs(tenant_id,workspace_id,plan_id,kind,status) values (%s,%s,%s,'apply','running') returning id", (ctx.tenant_id, ws["id"], pid))
    log, applied = [], []
    try:
        world = eng.read_world()
        for i, act in enumerate(body["actions"]):
            if crash_after is not None and i >= crash_after:
                raise RuntimeError("runner interrotto durante l'apply")
            eng.apply_action(world, act); eng.write_world(world); applied.append(act["addr"]); log.append(f"{act['action']} {act['addr']}: ok")
        for act in body["actions"]:
            if act["action"] == "delete": st["resources"].pop(act["addr"], None)
            else: st["resources"][act["addr"]] = {"attrs": act["after"], "sensitive": act.get("sensitive", [])}
        st["outputs"] = body["outputs"]; serial = save_state(ctx, ws, st)
        ctx.x("update iac_workspaces set locked_by=null, lock_since=null where id=%s", (ws["id"],)); ctx.x("update iac_plans set status='applied' where id=%s", (pid,))
        ctx.x("update iac_runs set status='succeeded', log=%s, applied=%s, finished_at=now() where id=%s", ("\n".join(log), J(applied), run["id"]))
        ctx.audit("iac.apply", "workspace", ws["id"], detail={"plan": str(pid), "applied": applied, "serial": serial}, scope=str(ws["project_id"]))
        ctx.emit("iac.applied", ws["id"], {"workspace": ws["name"], "applied": len(applied)}, project_id=ws["project_id"]); return {"status": "succeeded", "applied": applied, "state_serial": serial}
    except Exception as e:
        # uncertain outcome: keep lock semantic via status, persist what we know (state & previous log untouched)
        log.append(f"INTERROTTO: {e}")
        ctx.x("update iac_workspaces set status='uncertain', locked_by=null where id=%s", (ws["id"],)); ctx.x("update iac_plans set status='uncertain' where id=%s", (pid,))
        ctx.x("update iac_runs set status='uncertain', log=%s, applied=%s, finished_at=now() where id=%s", ("\n".join(log), J(applied), run["id"]))
        ctx.audit("iac.apply_uncertain", "workspace", ws["id"], outcome="uncertain", detail={"applied": applied, "error": str(e)}, scope=str(ws["project_id"]))
        ctx.emit("iac.apply_uncertain", ws["id"], {"workspace": ws["name"], "applied": applied}, project_id=ws["project_id"], severity="high")
        request.state.commit_on_error = True
        raise HTTPException(500, {"message": "apply interrotto: esito incerto", "applied": applied, "run_id": str(run["id"])})

@router.post("/v1/iac/workspaces/{wid}/reconcile")
def reconcile(wid: str, ctx: Ctx = Depends(ctx_dep)):
    """Recovery after uncertain apply: read provider, adopt what exists into a NEW state version (previous versions & logs kept), return residual plan."""
    ws = ws_by(ctx, wid, "infra:apply")
    if ws["status"] != "uncertain": raise HTTPException(409, "il workspace non è in stato incerto")
    eng = engine_for(ws); world = eng.read_world(); st = load_state(ctx, ws)
    last = ctx.one("select * from iac_runs where workspace_id=%s and status='uncertain' order by started_at desc limit 1", (wid,))
    plan_ = ctx.one("select * from iac_plans where id=%s", (last["plan_id"],)); body = json.loads(decrypt(plan_["plan_cipher"]))
    adopted = []
    for act in body["actions"]:
        if act["action"] in ("create", "update", "replace") and world.get(act["addr"]) == act["after"]: st["resources"][act["addr"]] = {"attrs": act["after"], "sensitive": act.get("sensitive", [])}; adopted.append(act["addr"])
        elif act["action"] == "delete" and act["addr"] not in world: st["resources"].pop(act["addr"], None); adopted.append(act["addr"])
    serial = save_state(ctx, ws, st)
    ctx.x("update iac_workspaces set status='ready' where id=%s", (wid,)); ctx.x("update iac_runs set status='reconciled' where id=%s", (last["id"],))
    ws2 = ws_by(ctx, wid); acts, outputs, _ = make_plan(ctx, ws2, st)
    ctx.audit("iac.reconcile", "workspace", wid, detail={"adopted": adopted, "residual": len(acts), "serial": serial}, scope=str(ws["project_id"]))
    return {"adopted": adopted, "state_serial": serial, "residual_plan": redact_plan(acts)}

@router.post("/v1/iac/workspaces/{wid}/drift")
def drift(wid: str, ctx: Ctx = Depends(ctx_dep)):
    """Read-only comparison. Never triggers destroy."""
    ws = ws_by(ctx, wid, "infra:plan"); st = load_state(ctx, ws); eng = engine_for(ws)
    excl = set(ws["inputs"].get("__exclude", []))
    try: world = eng.read_world()
    except Exception as e:
        ctx.x("insert into iac_drift(tenant_id,workspace_id,kind,detail) values (%s,%s,'observation_error',%s)", (ctx.tenant_id, wid, J({"error": str(e)})))
        ctx.audit("iac.drift_error", "workspace", wid, outcome="error", detail={"error": str(e)}, durable=True)
        return {"status": "observation_error", "error": str(e), "differences": []}
    diffs = []
    for addr, r in st["resources"].items():
        if addr in excl: continue
        if addr not in world: diffs.append({"addr": addr, "kind": "missing", "expected": r["attrs"]})
        elif world[addr] != r["attrs"]: diffs.append({"addr": addr, "kind": "changed", "expected": r["attrs"], "observed": world[addr]})
    for addr in world:
        if addr not in st["resources"] and addr not in excl: diffs.append({"addr": addr, "kind": "unmanaged"})
    if diffs:
        ctx.x("insert into iac_drift(tenant_id,workspace_id,kind,detail) values (%s,%s,'drift',%s)", (ctx.tenant_id, wid, J(diffs)))
        ctx.emit("iac.drift_detected", wid, {"workspace": ws["name"], "differences": len(diffs)}, project_id=ws["project_id"], severity="medium")
    ctx.audit("iac.drift_check", "workspace", wid, detail={"differences": len(diffs)}, scope=str(ws["project_id"]))
    return {"status": "drift" if diffs else "in_sync", "differences": diffs}

@router.post("/v1/iac/workspaces/{wid}/inputs")
def set_inputs(wid: str, inputs: dict, ctx: Ctx = Depends(ctx_dep)):
    ws = ws_by(ctx, wid, "infra:plan")
    keep = {k: v for k, v in ws["inputs"].items() if k.startswith("__")}
    ctx.x("update iac_workspaces set inputs=%s where id=%s", (J({**keep, **inputs}), wid)); ctx.audit("iac.inputs.change", "workspace", wid, detail={"keys": list(inputs)}); return {"ok": True}

@router.post("/v1/iac/workspaces/{wid}/export-inventory")
def export_inventory(wid: str, inventory: str, ctx: Ctx = Depends(ctx_dep)):
    """Allowed IaC outputs feed an immutable inventory snapshot (CFG-02)."""
    ws = ws_by(ctx, wid, "infra:read"); ctx.require("config:run", ws["project_id"]); st = load_state(ctx, ws)
    allowed = set(ws["inputs"].get("__allowed_outputs", []))
    hosts = {}
    for k, o in (st.get("outputs") or {}).items():
        if k in allowed:
            for h in (o.get("value") if isinstance(o, dict) else o) or []: hosts[h] = {"vars": {"source": f"iac:{ws['name']}", "output": k}}
    cur = ctx.one("select * from inventories where tenant_id=%s and project_id=%s and name=%s", (ctx.tenant_id, ws["project_id"], inventory))
    doc = (cur["doc"] if cur else {"hosts": {}, "groups": {}}); doc["hosts"].update(hosts); doc.setdefault("groups", {}).setdefault(f"iac_{ws['name']}", {"hosts": list(hosts)})["hosts"] = list(hosts)
    if cur: ctx.x("update inventories set doc=%s, version=version+1 where id=%s", (J(doc), cur["id"]))
    else: ctx.x("insert into inventories(tenant_id,project_id,name,doc) values (%s,%s,%s,%s)", (ctx.tenant_id, ws["project_id"], inventory, J(doc)))
    ctx.audit("iac.export_inventory", "workspace", wid, detail={"hosts": list(hosts), "outputs": sorted(allowed)}); return {"exported_hosts": list(hosts)}

@router.get("/v1/iac/workspaces/{wid}/runs")
def ws_runs(wid: str, ctx: Ctx = Depends(ctx_dep)):
    ws_by(ctx, wid, "infra:read"); return jsonable(ctx.q("select * from iac_runs where workspace_id=%s order by started_at desc", (wid,)))

@router.get("/v1/iac/workspaces/{wid}/state-versions")
def state_versions(wid: str, ctx: Ctx = Depends(ctx_dep)):
    ws_by(ctx, wid, "infra:read"); return jsonable(ctx.q("select serial, created_at from iac_state_versions where workspace_id=%s order by serial", (wid,)))


@router.post("/v1/iac/workspaces/{wid}/sim/remove-resource")
def sim_remove(wid: str, addr: str, ctx: Ctx = Depends(ctx_dep)):
    """Training control (builtin engine only): delete a resource 'behind the platform's back' in the simulated provider, to produce drift."""
    ws = ws_by(ctx, wid, "infra:apply")
    if ws["engine"] != "builtin": raise HTTPException(409, "disponibile solo per il motore builtin (provider simulato)")
    eng = engine_for(ws); w = eng.read_world()
    if addr not in w: raise HTTPException(404, "risorsa non presente nel provider simulato")
    w.pop(addr); eng.write_world(w); ctx.audit("iac.sim.remove_resource", "workspace", wid, detail={"addr": addr}, scope=str(ws["project_id"])); return {"removed": addr}


@router.get("/v1/iac/workspaces/{wid}/plans")
def list_plans(wid: str, ctx: Ctx = Depends(ctx_dep)):
    ws_by(ctx, wid, "infra:read")
    rows = ctx.q("select p.id, p.status, p.destructive, p.summary, p.plan_hash, p.created_at, p.state_serial, u.username as created_by from iac_plans p left join users u on u.id=p.created_by where p.workspace_id=%s order by p.created_at desc limit 5", (wid,))
    for r in rows: r["valid"] = plan_valid(ws_by(ctx, wid), ctx.one("select * from iac_plans where id=%s", (r["id"],)))[0]
    return jsonable(rows)
