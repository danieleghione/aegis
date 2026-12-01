"""Linux host configuration: inventories, idempotent modules, batches, thresholds, selective retry (CFG-01/02)."""
import json, os, pathlib, re
import yaml
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, project_of, now
from .db import J
from .config import settings
from .iam import jsonable
from .security import sha256, canon, decrypt

router = APIRouter(route_class=AegisRoute)
# catalogue of admitted modules: name -> (supports_check, needs_privilege)
CATALOG = {"file": (True, False), "package": (True, True), "service": (True, True), "command": (False, False), "lineinfile": (True, False)}

class HostState:
    """Simulated Linux host (local executor): a JSON state file per host. An SSH adapter implements the same interface on real hosts."""
    def __init__(self, host): self.p = settings.data / "hosts" / f"{host}.json"; self.p.parent.mkdir(parents=True, exist_ok=True); self.s = json.loads(self.p.read_text()) if self.p.exists() else {"files": {}, "packages": {}, "services": {}, "commands": []}
    def save(self): self.p.write_text(json.dumps(self.s))

def run_module(hs: HostState, module, args, check):
    """Returns (changed, detail). Idempotent: converges state, reports change only when state differed."""
    s = hs.s
    if module == "file":
        want = {"content": args.get("content", ""), "mode": args.get("mode", "0644")}
        if s["files"].get(args["path"]) == want: return False, "ok"
        if not check: s["files"][args["path"]] = want
        return True, f"file {args['path']} aggiornato"
    if module == "lineinfile":
        cur = s["files"].get(args["path"], {"content": "", "mode": "0644"})
        if args["line"] in cur["content"].splitlines(): return False, "ok"
        if not check: s["files"][args["path"]] = {**cur, "content": cur["content"] + args["line"] + "\n"}
        return True, "riga aggiunta"
    if module == "package":
        st = args.get("state", "present"); has = args["name"] in s["packages"]
        if (st == "present") == has: return False, "ok"
        if not check:
            if st == "present": s["packages"][args["name"]] = args.get("version", "latest")
            else: s["packages"].pop(args["name"], None)
        return True, f"pacchetto {args['name']} {st}"
    if module == "service":
        want = args.get("state", "started")
        if s["services"].get(args["name"]) == want: return False, "ok"
        if not check: s["services"][args["name"]] = want
        return True, f"servizio {args['name']} {want}"
    if module == "command":
        if check: raise ValueError("modulo senza modalità check")
        s["commands"].append(args["cmd"]); return True, "comando eseguito"
    raise ValueError(f"modulo non ammesso: {module}")

def validate_profile(profile):
    errs, warns = [], []
    for t in profile.get("tasks", []):
        m = t.get("module")
        if m not in CATALOG: errs.append(f"task '{t.get('name')}': modulo '{m}' non ammesso dal catalogo"); continue
        if not CATALOG[m][0]: warns.append({"task": t.get("name"), "module": m, "warning": "il modulo non supporta l'anteprima (modalità check)"})
        if CATALOG[m][1] and not t.get("become"): errs.append(f"task '{t.get('name')}': il modulo {m} richiede privilegi: dichiarare become: true")
    return errs, warns

class InvIn(BaseModel):
    name: str; doc: dict
@router.put("/v1/projects/{pref}/inventories", status_code=201)
def put_inventory(pref: str, b: InvIn, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("config:run", p["id"])
    for h, hv in (b.doc.get("hosts") or {}).items():
        if not isinstance(hv, dict) or not hv.get("ssh_host_key") and not hv.get("vars", {}).get("source"): raise HTTPException(422, f"host {h}: ssh_host_key (fingerprint della chiave host) obbligatoria per la verifica SSH")
    cur = ctx.one("select * from inventories where tenant_id=%s and project_id=%s and name=%s", (ctx.tenant_id, p["id"], b.name))
    if cur: ctx.x("update inventories set doc=%s, version=version+1 where id=%s", (J(b.doc), cur["id"]))
    else: ctx.x("insert into inventories(tenant_id,project_id,name,doc) values (%s,%s,%s,%s)", (ctx.tenant_id, p["id"], b.name, J(b.doc)))
    ctx.audit("inventory.put", "inventory", b.name, scope=str(p["id"])); return {"version": (cur["version"] + 1) if cur else 1}

def resolve_inventory(ctx, p, name, hosts_sel=None, group=None):
    inv = ctx.one("select * from inventories where tenant_id=%s and project_id=%s and name=%s", (ctx.tenant_id, p["id"], name))
    if not inv: ctx.not_found("inventario")
    doc = inv["doc"]; hosts = set(doc.get("hosts", {}))
    if group: hosts = set((doc.get("groups", {}).get(group) or {}).get("hosts", []))
    if hosts_sel: hosts &= set(hosts_sel)
    gv = doc.get("vars", {}); out = {}
    for h in sorted(hosts):
        v = {**gv, **doc["hosts"][h].get("vars", {})}
        for k, val in list(v.items()):   # secret refs resolved by id at execution time, never stored in snapshot
            if isinstance(val, str) and val.startswith("secret://"): v[k] = {"secret_ref": val[9:]}
        out[h] = {"vars": v, "ssh_host_key": doc["hosts"][h].get("ssh_host_key")}
    return {"inventory": name, "source_version": inv["version"], "hosts": out}

class RunIn(BaseModel):
    inventory: str; profile: dict; mode: str = "apply"; batch: int = 5; max_fail_pct: int = 20; group: str | None = None; hosts: list[str] | None = None; change_id: str | None = None
    approve_nopreview: bool = False

def execute(ctx, p, run_id, snapshot, profile, mode, batch, max_fail_pct, only=None):
    hosts = [h for h in snapshot["hosts"] if (not only or h in only)]
    total = len(hosts); failed = 0; stopped = False; results = []
    for bi in range(0, total, batch):
        chunk = hosts[bi:bi + batch]
        if stopped:
            for h in chunk: ctx.x("insert into host_results(tenant_id,run_id,host,tasks,outcome,batch_no) values (%s,%s,%s,%s,'skipped',%s)", (ctx.tenant_id, run_id, h, J([]), bi // batch + 1))
            continue
        for h in chunk:
            hs = HostState(h); initial = json.loads(json.dumps(hs.s)); tasks, changes, outcome = [], [], "ok"
            hv = snapshot["hosts"][h]["vars"]
            for t in profile["tasks"]:
                try:
                    if hv.get("simulate_unreachable"): raise ConnectionError("host non raggiungibile")
                    if hv.get("simulate_failure") and mode == "apply": raise RuntimeError(f"task '{t['name']}' fallito")
                    changed, det = run_module(hs, t["module"], t.get("args", {}), mode == "check")
                    tasks.append({"name": t["name"], "module": t["module"], "changed": changed, "result": "changed" if changed else "ok", "detail": det})
                    if changed: changes.append(t["name"])
                except ConnectionError as e: tasks.append({"name": t["name"], "result": "unreachable", "detail": str(e)}); outcome = "unreachable"; break
                except Exception as e: tasks.append({"name": t["name"], "result": "failed", "detail": str(e)}); outcome = "failed"; break
            if outcome == "ok" and changes: outcome = "changed"
            if mode == "apply" and outcome in ("ok", "changed"): hs.save()
            if outcome in ("failed", "unreachable"): failed += 1
            ctx.x("insert into host_results(tenant_id,run_id,host,initial_state,tasks,outcome,changes,batch_no) values (%s,%s,%s,%s,%s,%s,%s,%s)", (ctx.tenant_id, run_id, h, J({"packages": sorted(initial["packages"]), "services": initial["services"], "files": sorted(initial["files"])}), J(tasks), outcome, J(changes), bi // batch + 1))
            results.append(outcome)
        if total and 100 * failed / total > max_fail_pct: stopped = True
    return results, stopped

@router.post("/v1/projects/{pref}/config/runs", status_code=201)
def create_run(pref: str, b: RunIn, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("config:run", p["id"])
    errs, warns = validate_profile(b.profile)
    if errs: raise HTTPException(422, {"message": "profilo non valido", "errors": errs})
    if b.mode == "apply" and warns and not b.approve_nopreview: raise HTTPException(409, {"message": "moduli senza anteprima: serve conferma esplicita (approve_nopreview) prima dell'approvazione", "warnings": warns})
    snap = resolve_inventory(ctx, p, b.inventory, b.hosts, b.group)
    run = ctx.one("insert into config_runs(tenant_id,project_id,inventory_snapshot,profile,mode,batch,max_fail_pct,status,change_id,created_by) values (%s,%s,%s,%s,%s,%s,%s,'running',%s,%s) returning id",
                  (ctx.tenant_id, p["id"], J(snap), J(b.profile), b.mode, b.batch, b.max_fail_pct, b.change_id, ctx.uid))
    results, stopped = execute(ctx, p, run["id"], snap, b.profile, b.mode, b.batch, b.max_fail_pct)
    st = "stopped_threshold" if stopped else ("failed" if any(r in ("failed", "unreachable") for r in results) else "succeeded")
    ctx.x("update config_runs set status=%s where id=%s", (st, run["id"]))
    ctx.audit("config.run", "config_run", run["id"], outcome="ok" if st == "succeeded" else st, detail={"mode": b.mode, "hosts": len(snap["hosts"]), "status": st, "inventory_version": snap["source_version"]}, scope=str(p["id"]))
    if st != "succeeded": ctx.emit("config.run_" + st, run["id"], {"hosts": len(snap["hosts"])}, project_id=p["id"], severity="high")
    return {"run_id": str(run["id"]), "status": st, "warnings": warns, "changed_hosts": sum(1 for r in results if r == "changed")}

class RetryIn(BaseModel):
    hosts: list[str]
@router.post("/v1/config/runs/{rid}/retry", status_code=201)
def retry(rid: str, b: RetryIn, ctx: Ctx = Depends(ctx_dep)):
    r = ctx.one("select * from config_runs where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not r: ctx.not_found("run")
    ctx.require("config:run", r["project_id"]); p = ctx.one("select * from projects where id=%s", (r["project_id"],))
    snap = resolve_inventory(ctx, p, r["inventory_snapshot"]["inventory"], b.hosts)       # fresh immutable snapshot for the selected hosts (after the correction)
    child = ctx.one("insert into config_runs(tenant_id,project_id,inventory_snapshot,profile,mode,batch,max_fail_pct,status,parent_id,change_id,created_by) values (%s,%s,%s,%s,%s,%s,%s,'running',%s,%s,%s) returning id",
                    (ctx.tenant_id, r["project_id"], J(snap), J(r["profile"]), r["mode"], r["batch"], r["max_fail_pct"], rid, r["change_id"], ctx.uid))
    results, stopped = execute(ctx, p, child["id"], snap, r["profile"], r["mode"], r["batch"], 100)
    st = "failed" if any(x in ("failed", "unreachable") for x in results) else "succeeded"
    ctx.x("update config_runs set status=%s where id=%s", (st, child["id"]))
    ctx.audit("config.retry", "config_run", child["id"], detail={"parent": rid, "hosts": b.hosts}, scope=str(r["project_id"])); return {"run_id": str(child["id"]), "status": st}

@router.get("/v1/config/runs/{rid}")
def get_run(rid: str, ctx: Ctx = Depends(ctx_dep)):
    r = ctx.one("select id,project_id,mode,batch,max_fail_pct,status,parent_id,created_at from config_runs where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not r: ctx.not_found("run")
    ctx.require("config:read", r["project_id"])
    return {**jsonable(r), "hosts": jsonable(ctx.q("select host,outcome,tasks,changes,initial_state,batch_no from host_results where run_id=%s order by batch_no, host", (rid,)))}


@router.get("/v1/projects/{pref}/inventories")
def list_inventories(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("config:read", p["id"])
    return jsonable(ctx.q("select name, version, doc from inventories where tenant_id=%s and project_id=%s order by name", (ctx.tenant_id, p["id"])))

@router.get("/v1/projects/{pref}/config/runs")
def list_config_runs(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("config:read", p["id"])
    return jsonable(ctx.q("select id, mode, batch, max_fail_pct, status, parent_id, created_at, inventory_snapshot->>'inventory' as inventory, (select count(*) from host_results h where h.run_id=c.id) as hosts from config_runs c where tenant_id=%s and project_id=%s order by created_at desc limit 50", (ctx.tenant_id, p["id"])))
