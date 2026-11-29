"""Background duties: outbox dispatch, deliveries, SIEM export, built-in simulated targets, rollout sweep, lease reaping, audit manifests.
Each duty runs in its OWN transaction and failure domain: a broken connector must never stop rollout checks or environment observation."""
import logging, time, datetime as dt
from .db import connect
from .core import system_ctx
from . import connectors, cd, ci, evidence, iac, simtarget, kubetarget, scm, storage, secops
log = logging.getLogger("aegis.worker")

def _manifest(ctx, every_s):
    last = ctx.one("select max(created_at) t from audit_manifests where tenant_id=%s", (ctx.tenant_id,))["t"]
    if not last or (dt.datetime.now(dt.timezone.utc) - last).total_seconds() > every_s: evidence.make_manifest(ctx)
    return "ok"

def tick(manifest_every_s=300):
    with connect() as c: tenants = [t["id"] for t in c.execute("select id from tenants").fetchall()]
    duties = [("reap", lambda ctx: ci.reap(ctx)), ("sim", simtarget.tick), ("kube", kubetarget.tick), ("automerge", scm.auto_merge_tick), ("storage", storage.sync), ("feed", secops.feed_tick), ("sweep", cd.sweep), ("connectors", connectors.run_workers), ("manifest", lambda ctx: _manifest(ctx, manifest_every_s))]
    out = {}
    for tid in tenants:
        res = {}
        for name, fn in duties:
            try:
                with system_ctx(tid) as ctx: res[name] = fn(ctx)
            except Exception as e:
                res[name] = f"errore: {e}"; log.exception("duty %s failed for tenant %s", name, tid)
        out[str(tid)] = res
    return out

def loop(interval=5):
    while True:
        try: tick()
        except Exception: log.exception("tick")
        time.sleep(interval)
