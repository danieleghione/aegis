"""Sensible defaults derived from what is actually being deployed."""
import json
from . import kube

def default_workload_spec(ctx, env, release_id=None):
    """Service name = last segment of the image repository, port = the port the image declares (else 8080), a LoadBalancer, 2 replicas (3 in production).
    Uses the given release, otherwise the latest one of the project. None when there is nothing to base it on."""
    q = ("select i.digest, i.oci_repo from release_items i join releases r on r.id=i.release_id where r.tenant_id=%s and r.id=%s order by i.digest limit 1", (ctx.tenant_id, release_id)) if release_id else \
        ("select i.digest, i.oci_repo from release_items i join releases r on r.id=i.release_id where r.tenant_id=%s and r.project_id=%s order by r.created_at desc limit 1", (ctx.tenant_id, env["project_id"]))
    img = ctx.one(*q)
    if not img: return None
    port = 8080
    try:
        from .registry import bpath
        mf = json.loads(bpath(ctx.tenant_id, img["digest"]).read_bytes()); cfg = json.loads(bpath(ctx.tenant_id, mf["config"]["digest"]).read_bytes()).get("config") or {}
        ports = [int(k.split("/")[0]) for k in (cfg.get("ExposedPorts") or {})]
        if ports: port = ports[0]
    except Exception: pass
    name = kube.wname({"repository": img["oci_repo"], "role": "app"})
    return {"workloads": {name: {"port": port, "probe_path": "/", "service": "LoadBalancer", "replicas": 3 if env["kind"] == "prod" else 2}}}
