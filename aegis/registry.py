"""OCI distribution (v2 subset) + generic artifacts (REG-01)."""
import hashlib, json, os, re, uuid, pathlib
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse, FileResponse
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool
from .core import AegisRoute, Ctx, ctx_dep, project_of
from .db import J
from .config import settings
from .iam import jsonable

router = APIRouter(route_class=AegisRoute)
RELEASE_TAG = re.compile(r"^v?\d+\.\d+\.\d+([-+][\w.]+)?$")
HDR = {"Docker-Distribution-API-Version": "registry/2.0"}

def err(status, code, msg, **h):
    return JSONResponse({"errors": [{"code": code, "message": msg}]}, status_code=status, headers={**HDR, **h})

def bpath(tenant_id, digest, fetch=True):
    """Local path of a blob. With S3 active and the blob not in the local cache, it is fetched (and hash-verified) first: callers never need to know where the bytes live."""
    d = settings.blobs_dir / str(tenant_id); d.mkdir(parents=True, exist_ok=True); p = d / digest.split(":", 1)[1]
    if fetch and not p.exists():
        from . import storage
        storage.fetch_blob(tenant_id, digest, p)
    return p
def upath(uid): 
    d = settings.blobs_dir / "_uploads"; d.mkdir(parents=True, exist_ok=True); return d / str(uid)

def store_blob(ctx, data: bytes, media_type=None):
    dg = "sha256:" + hashlib.sha256(data).hexdigest(); p = bpath(ctx.tenant_id, dg, fetch=False)
    if not p.exists(): p.write_bytes(data)
    ctx.x("insert into blobs(tenant_id,digest,size,media_type) values (%s,%s,%s,%s) on conflict do nothing", (ctx.tenant_id, dg, len(data), media_type)); return dg

def _project(ctx, name):
    slug = name.split("/")[0]
    p = ctx.one("select * from projects where tenant_id=%s and slug=%s", (ctx.tenant_id, slug))
    return p

@router.api_route("/v2/", methods=["GET"])
def v2_root(ctx: Ctx = Depends(ctx_dep)):
    return JSONResponse({}, headers=HDR)

@router.api_route("/v2/{rest:path}", methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"])
async def v2(rest: str, request: Request, ctx: Ctx = Depends(ctx_dep)):
    m = re.match(r"^(.+)/(blobs/uploads/?|blobs/uploads/[0-9a-f-]+|blobs/sha256:[0-9a-f]{64}|manifests/[^/]+|tags/list)$", rest)
    if not m: return err(404, "NAME_UNKNOWN", "percorso non riconosciuto")
    name, tail = m.group(1), m.group(2); meth = request.method
    p = _project(ctx, name)
    if not p: return err(404, "NAME_UNKNOWN", "progetto sconosciuto (il nome deve iniziare con lo slug del progetto)")
    write = meth in ("POST", "PUT", "PATCH", "DELETE")
    if not ctx.can("registry:push" if write else "registry:pull", p["id"]):
        ctx.audit("registry.denied", "oci_repo", name, outcome="denied", durable=True); request.state.commit_on_error = True
        return err(403, "DENIED", "permesso negato")
    body = await request.body()
    if tail.startswith("blobs/uploads"):
        if meth == "POST":
            dg = request.query_params.get("digest")
            if dg:   # monolithic
                return await run_in_threadpool(finish_upload, ctx, name, body, dg)
            u = ctx.one("insert into oci_uploads(tenant_id,repo) values (%s,%s) returning id", (ctx.tenant_id, name)); upath(u["id"]).write_bytes(b"")
            return Response(status_code=202, headers={**HDR, "Location": f"/v2/{name}/blobs/uploads/{u['id']}", "Docker-Upload-UUID": str(u["id"]), "Range": "0-0"})
        uid = tail.rsplit("/", 1)[-1]
        u = ctx.one("select * from oci_uploads where id=%s and tenant_id=%s", (uid, ctx.tenant_id)) if re.fullmatch(r"[0-9a-f-]{36}", uid) else None
        if not u: return err(404, "BLOB_UPLOAD_UNKNOWN", "upload sconosciuto")
        f = upath(uid)
        if meth == "PATCH":
            with open(f, "ab") as fh: fh.write(body)
            return Response(status_code=202, headers={**HDR, "Location": f"/v2/{name}/blobs/uploads/{uid}", "Range": f"0-{max(f.stat().st_size-1,0)}", "Docker-Upload-UUID": uid})
        if meth == "PUT":
            dg = request.query_params.get("digest")
            if not dg: return err(400, "DIGEST_INVALID", "digest mancante")
            data = f.read_bytes() + body
            r = await run_in_threadpool(finish_upload, ctx, name, data, dg)
            if r.status_code == 201: f.unlink(missing_ok=True); ctx.x("delete from oci_uploads where id=%s", (uid,))
            return r
        if meth == "DELETE": f.unlink(missing_ok=True); ctx.x("delete from oci_uploads where id=%s", (uid,)); return Response(status_code=204)
    if tail.startswith("blobs/sha256:"):
        dg = tail.split("/", 1)[1]
        b = ctx.one("select * from blobs where tenant_id=%s and digest=%s", (ctx.tenant_id, dg))
        if not b or not bpath(ctx.tenant_id, dg).exists(): return err(404, "BLOB_UNKNOWN", "blob sconosciuto")
        h = {**HDR, "Docker-Content-Digest": dg, "Content-Length": str(b["size"])}
        if meth == "HEAD": return Response(status_code=200, headers=h, media_type="application/octet-stream")
        return Response(content=bpath(ctx.tenant_id, dg).read_bytes(), headers=h, media_type="application/octet-stream")
    if tail.startswith("manifests/"):
        ref = tail.split("/", 1)[1]
        if meth == "PUT": return put_manifest(ctx, name, ref, body, request.headers.get("content-type", "application/vnd.oci.image.manifest.v1+json"), p)
        if meth in ("GET", "HEAD"):
            dg = ref if ref.startswith("sha256:") else None
            if not dg:
                t = ctx.one("select digest from oci_tags where tenant_id=%s and repo=%s and tag=%s", (ctx.tenant_id, name, ref))
                if not t: return err(404, "MANIFEST_UNKNOWN", "manifest sconosciuto")
                dg = t["digest"]
            mf = ctx.one("select * from oci_manifests where tenant_id=%s and repo=%s and digest=%s", (ctx.tenant_id, name, dg))
            if not mf: return err(404, "MANIFEST_UNKNOWN", "manifest sconosciuto")
            bp = bpath(ctx.tenant_id, dg)
            if not bp.exists(): return err(404, "MANIFEST_UNKNOWN", "manifest non disponibile (né in locale né nell'archivio)")      # e.g. an object in S3 that fails verification is never served
            if meth == "GET": ctx.x("update oci_manifests set pulls=pulls+1, last_pulled_at=now() where tenant_id=%s and repo=%s and digest=%s", (ctx.tenant_id, name, dg))      # scaricamenti (la HEAD di verifica non conta)
            h = {**HDR, "Docker-Content-Digest": dg, "Content-Length": str(bp.stat().st_size)}      # HEAD must report the real size: containerd/docker reject «content size of zero»
            return Response(content=b"" if meth == "HEAD" else bp.read_bytes(), headers=h, media_type=mf["media_type"])
        if meth == "DELETE":
            if ctx.one("select 1 from release_items where tenant_id=%s and digest=%s", (ctx.tenant_id, ref)): return err(409, "DENIED", "artefatto referenziato da una release: non cancellabile")
            ctx.x("delete from oci_tags where tenant_id=%s and repo=%s and digest=%s", (ctx.tenant_id, name, ref)); ctx.x("delete from oci_manifests where tenant_id=%s and repo=%s and digest=%s", (ctx.tenant_id, name, ref))
            ctx.audit("registry.manifest_delete", "artifact", ref); return Response(status_code=202)
    if tail == "tags/list":
        tags = [r["tag"] for r in ctx.q("select tag from oci_tags where tenant_id=%s and repo=%s order by tag", (ctx.tenant_id, name))]
        return JSONResponse({"name": name, "tags": tags}, headers=HDR)
    return err(405, "UNSUPPORTED", "operazione non supportata")

def finish_upload(ctx, name, data, claimed):
    actual = "sha256:" + hashlib.sha256(data).hexdigest()
    if claimed != actual:
        ctx.audit("registry.digest_mismatch", "oci_repo", name, outcome="denied", detail={"claimed": claimed, "actual": actual}, durable=True)
        return err(400, "DIGEST_INVALID", f"digest dichiarato {claimed} diverso dal calcolato {actual}: upload parziale o corrotto rifiutato")
    store_blob(ctx, data); ctx.audit("registry.blob_push", "artifact", actual, detail={"repo": name, "size": len(data)})
    return Response(status_code=201, headers={**HDR, "Location": f"/v2/{name}/blobs/{actual}", "Docker-Content-Digest": actual})

def put_manifest(ctx, name, ref, body, mt, project):
    try: mf = json.loads(body)
    except Exception: return err(400, "MANIFEST_INVALID", "JSON non valido")
    refs = []
    if mf.get("config", {}).get("digest"): refs.append(mf["config"]["digest"])
    refs += [l["digest"] for l in mf.get("layers", []) if "digest" in l]
    refs += [m["digest"] for m in mf.get("manifests", []) if "digest" in m]
    missing = [d for d in refs if not ctx.one("select 1 from blobs where tenant_id=%s and digest=%s", (ctx.tenant_id, d)) and not ctx.one("select 1 from oci_manifests where tenant_id=%s and digest=%s", (ctx.tenant_id, d))]
    if missing: return err(400, "MANIFEST_BLOB_UNKNOWN", f"blob mancanti: {missing[:3]}")
    dg = "sha256:" + hashlib.sha256(body).hexdigest()
    is_tag = not ref.startswith("sha256:")
    if not is_tag and ref != dg: return err(400, "DIGEST_INVALID", "il digest nel percorso non corrisponde al contenuto")
    if is_tag and RELEASE_TAG.match(ref):
        ex = ctx.one("select digest from oci_tags where tenant_id=%s and repo=%s and tag=%s", (ctx.tenant_id, name, ref))
        if ex and ex["digest"] != dg:
            ctx.audit("registry.tag_immutable_violation", "oci_repo", name, outcome="denied", detail={"tag": ref, "existing": ex["digest"], "attempted": dg}, durable=True)
            return err(409, "TAG_INVALID", f"il tag di release {ref} è immutabile e punta già a {ex['digest']}")
    store_blob(ctx, body, mt)
    ctx.x("insert into oci_manifests(tenant_id,repo,digest,media_type,refs,pushed_by) values (%s,%s,%s,%s,%s,%s) on conflict (tenant_id,repo,digest) do nothing", (ctx.tenant_id, name, dg, mt, refs, ctx.uid))
    if is_tag:
        ctx.x("insert into oci_tags values (%s,%s,%s,%s,%s) on conflict (tenant_id,repo,tag) do update set digest=excluded.digest, updated_at=now()", (ctx.tenant_id, name, ref, dg, bool(RELEASE_TAG.match(ref))))
    ctx.audit("registry.manifest_push", "artifact", dg, detail={"repo": name, "ref": ref}, scope=str(project["id"]))
    return Response(status_code=201, headers={**HDR, "Location": f"/v2/{name}/manifests/{dg}", "Docker-Content-Digest": dg})

# ---------- generic files
@router.put("/v1/generic/{pslug}/{path:path}", status_code=201)
async def put_generic(pslug: str, path: str, request: Request, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pslug); ctx.require("registry:push", p["id"])
    data = await request.body(); dg = store_blob(ctx, data, "application/octet-stream")
    if RELEASE_TAG.match(path.rsplit("/", 1)[-1].rsplit("-", 1)[-1].replace(".tar.gz", "")) or re.search(r"/v?\d+\.\d+\.\d+", "/" + path):
        ex = ctx.one("select digest from oci_tags where tenant_id=%s and repo=%s and tag=%s", (ctx.tenant_id, f"_generic/{pslug}", path))
        if ex and ex["digest"] != dg: raise HTTPException(409, "file di release immutabile")
    ctx.x("insert into oci_tags values (%s,%s,%s,%s,true) on conflict (tenant_id,repo,tag) do update set digest=excluded.digest, updated_at=now()", (ctx.tenant_id, f"_generic/{pslug}", path, dg))
    ctx.audit("registry.generic_push", "artifact", dg, detail={"path": path}, scope=str(p["id"])); return {"digest": dg}

@router.get("/v1/generic/{pslug}/{path:path}")
def get_generic(pslug: str, path: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pslug); ctx.require("registry:pull", p["id"])
    t = ctx.one("select digest from oci_tags where tenant_id=%s and repo=%s and tag=%s", (ctx.tenant_id, f"_generic/{pslug}", path))
    if not t: ctx.not_found("file")
    return Response(content=bpath(ctx.tenant_id, t["digest"]).read_bytes(), headers={"Docker-Content-Digest": t["digest"]}, media_type="application/octet-stream")

# ---------- retention / GC
def referenced_digests(ctx):
    """Everything that must survive GC: manifests' referenced blobs, release items, active desired states, latest observations."""
    keep = set()
    for r in ctx.q("select digest, refs from oci_manifests where tenant_id=%s", (ctx.tenant_id,)):
        if ctx.one("select 1 from oci_tags where tenant_id=%s and digest=%s", (ctx.tenant_id, r["digest"])): keep.add(r["digest"]); keep.update(r["refs"])
    for r in ctx.q("select digest from release_items where tenant_id=%s", (ctx.tenant_id,)): keep.add(r["digest"])
    for r in ctx.q("select digest from oci_tags where tenant_id=%s", (ctx.tenant_id,)): keep.add(r["digest"])
    for r in ctx.q("select digests from desired_states where tenant_id=%s", (ctx.tenant_id,)):
        keep.update(r["digests"] if isinstance(r["digests"], list) else r["digests"].values())
    for r in ctx.q("select distinct on (env_id) digests from observations where tenant_id=%s order by env_id, observed_at desc", (ctx.tenant_id,)):
        if r["digests"]: keep.update(r["digests"] if isinstance(r["digests"], list) else r["digests"].values())
    # a kept manifest keeps its blobs
    for r in ctx.q("select digest, refs from oci_manifests where tenant_id=%s", (ctx.tenant_id,)):
        if r["digest"] in keep: keep.update(r["refs"])
    for r in ctx.q("select digest from build_outputs where tenant_id=%s", (ctx.tenant_id,)): keep.add(r["digest"])
    return keep

@router.post("/v1/registry/gc")
def gc(dry_run: bool = False, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage")
    keep = referenced_digests(ctx); removed = []
    held = {h["subject_id"] for h in ctx.q("select subject_id from legal_holds where tenant_id=%s and subject_type='artifact' and released_at is null", (ctx.tenant_id,))}
    for b in ctx.q("select digest from blobs where tenant_id=%s and created_at < now() - interval '0 seconds'", (ctx.tenant_id,)):
        if b["digest"] in keep or b["digest"] in held: continue
        removed.append(b["digest"])
        if not dry_run:
            bpath(ctx.tenant_id, b["digest"], fetch=False).unlink(missing_ok=True); __import__("aegis.storage", fromlist=["x"]).blob_deleted(ctx.tenant_id, b["digest"]); ctx.x("delete from blobs where tenant_id=%s and digest=%s", (ctx.tenant_id, b["digest"]))
    ctx.audit("registry.gc", "registry", None, detail={"removed": len(removed), "dry_run": dry_run}); return {"removed": removed, "kept": len(keep)}

@router.get("/v1/projects/{pref}/artifacts")
def artifacts(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("registry:pull", p["id"])
    return jsonable(ctx.q("""select m.repo, m.digest, m.media_type, (select array_agg(tag) from oci_tags t where t.tenant_id=m.tenant_id and t.repo=m.repo and t.digest=m.digest) as tags
        from oci_manifests m where m.tenant_id=%s and m.repo like %s""", (ctx.tenant_id, p["slug"] + "/%")))
