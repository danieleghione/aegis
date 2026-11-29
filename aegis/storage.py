"""Durable storage of code and artifacts on an S3-compatible object store.

Model
  * OCI blobs (artifacts): the local directory is a CACHE; S3 is the durable copy. New blobs are uploaded by the worker (encrypted client-side, TLS enforced);
    a blob missing locally is fetched on demand («read-through»), its SHA-256 re-verified against its digest, and cached again. Optional cache size cap.
  * Git repositories: git needs a real filesystem, so the working copy stays local; the durable copy is an encrypted git bundle of ALL refs, uploaded whenever the refs change
    (a few seconds after a push). A repository missing locally (lost volume, new host) is rebuilt from its latest bundle.
  * Everything that leaves the process is encrypted first (s3crypt); the endpoint must be https; credentials are sealed in the vault.
Nothing here weakens a control: deletion of a referenced artifact is still refused by the registry, and every object is verified when read back."""
import hashlib, json, os, pathlib, subprocess, tempfile, threading, time
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now
from .config import settings
from .db import connect, J
from . import vault, objstore, s3crypt

router = APIRouter(route_class=AegisRoute)
_cache, _lock = {}, threading.Lock()
SYNC_BUDGET_S = 20

# ---------------------------------------------------------------- configuration
def _load(tenant_id):
    with connect() as c:
        r = c.execute("select * from storage_config where tenant_id=%s", (tenant_id,)).fetchone()
    if not r: return None
    cred = json.loads(vault.open_(str(tenant_id), str(tenant_id), "s3", r["cred_version"], r))
    return {**{k: r[k] for k in ("endpoint", "region", "bucket", "prefix", "path_style", "ca_pem", "sse", "cache_max_gb", "enabled")}, "access_key": cred["access_key"], "secret_key": cred["secret_key"]}

def store_for(tenant_id):
    """The active S3 store of a tenant, or None. Cached for a few seconds; invalidated on configuration changes."""
    key = str(tenant_id); t = _cache.get(key)
    if t and time.time() - t[0] < 15: return t[1]
    st = None
    try:
        cfg = _load(tenant_id)
        if cfg and cfg["enabled"]: st = objstore.S3Store(tenant_id, cfg)
    except Exception: st = None
    with _lock: _cache[key] = (time.time(), st)
    return st

def invalidate(tenant_id):
    with _lock: _cache.pop(str(tenant_id), None)

def _hex(digest): return digest.split(":", 1)[1]

# ---------------------------------------------------------------- blobs: read-through, existence, deletion
def fetch_blob(tenant_id, digest, dst: pathlib.Path):
    """Materialise a blob from S3 into the local cache. No-op when S3 is off or the object is not there. The content is re-hashed: a wrong object never enters the cache."""
    st = store_for(tenant_id)
    if not st: return False
    try: st.get_file(f"blobs/{_hex(digest)}", dst)
    except KeyError: return False
    except (objstore.StoreError, s3crypt.S3CryptError, vault.VaultError): return False
    h = hashlib.sha256()
    with open(dst, "rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""): h.update(ch)
    if "sha256:" + h.hexdigest() != digest:
        try: os.unlink(dst)
        except OSError: pass
        return False
    return True

def blob_exists(tenant_id, digest, local: pathlib.Path):
    if local.exists(): return True
    st = store_for(tenant_id)
    try: return bool(st and st.exists(f"blobs/{_hex(digest)}"))
    except objstore.StoreError: return False

def blob_deleted(tenant_id, digest):
    st = store_for(tenant_id)
    if not st: return
    try: st.delete(f"blobs/{_hex(digest)}")
    except objstore.StoreError: return
    with connect() as c: c.execute("delete from storage_objects where tenant_id=%s and kind='blob' and name=%s", (tenant_id, digest)); c.commit()

# ---------------------------------------------------------------- repositories: bundle out, rebuild in
def _fingerprint(path):
    r = subprocess.run(["git", "-C", str(path), "for-each-ref", "--format=%(refname) %(objectname)"], capture_output=True, text=True)
    return hashlib.sha256(r.stdout.encode()).hexdigest() if r.returncode == 0 else None, bool(r.stdout.strip())

def sync_repo(tenant_id, st, repo, conn):
    path = pathlib.Path(repo["path"])
    if not path.is_dir(): return False
    fp, has_refs = _fingerprint(path); name = str(repo["id"])
    row = conn.execute("select * from storage_objects where tenant_id=%s and kind='repo' and name=%s", (tenant_id, name)).fetchone()
    if fp is None or (row and row["fingerprint"] == fp): return False
    if not has_refs:                                                                    # empty repository: nothing worth a bundle yet
        return False
    fd, tmp = tempfile.mkstemp(prefix="aegis-bundle-", dir=str(settings.data)); os.close(fd)
    try:
        r = subprocess.run(["git", "-C", str(path), "bundle", "create", tmp, "--all"], capture_output=True, text=True)
        if r.returncode: return False
        key = f"repos/{name}/{int(time.time())}-{fp[:10]}.bundle"; st.put_file(key, tmp)
        conn.execute("insert into storage_objects(tenant_id,kind,name,remote_key,size,fingerprint) values (%s,'repo',%s,%s,%s,%s) on conflict (tenant_id,kind,name) do update set remote_key=excluded.remote_key, size=excluded.size, fingerprint=excluded.fingerprint, synced_at=now()",
                     (tenant_id, name, key, os.path.getsize(tmp), fp)); conn.commit()
    finally:
        try: os.unlink(tmp)
        except OSError: pass
    old = sorted(k for k in st.list(f"repos/{name}/") if k != key)
    for k in old[:-2]: st.delete(k)                                                     # keep the previous two versions as a safety net
    return True

def restore_repo(tenant_id, repo) -> bool:
    """Rebuild a repository from its latest encrypted bundle (all refs, hooks and server settings re-applied)."""
    st = store_for(tenant_id)
    if not st: return False
    path = pathlib.Path(repo["path"]); name = str(repo["id"])
    with connect() as c: row = c.execute("select remote_key from storage_objects where tenant_id=%s and kind='repo' and name=%s", (tenant_id, name)).fetchone()
    try:
        key = row["remote_key"] if row else (sorted(st.list(f"repos/{name}/")) or [None])[-1]
        if not key: return False
        fd, tmp = tempfile.mkstemp(prefix="aegis-restore-", dir=str(settings.data)); os.close(fd)
        try:
            st.get_file(key, tmp)
            from .scm import init_bare
            if path.exists():
                import shutil; shutil.rmtree(path)
            init_bare(path)
            r = subprocess.run(["git", "-C", str(path), "fetch", "-q", tmp, "+refs/*:refs/*"], capture_output=True, text=True)
            if r.returncode: raise objstore.StoreError("bundle non valido: " + r.stderr[:200])
        finally:
            try: os.unlink(tmp)
            except OSError: pass
        return True
    except (objstore.StoreError, s3crypt.S3CryptError, KeyError, vault.VaultError): return False

_restoring = threading.Lock()
def ensure_repo_local(repo):
    """Called before a repository is used: if its directory is gone, rebuild it from S3 (once, serialised)."""
    if os.path.isdir(repo["path"]): return
    with _restoring:
        if not os.path.isdir(repo["path"]): restore_repo(repo["tenant_id"], repo)

def restore_missing():
    """At start-up: every tenant with S3 active gets its missing repositories rebuilt."""
    n = 0
    with connect() as c:
        for t in c.execute("select tenant_id from storage_config where enabled").fetchall():
            for r in c.execute("select * from repos where tenant_id=%s", (t["tenant_id"],)).fetchall():
                if not os.path.isdir(r["path"]) and restore_repo(t["tenant_id"], r): n += 1
    return n

# ---------------------------------------------------------------- the worker duty
def sync(ctx):
    st = store_for(ctx.tenant_id)
    if not st: return "S3 non attivo"
    t0 = time.monotonic(); up = {"blobs": 0, "repos": 0}; err = None
    try:
        with connect() as c:
            for b in c.execute("select b.digest, b.size from blobs b left join storage_objects s on s.tenant_id=b.tenant_id and s.kind='blob' and s.name=b.digest where b.tenant_id=%s and s.name is null order by b.created_at limit 100", (ctx.tenant_id,)).fetchall():
                if time.monotonic() - t0 > SYNC_BUDGET_S: break
                p = settings.blobs_dir / str(ctx.tenant_id) / _hex(b["digest"])
                if p.exists():
                    st.put_file(f"blobs/{_hex(b['digest'])}", p); up["blobs"] += 1
                elif not st.exists(f"blobs/{_hex(b['digest'])}"): continue                                  # nowhere to be found: left for the restore check to report
                c.execute("insert into storage_objects(tenant_id,kind,name,remote_key,size) values (%s,'blob',%s,%s,%s) on conflict do nothing", (ctx.tenant_id, b["digest"], f"blobs/{_hex(b['digest'])}", b["size"])); c.commit()
            for r in c.execute("select * from repos where tenant_id=%s", (ctx.tenant_id,)).fetchall():
                if time.monotonic() - t0 > SYNC_BUDGET_S: break
                if sync_repo(ctx.tenant_id, st, r, c): up["repos"] += 1
            c.execute("update storage_config set last_ok=now(), last_error=null where tenant_id=%s", (ctx.tenant_id,)); c.commit()
        _evict(ctx.tenant_id)
    except (objstore.StoreError, s3crypt.S3CryptError) as e:
        err = str(e)[:300]
        with connect() as c: c.execute("update storage_config set last_error=%s where tenant_id=%s", (err, ctx.tenant_id)); c.commit()
    return {**up, **({"errore": err} if err else {})}

def _evict(tenant_id):
    """Keep the local blob cache under its cap: oldest-accessed blobs that are safely in S3 go first."""
    with connect() as c: cfg = c.execute("select cache_max_gb from storage_config where tenant_id=%s", (tenant_id,)).fetchone()
    if not cfg or not cfg["cache_max_gb"]: return
    d = settings.blobs_dir / str(tenant_id)
    if not d.is_dir(): return
    files = sorted(((f.stat().st_atime, f.stat().st_size, f) for f in d.iterdir() if f.is_file()), key=lambda x: x[0]); total = sum(x[1] for x in files); cap = cfg["cache_max_gb"] * int(os.environ.get("AEGIS_CACHE_UNIT_BYTES", 1 << 30))
    if total <= cap: return
    with connect() as c:
        synced = {r["name"] for r in c.execute("select name from storage_objects where tenant_id=%s and kind='blob'", (tenant_id,)).fetchall()}
    for _, size, f in files:
        if total <= cap * 0.9: break
        if "sha256:" + f.name in synced:
            try: f.unlink(); total -= size
            except OSError: pass

# ---------------------------------------------------------------- API (administrator)
class S3In(BaseModel):
    endpoint: str; bucket: str; region: str = "us-east-1"; prefix: str = "aegis"; path_style: bool = True; ca_pem: str | None = None; sse: str | None = None
    access_key: str | None = None; secret_key: str | None = None; cache_max_gb: int | None = None; activate: bool = True

def _view(ctx):
    r = ctx.one("select * from storage_config where tenant_id=%s", (ctx.tenant_id,))
    if not r: return {"configured": False, "backend": "locale"}
    q = ctx.one("select (select count(*) from blobs b where b.tenant_id=%s and not exists (select 1 from storage_objects s where s.tenant_id=b.tenant_id and s.kind='blob' and s.name=b.digest)) pb, "
                "(select count(*) from storage_objects where tenant_id=%s and kind='blob') sb, (select coalesce(sum(size),0) from storage_objects where tenant_id=%s and kind='blob') bytes, "
                "(select count(*) from storage_objects where tenant_id=%s and kind='repo') sr, (select count(*) from repos where tenant_id=%s) tr", (ctx.tenant_id,) * 5)
    pending_repos = 0
    for rp in ctx.q("select * from repos where tenant_id=%s", (ctx.tenant_id,)):
        fp, has = _fingerprint(rp["path"]); row = ctx.one("select fingerprint from storage_objects where tenant_id=%s and kind='repo' and name=%s", (ctx.tenant_id, str(rp["id"])))
        if has and fp and (not row or row["fingerprint"] != fp): pending_repos += 1
    return {"configured": True, "backend": "s3" if r["enabled"] else "locale (S3 configurato ma spento)", "enabled": r["enabled"], "endpoint": r["endpoint"], "bucket": r["bucket"], "region": r["region"], "prefix": r["prefix"], "path_style": r["path_style"],
            "tls": r["endpoint"].startswith("https://"), "custom_ca": bool(r["ca_pem"]), "sse": r["sse"], "cache_max_gb": r["cache_max_gb"], "credentials": "cifrate nel vault (non leggibili)",
            "encryption": "AES-256-GCM sul lato client, prima dell'invio", "last_ok": r["last_ok"].isoformat() if r["last_ok"] else None, "last_error": r["last_error"],
            "blobs_synced": q["sb"], "blobs_pending": q["pb"], "bytes_synced": int(q["bytes"]), "repos_synced": q["sr"], "repos_total": q["tr"], "repos_pending": pending_repos}

@router.get("/v1/storage")
def get_storage(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("storage:manage"); return _view(ctx)

@router.put("/v1/storage/s3")
def put_s3(b: S3In, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("storage:manage")
    old = ctx.one("select * from storage_config where tenant_id=%s", (ctx.tenant_id,))
    try: objstore.check_endpoint(b.endpoint)
    except objstore.StoreError as e: raise HTTPException(422, str(e))
    if b.sse and b.sse not in ("AES256", "aws:kms"): raise HTTPException(422, "sse: AES256 | aws:kms")
    if b.cache_max_gb is not None and b.cache_max_gb < 1: raise HTTPException(422, "cache_max_gb: almeno 1")
    if b.access_key and b.secret_key: cred = {"access_key": b.access_key.strip(), "secret_key": b.secret_key.strip()}
    elif old: cred = json.loads(vault.open_(str(ctx.tenant_id), str(ctx.tenant_id), "s3", old["cred_version"], old))
    else: raise HTTPException(422, "servono chiave di accesso e chiave segreta")
    cfg = {"endpoint": b.endpoint.strip().rstrip("/"), "region": b.region, "bucket": b.bucket.strip(), "prefix": b.prefix, "path_style": b.path_style, "ca_pem": (b.ca_pem or "").strip() or None, "sse": b.sse, **cred}
    try: res = objstore.S3Store(ctx.tenant_id, cfg).verify()
    except Exception as e: res = {"ok": False, "error": objstore._clean(e)}
    if not res.get("ok"):
        ctx.audit("storage.verify_failed", "storage", None, outcome="failed", detail={"endpoint": cfg["endpoint"], "bucket": cfg["bucket"], "error": res.get("error")}, durable=True)
        raise HTTPException(422, {"message": "l'S3 non ha superato la verifica: " + (res.get("error") or "round trip o cifratura non riusciti"), "verifica": res})
    ver = (old["cred_version"] + 1) if old else 1
    sealed = vault.seal(str(ctx.tenant_id), str(ctx.tenant_id), "s3", ver, json.dumps(cred).encode())
    ctx.x("""insert into storage_config(tenant_id,endpoint,region,bucket,prefix,path_style,ca_pem,sse,cache_max_gb,enabled,cred_version,kek_version,wrapped_dek,ciphertext,updated_by,updated_at)
        values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now()) on conflict (tenant_id) do update set endpoint=excluded.endpoint, region=excluded.region, bucket=excluded.bucket, prefix=excluded.prefix, path_style=excluded.path_style,
        ca_pem=excluded.ca_pem, sse=excluded.sse, cache_max_gb=excluded.cache_max_gb, enabled=excluded.enabled, cred_version=excluded.cred_version, kek_version=excluded.kek_version, wrapped_dek=excluded.wrapped_dek, ciphertext=excluded.ciphertext, updated_by=excluded.updated_by, updated_at=now(), last_error=null""",
          (ctx.tenant_id, cfg["endpoint"], cfg["region"], cfg["bucket"], cfg["prefix"], cfg["path_style"], cfg["ca_pem"], cfg["sse"], b.cache_max_gb, b.activate, ver, sealed["kek_version"], sealed["wrapped_dek"], sealed["ciphertext"], ctx.uid))
    ctx.audit("storage.configure", "storage", None, detail={"endpoint": cfg["endpoint"], "bucket": cfg["bucket"], "enabled": b.activate, "tls": cfg["endpoint"].startswith("https://")}, durable=True)
    invalidate(ctx.tenant_id)
    return {"verifica": res, "attivo": b.activate, "nota": "i dati esistenti vengono copiati in automatico in background" if b.activate else "configurato ma spento"}

@router.post("/v1/storage/{action}")
def storage_action(action: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("storage:manage")
    cfg = ctx.one("select * from storage_config where tenant_id=%s", (ctx.tenant_id,))
    if action not in ("enable", "disable", "verify", "sync", "restore-test"): raise HTTPException(404, "azione sconosciuta")
    if not cfg: raise HTTPException(409, "nessun S3 configurato")
    if action in ("enable", "disable"):
        ctx.x("update storage_config set enabled=%s where tenant_id=%s", (action == "enable", ctx.tenant_id)); invalidate(ctx.tenant_id)
        ctx.audit(f"storage.{action}", "storage", None, durable=True); return _view(ctx)
    st = objstore.S3Store(ctx.tenant_id, _load(ctx.tenant_id) or {})
    if action == "verify":
        try: return st.verify()
        except Exception as e: return {"ok": False, "error": objstore._clean(e)}
    if action == "sync":
        r = sync(ctx) if cfg["enabled"] else "S3 spento"; return {"risultato": r, "stato": _view(ctx)}
    return restore_test(ctx, st)

def restore_test(ctx, st):
    """Proves the backup can actually be used: reads a random synced blob and the latest bundle of a repository back from S3, decrypts them and verifies them."""
    out = {"blob": None, "repository": None}
    b = ctx.one("select name from storage_objects where tenant_id=%s and kind='blob' order by random() limit 1", (ctx.tenant_id,))
    if b:
        fd, tmp = tempfile.mkstemp(dir=str(settings.data)); os.close(fd)
        try:
            st.get_file(f"blobs/{_hex(b['name'])}", tmp); h = hashlib.sha256(open(tmp, "rb").read()).hexdigest()
            out["blob"] = {"digest": b["name"], "ok": "sha256:" + h == b["name"], "detail": "letto da S3, decifrato e il suo hash coincide con il digest"}
        except Exception as e: out["blob"] = {"digest": b["name"], "ok": False, "detail": str(e)[:200]}
        finally:
            try: os.unlink(tmp)
            except OSError: pass
    r = ctx.one("select * from storage_objects where tenant_id=%s and kind='repo' order by random() limit 1", (ctx.tenant_id,))
    if r:
        fd, tmp = tempfile.mkstemp(dir=str(settings.data)); os.close(fd)
        try:
            st.get_file(r["remote_key"], tmp)
            with tempfile.TemporaryDirectory(dir=str(settings.data)) as td:                       # a complete bundle verifies in an empty repository
                subprocess.run(["git", "init", "-q", td], check=True); v = subprocess.run(["git", "-C", td, "bundle", "verify", tmp], capture_output=True, text=True)
            out["repository"] = {"repo": r["name"], "ok": v.returncode == 0, "detail": "bundle letto da S3, decifrato e verificato da git" if v.returncode == 0 else v.stderr[:200]}
        except Exception as e: out["repository"] = {"repo": r["name"], "ok": False, "detail": str(e)[:200]}
        finally:
            try: os.unlink(tmp)
            except OSError: pass
    out["ok"] = all(x["ok"] for x in out.values() if x) and any(out.values())
    ctx.audit("storage.restore_test", "storage", None, outcome="ok" if out["ok"] else "failed", detail={k: (v or {}).get("ok") for k, v in out.items() if k != "ok"})
    return out

def rewrap_all_tenants(to_version):
    """Used by `aegis vault rotate-kek`: re-wrap the data key of every S3 object (server-side copy, no data moves)."""
    out = {}
    with connect() as c:
        ts = [r["tenant_id"] for r in c.execute("select tenant_id from storage_config").fetchall()]
    for t in ts:
        try:
            cfg = _load(t); out[str(t)] = objstore.S3Store(t, cfg).rewrap_all(to_version)
        except Exception as e: out[str(t)] = {"error": str(e)[:200]}
    return out
