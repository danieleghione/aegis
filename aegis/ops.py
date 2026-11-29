"""Operations: health, metrics, retention/legal hold, admin status, backup/restore/upgrade (section 10, PRD-01)."""
import datetime as dt, hashlib, json, os, pathlib, shutil, subprocess, tarfile, urllib.parse, platform, sys
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now
from .db import J, connect, migrate
from .config import settings
from .iam import jsonable
from .security import sha256, canon
from . import __version__, attest, engines, sec

router = APIRouter(route_class=AegisRoute)

@router.get("/healthz")
def healthz(): return {"status": "ok", "version": __version__}

@router.get("/readyz")
def readyz():
    try:
        with connect() as c: c.execute("select 1")
        return {"status": "ready"}
    except Exception as e: raise HTTPException(503, f"database non raggiungibile: {e}")

def metrics_for(ctx):
    m = {}
    m["aegis_queue_depth"] = ctx.one("select count(*) c from job_attempts where tenant_id=%s and status='queued'", (ctx.tenant_id,))["c"]
    m["aegis_queue_oldest_age_seconds"] = float(ctx.one("select coalesce(extract(epoch from now()-min(created_at)),0) a from job_attempts where tenant_id=%s and status='queued'", (ctx.tenant_id,))["a"])
    m["aegis_expired_leases"] = ctx.one("select count(*) c from job_attempts where tenant_id=%s and status='running' and lease_expires<now()", (ctx.tenant_id,))["c"] + ctx.one("select count(*) c from job_attempts where tenant_id=%s and exit_cause='lease_expired'", (ctx.tenant_id,))["c"]
    m["aegis_engine_errors_total"] = ctx.one("select count(*) c from deliveries where tenant_id=%s and status='dead'", (ctx.tenant_id,))["c"] + ctx.one("select count(*) c from iac_runs where tenant_id=%s and status='uncertain'", (ctx.tenant_id,))["c"]
    m["aegis_sync_lag_environments"] = ctx.one("select count(*) c from environments e where tenant_id=%s and desired_revision > coalesce((select observed_revision from observations o where o.env_id=e.id order by observed_at desc limit 1),0)", (ctx.tenant_id,))["c"]
    fi = sec.feed_info(ctx); m["aegis_feed_age_seconds"] = (now() - fi["updated_at"]).total_seconds() if fi["updated_at"] else -1
    m["aegis_agents_absent"] = ctx.one("select count(*) c from agents where tenant_id=%s and last_contact is not null and last_contact < now() - make_interval(secs=>interval_s*3)", (ctx.tenant_id,))["c"]
    m["aegis_outbox_backlog"] = ctx.one("select count(*) c from outbox where tenant_id=%s and dispatched_at is null", (ctx.tenant_id,))["c"]
    m["aegis_delivery_backlog"] = ctx.one("select count(*) c from deliveries where tenant_id=%s and status in ('pending','retry')", (ctx.tenant_id,))["c"]
    m["aegis_audit_events_total"] = ctx.one("select count(*) c from audit_events where tenant_id=%s", (ctx.tenant_id,))["c"]
    return m

@router.get("/metrics")
def metrics(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage") if not ctx.can("audit:read") else None
    return Response("".join(f"# TYPE {k} gauge\n{k}{{tenant=\"{ctx.tenant_id}\"}} {v}\n" for k, v in metrics_for(ctx).items()), media_type="text/plain; version=0.0.4")

@router.get("/v1/admin/status")
def admin_status(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage")
    fi = sec.feed_info(ctx); lastb = ctx.one("select taken_at, kind from backups where (tenant_id=%s or tenant_id is null) order by taken_at desc limit 1", (ctx.tenant_id,))
    pg = ctx.one("show server_version")["server_version"]
    return {"version": __version__, "python": platform.python_version(), "dependencies": {"postgresql": pg, "git": subprocess.run(["git", "--version"], capture_output=True, text=True).stdout.strip()},
            "engines": engines.ENGINES, "last_updates": {"vulnerability_feed": fi["updated_at"].isoformat() if fi["updated_at"] else None, "feed_version": fi["version"], "scanner_rules": sec.RULES_VERSION, "product_release": __version__},
            "last_backup": jsonable(lastb) if lastb else None, "metrics": metrics_for(ctx)}

@router.get("/v1/admin/engines")
def get_engines(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage"); return engines.ENGINES

# ---------------------------------------------------------------- retention (NFR-06)
class RetIn(BaseModel):
    cls: str; days: int
@router.put("/v1/retention/rules")
def set_rule(b: RetIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("retention:manage")
    if b.cls not in ("evidence", "logs", "observations"): raise HTTPException(422, "classi ammesse: evidence, logs, observations (l'audit non scade)")
    ctx.x("insert into retention_rules values (%s,%s,%s) on conflict (tenant_id,class) do update set days=excluded.days", (ctx.tenant_id, b.cls, b.days)); ctx.audit("retention.rule", "retention", b.cls, detail={"days": b.days}); return {"ok": True}

class HoldIn(BaseModel):
    subject_type: str; subject_id: str; reason: str
@router.post("/v1/retention/holds", status_code=201)
def hold(b: HoldIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("retention:manage"); r = ctx.one("insert into legal_holds(tenant_id,subject_type,subject_id,reason) values (%s,%s,%s,%s) returning id", (ctx.tenant_id, b.subject_type, b.subject_id, b.reason))
    ctx.audit("retention.hold", b.subject_type, b.subject_id, detail={"reason": b.reason}); return {"id": str(r["id"])}
@router.delete("/v1/retention/holds/{hid}")
def release_hold(hid: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("retention:manage"); ctx.x("update legal_holds set released_at=now() where id=%s and tenant_id=%s", (hid, ctx.tenant_id)); ctx.audit("retention.hold_release", "hold", hid); return {"ok": True}

def protected_evidence(ctx, e):
    """Evidence still required by a release in use (latest observation) or by an open incident, or under legal hold."""
    if ctx.one("select 1 from legal_holds where tenant_id=%s and released_at is null and ((subject_type='release' and subject_id=%s) or (subject_type='evidence' and subject_id=%s))", (ctx.tenant_id, str(e["release_id"]), str(e["id"]))): return "legal_hold"
    if ctx.one("select 1 from incidents where tenant_id=%s and status='open' and release_ids ? %s", (ctx.tenant_id, str(e["release_id"]))): return "open_incident"
    if ctx.one("select 1 from deployments d where d.release_id=%s and d.state in ('in_progress','succeeded') and d.desired_revision=(select desired_revision from environments where id=d.env_id)", (e["release_id"],)): return "in_use"
    return None

@router.post("/v1/retention/sweep")
def sweep(dry_run: bool = False, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("retention:manage"); out = {"expired": 0, "suspended": [], "deleted": 0}
    for e in ctx.q("select * from evidence where tenant_id=%s and retention_until<now()", (ctx.tenant_id,)):
        out["expired"] += 1; why = protected_evidence(ctx, e)
        if why: out["suspended"].append({"evidence": str(e["id"]), "reason": why}); continue
        if not dry_run:
            pathlib.Path(e["blob_ptr"]).unlink(missing_ok=True); ctx.x("delete from evidence where id=%s", (e["id"],)); out["deleted"] += 1
    for cls, tbl in (("logs", None),):
        r = ctx.one("select days from retention_rules where tenant_id=%s and class='logs'", (ctx.tenant_id,))
        if r and not dry_run: ctx.x("update job_attempts set log='[log scaduto per retention]' where tenant_id=%s and finished_at < now()-make_interval(days=>%s) and log not like '[log scaduto%%'", (ctx.tenant_id, r["days"]))
    ctx.audit("retention.sweep", "retention", None, detail=out); return out

# ---------------------------------------------------------------- backup / restore / upgrade (NFR-03, NFR-07) — CLI-driven
def _pg_args(dsn):
    u = urllib.parse.urlparse(dsn); env = {**os.environ, "PGPASSWORD": u.password or ""}
    return ["-h", u.hostname or "localhost", "-p", str(u.port or 5432), "-U", u.username or "postgres"], env, u.path.lstrip("/")

def backup(dsn=None, dest=None, label="manual"):
    settings.ensure(); dsn = dsn or settings.dsn; args, env, db = _pg_args(dsn)
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ"); d = pathlib.Path(dest or settings.backup_dir) / f"aegis-{label}-{ts}"; d.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(["pg_dump", *args, "-Fc", "-f", str(d / "db.dump"), db], capture_output=True, text=True, env=env)
    if r.returncode: raise RuntimeError(f"pg_dump: {r.stderr}")
    with tarfile.open(d / "data.tar.gz", "w:gz") as t:
        for sub in ("repos", "blobs", "evidence", "audit-escrow", "iac-world", "hosts"):
            if (settings.data / sub).exists(): t.add(settings.data / sub, arcname=sub)
        if (settings.data / "master.key").exists(): t.add(settings.data / "master.key", arcname="master.key")
    sd = d / "signer-keys.tar.gz"   # separate artifact: signer custody stays apart from the main backup
    with tarfile.open(sd, "w:gz") as t: t.add(settings.signer_dir, arcname="signer")
    os.chmod(sd, 0o600)
    vd = d / "vault-keys.tar.gz"     # vault master keys: custody separate from DB dump and data archive (neither alone can decrypt credentials)
    with tarfile.open(vd, "w:gz") as t: t.add(settings.vault_dir, arcname="vault")
    os.chmod(vd, 0o600)
    man = {"created": ts, "version": __version__, "files": {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(d.iterdir()) if f.is_file()}}
    (d / "MANIFEST.json").write_text(json.dumps(man, indent=2))
    with connect(dsn) as c: c.execute("insert into backups(path,kind,checksum) values (%s,%s,%s)", (str(d), label, man["files"]["db.dump"])); c.commit()
    return d

def restore(bdir, target_db, data_dir, admin_dsn=None):
    """Restore into an ISOLATED database + data directory, then validate (never touches production)."""
    bdir = pathlib.Path(bdir); man = json.loads((bdir / "MANIFEST.json").read_text())
    for f, h in man["files"].items():
        if hashlib.sha256((bdir / f).read_bytes()).hexdigest() != h: raise RuntimeError(f"checksum errato: {f}")
    admin_dsn = admin_dsn or settings.dsn; args, env, _ = _pg_args(admin_dsn)
    subprocess.run(["dropdb", *args, "--if-exists", target_db], env=env, capture_output=True); 
    r = subprocess.run(["createdb", *args, target_db], env=env, capture_output=True, text=True)
    if r.returncode: raise RuntimeError(r.stderr)
    r = subprocess.run(["pg_restore", *args, "-d", target_db, "--no-owner", str(bdir / "db.dump")], env=env, capture_output=True, text=True)
    if r.returncode and "already exists" not in r.stderr: raise RuntimeError(f"pg_restore: {r.stderr[:500]}")
    dd = pathlib.Path(data_dir); dd.mkdir(parents=True, exist_ok=True)
    with tarfile.open(bdir / "data.tar.gz") as t: t.extractall(dd, filter="data")
    if (bdir / "signer-keys.tar.gz").exists():
        with tarfile.open(bdir / "signer-keys.tar.gz") as t: t.extractall(dd, filter="data")
    if (bdir / "vault-keys.tar.gz").exists():
        with tarfile.open(bdir / "vault-keys.tar.gz") as t: t.extractall(dd, filter="data")
    return validate_restore(admin_dsn.rsplit("/", 1)[0] + "/" + target_db, dd)

def validate_restore(dsn, data_dir):
    """References, signatures and pull of active digests before reopening the service."""
    from cryptography.hazmat.primitives import serialization
    from .evidence import verify_chain
    from .core import Ctx
    res = {"ok": True, "checks": {}}
    with connect(dsn) as c:
        ctx = Ctx(c)
        for t in c.execute("select id from tenants").fetchall():
            ctx.tenant_id = t["id"]; tid = str(t["id"]); chk = {}
            miss = [b["digest"] for b in c.execute("select digest from blobs where tenant_id=%s", (t["id"],)).fetchall() if not (data_dir / "blobs" / tid / b["digest"].split(":")[1]).exists()]
            chk["blobs_missing"] = miss
            chk["repos_missing"] = [str(r["id"]) for r in c.execute("select id,path from repos where tenant_id=%s", (t["id"],)).fetchall() if not (data_dir / "repos" / tid / pathlib.Path(r["path"]).name).exists()]
            bad_sig = []
            for a in c.execute("select a.*, k.public_key from attestations a join signing_keys k on k.key_id=a.key_id where a.tenant_id=%s", (t["id"],)).fetchall():
                if not attest.verify_sig(a["public_key"], canon(a["statement"]).encode(), a["signature"]): bad_sig.append(str(a["id"]))
            chk["bad_signatures"] = bad_sig
            from .evidence import verify_chain
            chk["audit_chain_corrupt"] = verify_chain(ctx)
            active = set()
            for o in c.execute("select distinct on (env_id) digests from observations where tenant_id=%s order by env_id, observed_at desc", (t["id"],)).fetchall(): active.update(o["digests"] or [])
            chk["active_digests_not_pullable"] = [d for d in active if not (data_dir / "blobs" / tid / d.split(":")[1]).exists()]
            chk["vault_keys_missing"] = sorted({r["kek_version"] for r in c.execute("select distinct kek_version from vault_secrets where tenant_id=%s", (t["id"],)).fetchall() if not (data_dir / "vault" / f"master-{r['kek_version']:04d}.key").exists()}) if not os.environ.get("AEGIS_VAULT_MASTER_KEY") else []
            chk["signer_keys_present"] = all((data_dir / "signer" / (k["key_id"] + ".pem")).exists() for k in c.execute("select key_id from signing_keys where tenant_id=%s and status='active'", (t["id"],)).fetchall())
            if c.execute("select 1 from storage_config where tenant_id=%s and enabled", (t["id"],)).fetchone():      # code and artifacts live in S3 (encrypted): the local cache is not the source of truth
                chk["blobs_missing"] = []; chk["repos_missing"] = []; chk["active_digests_not_pullable"] = []; chk["storage"] = "s3: verificare con «Prova di ripristino» (Sistema → Archiviazione)"
            res["checks"][tid] = chk
            if any(v for k, v in chk.items() if k not in ("signer_keys_present", "storage")) or not chk["signer_keys_present"]: res["ok"] = False
    return res

def upgrade(package_dir, public_key_b64=None):
    """Signed package → backup → migrations → health. On failure the backup path is reported for rollback."""
    pkg = pathlib.Path(package_dir); man = json.loads((pkg / "release-manifest.json").read_text())
    body = {k: v for k, v in man.items() if k != "signature"}
    if public_key_b64 and not attest.verify_sig(public_key_b64, canon(body).encode(), man["signature"]): raise RuntimeError("firma del pacchetto non valida: aggiornamento rifiutato")
    b = backup(label="pre-upgrade")
    try: migrate(); 
    except Exception as e: raise RuntimeError(f"migrazione fallita: ripristinare da {b}: {e}")
    return {"backup": str(b), "version": man.get("version")}


# ---------------------------------------------------------------- backup / restore test from the console (admin)
import tempfile, shutil, uuid as _uuid
@router.post("/v1/ops/backup", status_code=201)
def api_backup(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage")
    try: d = backup(label="console")
    except Exception as e: raise HTTPException(500, f"backup non riuscito: {e}")
    ctx.audit("ops.backup", "backup", str(d)); return {"path": str(d), "files": sorted(p.name for p in pathlib.Path(d).iterdir())}

@router.get("/v1/ops/backups")
def api_backups(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage")
    return jsonable(ctx.q("select path, taken_at, kind from backups order by taken_at desc limit 20"))

class RestoreTest(BaseModel):
    path: str
@router.post("/v1/ops/restore-test")
def api_restore_test(b: RestoreTest, ctx: Ctx = Depends(ctx_dep)):
    """Restores the backup into a throw-away database and data directory, validates references/signatures/audit chain/pull of active digests, then drops everything."""
    ctx.require("ops:manage")
    if not str(pathlib.Path(b.path).resolve()).startswith(str(settings.backup_dir.resolve())): raise HTTPException(422, "percorso fuori dalla cartella dei backup")
    name = f"aegis_rt_{_uuid.uuid4().hex[:8]}"; tmp = pathlib.Path(tempfile.mkdtemp(prefix="aegis-restore-"))
    try: res = restore(b.path, name, tmp)
    except Exception as e: raise HTTPException(500, f"ripristino non riuscito: {e}")
    finally:
        args, env, _ = _pg_args(settings.dsn); subprocess.run(["dropdb", *args, "--if-exists", name], env=env, capture_output=True); shutil.rmtree(tmp, ignore_errors=True)
    ctx.audit("ops.restore_test", "backup", b.path, outcome="ok" if res["ok"] else "failed")
    return {"ok": res["ok"], "checks": next(iter(res["checks"].values()), {})}
