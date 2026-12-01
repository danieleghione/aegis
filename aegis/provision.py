"""Runner enrolment for container installs. Waits until the first organization exists (created by the first registration), then issues the
runner machine tokens straight from the database (no pre-existing admin credentials needed) into a volume only the runners mount. Idempotent."""
import argparse, os, pathlib, sys, time
from .db import connect
from .config import settings, database_dsn
from .core import system_ctx
from .iam import create_user, mk_token

def first_tenant(name=None):
    with connect() as c:
        r = c.execute("select id,name from tenants where (%s::text is null or name=%s) order by created_at limit 1", (name, name)).fetchone()
        return r

def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--runner-dir", default="/secrets/runner"); ap.add_argument("--ttl-days", type=int, default=365); ap.add_argument("--rotate", action="store_true", default=os.environ.get("AEGIS_ROTATE") == "1")
    ap.add_argument("--timeout", type=int, default=0, help="0 = wait indefinitely for the first organization")
    a = ap.parse_args(argv); rd = pathlib.Path(a.runner_dir); rd.mkdir(parents=True, exist_ok=True)
    files = {p: rd / f"{p}.token" for p in ("untrusted", "trusted")}
    if not a.rotate and all(f.exists() and f.read_text().strip() for f in files.values()): print("[enroll] token dei runner già presenti", flush=True); return
    t0 = time.time(); t = None
    while not t:
        settings.dsn = database_dsn()                      # la procedura guidata può cambiare database mentre si attende
        try: t = first_tenant(os.environ.get("AEGIS_TENANT") or None)
        except Exception as e: print("[enroll] database non pronto:", e, flush=True)
        if t: break
        if a.timeout and time.time() - t0 > a.timeout: sys.exit("nessuna organizzazione: completare la prima registrazione")
        print("[enroll] in attesa della prima registrazione (il primo account crea l'organizzazione e diventa amministratore)…", flush=True); time.sleep(10)
    with system_ctx(t["id"]) as ctx:
        for pool, role in (("untrusted", "runner-untrusted"), ("trusted", "runner-trusted")):
            u = ctx.one("select * from users where tenant_id=%s and username=%s", (ctx.tenant_id, f"runner-{pool}"))
            if not u:
                u, _ = create_user(ctx, f"runner-{pool}", kind="machine", mfa=False)
                ctx.x("insert into role_bindings(tenant_id,user_id,role) values (%s,%s,%s)", (ctx.tenant_id, u["id"], role))
            ctx.x("update tokens set revoked_at=now() where user_id=%s and revoked_at is null", (u["id"],))          # rotation revokes the previous token
            tok = mk_token(ctx, u["id"], "machine", ttl=a.ttl_days * 86400)
            f = files[pool]; f.write_text(tok); f.chmod(0o640)
            try: os.chown(f, 10001, 10001)
            except PermissionError: pass
            ctx.audit("runner.enrol", "user", u["id"], detail={"pool": pool, "ttl_days": a.ttl_days}, actor="system:enrol")
    print(f"[enroll] token dei runner emessi per l'organizzazione '{t['name']}'", flush=True)
if __name__ == "__main__": main()
