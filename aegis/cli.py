"""aegis — command line. Uses the same public API/contracts as the web UI."""
import argparse, gzip, hashlib, io, json, os, pathlib, shlex, subprocess, sys, tarfile, time
import httpx

CRED = pathlib.Path.home() / ".config" / "aegis" / "credentials.json"
def load_cred():
    if os.environ.get("AEGIS_TOKEN"): return {"server": os.environ.get("AEGIS_SERVER", "http://localhost:8080"), "token": os.environ["AEGIS_TOKEN"]}
    return json.loads(CRED.read_text()) if CRED.exists() else {"server": "http://localhost:8080", "token": None}
def client():
    c = load_cred(); return httpx.Client(base_url=c["server"], headers={"Authorization": f"Bearer {c['token']}"} if c["token"] else {}, timeout=120)
def out(r):
    try: print(json.dumps(r.json(), indent=2, ensure_ascii=False))
    except Exception: print(r.text)
    if r.status_code >= 400: sys.exit(1)

def oci_push(c, repo, directory, tag=None, entrypoint=None, user=None, env=None, port=None):
    """Build a minimal single-layer OCI image from a directory and push it with the standard registry API.
    With --entrypoint (JSON list) the image is RUNNABLE on a real cluster: e.g. a static binary plus its files."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t: t.add(directory, arcname=".", filter=lambda ti: (setattr(ti, "uid", 0), setattr(ti, "gid", 0), setattr(ti, "mtime", 0), ti)[3])
    layer = gzip.compress(buf.getvalue(), mtime=0); ld = "sha256:" + hashlib.sha256(layer).hexdigest()
    labels = {k: v for k, v in (("org.opencontainers.image.revision", os.environ.get("AEGIS_COMMIT")), ("org.opencontainers.image.ref.name", repo.split("/", 1)[-1])) if v} if os.environ.get("AEGIS_COMMIT") else {}      # origine: il commit da cui è costruita (deterministico: stesso codice, stessa immagine)
    runcfg = {k: v for k, v in (("Entrypoint", entrypoint), ("User", user), ("Env", [f"{k}={v}" for k, v in (env or {}).items()] or None), ("ExposedPorts", {f"{port}/tcp": {}} if port else None), ("Labels", labels or None)) if v}
    hist = [{"created_by": f"aegis oci-push {os.path.basename(os.path.abspath(directory)) or directory}: il contenuto della cartella copiato in /", "comment": "livello costruito dalla pipeline della piattaforma"}]
    cfg = json.dumps({"architecture": "amd64", "os": "linux", **({"config": runcfg} if runcfg else {}), "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(buf.getvalue()).hexdigest()]}, "history": hist}).encode(); cd = "sha256:" + hashlib.sha256(cfg).hexdigest()
    for data, dg in ((layer, ld), (cfg, cd)):
        r = c.post(f"/v2/{repo}/blobs/uploads/?digest={dg}", content=data); r.raise_for_status()
    mf = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
                     "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": ld, "size": len(layer)}]}).encode(); md = "sha256:" + hashlib.sha256(mf).hexdigest()
    r = c.put(f"/v2/{repo}/manifests/{tag or md}", content=mf, headers={"Content-Type": "application/vnd.oci.image.manifest.v1+json"}); r.raise_for_status(); return md

def main(argv=None):
    ap = argparse.ArgumentParser(prog="aegis"); sp = ap.add_subparsers(dest="cmd", required=True)
    def add(name, *args, **kw):
        p = sp.add_parser(name, **kw)
        for a in args: p.add_argument(*a[0], **a[1])
        return p
    add("serve", (["--host"], {"default": "0.0.0.0"}), (["--port"], {"type": int, "default": 8080}))
    add("worker"); add("migrate"); add("init-config", (["--dir"], {"default": os.environ.get("AEGIS_CONFIG_DIR", "/run/aegis-config")}))
    add("bootstrap", (["--tenant"], {"required": True}), (["--admin"], {"default": "admin"}), (["--password"], {"required": True}), (["--server"], {"default": "http://localhost:8080"}))
    add("login", (["--server"], {"default": "http://localhost:8080"}), (["--tenant"], {"required": True}), (["--user"], {"required": True}), (["--password"], {"required": True}), (["--otp"], {}))
    add("api", (["method"], {}), (["path"], {}), (["body"], {"nargs": "?"}), (["--idempotency-key"], {}))
    add("oci-push", (["repo"], {}), (["directory"], {}), (["--tag"], {}), (["--entrypoint"], {"help": "JSON, es. [\"/app\",\"--port\",\"8080\"]"}), (["--user"], {}), (["--port"], {"type": int}), (["--env"], {"action": "append", "help": "NOME=valore"}))
    add("publish", (["--run"], {"required": True}), (["--digest"], {"required": True}), (["--repo"], {"required": True}))
    add("security-report", (["file"], {"help": "rapporto JSON dello strumento"}), (["--tool"], {"required": True, "help": "nome dello strumento registrato dal team di sicurezza"}), (["--run"], {"help": "default: $AEGIS_RUN_ID"}), (["--digest"], {}))
    add("provision"); add("gen-certs", (["--out"], {"default": "/tls"}), (["--ca-dir"], {"default": "/ca"}), (["--names"], {"default": os.environ.get("AEGIS_TLS_NAMES", "localhost,127.0.0.1")})); add("otp", (["secret"], {})); add("qr", (["uri"], {})); add("runner", (["--server"], {"required": True}), (["--token"], {}), (["--token-file"], {}), (["--pool"], {"default": "untrusted"}), (["--once"], {"action": "store_true"}))
    add("agent", (["--server"], {"required": True}), (["--token"], {"required": True}), (["--trust-key"], {"action": "append", "required": True}), (["--driver"], {"default": "sim"}), (["--state"], {"default": "/tmp/aegis-sim-cluster.json"}), (["--interval"], {"type": float, "default": 30}), (["--once"], {"action": "store_true"}), (["--kubeconfig"], {}), (["--registry"], {}))
    add("backup", (["--dest"], {})); add("restore", (["backup_dir"], {}), (["--db"], {"default": "devsec_restore"}), (["--data"], {"required": True}))
    add("verify", (["kind"], {"choices": ["audit", "dossier"]}), (["file"], {}), (["--trust"], {"action": "append"}))
    add("git-shell", (["--user"], {"required": True})); add("authorized-keys")
    add("preflight"); add("engines")
    vp = sp.add_parser("vault", help="custodia delle chiavi del vault (operatore dell'infrastruttura)"); vs = vp.add_subparsers(dest="vcmd", required=True); vs.add_parser("status"); vs.add_parser("rotate-kek")
    a = ap.parse_args(argv)
    if a.cmd == "serve":
        import uvicorn; uvicorn.run("aegis.main:app", host=a.host, port=a.port, proxy_headers=True, forwarded_allow_ips=os.environ.get("AEGIS_TRUSTED_PROXIES", "*"))
    elif a.cmd == "worker":
        from .worker import loop; loop()
    elif a.cmd == "init-config":      # prima installazione da immagine: genera la password del database (una sola volta) nel volume di configurazione
        import pathlib, secrets, string
        d = pathlib.Path(a.dir); d.mkdir(parents=True, exist_ok=True); pw = d / "db_password"
        if not pw.exists(): pw.write_text("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))); print("password del database generata")
        os.chmod(pw, 0o644)                       # leggibile dal database e da Aegis; il volume è montato solo da loro
        os.chmod(d, 0o755)
        for f in d.iterdir(): os.chown(f, 10001, 10001) if f.name != "db_password" and os.geteuid() == 0 else None
        os.chown(d, 10001, 10001) if os.geteuid() == 0 else None
    elif a.cmd == "migrate":
        from .db import migrate; print("migrazioni applicate" if migrate() else "già aggiornato")
    elif a.cmd == "bootstrap":
        r = httpx.post(f"{a.server}/v1/bootstrap", json={"tenant": a.tenant, "admin_username": a.admin, "admin_password": a.password}); out(r)
    elif a.cmd == "login":
        r = httpx.post(f"{a.server}/v1/auth/login", json={"tenant": a.tenant, "username": a.user, "password": a.password, "otp": a.otp})
        if r.status_code == 200:
            CRED.parent.mkdir(parents=True, exist_ok=True); CRED.write_text(json.dumps({"server": a.server, "token": r.json()["token"]})); CRED.chmod(0o600); print("login effettuato")
        else: out(r)
    elif a.cmd == "api":
        h = {"Idempotency-Key": a.idempotency_key} if a.idempotency_key else {}
        out(client().request(a.method.upper(), a.path, json=json.loads(a.body) if a.body else None, headers=h))
    elif a.cmd == "oci-push":
        c = client(); host = load_cred()["server"]; print(oci_push(c, a.repo, a.directory, a.tag, json.loads(a.entrypoint) if a.entrypoint else None, a.user, dict(e.split("=", 1) for e in a.env or []), a.port))
    elif a.cmd == "publish":
        out(client().post(f"/v1/runs/{a.run}/publish", json={"digest": a.digest, "repo": a.repo}))
    elif a.cmd == "security-report":
        run = a.run or os.environ.get("AEGIS_RUN_ID")
        if not run: sys.exit("serve --run oppure la variabile AEGIS_RUN_ID (dentro un job della pipeline c'è già)")
        out(client().post(f"/v1/runs/{run}/security-report", json={"tool": a.tool, "report": json.load(open(a.file)), **({"digest": a.digest} if a.digest else {})}))
    elif a.cmd == "runner":
        from .runner import main as m; m(["--server", a.server, "--pool", a.pool] + (["--token", a.token] if a.token else []) + (["--token-file", a.token_file] if a.token_file else []) + (["--once"] if a.once else []))
    elif a.cmd == "gen-certs":
        from .tlsgen import ensure; print(json.dumps(ensure(a.out, a.names.split(","), a.ca_dir), indent=2))
    elif a.cmd == "qr":
        import segno; segno.make(a.uri, error="m").terminal(compact=True)
    elif a.cmd == "otp":
        import pyotp; print(pyotp.TOTP(a.secret.strip()).now())
    elif a.cmd == "provision":
        from .provision import main as m; m(sys.argv[2:])
    elif a.cmd == "agent":
        from .agent import main as m; m(["--server", a.server, "--token", a.token, "--driver", a.driver, "--state", a.state, "--interval", str(a.interval)] + sum([["--trust-key", k] for k in a.trust_key], []) + (["--once"] if a.once else []) + (["--kubeconfig", a.kubeconfig] if a.kubeconfig else []) + (["--registry", a.registry] if a.registry else []))
    elif a.cmd == "vault":
        from .kubetarget import vault_cli; vault_cli(a.vcmd)
    elif a.cmd == "backup":
        from .ops import backup; print(backup(dest=a.dest))
    elif a.cmd == "restore":
        from .ops import restore; print(json.dumps(restore(a.backup_dir, a.db, a.data), indent=2))
    elif a.cmd == "verify":
        from .verify_offline import verify_audit, verify_dossier
        if a.kind == "audit": p = verify_audit(json.load(open(a.file)), a.trust); print(json.dumps({"ok": not p, "problems": p}, indent=2)); sys.exit(1 if p else 0)
        r = verify_dossier(a.file, a.trust); print(json.dumps(r, indent=2, ensure_ascii=False)); sys.exit(0 if r["ok"] else 1)
    elif a.cmd == "git-shell":
        git_shell(a.user)
    elif a.cmd == "authorized-keys":
        from .db import connect
        with connect() as c:
            for k in c.execute("select k.public_key, u.username from ssh_keys k join users u on u.id=k.user_id where u.active").fetchall():
                print(f'command="{sys.executable} -m aegis.cli git-shell --user {k["username"]}",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty {k["public_key"]}')
    elif a.cmd == "preflight":
        from .install import preflight; r = preflight(); print(json.dumps(r, indent=2, ensure_ascii=False)); sys.exit(0 if r["ok"] else 1)
    elif a.cmd == "engines":
        from .engines import ENGINES; print(json.dumps(ENGINES, indent=2, ensure_ascii=False))

def git_shell(username):
    """SSH forced command: authorizes repo access through the same RBAC as HTTPS, then execs git-upload-pack/receive-pack."""
    cmd = os.environ.get("SSH_ORIGINAL_COMMAND", ""); parts = shlex.split(cmd)
    if len(parts) != 2 or parts[0] not in ("git-upload-pack", "git-receive-pack"): print("comando non consentito", file=sys.stderr); sys.exit(1)
    path = parts[1].strip("/").removesuffix(".git").split("/")
    if len(path) != 3: print("percorso atteso: tenant/progetto/repo", file=sys.stderr); sys.exit(1)
    from .db import connect
    from .core import Ctx
    with connect() as c:
        t = c.execute("select * from tenants where name=%s", (path[0],)).fetchone(); u = t and c.execute("select * from users where tenant_id=%s and username=%s and active", (t["id"], username)).fetchone()
        p = u and c.execute("select * from projects where tenant_id=%s and slug=%s", (t["id"], path[1])).fetchone(); r = p and c.execute("select * from repos where project_id=%s and name=%s", (p["id"], path[2])).fetchone()
        if not r: print("repository non trovato o accesso negato", file=sys.stderr); sys.exit(1)
        ctx = Ctx(c, t["id"], u); write = parts[0] == "git-receive-pack"
        if not ctx.can("repo:write" if write else "repo:read", p["id"]):
            from .core import write_audit
            write_audit(c, t["id"], dict(actor=f"local:{username}", action="authz.denied", object_type="repo", object_id=str(r["id"]), scope=None, outcome="denied", detail={"transport": "ssh"}, correlation_id="ssh")); c.commit()
            print("permesso negato", file=sys.stderr); sys.exit(1)
        c.execute("insert into push_log(tenant_id,repo_id,pusher_id,ref,old,new) select %s,%s,%s,'(ssh)','','' where %s", (t["id"], r["id"], u["id"], write)); c.commit()
        env = {**os.environ, "AEGIS_PROTECTED": " ".join(r["protected"])}
    from .storage import ensure_repo_local
    ensure_repo_local(r)
    os.execvpe("git", ["git", parts[0].removeprefix("git-"), r["path"]], env)

if __name__ == "__main__": main()
