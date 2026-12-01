"""Credential vault: envelope encryption for the secrets the platform needs in order to act on clusters (kubeconfig, registry pull credentials).

Design
  * Every secret is encrypted with its OWN random 256-bit data key (DEK), AES-256-GCM.
  * The DEK is wrapped (AES-256-GCM) by a key-encryption key (KEK) derived with HKDF from a master key, per tenant and per KEK version.
  * Associated data (AAD) binds ciphertext and wrapped DEK to tenant + environment + kind + version: a row copied to another
    environment/tenant, or replayed at an older version, fails authentication instead of decrypting.
  * The master keys live ONLY in the vault directory (a dedicated volume, 0700, files 0400), never in the database and never in the
    main backup: a database dump alone, or a data-volume backup alone, reveals nothing. The key may instead be injected from a
    secret manager through AEGIS_VAULT_MASTER_KEY (base64, 32 bytes) — then nothing is written to disk.
  * KEK rotation: new master key version, every secret re-wrapped (the data keys do not change, nothing is decrypted to disk);
    credential rotation: a new DEK is generated on every write.
  * Plaintext exists only in memory, only inside `use()`, and is handed to child processes through an anonymous memory file
    (memfd) — never as a file on disk, never in argv or in the environment.
  * The API is write-only: no endpoint returns the secret, only non-sensitive metadata.
"""
import base64, contextlib, ipaddress, json, os, pathlib, re, secrets, urllib.parse
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .config import settings, env_or_file

class VaultError(Exception): pass

def _b64(b): return base64.b64encode(b).decode()
def _unb64(s): return base64.b64decode(s)

# ------------------------------------------------------------------ master keys
def _dir():
    d = settings.vault_dir; d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o700); return d

def _keyfile(v): return _dir() / f"master-{v:04d}.key"

def master_versions():
    if env_or_file("AEGIS_VAULT_MASTER_KEY"): return [int(os.environ.get("AEGIS_VAULT_MASTER_VERSION", "1"))]
    return sorted(int(m.group(1)) for f in _dir().glob("master-*.key") if (m := re.fullmatch(r"master-(\d{4})\.key", f.name)))

def current_version():
    vs = master_versions()
    if vs: return vs[-1]
    return new_master()                                         # first use: generate

def new_master():
    """Create the next master key version (used on first start and by rotate_kek)."""
    if env_or_file("AEGIS_VAULT_MASTER_KEY"): raise VaultError("chiave master fornita dall'esterno: la rotazione si fa nel gestore dei segreti (nuova versione + AEGIS_VAULT_MASTER_VERSION)")
    vs = master_versions(); v = (vs[-1] + 1) if vs else 1
    fd = os.open(_keyfile(v), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    with os.fdopen(fd, "wb") as f: f.write(_b64(secrets.token_bytes(32)).encode())
    return v

def _master(v):
    ext = env_or_file("AEGIS_VAULT_MASTER_KEY")
    if ext:
        if v != int(os.environ.get("AEGIS_VAULT_MASTER_VERSION", "1")): raise VaultError(f"versione KEK {v} non disponibile")
        k = _unb64(ext)
    else:
        f = _keyfile(v)
        if not f.exists(): raise VaultError(f"chiave master v{v} assente dal vault: i segreti cifrati con essa non sono recuperabili")
        k = _unb64(f.read_bytes())
    if len(k) != 32: raise VaultError("chiave master non valida (32 byte attesi)")
    return k

def _kek(tenant_id, v):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"aegis-vault-v1", info=f"kek|{tenant_id}|{v}".encode()).derive(_master(v))

def _aad(tenant_id, scope_id, kind, version): return f"aegis-vault|{tenant_id}|{scope_id}|{kind}|{version}".encode()

# ------------------------------------------------------------------ seal / open
def seal(tenant_id, scope_id, kind, version, plaintext: bytes) -> dict:
    kv = current_version(); dek = secrets.token_bytes(32); aad = _aad(tenant_id, scope_id, kind, version)
    n1, n2 = secrets.token_bytes(12), secrets.token_bytes(12)
    return {"kek_version": kv, "wrapped_dek": _b64(n1 + AESGCM(_kek(tenant_id, kv)).encrypt(n1, dek, aad)), "ciphertext": _b64(n2 + AESGCM(dek).encrypt(n2, plaintext, aad))}

def open_(tenant_id, scope_id, kind, version, row) -> bytes:
    aad = _aad(tenant_id, scope_id, kind, version)
    try:
        w = _unb64(row["wrapped_dek"]); dek = AESGCM(_kek(tenant_id, row["kek_version"])).decrypt(w[:12], w[12:], aad)
        c = _unb64(row["ciphertext"]); return AESGCM(dek).decrypt(c[:12], c[12:], aad)
    except VaultError: raise
    except Exception: raise VaultError("segreto non decifrabile: manomissione, chiave errata o riga spostata")

def rewrap(tenant_id, scope_id, kind, version, row, to_version) -> dict:
    """Re-wrap the data key under a newer KEK without ever touching the secret itself."""
    aad = _aad(tenant_id, scope_id, kind, version)
    w = _unb64(row["wrapped_dek"])
    try: dek = AESGCM(_kek(tenant_id, row["kek_version"])).decrypt(w[:12], w[12:], aad)
    except VaultError: raise
    except Exception: raise VaultError("data key non decifrabile")
    n = secrets.token_bytes(12)
    return {"kek_version": to_version, "wrapped_dek": _b64(n + AESGCM(_kek(tenant_id, to_version)).encrypt(n, dek, aad))}

# ------------------------------------------------------------------ plaintext lifetime: memfd handed to a child process
@contextlib.contextmanager
def memfile(data: bytes):
    """Yield (path, pass_fds): an in-memory anonymous file readable by a child as /dev/fd/N. Falls back to a 0600 file on tmpfs."""
    if hasattr(os, "memfd_create"):
        fd = os.memfd_create("aegis-cred", 0)
        try:
            os.write(fd, data); os.lseek(fd, 0, os.SEEK_SET); os.set_inheritable(fd, True)
            yield f"/dev/fd/{fd}", (fd,)
        finally: os.close(fd)
    else:                                                         # pragma: no cover (non-Linux)
        import tempfile
        d = "/dev/shm" if os.path.isdir("/dev/shm") else None
        fd, p = tempfile.mkstemp(dir=d); os.chmod(p, 0o600)
        try:
            os.write(fd, data); os.close(fd); yield p, ()
        finally:
            with contextlib.suppress(OSError): os.unlink(p)

# ------------------------------------------------------------------ kubeconfig validation / normalisation
FORBIDDEN_FILE_KEYS = ("certificate-authority", "client-certificate", "client-key", "tokenFile")

def _need(cond, msg):
    if not cond: raise VaultError(msg)

def normalize_kubeconfig(text: str, context: str | None = None, server: str | None = None) -> tuple[str, dict]:
    """Accept a kubeconfig only if it is SELF-CONTAINED and cannot make the control plane run code or read its own files.
    Returns (minimal kubeconfig with just the chosen context, non-sensitive metadata)."""
    import yaml
    _need(isinstance(text, str) and 0 < len(text) <= 64 * 1024, "kubeconfig mancante o troppo grande (max 64 KiB)")
    try: doc = yaml.safe_load(text)
    except Exception: raise VaultError("kubeconfig non è YAML valido")
    _need(isinstance(doc, dict) and doc.get("kind", "Config") == "Config", "non è un kubeconfig (kind: Config)")
    ctxs = {c["name"]: c.get("context", {}) for c in doc.get("contexts") or [] if isinstance(c, dict) and "name" in c}
    clusters = {c["name"]: c.get("cluster", {}) for c in doc.get("clusters") or [] if isinstance(c, dict) and "name" in c}
    users = {u["name"]: u.get("user", {}) for u in doc.get("users") or [] if isinstance(u, dict) and "name" in u}
    cname = context or doc.get("current-context")
    _need(cname in ctxs, "contesto non trovato: indica il contesto da usare o imposta current-context")
    cx = ctxs[cname]; cl = clusters.get(cx.get("cluster")); us = users.get(cx.get("user"))
    if server and cl is not None: cl = {**cl, "server": server.strip()}          # address of the API as seen from the Aegis server (e.g. a kind cluster advertises 127.0.0.1)
    _need(cl is not None, "cluster del contesto non trovato"); _need(us is not None, "utente del contesto non trovato")
    for k in FORBIDDEN_FILE_KEYS:
        _need(k not in cl and k not in us, f"'{k}' riferisce un file locale: incorpora i dati nel kubeconfig (…-data / token) — i percorsi non sono accettati")
    _need("exec" not in us and "auth-provider" not in us, "autenticazione tramite comando esterno (exec/auth-provider) non ammessa: usa certificato client o token di un ServiceAccount")
    _need("proxy-url" not in cl, "proxy-url non ammesso")
    _need(not cl.get("insecure-skip-tls-verify"), "insecure-skip-tls-verify non ammesso: il server va autenticato con la sua CA")
    _need(bool(cl.get("certificate-authority-data")), "certificate-authority-data mancante: il certificato del server deve essere verificabile")
    _need(bool(us.get("token") or (us.get("client-certificate-data") and us.get("client-key-data"))), "credenziale utente mancante (token oppure certificato+chiave client)")
    for k in ("certificate-authority-data",): _check_b64(cl.get(k), k)
    for k in ("client-certificate-data", "client-key-data"):
        if k in us: _check_b64(us[k], k)
    srv = urllib.parse.urlparse(str(cl.get("server", "")))
    _need(srv.scheme == "https" and srv.hostname, "server deve essere un URL https")
    try:
        ip = ipaddress.ip_address(srv.hostname)
        _need(not (ip.is_link_local or ip.is_multicast or ip.is_unspecified), "indirizzo del server non ammesso")
    except ValueError: pass
    if cl.get("tls-server-name"): _need(re.fullmatch(r"[A-Za-z0-9.-]{1,253}", str(cl["tls-server-name"])), "tls-server-name non valido")
    clean_cl = {k: cl[k] for k in ("server", "certificate-authority-data", "tls-server-name") if cl.get(k)}
    clean_us = {k: us[k] for k in ("token", "client-certificate-data", "client-key-data") if us.get(k)}
    out = {"apiVersion": "v1", "kind": "Config", "current-context": "aegis", "preferences": {},
           "clusters": [{"name": "target", "cluster": clean_cl}], "users": [{"name": "deployer", "user": clean_us}],
           "contexts": [{"name": "aegis", "context": {"cluster": "target", "user": "deployer", **({"namespace": cx["namespace"]} if cx.get("namespace") else {})}}]}
    meta = {"server": cl["server"], "context": cname, "user": cx.get("user"), "auth": "token" if us.get("token") else "client-certificate",
            "default_namespace": cx.get("namespace"), "cert_not_after": _cert_expiry(us.get("client-certificate-data")), "ca_sha256": _sha(_unb64(cl["certificate-authority-data"]))}
    return json.dumps(out), meta

def _check_b64(v, k):
    try: _need(isinstance(v, str) and base64.b64decode(v, validate=True), f"{k}: base64 non valido")
    except VaultError: raise
    except Exception: raise VaultError(f"{k}: base64 non valido")

def _sha(b):
    import hashlib; return hashlib.sha256(b).hexdigest()

def _cert_expiry(b64):
    if not b64: return None
    try:
        from cryptography import x509
        return x509.load_pem_x509_certificate(_unb64(b64)).not_valid_after_utc.isoformat()
    except Exception: return None

def normalize_registry(server: str, username: str, password: str) -> tuple[str, dict]:
    _need(re.fullmatch(r"[A-Za-z0-9.-]+(:\d{1,5})?", server or ""), "server del registry non valido (host[:porta])")
    _need(bool(username) and bool(password) and len(password) <= 4096, "utente e token del registry obbligatori")
    return json.dumps({"server": server, "username": username, "password": password}), {"server": server, "username": username}
