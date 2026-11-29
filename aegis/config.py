import json, os, pathlib
from urllib.parse import quote

def config_dir():
    """Cartella della configurazione scelta dalla procedura guidata (volume dedicato); assente = installazione da sorgente / variabili d'ambiente."""
    d = os.environ.get("AEGIS_CONFIG_DIR")
    return pathlib.Path(d) if d else None

def wizard():
    """Impostazioni salvate dalla procedura guidata (settings.json); {} se non c'è."""
    d = config_dir()
    try: return json.loads((d / "settings.json").read_text()) if d else {}
    except (OSError, ValueError): return {}

def env_or_file(name, default=None):
    """Valore da NAME oppure, se c'è NAME_FILE e il file esiste, dal suo contenuto (Docker/Kubernetes secrets: il segreto non passa dall'ambiente)."""
    f = os.environ.get(name + "_FILE")
    if f and pathlib.Path(f).is_file(): return pathlib.Path(f).read_text().strip()
    return os.environ.get(name, default)

def dsn_from(host, port, user, name, password, sslmode=""):
    return f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}/{name}" + (f"?sslmode={sslmode}" if sslmode else "")

def database_dsn():
    """Database scelto dalla procedura guidata (esterno) oppure AEGIS_DSN / AEGIS_DSN_FILE; altrimenti host/porta/utente/nome + password da AEGIS_DB_PASSWORD(_FILE)."""
    w, d = wizard(), config_dir()
    if (w.get("db") or {}).get("mode") == "external" and d and (d / "external_db_password").is_file():
        x = w["db"]; return dsn_from(x["host"], x.get("port", 5432), x["user"], x["name"], (d / "external_db_password").read_text().strip(), x.get("sslmode", ""))
    dsn = env_or_file("AEGIS_DSN")
    if dsn: return dsn
    pw = env_or_file("AEGIS_DB_PASSWORD")
    if pw is None: return "postgresql://devsec:devsec@localhost/devsec"
    e = os.environ.get
    return dsn_from(e("AEGIS_DB_HOST", "db"), e("AEGIS_DB_PORT", "5432"), e("AEGIS_DB_USER", "aegis"), e("AEGIS_DB_NAME", "aegis"), pw, e("AEGIS_DB_SSLMODE", ""))

class Settings:
    def __init__(self):
        self.dsn = database_dsn()
        self.data = pathlib.Path(os.environ.get("AEGIS_DATA", str(pathlib.Path.home() / "aegis-data")))
        self.signer_dir = pathlib.Path(os.environ.get("AEGIS_SIGNER_DIR", str(self.data / "signer")))
        self.vault_dir = pathlib.Path(os.environ.get("AEGIS_VAULT_DIR", str(self.data / "vault")))      # master keys of the credential vault: dedicated volume, never in backups of the data volume
        self.registry_host = os.environ.get("AEGIS_REGISTRY_HOST", "")        # host[:port] with which clusters pull images (default: host of AEGIS_BASE_URL)
        self.escrow_dir = pathlib.Path(os.environ.get("AEGIS_ESCROW_DIR", str(self.data / "audit-escrow")))
        self.base_url = wizard().get("public_url") or os.environ.get("AEGIS_BASE_URL", "http://localhost:8080")          # URL pubblico (link, callback)
        self.internal_url = os.environ.get("AEGIS_INTERNAL_URL", self.base_url)           # URL usato dai runner (rete interna)
        self.mfa_required_local = os.environ.get("AEGIS_MFA_REQUIRED", "1") == "1"
        self.session_ttl = int(os.environ.get("AEGIS_SESSION_TTL", "28800"))
        self.lease_seconds = int(os.environ.get("AEGIS_LEASE_SECONDS", "60"))
    @property
    def repos_dir(self): return self.data / "repos"
    @property
    def blobs_dir(self): return self.data / "blobs"
    @property
    def evidence_dir(self): return self.data / "evidence"
    @property
    def backup_dir(self): return self.data / "backups"
    @property
    def runner_dir(self): return self.data / "runner"
    def ensure(self):
        for d in (self.data, self.repos_dir, self.blobs_dir, self.evidence_dir, self.backup_dir, self.runner_dir, self.signer_dir, self.escrow_dir):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.signer_dir, 0o700); self.vault_dir.mkdir(parents=True, exist_ok=True); os.chmod(self.vault_dir, 0o700)
settings = Settings()
