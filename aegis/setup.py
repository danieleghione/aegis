"""Procedura guidata di prima configurazione (nessuno script, nessuna riga di comando).

Disponibile SOLO finché l'installazione è nuova: la cartella di configurazione esiste (AEGIS_CONFIG_DIR, installazione da immagine), la procedura non è stata
completata e non esiste ancora nessuna organizzazione. Appena si registra il primo account (o si completa/salta la procedura) gli endpoint rispondono 409.
Stesso modello di fiducia della registrazione del primo amministratore: va completata subito dopo l'avvio, prima di esporre il servizio.

Che cosa configura: il database (incluso oppure esistente, con prova di connessione), la chiave master del vault (automatica, generata e mostrata una volta,
oppure incollata) e l'indirizzo pubblico. Le scelte stanno nel volume di configurazione (settings.json + file segreti con permessi 0600): non passano dall'ambiente."""
import base64, ipaddress, json, os, pathlib, re, secrets, signal, threading
from urllib.parse import urlparse
import psycopg
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from . import __version__
from .config import config_dir, wizard
from .db import connect

router = APIRouter()
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$-]{0,62}$")


def _has_tenants():
    with connect() as c: return c.execute("select 1 from tenants limit 1").fetchone() is not None


def _needed():
    return config_dir() is not None and not wizard().get("setup_done") and not _has_tenants()


def _require():
    if config_dir() is None: raise HTTPException(409, "la procedura guidata non è attiva in questa installazione")
    if not _needed(): raise HTTPException(409, "configurazione già completata (o esiste già un'organizzazione): non si può più cambiare da qui")


def _write(path: pathlib.Path, data: str, mode=0o600):
    tmp = path.with_name(path.name + ".tmp"); fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f: f.write(data)
    os.chmod(tmp, mode); os.replace(tmp, path)


@router.get("/v1/setup/status")
def status():
    d = config_dir(); w = wizard()
    return {"enabled": d is not None, "needed": _needed(), "version": __version__, "db_mode": (w.get("db") or {}).get("mode", "internal"), "public_url": w.get("public_url"),
            "vault_mode": w.get("vault_mode", "auto"), "tls_names": [n for n in os.environ.get("AEGIS_TLS_NAMES", "").split(",") if n]}


class Db(BaseModel):
    host: str
    port: int = 5432
    user: str
    name: str
    password: str
    sslmode: str = "require"


def _check_db(x: Db):
    if not HOST_RE.match(x.host) and not _is_ip(x.host): raise HTTPException(422, "indirizzo del database non valido: solo nome o IP, senza porta né percorso")
    if not 1 <= x.port <= 65535: raise HTTPException(422, "porta non valida")
    if not IDENT_RE.match(x.user) or not IDENT_RE.match(x.name): raise HTTPException(422, "utente o nome del database non validi")
    if x.sslmode not in ("disable", "allow", "prefer", "require", "verify-ca", "verify-full"): raise HTTPException(422, "modalità SSL non valida")
    if not x.password: raise HTTPException(422, "password del database mancante")
    try:
        with psycopg.connect(host=x.host, port=x.port, user=x.user, dbname=x.name, password=x.password, sslmode=x.sslmode, connect_timeout=6, autocommit=False) as c:
            v = c.execute("show server_version").fetchone()[0]
            if int(v.split(".")[0]) < 14: raise HTTPException(422, f"serve PostgreSQL 14 o successivo (trovato {v})")
            c.execute("create table aegis_setup_probe(x int)"); c.rollback()          # il ruolo deve poter creare tabelle: Aegis applica da solo le migrazioni
            return {"ok": True, "version": v}
    except HTTPException: raise
    except psycopg.errors.InsufficientPrivilege: raise HTTPException(422, "connessione riuscita, ma il ruolo non può creare tabelle in questo database")
    except psycopg.OperationalError as e: raise HTTPException(422, "connessione non riuscita: " + str(e).strip().splitlines()[-1][:300])


def _is_ip(h):
    try: ipaddress.ip_address(h); return True
    except ValueError: return False


@router.post("/v1/setup/test-db")
def test_db(x: Db):
    _require(); return _check_db(x)


class Apply(BaseModel):
    db: Db | None = None                     # None = database incluso
    vault: str = "auto"                      # auto | generate | provided
    vault_key: str | None = None
    public_url: str | None = None


def _restart_soon():
    threading.Timer(1.5, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()      # Docker (restart: unless-stopped) riavvia il container con la nuova configurazione


@router.post("/v1/setup/apply")
def apply(b: Apply):
    _require(); d = config_dir(); d.mkdir(parents=True, exist_ok=True); cur = wizard()
    out = {"restart": False}; s = {"setup_done": True, "vault_mode": b.vault}
    if b.db is not None:
        _check_db(b.db)
        _write(d / "external_db_password", b.db.password)
        s["db"] = {"mode": "external", "host": b.db.host, "port": b.db.port, "user": b.db.user, "name": b.db.name, "sslmode": b.db.sslmode}; out["restart"] = True
    else: s["db"] = {"mode": "internal"}
    if b.vault == "generate": key = base64.b64encode(secrets.token_bytes(32)).decode(); out["vault_key"] = key
    elif b.vault == "provided":
        key = (b.vault_key or "").strip()
        try: ok = len(base64.b64decode(key, validate=True)) == 32
        except Exception: ok = False
        if not ok: raise HTTPException(422, "la chiave del vault deve essere base64 di 32 byte (per esempio: openssl rand -base64 32)")
    elif b.vault == "auto": key = None
    else: raise HTTPException(422, "scelta della chiave del vault non valida")
    if key: _write(d / "vault_master_key", key); out["restart"] = True
    if b.public_url:
        u = urlparse(b.public_url.strip())
        if u.scheme not in ("https", "http") or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username: raise HTTPException(422, "indirizzo pubblico non valido: per esempio https://aegis.example.org (senza percorso)")
        s["public_url"] = f"{u.scheme}://{u.netloc}"
        if s["public_url"] != (cur.get("public_url") or os.environ.get("AEGIS_BASE_URL", "").rstrip("/")): out["restart"] = True
    _write(d / "settings.json", json.dumps(s, indent=1), 0o644)
    if out["restart"]: _restart_soon()
    return out


@router.post("/v1/setup/skip")
def skip():
    """Usa le impostazioni predefinite (database incluso, chiave del vault automatica)."""
    _require(); d = config_dir(); d.mkdir(parents=True, exist_ok=True)
    _write(d / "settings.json", json.dumps({"setup_done": True, "db": {"mode": "internal"}, "vault_mode": "auto"}, indent=1), 0o644)
    return {"restart": False}
