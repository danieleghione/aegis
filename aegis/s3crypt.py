"""Client-side encryption for everything that leaves the platform towards an object store.

The data is encrypted BEFORE it is handed to the network stack, so it travels (and rests) as ciphertext whatever the transport does; TLS is enforced on top (see objstore).
Format (streamable, constant memory):
  * per-object random 256-bit data key (DEK) and 64-bit nonce prefix;
  * the body is split in chunks of CHUNK bytes, each sealed with AES-256-GCM; nonce = prefix(8) || counter(4);
  * AAD of every chunk = object key || chunk index || "final" flag  →  chunks cannot be reordered, dropped, duplicated, truncated, or moved to another object key;
  * the DEK is wrapped (AES-256-GCM) by a KEK derived from the vault master key (HKDF, per tenant and key version), AAD = object key.
The small header (wrapped DEK, KEK version, nonce prefix, chunk size) is stored as object metadata so that a KEK rotation only needs a server-side copy, never a re-upload."""
import base64, os, secrets, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from . import vault

CHUNK = 4 * 1024 * 1024
MAGIC = "aegis-s3-v1"

class S3CryptError(Exception): pass

def _aad(key: str, idx: int, final: bool) -> bytes: return key.encode() + b"|" + struct.pack(">QB", idx, 1 if final else 0)
def _b(x): return base64.b64encode(x).decode()
def _u(x): return base64.b64decode(x)

def wrap_dek(tenant_id, key, dek: bytes, kek_version=None) -> dict:
    kv = kek_version or vault.current_version(); n = secrets.token_bytes(12)
    return {"kek": str(kv), "wdek": _b(n + AESGCM(vault._kek(str(tenant_id), kv)).encrypt(n, dek, b"dek|" + key.encode()))}

def unwrap_dek(tenant_id, key, meta) -> bytes:
    try:
        w = _u(meta["wdek"]); return AESGCM(vault._kek(str(tenant_id), int(meta["kek"]))).decrypt(w[:12], w[12:], b"dek|" + key.encode())
    except vault.VaultError: raise
    except Exception: raise S3CryptError("chiave dell'oggetto non decifrabile: chiave master errata/assente o oggetto spostato")

def rewrap_meta(tenant_id, key, meta, to_version) -> dict:
    return {**meta, **wrap_dek(tenant_id, key, unwrap_dek(tenant_id, key, meta), to_version)}

def encrypt_file(tenant_id, key: str, src, dst) -> dict:
    """Encrypts file `src` into file `dst`; returns the metadata header to store with the object."""
    dek, prefix = secrets.token_bytes(32), secrets.token_bytes(8); aes = AESGCM(dek)
    size = os.path.getsize(src); idx = 0; done = 0
    with open(src, "rb") as f, open(dst, "wb") as o:
        while True:
            buf = f.read(CHUNK); done += len(buf); final = done >= size
            o.write(aes.encrypt(prefix + struct.pack(">I", idx), buf, _aad(key, idx, final))); idx += 1
            if final: break
    return {"v": MAGIC, "np": _b(prefix), "cs": str(CHUNK), **wrap_dek(tenant_id, key, dek)}

def decrypt_file(tenant_id, key: str, src, dst, meta: dict):
    if meta.get("v") != MAGIC: raise S3CryptError("oggetto non cifrato da Aegis (formato sconosciuto): rifiutato")
    dek = unwrap_dek(tenant_id, key, meta); aes = AESGCM(dek); prefix = _u(meta["np"]); cs = int(meta["cs"]) + 16
    total = os.path.getsize(src); idx = 0; read = 0
    try:
        with open(src, "rb") as f, open(dst, "wb") as o:
            while True:
                buf = f.read(cs); read += len(buf); final = read >= total
                if not buf and not final: raise S3CryptError("oggetto troncato")
                o.write(aes.decrypt(prefix + struct.pack(">I", idx), buf, _aad(key, idx, final))); idx += 1
                if final: break
    except S3CryptError: raise
    except Exception:
        try: os.unlink(dst)
        except OSError: pass
        raise S3CryptError("oggetto manomesso, troncato o con chiave errata: autenticazione fallita")
