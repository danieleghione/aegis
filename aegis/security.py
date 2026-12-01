import base64, hashlib, hmac, os, secrets, time, json
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import pyotp
from cryptography.fernet import Fernet
from .config import settings

_ph = PasswordHasher()
def hash_pw(p): return _ph.hash(p)
def check_pw(h, p):
    try: return bool(h) and _ph.verify(h, p)
    except (VerifyMismatchError, Exception): return False
def new_totp(): return pyotp.random_base32()
def check_totp(secret, code): return bool(secret) and pyotp.TOTP(secret).verify(str(code), valid_window=1)
def totp_now(secret): return pyotp.TOTP(secret).now()
def new_token(prefix="aeg"): return f"{prefix}_{secrets.token_urlsafe(32)}"
def sha256(b): 
    if isinstance(b, str): b = b.encode()
    return hashlib.sha256(b).hexdigest()
def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str)
def hmac_sig(secret, msg): return hmac.new(secret.encode() if isinstance(secret, str) else secret, msg.encode() if isinstance(msg, str) else msg, hashlib.sha256).hexdigest()

def _fernet():
    settings.ensure()
    kf = settings.data / "master.key"
    if not kf.exists():
        kf.write_bytes(Fernet.generate_key()); os.chmod(kf, 0o600)
    return Fernet(kf.read_bytes())
def encrypt(data: bytes | str) -> str:
    if isinstance(data, str): data = data.encode()
    return _fernet().encrypt(data).decode()
def decrypt(tok: str) -> bytes: return _fernet().decrypt(tok.encode())

def redact(text: str, secrets_list=()):
    import re
    for s in secrets_list:
        if s and len(s) >= 4: text = text.replace(s, "***")
    text = re.sub(r"(?i)(password|passwd|secret|token|api[_-]?key)(\s*[=:]\s*)(\S+)", r"\1\2***", text)
    text = re.sub(r"AKIA[0-9A-Z]{16}", "***", text)
    text = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", "***", text, flags=re.S)
    return text
