"""S3-compatible object store with mandatory client-side encryption and TLS.
Nothing is ever uploaded in clear: every object goes through s3crypt first, and the endpoint must be https (plain http only for a local development flag)."""
import hashlib, os, pathlib, tempfile, urllib.parse
import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from .config import settings
from . import s3crypt

class StoreError(Exception): pass

def check_endpoint(url: str):
    u = urllib.parse.urlparse(url or "")
    if u.scheme not in ("https", "http") or not u.hostname: raise StoreError("endpoint non valido (es. https://s3.example.org)")
    if u.scheme == "http" and os.environ.get("AEGIS_S3_ALLOW_INSECURE") != "1":
        raise StoreError("l'endpoint deve usare https: la trasmissione verso l'S3 deve essere protetta da TLS (oltre alla cifratura dei dati sul lato client)")
    if u.hostname.startswith("169.254."): raise StoreError("indirizzo non ammesso")

class S3Store:
    def __init__(self, tenant_id, cfg: dict):
        self.tenant, self.cfg = str(tenant_id), cfg; check_endpoint(cfg["endpoint"])
        verify = True
        if cfg.get("ca_pem"):
            d = settings.data / "s3ca"; d.mkdir(parents=True, exist_ok=True); f = d / (hashlib.sha256(cfg["ca_pem"].encode()).hexdigest()[:24] + ".pem")
            if not f.exists(): f.write_text(cfg["ca_pem"])
            verify = str(f)
        self.c = boto3.client("s3", endpoint_url=cfg["endpoint"], region_name=cfg.get("region") or "us-east-1", aws_access_key_id=cfg["access_key"], aws_secret_access_key=cfg["secret_key"], verify=verify,
                              config=Config(signature_version="s3v4", s3={"addressing_style": "path" if cfg.get("path_style", True) else "virtual"}, retries={"max_attempts": 5, "mode": "standard"}, connect_timeout=6, read_timeout=120))
        self.bucket = cfg["bucket"]; self.prefix = (cfg.get("prefix") or "aegis").strip("/")

    def full(self, key): return f"{self.prefix}/{self.tenant}/{key}"
    def _extra(self, meta):
        e = {"Metadata": meta}
        if self.cfg.get("sse"): e["ServerSideEncryption"] = self.cfg["sse"]                     # optional extra layer at rest; never a substitute for client-side encryption
        return e

    def put_file(self, key, path):
        fk = self.full(key); fd, tmp = tempfile.mkstemp(prefix="aegis-enc-", dir=str(settings.data)); os.close(fd)
        try:
            meta = s3crypt.encrypt_file(self.tenant, fk, path, tmp)
            try: self.c.upload_file(tmp, self.bucket, fk, ExtraArgs=self._extra(meta))
            except (BotoCoreError, ClientError) as e: raise StoreError(_clean(e))
        finally: _rm(tmp)

    def get_file(self, key, dst):
        fk = self.full(key)
        try: meta = self.c.head_object(Bucket=self.bucket, Key=fk)["Metadata"]
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("404", "NoSuchKey", "NotFound"): raise KeyError(key)
            raise StoreError(_clean(e))
        except BotoCoreError as e: raise StoreError(_clean(e))
        fd, tmp = tempfile.mkstemp(prefix="aegis-dec-", dir=str(settings.data)); os.close(fd)
        try:
            try: self.c.download_file(self.bucket, fk, tmp)
            except (BotoCoreError, ClientError) as e: raise StoreError(_clean(e))
            pathlib.Path(dst).parent.mkdir(parents=True, exist_ok=True)
            tmp2 = str(dst) + ".part"; s3crypt.decrypt_file(self.tenant, fk, tmp, tmp2, meta); os.replace(tmp2, dst)
        finally: _rm(tmp)

    def exists(self, key):
        try: self.c.head_object(Bucket=self.bucket, Key=self.full(key)); return True
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("404", "NoSuchKey", "NotFound"): return False
            raise StoreError(_clean(e))
        except BotoCoreError as e: raise StoreError(_clean(e))

    def delete(self, key):
        try: self.c.delete_object(Bucket=self.bucket, Key=self.full(key))
        except (BotoCoreError, ClientError) as e: raise StoreError(_clean(e))

    def list(self, prefix=""):
        out, token = [], None
        try:
            while True:
                r = self.c.list_objects_v2(Bucket=self.bucket, Prefix=self.full(prefix), **({"ContinuationToken": token} if token else {}))
                out += [o["Key"][len(self.full("")):] for o in r.get("Contents", [])]
                if not r.get("IsTruncated"): return out
                token = r["NextContinuationToken"]
        except (BotoCoreError, ClientError) as e: raise StoreError(_clean(e))

    def rewrap_all(self, to_version):
        """KEK rotation: server-side copy of every object with re-wrapped key metadata. The data is neither downloaded nor re-uploaded."""
        n = 0; failed = []
        for k in self.list(""):
            fk = self.full(k)
            try:
                meta = self.c.head_object(Bucket=self.bucket, Key=fk)["Metadata"]
                if int(meta.get("kek", 0)) == to_version: continue
                new = s3crypt.rewrap_meta(self.tenant, fk, meta, to_version)
                self.c.copy_object(Bucket=self.bucket, Key=fk, CopySource={"Bucket": self.bucket, "Key": fk}, Metadata=new, MetadataDirective="REPLACE", **({"ServerSideEncryption": self.cfg["sse"]} if self.cfg.get("sse") else {})); n += 1
            except Exception as e: failed.append({"key": k, "reason": str(e)[:120]})
        return {"rewrapped": n, "failed": failed}

    def verify(self):
        """Round trip with a random object: upload (encrypted), read back, compare, and prove that what is stored is NOT the plaintext. Then delete it."""
        secret = os.urandom(64) + b"AEGIS-PLAINTEXT-MARKER"; key = f"_verify/{os.urandom(6).hex()}"; fk = self.full(key); res = {"tls": self.cfg["endpoint"].startswith("https://")}
        fd, src = tempfile.mkstemp(dir=str(settings.data)); os.write(fd, secret); os.close(fd); dst = src + ".back"
        try:
            self.put_file(key, src); res["uploaded"] = True
            raw = self.c.get_object(Bucket=self.bucket, Key=fk)["Body"].read(); res["stored_is_ciphertext"] = b"AEGIS-PLAINTEXT-MARKER" not in raw and raw != secret
            self.get_file(key, dst); res["round_trip_ok"] = open(dst, "rb").read() == secret
            res["ok"] = res["round_trip_ok"] and res["stored_is_ciphertext"]
        finally:
            for p in (src, dst): _rm(p)
            try: self.delete(key)
            except StoreError: pass
        return res

def _rm(p):
    try: os.unlink(p)
    except OSError: pass

def _clean(e):
    t = str(e)
    for k in ("aws_secret_access_key", "SecretAccessKey"): t = t.replace(k, "***")
    return t[:300]
