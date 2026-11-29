"""Internal PKI for the TLS reverse proxy: private CA + server certificate with the requested SANs. Idempotent; renews when <30 days remain or SANs change."""
import datetime as dt, ipaddress, json, os, pathlib
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

def _key(): return ec.generate_private_key(ec.SECP256R1())
def _pem_key(k): return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
def _name(cn): return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Aegis"), x509.NameAttribute(NameOID.COMMON_NAME, cn)])

def ensure(out, names, ca_dir=None):
    """CA key lives in ca_dir (not mounted by the proxy); out receives only server.crt/server.key and the public ca.crt."""
    out = pathlib.Path(out); out.mkdir(parents=True, exist_ok=True); now = dt.datetime.now(dt.timezone.utc)
    cad = pathlib.Path(ca_dir or out); cad.mkdir(parents=True, exist_ok=True)
    ca_c, ca_k = cad / "ca.crt", cad / "ca.key"
    if ca_c.exists() and ca_k.exists():
        ca_cert = x509.load_pem_x509_certificate(ca_c.read_bytes()); ca_key = serialization.load_pem_private_key(ca_k.read_bytes(), None)
    else:
        ca_key = _key(); ca_cert = (x509.CertificateBuilder().subject_name(_name("Aegis Internal CA")).issuer_name(_name("Aegis Internal CA")).public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=3650)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True).sign(ca_key, hashes.SHA256()))
        ca_c.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM)); ca_k.write_bytes(_pem_key(ca_key)); ca_k.chmod(0o600)
    (out / "ca.crt").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    names = [n.strip() for n in names if n.strip()]; sc, sk = out / "server.crt", out / "server.key"; status = "kept"
    if sc.exists() and sk.exists():
        cur = x509.load_pem_x509_certificate(sc.read_bytes()); san = cur.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        have = {str(x) if not isinstance(x, x509.IPAddress) else str(x.value) for x in san}
        have = {g.value if isinstance(g, x509.DNSName) else str(g.value) for g in san}
        if set(names) <= have and (cur.not_valid_after_utc - now).days > 30: return {"status": status, "names": sorted(have), "expires": cur.not_valid_after_utc.isoformat()}
    sans = []
    for n in names:
        try: sans.append(x509.IPAddress(ipaddress.ip_address(n)))
        except ValueError: sans.append(x509.DNSName(n))
    k = _key(); cert = (x509.CertificateBuilder().subject_name(_name(names[0])).issuer_name(ca_cert.subject).public_key(k.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=397)).add_extension(x509.SubjectAlternativeName(sans), False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False).sign(ca_key, hashes.SHA256()))
    sc.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + ca_cert.public_bytes(serialization.Encoding.PEM)); sk.write_bytes(_pem_key(k)); sk.chmod(0o640)
    try: os.chown(sk, 0, 101)          # nginx (uid 101 / gid 101) reads the key; the CA key stays 0600 root-only
    except (PermissionError, OSError): pass
    return {"status": "generated", "names": names, "expires": cert.not_valid_after_utc.isoformat()}
