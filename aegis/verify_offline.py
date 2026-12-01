"""Offline verifier (no database, no network): audit exports and evidence dossiers.
Usage: python -m aegis.verify_offline audit export.json | dossier bundle.zip [--trust <public_key_b64>]"""
import base64, hashlib, json, sys, zipfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str)
def sha(s): return hashlib.sha256(s.encode() if isinstance(s, str) else s).hexdigest()
def sig_ok(pub, doc, sig):
    try: Ed25519PublicKey.from_public_bytes(base64.b64decode(pub)).verify(base64.b64decode(sig), canon(doc).encode()); return True
    except Exception: return False

def verify_audit(exp, trusted_keys=None):
    problems, prev = [], exp["starts_after_hash"]
    by_id = {}
    for e in exp["events"]:
        body = {k: e[k] for k in ("tenant_id", "ts", "actor", "action", "object_type", "object_id", "scope", "outcome", "detail", "correlation_id")}
        if e["prev_hash"] != prev: problems.append({"event": e["id"], "problem": "catena interrotta (prev_hash)"})
        if sha(e["prev_hash"] + canon(body)) != e["hash"]: problems.append({"event": e["id"], "problem": "contenuto alterato (hash)"})
        prev = e["hash"]; by_id[e["id"]] = e
    for m in exp["manifests"]:
        doc = m["manifest"]
        if trusted_keys and m["public_key"] not in trusted_keys: problems.append({"manifest": doc["to_id"], "problem": "chiave non attendibile"})
        if not sig_ok(m["public_key"], doc, m["signature"]): problems.append({"manifest": doc["to_id"], "problem": "firma del manifesto non valida"})
        if doc["to_id"] in by_id and by_id[doc["to_id"]]["hash"] != doc["head_hash"]: problems.append({"manifest": doc["to_id"], "problem": "head_hash del manifesto diverso dalla catena (storia riscritta)"})
    return problems

def verify_dossier(path, trusted_keys=None):
    z = zipfile.ZipFile(path); mf = json.loads(z.read("manifest.json")); m = mf["manifest"]; problems = []
    if not sig_ok(mf["public_key"], m, mf["signature"]): problems.append("firma del manifesto non valida")
    if trusted_keys and mf["public_key"] not in trusted_keys: problems.append("chiave del firmatario non attendibile")
    for f, h in m["files"].items():
        try:
            if hashlib.sha256(z.read(f)).hexdigest() != h: problems.append(f"{f}: hash diverso (file alterato)")
        except KeyError: problems.append(f"{f}: file mancante")
    approvals = [{"approver": a["subject_name"], "decision": a["decision"], "at": a["created_at"], "input_hash": a["input_hash"]} for a in json.loads(z.read("approvals.json"))] if "approvals.json" in m["files"] else []
    return {"ok": not problems, "problems": problems, "status": m["status"], "missing_evidence": m["missing_evidence"], "digests": m["digests"], "approvals": approvals}

if __name__ == "__main__":
    a = sys.argv[1:]; trust = a[a.index("--trust") + 1:] if "--trust" in a else None
    if len(a) >= 2 and a[0] == "audit":
        p = verify_audit(json.load(open(a[1])), trust); print(json.dumps({"ok": not p, "problems": p}, indent=2)); sys.exit(1 if p else 0)
    if len(a) >= 2 and a[0] == "dossier":
        r = verify_dossier(a[1], trust); print(json.dumps(r, indent=2)); sys.exit(0 if r["ok"] else 1)
    print(__doc__); sys.exit(2)
