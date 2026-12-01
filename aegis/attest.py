"""Signing service, SBOM (CycloneDX), provenance attestation and verification (REG-02)."""
import base64, json, re, subprocess, uuid, pathlib
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from .core import AegisRoute, Ctx, ctx_dep, now
from .db import J
from .config import settings
from .security import sha256, canon
from .iam import jsonable

router = APIRouter(route_class=AegisRoute)

# ---------- signer: private keys live ONLY under settings.signer_dir (0700), never in DB nor runner env
def _keyfile(key_id): return settings.signer_dir / (re.sub(r"[^A-Za-z0-9_.-]", "_", key_id) + ".pem")

def new_key(ctx, key_id, purpose, scope_project=None):
    settings.ensure()
    pk = Ed25519PrivateKey.generate()
    f = _keyfile(key_id)
    f.write_bytes(pk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())); f.chmod(0o600)
    pub = pk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ctx.x("insert into signing_keys(key_id,tenant_id,purpose,public_key,scope_project) values (%s,%s,%s,%s,%s)", (key_id, ctx.tenant_id, purpose, base64.b64encode(pub).decode(), scope_project))
    return key_id

def ensure_keys(ctx):
    if not ctx.one("select 1 from signing_keys where tenant_id=%s and purpose='platform' and status='active'", (ctx.tenant_id,)):
        new_key(ctx, f"platform-{str(ctx.tenant_id)[:8]}-1", "platform")

def active_key(ctx, purpose, project_id=None):
    if purpose == "builder":
        k = ctx.one("select * from signing_keys where tenant_id=%s and purpose='builder' and scope_project=%s and status='active' order by created_at desc limit 1", (ctx.tenant_id, project_id))
        if not k:
            slug = ctx.one("select slug from projects where id=%s", (project_id,))["slug"]
            n = ctx.one("select count(*) c from signing_keys where tenant_id=%s and purpose='builder' and scope_project=%s", (ctx.tenant_id, project_id))["c"] + 1
            kid = new_key(ctx, f"builder-{str(ctx.tenant_id)[:8]}-{slug}-{n}", "builder", project_id)
            k = ctx.one("select * from signing_keys where key_id=%s", (kid,))
        return k
    ensure_keys(ctx)
    return ctx.one("select * from signing_keys where tenant_id=%s and purpose='platform' and status='active' order by created_at desc limit 1", (ctx.tenant_id,))

def sign(key_id: str, payload: bytes) -> str:
    pk = serialization.load_pem_private_key(_keyfile(key_id).read_bytes(), None)
    return base64.b64encode(pk.sign(payload)).decode()

def verify_sig(pub_b64, payload: bytes, sig_b64) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64)).verify(base64.b64decode(sig_b64), payload); return True
    except Exception: return False

def sign_doc(ctx, doc, purpose="platform", project_id=None):
    k = active_key(ctx, purpose, project_id)
    return k["key_id"], sign(k["key_id"], canon(doc).encode())

# ---------- SBOM
def parse_components(files: dict[str, str]):
    comps = []
    for name, text in files.items():
        base = name.rsplit("/", 1)[-1]
        if base == "requirements.txt" or base.startswith("requirements"):
            for line in text.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-+]+)", line)
                if m: comps.append(("pypi", m.group(1).lower(), m.group(2)))
        elif base == "package-lock.json":
            try:
                d = json.loads(text)
                for p, v in (d.get("packages") or {}).items():
                    if p.startswith("node_modules/") and v.get("version"): comps.append(("npm", p.split("node_modules/")[-1], v["version"]))
                for n, v in (d.get("dependencies") or {}).items():
                    if isinstance(v, dict) and v.get("version"): comps.append(("npm", n, v["version"]))
            except Exception: pass
        elif base == "package.json":
            try:
                d = json.loads(text)
                for n, v in {**d.get("dependencies", {}), **d.get("devDependencies", {})}.items():
                    mv = re.sub(r"^[\^~>=<\s]+", "", v)
                    if re.match(r"^\d", mv): comps.append(("npm", n, mv))
            except Exception: pass
    seen, out = set(), []
    for c in comps:
        if c not in seen: seen.add(c); out.append(c)
    return out

def cyclonedx(project_slug, digest, comps):
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "metadata": {"timestamp": now().isoformat(), "component": {"type": "container", "name": project_slug, "version": digest}},
            "components": [{"type": "library", "name": n, "version": v, "purl": f"pkg:{e}/{n}@{v}", "bom-ref": f"pkg:{e}/{n}@{v}"} for e, n, v in comps]}

def store_sbom(ctx, digest, doc):
    h = sha256(canon(doc))
    ctx.x("insert into sboms(tenant_id,subject_digest,doc,doc_hash) values (%s,%s,%s,%s)", (ctx.tenant_id, digest, J(doc), h))
    ctx.x("delete from sbom_components where tenant_id=%s and subject_digest=%s", (ctx.tenant_id, digest))
    for c in doc.get("components", []):
        m = re.match(r"pkg:([^/]+)/", c.get("purl", ""))
        ctx.x("insert into sbom_components values (%s,%s,%s,%s,%s,%s)", (ctx.tenant_id, digest, c["name"], c.get("version"), m.group(1) if m else None, c.get("purl")))
    return h

def git_files(repo_path, commit, names=("requirements.txt", "package.json", "package-lock.json")):
    out = {}
    lst = subprocess.run(["git", "-C", repo_path, "ls-tree", "-r", "--name-only", commit], capture_output=True, text=True).stdout.split()
    for f in lst:
        if f.rsplit("/", 1)[-1] in names or f.rsplit("/", 1)[-1].startswith("requirements"):
            out[f] = subprocess.run(["git", "-C", repo_path, "show", f"{commit}:{f}"], capture_output=True, text=True).stdout
    return out

# ---------- attestation
def create_attestation(ctx, run, digest, extra=None):
    repo = ctx.one("select * from repos where id=%s", (run["repo_id"],))
    proj = ctx.one("select * from projects where id=%s", (run["project_id"],))
    comps = parse_components(git_files(repo["path"], run["commit"]))
    sbom = cyclonedx(proj["slug"], digest, comps)
    sbom_hash = store_sbom(ctx, digest, sbom)
    k = active_key(ctx, "builder", run["project_id"])
    results = [{"job": j["name"], "status": j["status"]} for j in ctx.q("select name,status from run_jobs where run_id=%s", (run["id"],))]
    stmt = {"subject": {"digest": digest}, "predicate": {"repository_id": str(repo["id"]), "repository": repo["name"], "commit": run["commit"],
            "pipeline": {"path": run["pipeline_path"], "definition_hash": sha256(canon(run["pipeline_def"]))}, "builder": {"id": k["key_id"], "project_id": str(run["project_id"]), "trust": run["trust"]},
            "resolved_inputs": [{"name": n, "version": v, "ecosystem": e} for e, n, v in comps], "run_id": str(run["id"]), "sbom_hash": sbom_hash, "checks": results, **(extra or {})}}
    sig = sign(k["key_id"], canon(stmt).encode())
    ctx.x("insert into attestations(tenant_id,subject_digest,statement,signature,key_id) values (%s,%s,%s,%s,%s)", (ctx.tenant_id, digest, J(stmt), sig, k["key_id"]))
    return stmt

def verify_digest(ctx, digest, project_id, expect_commit=None):
    """Return list of failures [{check, reason}] — empty list means verified."""
    fails = []
    atts = ctx.q("select * from attestations where tenant_id=%s and subject_digest=%s order by created_at desc", (ctx.tenant_id, digest))
    if not atts: return [{"check": "attestation", "reason": "attestazione assente"}]
    a = atts[0]
    key = ctx.one("select * from signing_keys where key_id=%s", (a["key_id"],))
    if not key: return [{"check": "signer", "reason": "chiave del firmatario sconosciuta"}]
    if not verify_sig(key["public_key"], canon(a["statement"]).encode(), a["signature"]): fails.append({"check": "signature", "reason": "firma non valida"})
    if key["status"] != "active": fails.append({"check": "key_status", "reason": f"chiave {key['key_id']} {key['status']}"})
    if key["tenant_id"] != ctx.tenant_id or (key["scope_project"] and str(key["scope_project"]) != str(project_id)):
        fails.append({"check": "builder", "reason": "builder estraneo al progetto"})
    pr = a["statement"]["predicate"]
    if str(pr["builder"]["project_id"]) != str(project_id): fails.append({"check": "builder", "reason": "builder estraneo al progetto"})
    if expect_commit and pr["commit"] != expect_commit: fails.append({"check": "commit", "reason": "commit diverso dall'attestazione"})
    sb = ctx.one("select doc_hash from sboms where tenant_id=%s and subject_digest=%s order by created_at desc limit 1", (ctx.tenant_id, digest))
    if not sb: fails.append({"check": "sbom", "reason": "SBOM assente"})
    elif sb["doc_hash"] != pr["sbom_hash"]: fails.append({"check": "sbom", "reason": "SBOM non corrisponde all'attestazione"})
    return fails

class VerifyIn(BaseModel):
    digest: str; project_id: str

@router.post("/v1/attestations/verify")
def api_verify(b: VerifyIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("release:read", b.project_id)
    f = verify_digest(ctx, b.digest, b.project_id)
    if f:
        ctx.audit("supply_chain.verify_failed", "artifact", b.digest, outcome="failed", detail={"failures": f}, durable=True)
        ctx.emit("supply_chain.verification_failed", b.digest, {"digest": b.digest, "failures": f}, project_id=b.project_id, severity="high", durable=True)
    return {"ok": not f, "failures": f}

@router.get("/v1/artifacts/{digest}/sbom")
def get_sbom(digest: str, ctx: Ctx = Depends(ctx_dep)):
    r = ctx.one("select * from sboms where tenant_id=%s and subject_digest=%s order by created_at desc limit 1", (ctx.tenant_id, digest))
    if not r: ctx.not_found("SBOM")
    pid = ctx.one("select project_id from build_outputs b join runs r on r.id=b.run_id where b.tenant_id=%s and b.digest=%s limit 1", (ctx.tenant_id, digest))
    ctx.require("release:read", pid and pid["project_id"]); return r["doc"]

@router.get("/v1/artifacts/{digest}/attestations")
def get_atts(digest: str, ctx: Ctx = Depends(ctx_dep)):
    return jsonable(ctx.q("select id,subject_digest,statement,signature,key_id,created_at from attestations where tenant_id=%s and subject_digest=%s", (ctx.tenant_id, digest)))

class KeyRevoke(BaseModel):
    key_id: str
@router.post("/v1/signing-keys/revoke")
def revoke_key(b: KeyRevoke, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("key:manage")
    k = ctx.one("select * from signing_keys where key_id=%s and tenant_id=%s", (b.key_id, ctx.tenant_id))
    if not k: ctx.not_found("chiave")
    ctx.x("update signing_keys set status='revoked', revoked_at=now() where key_id=%s", (b.key_id,))
    ctx.audit("key.revoke", "key", b.key_id); ctx.emit("supply_chain.key_revoked", b.key_id, {"key_id": b.key_id}, severity="high"); return {"ok": True}

@router.get("/v1/signing-keys")
def list_keys(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("project:read")
    return jsonable(ctx.q("select key_id,purpose,public_key,status,created_at,revoked_at,scope_project from signing_keys where tenant_id=%s", (ctx.tenant_id,)))
