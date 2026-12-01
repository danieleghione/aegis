"""Sezione «Artefatti» (stile registry): repository di immagini con i loro tag e digest, dimensione, livelli, scaricamenti; per ogni digest: vulnerabilità, SBOM, provenienza
firmata e dove sta girando. Sola lettura: pubblicare e scaricare passa dal registry (/v2) con le regole di sempre."""
import json
from fastapi import APIRouter, Depends, HTTPException
from .core import AegisRoute, Ctx, ctx_dep, project_of
from .iam import jsonable
from .attest import verify_digest
from .registry import bpath

router = APIRouter(route_class=AegisRoute)
SEVERITIES = ("critical", "high", "medium", "low")
OPEN = ("open", "assigned")
FULL_DETAIL_MAX = 60

def _vulns(ctx, digests):
    out = {d: {s: 0 for s in SEVERITIES} for d in digests}
    if not digests: return out
    for r in ctx.q("""select o.digest, f.severity, count(distinct f.id) n from occurrences o join findings f on f.id=o.finding_id
                      where o.tenant_id=%s and o.digest = any(%s) and f.status = any(%s) group by 1,2""", (ctx.tenant_id, list(digests), list(OPEN))):
        if r["severity"] in out[r["digest"]]: out[r["digest"]][r["severity"]] = r["n"]
    return out

def _size(ctx, refs): return ctx.one("select coalesce(sum(size),0)::bigint s from blobs where tenant_id=%s and digest = any(%s)", (ctx.tenant_id, list(refs or [])))["s"]
def _signed(ctx, digests):
    if not digests: return set()
    return {r["subject_digest"] for r in ctx.q("select distinct subject_digest from attestations where tenant_id=%s and subject_digest = any(%s)", (ctx.tenant_id, list(digests)))}

def _read_json(ctx, digest):
    try: return json.loads(bpath(ctx.tenant_id, digest).read_bytes())
    except Exception: return None

def _image_info(ctx, digest):
    """Contenuto del manifest e della configurazione dell'immagine: piattaforma, comando di avvio, utente, porte, livelli con il comando che li ha creati."""
    mf = _read_json(ctx, digest)
    if not mf: return None
    layers = [{"digest": l.get("digest"), "size": l.get("size", 0), "media_type": l.get("mediaType")} for l in mf.get("layers", [])]
    if mf.get("manifests"):                                   # indice multi-piattaforma
        return {"index": [{"digest": m.get("digest"), "platform": m.get("platform")} for m in mf["manifests"]], "layers": [], "config": {}}
    cfg = _read_json(ctx, (mf.get("config") or {}).get("digest") or "") or {}; c = cfg.get("config") or {}
    hist = [h for h in cfg.get("history", []) if not h.get("empty_layer")]
    for i, l in enumerate(layers):
        if i < len(hist): l["created_by"] = (hist[i].get("created_by") or "")[:400]; l["created"] = hist[i].get("created")
    return {"platform": {"os": cfg.get("os"), "architecture": cfg.get("architecture")}, "created": cfg.get("created"), "layers": layers,
            "config": {"entrypoint": c.get("Entrypoint"), "cmd": c.get("Cmd"), "user": c.get("User"), "workdir": c.get("WorkingDir"), "ports": sorted((c.get("ExposedPorts") or {}).keys()),
                       "env": sorted(e.split("=", 1)[0] for e in (c.get("Env") or [])), "labels": c.get("Labels") or {}},        # di Env si mostrano solo i nomi, mai i valori
            "annotations": mf.get("annotations") or {}}

def _project_repos(ctx, p):
    return [r["repo"] for r in ctx.q("select distinct repo from oci_manifests where tenant_id=%s and repo like %s", (ctx.tenant_id, p["slug"] + "/%"))]

def _repos_for(ctx, p):
    can_find = ctx.can("finding:read", p["id"]); out = []
    for r in ctx.q("""select repo, count(*) manifests, max(created_at) last_push, coalesce(sum(pulls),0)::bigint pulls from oci_manifests where tenant_id=%s and repo like %s group by repo order by max(created_at) desc""", (ctx.tenant_id, p["slug"] + "/%")):
        latest = ctx.one("select digest, refs, created_at from oci_manifests where tenant_id=%s and repo=%s order by created_at desc limit 1", (ctx.tenant_id, r["repo"]))
        tags = ctx.q("select tag, digest, updated_at from oci_tags where tenant_id=%s and repo=%s order by updated_at desc", (ctx.tenant_id, r["repo"]))
        digs = [x["digest"] for x in ctx.q("select digest from oci_manifests where tenant_id=%s and repo=%s", (ctx.tenant_id, r["repo"]))]
        rel = ctx.q("select distinct r.version from release_items i join releases r on r.id=i.release_id where i.tenant_id=%s and i.digest = any(%s) order by r.version", (ctx.tenant_id, digs))
        out.append({"name": r["repo"], "project": p["slug"], "kind": "image", "manifests": r["manifests"], "tags": [t["tag"] for t in tags][:8], "tag_count": len(tags), "last_push": r["last_push"], "pulls": r["pulls"],
                    "latest_digest": latest["digest"], "latest_tag": next((t["tag"] for t in tags if t["digest"] == latest["digest"]), tags[0]["tag"] if tags else None),
                    "size": _size(ctx, latest["refs"]), "signed": latest["digest"] in _signed(ctx, [latest["digest"]]),
                    "vulns": _vulns(ctx, [latest["digest"]])[latest["digest"]] if can_find else None, "releases": [x["version"] for x in rel], "all_tags": [t["tag"] for t in tags]})
    g = ctx.one("select count(*) n, max(updated_at) last from oci_tags where tenant_id=%s and repo=%s", (ctx.tenant_id, f"_generic/{p['slug']}"))
    if g and g["n"]:
        gs = ctx.one("select coalesce(sum(b.size),0)::bigint s from oci_tags t join blobs b on b.tenant_id=t.tenant_id and b.digest=t.digest where t.tenant_id=%s and t.repo=%s", (ctx.tenant_id, f"_generic/{p['slug']}"))["s"]
        out.append({"name": f"_generic/{p['slug']}", "project": p["slug"], "kind": "files", "files": g["n"], "last_push": g["last"], "size": gs, "pulls": None})
    return out

@router.get("/v1/projects/{pref}/artifact-repos")
def list_artifact_repos(pref: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("registry:pull", p["id"]); out = _repos_for(ctx, p)
    for r in out: r.pop("all_tags", None)
    return jsonable({"project": p["slug"], "repos": out})

@router.get("/v1/artifact-search")
def artifact_search(q: str | None = None, limit: int = 100, ctx: Ctx = Depends(ctx_dep)):
    """La ricerca tra TUTTI i progetti a cui si ha accesso: per nome del repository, tag o impronta (anche parziale)."""
    needle = (q or "").strip().lower(); limit = max(1, min(limit, 300)); out = []
    for p in ctx.q("select * from projects where tenant_id=%s order by name", (ctx.tenant_id,)):
        if not ctx.can("registry:pull", p["id"]): continue
        for r in _repos_for(ctx, p):
            hit = not needle or needle in r["name"].lower() or any(needle in t.lower() for t in r.get("all_tags", []))
            if not hit and r["kind"] == "image" and needle.startswith("sha256:") or (not hit and r["kind"] == "image" and len(needle) >= 6 and all(c in "0123456789abcdef" for c in needle)):
                hit = bool(ctx.one("select 1 from oci_manifests where tenant_id=%s and repo=%s and digest like %s limit 1", (ctx.tenant_id, r["name"], "sha256:" + needle.removeprefix("sha256:") + "%")))
            if hit: r.pop("all_tags", None); out.append(r)
    out.sort(key=lambda r: str(r["last_push"] or ""), reverse=True)
    return jsonable({"query": q, "repos": out[:limit], "total": len(out)})

@router.get("/v1/projects/{pref}/artifact-repos/{name:path}")
def artifact_repo(pref: str, name: str, digest: str | None = None, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("registry:pull", p["id"]); can_find = ctx.can("finding:read", p["id"])
    if name == f"_generic/{p['slug']}":
        files = ctx.q("""select t.tag path, t.digest, t.immutable, t.updated_at, coalesce(b.size,0) size from oci_tags t left join blobs b on b.tenant_id=t.tenant_id and b.digest=t.digest
                         where t.tenant_id=%s and t.repo=%s order by t.updated_at desc""", (ctx.tenant_id, name))
        return jsonable({"name": name, "kind": "files", "files": files})
    if not name.startswith(p["slug"] + "/"): ctx.not_found("repository")
    ms = ctx.q("""select m.digest, m.media_type, m.refs, m.created_at, m.pulls, m.last_pulled_at, u.username pushed_by, u.kind pushed_kind from oci_manifests m left join users u on u.id=m.pushed_by
                  where m.tenant_id=%s and m.repo=%s order by m.created_at desc limit %s""", (ctx.tenant_id, name, FULL_DETAIL_MAX))
    if not ms: ctx.not_found("repository")
    tags = ctx.q("select tag, digest, immutable, updated_at from oci_tags where tenant_id=%s and repo=%s order by updated_at desc", (ctx.tenant_id, name))
    by = {}
    for t in tags: by.setdefault(t["digest"], []).append(t["tag"])
    digs = [m["digest"] for m in ms]; vul = _vulns(ctx, digs) if can_find else {}; sig = _signed(ctx, digs); sel = digest if digest in digs else (next((t["digest"] for t in tags if t["digest"] in digs), digs[0]))
    mans = []
    for m in ms:
        v = {"digest": m["digest"], "media_type": m["media_type"], "created_at": m["created_at"], "pushed_by": m["pushed_by"], "pushed_kind": m["pushed_kind"], "pulls": m["pulls"], "last_pulled_at": m["last_pulled_at"], "tags": by.get(m["digest"], []),
             "size": _size(ctx, m["refs"]), "signed": m["digest"] in sig, "vulns": vul.get(m["digest"])}
        if m["digest"] == sel: v["info"] = _image_info(ctx, m["digest"])
        mans.append(v)
    return jsonable({"name": name, "kind": "image", "tags": tags, "manifests": mans, "selected": sel, "registry_path": name})

@router.get("/v1/projects/{pref}/artifact-digest/{digest}")
def artifact_digest(pref: str, digest: str, ctx: Ctx = Depends(ctx_dep)):
    p = project_of(ctx, pref); ctx.require("registry:pull", p["id"])
    if not digest.startswith("sha256:") or not ctx.one("select 1 from oci_manifests where tenant_id=%s and digest=%s and repo like %s", (ctx.tenant_id, digest, p["slug"] + "/%")): ctx.not_found("artefatto")
    out = {"digest": digest, "hidden": []}
    b = ctx.one("""select b.run_id, r.commit, r.created_at, r.trigger, r.trust, rp.name repo from build_outputs b join runs r on r.id=b.run_id left join repos rp on rp.id=r.repo_id
                   where b.tenant_id=%s and b.digest=%s order by r.created_at desc limit 1""", (ctx.tenant_id, digest))
    out["build"] = b
    if ctx.can("release:read", p["id"]):
        a = ctx.one("select statement, key_id, created_at from attestations where tenant_id=%s and subject_digest=%s order by created_at desc limit 1", (ctx.tenant_id, digest))
        fails = verify_digest(ctx, digest, p["id"]) if a else [{"check": "attestation", "reason": "attestazione assente"}]
        pr = (a["statement"] or {}).get("predicate", {}) if a else {}
        out["provenance"] = {"present": bool(a), "ok": not fails, "failures": fails, "key_id": a["key_id"] if a else None, "signed_at": a["created_at"] if a else None,
                             "commit": pr.get("commit"), "repository": pr.get("repository"), "builder": (pr.get("builder") or {}), "pipeline": (pr.get("pipeline") or {}).get("path"), "checks_at_signing": pr.get("checks", []), "run_id": pr.get("run_id"),
                             "checks": [{"job": j["name"], "status": j["status"]} for j in ctx.q("select name, status from run_jobs where run_id=%s order by name", (pr["run_id"],))] if pr.get("run_id") else pr.get("checks", [])}
        sb = ctx.one("select doc_hash, created_at from sboms where tenant_id=%s and subject_digest=%s order by created_at desc limit 1", (ctx.tenant_id, digest))
        comps = ctx.q("select name, version, ecosystem, purl from sbom_components where tenant_id=%s and subject_digest=%s order by name limit 1000", (ctx.tenant_id, digest))
        out["sbom"] = {"present": bool(sb), "doc_hash": sb["doc_hash"] if sb else None, "created_at": sb["created_at"] if sb else None, "components": comps}
    else: out["hidden"] += ["provenienza", "sbom"]
    if ctx.can("finding:read", p["id"]):
        out["vulns"] = ctx.q("""select distinct on (f.id) f.id, f.identifier, f.severity, f.title, f.component, f.version, f.status, f.kind from occurrences o join findings f on f.id=o.finding_id
                                where o.tenant_id=%s and o.digest=%s order by f.id""", (ctx.tenant_id, digest))
        out["vulns"].sort(key=lambda f: (SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 9, f["identifier"] or ""))
    else: out["hidden"].append("vulnerabilità")
    rels = ctx.q("select distinct r.id, r.version, r.status, r.created_at from release_items i join releases r on r.id=i.release_id where i.tenant_id=%s and i.digest=%s order by r.created_at desc", (ctx.tenant_id, digest))
    envs = []
    if ctx.can("env:read", p["id"]):
        for e in ctx.q("""select distinct on (e.id) e.id, e.name, e.kind, r.id release_id, r.version, d.state, d.finished_at, d.started_at from release_items i join releases r on r.id=i.release_id
                          join deployments d on d.release_id=r.id join environments e on e.id=d.env_id where i.tenant_id=%s and i.digest=%s order by e.id, d.started_at desc""", (ctx.tenant_id, digest)):
            last = ctx.one("select release_id from deployments where env_id=%s order by started_at desc limit 1", (e["id"],))
            envs.append({**e, "current": bool(last and str(last["release_id"]) == str(e["release_id"]) and e["state"] == "succeeded")})
    out["used_in"] = {"releases": rels, "environments": envs}
    return jsonable(out)
