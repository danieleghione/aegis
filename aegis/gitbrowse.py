"""Navigazione dei repository come in un client git grafico: cartelle con l'ultimo commit di ogni voce, file, cronologia, dettaglio di un commit con la differenza, rami con avanti/indietro.
Sola lettura: le scritture passano dalle API di sempre (commit dal browser, push, merge request), con le stesse regole."""
import re, subprocess
from fastapi import APIRouter, Depends, HTTPException
from .core import AegisRoute, Ctx, ctx_dep
from .scm import git, repo_by_id

router = APIRouter(route_class=AegisRoute)
REF_RE = re.compile(r"^[A-Za-z0-9._/@+-]{1,200}$")
SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
FMT = "%H%x1f%an%x1f%aI%x1f%s"
MAX_BLOB = 1_000_000
MAX_DIFF = 400_000
LAST_COMMIT_LOOKUPS = 80

def _c(line):
    if not line: return None
    sha, author, date, subject = (line.split("\x1f") + ["", "", "", ""])[:4]
    return {"sha": sha, "author": author, "date": date, "subject": subject}

def _ref(r, ref):
    ref = ref or r["default_branch"]
    if not REF_RE.match(ref) or ref.startswith("-") or ".." in ref: raise HTTPException(422, "ramo non valido")
    tip = git(r["path"], "rev-parse", "--verify", "-q", ref + "^{commit}", check=False)
    if not tip: raise HTTPException(404, "ramo o commit non trovato")
    return ref, tip

def _path(p):
    p = (p or "").strip("/")
    if p and (".." in p.split("/") or p.startswith("-") or "\\" in p or "\0" in p or len(p) > 400): raise HTTPException(422, "percorso non valido")
    return p

def _last(pa, tip, path):
    return _c(git(pa, "log", "-1", f"--format={FMT}", tip, "--", *([path] if path else []), check=False))

@router.get("/v1/repos/{rid}/browse")
def browse(rid: str, ref: str | None = None, path: str = "", ctx: Ctx = Depends(ctx_dep)):
    """Una cartella (voci con l'ultimo commit che le ha toccate) oppure un file (con il contenuto)."""
    r = repo_by_id(ctx, rid, "repo:read"); pa = r["path"]; ref, tip = _ref(r, ref); p = _path(path)
    kind = git(pa, "cat-file", "-t", f"{tip}:{p}" if p else f"{tip}^{{tree}}", check=False)
    if kind not in ("tree", "blob"): raise HTTPException(404, "percorso non trovato in questo ramo")
    head = _last(pa, tip, p)
    if kind == "blob":
        size = int(git(pa, "cat-file", "-s", f"{tip}:{p}"))
        out = {"type": "blob", "ref": ref, "path": p, "name": p.split("/")[-1], "size": size, "last": head, "binary": False, "too_large": size > MAX_BLOB, "content": "", "lines": 0}
        if not out["too_large"]:
            raw = subprocess.run(["git", "-C", pa, "show", f"{tip}:{p}"], capture_output=True).stdout
            out["binary"] = b"\0" in raw[:8000]
            if not out["binary"]: out["content"] = raw.decode("utf-8", errors="replace"); out["lines"] = out["content"].count("\n") + (0 if out["content"].endswith("\n") or not out["content"] else 1)
        return out
    raw = subprocess.run(["git", "-C", pa, "ls-tree", "-l", "-z", f"{tip}:{p}" if p else tip], capture_output=True).stdout.decode("utf-8", errors="replace")
    entries = []
    for rec in filter(None, raw.split("\0")):
        meta, _, name = rec.partition("\t"); mode, typ, sha, size = meta.split(None, 3)
        entries.append({"name": name, "type": "tree" if typ == "tree" else "blob", "size": None if size.strip() == "-" else int(size), "mode": mode})
    entries.sort(key=lambda e: (e["type"] != "tree", e["name"].lower()))
    for e in entries[:LAST_COMMIT_LOOKUPS]: e["last"] = _last(pa, tip, f"{p}/{e['name']}" if p else e["name"])
    readme = None
    for e in entries:
        if e["type"] == "blob" and e["name"].lower() in ("readme.md", "readme", "readme.txt") and (e["size"] or 0) <= 100_000:
            readme = {"name": e["name"], "content": subprocess.run(["git", "-C", pa, "show", f"{tip}:{p + '/' if p else ''}{e['name']}"], capture_output=True).stdout.decode("utf-8", errors="replace")}; break
    return {"type": "tree", "ref": ref, "path": p, "tip": tip, "last": head, "entries": entries, "readme": readme}

@router.get("/v1/repos/{rid}/history")
def history(rid: str, ref: str | None = None, path: str = "", skip: int = 0, n: int = 30, ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read"); ref, tip = _ref(r, ref); p = _path(path); n = max(1, min(n, 100))
    out = git(r["path"], "log", f"--skip={max(skip, 0)}", f"-{n + 1}", f"--format={FMT}%x1f%P", tip, "--", *([p] if p else []), check=False)
    rows = []
    for ln in out.splitlines():
        c = _c("\x1f".join(ln.split("\x1f")[:4])); c["parents"] = (ln.split("\x1f")[4] if ln.count("\x1f") >= 4 else "").split(); rows.append(c)
    return {"ref": ref, "path": p, "commits": rows[:n], "more": len(rows) > n}

@router.get("/v1/repos/{rid}/commit/{sha}")
def commit_detail(rid: str, sha: str, ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read"); pa = r["path"]
    if not SHA_RE.match(sha): raise HTTPException(422, "commit non valido")
    full = git(pa, "rev-parse", "--verify", "-q", sha + "^{commit}", check=False)
    if not full: raise HTTPException(404, "commit non trovato")
    meta = git(pa, "show", "-s", "--format=%H%x1f%an%x1f%ae%x1f%aI%x1f%P%x1f%B", full).split("\x1f")
    parents = meta[4].split()
    base = [f"{full}^1", full] if parents else ["--root", full]
    numstat = git(pa, "diff-tree", "-r", "--numstat", "-M", "--no-commit-id", *base, check=False) if parents else git(pa, "show", "--numstat", "--format=", full, check=False)
    files = []
    for ln in numstat.splitlines():
        a, d, name = (ln.split("\t") + ["", "", ""])[:3]
        files.append({"path": name, "added": None if a == "-" else int(a or 0), "deleted": None if d == "-" else int(d or 0)})
    diff = git(pa, "diff", "-M", f"{full}^1", full, check=False) if parents else git(pa, "show", "--format=", full, check=False)
    trunc = len(diff) > MAX_DIFF
    return {"sha": meta[0], "author": meta[1], "email": meta[2], "date": meta[3], "parents": parents, "message": meta[5].rstrip(), "files": files, "diff": diff[:MAX_DIFF], "truncated": trunc}

@router.get("/v1/repos/{rid}/branches")
def branches(rid: str, ctx: Ctx = Depends(ctx_dep)):
    r = repo_by_id(ctx, rid, "repo:read"); pa = r["path"]; default = r["default_branch"]
    out = git(pa, "for-each-ref", "refs/heads", "--format=%(refname:short)%1f%(objectname)%1f%(authorname)%1f%(authordate:iso-strict)%1f%(subject)", check=False)
    mrs = {}
    for m in ctx.q("select id, title, source_branch, state from merge_requests where tenant_id=%s and repo_id=%s and state='open' order by created_at", (ctx.tenant_id, r["id"])): mrs[m["source_branch"]] = {"id": str(m["id"]), "title": m["title"]}
    rows = []
    for ln in out.splitlines():
        name, sha, author, date, subject = (ln.split("\x1f") + ["", "", "", "", ""])[:5]
        ahead = behind = 0
        if name != default and git(pa, "rev-parse", "--verify", "-q", f"refs/heads/{default}", check=False):
            lr = git(pa, "rev-list", "--left-right", "--count", f"refs/heads/{default}...refs/heads/{name}", check=False).split()
            if len(lr) == 2: behind, ahead = int(lr[0]), int(lr[1])
        rows.append({"name": name, "sha": sha, "author": author, "date": date, "subject": subject, "ahead": ahead, "behind": behind, "default": name == default,
                     "protected": f"refs/heads/{name}" in (r["protected"] or []), "mr": mrs.get(name)})
    rows.sort(key=lambda b: b["date"], reverse=True); rows.sort(key=lambda b: not b["default"])
    return {"default": default, "empty": not rows, "branches": rows}
