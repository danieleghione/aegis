"""Preflight checks and declarative installation (PRD-01, NFR-08)."""
import json, os, platform, shutil, socket, subprocess, sys
from .config import settings

def preflight():
    checks = []
    def chk(name, ok, detail=""): checks.append({"check": name, "ok": bool(ok), "detail": detail})
    chk("python>=3.11", sys.version_info >= (3, 11), platform.python_version())
    g = subprocess.run(["git", "--version"], capture_output=True, text=True).stdout.strip() if shutil.which("git") else ""
    import re
    m = re.search(r"(\d+)\.(\d+)", g); chk("git>=2.38", bool(m) and tuple(map(int, m.groups())) >= (2, 38), g or "git assente")
    try:
        from .db import connect
        with connect() as c: v = c.execute("show server_version").fetchone()["server_version"]; chk("postgresql>=14", int(v.split(".")[0]) >= 14, v)
    except Exception as e: chk("postgresql-connessione", False, str(e)[:100])
    du = shutil.disk_usage(settings.data if settings.data.exists() else "/"); chk("spazio-disco>=5GB", du.free > 5 * 2**30, f"{du.free // 2**30} GB liberi")
    for b in ("pg_dump", "pg_restore", "createdb", "unshare"): chk(f"binario:{b}", shutil.which(b) is not None, shutil.which(b) or "assente (necessario per backup/isolamento rete)" if b != "unshare" else shutil.which(b) or "assente (isolamento rete dei job degradato)")
    try: s = socket.socket(); s.bind(("0.0.0.0", 0)); s.close(); chk("rete-bind", True)
    except OSError as e: chk("rete-bind", False, str(e))
    return {"ok": all(c["ok"] for c in checks if not c["check"].startswith("binario:unshare")), "checks": checks}
