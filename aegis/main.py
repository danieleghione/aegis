import os, threading, time, logging
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from . import __version__, iam, attest, scm, ci, qa, sec, registry, policy, cd, iac, cfg, connectors, evidence, compliance, ops, simtarget, kubetarget, easy, storage, ai, gitbrowse, artifacts, secops, setup
from .config import settings
from .db import migrate

app = FastAPI(title="Aegis DevSecOps Platform", version=__version__, description="Piattaforma unica: SCM, CI, registry, qualità, sicurezza, GitOps, IaC, configurazione, policy e fascicolo di rilascio.")
for m in (ops, iam, attest, scm, ci, qa, sec, registry, policy, cd, iac, cfg, connectors, evidence, compliance, simtarget, kubetarget, easy, storage, ai, gitbrowse, artifacts, secops, setup):
    app.include_router(m.router)

ui_dir = os.path.join(os.path.dirname(__file__), "ui")
if os.path.isdir(ui_dir): app.mount("/ui", StaticFiles(directory=ui_dir, html=True), name="ui")

client_dir = os.environ.get("AEGIS_CLIENT_DIR", "/opt/aegis/client")
if os.path.isdir(client_dir):
    app.mount("/client", StaticFiles(directory=client_dir), name="client")      # client `aegis` (wheel) e funzioni di supporto, pubblici: nessun segreto

@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    from fastapi.responses import Response
    return Response(b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#0f1b2d"/><path d="M16 5 6 9v7c0 6 4 9 10 11 6-2 10-5 10-11V9z" fill="#2f6bff"/></svg>', media_type="image/svg+xml", headers={"Cache-Control": "public, max-age=86400"})

@app.get("/", include_in_schema=False)
def root(): return RedirectResponse("/ui/")

@app.on_event("startup")
def startup():
    settings.ensure(); migrate()
    try: storage.restore_missing()                      # a lost volume / new host: repositories are rebuilt from their encrypted bundles in S3
    except Exception: logging.getLogger("aegis").exception("restore_missing")
    if os.environ.get("AEGIS_WORKER", "1") == "1":
        from .worker import loop
        threading.Thread(target=loop, daemon=True, name="aegis-worker").start()
