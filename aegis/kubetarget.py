"""Environments with driver 'kubernetes': the control plane itself deploys to a real cluster using a kubeconfig stored (encrypted) in the vault.

Flow per tick: verify the signature of the authorised desired state → decrypt the credential in memory → apply (idempotent, server-side
validated) → observe rollout health from the cluster → report through the same ingestion path as every other target.
Credentials are write-only through the API; every use is audited; plaintext never touches disk (memfd)."""
import datetime as dt, json, os, time
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now
from .db import J
from .config import settings
from . import cd, vault, kube, attest
from .kube import Kube, KubeTarget, KubeError, diagnose_pull

router = APIRouter(route_class=AegisRoute)
DRIFT_EVERY_S = 20

# ---------------------------------------------------------------- credentials (write-only)
def _env(ctx, eid, perm):
    e = cd.env_by(ctx, eid, perm)
    if e["driver"] != "kubernetes": raise HTTPException(409, "le credenziali del vault servono solo agli ambienti con driver kubernetes")
    return e

def _meta_view(r):
    return {"kind": r["kind"], "version": r["version"], "kek_version": r["kek_version"], "meta": r["meta"], "created_at": r["created_at"].isoformat(), "rotated_at": r["rotated_at"].isoformat() if r["rotated_at"] else None,
            "last_used_at": r["last_used_at"].isoformat() if r["last_used_at"] else None, "secret": "cifrato — non leggibile tramite API"}

def _store(ctx, env, kind, plaintext: str, meta: dict):
    old = ctx.one("select * from vault_secrets where env_id=%s and kind=%s for update", (env["id"], kind))
    ver = (old["version"] + 1) if old else 1
    sealed = vault.seal(str(ctx.tenant_id), str(env["id"]), kind, ver, plaintext.encode())
    if old: ctx.x("update vault_secrets set version=%s, kek_version=%s, wrapped_dek=%s, ciphertext=%s, meta=%s, rotated_at=now(), created_by=%s where id=%s", (ver, sealed["kek_version"], sealed["wrapped_dek"], sealed["ciphertext"], J(meta), ctx.uid, old["id"]))
    else: ctx.x("insert into vault_secrets(tenant_id,env_id,kind,version,kek_version,wrapped_dek,ciphertext,meta,created_by) values (%s,%s,%s,%s,%s,%s,%s,%s,%s)", (ctx.tenant_id, env["id"], kind, ver, sealed["kek_version"], sealed["wrapped_dek"], sealed["ciphertext"], J(meta), ctx.uid))
    ctx.x("update kube_targets set next_try_at=null, error_count=0 where env_id=%s", (env["id"],))      # a new credential: retry immediately
    ctx.audit("vault.rotate" if old else "vault.put", "environment", env["id"], detail={"kind": kind, "version": ver, "meta": meta}, scope=str(env["project_id"]), durable=True)
    ctx.emit("credential.updated", env["id"], {"env": env["name"], "kind": kind, "version": ver}, project_id=env["project_id"])
    return ver

class KubeconfigIn(BaseModel):
    kubeconfig: str; context: str | None = None

@router.put("/v1/environments/{eid}/credentials/kubeconfig")
def put_kubeconfig(eid: str, b: KubeconfigIn, ctx: Ctx = Depends(ctx_dep)):
    env = _env(ctx, eid, "cluster:manage")
    try: clean, meta = vault.normalize_kubeconfig(b.kubeconfig, b.context)
    except vault.VaultError as e:
        ctx.audit("vault.rejected", "environment", env["id"], outcome="denied", detail={"kind": "kubeconfig", "reason": str(e)}, scope=str(env["project_id"]), durable=True)
        raise HTTPException(422, str(e))
    ver = _store(ctx, env, "kubeconfig", clean, meta)
    return {"stored": True, "version": ver, "meta": meta, "next": "usa «Verifica connessione» prima di promuovere"}

class RegistryIn(BaseModel):
    server: str; username: str; token: str

@router.put("/v1/environments/{eid}/credentials/registry")
def put_registry(eid: str, b: RegistryIn, ctx: Ctx = Depends(ctx_dep)):
    env = _env(ctx, eid, "cluster:manage")
    try: plain, meta = vault.normalize_registry(b.server, b.username, b.token)
    except vault.VaultError as e: raise HTTPException(422, str(e))
    return {"stored": True, "version": _store(ctx, env, "registry", plain, meta), "meta": meta}

@router.get("/v1/environments/{eid}/credentials")
def list_credentials(eid: str, ctx: Ctx = Depends(ctx_dep)):
    env = _env(ctx, eid, "env:read")
    return [_meta_view(r) for r in ctx.q("select * from vault_secrets where env_id=%s order by kind", (env["id"],))]

@router.delete("/v1/environments/{eid}/credentials/{kind}")
def delete_credential(eid: str, kind: str, ctx: Ctx = Depends(ctx_dep)):
    env = _env(ctx, eid, "cluster:manage")
    if kind not in ("kubeconfig", "registry"): raise HTTPException(422, "kind: kubeconfig | registry")
    ctx.x("delete from vault_secrets where env_id=%s and kind=%s", (env["id"], kind))
    ctx.audit("vault.delete", "environment", env["id"], detail={"kind": kind}, scope=str(env["project_id"]), durable=True); return {"deleted": kind}

def _load(ctx, env, kind, purpose):
    r = ctx.one("select * from vault_secrets where env_id=%s and kind=%s", (env["id"], kind))
    if not r: return None
    data = vault.open_(str(ctx.tenant_id), str(env["id"]), kind, r["version"], r)
    ctx.x("update vault_secrets set last_used_at=now() where id=%s", (r["id"],)); return data

def _registry_cred(ctx, env):
    d = _load(ctx, env, "registry", "pull")
    return json.loads(d) if d else None

def registry_host(ctx, env, cred):
    return (cred or {}).get("server") or settings.registry_host or urlparse(settings.base_url).netloc

@router.post("/v1/environments/{eid}/credentials/test")
def test_connection(eid: str, ctx: Ctx = Depends(ctx_dep)):
    env = _env(ctx, eid, "cluster:manage")
    try: kc = _load(ctx, env, "kubeconfig", "test")
    except vault.VaultError as e: raise HTTPException(500, str(e))
    if not kc: raise HTTPException(409, "nessun kubeconfig caricato")
    ctx.audit("vault.use", "environment", env["id"], detail={"kind": "kubeconfig", "purpose": "test"}, scope=str(env["project_id"]), durable=True)
    try: res = KubeTarget(Kube(kc, timeout=10)).check(env["namespace"])
    except KubeError as e: res = {"reachable": False, "error": str(e)}
    problems = []
    if not res.get("reachable"): problems.append("il cluster non è raggiungibile con questa credenziale")
    else:
        miss = [k for k, v in res.get("permissions", {}).items() if not v]
        if miss: problems.append("permessi mancanti nel namespace: " + ", ".join(miss))
        if res.get("cluster_admin_like"): problems.append("ATTENZIONE: la credenziale ha poteri di cluster-admin; usa un ServiceAccount limitato al namespace (vedi la guida Kubernetes nella wiki del progetto)")
    return {**res, "problems": problems, "ok": res.get("reachable", False) and not any(not v for v in res.get("permissions", {}).values())}

# ---------------------------------------------------------------- one-button preparation and registry trust
def _latest_image(ctx, env):
    r = ctx.one("select i.digest, i.oci_repo from release_items i join releases r on r.id=i.release_id where r.tenant_id=%s and r.project_id=%s order by r.created_at desc limit 1", (ctx.tenant_id, env["project_id"]))
    return r

def _image_runnable(ctx, digest):
    """None if the image can be started (config has Entrypoint or Cmd); otherwise the reason. Reads the manifest and config straight from the registry store."""
    from .registry import bpath
    try:
        mf = json.loads(bpath(ctx.tenant_id, digest).read_bytes())
        if "config" not in mf: return None                                  # image index / unknown layout: nothing to say
        cfg = json.loads(bpath(ctx.tenant_id, mf["config"]["digest"]).read_bytes()).get("config") or {}
    except (OSError, ValueError, KeyError): return None
    if cfg.get("Entrypoint") or cfg.get("Cmd"): return None
    return "l'immagine non ha nessun comando di avvio (Entrypoint/Cmd): è un archivio di file, non un'immagine eseguibile, e su un cluster vero il contenitore non partirebbe"

@router.post("/v1/environments/{eid}/prepare")
def prepare_cluster(eid: str, ctx: Ctx = Depends(ctx_dep)):
    """«Prepara e verifica»: connection and permissions → namespace → pull secret → a real pull test from the cluster nodes. Mutates nothing that a deployment would not."""
    env = _env(ctx, eid, "cluster:manage"); steps = []
    def step(name, ok, detail, fix=None): steps.append({"step": name, "ok": ok, "detail": detail, **({"fix": fix} if fix else {})}); return ok
    try: kc = _load(ctx, env, "kubeconfig", "prepare"); cred = _registry_cred(ctx, env)
    except vault.VaultError as e: raise HTTPException(500, str(e))
    if not kc: raise HTTPException(409, "carica prima il kubeconfig")
    ctx.audit("vault.use", "environment", env["id"], detail={"kind": "kubeconfig", "purpose": "prepare"}, scope=str(env["project_id"]), durable=True)
    tgt = KubeTarget(Kube(kc, timeout=15), registry=registry_host(ctx, env, cred), registry_cred=cred)
    try:
        chk = tgt.check(env["namespace"])
        if not step("connessione al cluster", chk.get("reachable", False), chk.get("server_version") or chk.get("error", ""), None if chk.get("reachable") else "controlla rete, certificato dell'API e che il token non sia stato revocato"): return {"ok": False, "steps": steps}
        miss = [k for k, v in chk["permissions"].items() if not v]
        step("permessi dell'account di servizio", not miss, "sufficienti" if not miss else "mancano: " + ", ".join(miss), None if not miss else "ricrea l'account con scripts/kube-deployer-kubeconfig.sh")
        if chk.get("cluster_admin_like"): step("principio del minimo privilegio", False, "la credenziale ha poteri di cluster-admin", "usa un account di servizio limitato al namespace")
        step("namespace", True, f"{env['namespace']} " + ("esiste" if chk.get("namespace_exists") else "verrà creato al primo rilascio (se l'account può, altrimenti crealo tu)"))
        step("credenziali di pull", bool(cred), f"registry {tgt.registry}: " + ("caricate" if cred else "non impostate"), None if cred else "se il registry richiede autenticazione, caricale dalla scheda")
        img = _latest_image(ctx, env)
        if img:
            problem = _image_runnable(ctx, img["digest"])
            step("l'immagine della release è eseguibile", problem is None, "ha un comando di avvio" if problem is None else problem,
                 None if problem is None else "ricostruisci la release con la pipeline di esempio aggiornata (Codice → modello «pipeline»): produce un'immagine con un comando di avvio")
        if not img:
            # no release yet: probe with an image that does not exist. Any answer from the registry (not found / unauthorized) proves the nodes reach it AND trust its certificate.
            slug = ctx.one("select slug from projects where id=%s", (env["project_id"],))["slug"]
            can = tgt.k.run(["auth", "can-i", "create", "pods", "-n", env["namespace"]], ok=(0, 1)).stdout.strip() == "yes"
            if not can: step("scaricamento dell'immagine dai nodi", False, "l'account non può creare il pod di prova", "ricrea l'accesso limitato (permesso «create pods» nel namespace)")
            else:
                r = tgt.registry_check(env["namespace"], f"{tgt.registry}/{slug}/aegis-probe:probe", cred)
                if r["pulled"] or not kube.is_tls_problem(r.get("error", "")) and r["reason"] != "Timeout":
                    step("scaricamento dell'immagine dai nodi", True, "i nodi raggiungono il registry e si fidano del suo certificato (l'immagine vera verrà scaricata al primo rilascio)")
                else:
                    d = diagnose_pull(r["error"]); step("scaricamento dell'immagine dai nodi", False, f"{r['reason']}: {d['cause']} — {r['error'][:700]}", d["fix"])
        else:
            can = tgt.k.run(["auth", "can-i", "create", "pods", "-n", env["namespace"]], ok=(0, 1)).stdout.strip() == "yes"
            if not can: step("scaricamento dell'immagine dai nodi", False, "l'account non può creare il pod di prova", "ricrea l'account con lo script aggiornato (permesso «create pods» nel namespace)")
            else:
                r = tgt.registry_check(env["namespace"], f"{tgt.registry}/{img['oci_repo']}@{img['digest']}", cred)
                if r["pulled"]: step("scaricamento dell'immagine dai nodi", True, "il cluster ha scaricato l'immagine dal registry di Aegis")
                else:
                    d = diagnose_pull(r["error"]); step("scaricamento dell'immagine dai nodi", False, f"{r['reason']}: {d['cause']} — {r['error'][:700]}", d["fix"])
    except KubeError as e: step("errore", False, str(e))
    ctx.audit("env.prepare", "environment", env["id"], outcome="ok" if all(s["ok"] for s in steps) else "problems", detail={"steps": [{k: v for k, v in s.items() if k != "detail"} for s in steps]}, scope=str(env["project_id"]))
    return {"ok": all(s["ok"] for s in steps), "steps": steps}

def _ca_pem():
    import httpx
    if os.environ.get("AEGIS_CA_FILE") and os.path.exists(os.environ["AEGIS_CA_FILE"]): return open(os.environ["AEGIS_CA_FILE"]).read().strip()
    try: return httpx.get(os.environ.get("AEGIS_CA_URL", "http://proxy/ca.crt"), timeout=3).text.strip()
    except Exception: return None

NODE_RUNTIMES = ("auto", "containerd", "crio", "k3s")
def _node_script_body():
    import pathlib
    return (pathlib.Path(__file__).parent / "node_setup.sh").read_text()

@router.get("/v1/environments/{eid}/registry/node-setup")
def node_setup(eid: str, runtime: str = "auto", ctx: Ctx = Depends(ctx_dep)):
    """Script to run as root on EVERY node: makes the container runtime trust Aegis' internal CA for the registry. Node configuration cannot (and must not) be done with a namespace-limited credential."""
    env = _env(ctx, eid, "cluster:manage")
    if runtime not in NODE_RUNTIMES: raise HTTPException(422, "runtime: " + " | ".join(NODE_RUNTIMES))
    host = registry_host(ctx, env, _registry_cred(ctx, env)); pem = _ca_pem()
    ca = pem if pem and "BEGIN CERTIFICATE" in pem else None
    head = f"#!/bin/sh\n# Aegis — fa fidare a questo nodo la CA interna per il registry {host}. Eseguire come root su OGNI nodo del cluster.\nset -eu\nHOST='{host}'\nRUNTIME='{runtime}'\n"
    cafile = ("CA_PEM='" + ca.replace("'", "") + "'\n") if ca else "CA_PEM=\"$(cat \"${CA_FILE:?imposta CA_FILE=/percorso/ca.crt (scaricala da https://$HOST/ca.crt)}\")\"\n"
    body = _node_script_body()
    ctx.audit("env.node_setup_downloaded", "environment", env["id"], detail={"runtime": runtime}, scope=str(env["project_id"]))
    return {"runtime": runtime, "registry": host, "ca_embedded": bool(ca), "script": head + cafile + body.replace("RT=\"${RUNTIME:-auto}\"", "RT=\"${RUNTIME:-auto}\""), "note": "esegui lo script come root su ogni nodo (cluster con molti nodi: distribuiscilo con il tuo strumento di gestione)"}

# ---------------------------------------------------------------- everything from the browser: one-time administrative credential
def _admin_kube(b_kubeconfig, context, server):
    try: clean, meta = vault.normalize_kubeconfig(b_kubeconfig, context, server)
    except vault.VaultError as e: raise HTTPException(422, f"kubeconfig amministrativo non utilizzabile: {e}")
    return Kube(clean.encode(), timeout=20), meta

class AdminIn(BaseModel):
    admin_kubeconfig: str; context: str | None = None; server: str | None = None

@router.post("/v1/environments/{eid}/cluster/bootstrap")
def bootstrap_cluster(eid: str, b: AdminIn, ctx: Ctx = Depends(ctx_dep)):
    """Creates the least-privilege service account of THIS environment's namespace and stores its kubeconfig in the vault.
    The administrative kubeconfig is used once, in memory, for this request only: it is never stored, logged or audited in content."""
    env = _env(ctx, eid, "cluster:manage"); ns = env["namespace"]; steps = []
    admin, ameta = _admin_kube(b.admin_kubeconfig, b.context, b.server)
    ctx.audit("vault.bootstrap_used", "environment", env["id"], detail={"purpose": "bootstrap", "server": ameta["server"], "stored": False}, scope=str(env["project_id"]), durable=True)
    try:
        admin.run(["version", "-o", "json"]); steps.append({"step": "connessione con le credenziali amministrative", "ok": True, "detail": ameta["server"]})
        admin.run(["apply", "-f", "-"], stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": kube.deployer_manifests(ns)}))
        steps.append({"step": "account di servizio limitato al namespace", "ok": True, "detail": f"creato in «{ns}» (solo Deployment, Service, pod di prova)"})
        sec = None
        for _ in range(20):
            sec = admin.json(["get", "secret", "aegis-deployer-token", "-n", ns]).get("data", {})
            if sec.get("token") and sec.get("ca.crt"): break
            time.sleep(1)
        if not (sec and sec.get("token")): raise KubeError("il cluster non ha emesso il token dell'account di servizio")
        import base64, yaml
        token = base64.b64decode(sec["token"]).decode()
        kc = yaml.safe_dump({"apiVersion": "v1", "kind": "Config", "current-context": "aegis-deployer", "clusters": [{"name": "target", "cluster": {"server": b.server.strip() if b.server else ameta["server"], "certificate-authority-data": sec["ca.crt"]}}],
                             "users": [{"name": "aegis-deployer", "user": {"token": token}}], "contexts": [{"name": "aegis-deployer", "context": {"cluster": "target", "user": "aegis-deployer", "namespace": ns}}]})
        clean, meta = vault.normalize_kubeconfig(kc)
        ver = _store(ctx, env, "kubeconfig", clean, meta)
        steps.append({"step": "kubeconfig limitato salvato (cifrato) nel vault", "ok": True, "detail": f"versione {ver}; il kubeconfig amministrativo NON è stato salvato"})
    except (KubeError, vault.VaultError) as e:
        steps.append({"step": "errore", "ok": False, "detail": str(e)}); return {"ok": False, "steps": steps}
    return {"ok": True, "steps": steps}

class NodeApplyIn(AdminIn):
    runtime: str = "auto"

@router.post("/v1/environments/{eid}/registry/node-setup/apply")
def node_setup_apply(eid: str, b: NodeApplyIn, ctx: Ctx = Depends(ctx_dep)):
    """Configures the container runtime of EVERY node to trust the registry CA, using a temporary privileged DaemonSet created with a one-time administrative credential, then removes it."""
    env = _env(ctx, eid, "cluster:manage")
    if b.runtime not in NODE_RUNTIMES: raise HTTPException(422, "runtime: " + " | ".join(NODE_RUNTIMES))
    pem = _ca_pem()
    if not (pem and "BEGIN CERTIFICATE" in pem): raise HTTPException(409, "la CA interna non è recuperabile dal server (AEGIS_CA_URL): usa lo script per i nodi")
    host = registry_host(ctx, env, _registry_cred(ctx, env)); admin, ameta = _admin_kube(b.admin_kubeconfig, b.context, b.server); steps = []
    ctx.audit("vault.bootstrap_used", "environment", env["id"], detail={"purpose": "node-setup", "server": ameta["server"], "stored": False}, scope=str(env["project_id"]), durable=True)
    name = "aegis-node-registry-setup"
    try:
        try:
            nodes = [n["status"]["nodeInfo"] for n in admin.json(["get", "nodes"]).get("items", [])]
            steps.append({"step": "nodi del cluster", "ok": True, "detail": "; ".join(sorted({f"{n.get('containerRuntimeVersion', '?')} (kubelet {n.get('kubeletVersion', '?')})" for n in nodes})) + f" — {len(nodes)} nodo/i"})
        except (KubeError, KeyError): pass
        ds = kube.node_setup_daemonset(os.environ.get("AEGIS_NODE_SETUP_IMAGE", "docker.io/library/alpine:3.20"), host, pem, _node_script_body(), b.runtime)
        admin.run(["apply", "-f", "-"], stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": [ds]}))
        steps.append({"step": "configurazione temporanea dei nodi avviata", "ok": True, "detail": f"{b.runtime} → {host}"})
        t0 = time.time(); st = {}
        wait_s = int(os.environ.get("AEGIS_NODE_SETUP_WAIT_S", "50"))      # below the proxy's 60 s read timeout
        while time.time() - t0 < wait_s:
            st = admin.json(["get", "daemonset", name, "-n", "kube-system"]).get("status", {})
            if st.get("desiredNumberScheduled") and st.get("numberReady", 0) >= st["desiredNumberScheduled"]: break
            time.sleep(3)
        n = st.get("desiredNumberScheduled", 0)
        logs = admin.run(["logs", "-l", "app=aegis-node-registry-setup", "-n", "kube-system", "--tail=20", "--prefix=true"], ok=(0, 1)).stdout.strip()[-1800:]
        if n and st.get("numberReady", 0) >= n: steps.append({"step": "nodi configurati", "ok": True, "detail": f"{n} nodo/i configurati per {host}. Esito sui nodi: {logs or '—'}"})
        else:
            steps.append({"step": "nodi configurati", "ok": False, "detail": f"{st.get('numberReady', 0)}/{n} pronti entro {wait_s} s. Log: {logs.strip() or 'nessuno'}"})
    except KubeError as e: steps.append({"step": "errore", "ok": False, "detail": str(e)})
    finally:
        try: admin.run(["delete", "daemonset", name, "-n", "kube-system", "--ignore-not-found", "--wait=false"], ok=(0, 1)); steps.append({"step": "pulizia", "ok": True, "detail": "il pod temporaneo è stato rimosso"})
        except KubeError: steps.append({"step": "pulizia", "ok": False, "detail": f"rimuovi a mano il DaemonSet {name} in kube-system"})
    ok = all(s["ok"] for s in steps); ctx.audit("env.node_setup_applied", "environment", env["id"], outcome="ok" if ok else "failed", detail={"runtime": b.runtime, "registry": host}, scope=str(env["project_id"]), durable=True)
    return {"ok": ok, "steps": steps}

@router.post("/v1/environments/{eid}/credentials/registry/auto")
def registry_auto(eid: str, ctx: Ctx = Depends(ctx_dep)):
    """Creates (once) a dedicated machine identity for this environment, allowed ONLY to pull the project's images, issues it a fresh 90-day token
    (older tokens of that identity are revoked) and stores it as the registry credential. Independent of the caller's own permissions."""
    from .iam import mk_token, create_user, revoke_user_tokens
    env = _env(ctx, eid, "cluster:manage"); name = f"k8s-pull-{env['name']}-{str(env['id'])[:6]}"
    u = ctx.one("select * from users where tenant_id=%s and username=%s", (ctx.tenant_id, name))
    if not u:
        u, _ = create_user(ctx, name, kind="machine", mfa=False)
        ctx.x("insert into role_bindings(tenant_id,user_id,role,project_id) values (%s,%s,'puller',%s)", (ctx.tenant_id, u["id"], env["project_id"]))
    else: revoke_user_tokens(ctx, u["id"])
    tok = mk_token(ctx, u["id"], "machine", ttl=90 * 86400, scopes=["registry:pull", "project:read"], project_id=env["project_id"], meta={"name": f"k8s-pull-{env['name']}"})
    plain, meta = vault.normalize_registry(registry_host(ctx, env, None), name, tok)
    ver = _store(ctx, env, "registry", plain, meta)
    ctx.audit("token.create", "token", None, detail={"name": f"k8s-pull-{env['name']}", "scopes": ["registry:pull"], "identity": name}, scope=str(env["project_id"]), durable=True)
    return {"stored": True, "version": ver, "meta": meta, "note": "identità di servizio dedicata, solo scarico delle immagini del progetto; token valido 90 giorni, ripremi il pulsante per rinnovarlo"}

class EnvSettingsIn(BaseModel):
    rollout_timeout_s: int | None = None; drift_mode: str | None = None; agent_stale_after: int | None = None

@router.patch("/v1/environments/{eid}/settings")
def env_settings(eid: str, b: EnvSettingsIn, ctx: Ctx = Depends(ctx_dep)):
    """Operational settings of an environment that can change after creation (a real cluster needs a longer rollout timeout than a simulation)."""
    env = cd.env_by(ctx, eid, "cluster:manage") if ctx.can("cluster:manage") else cd.env_by(ctx, eid, "env:manage")
    new = {}
    if b.rollout_timeout_s is not None:
        if not 30 <= b.rollout_timeout_s <= 3600: raise HTTPException(422, "rollout_timeout_s: 30..3600 secondi")
        new["rollout_timeout_s"] = b.rollout_timeout_s
    if b.drift_mode is not None:
        if b.drift_mode not in ("observe", "manual", "auto"): raise HTTPException(422, "drift_mode: observe|manual|auto")
        new["drift_mode"] = b.drift_mode
    if b.agent_stale_after is not None:
        if not 30 <= b.agent_stale_after <= 86400: raise HTTPException(422, "agent_stale_after: 30..86400 secondi")
        new["agent_stale_after"] = b.agent_stale_after
    if not new: raise HTTPException(422, "nessuna impostazione indicata")
    for col, v in new.items(): ctx.x(f"update environments set {col}=%s where id=%s", (v, env["id"]))
    ctx.audit("env.settings", "environment", env["id"], detail={"from": {k_: env[k_] for k_ in new}, "to": new}, scope=str(env["project_id"]), durable=True)
    return {"updated": new}

# ---------------------------------------------------------------- simulated / agent environment → real cluster
class ConvertIn(BaseModel):
    namespace: str | None = None

@router.post("/v1/environments/{eid}/convert-to-kubernetes")
def convert_to_kubernetes(eid: str, b: ConvertIn, ctx: Ctx = Depends(ctx_dep)):
    """Turn an existing environment (simulated or agent-managed) into a real-cluster one, keeping its history, releases and desired state.
    Nothing is applied until a kubeconfig is uploaded; then the CURRENT desired revision is deployed to the cluster."""
    env = cd.env_by(ctx, eid, "cluster:manage")
    if env["driver"] == "kubernetes": raise HTTPException(409, "l'ambiente è già collegato a un cluster Kubernetes")
    if env["driver"] not in ("builtin-sim", "agent"): raise HTTPException(409, f"driver non convertibile: {env['driver']}")
    ns = b.namespace or env["namespace"]
    if not kube.DNS1123.match(ns or ""): raise HTTPException(422, "namespace non valido (minuscole, cifre, '-')")
    ctx.x("update environments set driver='kubernetes', namespace=%s where id=%s", (ns, env["id"]))
    ctx.x("delete from sim_targets where env_id=%s", (env["id"],))
    ctx.x("delete from agents where env_id=%s and name like 'builtin-%%'", (env["id"],))
    ctx.x("insert into kube_targets(env_id,tenant_id) values (%s,%s) on conflict (env_id) do update set last_revision=0, last_diff='[]', last_diff_at=null, last_error=null, error_count=0, next_try_at=null", (env["id"], ctx.tenant_id))
    ctx.audit("env.convert_to_kubernetes", "environment", env["id"], detail={"from": env["driver"], "namespace": ns}, scope=str(env["project_id"]), durable=True)
    return {"driver": "kubernetes", "namespace": ns, "desired_revision": env["desired_revision"],
            "next": ["carica il kubeconfig (scheda Kubernetes dell'ambiente)", "imposta la specifica dei workload (porta, repliche, servizio)", "la revisione desiderata corrente verrà applicata al cluster appena la credenziale è valida"]}

# ---------------------------------------------------------------- workload spec (signed with every promotion)
@router.put("/v1/environments/{eid}/workload")
def put_workload(eid: str, spec: dict, ctx: Ctx = Depends(ctx_dep)):
    env = cd.env_by(ctx, eid, "env:manage")
    try: clean = kube.validate_spec(spec)
    except KubeError as e: raise HTTPException(422, str(e))
    ctx.x("update environments set workload_spec=%s where id=%s", (J(clean), env["id"]))
    ctx.audit("env.workload_spec", "environment", env["id"], detail={"spec": clean}, scope=str(env["project_id"]), durable=True)
    return {"workload": clean, "note": "vale dalla PROSSIMA promozione: la specifica viene inclusa nello stato desiderato firmato"}

@router.get("/v1/environments/{eid}/workload")
def get_workload(eid: str, ctx: Ctx = Depends(ctx_dep)):
    env = cd.env_by(ctx, eid, "env:read"); return env["workload_spec"]

@router.get("/v1/environments/{eid}/target")
def target_state(eid: str, ctx: Ctx = Depends(ctx_dep)):
    env = _env(ctx, eid, "env:read")
    st = ctx.one("select * from kube_targets where env_id=%s", (env["id"],))
    if not st: return {"state": "mai contattato"}
    return {"last_ok": st["last_ok"].isoformat() if st["last_ok"] else None, "last_error": st["last_error"], "consecutive_errors": st["error_count"], "applied_revision": st["last_revision"], "drift": st["last_diff"],
            "next_retry": st["next_try_at"].isoformat() if st["next_try_at"] else None}

@router.get("/v1/ops/vault")
def vault_status(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage") if not ctx.can("secret:manage") else None
    rows = ctx.q("select kind, kek_version, count(*) n from vault_secrets where tenant_id=%s group by 1,2 order by 1,2", (ctx.tenant_id,))
    return {"master_versions_available": vault.master_versions(), "current": vault.current_version(), "secrets": [{"kind": r["kind"], "kek_version": r["kek_version"], "count": r["n"]} for r in rows]}

# ---------------------------------------------------------------- reconciliation
def _virtual_agent(ctx, env):
    nm = f"kube-{env['name']}-{str(env['id'])[:8]}"
    a = ctx.one("select id from agents where tenant_id=%s and name=%s", (ctx.tenant_id, nm))
    if a: ctx.x("update agents set last_contact=now(), alerted_at=null, version='kube-direct' where id=%s", (a["id"],))
    else: ctx.x("insert into agents(tenant_id,name,env_id,last_contact,version,interval_s) values (%s,%s,%s,now(),'kube-direct',10)", (ctx.tenant_id, nm, env["id"]))

def _fail(ctx, env, st, msg):
    n = st["error_count"] + 1; delay = min(5 * 2 ** (n - 1), 120)
    ctx.x("update kube_targets set error_count=%s, last_error=%s, next_try_at=now()+make_interval(secs => %s), updated_at=now() where env_id=%s", (n, msg, delay, env["id"]))
    if st["audited_error"] != msg:
        ctx.x("update kube_targets set audited_error=%s where env_id=%s", (msg, env["id"]))
        ctx.audit("kube.target_error", "environment", env["id"], outcome="error", detail={"error": msg, "attempt": n}, scope=str(env["project_id"]))
        ctx.emit("cd.target_error", env["id"], {"env": env["name"], "error": msg}, project_id=env["project_id"], severity="high")
    return "errore: " + msg

def _verify(ctx, env, ds):
    """Defence in depth: the control plane applies only what carries a valid platform signature for THIS environment."""
    k = ctx.one("select public_key from signing_keys where key_id=%s", (ds["key_id"],))
    m = ds["manifest"]
    if not k or not attest.verify_sig(k["public_key"], attest.canon(m).encode(), ds["signature"]): return "firma del desiderato non valida"
    if m["environment"]["id"] != str(env["id"]) or m["tenant_id"] != str(ctx.tenant_id) or m["revision"] != ds["revision"]: return "il desiderato non appartiene a questo ambiente"
    return None

def tick_env(ctx, env, now_=None):
    st = ctx.one("select * from kube_targets where env_id=%s", (env["id"],))
    if not st: st = ctx.one("insert into kube_targets(env_id,tenant_id) values (%s,%s) returning *", (env["id"], ctx.tenant_id))
    if st["next_try_at"] and st["next_try_at"] > now(): return "in attesa (backoff)"
    ds = ctx.one("select * from desired_states where env_id=%s and revision=%s", (env["id"], env["desired_revision"]))
    if not ds:                                                      # nothing authorised yet: nothing to do, nothing to ask the cluster
        _virtual_agent(ctx, env); cd.ingest_observation(ctx, env, cd.ObsIn(observed_revision=0, workloads=[], diff=[], version="kube-direct")); return "nessun desiderato"
    try:
        kc = _load(ctx, env, "kubeconfig", "reconcile")
        if not kc: return _fail(ctx, env, st, "nessun kubeconfig caricato per questo ambiente")
        cred = _registry_cred(ctx, env)
    except vault.VaultError as e: return _fail(ctx, env, st, f"vault: {e}")
    bad = _verify(ctx, env, ds)
    if bad:
        ctx.audit("kube.desired_rejected", "environment", env["id"], outcome="denied", detail={"reason": bad, "revision": ds["revision"]}, scope=str(env["project_id"]), durable=True)
        return _fail(ctx, env, st, bad)
    m = ds["manifest"]; tgt = KubeTarget(Kube(kc), registry=registry_host(ctx, env, cred), registry_cred=cred)
    last, diffs, applied = st["last_revision"], list(st["last_diff"] or []), False
    try:
        changed = last != env["desired_revision"]
        if not changed:
            age = (now() - st["last_diff_at"]).total_seconds() if st["last_diff_at"] else 1e9
            if age >= DRIFT_EVERY_S:
                diffs = tgt.drift(m); ctx.x("update kube_targets set last_diff=%s, last_diff_at=now() where env_id=%s", (J(diffs), env["id"]))
            if diffs and env["drift_mode"] == "auto":               # report the deviation FIRST (event + audit), then correct it
                cd.ingest_observation(ctx, env, cd.ObsIn(observed_revision=last, workloads=tgt.observe(m), diff=diffs, version="kube-direct"))
        if changed or (diffs and env["drift_mode"] == "auto"):
            ctx.audit("vault.use", "environment", env["id"], detail={"kind": "kubeconfig", "purpose": "apply", "revision": env["desired_revision"], "release": m["release"]["version"]}, scope=str(env["project_id"]), durable=True)
            tgt.apply(m); last, diffs, applied = env["desired_revision"], [], True
            if tgt.replaced: ctx.audit("kube.deployment_replaced", "environment", env["id"], outcome="warning", detail={"deployments": tgt.replaced, "why": "selettore non modificabile: il Deployment apparteneva a un'incarnazione precedente di Aegis"}, scope=str(env["project_id"]), durable=True)
            ctx.x("update kube_targets set last_revision=%s, last_diff='[]', last_diff_at=now() where env_id=%s", (last, env["id"]))
        ws = tgt.observe(m); svcs = tgt.services(m)
    except KubeError as e: return _fail(ctx, env, st, str(e))
    if st["last_error"] or st["error_count"]:
        ctx.x("update kube_targets set last_error=null, error_count=0, audited_error=null, next_try_at=null where env_id=%s", (env["id"],))
        ctx.audit("kube.target_recovered", "environment", env["id"], scope=str(env["project_id"]))
    ctx.x("update kube_targets set last_ok=now(), updated_at=now() where env_id=%s", (env["id"],))
    _virtual_agent(ctx, env)
    cd.ingest_observation(ctx, env, cd.ObsIn(observed_revision=last, workloads=ws, diff=diffs, version="kube-direct", services=svcs))
    return "applicato" if applied else "ok"

def tick(ctx):
    out = {}
    for e in ctx.q("select id from environments where tenant_id=%s and driver='kubernetes'", (ctx.tenant_id,)):
        env = ctx.one("select * from environments where id=%s for update", (e["id"],))
        out[env["name"]] = tick_env(ctx, env)
    return out

# ---------------------------------------------------------------- operator CLI: key custody
def rotate_kek():
    """New master key version, then re-wrap every data key of every tenant. Secrets are not decrypted, data keys do not change."""
    from .db import connect
    new = vault.new_master(); n = 0; failed = []
    with connect() as c:
        for r in c.execute("select * from vault_secrets where kek_version<>%s for update", (new,)).fetchall():
            try: w = vault.rewrap(str(r["tenant_id"]), str(r["env_id"]), r["kind"], r["version"], r, new)
            except vault.VaultError as e: failed.append({"env_id": str(r["env_id"]), "kind": r["kind"], "reason": str(e)}); continue      # a damaged row must not block the others
            c.execute("update vault_secrets set kek_version=%s, wrapped_dek=%s where id=%s", (w["kek_version"], w["wrapped_dek"], r["id"])); n += 1
        c.commit()
    from .storage import rewrap_all_tenants
    s3 = rewrap_all_tenants(new)
    return {"new_master_version": new, "rewrapped": n, "failed": failed, "s3": s3, "note": "conserva le chiavi master precedenti finché non sei certo che nessun backup le richieda"}

def vault_cli(cmd):
    from .db import connect
    if cmd == "rotate-kek": print(json.dumps(rotate_kek(), indent=2, ensure_ascii=False)); return
    with connect() as c: rows = c.execute("select kind, kek_version, count(*) n from vault_secrets group by 1,2 order by 1,2").fetchall()
    print(json.dumps({"master_versions": vault.master_versions(), "current": vault.current_version(), "secrets": [dict(r) for r in rows]}, indent=2, default=str))
