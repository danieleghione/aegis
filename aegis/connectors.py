"""Connector framework, delivery queues, inbound webhooks, adapters (INT-01..05, section 14)."""
import datetime as dt, hmac, hashlib, json, random, smtplib, socket, ssl, subprocess, sys, tempfile, time, urllib.parse, uuid, base64, os
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Header
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, now, event_envelope, system_ctx, project_of
from .db import J, connect
from .iam import jsonable
from .security import sha256, canon, hmac_sig, decrypt, redact
from . import attest

router = APIRouter(route_class=AegisRoute)
MAX_ATTEMPTS = 8
SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CATALOG = {
 "smtp": {"id": "smtp", "version": "1.0.0", "direction": "out", "operations": ["send"], "events": ["promotion.state_changed", "security.finding_in_production", "ci.run_failed", "agent.absent", "security.emergency_access"],
          "auth": ["plain-tls"], "permissions": ["egress:smtp"], "remote_versions": ["any SMTP/ESMTP"], "payload_schema": {"to": "list[str]", "subject": "str", "body": "str"}},
 "webhook-out": {"id": "webhook-out", "version": "1.0.0", "direction": "out", "operations": ["post"], "events": ["*"], "auth": ["hmac-sha256"], "permissions": ["egress:https"], "remote_versions": ["any"], "payload_schema": "event-envelope/1"},
 "chat": {"id": "chat", "version": "1.0.0", "direction": "out", "operations": ["post"], "events": ["*"], "auth": ["incoming-webhook"], "permissions": ["egress:https"], "remote_versions": ["Slack incoming webhooks", "Teams workflows"], "payload_schema": {"text": "str"}},
 "siem": {"id": "siem", "version": "1.0.0", "direction": "out", "operations": ["export-audit"], "events": ["audit"], "auth": ["bearer", "tls-client"], "permissions": ["egress:https", "egress:syslog-tls"], "remote_versions": ["any JSON/HTTPS or RFC5424 syslog-TLS"], "payload_schema": "audit-event/1"},
 "itsm": {"id": "itsm", "version": "1.0.0", "direction": "bidirectional", "operations": ["change.create", "change.link", "incident.create", "callback"], "events": ["promotion.state_changed"], "auth": ["basic", "bearer"], "permissions": ["egress:https", "ingress:webhook"],
          "remote_versions": ["ServiceNow (change_request, Tokyo+)", "BMC Helix ITSM 22.x"], "payload_schema": "itsm-change/1"},
 "cmdb": {"id": "cmdb", "version": "1.0.0", "direction": "bidirectional", "operations": ["import-service", "publish-release"], "events": ["deployment.succeeded"], "auth": ["bearer"], "permissions": ["egress:https", "ingress:webhook"], "remote_versions": ["generic REST CMDB"], "payload_schema": "cmdb-ci/1"},
 "vault": {"id": "vault", "version": "1.0.0", "direction": "out", "operations": ["read-secret", "sign"], "events": [], "auth": ["token"], "permissions": ["egress:https"], "remote_versions": ["HashiCorp Vault KV v2 API"], "payload_schema": "secret-ref/1"},
 "iam-oidc": {"id": "iam-oidc", "version": "1.0.0", "direction": "in", "operations": ["sso"], "events": [], "auth": ["oidc"], "permissions": ["ingress:login"], "remote_versions": ["OIDC 1.0"], "payload_schema": "id_token"},
 "iam-scim": {"id": "iam-scim", "version": "1.0.0", "direction": "in", "operations": ["user-provision"], "events": [], "auth": ["bearer"], "permissions": ["ingress:scim"], "remote_versions": ["SCIM 2.0"], "payload_schema": "scim/2.0"},
 "inbound-webhook": {"id": "inbound-webhook", "version": "1.0.0", "direction": "in", "operations": ["run.start", "itsm.decision", "cmdb.update"], "events": [], "auth": ["hmac-sha256"], "permissions": ["ingress:webhook"], "remote_versions": ["any"], "payload_schema": "event-envelope/1"},
}
OUTBOUND = {"smtp", "webhook-out", "chat", "itsm", "cmdb"}

class ConnError(Exception):
    def __init__(self, kind, msg, temporary=True): self.kind, self.temporary = kind, temporary; super().__init__(msg)

def secret_value(ctx, name):
    if not name: return None
    if name.startswith("vault://"): return vault_read(ctx, name)
    s = ctx.one("select ciphertext from secrets where tenant_id=%s and name=%s", (ctx.tenant_id, name))
    return decrypt(s["ciphertext"]).decode() if s else None

def egress_check(ctx, url, cfg):
    host = urllib.parse.urlparse(url).hostname or ""
    al = ctx.one("select value from tenant_settings where tenant_id=%s and key='egress_allowlist'", (ctx.tenant_id,))
    if al and al["value"] and host not in al["value"]: raise ConnError("forbidden", f"destinazione {host} non ammessa dalla allowlist", False)
    if urllib.parse.urlparse(url).scheme != "https" and not cfg.get("allow_insecure"): raise ConnError("forbidden", "solo HTTPS (allow_insecure riservato ai simulatori)", False)

def http_post(ctx, inst, url, body: dict, headers=None, auth=None, timeout=10):
    cfg = inst["config"]; egress_check(ctx, url, cfg)
    try:
        r = httpx.post(url, json=body, headers=headers or {}, auth=auth, timeout=timeout, verify=cfg.get("verify_tls", True))
    except httpx.ConnectError as e:
        m = str(e).lower()
        if "name or service" in m or "nodename" in m or "resolve" in m or "-2" in m or "-3" in m: raise ConnError("dns", str(e))
        if "certificate" in m or "ssl" in m: raise ConnError("tls", str(e), False)
        raise ConnError("connect", str(e))
    except httpx.TimeoutException as e: raise ConnError("timeout", str(e))
    except httpx.HTTPError as e: raise ConnError("connect", str(e))
    if r.status_code == 401: raise ConnError("auth", "autenticazione fallita", False)
    if r.status_code == 403: raise ConnError("forbidden", "operazione vietata dal sistema remoto", False)
    if r.status_code == 429 or r.status_code >= 500: raise ConnError("remote", f"HTTP {r.status_code}")
    if r.status_code >= 400: raise ConnError("remote", f"HTTP {r.status_code}", False)
    return r

def sign_headers(secret, body_bytes, event_id):
    t = str(int(time.time())); return {"X-Aegis-Timestamp": t, "X-Aegis-Event-Id": event_id, "X-Aegis-Signature": f"v1={hmac_sig(secret, t.encode() + b'.' + body_bytes)}", "Content-Type": "application/json"}

def _project_ok(inst, project_id): return not inst["project_id"] or (project_id and inst["project_id"] == project_id)

def render_mail(env):
    t, d = env["type"], env["data"]
    subj = {"promotion.state_changed": f"[Aegis] Promozione {d.get('state')}", "security.finding_in_production": f"[Aegis] Vulnerabilità {d.get('severity')} in esercizio: {d.get('identifier')}",
            "ci.run_failed": "[Aegis] Pipeline fallita", "agent.absent": f"[Aegis] Agente assente: {d.get('target')}"}.get(t, f"[Aegis] {t}")
    body = f"Evento: {t}\nOggetto: {env['aggregate_id']}\nQuando: {env['occurred_at']}\n"
    if d.get("pending"): body += "In attesa di: " + ", ".join(p["rule"] for p in d["pending"]) + "\n"
    body += f"Console: {os.environ.get('AEGIS_BASE_URL','http://localhost:8080')}/ui/#/events/{env['aggregate_id']}\n"
    return subj, body   # only ids/links: no secrets or attachments

def deliver_one(ctx, inst, env):
    cid, cfg = inst["connector_id"], inst["config"]
    if inst["package_version"]: return run_package(ctx, inst, "deliver", env)
    if cid == "smtp":
        subj, body = render_mail(env); rcpt = cfg.get("recipients", {}).get("default", [])
        if cfg.get("recipients", {}).get(env["type"]): rcpt = cfg["recipients"][env["type"]]
        if not rcpt: return "nessun destinatario"
        msg = f"From: {cfg.get('from','aegis@localhost')}\r\nTo: {', '.join(rcpt)}\r\nSubject: {subj}\r\n\r\n{body}"
        try:
            cls = smtplib.SMTP_SSL if cfg.get("tls") == "ssl" else smtplib.SMTP
            with cls(cfg["host"], cfg.get("port", 25), timeout=10) as s:
                if cfg.get("tls") == "starttls": s.starttls(context=ssl.create_default_context() if cfg.get("verify_tls", True) else ssl._create_unverified_context())
                pw = secret_value(ctx, inst["secret_refs"].get("password"))
                if cfg.get("username"): s.login(cfg["username"], pw or "")
                s.sendmail(cfg.get("from", "aegis@localhost"), rcpt, msg.encode())
        except smtplib.SMTPAuthenticationError as e: raise ConnError("auth", str(e), False)
        except smtplib.SMTPRecipientsRefused as e: raise ConnError("remote", str(e), temporary=all(400 <= c < 500 for c, _ in e.recipients.values()))
        except smtplib.SMTPResponseException as e: raise ConnError("remote", f"{e.smtp_code} {e.smtp_error!r}", temporary=400 <= e.smtp_code < 500)
        except socket.gaierror as e: raise ConnError("dns", str(e))
        except (ConnectionError, TimeoutError, OSError) as e: raise ConnError("connect", str(e))
        return "sent"
    if cid in ("webhook-out", "chat", "cmdb"):
        payload = env if cid == "webhook-out" else ({"text": f"{env['type']}: {json.dumps(env['data'])[:300]}"} if cid == "chat" else {"ci": cfg.get("ci_key"), "release": env["data"], "origin": str(inst["id"])})
        flds = cfg.get("fields")
        if flds and cid == "webhook-out": payload = {**{k: env[k] for k in env if k != "data"}, "data": {k: v for k, v in env["data"].items() if k in flds}}
        body = json.dumps(payload, default=str).encode(); h = sign_headers(secret_value(ctx, inst["secret_refs"].get("signing")) or "", body, env["event_id"])
        r = httpx_raw(ctx, inst, cfg["url"], body, h); return f"HTTP {r.status_code}"
    if cid == "itsm":
        if env["type"] != "promotion.state_changed" or env["data"].get("state") != "awaiting_approval": return "ignored"
        return itsm_create_change(ctx, inst, env)
    raise ConnError("config", f"connettore {cid} non consegna eventi", False)

def httpx_raw(ctx, inst, url, body: bytes, headers):
    cfg = inst["config"]; egress_check(ctx, url, cfg)
    try: r = httpx.post(url, content=body, headers=headers, timeout=10, verify=cfg.get("verify_tls", True))
    except httpx.ConnectError as e:
        m = str(e).lower()
        raise ConnError("dns" if any(x in m for x in ("name or service", "nodename", "resolve", "-2]", "-3]")) else "connect", str(e))
    except httpx.TimeoutException as e: raise ConnError("timeout", str(e))
    except httpx.HTTPError as e: raise ConnError("connect", str(e))
    if r.status_code == 401: raise ConnError("auth", "autenticazione fallita", False)
    if r.status_code == 403: raise ConnError("forbidden", "operazione vietata", False)
    if r.status_code == 429 or r.status_code >= 500: raise ConnError("remote", f"HTTP {r.status_code}")
    if r.status_code >= 400: raise ConnError("remote", f"HTTP {r.status_code}", False)
    return r

def itsm_create_change(ctx, inst, env):
    cfg = inst["config"]; pid = env["aggregate_id"]
    p = ctx.one("select * from promotions where id=%s", (pid,))
    if ctx.one("select 1 from itsm_links where tenant_id=%s and promotion_id=%s and instance_id=%s", (ctx.tenant_id, pid, inst["id"])): return "already linked"
    rel = ctx.one("select * from releases where id=%s", (p["release_id"],)); envr = ctx.one("select * from environments where id=%s", (p["env_id"],))
    body = {"promotion_id": str(pid), "short_description": f"Release {rel['version']} → {envr['name']}", "release_id": str(rel["id"]), "environment": envr["name"], "revision": p["base_revision"] + 1, "digests": [i["digest"] for i in ctx.q("select digest from release_items where release_id=%s", (rel["id"],))],
            "callback": {"url": f"{os.environ.get('AEGIS_BASE_URL','')}/v1/hooks/{inst['id']}", "origin": str(inst["id"])}, "system": cfg.get("flavor", "servicenow")}
    auth = (cfg.get("username", ""), secret_value(ctx, inst["secret_refs"].get("password")) or "") if cfg.get("username") else None
    r = http_post(ctx, inst, cfg["url"].rstrip("/") + "/changes", body, auth=auth)
    key = r.json().get("number") or r.json().get("id")
    ctx.x("insert into itsm_links(tenant_id,promotion_id,instance_id,system,external_key,snapshot,release_id,env_id,state) values (%s,%s,%s,%s,%s,%s,%s,%s,'created')", (ctx.tenant_id, pid, inst["id"], cfg.get("flavor", "servicenow"), key, J(body), rel["id"], envr["id"]))
    ctx.audit("itsm.change_created", "promotion", pid, detail={"external": key, "instance": str(inst["id"])}); return f"change {key}"

def vault_read(ctx, ref):
    # vault://<instance-name>/<path>#field
    u = urllib.parse.urlparse(ref); inst = ctx.one("select * from connector_instances where tenant_id=%s and connector_id='vault' and name=%s and active", (ctx.tenant_id, u.netloc))
    if not inst: raise ConnError("config", f"istanza vault {u.netloc} non trovata", False)
    cfg = inst["config"]; egress_check(ctx, cfg["url"], cfg)
    tok = secret_value(ctx, inst["secret_refs"].get("token"))
    r = httpx.get(f"{cfg['url'].rstrip('/')}/v1/{cfg.get('mount','secret')}/data{u.path}", headers={"X-Vault-Token": tok or ""}, timeout=10, verify=cfg.get("verify_tls", True))
    if r.status_code in (401, 403): raise ConnError("auth", "vault ha rifiutato il token", False)
    return r.json()["data"]["data"][u.fragment or "value"]

# ---------------------------------------------------------------- dispatcher + delivery
def matches(inst, ev):
    f = inst["filters"] or {}
    if not _project_ok(inst, ev["project_id"]): return False
    if f.get("min_severity") and SEV.get(ev["severity"], 0) < SEV[f["min_severity"]]: return False
    if f.get("types") and not any(ev["type"] == t or (t.endswith("*") and ev["type"].startswith(t[:-1])) for t in f["types"]): return False
    return True

def dispatch(ctx, limit=500):
    """Outbox → per-destination delivery queues. Idempotent per (event, instance)."""
    n = 0
    insts = ctx.q("select * from connector_instances where tenant_id=%s and active and (connector_id = any(%s) or package_version is not null)", (ctx.tenant_id, list(OUTBOUND)))
    for ev in ctx.q("select * from outbox where tenant_id=%s and dispatched_at is null order by id limit %s for update skip locked", (ctx.tenant_id, limit)):
        for inst in insts:
            if matches(inst, ev) and not ctx.one("select 1 from deliveries where instance_id=%s and event_id=%s", (inst["id"], ev["event_id"])):
                ctx.x("insert into deliveries(tenant_id,instance_id,event_id,type,payload) values (%s,%s,%s,%s,%s)", (ctx.tenant_id, inst["id"], ev["event_id"], ev["type"], J(event_envelope(ev)))); n += 1
        ctx.x("update outbox set dispatched_at=now() where id=%s", (ev["id"],))
        # inbox for console (PRD-03): notifications consultable without SMTP
        if ev["type"] in ("promotion.state_changed", "security.finding_in_production", "ci.run_failed", "agent.absent", "iac.apply_uncertain", "deployment.failed"):
            ctx.x("insert into notifications_inbox(tenant_id,user_id,subject,body,link) values (%s,null,%s,%s,%s)", (ctx.tenant_id, ev["type"], json.dumps(ev["payload"], default=str)[:500], f"#/events/{ev['aggregate_id']}"))
    return n

def backoff(attempts, base=2, cap=900): return min(cap, base * 2 ** attempts) * (0.5 + random.random() / 2)

DELIVERY_BUDGET_S = 20       # a slow or dead endpoint must not hold the worker loop (rollout checks, cluster reconciliation) for minutes: what is left waits for the next tick

def deliver_pending(ctx, limit=100, now_override=None, budget_s=None):
    done = failed = dead = 0; t0 = time.monotonic(); budget_s = DELIVERY_BUDGET_S if budget_s is None else budget_s
    broken = set()       # instances that failed with a transient error during THIS pass: their remaining backlog waits for the next pass, so one dead endpoint cannot starve the others
    for d in ctx.q("select d.* from deliveries d where d.tenant_id=%s and d.status in ('pending','retry') and d.next_at<=now() order by d.created_at limit %s for update skip locked", (ctx.tenant_id, limit)):
        if time.monotonic() - t0 > budget_s: break
        if d["instance_id"] in broken: continue
        inst = ctx.one("select * from connector_instances where id=%s", (d["instance_id"],))
        if not inst["active"]: continue
        recent = ctx.one("select count(*) c from deliveries where instance_id=%s and delivered_at>now()-interval '1 minute'", (inst["id"],))["c"]
        if recent >= inst["rate_limit"]: ctx.x("update deliveries set next_at=now()+interval '5 seconds' where id=%s", (d["id"],)); continue
        try:
            res = deliver_one(ctx, inst, d["payload"])
            ctx.x("update deliveries set status='delivered', delivered_at=now(), attempts=attempts+1, last_error=null where id=%s", (d["id"],))
            ctx.x("update connector_instances set last_success=now(), last_error=null where id=%s", (inst["id"],)); done += 1
        except ConnError as e:
            att = d["attempts"] + 1; msg = redact(str(e))[:300]
            if e.temporary: broken.add(d["instance_id"])
            if not e.temporary or att >= MAX_ATTEMPTS:
                ctx.x("update deliveries set status='dead', attempts=%s, last_error=%s, last_error_kind=%s where id=%s", (att, msg, e.kind, d["id"])); dead += 1
                ctx.audit("delivery.dead", "delivery", d["id"], outcome="failed", detail={"kind": e.kind, "error": msg, "instance": inst["name"]}, scope=str(inst["project_id"]) if inst["project_id"] else None)
            else:
                ctx.x("update deliveries set status='retry', attempts=%s, last_error=%s, last_error_kind=%s, next_at=now()+make_interval(secs=>%s) where id=%s", (att, msg, e.kind, backoff(att), d["id"])); failed += 1
            ctx.x("update connector_instances set last_error=%s where id=%s", (f"{e.kind}: {msg}", inst["id"]))
    return {"delivered": done, "retried": failed, "dead": dead}

def run_workers(ctx):
    return {"dispatched": dispatch(ctx), **deliver_pending(ctx), "siem": siem_export(ctx)}

# ---------------------------------------------------------------- SIEM
def siem_export(ctx):
    n = 0
    for inst in ctx.q("select * from connector_instances where tenant_id=%s and connector_id='siem' and active", (ctx.tenant_id,)):
        cfg = inst["config"]; last = ctx.one("select coalesce(max(audit_id),0) m from export_log where instance_id=%s", (inst["id"],))["m"]
        rows = ctx.q("select * from audit_events where tenant_id=%s and id>%s order by id limit 500", (ctx.tenant_id, last))
        if not rows: continue
        evs = [{"id": r["id"], "ts": r["ts"].isoformat(), "subject": r["actor"], "action": r["action"], "outcome": r["outcome"], "scope": r["scope"], "object": f"{r['object_type']}:{r['object_id']}", "correlation_id": r["correlation_id"], "hash": r["hash"]} for r in rows]
        try:
            if cfg.get("mode") == "syslog":
                s = socket.create_connection((cfg["host"], cfg["port"]), timeout=10); s = ssl.create_default_context().wrap_socket(s, server_hostname=cfg["host"]) if not cfg.get("allow_insecure") else s
                for e in evs: m = f"<110>1 {e['ts']} aegis - - - - {json.dumps(e)}"; s.sendall(f"{len(m)} {m}".encode())
                s.close()
            else:
                tok = secret_value(ctx, inst["secret_refs"].get("token")); http_post(ctx, inst, cfg["url"], {"events": evs}, headers={"Authorization": f"Bearer {tok}"} if tok else {})
            for r in rows: ctx.x("insert into export_log(tenant_id,instance_id,audit_id) values (%s,%s,%s) on conflict do nothing", (ctx.tenant_id, inst["id"], r["id"]))
            ctx.x("update connector_instances set last_success=now(), last_error=null where id=%s", (inst["id"],)); n += len(rows)
        except (ConnError, OSError) as e:
            ctx.x("update connector_instances set last_error=%s where id=%s", (str(e)[:200], inst["id"]))
    return n

# ---------------------------------------------------------------- extension packages (INT-05)
PUBLISHER_KEY = "connector-publisher"
def run_package(ctx, inst, op, payload):
    pkg = ctx.one("select * from connector_packages where tenant_id=%s and connector_id=%s and version=%s and status='active'", (ctx.tenant_id, inst["connector_id"], inst["package_version"]))
    if not pkg: raise ConnError("config", "pacchetto non installato", False)
    if str(pkg["manifest"].get("schema_version")) != "1":
        ctx.x("update connector_instances set health=%s where id=%s", (J({"state": "incompatible", "version": pkg["version"], "cause": f"schema_version {pkg['manifest'].get('schema_version')} non supportato"}), inst["id"]))
        raise ConnError("incompatible", f"schema non compatibile ({pkg['manifest'].get('schema_version')})", False)
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "adapter.py"); open(f, "w").write(pkg["code"])
        try:
            r = subprocess.run([sys.executable, "-I", f], input=json.dumps({"operation": op, "config": inst["config"], "event": payload}), capture_output=True, text=True, timeout=10, env={"PATH": "/usr/bin"}, cwd=d)
        except subprocess.TimeoutExpired: raise ConnError("timeout", "adattatore oltre il timeout")
    if r.returncode != 0:
        ctx.x("update connector_instances set health=%s where id=%s", (J({"state": "crashed", "version": pkg["version"], "cause": r.stderr[-300:]}), inst["id"]))
        raise ConnError("crash", f"adattatore {pkg['connector_id']}@{pkg['version']} terminato con codice {r.returncode}: {r.stderr[-200:]}")
    ctx.x("update connector_instances set health=%s where id=%s", (J({"state": "ok", "version": pkg["version"]}), inst["id"]))
    return r.stdout.strip()[:200] or "ok"

class PkgIn(BaseModel):
    manifest: dict; code: str; signature: str; key_id: str

@router.post("/v1/connectors/packages", status_code=201)
def install_package(b: PkgIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("connector:manage")
    k = ctx.one("select * from signing_keys where key_id=%s and tenant_id=%s and purpose='connector' and status='active'", (b.key_id, ctx.tenant_id))
    if not k or not attest.verify_sig(k["public_key"], canon({"manifest": b.manifest, "code_hash": sha256(b.code)}).encode(), b.signature):
        ctx.audit("connector.package_rejected", "package", b.manifest.get("id"), outcome="denied", detail={"reason": "firma non valida o editore non fidato"}, durable=True); raise HTTPException(403, "pacchetto non firmato da un editore attendibile")
    for req in ("id", "version", "direction", "operations", "schema_version", "permissions"):
        if req not in b.manifest: raise HTTPException(422, f"manifest: campo '{req}' mancante")
    ctx.x("insert into connector_packages(tenant_id,connector_id,version,manifest,signature,key_id,code) values (%s,%s,%s,%s,%s,%s,%s) on conflict (tenant_id,connector_id,version) do update set code=excluded.code, manifest=excluded.manifest, status='active'",
          (ctx.tenant_id, b.manifest["id"], b.manifest["version"], J(b.manifest), b.signature, b.key_id, b.code))
    ctx.audit("connector.package_install", "package", b.manifest["id"], detail={"version": b.manifest["version"]}); return {"id": b.manifest["id"], "version": b.manifest["version"]}

class UpgIn(BaseModel):
    version: str
@router.post("/v1/connectors/instances/{iid}/package-version")
def set_pkg_version(iid: str, b: UpgIn, ctx: Ctx = Depends(ctx_dep)):
    """Upgrade or roll back a single instance to a given (installed, compatible) version."""
    ctx.require("connector:manage"); inst = inst_by(ctx, iid)
    pk = ctx.one("select * from connector_packages where tenant_id=%s and connector_id=%s and version=%s", (ctx.tenant_id, inst["connector_id"], b.version))
    if not pk: ctx.not_found("versione del pacchetto")
    ctx.x("update connector_instances set package_version=%s, health='{}' where id=%s", (b.version, iid)); ctx.audit("connector.package_switch", "connector", iid, detail={"from": inst["package_version"], "to": b.version}); return {"ok": True}

# ---------------------------------------------------------------- API
@router.get("/v1/connectors/catalog")
def catalog(ctx: Ctx = Depends(ctx_dep)):
    pk = [{**p["manifest"], "package": True} for p in ctx.q("select manifest from connector_packages where tenant_id=%s and status='active'", (ctx.tenant_id,))]
    return list(CATALOG.values()) + pk

class InstIn(BaseModel):
    connector_id: str; name: str; config: dict = {}; secret_refs: dict = {}; project_id: str | None = None; binding: str = "informative"; filters: dict = {}; rate_limit: int = 60; package_version: str | None = None

def inst_by(ctx, iid):
    try: i = ctx.one("select * from connector_instances where id=%s and tenant_id=%s", (iid, ctx.tenant_id))
    except Exception: i = None
    if not i: ctx.not_found("istanza")
    return i

def pub(i):
    d = jsonable(i); d.pop("secret_refs", None); d["secret_refs"] = {k: "***" for k in (i["secret_refs"] or {})}; return d

@router.post("/v1/connectors/instances", status_code=201)
def create_instance(b: InstIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("connector:manage")
    if b.connector_id not in CATALOG and not b.package_version: raise HTTPException(422, "connettore sconosciuto")
    if b.binding not in ("informative", "binding"): raise HTTPException(422, "binding: informative|binding")
    if b.project_id: project_of(ctx, b.project_id)
    ident = None
    if b.connector_id in ("inbound-webhook", "itsm", "cmdb"):
        from .iam import create_user
        u, _ = create_user(ctx, f"int-{b.name}", kind="machine", mfa=False); ident = u["id"]
        ctx.x("insert into role_bindings(tenant_id,user_id,role,project_id) values (%s,%s,'integration',%s)", (ctx.tenant_id, ident, b.project_id))
    i = ctx.one("insert into connector_instances(tenant_id,project_id,connector_id,name,config,secret_refs,binding,filters,rate_limit,package_version,identity_user) values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *",
                (ctx.tenant_id, b.project_id, b.connector_id, b.name, J(b.config), J(b.secret_refs), b.binding, J(b.filters), b.rate_limit, b.package_version, ident))
    ctx.audit("connector.create", "connector", i["id"], detail={"connector": b.connector_id, "name": b.name, "binding": b.binding}); return pub(i)

@router.get("/v1/connectors/instances")
def list_instances(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("connector:manage")
    out = []
    for i in ctx.q("select * from connector_instances where tenant_id=%s order by name", (ctx.tenant_id,)):
        q = ctx.one("select count(*) filter (where status in ('pending','retry')) as backlog, count(*) filter (where status='dead') as dead from deliveries where instance_id=%s", (i["id"],))
        out.append({**pub(i), "backlog": q["backlog"], "dead_letters": q["dead"]})
    return out

@router.post("/v1/connectors/instances/{iid}/{action}")
def instance_action(iid: str, action: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("connector:manage"); inst = inst_by(ctx, iid)
    if action in ("activate", "suspend"):
        ctx.x("update connector_instances set active=%s where id=%s", (action == "activate", iid)); ctx.audit(f"connector.{action}", "connector", iid); return {"active": action == "activate"}
    if action == "test":
        return test_instance(ctx, inst)
    raise HTTPException(404, "azione sconosciuta")

def test_instance(ctx, inst):
    """Connectivity & permission probe; distinguishes DNS / auth / forbidden / connect errors. Uses ONLY this instance."""
    env = {"event_id": str(uuid.uuid4()), "tenant_id": str(ctx.tenant_id), "type": "connector.test", "occurred_at": now().isoformat(), "aggregate_id": str(inst["id"]), "sequence": 0, "correlation_id": ctx.correlation_id, "schema_version": "1", "data": {"test": True}}
    try:
        if inst["connector_id"] == "smtp": res = deliver_one(ctx, inst, {**env, "type": "promotion.state_changed", "data": {"state": "test", "pending": []}})
        elif inst["connector_id"] in ("itsm", "siem", "vault"):
            cfg = inst["config"]; r = httpx_raw(ctx, inst, cfg["url"].rstrip("/") + "/ping", b"{}", {"Content-Type": "application/json"}); res = f"HTTP {r.status_code}"
        else: res = deliver_one(ctx, inst, env)
        ctx.audit("connector.test", "connector", inst["id"], detail={"ok": True}); return {"ok": True, "result": res}
    except ConnError as e:
        ctx.audit("connector.test", "connector", inst["id"], outcome="failed", detail={"kind": e.kind, "error": redact(str(e))[:200]}, durable=True)
        return {"ok": False, "error_kind": e.kind, "error": redact(str(e))[:300]}

@router.put("/v1/connectors/egress-allowlist")
def egress(hosts: list[str], ctx: Ctx = Depends(ctx_dep)):
    ctx.require("connector:manage"); ctx.x("insert into tenant_settings values (%s,'egress_allowlist',%s) on conflict (tenant_id,key) do update set value=excluded.value", (ctx.tenant_id, J(hosts))); ctx.audit("connector.egress_allowlist", "tenant", ctx.tenant_id, detail={"hosts": hosts}); return {"hosts": hosts}

@router.get("/v1/connectors/instances/{iid}/deliveries")
def deliveries(iid: str, status: str | None = None, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("connector:manage"); inst_by(ctx, iid)
    return jsonable(ctx.q("select id,type,status,attempts,next_at,last_error,last_error_kind,created_at,delivered_at from deliveries where instance_id=%s and (%s::text is null or status=%s) order by created_at desc limit 200", (iid, status, status)))

@router.post("/v1/deliveries/{did}/replay")
def replay(did: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("connector:manage")
    d = ctx.one("select * from deliveries where id=%s and tenant_id=%s", (did, ctx.tenant_id))
    if not d: ctx.not_found("consegna")
    ctx.x("update deliveries set status='pending', attempts=0, next_at=now(), last_error=null where id=%s", (did,)); ctx.audit("delivery.replay", "delivery", did); return {"ok": True}

@router.post("/v1/ops/workers/run")
def run_workers_api(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("ops:manage") if not ctx.can("connector:manage") else None
    from . import cd
    return {**run_workers(ctx), "sweep": cd.sweep(ctx)}

# ---------------------------------------------------------------- inbound webhooks (INT-02)
@router.post("/v1/hooks/{iid}")
async def inbound(iid: str, request: Request):
    raw = await request.body(); conn = connect(); ctx = None
    try:
        row = conn.execute("select * from connector_instances where id=%s and active", (iid,)).fetchone() if len(iid) == 36 else None
        if not row: raise HTTPException(404, "istanza sconosciuta")
        from .core import Ctx as C, finalize
        user = conn.execute("select * from users where id=%s", (row["identity_user"],)).fetchone() if row["identity_user"] else None
        ctx = C(conn, row["tenant_id"], user, request=request); request.state.ctx = ctx
        secret = secret_value(ctx, row["secret_refs"].get("signing")) or ""
        ts, sig, eid = request.headers.get("x-aegis-timestamp", "0"), request.headers.get("x-aegis-signature", ""), request.headers.get("x-aegis-event-id", "")
        def reject(why):
            ctx.audit("webhook.rejected", "connector", iid, outcome="denied", detail={"reason": why, "event_id": eid}, durable=True); request.state.commit_on_error = False
            raise HTTPException(401, f"webhook respinto: {why}")
        if not hmac.compare_digest(sig, "v1=" + hmac_sig(secret, ts.encode() + b"." + raw)): reject("firma non valida")
        if abs(time.time() - int(ts or 0)) > 300: reject("timestamp scaduto")
        if not eid: reject("event id mancante")
        if conn.execute("select 1 from inbound_events where tenant_id=%s and source=%s and event_id=%s", (ctx.tenant_id, iid, eid)).fetchone():
            ctx.audit("webhook.duplicate", "connector", iid, outcome="ignored", detail={"event_id": eid}); result = {"duplicate": True}
        else:
            conn.execute("insert into inbound_events(tenant_id,source,event_id) values (%s,%s,%s)", (ctx.tenant_id, iid, eid))
            body = json.loads(raw); result = handle_inbound(ctx, row, body, eid)
        finalize(ctx, True); request.state.ctx = None
        return result
    except HTTPException:
        if ctx: finalize(ctx, False)
        else: conn.close()
        request.state.ctx = None; raise
    except Exception:
        if ctx: finalize(ctx, False)
        else: conn.close()
        request.state.ctx = None; raise

def handle_inbound(ctx, inst, body, eid):
    t = body.get("type")
    if body.get("origin") == str(inst["id"]) and t not in ("itsm.decision",):  # loop prevention
        ctx.audit("webhook.loop_ignored", "connector", inst["id"], outcome="ignored"); return {"ignored": "origin"}
    if t == "run.start":
        if not ctx.can("run:create", inst["project_id"]): raise HTTPException(403, "identità macchina senza scope run:create")
        from . import ci
        r = ctx.one("select * from repos where id=%s and tenant_id=%s", (body["repo_id"], ctx.tenant_id))
        if not r: raise HTTPException(404, "repository")
        run = ci.create_run(ctx, r, body["commit"], trigger="webhook", event_key=f"hook:{inst['id']}:{eid}")
        return {"run_id": str(run["id"]), "status": run["status"]}
    if t == "itsm.decision":
        l = ctx.one("select * from itsm_links where tenant_id=%s and external_key=%s and instance_id=%s", (ctx.tenant_id, body["change"], inst["id"]))
        if not l: raise HTTPException(404, "change sconosciuto per questa istanza")   # callback from another instance cannot touch it
        pr = ctx.one("select * from promotions where id=%s", (l["promotion_id"],))
        # approving the external change authorizes ONLY the registered revision+environment
        if body.get("environment") and body["environment"] != ctx.one("select name from environments where id=%s", (pr["env_id"],))["name"]: raise HTTPException(409, "ambiente diverso da quello registrato nel change")
        if body.get("release_id") and body["release_id"] != str(pr["release_id"]): raise HTTPException(409, "release diversa da quella registrata nel change")
        if l["decision"]: return {"duplicate": True, "decision": l["decision"]}
        dec = "approved" if body.get("decision") == "approved" else "rejected"
        ctx.x("update itsm_links set decision=%s, state='decided', decided_at=now() where id=%s", (dec, l["id"]))
        ctx.audit("itsm.decision", "promotion", pr["id"], detail={"change": body["change"], "decision": dec, "instance": str(inst["id"])})
        from . import cd
        cd.advance(ctx, pr["id"]); return {"decision": dec}
    if t == "cmdb.update":
        pid = body["project_id"]; p = ctx.one("select * from projects where id=%s and tenant_id=%s", (pid, ctx.tenant_id))
        if not p: raise HTTPException(404, "progetto")
        auth = (inst["config"].get("authority") or {})
        link = ctx.one("select * from cmdb_links where tenant_id=%s and ci_key=%s", (ctx.tenant_id, body["ci_key"]))
        for k, v in (body.get("fields") or {}).items():
            if auth.get(k, "external") != "external": continue   # field governed by Aegis: concurrent change ignored
            if k == "owner": ctx.x("update projects set owner=%s where id=%s", (v, pid))
            if k == "criticality": ctx.x("update projects set criticality=%s where id=%s", (v, pid))
        if link: ctx.x("update cmdb_links set fields=fields||%s where id=%s", (J(body.get("fields") or {}), link["id"]))
        else: ctx.x("insert into cmdb_links(tenant_id,project_id,ci_key,origin_instance,fields) values (%s,%s,%s,%s,%s)", (ctx.tenant_id, pid, body["ci_key"], inst["id"], J(body.get("fields") or {})))
        ctx.audit("cmdb.update", "project", pid, detail={"ci": body["ci_key"], "fields": list((body.get("fields") or {}))}); return {"ok": True}
    raise HTTPException(422, f"tipo di evento sconosciuto: {t}")
