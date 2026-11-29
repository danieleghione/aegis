"""Request context, RBAC, audit chain, outbox events, idempotency."""
import contextlib, datetime as dt, json, uuid, base64
from fastapi import HTTPException, Request, Header
from fastapi.routing import APIRoute
from .db import connect, J
from .security import sha256, canon

ROLE_PERMS = {
    "developer": {"project:read", "repo:read", "repo:write", "mr:create", "run:create", "run:read", "registry:pull", "registry:push", "finding:read",
                  "release:read", "env:read", "change:write", "infra:plan", "config:read", "infra:read", "quality:read"},
    "reviewer": {"project:read", "repo:read", "mr:approve", "run:read", "finding:read", "release:read", "env:read", "registry:pull", "quality:read"},
    "release_manager": {"project:read", "repo:read", "run:read", "release:create", "release:read", "promote:request", "promote:approve", "env:read",
                        "finding:read", "registry:pull", "infra:read", "infra:approve", "quality:read", "change:write"},
    "security": {"project:read", "policy:manage", "waiver:manage", "finding:triage", "finding:read", "feed:manage", "release:read", "run:read", "env:read", "scan:run", "quality:read", "sectool:manage", "secops:read", "scan:upload"},
    "operations": {"project:read", "env:manage", "env:read", "rollback", "infra:plan", "infra:apply", "infra:read", "infra:destroy", "config:run", "config:read",
                   "agent:manage", "release:read", "run:read", "promote:request", "emergency:request", "incident:manage", "cluster:manage"},
    "auditor": {"project:read", "audit:read", "evidence:read", "release:read", "run:read", "finding:read", "env:read", "compliance:read", "infra:read", "config:read", "quality:read", "secops:read"},
    "admin": {"admin:*", "project:read", "project:create", "user:manage", "connector:manage", "repo:create", "env:create", "compliance:manage", "ops:manage",
              "retention:manage", "agent:manage", "token:manage", "secret:manage", "env:read", "cluster:manage", "storage:manage", "secops:read"},
    "signer": {"sign:request", "key:manage"},
    "puller": {"registry:pull", "project:read"},                      # machine identity of a cluster: can only download the images of its project
    "runner-untrusted": {"runner:untrusted"},
    "runner-trusted": {"runner:trusted"},
    "runner-infra": {"runner:infra"},
    "agent": {"agent:sync"},
    "job-untrusted": {"repo:read", "registry:pull", "run:job", "quality:upload", "scan:upload"},
    "job-trusted": {"repo:read", "registry:pull", "registry:push", "run:job", "run:publish", "quality:upload", "secret:build", "scan:upload"},
    "integration": {"run:create", "run:read", "release:read", "env:read", "evidence:read"},
}

def perm_match(have: set, perm: str) -> bool:
    if perm in have or "*" in have: return True
    ns = perm.split(":")[0]
    return f"{ns}:*" in have

class Ctx:
    def __init__(self, conn, tenant_id=None, user=None, token=None, request=None):
        self.conn, self.tenant_id, self.user, self.token, self.request = conn, tenant_id, user, token, request
        self.pending_audit, self.pending_emit, self.durable = [], [], []
        self.correlation_id = (request.headers.get("x-correlation-id") if request else None) or str(uuid.uuid4())
        self._bindings = None
        self.emergency = False

    # --- db helpers
    def q(self, sql, params=()): return self.conn.execute(sql, params).fetchall()
    def one(self, sql, params=()): return self.conn.execute(sql, params).fetchone()
    def x(self, sql, params=()): self.conn.execute(sql, params)

    # --- identity
    @property
    def uid(self): return self.user["id"] if self.user else None
    @property
    def actor(self):
        if not self.user: return "system"
        return f"{self.user['kind']}:{self.user['username']}"

    def bindings(self):
        if self._bindings is None:
            self._bindings = self.q("""select role, project_id from role_bindings where tenant_id=%s and (user_id=%s or group_id in
                (select group_id from group_members where user_id=%s))""", (self.tenant_id, self.uid, self.uid)) if self.user else []
        return self._bindings

    def roles(self, project_id=None):
        return {b["role"] for b in self.bindings() if b["project_id"] is None or (project_id and str(b["project_id"]) == str(project_id))}

    def can(self, perm, project_id=None):
        if not self.user: return perm.startswith("system:") or perm == "*"
        tok = self.token or {}
        if tok.get("project_id") and project_id and str(tok["project_id"]) != str(project_id): return False
        if tok.get("project_id") and not project_id and not perm.endswith(":read"): return False
        have = set()
        for r in self.roles(project_id): have |= ROLE_PERMS.get(r, set())
        if self.emergency: have |= {"promote:approve", "promote:request", "rollback"}
        if tok.get("scopes"):
            sc = set(tok["scopes"])
            if not perm_match(sc, perm): return False
        return perm_match(have, perm)

    def require(self, perm, project_id=None):
        if not self.can(perm, project_id):
            self.audit("authz.denied", "permission", perm, outcome="denied", detail={"project": str(project_id) if project_id else None}, durable=True)
            raise HTTPException(403, f"permesso mancante: {perm}")

    def not_found(self, what="oggetto"):
        raise HTTPException(404, f"{what} non trovato")

    # --- audit / events
    def audit(self, action, object_type=None, object_id=None, outcome="ok", detail=None, scope=None, durable=False, actor=None):
        rec = dict(actor=actor or self.actor, action=action, object_type=object_type, object_id=str(object_id) if object_id else None, scope=scope,
                   outcome=outcome, detail=detail or {}, correlation_id=self.correlation_id)
        (self.durable if durable else self.pending_audit).append(("audit", rec))

    def emit(self, type, aggregate_id, payload=None, project_id=None, severity="info", durable=False):
        rec = dict(type=type, aggregate_id=str(aggregate_id), payload=payload or {}, project_id=project_id, severity=severity)
        (self.durable if durable else self.pending_emit).append(("emit", rec))

    def flush(self, items):
        for kind, rec in items:
            if kind == "audit": write_audit(self.conn, self.tenant_id, rec)
            else: write_event(self.conn, self.tenant_id, self.correlation_id, rec)

    # --- idempotency
    def idem(self, key, endpoint, body):
        """Returns cached (status, response) or None. Raises 409 on key reuse with different input."""
        h = sha256(canon(body))
        r = self.one("select * from idempotency where tenant_id=%s and key=%s and endpoint=%s", (self.tenant_id, key, endpoint))
        if r:
            if r["request_hash"] != h: raise HTTPException(409, "Idempotency-Key riutilizzata con input diversi")
            return r["status_code"], r["response"]
        return None
    def idem_store(self, key, endpoint, body, status, response):
        self.x("insert into idempotency values (%s,%s,%s,%s,%s,%s) on conflict do nothing", (self.tenant_id, key, endpoint, sha256(canon(body)), J(response), status))

def write_audit(conn, tenant_id, rec):
    conn.execute("select pg_advisory_xact_lock(hashtext(%s))", (str(tenant_id),))
    prev = conn.execute("select hash from audit_events where tenant_id=%s order by id desc limit 1", (tenant_id,)).fetchone()
    prev_hash = prev["hash"] if prev else "0" * 64
    ts = dt.datetime.now(dt.timezone.utc)
    body = dict(tenant_id=str(tenant_id), ts=ts.isoformat(), **rec)
    h = sha256(prev_hash + canon(body))
    conn.execute("""insert into audit_events(tenant_id,ts,actor,action,object_type,object_id,scope,outcome,detail,correlation_id,prev_hash,hash)
        values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""", (tenant_id, ts, rec["actor"], rec["action"], rec["object_type"], rec["object_id"], rec["scope"], rec["outcome"],
                                                        J(rec["detail"]), rec["correlation_id"], prev_hash, h))

def audit_hash_input(row, prev_hash):
    body = dict(tenant_id=str(row["tenant_id"]), ts=row["ts"].astimezone(dt.timezone.utc).isoformat(), actor=row["actor"], action=row["action"], object_type=row["object_type"],
                object_id=row["object_id"], scope=row["scope"], outcome=row["outcome"], detail=row["detail"], correlation_id=row["correlation_id"])
    return sha256(prev_hash + canon(body))

def write_event(conn, tenant_id, correlation_id, rec):
    agg = rec["aggregate_id"]
    r = conn.execute("""insert into agg_seq values (%s,%s,1) on conflict (tenant_id,aggregate_id) do update set seq=agg_seq.seq+1 returning seq""", (tenant_id, agg)).fetchone()
    conn.execute("insert into outbox(tenant_id,type,aggregate_id,seq,correlation_id,project_id,severity,payload) values (%s,%s,%s,%s,%s,%s,%s,%s)",
                 (tenant_id, rec["type"], agg, r["seq"], correlation_id, rec["project_id"], rec["severity"], J(rec["payload"])))

def event_envelope(row):
    return {"event_id": str(row["event_id"]), "tenant_id": str(row["tenant_id"]), "type": row["type"], "occurred_at": row["created_at"].astimezone(dt.timezone.utc).isoformat(),
            "aggregate_id": row["aggregate_id"], "sequence": row["seq"], "correlation_id": row["correlation_id"], "schema_version": "1", "data": row["payload"]}

# ---------- request plumbing
def finalize(ctx: Ctx, ok: bool):
    if getattr(ctx, "_closed", False): return
    ctx._closed = True
    conn = ctx.conn
    try:
        if ok:
            ctx.flush(ctx.pending_audit); ctx.flush(ctx.pending_emit); ctx.flush(ctx.durable)
            conn.commit()
        else:
            conn.rollback()
            if ctx.durable:
                ctx.flush(ctx.durable); conn.commit()
    finally:
        conn.close()

@contextlib.contextmanager
def system_ctx(tenant_id, user=None):
    """Context for workers/CLI — commits on success."""
    ctx = Ctx(connect(), tenant_id, user)
    try:
        yield ctx
    except BaseException:
        finalize(ctx, False); raise
    else:
        finalize(ctx, True)

class AegisRoute(APIRoute):
    def get_route_handler(self):
        orig = super().get_route_handler()
        async def handler(request: Request):
            try:
                resp = await orig(request)
            except HTTPException:
                c = getattr(request.state, "ctx", None)
                if c: finalize(c, bool(getattr(request.state, "commit_on_error", False)))
                raise
            except BaseException:
                c = getattr(request.state, "ctx", None)
                if c: finalize(c, False)
                raise
            c = getattr(request.state, "ctx", None)
            if c:
                finalize(c, resp.status_code < 400 or getattr(request.state, "commit_on_error", False))
            return resp
        return handler

def _basic_token(h):
    try:
        raw = base64.b64decode(h.split(" ", 1)[1]).decode()
        return raw.split(":", 1)[1]
    except Exception:
        return None

def authenticate(request: Request, required=True, tenant_hint=None) -> Ctx:
    h = request.headers.get("authorization", "")
    raw = None
    if h.lower().startswith("bearer "): raw = h.split(" ", 1)[1].strip()
    elif h.lower().startswith("basic "): raw = _basic_token(h)
    conn = connect()
    ctx = Ctx(conn, request=request)
    request.state.ctx = ctx
    if not raw:
        if required:
            finalize(ctx, False); request.state.ctx = None
            raise HTTPException(401, "autenticazione richiesta", headers={"WWW-Authenticate": 'Basic realm="aegis"'})
        return ctx
    t = conn.execute("""select t.*, row_to_json(u.*) as u from tokens t join users u on u.id=t.user_id
                        where t.hash=%s and t.revoked_at is null and (t.expires_at is null or t.expires_at>now()) and u.active""", (sha256(raw),)).fetchone()
    if not t:
        known = conn.execute("select tenant_id from tokens where hash=%s", (sha256(raw),)).fetchone()
        if known:                                   # revoked / expired token of a known tenant: audit it (unknown tokens carry no tenant, nothing to attribute)
            ctx.tenant_id = known["tenant_id"]; ctx.audit("auth.invalid_token", "token", None, outcome="denied", durable=True)
        finalize(ctx, False); request.state.ctx = None
        raise HTTPException(401, "token non valido, scaduto o revocato")
    user = t.pop("u")
    if user["kind"] == "ai" and not conn.execute("select 1 from ai_agents a join users o on o.id=a.owner_id where a.user_id=%s and o.active", (user["id"],)).fetchone():
        ctx.tenant_id, ctx.user = t["tenant_id"], user; ctx.audit("auth.ai_owner_inactive", "user", user["id"], outcome="denied", durable=True)
        finalize(ctx, False); request.state.ctx = None
        raise HTTPException(401, "l'assistente AI non è utilizzabile: il suo proprietario è disattivato")
    user["id"] = uuid.UUID(user["id"]); user["tenant_id"] = uuid.UUID(user["tenant_id"])   # row_to_json yields strings: keep identity comparisons type-safe
    ctx.tenant_id, ctx.user, ctx.token = t["tenant_id"], user, t
    em = conn.execute("select 1 from emergency_access where tenant_id=%s and user_id=%s and expires_at>now()", (ctx.tenant_id, user["id"])).fetchone()
    ctx.emergency = bool(em)
    return ctx

def ctx_dep(request: Request) -> Ctx:
    return authenticate(request)
def ctx_optional(request: Request) -> Ctx:
    return authenticate(request, required=False)

def project_of(ctx, project_ref):
    """Resolve project id/slug within tenant."""
    try: uuid.UUID(str(project_ref)); r = ctx.one("select * from projects where tenant_id=%s and id=%s", (ctx.tenant_id, project_ref))
    except ValueError: r = ctx.one("select * from projects where tenant_id=%s and slug=%s", (ctx.tenant_id, project_ref))
    if not r: raise HTTPException(404, "progetto non trovato")
    return r

def now(): return dt.datetime.now(dt.timezone.utc)
