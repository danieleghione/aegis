import datetime as dt, json, base64, uuid, re, os
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, authenticate, finalize, now, ROLE_PERMS, project_of
from .db import connect, J
from .security import hash_pw, check_pw, new_totp, check_totp, new_token, sha256
from .config import settings

router = APIRouter(route_class=AegisRoute)

def mk_token(ctx, user_id, kind, ttl=None, scopes=(), project_id=None, env_id=None, meta=None, tenant_id=None):
    raw = new_token({"session": "aes", "pat": "aep", "machine": "aem", "job": "aej", "agent": "aea", "scim": "aez", "ai": "aei"}.get(kind, "aeg"))
    exp = now() + dt.timedelta(seconds=ttl) if ttl else None
    ctx.x("insert into tokens(tenant_id,user_id,kind,hash,scopes,project_id,env_id,expires_at,meta) values (%s,%s,%s,%s,%s,%s,%s,%s,%s)",
          (tenant_id or ctx.tenant_id, user_id, kind, sha256(raw), list(scopes), project_id, env_id, exp, J(meta or {})))
    return raw

def create_user(ctx, username, password=None, display_name=None, email=None, kind="local", issuer=None, subject=None, external_id=None, mfa=True):
    secret = new_totp() if (kind == "local" and mfa and settings.mfa_required_local) else None
    r = ctx.one("""insert into users(tenant_id,username,display_name,email,pw_hash,mfa_secret,mfa_enabled,kind,issuer,subject,external_id)
        values (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) returning *""",
        (ctx.tenant_id, username, display_name or username, email, hash_pw(password) if password else None, secret, bool(secret), kind, issuer, subject, external_id))
    return r, secret

def revoke_user_tokens(ctx, user_id):
    ctx.x("update tokens set revoked_at=now() where user_id=%s and revoked_at is null", (user_id,))

# ---------------- bootstrap & login
class Bootstrap(BaseModel):
    tenant: str; admin_username: str = "admin"; admin_password: str

@router.post("/v1/bootstrap")
def bootstrap(b: Bootstrap):
    if len(b.admin_password) < 12: raise HTTPException(422, "password troppo corta (min 12)")
    conn = connect()
    try:
        if conn.execute("select 1 from tenants limit 1").fetchone() and os.environ.get("AEGIS_ALLOW_TENANT_CREATION") != "1":
            raise HTTPException(403, "installazione già inizializzata: nuove organizzazioni non creabili da anonimi")
        t = conn.execute("select * from tenants where name=%s", (b.tenant,)).fetchone()
        if t: raise HTTPException(409, "tenant già esistente")
        t = conn.execute("insert into tenants(name) values (%s) returning *", (b.tenant,)).fetchone()
        ctx = Ctx(conn, t["id"])
        u, secret = create_user(ctx, b.admin_username, b.admin_password)
        ctx.x("insert into role_bindings(tenant_id,user_id,role) values (%s,%s,'admin')", (t["id"], u["id"]))
        ctx.user = u; ctx.audit("tenant.bootstrap", "tenant", t["id"])
        from . import attest
        attest.ensure_keys(ctx)
        finalize(ctx, True)
        return {"tenant_id": str(t["id"]), "admin_id": str(u["id"]), "mfa_secret": secret}
    except Exception:
        try: conn.rollback(); conn.close()
        except Exception: pass
        raise

class Login(BaseModel):
    tenant: str; username: str; password: str; otp: str | None = None

@router.post("/v1/auth/login")
def login(b: Login):
    conn = connect(); ctx = Ctx(conn)
    try:
        t = conn.execute("select * from tenants where name=%s", (b.tenant,)).fetchone()
        u = t and conn.execute("select * from users where tenant_id=%s and username=%s and active and kind='local'", (t["id"], b.username)).fetchone()
        bad = None
        if t and u:
            fails = conn.execute("""select count(*) c from audit_events where tenant_id=%s and actor=%s and action='auth.login' and outcome='denied' and ts>now()-interval '15 minutes'
                and ts>coalesce((select max(ts) from audit_events where tenant_id=%s and actor=%s and action='auth.login' and outcome='ok'), 'epoch')""", (t["id"], f"local:{b.username}", t["id"], f"local:{b.username}")).fetchone()["c"]
            if fails >= 5:
                ctx.tenant_id = t["id"]; ctx.durable.append(("audit", dict(actor=f"local:{b.username}", action="auth.login", object_type="user", object_id=None, scope=None, outcome="denied", detail={"reason": "account temporaneamente bloccato"}, correlation_id=ctx.correlation_id)))
                finalize(ctx, False); raise HTTPException(429, "troppi tentativi falliti: riprovare tra 15 minuti")
        if not u or not check_pw(u["pw_hash"], b.password): bad = "credenziali errate"
        elif u["mfa_enabled"] and not check_totp(u["mfa_secret"], b.otp or ""): bad = "codice MFA richiesto o errato"
        if bad:
            if t:
                ctx.tenant_id = t["id"]; ctx.durable.append(("audit", dict(actor=f"local:{b.username}", action="auth.login", object_type="user", object_id=None, scope=None,
                                                                              outcome="denied", detail={"reason": bad}, correlation_id=ctx.correlation_id)))
            finalize(ctx, False); raise HTTPException(401, bad)
        ctx.tenant_id, ctx.user = t["id"], u
        tok = mk_token(ctx, u["id"], "session", ttl=settings.session_ttl)
        ctx.audit("auth.login", "user", u["id"])
        finalize(ctx, True)
        return {"token": tok, "expires_in": settings.session_ttl}
    except HTTPException: raise
    except Exception:
        conn.rollback(); conn.close(); raise

@router.post("/v1/auth/logout")
def logout(ctx: Ctx = Depends(ctx_dep)):
    ctx.x("update tokens set revoked_at=now() where id=%s", (ctx.token["id"],)); ctx.audit("auth.logout", "user", ctx.uid); return {"ok": True}

@router.get("/v1/me")
def me(ctx: Ctx = Depends(ctx_dep)):
    return {"id": str(ctx.uid), "username": ctx.user["username"], "kind": ctx.user["kind"], "tenant_id": str(ctx.tenant_id),
            "roles": [{"role": b["role"], "project_id": str(b["project_id"]) if b["project_id"] else None} for b in ctx.bindings()], "emergency": ctx.emergency}

# ---------------- projects
class ProjectIn(BaseModel):
    name: str; slug: str; owner: str | None = None; criticality: str = "medium"; profile: dict = {}; external_ids: dict = {}

@router.post("/v1/projects", status_code=201)
def create_project(b: ProjectIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("project:create")
    r = ctx.one("insert into projects(tenant_id,name,slug,owner,criticality,profile,external_ids) values (%s,%s,%s,%s,%s,%s,%s) returning *",
                (ctx.tenant_id, b.name, b.slug, b.owner, b.criticality, J(b.profile), J(b.external_ids)))
    ctx.audit("project.create", "project", r["id"]); return jsonable(r)

@router.get("/v1/projects")
def list_projects(ctx: Ctx = Depends(ctx_dep)):
    rows = ctx.q("select * from projects where tenant_id=%s order by name", (ctx.tenant_id,))
    return [jsonable(r) for r in rows if ctx.can("project:read", r["id"])]

def jsonable(r):
    if isinstance(r, list): return [jsonable(x) for x in r]
    if not isinstance(r, dict): return r
    out = {}
    for k, v in r.items():
        if isinstance(v, uuid.UUID): v = str(v)
        elif isinstance(v, (dt.datetime, dt.date)): v = v.isoformat()
        elif isinstance(v, dict) or isinstance(v, list): v = jsonable(v) if isinstance(v, dict) else [jsonable(i) if isinstance(i, dict) else (str(i) if isinstance(i, uuid.UUID) else i) for i in v]
        out[k] = v
    out.pop("pw_hash", None); out.pop("mfa_secret", None)
    return out

# ---------------- users / roles
class UserIn(BaseModel):
    username: str; password: str | None = None; display_name: str | None = None; email: str | None = None; kind: str = "local"

@router.post("/v1/users", status_code=201)
def post_user(b: UserIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("user:manage")
    if b.kind == "local" and (not b.password or len(b.password) < 12): raise HTTPException(422, "password min 12 caratteri")
    if ctx.one("select 1 from users where tenant_id=%s and username=%s", (ctx.tenant_id, b.username)): raise HTTPException(409, "utente già esistente")
    u, secret = create_user(ctx, b.username, b.password, b.display_name, b.email, b.kind)
    ctx.audit("user.create", "user", u["id"], detail={"username": b.username})
    return {**jsonable(u), "mfa_secret": secret}

@router.get("/v1/users")
def get_users(ctx: Ctx = Depends(ctx_dep)):
    ctx.require("user:manage")
    rows = ctx.q("""select u.*, coalesce((select jsonb_agg(jsonb_build_object('binding_id', b.id, 'role', b.role, 'project_id', b.project_id)) from role_bindings b where b.user_id=u.id), '[]') as roles
        from users u where u.tenant_id=%s and u.kind<>'machine' order by u.username""", (ctx.tenant_id,))
    return jsonable(rows)

@router.delete("/v1/role-bindings/{bid}")
def unbind(bid: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("user:manage")
    b = ctx.one("select * from role_bindings where id=%s and tenant_id=%s", (bid, ctx.tenant_id))
    if not b: ctx.not_found("assegnazione")
    if b["role"] == "admin":
        if "admin" not in ctx.roles(): raise HTTPException(403, "solo un amministratore può revocare il ruolo admin")
        left = ctx.one("select count(*) c from role_bindings r join users u on u.id=r.user_id where r.tenant_id=%s and r.role='admin' and u.active and r.id<>%s", (ctx.tenant_id, bid))["c"]
        if left == 0: raise HTTPException(409, "non si può rimuovere l'ultimo amministratore")
    ctx.x("delete from role_bindings where id=%s", (bid,)); ctx.audit("role.unbind", "user", b["user_id"], detail={"role": b["role"]}); return {"ok": True}

class RegMode(BaseModel):
    mode: str
@router.put("/v1/admin/registration")
def set_registration(b: RegMode, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("user:manage")
    if b.mode not in ("open", "closed"): raise HTTPException(422, "mode: open|closed")
    ctx.x("insert into tenant_settings values (%s,'registration',%s) on conflict (tenant_id,key) do update set value=excluded.value", (ctx.tenant_id, J(b.mode))); ctx.audit("registration.mode", "tenant", ctx.tenant_id, detail={"mode": b.mode}); return {"mode": b.mode}

class BindIn(BaseModel):
    user_id: str | None = None; group_id: str | None = None; role: str; project_id: str | None = None

@router.post("/v1/role-bindings", status_code=201)
def bind(b: BindIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("user:manage")
    if b.role not in ROLE_PERMS: raise HTTPException(422, "ruolo sconosciuto")
    if b.role == "admin" and "admin" not in ctx.roles():
        ctx.audit("authz.admin_grant_denied", "user", b.user_id, outcome="denied", durable=True); raise HTTPException(403, "solo un amministratore può assegnare il ruolo admin")
    if b.user_id and not ctx.one("select 1 from users where id=%s and tenant_id=%s", (b.user_id, ctx.tenant_id)): ctx.not_found("utente")
    if b.project_id: project_of(ctx, b.project_id)
    # separation of privileges: infrastructure/key custody identities cannot also approve releases
    if b.user_id:
        have = {r["role"] for r in ctx.q("select role from role_bindings where tenant_id=%s and user_id=%s", (ctx.tenant_id, b.user_id))}
        conflict = ({"signer"} & ({b.role} | have)) and ({"developer", "release_manager", "operations"} & ({b.role} | have))
        if conflict: raise HTTPException(409, "segregazione: l'identità del firmatario non può avere ruoli di sviluppo/rilascio/operations")
    r = ctx.one("insert into role_bindings(tenant_id,user_id,group_id,role,project_id) values (%s,%s,%s,%s,%s) returning id", (ctx.tenant_id, b.user_id, b.group_id, b.role, b.project_id))
    ctx.audit("role.bind", "user", b.user_id or b.group_id, detail=b.model_dump()); return {"id": str(r["id"])}

class GroupIn(BaseModel):
    name: str; members: list[str] = []
@router.post("/v1/groups", status_code=201)
def post_group(b: GroupIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("user:manage")
    g = ctx.one("insert into groups(tenant_id,name) values (%s,%s) returning id", (ctx.tenant_id, b.name))
    for m in b.members: ctx.x("insert into group_members values (%s,%s)", (g["id"], m))
    ctx.audit("group.create", "group", g["id"]); return {"id": str(g["id"])}

# ---------------- tokens / machine identities
class TokenIn(BaseModel):
    name: str = "pat"; scopes: list[str] = []; ttl: int = 86400 * 30; project_id: str | None = None

@router.post("/v1/tokens", status_code=201)
def post_token(b: TokenIn, ctx: Ctx = Depends(ctx_dep)):
    tok = mk_token(ctx, ctx.uid, "pat", ttl=b.ttl, scopes=b.scopes, project_id=b.project_id, meta={"name": b.name})
    ctx.audit("token.create", "token", None, detail={"name": b.name, "scopes": b.scopes}); return {"token": tok}

@router.delete("/v1/tokens/{tid}")
def del_token(tid: str, ctx: Ctx = Depends(ctx_dep)):
    t = ctx.one("select * from tokens where id=%s and tenant_id=%s", (tid, ctx.tenant_id))
    if not t: ctx.not_found("token")
    if t["user_id"] != ctx.uid: ctx.require("token:manage")
    ctx.x("update tokens set revoked_at=now() where id=%s", (tid,)); ctx.audit("token.revoke", "token", tid); return {"ok": True}

class MachineIn(BaseModel):
    name: str; role: str; project_id: str | None = None; ttl: int = 3600; scopes: list[str] = []

@router.post("/v1/machine-identities", status_code=201)
def machine(b: MachineIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("user:manage")
    if b.role not in ROLE_PERMS: raise HTTPException(422, "ruolo sconosciuto")
    u = ctx.one("select * from users where tenant_id=%s and username=%s", (ctx.tenant_id, b.name))
    if not u:
        u, _ = create_user(ctx, b.name, kind="machine", mfa=False)
        ctx.x("insert into role_bindings(tenant_id,user_id,role,project_id) values (%s,%s,%s,%s)", (ctx.tenant_id, u["id"], b.role, b.project_id))
    tok = mk_token(ctx, u["id"], "machine", ttl=b.ttl, scopes=b.scopes, project_id=b.project_id)
    ctx.audit("machine.token", "user", u["id"], detail={"role": b.role, "ttl": b.ttl}); return {"token": tok, "user_id": str(u["id"])}

# ---------------- emergency access (POL-02)
class EmergIn(BaseModel):
    reason: str; minutes: int = 30; otp: str | None = None

@router.post("/v1/emergency/access", status_code=201)
def emergency(b: EmergIn, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("emergency:request")
    if ctx.user["mfa_enabled"] and not check_totp(ctx.user["mfa_secret"], b.otp or ""): raise HTTPException(401, "MFA richiesta per accesso di emergenza")
    if b.minutes > 120: raise HTTPException(422, "durata massima 120 minuti")
    exp = now() + dt.timedelta(minutes=b.minutes)
    r = ctx.one("insert into emergency_access(tenant_id,user_id,reason,expires_at,notified) values (%s,%s,%s,%s,true) returning id", (ctx.tenant_id, ctx.uid, b.reason, exp))
    ctx.audit("emergency.granted", "emergency", r["id"], detail={"reason": b.reason, "expires": exp.isoformat()}, durable=True)
    ctx.emit("security.emergency_access", r["id"], {"user": ctx.user["username"], "reason": b.reason, "expires": exp.isoformat()}, severity="critical", durable=True)
    for a in ctx.q("select distinct user_id from role_bindings where tenant_id=%s and role in ('admin','security') and user_id is not null", (ctx.tenant_id,)):
        ctx.x("insert into notifications_inbox(tenant_id,user_id,subject,body) values (%s,%s,%s,%s)", (ctx.tenant_id, a["user_id"], "Accesso di emergenza", f"{ctx.user['username']}: {b.reason}"))
    return {"id": str(r["id"]), "expires_at": exp.isoformat(), "review_required": True}

@router.post("/v1/emergency/access/{eid}/review")
def emerg_review(eid: str, ctx: Ctx = Depends(ctx_dep)):
    ctx.require("policy:manage")
    e = ctx.one("select * from emergency_access where id=%s and tenant_id=%s", (eid, ctx.tenant_id))
    if not e: ctx.not_found()
    if e["user_id"] == ctx.uid: raise HTTPException(403, "la revisione richiede un'identità diversa")
    ctx.x("update emergency_access set reviewed_by=%s where id=%s", (ctx.uid, eid)); ctx.audit("emergency.reviewed", "emergency", eid); return {"ok": True}

@router.get("/v1/inbox")
def inbox(ctx: Ctx = Depends(ctx_dep)):
    return jsonable(ctx.q("select * from notifications_inbox where tenant_id=%s and (user_id=%s or user_id is null) order by created_at desc limit 100", (ctx.tenant_id, ctx.uid)))

# ---------------- OIDC SSO (id_token validation against configured JWKS / shared key)
class OidcIn(BaseModel):
    tenant: str; id_token: str; instance: str = "oidc"

def _b64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def verify_jwt(tok, cfg):
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives import hashes
    import hmac, hashlib
    h, p, s = tok.split(".")
    hdr, claims = json.loads(_b64(h)), json.loads(_b64(p))
    signed = f"{h}.{p}".encode()
    if hdr["alg"] == "RS256":
        jwk = next((k for k in cfg["jwks"]["keys"] if k.get("kid") == hdr.get("kid")), None)
        if not jwk: raise ValueError("kid sconosciuto")
        n, e = int.from_bytes(_b64(jwk["n"]), "big"), int.from_bytes(_b64(jwk["e"]), "big")
        rsa.RSAPublicNumbers(e, n).public_key().verify(_b64(s), signed, padding.PKCS1v15(), hashes.SHA256())
    elif hdr["alg"] == "HS256":
        if not hmac.compare_digest(hmac.new(cfg["shared_secret"].encode(), signed, hashlib.sha256).digest(), _b64(s)): raise ValueError("firma")
    else: raise ValueError("alg non supportato")
    if claims.get("iss") != cfg["issuer"]: raise ValueError("issuer")
    if cfg.get("audience") and cfg["audience"] not in ([claims.get("aud")] if isinstance(claims.get("aud"), str) else claims.get("aud", [])): raise ValueError("audience")
    if claims.get("exp", 0) < now().timestamp(): raise ValueError("scaduto")
    return claims

@router.post("/v1/auth/oidc")
def oidc_login(b: OidcIn):
    conn = connect(); ctx = Ctx(conn)
    try:
        t = conn.execute("select * from tenants where name=%s", (b.tenant,)).fetchone()
        inst = t and conn.execute("select * from connector_instances where tenant_id=%s and connector_id='iam-oidc' and active order by created_at limit 1", (t["id"],)).fetchone()
        if not inst: raise HTTPException(404, "SSO non configurato")
        ctx.tenant_id = t["id"]
        try: cl = verify_jwt(b.id_token, inst["config"])
        except Exception as e: raise HTTPException(401, f"id_token non valido: {e}")
        iss, sub = cl["iss"], cl["sub"]
        u = conn.execute("select * from users where tenant_id=%s and issuer=%s and subject=%s", (t["id"], iss, sub)).fetchone()
        if not u:
            u, _ = create_user(ctx, cl.get("preferred_username") or cl.get("email") or f"{iss}|{sub}", display_name=cl.get("name"), email=cl.get("email"), kind="federated", issuer=iss, subject=sub)
        if not u["active"]: raise HTTPException(403, "utente disattivato")
        # map IdP groups to role bindings via group names
        for gname in cl.get("groups", []):
            g = conn.execute("select id from groups where tenant_id=%s and name=%s", (t["id"], gname)).fetchone()
            if g: conn.execute("insert into group_members values (%s,%s) on conflict do nothing", (g["id"], u["id"]))
        ctx.user = u
        tok = mk_token(ctx, u["id"], "session", ttl=settings.session_ttl); ctx.audit("auth.oidc_login", "user", u["id"])
        finalize(ctx, True); return {"token": tok}
    except HTTPException:
        conn.rollback(); conn.close(); raise

# ---------------- SCIM 2.0
def scim_ctx(request: Request) -> Ctx:
    ctx = authenticate(request)
    if not ctx.can("user:manage") : raise HTTPException(403, "SCIM richiede user:manage")
    return ctx

def scim_user(u):
    return {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "id": str(u["id"]), "userName": u["username"], "externalId": u["external_id"],
            "active": u["active"], "displayName": u["display_name"], "emails": [{"value": u["email"]}] if u["email"] else []}

@router.post("/scim/v2/Users", status_code=201)
async def scim_create(request: Request, ctx: Ctx = Depends(scim_ctx)):
    b = await request.json()
    iss = (b.get("meta") or {}).get("issuer") or b.get("issuer") or "scim"
    existing = ctx.one("select * from users where tenant_id=%s and username=%s", (ctx.tenant_id, b["userName"]))
    if existing: raise HTTPException(409, "userName già presente")
    u, _ = create_user(ctx, b["userName"], display_name=b.get("displayName"), email=((b.get("emails") or [{}])[0]).get("value"), kind="federated",
                       issuer=iss, subject=b.get("externalId") or b["userName"], external_id=b.get("externalId"))
    ctx.audit("scim.user.create", "user", u["id"]); return scim_user(u)

@router.get("/scim/v2/Users")
def scim_list(filter: str | None = None, ctx: Ctx = Depends(scim_ctx)):
    rows = ctx.q("select * from users where tenant_id=%s and kind='federated'", (ctx.tenant_id,))
    if filter:
        m = re.match(r'userName eq "(.+)"', filter)
        if m: rows = [r for r in rows if r["username"] == m.group(1)]
    return {"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"], "totalResults": len(rows), "Resources": [scim_user(r) for r in rows]}

def _deactivate(ctx, u):
    ctx.x("update users set active=false, deactivated_at=now() where id=%s", (u["id"],))
    revoke_user_tokens(ctx, u["id"])    # sessions and personal access revoked immediately (<5 min SLA)
    ctx.audit("scim.user.deactivate", "user", u["id"], detail={"identity_kept": True}); ctx.emit("iam.user_deactivated", u["id"], {"username": u["username"]})

@router.patch("/scim/v2/Users/{uid}")
async def scim_patch(uid: str, request: Request, ctx: Ctx = Depends(scim_ctx)):
    b = await request.json()
    u = ctx.one("select * from users where id=%s and tenant_id=%s", (uid, ctx.tenant_id))
    if not u: ctx.not_found("utente")
    for op in b.get("Operations", []):
        path, val = op.get("path"), op.get("value")
        if path == "active" or (isinstance(val, dict) and "active" in val):
            act = val if path == "active" else val["active"]
            if str(act).lower() == "false": _deactivate(ctx, u)
            else: ctx.x("update users set active=true where id=%s", (uid,))
        if path == "displayName": ctx.x("update users set display_name=%s where id=%s", (val, uid))
    return scim_user(ctx.one("select * from users where id=%s", (uid,)))

@router.delete("/scim/v2/Users/{uid}", status_code=204)
def scim_delete(uid: str, ctx: Ctx = Depends(scim_ctx)):
    u = ctx.one("select * from users where id=%s and tenant_id=%s", (uid, ctx.tenant_id))
    if not u: ctx.not_found("utente")
    _deactivate(ctx, u)   # never hard-delete: historical approvals keep identity

@router.post("/scim/v2/Groups", status_code=201)
async def scim_group(request: Request, ctx: Ctx = Depends(scim_ctx)):
    b = await request.json()
    g = ctx.one("insert into groups(tenant_id,name,external_id) values (%s,%s,%s) on conflict (tenant_id,name) do update set external_id=excluded.external_id returning id", (ctx.tenant_id, b["displayName"], b.get("externalId")))
    for m in b.get("members", []): ctx.x("insert into group_members values (%s,%s) on conflict do nothing", (g["id"], m["value"]))
    return {"id": str(g["id"]), "displayName": b["displayName"]}


# ---------------- self-registration with TOTP enrolment (Google Authenticator compatible)
REGISTERABLE = ["developer", "reviewer", "release_manager", "security", "operations", "auditor", "signer"]   # never 'admin': elevation to admin only by an existing admin
USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")

def _has_admin(conn, tid):
    return bool(conn.execute("""select 1 from role_bindings r join users u on u.id=r.user_id where r.tenant_id=%s and r.role='admin' and u.active and u.confirmed limit 1""", (tid,)).fetchone())

def _reg_mode(conn, tid):
    r = conn.execute("select value from tenant_settings where tenant_id=%s and key='registration'", (tid,)).fetchone(); return (r["value"] if r else None) or "open"

@router.get("/v1/register/options")
def register_options(tenant: str | None = None):
    conn = connect()
    try:
        ts = conn.execute("select * from tenants order by created_at").fetchall()
        t = next((x for x in ts if x["name"] == tenant), ts[0] if len(ts) == 1 and not tenant else None)
        first_run = not ts
        has_admin = bool(t) and _has_admin(conn, t["id"])
        return {"first_run": first_run, "tenant": t["name"] if t else None, "first_account_is_admin": (not t and (first_run or os.environ.get("AEGIS_ALLOW_TENANT_CREATION") == "1")) or (bool(t) and not has_admin),
                "roles": REGISTERABLE if (t and has_admin) else [], "registration": _reg_mode(conn, t["id"]) if t else "open", "tenant_creation_allowed": first_run or os.environ.get("AEGIS_ALLOW_TENANT_CREATION") == "1"}
    finally: conn.close()

class RegIn(BaseModel):
    tenant: str; username: str; password: str; role: str | None = None; email: str | None = None; display_name: str | None = None

@router.post("/v1/register", status_code=201)
def register(b: RegIn):
    if not USERNAME_RE.match(b.username): raise HTTPException(422, "username: 3-32 caratteri minuscoli, cifre, . _ -")
    if len(b.password) < 12: raise HTTPException(422, "password troppo corta (min 12)")
    conn = connect(); ctx = Ctx(conn)
    try:
        conn.execute("select pg_advisory_xact_lock(hashtext('aegis-register'))")
        t = conn.execute("select * from tenants where name=%s", (b.tenant,)).fetchone()
        if not t:
            if conn.execute("select 1 from tenants limit 1").fetchone() and os.environ.get("AEGIS_ALLOW_TENANT_CREATION") != "1": raise HTTPException(404, "organizzazione non trovata")
            t = conn.execute("insert into tenants(name) values (%s) returning *", (b.tenant,)).fetchone()
        ctx.tenant_id = t["id"]
        conn.execute("delete from users where tenant_id=%s and not confirmed and created_at<now()-interval '1 hour'", (t["id"],))       # unconfirmed registrations expire
        admin_exists = _has_admin(conn, t["id"])
        if admin_exists and _reg_mode(conn, t["id"]) == "closed": raise HTTPException(403, "registrazione chiusa: chiedere a un amministratore di creare l'account")
        role = b.role
        if admin_exists:
            if role == "admin": raise HTTPException(422, "il ruolo admin non è selezionabile in registrazione: solo un amministratore può assegnarlo")
            if role not in REGISTERABLE: raise HTTPException(422, f"scegliere un profilo tra: {', '.join(REGISTERABLE)}")
        else: role = None          # first account of the organization becomes administrator at confirmation
        ex = conn.execute("select * from users where tenant_id=%s and username=%s", (t["id"], b.username)).fetchone()
        if ex and ex["confirmed"]: raise HTTPException(409, "username già in uso")
        if ex: conn.execute("delete from users where id=%s", (ex["id"],))
        secret = new_totp()
        u = conn.execute("""insert into users(tenant_id,username,display_name,email,pw_hash,mfa_secret,mfa_enabled,kind,active,confirmed,requested_role) values (%s,%s,%s,%s,%s,%s,true,'local',false,false,%s) returning id""",
                         (t["id"], b.username, b.display_name or b.username, b.email, hash_pw(b.password), secret, role)).fetchone()
        ctx.audit("user.register", "user", u["id"], detail={"username": b.username, "requested_role": role, "first_account": not admin_exists}, actor=f"registration:{b.username}")
        import pyotp, segno
        uri = pyotp.TOTP(secret).provisioning_uri(name=b.username, issuer_name=f"Aegis ({b.tenant})")
        finalize(ctx, True)
        return {"user_id": str(u["id"]), "username": b.username, "mfa_secret": secret, "otpauth_uri": uri, "qr_svg_data_uri": segno.make(uri, error="m").svg_data_uri(scale=5, border=2),
                "first_account": not admin_exists, "role_on_confirm": "admin" if not admin_exists else role,
                "next": "Aggiungere il segreto a Google Authenticator (scansione del QR o inserimento manuale), poi confermare con il codice a 6 cifre: POST /v1/register/confirm"}
    except HTTPException:
        if not getattr(ctx, "_closed", False): finalize(ctx, False)
        raise
    except Exception:
        if not getattr(ctx, "_closed", False): finalize(ctx, False)
        raise

class RegConfirm(BaseModel):
    tenant: str; username: str; password: str; otp: str

@router.post("/v1/register/confirm")
def register_confirm(b: RegConfirm):
    conn = connect(); ctx = Ctx(conn)
    try:
        conn.execute("select pg_advisory_xact_lock(hashtext('aegis-register'))")
        t = conn.execute("select * from tenants where name=%s", (b.tenant,)).fetchone()
        u = t and conn.execute("select * from users where tenant_id=%s and username=%s and not confirmed", (t["id"], b.username)).fetchone()
        if t: ctx.tenant_id = t["id"]
        if t and u:
            fails = conn.execute("select count(*) c from audit_events where tenant_id=%s and actor=%s and action='user.register_confirm' and outcome='denied' and ts>now()-interval '15 minutes'", (t["id"], f"registration:{b.username}")).fetchone()["c"]
            if fails >= 5: finalize(ctx, False); raise HTTPException(429, "troppi tentativi: ripetere la registrazione")
        if not u or not check_pw(u["pw_hash"], b.password) or not check_totp(u["mfa_secret"], b.otp):
            if t: ctx.durable.append(("audit", dict(actor=f"registration:{b.username}", action="user.register_confirm", object_type="user", object_id=None, scope=None, outcome="denied", detail={}, correlation_id=ctx.correlation_id)))
            finalize(ctx, False); raise HTTPException(400, "registrazione non trovata o codice errato: il codice dell'app deve corrispondere al segreto appena registrato")
        admin_exists = _has_admin(conn, t["id"])
        role = u["requested_role"] if admin_exists else "admin"
        if admin_exists and role not in REGISTERABLE: role = "auditor"          # least privilege if none was chosen
        conn.execute("update users set active=true, confirmed=true where id=%s", (u["id"],))
        conn.execute("insert into role_bindings(tenant_id,user_id,role) values (%s,%s,%s)", (t["id"], u["id"], role))
        ctx.audit("user.register_confirm", "user", u["id"], detail={"role": role, "first_account": not admin_exists}, actor=f"registration:{b.username}")
        finalize(ctx, True)
        return {"ok": True, "username": b.username, "role": role, "message": "account attivo: accedere con organizzazione, utente, password e codice dell'app"}
    except HTTPException: raise
    except Exception:
        if not getattr(ctx, "_closed", False): finalize(ctx, False)
        raise
