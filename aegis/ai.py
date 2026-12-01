"""Assistenti AI delegati e server MCP.

Un assistente AI (qualunque client MCP) NON usa l'account della persona: ha una propria identità
(`users.kind='ai'`), con soli i ruoli che la persona sceglie, un token a scadenza, un proprietario umano responsabile e un audit a suo nome. Parla con la piattaforma attraverso
`POST /mcp` (MCP "streamable HTTP", JSON-RPC 2.0). Ogni strumento MCP è un sottile involucro di una chiamata alla API normale, fatta con lo STESSO token: i permessi, le
segregazioni dei compiti, le policy e l'audit sono quelli di sempre, non una seconda implementazione."""
import asyncio, collections, json, re, time, uuid
from urllib.parse import quote
import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep, authenticate, finalize, ROLE_PERMS, perm_match, project_of
from .security import sha256, canon
from .iam import mk_token, create_user, jsonable

router = APIRouter(route_class=AegisRoute)

# ruoli che si possono delegare a un'AI. Mai admin (gestione utenti), signer (custodia chiavi), identità di macchina.
ALLOWED_ROLES = ("developer", "reviewer", "security", "operations", "release_manager", "auditor")
PROVIDERS = {"mcp-cli": "Client MCP da terminale", "mcp-ide": "Client MCP da editor", "altro": "Altro client MCP"}
MAX_TTL_DAYS = 90
MAX_ACTIVE_PER_OWNER = 5
RATE_PER_MIN = 120
OUT_LIMIT = 60_000

def _role_conflict(roles):
    r = set(roles)
    if "developer" in r and r & {"reviewer", "release_manager"}:
        return "segregazione: la stessa AI non può scrivere il codice (developer) e anche approvarlo o rilasciarlo (reviewer / release_manager)"
    return None

def _check_roles(ctx, roles, project_id):
    if not roles: raise HTTPException(422, "serve almeno un ruolo")
    bad = [r for r in roles if r not in ALLOWED_ROLES]
    if bad: raise HTTPException(422, f"ruoli non delegabili a un'AI: {', '.join(bad)} (consentiti: {', '.join(ALLOWED_ROLES)}). admin e signer non sono mai delegabili")
    c = _role_conflict(roles)
    if c: raise HTTPException(409, c)
    if not ctx.can("user:manage"):                                     # una persona può delegare SOLO ciò che ha già: nessuna scalata di privilegi
        mine = ctx.roles(project_id)
        miss = [r for r in roles if r not in mine]
        if miss: raise HTTPException(403, f"puoi delegare solo i ruoli che hai tu{' su questo progetto' if project_id else ''}: mancano {', '.join(miss)}")

def _view(ctx, a, token=None):
    roles = ctx.q("select id, role, project_id from role_bindings where tenant_id=%s and user_id=%s order by role", (ctx.tenant_id, a["user_id"]))
    tk = ctx.one("select max(expires_at) e from tokens where user_id=%s and revoked_at is null and (expires_at is null or expires_at>now())", (a["user_id"],))
    act = ctx.one("select max(ts) last, count(*) filter (where ts>now()-interval '24 hours') n from audit_events where tenant_id=%s and actor=%s and action='mcp.tool'", (ctx.tenant_id, f"ai:{a['username']}"))
    proj = ctx.one("select slug, name from projects where id=%s", (a["project_id"],)) if a["project_id"] else None
    out = jsonable({"id": a["user_id"], "username": a["username"], "provider": a["provider"], "owner": a["owner"], "active": a["active"], "roles": [r["role"] for r in roles],
                    "project": proj["slug"] if proj else None, "created_at": a["created_at"], "token_expires_at": tk["e"] if tk else None,
                    "last_activity": act["last"], "calls_24h": act["n"]})
    if token: out["token"] = token; out["mcp_path"] = "/mcp"
    return out

def _row(ctx, uid):
    try: uuid.UUID(str(uid))
    except ValueError: return None
    return ctx.one("""select a.*, u.username, u.active, o.username owner from ai_agents a join users u on u.id=a.user_id join users o on o.id=a.owner_id
                      where a.user_id=%s and a.tenant_id=%s""", (uid, ctx.tenant_id))

def _mine_or_admin(ctx, uid):
    a = _row(ctx, uid)
    if not a or (str(a["owner_id"]) != str(ctx.uid) and not ctx.can("user:manage")): ctx.not_found("assistente AI")      # non si rivela l'esistenza degli assistenti altrui
    return a

class AIIn(BaseModel):
    name: str; provider: str = "mcp-cli"; roles: list[str]; project_id: str | None = None; ttl_days: int = 30

@router.post("/v1/ai-agents", status_code=201)
def create_ai(b: AIIn, ctx: Ctx = Depends(ctx_dep)):
    if ctx.user["kind"] == "ai": raise HTTPException(403, "un'AI non può creare altre AI")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,30}", b.name): raise HTTPException(422, "nome: 2-31 caratteri tra minuscole, cifre, . _ -")
    if b.provider not in PROVIDERS: raise HTTPException(422, f"provider: {', '.join(PROVIDERS)}")
    if not 1 <= b.ttl_days <= MAX_TTL_DAYS: raise HTTPException(422, f"validità del token: 1-{MAX_TTL_DAYS} giorni")
    pid = project_of(ctx, b.project_id)["id"] if b.project_id else None
    roles = list(dict.fromkeys(b.roles)); _check_roles(ctx, roles, pid)
    if not ctx.can("user:manage") and ctx.one("select count(*) c from ai_agents a join users u on u.id=a.user_id where a.tenant_id=%s and a.owner_id=%s and u.active", (ctx.tenant_id, ctx.uid))["c"] >= MAX_ACTIVE_PER_OWNER:
        raise HTTPException(409, f"hai già {MAX_ACTIVE_PER_OWNER} assistenti AI attivi: revocane uno")
    username = "ai-" + b.name
    if ctx.one("select 1 from users where tenant_id=%s and username=%s", (ctx.tenant_id, username)): raise HTTPException(409, "nome già usato")
    u, _ = create_user(ctx, username, display_name=f"AI {b.provider} di {ctx.user['username']}", kind="ai")
    ctx.x("insert into ai_agents(user_id,tenant_id,provider,owner_id,project_id) values (%s,%s,%s,%s,%s)", (u["id"], ctx.tenant_id, b.provider, ctx.uid, pid))
    for r in roles: ctx.x("insert into role_bindings(tenant_id,user_id,role,project_id) values (%s,%s,%s,%s)", (ctx.tenant_id, u["id"], r, pid))
    tok = mk_token(ctx, u["id"], "ai", ttl=b.ttl_days * 86400, project_id=pid, meta={"name": b.name, "provider": b.provider, "owner": ctx.user["username"]})
    ctx.audit("ai.create", "user", u["id"], detail={"name": username, "provider": b.provider, "roles": roles, "project": str(pid) if pid else None, "owner": ctx.user["username"], "ttl_days": b.ttl_days}, durable=True)
    return _view(ctx, _row(ctx, u["id"]), tok)

@router.get("/v1/ai-agents")
def list_ai(ctx: Ctx = Depends(ctx_dep)):
    rows = ctx.q("""select a.*, u.username, u.active, o.username owner from ai_agents a join users u on u.id=a.user_id join users o on o.id=a.owner_id
                    where a.tenant_id=%s and (%s or a.owner_id=%s) order by u.username""", (ctx.tenant_id, ctx.can("user:manage"), ctx.uid))
    return {"providers": PROVIDERS, "delegable_roles": [r for r in ALLOWED_ROLES if ctx.can("user:manage") or any(b["role"] == r for b in ctx.bindings())],
            "agents": [_view(ctx, a) for a in rows]}

class AIRoles(BaseModel):
    roles: list[str]

@router.put("/v1/ai-agents/{uid}/roles")
def set_roles(uid: str, b: AIRoles, ctx: Ctx = Depends(ctx_dep)):
    a = _mine_or_admin(ctx, uid)
    if not a["active"]: raise HTTPException(409, "assistente revocato")
    roles = list(dict.fromkeys(b.roles)); _check_roles(ctx, roles, a["project_id"])
    ctx.x("delete from role_bindings where tenant_id=%s and user_id=%s", (ctx.tenant_id, uid))
    for r in roles: ctx.x("insert into role_bindings(tenant_id,user_id,role,project_id) values (%s,%s,%s,%s)", (ctx.tenant_id, uid, r, a["project_id"]))
    ctx.audit("ai.roles", "user", uid, detail={"name": a["username"], "roles": roles}, durable=True)
    return _view(ctx, _row(ctx, uid))

class AIRotate(BaseModel):
    ttl_days: int = 30

@router.post("/v1/ai-agents/{uid}/rotate")
def rotate_ai(uid: str, b: AIRotate = AIRotate(), ctx: Ctx = Depends(ctx_dep)):
    a = _mine_or_admin(ctx, uid)
    if not a["active"]: raise HTTPException(409, "assistente revocato")
    if not 1 <= b.ttl_days <= MAX_TTL_DAYS: raise HTTPException(422, f"validità del token: 1-{MAX_TTL_DAYS} giorni")
    ctx.x("update tokens set revoked_at=now() where user_id=%s and revoked_at is null", (uid,))
    tok = mk_token(ctx, a["user_id"], "ai", ttl=b.ttl_days * 86400, project_id=a["project_id"], meta={"name": a["username"][3:], "provider": a["provider"], "owner": a["owner"]})
    ctx.x("update ai_agents set rotated_at=now() where user_id=%s", (uid,)); ctx.audit("ai.rotate", "user", uid, detail={"name": a["username"]}, durable=True)
    return _view(ctx, _row(ctx, uid), tok)

@router.delete("/v1/ai-agents/{uid}")
def revoke_ai(uid: str, ctx: Ctx = Depends(ctx_dep)):
    a = _mine_or_admin(ctx, uid)
    ctx.x("update tokens set revoked_at=now() where user_id=%s and revoked_at is null", (uid,))
    ctx.x("delete from role_bindings where tenant_id=%s and user_id=%s", (ctx.tenant_id, uid))
    ctx.x("update users set active=false, deactivated_at=now() where id=%s", (uid,))
    ctx.audit("ai.revoke", "user", uid, detail={"name": a["username"]}, durable=True)
    return {"ok": True}

# ======================================================================= MCP
class T:
    """Uno strumento MCP = una chiamata alla API. `perm`: permesso (o lista: ne basta uno) che serve perché lo strumento venga mostrato all'AI; il controllo vero resta alla API."""
    def __init__(self, name, desc, method, path, props=None, req=(), perm=None, body=None):
        self.name, self.desc, self.method, self.path, self.props, self.req, self.perm, self.body = name, desc, method, path, props or {}, list(req), perm, body
    def schema(self): return {"type": "object", "properties": self.props, "required": self.req, "additionalProperties": False}

s = lambda d, **k: {"type": "string", "description": d, **k}
PRJ = s("slug o id del progetto (vedi list_projects)")
REPO = s("id del repository (vedi list_repos)")

TOOLS = [
    T("whoami", "Chi sei: la tua identità, i ruoli e i progetti a cui sei limitato.", "GET", "/v1/me"),
    T("list_projects", "Elenca i progetti che puoi vedere.", "GET", "/v1/projects", perm="project:read"),
    T("project_overview", "Panoramica di un progetto: cosa c'è da fare adesso (codice da rivedere, pipeline in corso, rilasci pronti, problemi).", "GET", "/v1/projects/{project}/today", {"project": PRJ}, ["project"], "project:read"),
    T("list_repos", "Elenca i repository di un progetto (con il loro id).", "GET", "/v1/projects/{project}/repos", {"project": PRJ}, ["project"], "repo:read"),
    T("repo_tree", "Elenca i file di un repository a un dato ramo/commit.", "GET", "/v1/repos/{repo_id}/tree", {"repo_id": REPO, "ref": s("ramo o commit", default="main")}, ["repo_id"], "repo:read"),
    T("read_file", "Legge il contenuto di un file del repository.", "GET", "/v1/repos/{repo_id}/file", {"repo_id": REPO, "path": s("percorso del file"), "ref": s("ramo o commit", default="main")}, ["repo_id", "path"], "repo:read"),
    T("repo_log", "Ultimi commit di un ramo.", "GET", "/v1/repos/{repo_id}/log", {"repo_id": REPO, "ref": s("ramo", default="HEAD"), "n": {"type": "integer", "default": 20}}, ["repo_id"], "repo:read"),
    T("repo_diff", "Differenza tra due rami/commit (base...head).", "GET", "/v1/repos/{repo_id}/diff", {"repo_id": REPO, "base": s("ramo/commit di partenza"), "head": s("ramo/commit di arrivo")}, ["repo_id", "base", "head"], "repo:read"),
    T("commit_files", "Salva uno o più file in un commit su un ramo (lo crea se non esiste, partendo da from_branch). I rami protetti (main) NON si toccano direttamente: lavora su un ramo e apri una merge request. Un valore null cancella il file.",
      "POST", "/v1/repos/{repo_id}/commits", {"repo_id": REPO, "branch": s("ramo su cui scrivere, es. feat/login"), "message": s("messaggio di commit"),
      "files": {"type": "object", "description": "mappa percorso → contenuto testuale (null = cancella)", "additionalProperties": {"type": ["string", "null"]}}, "from_branch": s("ramo di partenza se il ramo non esiste", default="main")},
      ["repo_id", "branch", "message", "files"], "repo:write"),
    T("git_remote", "Indirizzo git del repository e come usarlo con il tuo token per clonare/pushare dal tuo computer (alternativa a commit_files).", "LOCAL", "", {"repo_id": REPO}, ["repo_id"], "repo:read"),
    T("list_merge_requests", "Merge request di un progetto.", "GET", "/v1/projects/{project}/merge-requests", {"project": PRJ, "state": s("open | merged | closed (opzionale)")}, ["project"], "repo:read"),
    T("get_merge_request", "Dettaglio di una merge request: controlli, revisioni, esito delle verifiche.", "GET", "/v1/merge-requests/{mr_id}", {"mr_id": s("id della merge request")}, ["mr_id"], "repo:read"),
    T("create_merge_request", "Apre una merge request da un ramo verso main. Serve un motivo (reason) o un change_id.", "POST", "/v1/repos/{repo_id}/merge-requests",
      {"repo_id": REPO, "title": s("titolo"), "source_branch": s("ramo con le modifiche"), "target_branch": s("ramo di destinazione", default="main"), "reason": s("perché si fa questa modifica"),
       "auto_merge": {"type": "boolean", "description": "integra da sola quando controlli e approvazioni sono a posto", "default": False}}, ["repo_id", "title", "source_branch", "reason"], "mr:create"),
    T("validate_merge_request", "Lancia le verifiche (pipeline) sul risultato dell'integrazione della merge request.", "POST", "/v1/merge-requests/{mr_id}/validate", {"mr_id": s("id della merge request")}, ["mr_id"], "mr:create"),
    T("review_merge_request", "Approva o rifiuta una merge request. Non puoi approvare ciò che hai scritto tu.", "POST", "/v1/merge-requests/{mr_id}/reviews", {"mr_id": s("id della merge request"), "decision": s("approve | reject", enum=["approve", "reject"])}, ["mr_id", "decision"], "mr:approve"),
    T("merge_merge_request", "Integra la merge request se verifiche, approvazioni e policy lo consentono.", "POST", "/v1/merge-requests/{mr_id}/merge", {"mr_id": s("id della merge request")}, ["mr_id"], ["repo:write", "mr:approve"]),
    T("list_artifacts", "Artefatti pubblicati da un progetto (immagini con tag, dimensione, firma, vulnerabilità aperte, scaricamenti; file generici).", "GET", "/v1/projects/{project}/artifact-repos", {"project": PRJ}, ["project"], "registry:pull"),
    T("artifact_info", "Dettaglio di un'immagine per impronta (digest): vulnerabilità, SBOM, provenienza firmata, in quali release e ambienti gira.", "GET", "/v1/projects/{project}/artifact-digest/{digest}", {"project": PRJ, "digest": s("impronta sha256:… (vedi list_artifacts)")}, ["project", "digest"], "registry:pull"),
    T("list_runs", "Pipeline (run) di un progetto.", "GET", "/v1/projects/{project}/runs", {"project": PRJ}, ["project"], "run:read"),
    T("get_run", "Dettaglio di una pipeline: job, stato, tentativi (con id per leggere i log).", "GET", "/v1/runs/{run_id}", {"run_id": s("id del run")}, ["run_id"], "run:read"),
    T("job_log", "Log di un tentativo di job (attempt_id da get_run).", "GET", "/v1/attempts/{attempt_id}/log", {"attempt_id": s("id del tentativo")}, ["attempt_id"], "run:read"),
    T("run_quality", "Esito di test, copertura e qualità di una pipeline.", "GET", "/v1/runs/{run_id}/quality", {"run_id": s("id del run")}, ["run_id"], "quality:read"),
    T("start_run", "Avvia una pipeline su un commit di un repository.", "POST", "/v1/runs", {"repo_id": REPO, "commit": s("sha del commit"), "pipeline": s("file della pipeline", default=".aegis.yml")}, ["repo_id", "commit"], "run:create"),
    T("retry_job", "Rilancia un job fallito di una pipeline.", "POST", "/v1/runs/{run_id}/jobs/{job}/retry", {"run_id": s("id del run"), "job": s("nome del job")}, ["run_id", "job"], "run:create"),
    T("list_findings", "Vulnerabilità e problemi di sicurezza di un progetto.", "GET", "/v1/projects/{project}/findings", {"project": PRJ, "status": s("open | triaged | ... (opzionale)")}, ["project"], "finding:read"),
    T("get_finding", "Dettaglio di un problema di sicurezza.", "GET", "/v1/findings/{finding_id}", {"finding_id": s("id")}, ["finding_id"], "finding:read"),
    T("triage_finding", "Gestisce un problema di sicurezza (assign, ecc. secondo la API).", "POST", "/v1/findings/{finding_id}/triage", {"finding_id": s("id"), "action": s("azione, es. assign"), "assignee": s("a chi assegnarlo"), "reason": s("motivo")}, ["finding_id", "action"], "finding:triage"),
    T("list_environments", "Ambienti di un progetto (collaudo, produzione…) e il loro stato.", "GET", "/v1/projects/{project}/environments", {"project": PRJ}, ["project"], "env:read"),
    T("list_releases", "Release di un progetto.", "GET", "/v1/projects/{project}/releases", {"project": PRJ}, ["project"], "release:read"),
    T("list_promotions", "Promozioni (release verso un ambiente) e il loro stato.", "GET", "/v1/projects/{project}/promotions", {"project": PRJ}, ["project"], "release:read"),
    T("quick_release", "Crea la release dall'ultimo codice integrato e già verificato e, se indicato l'ambiente, ne chiede la promozione. L'approvazione in produzione richiede sempre una persona con il suo codice MFA.",
      "POST", "/v1/projects/{project}/quick-release", {"project": PRJ, "run_id": s("run da rilasciare (default: l'ultimo riuscito)"), "version": s("versione (default: la prossima)"), "env_id": s("ambiente in cui promuovere")}, ["project"], "release:create"),
    T("request_promotion", "Chiede la promozione di una release verso un ambiente.", "POST", "/v1/promotions", {"release_id": s("id della release"), "env_id": s("id dell'ambiente")}, ["release_id", "env_id"], "promote:request"),
    T("api_get", "Lettura generica (solo GET) di un'altra risorsa della API, per esplorare ciò che gli altri strumenti non coprono. Rispetta i tuoi permessi.", "GET*", "", {"path": s("percorso che inizia con /v1/"), "query": {"type": "object", "additionalProperties": {"type": "string"}}}, ["path"]),
]
BY_NAME = {t.name: t for t in TOOLS}
SAFE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,120}")
PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
INSTRUCTIONS = ("Sei un assistente AI delegato che lavora nella piattaforma Aegis con un'identità propria e ruoli limitati. Parti da whoami e project_overview. "
                "Regole: non scrivere mai direttamente su main: crea un ramo con commit_files, apri una merge request (create_merge_request), lancia validate_merge_request e leggi i risultati; "
                "ciò che scrivi tu non lo approvi tu. Le approvazioni di produzione e le decisioni di sicurezza spettano alle persone: se uno strumento risponde 403/409, spiega il motivo alla persona invece di aggirarlo. "
                "Ogni tua azione è registrata nell'audit a tuo nome.")

_hits = collections.defaultdict(collections.deque)
def _rate_ok(key):
    q = _hits[key]; t = time.monotonic()
    while q and t - q[0] > 60: q.popleft()
    if len(q) >= RATE_PER_MIN: return False
    q.append(t); return True

def _visible(ctx, t):
    if t.perm is None: return True
    have = set()
    for b in ctx.bindings(): have |= ROLE_PERMS.get(b["role"], set())
    return any(perm_match(have, p) for p in ([t.perm] if isinstance(t.perm, str) else t.perm))

def _ok(i, result): return {"jsonrpc": "2.0", "id": i, "result": result}
def _err(i, code, msg): return {"jsonrpc": "2.0", "id": i, "error": {"code": code, "message": msg}}
def _text(txt, is_err=False):
    if len(txt) > OUT_LIMIT: txt = txt[:OUT_LIMIT] + f"\n… [risposta troncata a {OUT_LIMIT} caratteri: restringi la richiesta]"
    return {"content": [{"type": "text", "text": txt}], "isError": is_err}

HINTS = {403: "Non hai il permesso (il tuo ruolo non lo consente): non cercare scorciatoie, chiedi alla persona che ti ha delegato.", 404: "Non esiste o non è visibile alla tua identità.",
         409: "Il sistema lo impedisce per una regola di processo o per uno stato incompatibile: leggi il messaggio.", 422: "Parametri non validi: correggili."}

def _git_remote(ctx, request, a):
    r = ctx.one("select r.name, p.slug, p.id pid, t.name tenant from repos r join projects p on p.id=r.project_id join tenants t on t.id=r.tenant_id where r.id=%s and r.tenant_id=%s", (a["repo_id"], ctx.tenant_id)) \
        if SAFE.fullmatch(a["repo_id"]) and re.fullmatch(r"[0-9a-f-]{36}", a["repo_id"]) else None
    if not r or not ctx.can("repo:read", r["pid"]): return _text("repository non trovato o non visibile", True)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "localhost"
    scheme = request.headers.get("x-forwarded-proto") or request.url.scheme; url = f"{scheme}://{host}/git/{r['tenant']}/{r['slug']}/{r['name']}.git"
    return _text(json.dumps({"url": url, "clone": f'git -c http.extraHeader="Authorization: Bearer $AEGIS_TOKEN" clone {url}',
                             "nota": "AEGIS_TOKEN è lo stesso token del server MCP. Non scrivere il token nell'URL né in file del repository. I rami protetti accettano solo merge request.",
                             "scrittura": "ammessa" if ctx.can("repo:write", r["pid"]) else "non consentita al tuo ruolo"}, ensure_ascii=False))

async def _loop(request, method, path, query=None, body=None, corr=None):
    from .main import app
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 0)), base_url="http://aegis.internal", timeout=300,
                                 headers={"Authorization": request.headers["authorization"], "X-Correlation-Id": corr, "Idempotency-Key": "mcp-" + sha256(canon([method, path, body]))}) as c:
        return await c.request(method, path, params=query, json=body)

def _summ(args):
    out = {}
    for k, v in args.items():
        out[k] = {"file": sorted(v)[:20]} if k == "files" and isinstance(v, dict) else (v if isinstance(v, (int, float, bool, type(None))) else str(v)[:120])
    return out

async def _call_tool(request, ctx, name, args, corr):
    t = BY_NAME.get(name)
    if not t or not _visible(ctx, t): return _text(f"strumento sconosciuto o non disponibile per i tuoi ruoli: {name}", True), 404
    if not isinstance(args, dict): return _text("arguments deve essere un oggetto", True), 422
    unknown = [k for k in args if k not in t.props]
    if unknown: return _text(f"parametri sconosciuti: {', '.join(unknown)}", True), 422
    missing = [k for k in t.req if args.get(k) in (None, "")]
    if missing: return _text(f"parametri obbligatori mancanti: {', '.join(missing)}", True), 422
    if t.method == "LOCAL": return await run_in_threadpool(_git_remote, ctx, request, args), 200
    path, query, body, rest = t.path, None, None, dict(args)
    if t.method == "GET*":
        pth = str(args["path"])
        if not pth.startswith("/v1/") or any(x in pth for x in ("..", "?", "#", "\\", "//")) or any(ord(ch) < 32 for ch in pth): return _text("path non consentito: deve iniziare con /v1/ e non contenere .. ? #", True), 422
        path, query = pth, {k: str(v) for k, v in (args.get("query") or {}).items()}; method = "GET"
    else:
        method = t.method
        for k in re.findall(r"{(\w+)}", t.path):
            v = str(rest.pop(k, ""))
            if not SAFE.fullmatch(v): return _text(f"valore non valido per {k}", True), 422
            path = path.replace("{" + k + "}", quote(v, safe=""))
        if method == "GET": query = {k: v for k, v in rest.items() if v is not None}
        else: body = {k: v for k, v in rest.items() if v is not None}
    try: r = await _loop(request, method, path, query, body, corr)
    except Exception as e: return _text(f"errore interno: {e}", True), 500
    try: data = r.json()
    except Exception: data = r.text
    if r.status_code >= 400:
        det = data.get("detail", data) if isinstance(data, dict) else data
        return _text(f"HTTP {r.status_code}: {det if isinstance(det, str) else json.dumps(det, ensure_ascii=False)}\n{HINTS.get(r.status_code, '')}".strip(), True), r.status_code
    return _text(data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, separators=(",", ":"))), r.status_code

def _audit_call(ctx, name, args, status, ms, owner):
    ctx.audit("mcp.tool", "tool", name, outcome="ok" if status < 400 else ("denied" if status in (401, 403) else "error"), detail={"tool": name, "args": _summ(args if isinstance(args, dict) else {}), "http": status, "ms": ms, "delegated_by": owner}, durable=status in (401, 403))

async def _handle(request, ctx, msg, corr, owner):
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0": return _err(None, -32600, "richiesta JSON-RPC non valida")
    m, i = msg.get("method"), msg.get("id")
    if m is None or i is None: return None                                     # notifiche e risposte: nessun riscontro
    if m == "initialize":
        want = (msg.get("params") or {}).get("protocolVersion")
        return _ok(i, {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0], "capabilities": {"tools": {"listChanged": False}}, "serverInfo": {"name": "aegis", "version": "1.0"}, "instructions": INSTRUCTIONS})
    if m == "ping": return _ok(i, {})
    if m == "tools/list":
        return _ok(i, {"tools": [{"name": t.name, "description": t.desc, "inputSchema": t.schema()} for t in TOOLS if _visible(ctx, t)]})
    if m == "tools/call":
        p = msg.get("params") or {}; name, args = p.get("name"), p.get("arguments") or {}
        if not isinstance(name, str): return _err(i, -32602, "name mancante")
        if not _rate_ok(str(ctx.uid)): return _ok(i, _text(f"troppe richieste: massimo {RATE_PER_MIN} al minuto. Rallenta.", True))
        t0 = time.monotonic(); res, status = await _call_tool(request, ctx, name, args, corr)
        await run_in_threadpool(_audit_call, ctx, name, args, status, int((time.monotonic() - t0) * 1000), owner); return _ok(i, res)
    return _err(i, -32601, f"metodo non supportato: {m}")

@router.post("/mcp")
async def mcp(request: Request):
    ctx = await run_in_threadpool(authenticate, request)
    try:
        if ctx.user["kind"] != "ai":
            ctx.audit("mcp.denied", "user", ctx.uid, outcome="denied", detail={"reason": "non è un'identità AI"}, durable=True); await run_in_threadpool(finalize, ctx, False)
            return JSONResponse({"error": "questo endpoint accetta solo il token di un assistente AI (crealo da «Assistente AI» nella console)"}, 403)
        try: payload = json.loads(await request.body())
        except Exception: return JSONResponse(_err(None, -32700, "JSON non valido"), 400)
        owner = (await run_in_threadpool(ctx.one, "select o.username from ai_agents a join users o on o.id=a.owner_id where a.user_id=%s", (ctx.uid,)))["username"]
        corr = ctx.correlation_id
        batch = isinstance(payload, list)
        if batch and len(payload) > 20: return JSONResponse(_err(None, -32600, "batch troppo grande"), 400)
        if any(isinstance(x, dict) and x.get("method") == "initialize" for x in (payload if batch else [payload])):
            ctx.audit("mcp.session", "user", ctx.uid, detail={"client": (payload[0] if batch else payload).get("params", {}).get("clientInfo"), "delegated_by": owner})
        outs = [o for o in [await _handle(request, ctx, m, corr, owner) for m in (payload if batch else [payload])] if o is not None]
        if not outs: return Response(status_code=202)
        return JSONResponse(outs if batch else outs[0])
    finally:
        await run_in_threadpool(finalize, ctx, True)

@router.get("/mcp", include_in_schema=False)
def mcp_get(): return Response(status_code=405, headers={"Allow": "POST"})
@router.delete("/mcp", include_in_schema=False)
def mcp_delete(): return Response(status_code=405, headers={"Allow": "POST"})
