"""Quality: JUnit/coverage ingestion, static analysis, duplication, coverage on changed lines (QA-01)."""
import ast, hashlib, json, re, subprocess
from defusedxml import ElementTree as ET
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from .core import AegisRoute, Ctx, ctx_dep
from .db import J
from .iam import jsonable
from .scm import git

router = APIRouter(route_class=AegisRoute)

def parse_junit(xml):
    root = ET.fromstring(xml)
    suites = [root] if root.tag == "testsuite" else root.findall(".//testsuite")
    t = f = e = s = 0; cases = []
    for su in suites:
        for c in su.findall("testcase"):
            st = "passed"
            if c.find("failure") is not None: st = "failed"; f += 1
            elif c.find("error") is not None: st = "error"; e += 1
            elif c.find("skipped") is not None: st = "skipped"; s += 1
            t += 1; cases.append({"name": f"{c.get('classname','')}.{c.get('name','')}", "status": st})
    return {"tests": t, "failures": f, "errors": e, "skipped": s, "cases": cases[:2000]}

def parse_coverage(text, fmt=None):
    """Normalize to {file: {line: hits}} from lcov, cobertura XML or JSON."""
    text = text.strip()
    if fmt == "json" or text.startswith("{"):
        d = json.loads(text); return {f: {int(k): int(v) for k, v in lines.items()} for f, lines in d.items()}
    if fmt == "cobertura" or text.startswith("<"):
        root = ET.fromstring(text); out = {}
        for c in root.iter("class"):
            fn = c.get("filename"); out.setdefault(fn, {})
            for ln in c.iter("line"): out[fn][int(ln.get("number"))] = int(ln.get("hits", 0))
        return out
    out, cur = {}, None
    for ln in text.splitlines():
        if ln.startswith("SF:"): cur = ln[3:].strip(); out.setdefault(cur, {})
        elif ln.startswith("DA:") and cur is not None:
            n, h = ln[3:].split(",")[:2]; out[cur][int(n)] = int(h)
    return out

def ingest(ctx, run, attempt, junit, coverage, fmt, analyzers):
    j = c = None
    try:
        if junit: j = parse_junit(junit)
        if coverage: c = parse_coverage(coverage, fmt)
    except Exception as e:
        ctx.audit("qa.parse_error", "attempt", attempt["id"], outcome="failed", detail={"error": str(e)[:200]})
    if j or c or analyzers:
        ctx.x("insert into test_results(tenant_id,run_id,attempt_id,junit,coverage,analyzer) values (%s,%s,%s,%s,%s,%s)", (ctx.tenant_id, run["id"], attempt["id"], J(j) if j else None, J(c) if c else None, J(normalize(analyzers)) if analyzers else None))

def normalize(items):
    return [{"tool": i.get("tool", "external"), "rule": i.get("rule", "unknown"), "file": i.get("file"), "line": int(i.get("line", 0) or 0),
             "severity": {"blocker": "critical", "crit": "critical", "major": "high", "minor": "low"}.get(str(i.get("severity", "medium")).lower(), str(i.get("severity", "medium")).lower()),
             "message": i.get("message", "")} for i in items]

# ---------- built-in static analysis (Python, JavaScript/TypeScript)
class PyVisitor(ast.NodeVisitor):
    def __init__(self, fn): self.fn, self.out = fn, []
    def add(self, node, rule, sev, msg): self.out.append({"tool": "aegis-static", "rule": rule, "file": self.fn, "line": node.lineno, "severity": sev, "message": msg})
    def visit_ExceptHandler(self, n):
        if n.type is None: self.add(n, "PY001", "medium", "except generico senza tipo")
        self.generic_visit(n)
    def visit_Call(self, n):
        f = n.func; name = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else "")
        if name in ("eval", "exec"): self.add(n, "PY002", "critical", f"uso di {name}()")
        if name in ("run", "call", "Popen", "check_output") and any(k.arg == "shell" and getattr(k.value, "value", False) is True for k in n.keywords): self.add(n, "PY006", "high", "subprocess con shell=True")
        if name == "load" and isinstance(f, ast.Attribute) and getattr(f.value, "id", "") == "yaml" and not any(k.arg == "Loader" for k in n.keywords): self.add(n, "PY007", "critical", "yaml.load non sicuro")
        self.generic_visit(n)
    def visit_FunctionDef(self, n):
        for d in n.args.defaults:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)): self.add(n, "PY003", "low", "argomento di default mutabile")
        self.generic_visit(n)

JS_RULES = [("JS001", r"\beval\s*\(", "critical", "uso di eval()"), ("JS003", r"\.innerHTML\s*=", "high", "assegnazione a innerHTML (XSS)"),
            ("JS004", r"\bconsole\.log\(", "low", "console.log residuo"), ("JS005", r"\bvar\s+\w", "low", "uso di var")]

def analyze_files(files: dict[str, str]):
    issues = []
    for fn, text in files.items():
        if fn.endswith(".py"):
            try: v = PyVisitor(fn); v.visit(ast.parse(text)); issues += v.out
            except SyntaxError as e: issues.append({"tool": "aegis-static", "rule": "PY000", "file": fn, "line": e.lineno or 0, "severity": "high", "message": "errore di sintassi"})
        elif fn.endswith((".js", ".ts", ".jsx", ".tsx")):
            for i, ln in enumerate(text.splitlines(), 1):
                for rule, rx, sev, msg in JS_RULES:
                    if re.search(rx, ln): issues.append({"tool": "aegis-static", "rule": rule, "file": fn, "line": i, "severity": sev, "message": msg})
    return issues

def duplication(files, window=6):
    seen, dup_lines, total = {}, 0, 0
    for fn, text in files.items():
        lines = [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith(("#", "//"))]
        total += len(lines); cur = set()
        for i in range(len(lines) - window + 1):
            h = hashlib.sha1("\n".join(lines[i:i + window]).encode()).hexdigest()
            if h in seen and seen[h][0] != fn or (h in seen and seen[h][1] != i): cur.update(range(i, i + window))
            else: seen[h] = (fn, i)
        dup_lines += len(cur)
    return {"duplicated_lines": dup_lines, "total_lines": total, "percent": round(100 * dup_lines / total, 2) if total else 0.0}

def changed_lines(repo_path, base, commit):
    args = ["diff", "-U0", "--no-color", f"{base}..{commit}"] if base else ["show", "-U0", "--format=", "--no-color", commit]
    out = git(repo_path, *args, check=False); res, cur = {}, None
    for ln in out.splitlines():
        if ln.startswith("+++ b/"): cur = ln[6:]; res.setdefault(cur, set())
        elif ln.startswith("@@") and cur:
            m = re.search(r"\+(\d+)(?:,(\d+))?", ln); start, cnt = int(m.group(1)), int(m.group(2) or 1)
            res[cur].update(range(start, start + cnt))
    return res

def diff_coverage(coverage, changed, threshold=80, on_zero="pass"):
    """Tri-state: no report → indeterminate; zero eligible lines → profile decision; else percent on executable changed lines."""
    if coverage is None: return {"state": "indeterminate", "reason": "report di copertura assente", "percent": None, "covered": 0, "eligible": 0}
    cov = {}
    for f, lines in coverage.items(): cov[f.lstrip("./")] = lines
    eligible = covered = 0
    for f, lines in changed.items():
        for n in lines:
            hits = (cov.get(f) or {}).get(n)
            if hits is None: continue          # not executable
            eligible += 1; covered += 1 if hits > 0 else 0
    if eligible == 0:
        return {"state": {"pass": "pass", "fail": "fail"}.get(on_zero, "indeterminate"), "reason": f"nessuna riga eleggibile (criterio del profilo: {on_zero})", "percent": None, "covered": 0, "eligible": 0}
    pct = round(100 * covered / eligible, 2)
    return {"state": "pass" if pct >= threshold else "fail", "percent": pct, "covered": covered, "eligible": eligible, "threshold": threshold, "reason": "" if pct >= threshold else f"copertura {pct}% < {threshold}%"}

def repo_files(path, commit, exts=(".py", ".js", ".ts", ".jsx", ".tsx")):
    out = {}
    for f in git(path, "ls-tree", "-r", "--name-only", commit).splitlines():
        if f.endswith(exts): out[f] = git(path, "show", f"{commit}:{f}", check=False)
    return out

def evaluate_run(ctx, run, base=None):
    r = ctx.one("select * from repos where id=%s", (run["repo_id"],)); proj = ctx.one("select * from projects where id=%s", (run["project_id"],))
    prof = (proj["profile"] or {}).get("quality", {})
    if base is None:
        ps = git(r["path"], "rev-list", "--parents", "-n1", run["commit"]).split()[1:]; base = ps[0] if ps else None
    files = repo_files(r["path"], run["commit"]); issues = analyze_files(files)
    for row in ctx.q("select analyzer from test_results where run_id=%s and analyzer is not null", (run["id"],)): issues += row["analyzer"]
    cov_rows = ctx.q("select coverage from test_results where run_id=%s and coverage is not null order by id", (run["id"],))
    cov = None
    if cov_rows:
        cov = {}
        for row in cov_rows:
            for f, lines in row["coverage"].items(): cov.setdefault(f, {}).update({int(k): v for k, v in lines.items()})
    cc = diff_coverage(cov, changed_lines(r["path"], base, run["commit"]), prof.get("coverage_threshold", 80), prof.get("on_zero_eligible", "pass"))
    dup = duplication(files)
    res = {"issues_total": len(issues), "by_severity": {}, "coverage_new_code": cc, "duplication": dup, "base": base}
    for i in issues: res["by_severity"][i["severity"]] = res["by_severity"].get(i["severity"], 0) + 1
    ctx.x("insert into quality_results(tenant_id,run_id,project_id,commit,base,issues,coverage) values (%s,%s,%s,%s,%s,%s,%s)", (ctx.tenant_id, run["id"], run["project_id"], run["commit"], base, J(issues), J(cc)))
    ctx.audit("qa.evaluated", "run", run["id"], detail={"coverage_state": cc["state"], "issues": len(issues)}, scope=str(run["project_id"]))
    return {**res, "issues": issues[:500]}

def latest_gate(ctx, run_id):
    return ctx.one("select * from quality_results where run_id=%s order by created_at desc limit 1", (run_id,))

@router.post("/v1/runs/{rid}/quality")
def post_quality(rid: str, base: str | None = None, ctx: Ctx = Depends(ctx_dep)):
    run = ctx.one("select * from runs where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not run: ctx.not_found("run")
    ctx.require("run:read", run["project_id"]); return jsonable(evaluate_run(ctx, run, base))

@router.get("/v1/runs/{rid}/quality")
def get_quality(rid: str, ctx: Ctx = Depends(ctx_dep)):
    q = ctx.one("select * from quality_results where run_id=%s and tenant_id=%s order by created_at desc limit 1", (rid, ctx.tenant_id))
    if not q: ctx.not_found("risultato qualità")
    ctx.require("quality:read", q["project_id"]); return jsonable(q)

@router.get("/v1/runs/{rid}/tests")
def get_tests(rid: str, ctx: Ctx = Depends(ctx_dep)):
    run = ctx.one("select * from runs where id=%s and tenant_id=%s", (rid, ctx.tenant_id))
    if not run: ctx.not_found("run")
    ctx.require("run:read", run["project_id"])
    return jsonable([{"attempt_id": r["attempt_id"], "junit": r["junit"]} for r in ctx.q("select attempt_id, junit from test_results where run_id=%s and junit is not null", (rid,))])
