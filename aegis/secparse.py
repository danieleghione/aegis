"""Lettura dei rapporti degli strumenti di sicurezza (anche esterni): ogni formato è ridotto a un elenco di voci normalizzate
{kind, component, version, identifier, severity, title, path, line, fix?, fp?}, che la piattaforma registra come finding con le stesse regole di sempre (deduplica, SLA, policy).
Formati: SARIF 2.1.0 (SAST, segreti, IaC...), Trivy (JSON), Grype (JSON), generico (schema semplice della piattaforma). Più il feed delle vulnerabilità in formato OSV."""
import hashlib, json

SEVERITIES = ("critical", "high", "medium", "low", "info")
FORMATS = {"bandit": "Bandit — rapporto JSON (analisi statica Python)", "pip-audit": "pip-audit — rapporto JSON (dipendenze Python)", "sarif": "SARIF 2.1.0 (analisi del codice, segreti, infrastruttura come codice…)", "trivy": "Trivy — rapporto JSON (immagini, dipendenze, configurazione, segreti)",
           "grype": "Grype — rapporto JSON (dipendenze e immagini)", "generic": "Generico — JSON semplice della piattaforma (per strumenti propri)"}
KINDS = {"sast": "Analisi statica del codice (SAST)", "sca": "Dipendenze e CVE (SCA)", "secret": "Ricerca di segreti", "config": "Configurazione e infrastruttura (IaC)", "container": "Immagini dei container", "dast": "Analisi dinamica (DAST)"}
ITEM_KIND = {"sast": "sast", "sca": "dependency", "secret": "secret", "config": "config", "container": "dependency", "dast": "dast"}
DEFAULT_MAP = {"critical": "critical", "high": "high", "medium": "medium", "moderate": "medium", "low": "low", "negligible": "low", "minor": "low", "info": "info", "informational": "info", "unknown": "low", "none": "info",
               "error": "high", "warning": "medium", "note": "low", "blocker": "critical", "major": "high"}
MAX_ITEMS = 20000

class ReportError(ValueError): pass

def sev(raw, custom=None, default="low"):
    k = str(raw or "").strip().lower()
    if custom and k in {x.lower() for x in custom}: k = {x.lower(): v for x, v in custom.items()}[k]
    if k in SEVERITIES: return k
    return DEFAULT_MAP.get(k, default)

def cvss_sev(score):
    try: s = float(score)
    except (TypeError, ValueError): return None
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low" if s > 0 else "info"

def _fp(*parts): return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:12]      # impronta di ciò che si è trovato: il valore dei segreti non si conserva mai

def parse_sarif(doc, kind="sast", smap=None):
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list): raise ReportError("non è un rapporto SARIF: manca «runs»")
    items = []; ik = ITEM_KIND.get(kind, "sast")
    for run in doc["runs"]:
        rules = {r.get("id"): r for r in (((run.get("tool") or {}).get("driver") or {}).get("rules") or []) if isinstance(r, dict)}
        for res in run.get("results") or []:
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or "regola-sconosciuta"; rule = rules.get(rid, {})
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
            s = cvss_sev(props.get("security-severity")) or sev(res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning", smap, "medium")
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {}); path = (loc.get("artifactLocation") or {}).get("uri") or ""; line = (loc.get("region") or {}).get("startLine") or 0
            title = (res.get("message") or {}).get("text") or (rule.get("shortDescription") or {}).get("text") or rid
            it = {"kind": ik, "component": path or rid, "version": None, "identifier": rid, "severity": s, "title": str(title)[:300], "path": path or None, "line": int(line or 0)}
            if ik == "secret": it["fp"] = _fp(rid, path, line)
            items.append(it)
    return items

def parse_trivy(doc, kind=None, smap=None):
    if not isinstance(doc, dict) or "Results" not in doc: raise ReportError("non è un rapporto Trivy: manca «Results»")
    items = []
    for r in doc.get("Results") or []:
        target = r.get("Target") or ""
        for v in r.get("Vulnerabilities") or []:
            items.append({"kind": "dependency", "component": v.get("PkgName") or "?", "version": v.get("InstalledVersion"), "identifier": v.get("VulnerabilityID") or "?", "severity": sev(v.get("Severity"), smap),
                          "title": (v.get("Title") or v.get("Description") or v.get("VulnerabilityID") or "")[:300], "path": target or None, "line": 0, "fixed": v.get("FixedVersion")})
        for m in r.get("Misconfigurations") or []:
            items.append({"kind": "config", "component": target or "?", "version": None, "identifier": m.get("ID") or m.get("AVDID") or "?", "severity": sev(m.get("Severity"), smap),
                          "title": (m.get("Title") or m.get("Message") or "")[:300], "path": target or None, "line": int(((m.get("CauseMetadata") or {}).get("StartLine")) or 0)})
        for s_ in r.get("Secrets") or []:
            items.append({"kind": "secret", "component": target or "?", "version": None, "identifier": s_.get("RuleID") or "secret", "severity": sev(s_.get("Severity"), smap, "high"),
                          "title": (s_.get("Title") or "segreto esposto")[:300], "path": target or None, "line": int(s_.get("StartLine") or 0), "fp": _fp(s_.get("RuleID"), target, s_.get("StartLine"))})
    return items

def parse_grype(doc, kind=None, smap=None):
    if not isinstance(doc, dict) or "matches" not in doc: raise ReportError("non è un rapporto Grype: manca «matches»")
    items = []
    for m in doc.get("matches") or []:
        v = m.get("vulnerability") or {}; a = m.get("artifact") or {}; fix = (v.get("fix") or {}).get("versions") or []
        loc = ((a.get("locations") or [{}])[0] or {}).get("path")
        items.append({"kind": "dependency", "component": a.get("name") or "?", "version": a.get("version"), "identifier": v.get("id") or "?", "severity": sev(v.get("severity"), smap),
                      "title": (v.get("description") or v.get("id") or "")[:300], "path": loc, "line": 0, "fixed": fix[0] if fix else None})
    return items

def parse_generic(doc, kind="sast", smap=None):
    rows = doc.get("findings") if isinstance(doc, dict) else doc
    if not isinstance(rows, list): raise ReportError("formato generico: serve un elenco «findings»")
    items = []; ik = ITEM_KIND.get(kind, "sast")
    for r in rows:
        if not isinstance(r, dict) or not r.get("identifier"): raise ReportError("ogni voce deve avere almeno «identifier»")
        it = {"kind": r.get("kind") or ik, "component": str(r.get("component") or r.get("path") or r["identifier"]), "version": r.get("version"), "identifier": str(r["identifier"]), "severity": sev(r.get("severity"), smap),
              "title": str(r.get("title") or r["identifier"])[:300], "path": r.get("path"), "line": int(r.get("line") or 0)}
        if r.get("fixed"): it["fixed"] = r["fixed"]
        if it["kind"] == "secret": it["fp"] = _fp(it["identifier"], it["path"], it["line"])
        items.append(it)
    return items

def parse_bandit(doc, kind=None, smap=None):
    if not isinstance(doc, dict) or "results" not in doc: raise ReportError("non è un rapporto Bandit: manca «results»")
    items = []
    for r in doc.get("results") or []:
        path = str(r.get("filename") or "").removeprefix("./")
        items.append({"kind": "sast", "component": path or "?", "version": None, "identifier": r.get("test_id") or "?", "severity": sev(r.get("issue_severity"), smap),
                      "title": f"{r.get('test_name') or ''}: {r.get('issue_text') or ''}".strip(": ")[:300], "path": path or None, "line": int(r.get("line_number") or 0)})
    return items

def parse_pip_audit(doc, kind=None, smap=None):
    deps = doc.get("dependencies") if isinstance(doc, dict) else None
    if not isinstance(deps, list): raise ReportError("non è un rapporto pip-audit: manca «dependencies»")
    items = []
    for d in deps:
        for v in d.get("vulns") or []:
            ident = next((a for a in (v.get("aliases") or []) if str(a).startswith("CVE-")), v.get("id") or "?")
            items.append({"kind": "dependency", "component": d.get("name") or "?", "version": d.get("version"), "identifier": ident, "severity": sev(v.get("severity"), smap, "medium"),       # pip-audit non dà la gravità: «media», o quella della mappa dello strumento
                          "title": (v.get("description") or v.get("id") or ident)[:300], "path": None, "line": 0, "fixed": (v.get("fix_versions") or [None])[0]})
    return items

PARSERS = {"bandit": parse_bandit, "pip-audit": parse_pip_audit, "sarif": parse_sarif, "trivy": parse_trivy, "grype": parse_grype, "generic": parse_generic}

def parse_report(fmt, doc, kind="sast", smap=None):
    if fmt not in PARSERS: raise ReportError(f"formato sconosciuto: {fmt}")
    if isinstance(doc, (str, bytes)):
        try: doc = json.loads(doc)
        except Exception: raise ReportError("il rapporto non è un JSON valido")
    items = PARSERS[fmt](doc, kind, smap)
    if len(items) > MAX_ITEMS: raise ReportError(f"rapporto troppo grande: più di {MAX_ITEMS} voci")
    return items

# ---------- feed delle vulnerabilità
def parse_osv(doc):
    """Avvisi in formato OSV (osv.dev): un oggetto, un elenco, o {vulns: [...]}. Un avviso per ogni pacchetto interessato e per ogni intervallo corretto."""
    rows = doc if isinstance(doc, list) else (doc.get("vulns") if isinstance(doc, dict) and "vulns" in doc else [doc])
    out = []
    for v in rows:
        if not isinstance(v, dict) or not v.get("id"): raise ReportError("avviso OSV senza «id»")
        ident = next((a for a in (v.get("aliases") or []) if str(a).startswith("CVE-")), v["id"]); s = sev((v.get("database_specific") or {}).get("severity"), None, "")
        if not s:
            for x in v.get("severity") or []:
                s = cvss_sev(x.get("score")) if str(x.get("score", "")).replace(".", "", 1).isdigit() else s
        for aff in v.get("affected") or []:
            pk = aff.get("package") or {}; name = pk.get("name")
            if not name: continue
            for rg in aff.get("ranges") or []:
                intro = fixed = None
                for ev in rg.get("events") or []:
                    if "introduced" in ev: intro = ev["introduced"] if ev["introduced"] != "0" else None
                    if "fixed" in ev: fixed = ev["fixed"]
                out.append({"ecosystem": (pk.get("ecosystem") or "").lower() or None, "package": name, "introduced": intro, "fixed": fixed, "identifier": ident, "severity": s or "medium", "summary": (v.get("summary") or v.get("details") or ident)[:300]})
    return out

# Impostazioni pronte degli strumenti più comuni: si scelgono dalla pagina Cybersecurity e si possono modificare. «network» dice se lo strumento ha bisogno della rete (banche dati online).
PRESETS = [
    {"id": "bandit", "name": "bandit", "label": "Bandit — analisi statica del codice Python", "kind": "sast", "format": "bandit", "binary": "bandit", "network": "none", "timeout_s": 300, "bundled": True,
     "command": 'bandit -q -r . -f json -o "$REPORT" -x ./tests,./.git || test -s "$REPORT"', "note": "Incluso nei runner della piattaforma: funziona senza rete."},
    {"id": "pip-audit", "name": "pip-audit", "label": "pip-audit — vulnerabilità delle dipendenze Python", "kind": "sca", "format": "pip-audit", "binary": "pip-audit", "network": "egress", "timeout_s": 300, "bundled": True,
     "command": "if [ -f requirements.txt ]; then pip-audit -r requirements.txt -f json -o \"$REPORT\" --progress-spinner off || test -s \"$REPORT\"; else echo '{\"dependencies\": []}' > \"$REPORT\"; fi", "note": "Incluso nei runner. Interroga il database delle vulnerabilità di PyPI: serve la rete."},
    {"id": "semgrep", "name": "semgrep", "label": "Semgrep — analisi statica multilingua", "kind": "sast", "format": "sarif", "binary": "semgrep", "network": "egress", "timeout_s": 600, "bundled": False,
     "command": 'semgrep scan --config auto --sarif --output "$REPORT" . || test -s "$REPORT"', "note": "Da installare nel runner (pip install semgrep). Scarica le regole: serve la rete."},
    {"id": "trivy", "name": "trivy", "label": "Trivy — dipendenze, configurazione e segreti", "kind": "container", "format": "trivy", "binary": "trivy", "network": "egress", "timeout_s": 600, "bundled": False,
     "command": 'trivy fs --quiet --format json --output "$REPORT" .', "note": "Da installare nel runner. Scarica il suo database: serve la rete (o un mirror interno)."},
    {"id": "grype", "name": "grype", "label": "Grype — vulnerabilità delle dipendenze", "kind": "sca", "format": "grype", "binary": "grype", "network": "egress", "timeout_s": 600, "bundled": False,
     "command": 'grype dir:. -o json > "$REPORT"', "note": "Da installare nel runner. Scarica il suo database: serve la rete."},
    {"id": "gitleaks", "name": "gitleaks", "label": "Gitleaks — segreti nel codice", "kind": "secret", "format": "sarif", "binary": "gitleaks", "network": "none", "timeout_s": 300, "bundled": False,
     "command": 'gitleaks detect --no-git --report-format sarif --report-path "$REPORT" . || test -s "$REPORT"', "note": "Da installare nel runner. Funziona senza rete."},
]
