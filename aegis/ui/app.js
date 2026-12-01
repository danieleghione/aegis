'use strict';
/* Aegis — console web. Tutto ciò che fa la CLI si può fare da qui: stesse API, stessi controlli lato server. */
const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const S = { token: sessionStorage.getItem('aegis_token'), tenant: sessionStorage.getItem('aegis_tenant'), project: sessionStorage.getItem('aegis_project'), view: (location.hash.slice(2) || 'home').split('/')[0], route: location.hash.slice(2).split('/').slice(1).join('/'), me: null, result: null, code: {}, plans: {} };
const ROLE_LABEL = { developer: 'Sviluppatore — scrive codice, apre merge request, lancia pipeline', reviewer: 'Revisore — approva il codice', release_manager: 'Responsabile del rilascio — crea release, richiede e approva promozioni', security: 'Security — policy, feed vulnerabilità, deroghe', operations: 'Operations — ambienti, rollback, infrastruttura, host', auditor: 'Auditor — sola lettura: audit, fascicoli, tracciabilità', signer: 'Firmatario — custodia delle chiavi (identità separata)', admin: 'Amministratore — utenti e configurazione' };
const DEFAULT_RULES = [{ id: 'tests', type: 'tests_passed', mandatory: true }, { id: 'coverage', type: 'min_coverage_new_code', value: 80, mandatory: true }, { id: 'critical-findings', type: 'max_open_findings', severity: 'critical', value: 0, mandatory: true }, { id: 'feed-fresh', type: 'feed_max_age_hours', value: 24, mandatory: true }, { id: 'sbom', type: 'sbom_present', mandatory: true }, { id: 'provenance', type: 'provenance_verified', mandatory: true }, { id: 'approver', type: 'distinct_approver', mandatory: true }];
const ADM_CACHE = {};      // kubeconfig amministrativo: SOLO in memoria della pagina (mai nel browser storage, mai salvato sul server); sparisce chiudendo la pagina o premendo «Dimentica»
const SAMPLE_PIPELINE = `version: 1
jobs:
  test:
    kind: test
    script:
      - python3 ci/report.py
    outputs:
      - {type: junit, path: junit.xml}
      - {type: coverage, path: coverage.lcov, format: lcov}
  build:
    kind: publish
    only: [trusted]
    needs: [test]
    pool: trusted
    script:
      - mkdir -p dist/www && cp /bin/busybox dist/busybox && cp app.py dist/ && printf '<h1>NOME-PROGETTO</h1><p>commit %s</p>\\n' "$AEGIS_COMMIT" > dist/www/index.html
      - D=$(aegis oci-push NOME-PROGETTO/app dist --tag "$(echo $AEGIS_COMMIT | cut -c1-7)" --entrypoint '["/busybox","httpd","-f","-p","8080","-h","/www"]' --user 10001 --port 8080)
      - aegis publish --run "$AEGIS_RUN_ID" --digest "$D" --repo NOME-PROGETTO/app
`;
const SAMPLE_REPORT = `"""Esegue i test e produce junit.xml + coverage.lcov (solo libreria standard)."""
import os, sys, trace, unittest
import xml.etree.ElementTree as ET
root = os.getcwd(); sys.path.insert(0, root)
names = []
def flat(s):
    for t in s:
        yield from flat(t) if isinstance(t, unittest.TestSuite) else [t]
result = unittest.TestResult()
def run():
    suite = unittest.defaultTestLoader.discover("tests")
    names.extend(t.id() for t in flat(suite)); suite.run(result)
tracer = trace.Trace(count=1, trace=0, ignoredirs=[sys.prefix, sys.exec_prefix]); tracer.runfunc(run)
bad = {t.id() for t, _ in result.failures + result.errors}
ts = ET.Element("testsuite", tests=str(len(names)), failures=str(len(bad)))
for n in names:
    c = ET.SubElement(ts, "testcase", classname=n.rsplit(".", 1)[0], name=n.rsplit(".", 1)[1])
    if n in bad: ET.SubElement(c, "failure")
ET.ElementTree(ts).write("junit.xml")
counts = {(os.path.abspath(f), l): n for (f, l), n in tracer.results().counts.items()}
out = []
for path in sorted({f for f, _ in counts if f.startswith(root) and "/tests/" not in f and "/ci/" not in f}):
    out.append("SF:" + os.path.relpath(path, root))
    out += [f"DA:{n},{counts.get((path, n), 0)}" for n in sorted(trace._find_executable_linenos(path))]
    out.append("end_of_record")
open("coverage.lcov", "w").write("\\n".join(out) + "\\n")
print(f"{len(names)} test, {len(bad)} falliti"); sys.exit(1 if bad else 0)
`;

/* ---------- rete e utilità ---------- */
function fmtErr(d) {
  if (typeof d === 'string') return d;
  if (d && d.blocking) return (d.message || 'bloccato') + ': ' + d.blocking.map(b => `${b.check} → ${b.reason}`).join('; ');
  if (d && d.failures) return (d.message || 'verifica fallita') + ': ' + d.failures.map(f => f.reason || f.check).join('; ');
  if (d && d.errors) return (d.message || 'errore') + ': ' + d.errors.join('; ');
  return JSON.stringify(d);
}
async function api(m, p, b, extra) {
  const h = { 'Content-Type': 'application/json' }; if (S.token) h.Authorization = 'Bearer ' + S.token; if (extra) Object.assign(h, extra);
  const r = await fetch(p, { method: m, headers: h, body: b !== undefined && b !== null ? JSON.stringify(b) : undefined });
  let j = null; try { j = await r.json() } catch (e) { }
  if (r.status === 401 && S.token && !p.startsWith('/v1/auth/') && /token non valido|autenticazione richiesta/.test(fmtErr(j && (j.detail ?? j)))) { logout(); throw new Error('sessione scaduta: accedi di nuovo') }      // un 401 per MFA errata NON è una sessione scaduta
  if (!r.ok) { let m2 = fmtErr(j && (j.detail ?? j)); if (r.status === 403) m2 += ' — questo passo spetta a un altro profilo (vedi la guida in cima alla pagina)'; throw new Error(m2) }
  return j;
}
async function download(path, filename) {
  const r = await fetch(path, { headers: { Authorization: 'Bearer ' + S.token } }); if (!r.ok) throw new Error('download non riuscito (' + r.status + ')');
  const url = URL.createObjectURL(await r.blob()); const a = document.createElement('a'); a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
}
function toast(msg, kind = '') { const t = document.createElement('div'); t.className = 'toast ' + kind; t.textContent = msg; document.body.appendChild(t); setTimeout(() => t.remove(), kind === 'bad' ? 9000 : 4000) }
function logout() { sessionStorage.clear(); S.token = null; S.me = null; location.hash = ''; render() }
const short = (s, n = 8) => s ? String(s).slice(0, n) : '—';
const dt = s => s ? String(s).replace('T', ' ').slice(0, 19) : '—';
const pill = t => { const c = { succeeded: 'ok', verified: 'ok', Healthy: 'ok', Synced: 'ok', approve: 'ok', merged: 'ok', active: 'ok', delivered: 'ok', complete: 'ok', pass: 'ok', failed: 'bad', rejected: 'bad', Degraded: 'bad', failure: 'bad', OutOfSync: 'warn', running: 'warn', awaiting_approval: 'warn', deploying: 'warn', open: 'warn', pending_review: 'warn', incomplete: 'warn', Unknown: 'mute', blocked: 'mute', queued: 'mute', skipped: 'mute' }[t] || ''; return `<span class="pill ${c}">${esc(t)}</span>` };
const ago = s => s == null ? '—' : s < 90 ? s + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : Math.round(s / 3600) + ' h';
const blocks = list => (list || []).map(b => `<div class="block"><b>${esc(b.rule)}</b> — ${esc(b.evidence)}<br><span class="mute">Può risolvere: <b>${esc(b.resolver_role)}</b></span></div>`).join('');
const guide = (what, who, tip) => `<div class="guide"><b>A cosa serve.</b> ${what}<br><b>Chi può farlo.</b> ${who}${tip ? `<br><b>Suggerimento.</b> ${tip}` : ''}</div>`;
function setResult(title, obj) { S.result = { title, obj }; showResult() }
function showResult() { const el = $('#result'); if (!el) return; if (!S.result) { el.innerHTML = ''; return } el.innerHTML = `<div class="result"><h2>Ultimo risultato: ${esc(S.result.title)}</h2><pre>${esc(typeof S.result.obj === 'string' ? S.result.obj : JSON.stringify(S.result.obj, null, 2))}</pre></div>` }

/* ---------- moduli ---------- */
function fld(f) {
  const v = f.value ?? ''; let i;
  if (f.type === 'textarea') i = `<textarea name="${f.name}" rows="${f.rows || 5}" placeholder="${esc(f.ph || '')}">${esc(v)}</textarea>`;
  else if (f.type === 'select') i = `<select name="${f.name}">${(f.options || []).map(o => { const [val, lab] = Array.isArray(o) ? o : [o, o]; return `<option value="${esc(val)}" ${val == v ? 'selected' : ''}>${esc(lab)}</option>` }).join('')}</select>`;
  else i = `<input name="${f.name}" type="${f.type || 'text'}" value="${esc(v)}" placeholder="${esc(f.ph || '')}" ${f.req ? 'required' : ''} ${f.type === 'password' ? 'autocomplete="new-password"' : ''}>`;
  return `<label class="${f.wide ? 'wide' : ''}">${esc(f.label)}${i}${f.help ? `<small class="mute">${esc(f.help)}</small>` : ''}</label>`;
}
const F = (id, fields, label = 'Esegui') => `<form class="frm" id="${id}">${fields.map(fld).join('')}<div class="row"><button class="p" type="submit">${esc(label)}</button><span class="err" id="${id}-e"></span></div></form>`;
function onForm(id, fn) { const el = $('#' + id); if (!el) return; el.onsubmit = async e => { e.preventDefault(); $('#' + id + '-e').textContent = ''; try { await fn(Object.fromEntries(new FormData(el).entries())) } catch (err) { $('#' + id + '-e').textContent = err.message } } }
function act(sel, fn) { $$(sel).forEach(b => b.onclick = async () => { b.disabled = true; try { await fn(b); } catch (e) { toast(e.message, 'bad') } finally { b.disabled = false } }) }
const refresh = () => render(true);
const idem = p => p + '-' + Math.random().toString(36).slice(2, 10);

/* ---------- dati comuni ---------- */
const P = () => `/v1/projects/${S.project}`;
const safe = async (p, d = []) => { try { return await api('GET', p) } catch (e) { S.lerr = (S.lerr || 0) + 1; return d } };      // un errore di rete non deve sembrare «non c'è niente»: la pagina avvisa
const repos = () => safe(`${P()}/repos`), envs = () => safe(`${P()}/environments`), rels = () => safe(`${P()}/releases`);
const opts = (l, v, t) => l.map(x => [x[v], x[t]]);

/* ---------- pagine ---------- */
const VIEWS = {
  home: {
    t: 'Oggi', g: 'Per iniziare', f: async () => {
      const name = cap((S.me.username || '').split(/[.@_-]/)[0]), isAdmin = S.me.roles.some(r => r.role === 'admin');
      if (!S.project) return `<div class="hero"><h1>Ciao ${esc(name)}</h1><p>${isAdmin ? 'Si comincia da qui: dai un nome al tuo primo progetto.' : 'Non c\'è ancora nessun progetto. Chiedi a un amministratore di crearne uno.'}</p></div>
        ${isAdmin ? `<div class="card">${F('fp0', [{ name: 'name', label: 'Come si chiama il progetto?', ph: 'Negozio', req: 1, wide: 1 }], 'Crea il progetto')}<p class="mute">Creo anche il repository «app» dove scrivere il codice. Il resto si fa strada facendo.</p></div>` : ''}`;
      const d = await safe(`${P()}/today`, { tasks: [] }), todo = d.tasks.filter(t => t.tone !== 'wait'), wait = d.tasks.filter(t => t.tone === 'wait'); window.__tasks = d.tasks;
      const card = (t, i) => `<div class="task ${esc(t.tone)}"><div class="tx"><b>${esc(t.title)}</b><div class="mute">${esc(t.detail)}</div>${t.action.needs_otp ? `<input class="otp" id="otp-t${i}" placeholder="Codice dell'app a 6 cifre" inputmode="numeric" size="14" autocomplete="one-time-code">` : ''}</div><button class="${t.tone === 'wait' ? 's' : 'p big'}" data-task="${i}">${esc(t.action.label)}</button></div>`;
      const idx = t => d.tasks.indexOf(t), roles = new Set(S.me.roles.map(r => r.role));
      const quick = [roles.has('developer') ? ['Scrivi codice', 'code'] : null, roles.has('release_manager') ? ['Vedi i rilasci', 'releases'] : null, (roles.has('operations') || isAdmin) ? ['Ambienti', 'envs'] : null, roles.has('security') ? ['Sicurezza', 'security'] : null, roles.has('auditor') ? ['Prove e audit', 'proofs'] : null].filter(Boolean);
      const steps = [['Progetto e repository', true], ['Codice → revisione → unione', true], ['Release', true], ['Collaudo e produzione', true]];
      return `<div class="hero"><h1>Ciao ${esc(name)}</h1><p>${todo.length === 0 ? 'Tutto a posto: non c\'è niente che aspetti te.' : todo.length === 1 ? 'C\'è una cosa che aspetta te.' : `Ci sono ${todo.length} cose che aspettano te.`}</p></div>
      ${todo.map(t => card(t, idx(t))).join('')}${wait.length ? `<h3 class="mute" style="margin:1.4rem 0 .4rem">In attesa di altri</h3>` + wait.map(t => card(t, idx(t))).join('') : ''}
      ${quick.length ? `<div class="row" style="margin-top:1.2rem">${quick.map(q => `<button class="s" data-go="${q[1]}">${q[0]}</button>`).join('')}</div>` : ''}`;
    }, after: () => {
      onForm('fp0', async v => { const slug = slugify(v.name); await api('POST', '/v1/projects', { name: v.name, slug, owner: S.me.username, criticality: 'medium' }); let note = ''; try { await api('POST', `/v1/projects/${slug}/repos`, { name: 'app' }) } catch (e) { note = ' — il repository non è stato creato: lo trovi come azione qui sotto' } S.project = slug; toast('Progetto creato' + note, note ? 'bad' : 'ok'); refresh() });
      act('[data-go]', async b => { go(b.dataset.go) });
      act('[data-task]', async b => {
        const t = window.__tasks[+b.dataset.task], a = t.action; if (a.goto) return go(a.goto);
        let body = a.body ? { ...a.body } : undefined; if (a.needs_otp) { const o = $('#otp-t' + b.dataset.task).value.trim(); if (!/^\d{6}$/.test(o)) { toast('Scrivi il codice a 6 cifre della tua app', 'bad'); return } body = { ...body, otp: o } }
        const r = await api(a.method, a.path, body); const msg = { review: 'Approvata', merge: 'Unita', validate: 'Controlli avviati', release: 'Release creata' + (r.promotion ? ' e rilascio avviato' : ''), approve: 'Autorizzata', policy: 'Policy attivata', repo: 'Repository creato' }[t.kind] || 'Fatto'; toast(msg, 'ok'); refresh();
      });
    }
  },

  projects: {
    t: 'Progetti', g: 'Per iniziare', f: async () => {
      const pr = await api('GET', '/v1/projects'); const rp = S.project ? await repos() : [];
      return `${guide('Un <b>progetto</b> raccoglie repository, pipeline, release, ambienti e vulnerabilità. I permessi si assegnano per progetto.', 'La creazione di progetti e repository spetta all\'<b>amministratore</b> (o a chi ha permesso di scrittura sul repository).')}
      <div class="card"><h2>Nuovo progetto</h2>${F('fp', [{ name: 'name', label: 'Nome', ph: 'Negozio', req: 1 }, { name: 'slug', label: 'Identificativo (minuscolo)', ph: 'negozio', req: 1 }, { name: 'owner', label: 'Responsabile (owner)', ph: 'team-negozio' }, { name: 'criticality', label: 'Criticità', type: 'select', options: ['low', 'medium', 'high'], value: 'medium' }], 'Crea progetto')}</div>
      <div class="card"><h2>Progetti</h2><div class="tbl"><table><tr><th>Progetto</th><th>Owner</th><th>Criticità</th><th></th></tr>${pr.map(p => `<tr><td><b>${esc(p.name)}</b> <span class="mute">${esc(p.slug)}</span></td><td>${esc(p.owner)}</td><td>${esc(p.criticality)}</td><td>${p.slug === S.project ? '<span class="ok">selezionato</span>' : `<button class="s" data-pick="${esc(p.slug)}">Seleziona</button>`}</td></tr>`).join('') || '<tr><td colspan=4 class=mute>Nessun progetto</td></tr>'}</table></div></div>
      ${S.project ? `<div class="card"><h2>Repository di «${esc(S.project)}»</h2>${F('fr', [{ name: 'name', label: 'Nome del nuovo repository', ph: 'app', req: 1 }], 'Crea repository')}
      <div class="tbl"><table><tr><th>Repository</th><th>Ramo principale</th><th>Rami protetti</th></tr>${rp.map(r => `<tr><td><b>${esc(r.name)}</b></td><td>${esc(r.default_branch)}</td><td>${esc((r.protected || []).join(', '))}</td></tr>`).join('') || '<tr><td colspan=3 class=mute>Nessun repository</td></tr>'}</table></div>
      <p class="mute">Consiglio per l'esercizio: <code>app</code> (il codice), <code>config</code> (GitOps: riceve un commit a ogni promozione in produzione), <code>infra</code> (moduli di infrastruttura).</p></div>` : ''}`;
    }, after: () => {
      onForm('fp', async v => { const r = await api('POST', '/v1/projects', v); S.project = r.slug; sessionStorage.setItem('aegis_project', S.project); setResult('progetto creato', { id: r.id, slug: r.slug }); toast('Progetto creato', 'ok'); refresh() });
      onForm('fr', async v => { const r = await api('POST', `${P()}/repos`, v); setResult('repository creato', { id: r.id, name: r.name, protetti: r.protected }); toast('Repository creato', 'ok'); refresh() });
      act('[data-pick]', async b => { S.project = b.dataset.pick; sessionStorage.setItem('aegis_project', S.project); refresh() });
    }
  },

  code: GITVIEW,
  artifacts: ARTIFACTSVIEW,

  mr: {
    t: 'Revisioni', g: 'Sviluppo', f: async () => {
      const [rp, ml] = await Promise.all([repos(), safe(`${P()}/merge-requests`)]);
      const refsByRepo = {}; for (const r of rp) { const x = await safe(`/v1/repos/${r.id}/refs`, {}); refsByRepo[r.id] = Object.keys(x).filter(k => k.startsWith('refs/heads/')).map(k => k.slice(11)) }
      const rows = await Promise.all(ml.map(async m => { let d = {}; try { d = await api('GET', '/v1/merge-requests/' + m.id) } catch (e) { } const sd = d.state_detail || {}; const open = m.state === 'open';
        return `<tr><td><b>${esc(m.title)}</b><br><span class="mute">${esc(m.source_branch)} → ${esc(m.target_branch)}</span></td><td>${pill(m.state)}</td><td>${sd.approvals ?? '—'} approv.${sd.stale_reviews ? ` <span class="warn">(${sd.stale_reviews} obsolete)</span>` : ''}</td>
        <td>${open ? ((sd.blocking || []).map(x => `<div class="block"><b>${esc(x.check)}</b> — ${esc(x.reason)}</div>`).join('') || '<span class="ok">nessun blocco</span>') : ''}</td>
        <td><button class="s" data-diff="${m.repo_id}|${esc(m.target_branch)}|${esc(m.source_branch)}" title="Le righe cambiate">Vedi le modifiche</button> ${open ? `<button class="s" data-valid="${m.id}" title="Esegue la pipeline sul risultato dell'integrazione">1. Valida (CI)</button> <button class="s" data-a="${m.id}">2. Approva</button> <button class="s" data-m="${m.id}">3. Unisci</button>` : ''}</td></tr>` }));
      return `${guide('Una <b>merge request</b> propone di portare un ramo in <code>main</code>. La piattaforma esegue la pipeline sul <b>risultato dell\'integrazione</b> (non sul ramo isolato), richiede la <b>revisione di un\'altra persona</b> e poi fa il merge sul commit esatto che ha testato.', 'Sviluppatore: crea e valida. <b>Revisore</b>: approva. Chi ha scritto il codice non può approvarlo.', 'Se aggiungi un commit dopo l\'approvazione, l\'approvazione diventa <i>obsoleta</i> e il merge si blocca fino a una nuova revisione.')}
      <div class="card"><h2>Nuova merge request</h2>${F('fm', [{ name: 'repo', label: 'Repository', type: 'select', options: opts(rp, 'id', 'name') }, { name: 'source', label: 'Ramo con le modifiche', ph: 'feature/modifica', req: 1, help: 'devi averlo creato dalla pagina Codice' }, { name: 'target', label: 'Ramo di destinazione', value: 'main' }, { name: 'reason', label: 'Ticket o motivazione (obbligatoria)', ph: 'CHG-1001: regola commerciale', req: 1, wide: 1 }, { name: 'title', label: 'Titolo', ph: 'Limita lo sconto al 50%', req: 1, wide: 1 }], 'Apri merge request')}
      <p class="mute">Rami esistenti: ${rp.map(r => `<b>${esc(r.name)}</b>: ${esc((refsByRepo[r.id] || []).join(', ') || '—')}`).join(' · ')}</p></div>
      <div class="card"><h2>Merge request del progetto</h2><div class="tbl"><table><tr><th>Modifica</th><th>Stato</th><th>Revisioni valide</th><th>Che cosa manca</th><th>Azioni (in ordine)</th></tr>${rows.join('') || '<tr><td colspan=5 class=mute>Nessuna merge request</td></tr>'}</table></div></div>`;
    }, after: () => {
      onForm('fm', async v => { const r = await api('POST', `/v1/repos/${v.repo}/merge-requests`, { title: v.title, source_branch: v.source, target_branch: v.target, reason: v.reason }); setResult('merge request aperta', { id: r.id, testa: r.head_commit }); toast('Merge request aperta', 'ok'); refresh() });
      act('[data-diff]', async b => { const [rid, base, head] = b.dataset.diff.split('|'); const d = await api('GET', `/v1/repos/${rid}/diff?base=${encodeURIComponent(base)}&head=${encodeURIComponent(head)}`); const m = gModal(`<h2>${esc(head)} → ${esc(base)}</h2>${gDiff(d.diff, [])}<div class="row"><button class="s" id="dx">Chiudi</button></div>`); $('#dx', m).onclick = () => m.remove() });
      act('[data-valid]', async b => { const r = await api('POST', `/v1/merge-requests/${b.dataset.valid}/validate`); setResult('validazione avviata sul risultato integrato', r); toast('Pipeline avviata: guarda la pagina Pipeline', 'ok'); refresh() });
      act('[data-a]', async b => { const r = await api('POST', `/v1/merge-requests/${b.dataset.a}/reviews`, { decision: 'approve' }); setResult('revisione registrata', r); toast('Approvato (sul commit di testa corrente)', 'ok'); refresh() });
      act('[data-m]', async b => { const r = await api('POST', `/v1/merge-requests/${b.dataset.m}/merge`); setResult('merge eseguito', r); toast('Merge eseguito', 'ok'); refresh() });
    }
  },

  pipelines: {
    t: 'Esecuzioni', g: 'Sviluppo', f: async () => {
      const [rp, runs] = await Promise.all([repos(), safe(`${P()}/runs`)]);
      return `${guide('Una <b>pipeline</b> costruisce e verifica il codice. I job di test girano su <b>runner isolati</b> senza segreti; il job di build gira solo su codice già integrato (<i>fidato</i>), su runner separati: pubblica l\'artefatto, la piattaforma ne calcola il digest, genera la <b>SBOM</b> e <b>firma</b> la provenienza.', 'Sviluppatore avvia; la pipeline parte anche da sola a ogni commit su un ramo.', 'Per fare una release serve un run <b>fidato</b> (su <code>main</code> dopo il merge) concluso con successo.')}
      <div class="card"><h2>Avvia una pipeline</h2>${F('fn', [{ name: 'repo', label: 'Repository', type: 'select', options: opts(rp, 'id', 'name') }, { name: 'ref', label: 'Ramo o commit', value: 'main' }], 'Avvia')}</div>
      <div class="card"><h2>Esecuzioni</h2><div class="tbl"><table><tr><th>Run</th><th>Commit</th><th>Origine</th><th>Fiducia</th><th>Stato</th><th>Quando</th></tr>${runs.map(r => `<tr><td><a href="#" data-run="${r.id}">${short(r.id)}</a></td><td><code>${short(r.commit)}</code></td><td>${esc(r.trigger)}</td><td>${esc(r.trust)}</td><td>${pill(r.status)}</td><td class="mute">${dt(r.created_at)}</td></tr>`).join('') || '<tr><td colspan=6 class=mute>Nessuna esecuzione</td></tr>'}</table></div><button class="s" id="rf">Aggiorna</button></div><div id="rd"></div>`;
    }, after: () => {
      $('#rf').onclick = refresh;
      onForm('fn', async v => { const r = await api('POST', '/v1/runs', { repo_id: v.repo, commit: v.ref }, { 'Idempotency-Key': idem('ui-run') }); setResult('pipeline avviata', r); toast('Pipeline avviata', 'ok'); refresh() });
      act('[data-run]', async b => { await showRun(b.dataset.run) }); $$('[data-run]').forEach(a => a.addEventListener('click', e => e.preventDefault()));
    }
  },

  releases: {
    t: 'Rilasci', g: 'Rilascio', f: async () => {
      const [rl, ev, pr, runs] = await Promise.all([rels(), envs(), safe(`${P()}/promotions`), safe(`${P()}/runs`)]);
      const envName = Object.fromEntries(ev.map(e => [e.id, e.name])), relV = Object.fromEntries(rl.map(r => [r.id, r.version]));
      const prows = await Promise.all(pr.map(async p => { const d = await api('GET', '/v1/promotions/' + p.id); const aw = p.state === 'awaiting_approval';
        return `<tr><td>${esc(relV[p.release_id] || '?')}</td><td>${esc(envName[p.env_id] || '?')}</td><td>${pill(p.state)}</td><td>${blocks(d.pending)}${aw ? `<div class="row"><input id="otp-${p.id}" placeholder="Codice app" size="9" inputmode="numeric"><button class="s" data-ap="${p.id}" data-h="${p.input_hash}">Approva</button><button class="s" data-rb="${p.id}" title="Se la base è cambiata">Rivaluta</button></div>` : ''}${['verifying', 'awaiting_approval'].includes(p.state) ? `<button class="s d" data-cx="${p.id}">Annulla</button>` : ''}</td><td class="mute">${dt(p.updated_at)}</td></tr>` }));
      const okRuns = runs.filter(r => r.trust === 'trusted' && r.status === 'succeeded');
      return `${guide('Una <b>release</b> raccoglie gli artefatti costruiti da un run fidato. Una <b>promozione</b> la porta in un ambiente: in produzione la <b>policy</b> la valuta e <b>un\'altra persona</b> (con il codice dell\'app) deve approvarla. Il successo è dichiarato solo quando l\'ambiente <b>osservato</b> corrisponde a ciò che è stato autorizzato.', '<b>Responsabile del rilascio</b>: crea release e richiede; un <i>secondo</i> responsabile approva. <b>Operations</b>: rollback.', 'Se la promozione viene «rifiutata», leggi il blocco: dice quale regola, quale prova e quale ruolo può risolvere.')}
      <div class="card"><h2>1. Crea una release</h2>${okRuns.length ? F('fl', [{ name: 'version', label: 'Versione', ph: '1.0.0', req: 1 }, { name: 'run', label: 'Run fidato riuscito', type: 'select', options: okRuns.map(r => [r.id, `${short(r.id)} — commit ${short(r.commit)} — ${dt(r.created_at)}`]) }], 'Crea release') : '<p class="mute">Serve un run fidato riuscito (pipeline su <code>main</code> dopo il merge).</p>'}</div>
      <div class="card"><h2>2. Promuovi</h2>${rl.length && ev.length ? F('fp2', [{ name: 'rel', label: 'Release', type: 'select', options: rl.map(r => [r.id, r.version]) }, { name: 'env', label: 'Ambiente', type: 'select', options: opts(ev, 'id', 'name') }], 'Richiedi promozione') : '<p class="mute">Servono almeno una release e un ambiente.</p>'}</div>
      <div class="card"><h2>3. Stato delle promozioni</h2><div class="tbl"><table><tr><th>Release</th><th>Ambiente</th><th>Stato</th><th>In attesa di / blocchi / azioni</th><th>Aggiornata</th></tr>${prows.join('') || '<tr><td colspan=5 class=mute>Nessuna promozione</td></tr>'}</table></div><button class="s" id="rf">Aggiorna</button></div>
      <div class="card"><h2>Release</h2><div class="tbl"><table><tr><th>Versione</th><th>Stato</th><th>Creata</th><th></th></tr>${rl.map(r => `<tr><td><b>${esc(r.version)}</b></td><td>${pill(r.status)}</td><td class="mute">${dt(r.created_at)}</td><td><button class="s" data-ver="${r.id}">Verifica provenienza</button> <button class="s" data-sb="${r.id}">SBOM</button></td></tr>`).join('') || '<tr><td colspan=4 class=mute>Nessuna release</td></tr>'}</table></div></div>
      <div class="card"><h2>Rollback (operations)</h2>${ev.length ? F('frb', [{ name: 'env', label: 'Ambiente', type: 'select', options: opts(ev, 'id', 'name') }, { name: 'reason', label: 'Motivo', value: 'rollout non sano' }], 'Torna alla release precedente') : ''}<p class="mute">Il rollback non è un «annulla»: crea una <b>nuova revisione</b> che richiama la release precedente, dopo aver riverificato firma, disponibilità e policy attuale.</p></div>`;
    }, after: () => {
      $('#rf') && ($('#rf').onclick = refresh);
      onForm('fl', async v => { const r = await api('POST', `${P()}/releases`, { version: v.version, run_id: v.run }); setResult('release creata', { id: r.id, versione: r.version, change: r.change_id, commit: r.commits }); toast('Release creata', 'ok'); refresh() });
      onForm('fp2', async v => { const r = await api('POST', '/v1/promotions', { release_id: v.rel, env_id: v.env }, { 'Idempotency-Key': idem('ui-promo') }); setResult('promozione richiesta', r); toast('Promozione: ' + r.state, r.state === 'rejected' ? 'bad' : 'ok'); refresh() });
      onForm('frb', async v => { const r = await api('POST', `/v1/environments/${v.env}/rollback`, { reason: v.reason }); setResult('rollback richiesto', r); refresh() });
      act('[data-ap]', async b => { const r = await api('POST', '/v1/approvals', { promotion_id: b.dataset.ap, input_hash: b.dataset.h, otp: $('#otp-' + b.dataset.ap).value }); setResult('approvazione registrata', { approvazione: r.approval_id, stato: r.promotion.state }); toast('Approvato', 'ok'); refresh() });
      act('[data-rb]', async b => { const r = await api('POST', `/v1/promotions/${b.dataset.rb}/rebase`); setResult('promozione rivalutata', { stato: r.state }); refresh() });
      act('[data-cx]', async b => { await api('POST', `/v1/promotions/${b.dataset.cx}/cancel`); refresh() });
      act('[data-ver]', async b => { const x = await api('GET', '/v1/releases/' + b.dataset.ver); const pid = (await api('GET', '/v1/projects')).find(p => p.slug === S.project).id; setResult('verifica della provenienza', await api('POST', '/v1/attestations/verify', { digest: x.items[0].digest, project_id: pid })) });
      act('[data-sb]', async b => { const x = await api('GET', '/v1/releases/' + b.dataset.sb); const s = await api('GET', `/v1/artifacts/${x.items[0].digest}/sbom`); setResult('SBOM (CycloneDX)', { formato: s.bomFormat, componenti: s.components.map(c => c.purl) }) });
    }
  },

  envs: {
    t: 'Ambienti', g: 'Rilascio', f: async () => {
      const [ev, rp] = await Promise.all([envs(), repos()]);
      const kev = ev.filter(e => e.driver === 'kubernetes');
      const rl0 = kev.length ? (await safe(`${P()}/releases`))[0] : null, relItems = rl0 ? ((await safe(`/v1/releases/${rl0.id}`, {})).items || []) : [], wname = relItems.length && relItems[0].oci_repo ? relItems[0].oci_repo.split('/').pop() : 'NOME-SERVIZIO';
      const kinfo = await Promise.all(kev.map(async e => ({ e, cr: await safe(`/v1/environments/${e.id}/credentials`), tg: await safe(`/v1/environments/${e.id}/target`, {}), ws: await safe(`/v1/environments/${e.id}/workload`, {}) })));
      const kcards = kinfo.map(({ e, cr, tg, ws }) => { const kc = cr.find(c => c.kind === 'kubeconfig'), rg = cr.find(c => c.kind === 'registry'); return `<div class="card"><h2>Kubernetes · ${esc(e.name)}</h2>
        <p class="mute">La piattaforma applica le release a questo cluster con il kubeconfig che carichi qui. Il kubeconfig viene <b>cifrato</b> (chiave per-segreto + chiave master in un volume separato), <b>non è più leggibile</b> da nessuna schermata o API e ogni suo uso finisce nell'audit. Possono caricarlo i profili <b>operations</b> e <b>admin</b>. Usa un account di servizio limitato al namespace <code>${esc(e.namespace)}</code> (vedi docs/KUBERNETES.md).</p>
        <div class="tbl"><table><tr><th>Credenziale</th><th>Stato</th><th>Dettagli</th></tr>
        <tr><td>kubeconfig</td><td>${kc ? '<span class="ok">caricato</span> v' + kc.version : '<span class="bad">mancante</span>'}</td><td class="mute">${kc ? esc(kc.meta.server) + ' · ' + esc(kc.meta.auth) + (kc.meta.cert_not_after ? ' · scade ' + esc(kc.meta.cert_not_after.slice(0, 10)) : '') + ' · ultimo uso ' + esc(kc.last_used_at ? dt(kc.last_used_at) : 'mai') : '—'}</td></tr>
        <tr><td>registry (pull)</td><td>${rg ? '<span class="ok">caricato</span> v' + rg.version : '<span class="mute">non impostato</span>'}</td><td class="mute">${rg ? esc(rg.meta.server) + ' · ' + esc(rg.meta.username) : 'serve se il cluster deve autenticarsi per scaricare le immagini'}</td></tr></table></div>
        <p>Stato del cluster: ${tg.last_error ? '<span class="bad">' + esc(tg.last_error) + '</span> (tentativi falliti: ' + tg.consecutive_errors + ')' : tg.last_ok ? '<span class="ok">raggiungibile</span> · ultimo contatto ' + esc(dt(tg.last_ok)) : '<span class="mute">mai contattato</span>'}</p>
${kc ? `<div class="row" style="margin:.6rem 0"><button class="p big" type="button" data-rel="${e.id}">Rilascia l'ultima release qui</button><button class="s" type="button" data-kprep="${e.id}">Controlla che tutto funzioni</button></div>
        <h3 style="margin:1rem 0 .2rem">Il servizio</h3>${(() => { const wl = (ws && ws.workloads) || {}, nm = Object.keys(wl)[0], w = wl[nm] || {}; return F('fx-' + e.id, [{ name: 'port', label: 'Porta', type: 'number', value: String(w.port || 8080) }, { name: 'rep', label: 'Repliche', type: 'number', value: String(w.replicas || 2) }, { name: 'exp', label: 'Come lo raggiungi', type: 'select', value: ({ LoadBalancer: 'loadbalancer', NodePort: 'nodeport', ClusterIP: 'interno' })[w.service || 'LoadBalancer'], options: [['loadbalancer', 'Con un indirizzo IP proprio (LoadBalancer, es. MetalLB)'], ['nodeport', 'Con una porta sui nodi (NodePort)'], ['interno', 'Solo dentro il cluster']] }], 'Salva') })()}<p class="mute">Le modifiche valgono dal prossimo rilascio: premi «Rilascia l'ultima release qui».</p>`
        : `<h3 style="margin:1rem 0 .2rem">Collega il cluster</h3><p class="mute">Incolla il kubeconfig di amministrazione del cluster. Lo uso <b>una sola volta</b> e <b>non lo salvo</b>: preparo io un accesso limitato a questo ambiente, controllo che tutto funzioni e, se serve, configuro anche i nodi.</p>
        <form class="frm big-field" id="fq-${e.id}"><label class="wide"><textarea name="adm" rows="5" placeholder="apiVersion: v1&#10;kind: Config&#10;…" autocomplete="off" spellcheck="false"></textarea></label><label>…oppure scegli il file<input type="file" data-qfile="${e.id}"></label><label>Indirizzo dell'API (solo se diverso da quello nel file)<input name="srv" placeholder="https://192.0.2.10:6443"></label>
        <label style="flex-direction:row;align-items:center;gap:.5rem"><input type="checkbox" name="fix" checked style="width:auto"> Se serve, configura anche i nodi</label><div class="row"><button class="p big" type="submit">Collega il cluster</button><span class="err" id="fq-${e.id}-e"></span></div></form>`}
        <details class="adv"><summary>Passo per passo e impostazioni avanzate</summary>
        <h3 style="margin:1.2rem 0 .2rem">Configurazione guidata — tutto da browser, nessun comando</h3>
        <ol class="mute" style="margin:.2rem 0 .6rem 1.2rem"><li><b>Accesso limitato:</b> incolla qui sotto il kubeconfig <b>amministrativo</b> del cluster (quello con cui hai creato il cluster). La piattaforma lo usa <b>una sola volta</b>, in memoria, per creare un account di servizio limitato al namespace <code>${esc(e.namespace)}</code> e <b>salva solo quello</b> (cifrato). Il kubeconfig amministrativo <b>non viene mai salvato</b>.</li><li><b>Credenziali di pull:</b> un pulsante crea un token di sola lettura per scaricare le immagini.</li><li><b>Prepara e verifica:</b> controlla tutto e prova uno scaricamento vero dai nodi. Se i nodi non si fidano della CA di Aegis, un pulsante li configura (stessa credenziale amministrativa, pod temporaneo che poi viene rimosso).</li></ol>
        <form class="frm" id="fg-${e.id}"><label class="wide">Kubeconfig amministrativo del cluster (usato una volta, non salvato)<textarea name="adm" rows="5" placeholder="apiVersion: v1&#10;kind: Config&#10;…" autocomplete="off" spellcheck="false"></textarea></label>
        <label>…oppure carica il file<input type="file" data-admfile="${e.id}"></label><label>Indirizzo dell'API come lo vede il server Aegis (solo se diverso da quello nel file)<input name="srv" placeholder="https://192.0.2.10:6443"></label>
        <div class="row"><button class="p" type="submit">1. Crea l'accesso limitato e salvalo</button><button class="p" type="button" data-kauto="${e.id}">2. Crea le credenziali di pull</button><button class="p" type="button" data-kprep="${e.id}">3. Prepara e verifica il cluster</button></div>
        <div class="row"><span class="mute">Se la verifica dice che i nodi non si fidano della CA:</span><button class="p" type="button" data-knodeapply="${e.id}" data-rt="auto">Configura i nodi (rileva il runtime da solo)</button><button class="s" type="button" data-knodeapply="${e.id}" data-rt="containerd">containerd</button><button class="s" type="button" data-knodeapply="${e.id}" data-rt="crio">CRI-O</button><button class="s" type="button" data-knodeapply="${e.id}" data-rt="k3s">k3s</button><button class="s" type="button" data-kforget="${e.id}">Dimentica il kubeconfig amministrativo</button><span class="err" id="fg-${e.id}-e"></span></div></form>
        <details style="margin-top:1rem"><summary><b>Avanzate</b>: caricare a mano il kubeconfig limitato e le credenziali del registry, script per i nodi</summary>
        <h3 style="margin:1.2rem 0 .2rem">Kubeconfig</h3><form class="frm" id="fk-${e.id}"><label class="wide">Kubeconfig (incolla il contenuto o scegli il file)<textarea name="kc" rows="6" placeholder="apiVersion: v1&#10;kind: Config&#10;…" autocomplete="off" spellcheck="false"></textarea></label>
        <label>…oppure carica il file<input type="file" data-kcfile="${e.id}"></label><label>Contesto (opzionale)<input name="ctx" placeholder="current-context"></label>
        <div class="row"><button class="p" type="submit">${kc ? 'Sostituisci (ruota) il kubeconfig' : 'Carica il kubeconfig'}</button><button type="button" class="s" data-ktest="${e.id}">Verifica connessione e permessi</button>${kc ? `<button type="button" class="s" data-kdel="${e.id}">Elimina</button>` : ''}<span class="err" id="fk-${e.id}-e"></span></div></form>
        <h3 style="margin:1.4rem 0 .2rem">Il cluster scarica dal registry?</h3>
        <p class="mute">Un solo pulsante controlla connessione, permessi, namespace, credenziali di pull e fa partire un pod di prova per verificare che i <b>nodi</b> riescano a scaricare un'immagine dal registry di Aegis. Se i nodi non si fidano della CA interna, la verifica lo dice e puoi scaricare lo script per configurarli (da eseguire come amministratore del cluster su ogni nodo).</p>
        <div class="row"><button class="p" type="button" data-kprep="${e.id}">Prepara e verifica il cluster</button><button class="s" type="button" data-knode="${e.id}" data-rt="auto">Script per i nodi (rileva il runtime)</button></div>
        <h3 style="margin:1.4rem 0 .2rem">Credenziali per scaricare le immagini</h3>${F('fr-' + e.id, [{ name: 'server', label: 'Registry (host:porta)', value: location.host }, { name: 'user', label: 'Utente', ph: 'utente con permesso di pull' }, { name: 'token', label: 'Token di accesso (PAT)', type: 'password' }], rg ? 'Sostituisci credenziali registry' : 'Salva credenziali registry')}
        </details>
        <h3 style="margin:1.4rem 0 .2rem">Impostazioni dell'ambiente</h3>${F('fs-' + e.id, [{ name: 'timeout', label: 'Rollout non sano dopo (secondi) — su un cluster vero almeno 120', type: 'number', value: String(e.rollout_timeout_s || 60) }, { name: 'drift', label: 'Se qualcuno cambia il cluster a mano', type: 'select', value: e.drift_mode, options: [['observe', 'observe: solo segnala'], ['auto', 'auto: riallinea'], ['manual', 'manual: attende sync']] }], 'Salva impostazioni')}
        <h3 style="margin:1.4rem 0 .2rem">Che cosa deve girare</h3><form class="frm" id="fw-${e.id}"><label class="wide">Specifica dei workload (JSON, firmata a ogni promozione)<textarea name="spec" rows="8" spellcheck="false">${esc(JSON.stringify(Object.keys(ws).length ? ws : { registry: location.host, workloads: { [wname]: { port: 8080, probe_path: '/', service: 'LoadBalancer', replicas: 2 } } }, null, 2))}</textarea><div class="row"><span class="mute">Come esporre il servizio:</span><button class="s" type="button" data-svc="${e.id}" data-t="LoadBalancer">LoadBalancer (indirizzo IP assegnato dal cluster, es. MetalLB)</button><button class="s" type="button" data-svc="${e.id}" data-t="NodePort">NodePort</button><button class="s" type="button" data-svc="${e.id}" data-t="ClusterIP">Solo interno</button></div><small class="mute">Il nome del workload è l'ultimo segmento del repository dell'immagine. Sicurezza (non-root, filesystem in sola lettura, niente privilegi) è imposta dalla piattaforma e non configurabile.</small></label>
        <div class="row"><button class="p" type="submit">Salva specifica</button><span class="err" id="fw-${e.id}-e"></span></div></form></details></div>` }).join('');
      return `${guide('Un <b>ambiente</b> è dove il software gira. Un <b>agente</b> (o, per le prove, un <b>cluster simulato gestito dalla piattaforma</b>) scarica lo stato desiderato firmato, lo applica e riferisce che cosa osserva. La piattaforma distingue <i>sync</i> (corrisponde al desiderato?) e <i>salute</i> (funziona?).', '<b>Operations</b> crea ambienti e usa i controlli di prova.', 'Per l\'esercizio scegli «Simulato»: non serve installare alcun agente. Per un cluster vero scegli «Cluster Kubernetes reale»: sotto l\'inventario compare la scheda per caricare il kubeconfig (cifrato) e la specifica dei workload.')}
      <div class="card"><h2>Nuovo ambiente</h2>${F('fe', [{ name: 'name', label: 'Nome', ph: 'collaudo', req: 1 }, { name: 'kind', label: 'Tipo', type: 'select', options: [['dev', 'dev'], ['test', 'test (collaudo)'], ['prod', 'prod (produzione: policy + approvazione)']] }, { name: 'driver', label: 'Chi lo gestisce', type: 'select', options: [['builtin-sim', 'Simulato (gestito dalla piattaforma) — per prove'], ['kubernetes', 'Cluster Kubernetes reale — la piattaforma distribuisce con il kubeconfig cifrato'], ['agent', 'Agente esterno nel cluster (pull)']] }, { name: 'drift', label: 'Se qualcuno cambia il cluster a mano', type: 'select', options: [['observe', 'observe: solo segnala'], ['auto', 'auto: riallinea'], ['manual', 'manual: attende sync']] }, { name: 'timeout', label: 'Rollout non sano dopo (secondi)', value: '60', type: 'number' }, { name: 'cfg', label: 'Repository di configurazione (GitOps)', type: 'select', options: [['', '— nessuno —'], ...opts(rp, 'id', 'name')], help: 'in produzione: riceve un commit a ogni promozione' }], 'Crea ambiente')}</div>
      <div class="card"><h2>Inventario degli ambienti</h2><div class="tbl"><table><tr><th>Ambiente</th><th>Tipo</th><th>Rev. desiderata</th><th>Rev. osservata</th><th>Sync</th><th>Salute</th><th>Ultimo contatto</th><th>Drift</th></tr>${ev.map(e => `<tr><td><b>${esc(e.name)}</b><br><span class="mute">${esc(e.driver === 'builtin-sim' ? 'simulato' : e.driver === 'kubernetes' ? 'Kubernetes (kubeconfig nel vault)' : 'agente esterno')}</span></td><td>${esc(e.kind)}</td><td>${e.desired_revision}</td><td>${e.observed_revision ?? '—'}</td><td>${pill(e.sync)}</td><td>${pill(e.health)}${e.agent_stale ? ' <span class="warn">non risponde</span>' : ''}${(e.problems || []).map(x => `<br><span class="bad">${esc(x)}</span>`).join('')}</td><td>${ago(e.observation_age_s)}</td><td>${esc(e.drift_mode)}</td></tr>
      <tr><td colspan=8 class="mute">${(e.endpoints || []).length ? `<div><b>Indirizzo del servizio:</b> ${(e.endpoints || []).map(x => x.url ? `<a href="${esc(x.url)}" target="_blank" rel="noopener"><b>${esc(x.url)}</b></a>` : `<span>${esc(x.service)} (${esc(x.type)}): ${esc(x.status)}</span>`).join(' · ')}</div>` : ''}desiderato: <code>${esc((e.desired_digests || []).map(d => d.slice(7, 19)).join(', ') || '—')}</code> · osservato: <code>${esc((e.observed_digests || []).map(d => d.slice(7, 19)).join(', ') || '—')}</code>
      ${e.driver === 'builtin-sim' ? `<div class="row" style="margin-top:.3rem"><button class="p" data-rel="${e.id}">Rilascia l'ultima release qui</button> Prove: <button class="s" data-sim="fail_rollout" data-e="${e.id}">Rompi il prossimo rollout</button><button class="s" data-sim="heal" data-e="${e.id}">Ripara</button><button class="s" data-sim="scale" data-e="${e.id}">Cambia le repliche a mano (drift)</button><button class="s" data-sim="add_foreign" data-e="${e.id}">Aggiungi risorsa estranea</button><button class="s" data-simst="${e.id}">Mostra il cluster simulato</button><button class="s" data-conv="${e.id}">Passa a un cluster reale…</button></div>` : e.driver === 'kubernetes' ? '' : `<div class="row" style="margin-top:.3rem"><button class="s" data-ag="${e.id}">Crea credenziali agente</button></div>`}</td></tr>`).join('') || '<tr><td colspan=8 class=mute>Nessun ambiente</td></tr>'}</table></div><button class="s" id="rf">Aggiorna</button></div>${kcards}`;
    }, after: () => {
      $('#rf').onclick = refresh;
      $$('[data-kcfile]').forEach(i => i.onchange = () => { const f = i.files[0]; if (!f) return; const r = new FileReader(); r.onload = () => { $('#fk-' + i.dataset.kcfile + ' textarea').value = r.result }; r.readAsText(f) });
      const wire = (prefix, fn) => $$(`form[id^="${prefix}-"]`).forEach(fm => { const id = fm.id.slice(prefix.length + 1); fm.onsubmit = async ev => { ev.preventDefault(); const er = $(`#${prefix}-${id}-e`); er.textContent = ''; try { await fn(id, fm, Object.fromEntries(new FormData(fm).entries())) } catch (x) { er.textContent = x.message } } });
      wire('fk', async (id, fm, v) => { const r = await api('PUT', `/v1/environments/${id}/credentials/kubeconfig`, { kubeconfig: v.kc, context: v.ctx || null }); fm.reset(); setResult('kubeconfig cifrato e salvato', r); toast('Kubeconfig salvato nel vault', 'ok'); refresh() });
      wire('fr', async (id, fm, v) => { const r = await api('PUT', `/v1/environments/${id}/credentials/registry`, { server: v.server, username: v.user, token: v.token }); fm.reset(); setResult('credenziali registry cifrate e salvate', r); toast('Credenziali salvate nel vault', 'ok'); refresh() });
      wire('fs', async (id, fm, v) => { const r = await api('PATCH', `/v1/environments/${id}/settings`, { rollout_timeout_s: +v.timeout, drift_mode: v.drift }); setResult('impostazioni dell\'ambiente salvate', r); toast('Impostazioni salvate', 'ok'); refresh() });
      wire('fw', async (id, fm, v) => { const r = await api('PUT', `/v1/environments/${id}/workload`, JSON.parse(v.spec)); setResult('specifica dei workload', r); toast('Specifica salvata: vale dalla prossima promozione', 'ok') });
      const stepsTxt = r => r.steps.map(x => `${x.ok ? '✔' : '✘'} ${x.step}: ${x.detail}${x.fix ? '\n    → ' + x.fix : ''}`).join('\n');
      $$('[data-admfile]').forEach(i => i.onchange = () => { const f = i.files[0]; if (!f) return; const r = new FileReader(); r.onload = () => { $('#fg-' + i.dataset.admfile + ' textarea[name=adm]').value = r.result; ADM_CACHE[i.dataset.admfile] = r.result }; r.readAsText(f) });
      $$('form[id^="fg-"]').forEach(fm => { const id = fm.id.slice(3), ta = fm.querySelector('textarea[name=adm]'); ta.value = ADM_CACHE[id] || ''; ta.oninput = () => { ADM_CACHE[id] = ta.value } });
      act('[data-svc]', async b => { const id = b.dataset.svc, ta = $('#fw-' + id + ' textarea[name=spec]'); let sp; try { sp = JSON.parse(ta.value) } catch (x) { toast('La specifica non è un JSON valido', 'bad'); return } const names = Object.keys(sp.workloads || {}); names.forEach(n => { const w = sp.workloads[n]; w.service = b.dataset.t; if (b.dataset.t === 'NodePort') w.node_port = w.node_port || 30080; else delete w.node_port }); ta.value = JSON.stringify(sp, null, 2); toast('Specifica aggiornata: ora premi «Salva specifica» e promuovi di nuovo la release', 'ok') });
      $$('[data-qfile]').forEach(i => i.onchange = () => { const f = i.files[0]; if (!f) return; const r = new FileReader(); r.onload = () => { $('#fq-' + i.dataset.qfile + ' textarea[name=adm]').value = r.result }; r.readAsText(f) });
      $$('form[id^="fq-"]').forEach(fm => { const id = fm.id.slice(3); fm.onsubmit = async ev => { ev.preventDefault(); const er = $('#fq-' + id + '-e'); er.textContent = ''; const btn = fm.querySelector('button[type=submit]'); btn.disabled = true; btn.textContent = 'Sto collegando il cluster… (fino a un paio di minuti)';
        try { const v = Object.fromEntries(new FormData(fm).entries()); const r = await api('POST', `/v1/environments/${id}/cluster/connect`, { admin_kubeconfig: v.adm, server: v.srv || null, fix_nodes: v.fix === 'on' });
          setResult(r.ok ? 'cluster collegato e pronto' : 'quasi: leggi il punto con ✘', r.steps.map(x => `${x.ok ? '✔' : '✘'} ${x.step}: ${x.detail}${x.fix ? '\n    → ' + x.fix : ''}`).join('\n')); toast(r.ok ? 'Cluster collegato: ora puoi rilasciare' : 'Non è ancora pronto: leggi il risultato in basso', r.ok ? 'ok' : 'bad'); if (r.ok) refresh() } catch (x) { er.textContent = x.message } finally { btn.disabled = false; btn.textContent = 'Collega il cluster' } } });
      act('[data-rel]', async b => { const r = await api('POST', `/v1/environments/${b.dataset.rel}/release-latest`); setResult('rilascio avviato', { stato: r.state, promozione: r.id }); toast(r.state === 'awaiting_approval' ? 'Richiesta inviata: serve l\'autorizzazione di un\'altra persona' : 'Rilascio avviato', 'ok'); setTimeout(refresh, 1500) });
      wire('fx', async (id, fm, v) => { const r = await api('PUT', `/v1/environments/${id}/workload-simple`, { port: +v.port, replicas: +v.rep, exposure: v.exp }); setResult('impostazioni del servizio', r); toast('Salvato: vale dal prossimo rilascio', 'ok') });
      act('[data-kforget]', async b => { const id = b.dataset.kforget; ADM_CACHE[id] = ''; $('#fg-' + id + ' textarea[name=adm]').value = ''; toast('Kubeconfig amministrativo dimenticato', 'ok') });
      const adm = id => ({ admin_kubeconfig: $('#fg-' + id + ' textarea[name=adm]').value, server: $('#fg-' + id + ' input[name=srv]').value || null });
      $$('form[id^="fg-"]').forEach(fm => { const id = fm.id.slice(3); fm.onsubmit = async ev => { ev.preventDefault(); const er = $('#fg-' + id + '-e'); er.textContent = ''; try { const r = await api('POST', `/v1/environments/${id}/cluster/bootstrap`, adm(id)); setResult(r.ok ? 'accesso limitato creato e salvato' : 'configurazione non riuscita', stepsTxt(r)); if (r.ok) { toast('Fatto: kubeconfig limitato salvato. Ora il passo 2 e il 3', 'ok'); refresh() } else toast('Non riuscito: leggi il risultato in basso', 'bad') } catch (x) { er.textContent = x.message } } });
      act('[data-kauto]', async b => { const r = await api('POST', `/v1/environments/${b.dataset.kauto}/credentials/registry/auto`); setResult('credenziali di pull create e salvate (cifrate)', r); toast('Credenziali di pull salvate', 'ok'); refresh() });
      act('[data-knodeapply]', async b => { if (!b.dataset.sure) { b.dataset.sure = 1; b.textContent = 'Conferma: pod temporaneo privilegiato su ogni nodo'; return } b.dataset.sure = ''; const id = b.dataset.knodeapply; const r = await api('POST', `/v1/environments/${id}/registry/node-setup/apply`, { ...adm(id), runtime: b.dataset.rt }); setResult(r.ok ? 'nodi configurati' : 'configurazione dei nodi non riuscita', stepsTxt(r)); toast(r.ok ? 'Nodi configurati: ripeti «Prepara e verifica»' : 'Non riuscito: leggi il risultato in basso', r.ok ? 'ok' : 'bad') });
      act('[data-kprep]', async b => { const r = await api('POST', `/v1/environments/${b.dataset.kprep}/prepare`); setResult(r.ok ? 'cluster pronto' : 'il cluster ha dei problemi', r.steps.map(s => `${s.ok ? '✔' : '✘'} ${s.step}: ${s.detail}${s.fix ? '\n    → ' + s.fix : ''}`).join('\n')); toast(r.ok ? 'Cluster pronto: tutto verificato' : 'Ci sono problemi: leggi il risultato in basso', r.ok ? 'ok' : 'bad') });
      act('[data-knode]', async b => { const r = await api('GET', `/v1/environments/${b.dataset.knode}/registry/node-setup?runtime=${b.dataset.rt}`); setResult(`script per i nodi (${r.runtime}) — salvalo ed eseguilo come root su OGNI nodo`, r.script + (r.ca_embedded ? '' : '\n\n# NB: la CA non era recuperabile dal server: scaricala da https://' + r.registry + '/ca.crt e passa CA_FILE=...')); const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([r.script], { type: 'text/x-shellscript' })); a.download = `aegis-nodo-${r.runtime}.sh`; a.click(); toast('Script scaricato', 'ok') });
      act('[data-ktest]', async b => { const r = await api('POST', `/v1/environments/${b.dataset.ktest}/credentials/test`); setResult('verifica connessione al cluster', r); toast(r.ok ? 'Cluster raggiungibile, permessi sufficienti' : 'Problemi: ' + (r.problems || []).join('; '), r.ok ? 'ok' : 'bad') });
      act('[data-kdel]', async b => { if (!b.dataset.sure) { b.dataset.sure = 1; b.textContent = 'Conferma eliminazione'; return } await api('DELETE', `/v1/environments/${b.dataset.kdel}/credentials/kubeconfig`); toast('Kubeconfig eliminato', 'ok'); refresh() });
      onForm('fe', async v => { const r = await api('POST', `${P()}/environments`, { name: v.name, kind: v.kind, driver: v.driver, drift_mode: v.drift, rollout_timeout_s: +v.timeout, config_repo_id: v.cfg || null }); setResult('ambiente creato', { id: r.id, nome: r.name, gestito_da: r.driver }); toast('Ambiente creato', 'ok'); refresh() });
      act('[data-sim]', async b => { const r = await api('POST', `/v1/environments/${b.dataset.e}/sim`, { action: b.dataset.sim, replicas: 7 }); setResult('prova sul cluster simulato: ' + b.dataset.sim, r.state); toast('Fatto: attendi qualche secondo e premi Aggiorna', 'ok') });
      act('[data-conv]', async b => { if (!b.dataset.sure) { b.dataset.sure = 1; b.textContent = 'Conferma: da ora si distribuisce su un cluster vero'; return } const r = await api('POST', `/v1/environments/${b.dataset.conv}/convert-to-kubernetes`, {}); setResult('ambiente convertito: ora usa un cluster Kubernetes', r); toast('Convertito: carica il kubeconfig nella scheda Kubernetes in fondo alla pagina', 'ok'); refresh() });
      act('[data-simst]', async b => { setResult('cluster simulato', await api('GET', `/v1/environments/${b.dataset.simst}/sim`)) });
      act('[data-ag]', async b => { const r = await api('POST', `/v1/environments/${b.dataset.ag}/agents`, { name: 'agent-' + Math.random().toString(36).slice(2, 6), interval_s: 10 }); const k = (await api('GET', '/v1/signing-keys')).find(x => x.purpose === 'platform'); setResult('credenziali agente (copiale ora)', { token: r.token, chiave_pubblica_firma: k && k.public_key, comando: 'aegis agent --server https://' + location.host + ' --token <token> --trust-key <chiave> --driver kubectl' }) });
    }
  },

  security: SECURITYVIEW,
  cyber: CYBERVIEW,

  infra: {
    t: 'Infrastruttura', g: 'Infrastruttura', f: async () => {
      const [rp, ws, inv, cr] = await Promise.all([repos(), safe(`${P()}/iac/workspaces`), safe(`${P()}/inventories`), safe(`${P()}/config/runs`)]);
      const wsHtml = await Promise.all(ws.map(async w => { const runs = await safe(`/v1/iac/workspaces/${w.id}/runs`); const pls = await safe(`/v1/iac/workspaces/${w.id}/plans`); const pl = pls[0];
        return `<div class="card"><h3>Workspace «${esc(w.name)}» · stato ${pill(w.status)} · versione dello stato ${w.state_serial}</h3><p class="mute">Modulo fissato a <code>${esc(w.module_rev.slice(0, 10))}</code></p>
        <div class="row"><button class="s" data-pl="${w.id}">1. Pianifica</button><button class="s" data-ap="${pl ? pl.id : ''}" ${pl && pl.status === 'planned' && pl.valid ? '' : 'disabled'}>2. Approva il piano (altra persona)</button><button class="s" data-apl="${pl ? pl.id : ''}" ${pl && pl.status === 'approved' && pl.valid ? '' : 'disabled'}>3. Applica (operations)</button><button class="s" data-dr="${w.id}">Controllo drift (sola lettura)</button><button class="s" data-rm="${w.id}">Prova: cancella una risorsa nel provider simulato</button></div>
        ${pl ? `<p class="mute">Ultimo piano <code>${esc(pl.id.slice(0, 8))}</code> di ${esc(pl.created_by)} — stato ${pill(pl.status)}${pl.valid ? '' : ' <span class="warn">non più valido (input o stato cambiati)</span>'} — ${esc((pl.summary || []).map(c => c.action + ' ' + c.addr).join(', ') || 'nessuna modifica')}${pl.destructive ? ' <b class="bad">DISTRUTTIVO</b>' : ''}</p>` : ''}
        <div class="tbl"><table><tr><th>Esecuzione</th><th>Stato</th><th>Risorse applicate</th></tr>${runs.map(q => `<tr><td class="mute">${dt(q.started_at)}</td><td>${pill(q.status)}</td><td>${esc((q.applied || []).join(', '))}</td></tr>`).join('')}</table></div></div>` }));
      return `${guide('<b>IaC</b>: il modulo di infrastruttura sta in Git a una revisione <b>fissata</b>; si fa un <b>piano</b> (che cosa cambierebbe), lo <b>approva un\'altra persona</b>, poi lo <b>applica</b> chi ha il ruolo operations, sotto lock e solo se piano, input e stato non sono cambiati. <b>Host</b>: configurazione idempotente di server Linux, a gruppi, con soglia di errore.', 'Sviluppatore pianifica · Responsabile del rilascio approva · Operations applica e configura gli host.', 'Il provider è simulato (nessun cloud reale): serve a capire il flusso.')}
      <div class="card"><h2>Nuovo workspace IaC</h2>${F('fw', [{ name: 'name', label: 'Nome', ph: 'rete-negozio', req: 1 }, { name: 'repo', label: 'Repository del modulo', type: 'select', options: opts(rp, 'id', 'name') }, { name: 'path', label: 'File del modulo', value: 'main.yml' }, { name: 'outs', label: 'Output ammessi verso l\'inventario host', ph: 'ip_web' }], 'Crea workspace (usa l\'ultimo commit di main)')}
      <p class="mute">Modulo d'esempio da salvare in <code>main.yml</code> con l'editor Codice (nel repository <code>infra</code>):</p><pre>resources:
  rete-app:
    type: rete
    attrs: {cidr: "10.20.0.0/24"}
  vm-web:
    type: vm
    attrs: {size: small, image: ubuntu-24}
outputs:
  ip_web: {value: [web-01.lan]}</pre></div>${wsHtml.join('')}
      <div class="card"><h2>Configurazione di host Linux</h2><h3>Inventario</h3>${F('finv', [{ name: 'name', label: 'Nome', value: 'negozio' }, { name: 'doc', label: 'Host (JSON; la chiave SSH di ogni host è obbligatoria)', type: 'textarea', rows: 5, wide: 1, value: JSON.stringify({ hosts: { 'web-01': { ssh_host_key: 'SHA256:k1' }, 'web-02': { ssh_host_key: 'SHA256:k2' }, 'web-03': { ssh_host_key: 'SHA256:k3' }, 'web-04': { ssh_host_key: 'SHA256:k4' } } }, null, 1), help: 'aggiungi "vars":{"simulate_failure":true} a un host per simulare un guasto' }], 'Salva inventario')}
      <p class="mute">Inventari esistenti: ${esc(inv.map(i => `${i.name} (v${i.version}, ${Object.keys(i.doc.hosts || {}).length} host)`).join(' · ') || 'nessuno')}</p>
      <h3>Esecuzione</h3>${inv.length ? F('fcr', [{ name: 'inv', label: 'Inventario', type: 'select', options: inv.map(i => [i.name, i.name]) }, { name: 'mode', label: 'Modalità', type: 'select', options: [['apply', 'apply (esegue)'], ['check', 'check (anteprima: non modifica)']] }, { name: 'batch', label: 'Host per gruppo', type: 'number', value: '2' }, { name: 'maxf', label: 'Soglia di errore (%)', type: 'number', value: '20' }, { name: 'prof', label: 'Profilo (compiti con moduli ammessi: package, file, service, lineinfile, command)', type: 'textarea', rows: 6, wide: 1, value: JSON.stringify({ tasks: [{ name: 'nginx installato', module: 'package', args: { name: 'nginx' }, become: true }, { name: 'messaggio del giorno', module: 'file', args: { path: '/etc/motd', content: 'Gestito da Aegis' } }, { name: 'nginx avviato', module: 'service', args: { name: 'nginx', state: 'started' }, become: true }] }, null, 1) }], 'Esegui') : '<p class="mute">Salva prima un inventario.</p>'}
      <div class="tbl"><table><tr><th>Esecuzione</th><th>Inventario</th><th>Modalità</th><th>Stato</th><th>Host</th><th></th></tr>${cr.map(r => `<tr><td class="mute">${dt(r.created_at)}</td><td>${esc(r.inventory)}</td><td>${esc(r.mode)}</td><td>${pill(r.status)}</td><td>${r.hosts}</td><td><button class="s" data-cr="${r.id}">Dettaglio</button></td></tr>`).join('') || '<tr><td colspan=6 class=mute>Nessuna esecuzione</td></tr>'}</table></div></div>`;
    }, after: () => {
      onForm('fw', async v => { const refs = await api('GET', `/v1/repos/${v.repo}/refs`); const sha = refs['refs/heads/main']; if (!sha) throw new Error('il repository non ha ancora un ramo main: salva il modulo con l\'editor Codice'); const r = await api('POST', `${P()}/iac/workspaces`, { name: v.name, module_rev: sha, repo_id: v.repo, path: v.path, allowed_outputs: v.outs ? v.outs.split(',').map(s => s.trim()) : [], providers: { sim: '1.0' } }); setResult('workspace creato', { id: r.id, modulo_fissato_a: sha }); refresh() });
      act('[data-pl]', async b => { const p = await api('POST', `/v1/iac/workspaces/${b.dataset.pl}/plan`); setResult('piano (i segreti sono redatti)', p.changes); refresh() });
      act('[data-ap]', async b => { const r = await api('POST', `/v1/iac/plans/${b.dataset.ap}/approve`, {}); setResult('piano approvato', r); toast('Piano approvato', 'ok'); refresh() });
      act('[data-apl]', async b => { const r = await api('POST', `/v1/iac/plans/${b.dataset.apl}/apply`); setResult('piano applicato', r); refresh() });
      act('[data-dr]', async b => { setResult('controllo del drift', await api('POST', `/v1/iac/workspaces/${b.dataset.dr}/drift`)) });
      act('[data-rm]', async b => { const a = prompt('Indirizzo della risorsa da cancellare nel provider simulato (es. vm.vm-web):', 'vm.vm-web'); if (!a) return; setResult('risorsa cancellata "dietro le quinte"', await api('POST', `/v1/iac/workspaces/${b.dataset.rm}/sim/remove-resource?addr=${encodeURIComponent(a)}`)); toast('Ora esegui il controllo drift', 'ok') });
      onForm('finv', async v => { const r = await api('PUT', `${P()}/inventories`, { name: v.name, doc: JSON.parse(v.doc) }); setResult('inventario salvato', r); refresh() });
      onForm('fcr', async v => { const r = await api('POST', `${P()}/config/runs`, { inventory: v.inv, profile: JSON.parse(v.prof), mode: v.mode, batch: +v.batch, max_fail_pct: +v.maxf }); setResult('esecuzione sugli host', r); refresh() });
      act('[data-cr]', async b => { const r = await api('GET', '/v1/config/runs/' + b.dataset.cr); setResult('dettaglio per host', r.hosts.map(h => ({ host: h.host, esito: h.outcome, modifiche: h.changes }))) });
    }
  },

  proofs: {
    t: 'Prove e audit', g: 'Prove', f: async () => {
      const rl = await rels();
      return `${guide('Le <b>prove</b> per chi deve verificare senza fidarsi di nessuno: ricostruire da un digest chi ha approvato e che cosa è stato verificato, esportare il <b>fascicolo di rilascio</b> firmato, controllare che il registro di <b>audit</b> non sia stato manomesso.', '<b>Auditor</b> (sola lettura). Anche security e responsabili possono consultare la tracciabilità.', 'Il fascicolo e l\'audit si verificano anche <b>offline</b>, senza accesso alla piattaforma: vedi il documento «Esercizio da shell».')}
      <div class="card"><h2>Tracciabilità</h2><div class="row"><select id="trel">${rl.map(r => `<option value="${r.id}">release ${esc(r.version)}</option>`).join('')}</select><button class="p" id="trb">Ricostruisci da un artefatto</button><button class="s" id="trs">Dal servizio (cosa gira ora)</button></div>
      <div class="row" style="margin-top:.5rem"><input id="cn" placeholder="dipendenza, es. flask"><input id="cv" placeholder="versione, es. 2.0.1"><button class="s" id="tc">Chi usa questa versione?</button></div></div>
      <div class="card"><h2>Fascicolo di rilascio</h2><div class="row"><select id="erel">${rl.map(r => `<option value="${r.id}">release ${esc(r.version)}</option>`).join('')}</select><button class="p" id="ec">Prepara il fascicolo</button><button class="s" id="ed">Scarica (.zip firmato)</button></div><p class="mute">Se manca una prova, il fascicolo è «incomplete» e la prova mancante è nominata con il requisito che la richiede.</p></div>
      <div class="card"><h2>Audit</h2><div class="row"><button class="p" id="av">Verifica la catena di hash</button><button class="s" id="am">Firma un manifesto</button><button class="s" id="ax">Scarica l'export (per la verifica offline)</button></div>
      <div class="row" style="margin-top:.5rem"><input id="af" placeholder="filtro azione, es. approval" value="approval"><button class="s" id="ae">Mostra eventi</button></div></div>`;
    }, after: () => {
      const rel = id => $(id).value, items = async id => (await api('GET', '/v1/releases/' + id)).items;
      $('#trb').onclick = async () => { try { const it = await items(rel('#trel')); const t = await api('GET', '/v1/trace/digest/' + it[0].digest); setResult('tracciabilità: chi, cosa, come, con quali controlli', { release: t.releases.map(r => ({ versione: r.version, commit: r.commits })), approvazioni: t.approvals.map(a => ({ approvatore: a.approver, decisione: a.decision, quando: a.at })), change: t.changes.map(c => ({ motivazione: c.reason, merge_request: c.merge_requests.map(m => m.title) })), build: t.builds.map(b => ({ run: short(b.run_id), commit: short(b.commit, 10) })), controlli: { attestazioni: t.checks.attestations.length, decisioni_policy: t.checks.policy_decisions.length, finding: t.checks.findings.map(f => f.identifier + ':' + f.status) }, target: t.targets.map(x => ({ env: x.env, salute: x.health })) }) } catch (e) { toast(e.message, 'bad') } };
      $('#trs').onclick = async () => { try { setResult('cosa gira ora e da dove viene', await api('GET', '/v1/trace/service/' + S.project)) } catch (e) { toast(e.message, 'bad') } };
      $('#tc').onclick = async () => { try { setResult('impatto della dipendenza', await api('GET', `/v1/trace/component?name=${encodeURIComponent($('#cn').value)}&version=${encodeURIComponent($('#cv').value)}`)) } catch (e) { toast(e.message, 'bad') } };
      $('#ec').onclick = async () => { try { const r = await api('POST', `/v1/releases/${rel('#erel')}/evidence`); setResult('fascicolo preparato', r) } catch (e) { toast(e.message, 'bad') } };
      $('#ed').onclick = async () => { try { const g = await api('GET', `/v1/releases/${rel('#erel')}/evidence`); if (!g.download) throw new Error('prima prepara il fascicolo'); await download(g.download, 'fascicolo-rilascio.zip'); toast('Scaricato', 'ok') } catch (e) { toast(e.message, 'bad') } };
      $('#av').onclick = async () => { try { setResult('integrità dell\'audit', await api('GET', '/v1/audit/verify')) } catch (e) { toast(e.message, 'bad') } };
      $('#am').onclick = async () => { try { setResult('manifesto firmato e copiato nel dominio separato', await api('POST', '/v1/audit/manifests')) } catch (e) { toast(e.message, 'bad') } };
      $('#ax').onclick = async () => { try { await download('/v1/audit/export', 'audit-export.json'); toast('Scaricato', 'ok') } catch (e) { toast(e.message, 'bad') } };
      $('#ae').onclick = async () => { try { const l = await api('GET', '/v1/audit/events?action=' + encodeURIComponent($('#af').value)); setResult('eventi di audit', l.slice(0, 25).map(e => ({ quando: dt(e.ts), chi: e.actor, azione: e.action, esito: e.outcome }))) } catch (e) { toast(e.message, 'bad') } };
    }
  },

  ai: {
    t: 'Assistente AI', g: 'Per iniziare', f: async () => {
      const L = await api('GET', '/v1/ai-agents'), pr = await safe('/v1/projects'), O = location.origin, n = S.aiNew, tk = n ? n.token : '<IL-TUO-TOKEN>';
      const CA = `curl -k -o ~/aegis-ca.crt ${O}/ca.crt`;
      const cfg = !n ? '' : JSON.stringify({ mcpServers: { aegis: { type: 'http', url: O + '/mcp', headers: { Authorization: 'Bearer ' + tk } } } }, null, 2);
      const snip = !n ? '' : `<p><b>1.</b> Sul computer dove usi il client MCP, scarica il certificato della piattaforma:</p>
        <pre>${esc(CA)}</pre><button class="s" data-copy="${esc(CA)}">Copia</button>
        <p><b>2.</b> Aggiungi il server MCP alla configurazione del client (indirizzo <code>${esc(O)}/mcp</code>, trasporto HTTP, intestazione <code>Authorization: Bearer …</code>):</p>
        <pre>${esc(cfg)}</pre><button class="s" data-copy="${esc(cfg)}">Copia</button>
        <p class="mute">Se il client non si fida del certificato, indica <code>~/aegis-ca.crt</code> come autorità attendibile (per esempio con la variabile <code>NODE_EXTRA_CA_CERTS</code> o <code>SSL_CERT_FILE</code>) oppure installalo tra i certificati del computer. Il client usa il proprio abbonamento o la propria chiave: la piattaforma non vede e non usa i tuoi account esterni.</p>`;
      const newCard = !n ? '' : `<div class="card" style="border-color:var(--ok)"><h2>«${esc(n.username)}» è pronto</h2><p class="warn"><b>Il token compare solo adesso</b>: copialo ora. Se lo perdi, genera un token nuovo (il vecchio smette di funzionare). Scade il <b>${dt(n.token_expires_at)}</b>.</p>${snip}
        <div class="row"><button class="p" id="ai-done">Ho copiato tutto, nascondi il token</button></div></div>`;
      const roleBox = r => `<label class="chk"><input type="checkbox" name="role" value="${r}"> ${esc(ROLE_LABEL[r] || r)}</label>`;
      const form = L.delegable_roles.length ? `<form class="frm" id="ai-f"><label>Nome (minuscole, cifre e trattini)<input name="name" required pattern="[a-z0-9][a-z0-9._-]{1,30}" placeholder="assistente-sviluppo"></label>
        <label>Quale assistente<select name="provider">${Object.entries(L.providers).map(([k, v]) => `<option value="${k}">${esc(v)}</option>`).join('')}</select></label>
        <label>Su quale progetto<select name="project"><option value="">Tutti quelli a cui ho accesso</option>${pr.map(p => `<option value="${esc(p.slug)}">${esc(p.name)}</option>`).join('')}</select></label>
        <label>Il token vale<select name="ttl"><option value="7">7 giorni</option><option value="30" selected>30 giorni</option><option value="90">90 giorni</option></select></label>
        <fieldset class="wide"><legend>Che cosa può fare (puoi delegare solo ciò che puoi fare tu)</legend>${L.delegable_roles.map(roleBox).join('')}<small class="mute">Chi scrive il codice (Sviluppatore) non può anche approvarlo o rilasciarlo. Amministratore e Firmatario non si delegano mai.</small></fieldset>
        <div class="row"><button class="p" type="submit">Crea assistente</button><span class="err" id="ai-f-e"></span></div></form>` : '<p class="mute">Il tuo profilo non permette di delegare nulla a un assistente.</p>';
      const rows = L.agents.map(a => `<tr class="${a.active ? '' : 'mute'}"><td><b>${esc(a.username)}</b><br><span class="mute">${esc(L.providers[a.provider] || a.provider)} · di ${esc(a.owner)}</span></td><td>${a.roles.map(r => `<span class="pill">${esc(r)}</span>`).join(' ') || '—'}</td><td>${esc(a.project || 'tutti')}</td>
        <td>${a.active ? `${dt(a.token_expires_at)}` : '<span class="bad">revocato</span>'}</td><td>${a.last_activity ? dt(a.last_activity) + `<br><span class="mute">${a.calls_24h} azioni nelle ultime 24 h</span>` : '<span class="mute">mai usato</span>'}</td>
        <td>${a.active ? `<button class="s" data-rot="${a.id}">Nuovo token</button> <button class="s d" data-rev="${a.id}">Revoca</button>` : ''}</td></tr>`).join('');
      return `${guide('Fai lavorare un assistente AI (qualunque client MCP) sul codice di questo progetto. L\'assistente <b>non usa il tuo account</b>: ha una identità propria, solo i ruoli che scegli, un token che scade, e tutto ciò che fa è registrato a suo nome (e a tuo nome come responsabile).', '<b>Chiunque</b> può delegare ai propri assistenti i ruoli che ha; l\'amministratore qualunque ruolo tranne admin e firmatario.', 'Un assistente non può approvare ciò che scrive, né autorizzare una promozione in produzione (serve il tuo codice a 6 cifre). Revocalo quando non ti serve.')}
      ${newCard}<div class="card"><h2>Nuovo assistente</h2>${form}</div>
      <div class="card"><h2>I miei assistenti</h2><div class="tbl"><table><tr><th>Assistente</th><th>Ruoli</th><th>Progetto</th><th>Token scade</th><th>Ultima attività</th><th></th></tr>${rows || '<tr><td colspan=6 class=mute>Nessun assistente.</td></tr>'}</table></div></div>`;
    }, after: () => {
      $$('[data-copy]').forEach(b => b.onclick = async () => { try { await navigator.clipboard.writeText(b.dataset.copy); toast('Copiato', 'ok') } catch (e) { toast('Copia non riuscita: seleziona il testo a mano', 'bad') } });
      $('#ai-done') && ($('#ai-done').onclick = () => { S.aiNew = null; refresh() });
      const f = $('#ai-f'); if (f) f.onsubmit = async e => { e.preventDefault(); $('#ai-f-e').textContent = ''; const fd = new FormData(f); try { const roles = fd.getAll('role'); if (!roles.length) throw new Error('scegli almeno un ruolo');
        S.aiNew = await api('POST', '/v1/ai-agents', { name: fd.get('name'), provider: fd.get('provider'), roles, project_id: fd.get('project') || null, ttl_days: +fd.get('ttl') }); refresh() } catch (err) { $('#ai-f-e').textContent = err.message } };
      act('[data-rot]', async b => { if (!confirm('Il token attuale smetterà di funzionare subito. Continuare?')) return; S.aiNew = await api('POST', `/v1/ai-agents/${b.dataset.rot}/rotate`, {}); refresh() });
      act('[data-rev]', async b => { if (!confirm('Revocare l\'assistente? Perde ruoli e token subito, e non si può riattivare (se ne crea un altro).')) return; await api('DELETE', `/v1/ai-agents/${b.dataset.rev}`); toast('Assistente revocato', 'ok'); refresh() });
    }
  },
  users: {
    t: 'Persone', g: 'Amministrazione', f: async () => {
      const l = await api('GET', '/v1/users'); const ROLES = Object.keys(ROLE_LABEL);
      return `${guide('Chi si registra sceglie un profilo (mai <b>admin</b>). Il ruolo <b>admin</b> lo può assegnare <b>solo un amministratore</b>. L\'ultimo amministratore non si può rimuovere.', '<b>Amministratore</b>.')}
      <div class="card"><h2>Utenti</h2><div class="tbl"><table><tr><th>Utente</th><th>Stato</th><th>Profili</th><th>Aggiungi profilo</th></tr>${l.map(u => `<tr><td><b>${esc(u.username)}</b><br><span class="mute">${esc(u.kind)}</span></td><td>${u.active ? '<span class=ok>attivo</span>' : u.confirmed === false ? '<span class=warn>in attesa di conferma OTP</span>' : '<span class=bad>disattivato</span>'}</td><td>${(u.roles || []).map(r => `<span class="pill">${esc(r.role)}</span> <button class="s" data-unb="${r.binding_id}" title="revoca">×</button>`).join(' ') || '<span class=mute>nessuno</span>'}</td><td><select id="r-${u.id}">${ROLES.map(r => `<option>${r}</option>`).join('')}</select> <button class="s" data-add="${u.id}">Assegna</button></td></tr>`).join('')}</table></div>
      <div class="row" style="margin-top:.6rem"><b>Registrazione autonoma:</b><button class="s" data-reg="open">aperta</button><button class="s" data-reg="closed">chiusa</button><span class="mute">chiudila dopo aver creato gli utenti</span></div></div>`;
    }, after: () => {
      act('[data-add]', async b => { await api('POST', '/v1/role-bindings', { user_id: b.dataset.add, role: $('#r-' + b.dataset.add).value }); toast('Profilo assegnato', 'ok'); refresh() });
      act('[data-unb]', async b => { await api('DELETE', '/v1/role-bindings/' + b.dataset.unb); refresh() });
      act('[data-reg]', async b => { const r = await api('PUT', '/v1/admin/registration', { mode: b.dataset.reg }); toast('Registrazione ' + (r.mode === 'open' ? 'aperta' : 'chiusa'), 'ok') });
    }
  },

  system: {
    t: 'Sistema', g: 'Amministrazione', f: async () => {
      let st = {}, cn = [], comp = [], inb = [], bk = []; try { st = await api('GET', '/v1/admin/status'); cn = await api('GET', '/v1/connectors/instances'); bk = await api('GET', '/v1/ops/backups') } catch (e) { } try { comp = await api('GET', '/v1/compliance/status') } catch (e) { } try { inb = await api('GET', '/v1/inbox') } catch (e) { }
      const isAdm = S.me.roles.some(r => r.role === 'admin'); let sto = null; if (isAdm) { try { sto = await api('GET', '/v1/storage') } catch (e) { } }
      const stoCard = !sto ? '' : `<div class="card"><h2>Archiviazione di codice e artefatti</h2>
        ${sto.configured && sto.enabled ? `<p><b class="ok">● S3 attivo</b> · bucket <code>${esc(sto.bucket)}</code> su <code>${esc(sto.endpoint)}</code><br><span class="mute">Cifratura <b>AES-256-GCM sul lato client</b>: i dati escono già cifrati · trasmissione protetta da <b>TLS</b>${sto.custom_ca ? ' (CA propria)' : ''} · chiavi di accesso cifrate nel vault</span></p>
          <p>Copiati: <b>${sto.blobs_synced}</b> artefatti (${(sto.bytes_synced / 1048576).toFixed(1)} MB) e <b>${sto.repos_synced}</b> di ${sto.repos_total} repository · ancora da copiare: <b>${sto.blobs_pending}</b> artefatti, <b>${sto.repos_pending}</b> repository ${sto.blobs_pending + sto.repos_pending ? '<span class="mute">(avviene da solo in background)</span>' : '<span class="ok">— tutto al sicuro</span>'}${sto.last_error ? `<br><span class="bad">Ultimo errore: ${esc(sto.last_error)}</span>` : ''}</p>
          <div class="row"><button class="p" id="st-rt">Prova di ripristino</button><button class="s" id="st-vf">Verifica la connessione</button><button class="s" id="st-sy">Copia ora</button><button class="s d" id="st-off">Spegni</button></div>`
        : sto.configured ? `<p><b class="warn">● S3 configurato ma spento</b>: codice e artefatti stanno solo su questo server.</p><div class="row"><button class="p" id="st-on">Accendi</button></div>`
        : `<p><b>Locale</b>: codice e artefatti stanno solo sul disco di questo server. Collega un S3 per averne una copia <b>cifrata e al sicuro</b>: se il server si guasta, si ricostruisce tutto da lì.</p>`}
        <details class="adv" ${sto.configured ? '' : 'open'}><summary>${sto.configured ? 'Cambia le impostazioni dell\'S3' : 'Collega un S3'}</summary>
        ${F('fst', [{ name: 'endpoint', label: 'Indirizzo del servizio S3 (https)', ph: 'https://s3.esempio.it', value: sto.endpoint || '', req: 1 }, { name: 'bucket', label: 'Bucket', value: sto.bucket || '', req: 1 }, { name: 'region', label: 'Regione', value: sto.region || 'us-east-1' }, { name: 'prefix', label: 'Prefisso', value: sto.prefix || 'aegis' },
          { name: 'ak', label: 'Chiave di accesso' + (sto.configured ? ' (vuota = invariata)' : ''), type: 'password' }, { name: 'sk', label: 'Chiave segreta' + (sto.configured ? ' (vuota = invariata)' : ''), type: 'password' }, { name: 'ps', label: 'Indirizzamento', type: 'select', options: [['1', 'path-style (MinIO, Ceph, la maggior parte degli S3 privati)'], ['0', 'virtual-host (AWS S3)']], value: sto.path_style === false ? '0' : '1' },
          { name: 'cache', label: 'Limite della copia locale (GB, vuoto = nessuno)', type: 'number', value: sto.cache_max_gb || '' }, { name: 'ca', label: 'Certificato della CA del servizio S3 (solo se è una CA interna)', type: 'textarea', rows: 4, ph: '-----BEGIN CERTIFICATE-----', wide: 1 }], 'Verifica e attiva')}
        <p class="mute">«Verifica e attiva» scrive e rilegge un oggetto di prova, controlla che quello che sta nell'S3 <b>non sia leggibile</b> e solo allora attiva. I dati già presenti vengono copiati in automatico.</p></details></div>`;
      return `${guide('Stato del prodotto, connettori aziendali, catalogo dei controlli NIS2/ISO 27001, notifiche in console, backup e prova di ripristino.', '<b>Amministratore</b> (alcune sezioni anche auditor e security).')}
      <div class="card"><h2>Stato</h2><p>Versione <b>${esc(st.version)}</b> · PostgreSQL ${esc(st.dependencies?.postgresql)} · ${esc(st.dependencies?.git)}<br>Ultimo aggiornamento del feed: <b>${esc(st.last_updates?.vulnerability_feed || 'mai')}</b> · regole scanner ${esc(st.last_updates?.scanner_rules)}</p></div>
      ${stoCard}
      <div class="card"><h2>Backup e ripristino</h2>
      <div id="bkf"><p style="margin-top:0"><b>Dove salvare il backup</b></p>
        <label class="opt"><input type="radio" name="bkd" value="local" checked> <span><b>Solo su questo sistema</b>: poi lo scarichi dalla tabella qui sotto.</span></label>
        ${sto && sto.configured ? `<label class="opt"><input type="radio" name="bkd" value="s3-system"> <span><b>Sull'S3 configurato sul sistema</b> (bucket <code>${esc(sto.bucket)}</code>${sto.enabled ? '' : ', al momento spento'}): copia cifrata sul lato client, oltre a quella locale.</span></label>` : ''}
        <label class="opt"><input type="radio" name="bkd" value="s3-custom"> <span><b>Su un altro S3</b>: indico io i dati (non vengono salvati: servono solo per questo backup).</span></label>
        <div id="bk-c" class="frm" style="display:none">
          <label>Indirizzo del servizio S3 (https)<input id="bk-ep" placeholder="https://s3.esempio.it" autocomplete="off"></label><label>Bucket<input id="bk-bu" autocomplete="off"></label>
          <label>Regione<input id="bk-re" value="us-east-1" autocomplete="off"></label><label>Prefisso<input id="bk-pf" value="aegis" autocomplete="off"></label>
          <label>Chiave di accesso<input id="bk-ak" type="password" autocomplete="new-password"></label><label>Chiave segreta<input id="bk-sk" type="password" autocomplete="new-password"></label>
          <label>Indirizzamento<select id="bk-ps"><option value="1">path-style (MinIO, Ceph, la maggior parte degli S3 privati)</option><option value="0">virtual-host (AWS S3)</option></select></label>
          <label class="wide">Certificato della CA del servizio S3 (solo se è una CA interna)<textarea id="bk-ca" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label></div>
        <div class="row"><button class="p" id="bk">Esegui un backup ora</button></div>
        <p class="mute">Sull'S3 vanno il database e i dati, cifrati prima dell'invio. Le chiavi di firma e del vault <b>non vengono mai copiate sull'S3</b>: scaricale dalla tabella (serve il codice a 6 cifre) e conservale in un posto separato.</p></div>
      <p class="mute">La prova di ripristino ricostruisce tutto in un database e una cartella <b>isolati</b>, verifica riferimenti, firme, catena dell'audit e disponibilità degli artefatti, poi elimina la copia.</p>
      <div class="tbl"><table><tr><th>Backup</th><th>Quando</th><th>File da scaricare</th><th>Copia S3</th><th></th></tr>${bk.map(b => `<tr><td class="mute">${esc(b.path.split('/').pop())}</td><td>${dt(b.taken_at)}</td>
        <td>${(b.files || []).map(f => `<button class="s" data-dl="${esc(b.path)}" data-name="${esc(f.name)}" data-key="${f.key ? 1 : 0}" title="${f.key ? 'chiavi: custodia separata, serve il codice a 6 cifre' : ''}">${esc(f.name)} · ${f.size > 1048576 ? (f.size / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(f.size / 1024)) + ' kB'}${f.key ? ' 🔑' : ''}</button>`).join(' ') || '<span class="mute">file non più presenti</span>'}</td>
        <td class="mute">${b.s3 ? `<span class="ok">sì</span> · ${esc(b.s3.bucket)}` : 'no'}</td><td><button class="s" data-rt="${esc(b.path)}">Prova di ripristino</button></td></tr>`).join('') || '<tr><td colspan=5 class=mute>Nessun backup</td></tr>'}</table></div></div>
      <div class="card"><h2>Connettori</h2><div class="tbl"><table><tr><th>Istanza</th><th>Tipo</th><th>Vincolo</th><th>Stato</th><th>Arretrato</th><th>Scarti</th><th>Ultimo errore</th></tr>${cn.map(c => `<tr><td>${esc(c.name)}</td><td>${esc(c.connector_id)}</td><td>${esc(c.binding)}</td><td>${c.active ? 'attivo' : 'sospeso'}</td><td>${c.backlog}</td><td>${c.dead_letters}</td><td class=bad>${esc(c.last_error || '')}</td></tr>`).join('') || '<tr><td colspan=7 class=mute>Nessun connettore: il prodotto funziona in modalità autonoma</td></tr>'}</table></div></div>
      <div class="card"><h2>Catalogo dei controlli (NIS2 / ISO 27001)</h2><div class="row"><button class="s" id="cs">Carica il catalogo iniziale</button></div><div class="tbl"><table><tr><th>Quadro</th><th>Riferimento</th><th>Valutazione</th><th>Prove</th></tr>${comp.map(c => `<tr><td>${esc(c.framework)}</td><td>${esc(c.reference)}</td><td>${pill(c.evaluation)}</td><td>${c.evidence.map(e => `<span class="${e.state === 'present' ? 'ok' : e.state === 'expired' ? 'warn' : 'bad'}">${esc(e.evidence)}: ${esc(e.state)}</span>`).join('<br>')}</td></tr>`).join('') || '<tr><td colspan=4 class=mute>Catalogo vuoto</td></tr>'}</table></div><p class="mute">«Non valutato» è onesto: avere le prove non significa avere deciso l'applicabilità; la decide una persona con una motivazione.</p></div>
      <div class="card"><h2>Notifiche in console</h2><ul>${inb.slice(0, 10).map(n => `<li><b>${esc(n.subject)}</b> <span class=mute>${dt(n.created_at)}</span><br><span class=mute>${esc(n.body.slice(0, 140))}</span></li>`).join('') || '<li class=mute>Nessuna notifica</li>'}</ul></div>`;
    }, after: () => {
      onForm('fst', async v => { const r = await api('PUT', '/v1/storage/s3', { endpoint: v.endpoint, bucket: v.bucket, region: v.region || 'us-east-1', prefix: v.prefix || 'aegis', path_style: v.ps !== '0', access_key: v.ak || null, secret_key: v.sk || null, ca_pem: v.ca || null, cache_max_gb: v.cache ? +v.cache : null, activate: true });
        setResult('S3 verificato e attivato', { cifrato_prima_dell_invio: r.verifica.stored_is_ciphertext, andata_e_ritorno: r.verifica.round_trip_ok, tls: r.verifica.tls, nota: r.nota }); toast('S3 attivo', 'ok'); refresh() });
      const stAct = (id, path, title, fmt) => { const b = $(id); if (b) b.onclick = async () => { b.disabled = true; try { const r = await api('POST', path); setResult(title, fmt ? fmt(r) : r); toast('Fatto', 'ok'); refresh() } catch (e) { toast(e.message, 'bad') } finally { b.disabled = false } } };
      stAct('#st-rt', '/v1/storage/restore-test', 'prova di ripristino', r => ({ esito: r.ok ? 'OK' : 'PROBLEMI', artefatto: r.blob, repository: r.repository }));
      stAct('#st-vf', '/v1/storage/verify', 'verifica della connessione'); stAct('#st-sy', '/v1/storage/sync', 'copia in S3'); stAct('#st-off', '/v1/storage/disable', 'S3 spento'); stAct('#st-on', '/v1/storage/enable', 'S3 acceso');
      $$('input[name=bkd]').forEach(r => r.onchange = () => { $('#bk-c').style.display = $('input[name=bkd]:checked').value === 's3-custom' ? '' : 'none' });
      $('#bk') && ($('#bk').onclick = async () => { const bt = $('#bk'); bt.disabled = true; const dest = $('input[name=bkd]:checked').value;
        try { const body = { destination: dest }; if (dest === 's3-custom') body.s3 = { endpoint: $('#bk-ep').value, bucket: $('#bk-bu').value, region: $('#bk-re').value || 'us-east-1', prefix: $('#bk-pf').value || 'aegis', access_key: $('#bk-ak').value, secret_key: $('#bk-sk').value, path_style: $('#bk-ps').value !== '0', ca_pem: $('#bk-ca').value || null };
          const r = await api('POST', '/v1/ops/backup', body); setResult('backup eseguito', { cartella: r.path.split('/').pop(), file: r.files, copia_su_s3: r.s3 ? { bucket: r.s3.bucket, file_cifrati: r.s3.keys.length } : 'no' }); toast('Backup eseguito', 'ok'); refresh() } catch (e) { toast(e.message, 'bad') } finally { bt.disabled = false } });
      act('[data-dl]', async b => { let otp = null; if (b.dataset.key === '1') { otp = prompt("Per scaricare le chiavi serve il codice a 6 cifre dell'app di autenticazione:"); if (!otp) return }
        const r = await api('POST', '/v1/ops/backups/download', { path: b.dataset.dl, name: b.dataset.name, otp }); const a = document.createElement('a'); a.href = r.url; a.download = ''; document.body.appendChild(a); a.click(); document.body.removeChild(a); toast('Download avviato', 'ok') });
      act('[data-rt]', async b => { const r = await api('POST', '/v1/ops/restore-test', { path: b.dataset.rt }); setResult(r.ok ? 'ripristino valido' : 'RIPRISTINO NON VALIDO', r.checks) });
      $('#cs') && ($('#cs').onclick = async () => { try { await api('POST', '/v1/compliance/seed'); refresh() } catch (e) { toast(e.message, 'bad') } });
    }
  }
};
const NAV_GROUPS = ['Per iniziare', 'Sviluppo', 'Rilascio', 'Sicurezza', 'Infrastruttura', 'Prove', 'Amministrazione'];

async function showRun(id) {
  const r = await api('GET', '/v1/runs/' + id); let q = ''; try { const x = await api('GET', `/v1/runs/${id}/quality`); q = `<p>Copertura sul codice modificato: <b>${esc(x.coverage.state)}</b>${x.coverage.percent != null ? ' (' + x.coverage.percent + '%)' : ''} · problemi dell'analisi statica: ${(x.issues || []).length}</p>` } catch (e) { }
  $('#rd').innerHTML = `<div class="card"><h2>Run ${short(r.id)} ${pill(r.status)} <span class="mute">fiducia: ${esc(r.trust)}</span></h2>${q}<div class="tbl"><table><tr><th>Job</th><th>Dipende da</th><th>Stato</th><th>Tentativi (clic per il log)</th></tr>${r.jobs.map(j => `<tr><td><b>${esc(j.name)}</b></td><td>${esc(j.needs.join(', ') || '—')}</td><td>${pill(j.status)}</td><td>${j.attempts.map(t => `<a href="#" data-log="${t.id}">#${t.n} ${esc(t.status)}${t.exit_cause && t.exit_cause !== 'ok' ? ' (' + esc(t.exit_cause) + ')' : ''}</a> <span class="mute">${esc(t.runner_id || '')}</span>`).join(' · ')}</td></tr>`).join('')}</table></div><pre id="log" hidden></pre></div>`;
  $$('[data-log]').forEach(x => x.onclick = async ev => { ev.preventDefault(); const l = await api('GET', '/v1/attempts/' + x.dataset.log + '/log'); const p = $('#log'); p.hidden = false; p.textContent = l.log });
}
function primaryViews() {
  const r = new Set(S.me.roles.map(x => x.role)), p = ['home'];
  if (['developer', 'reviewer', 'release_manager', 'security', 'operations', 'auditor', 'admin'].some(x => r.has(x))) p.push('ai');
  if (r.has('developer') || r.has('reviewer')) p.push('code', 'mr');
  if (r.has('developer') || r.has('reviewer') || r.has('release_manager')) p.push('artifacts');
  if (r.has('release_manager') || r.has('operations')) p.push('releases'); if (r.has('operations') || r.has('admin')) p.push('envs');
  if (['developer', 'reviewer', 'release_manager', 'security', 'auditor'].some(x => r.has(x))) p.push('security'); if (r.has('security') || r.has('auditor') || r.has('admin')) p.push('cyber'); if (r.has('auditor')) p.push('proofs'); if (r.has('admin')) p.push('projects', 'users');
  return p;
}
const slugify = t => t.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'progetto';
const cap = t => t ? t[0].toUpperCase() + t.slice(1) : t;
function go(v, route = '') { S.view = v; S.route = route; location.hash = '#/' + v + (route ? '/' + route : ''); render() }
window.addEventListener('hashchange', () => { const [v, ...rest] = location.hash.slice(2).split('/'), route = rest.join('/'); if (v && VIEWS[v] && (v !== S.view || route !== (S.route || ''))) { S.view = v; S.route = route; render() } });

/* ---------- accesso e registrazione ---------- */
async function renderAuth(root, mode = 'login', msg = '') {
  if (!S.setupSeen) { try { const st = await (await fetch('/v1/setup/status', { cache: 'no-store' })).json(); if (st.needed && typeof renderSetup === 'function') return renderSetup(root, st) } catch (e) { } S.setupSeen = true }
  root.innerHTML = `<div class="card login"><div class="row" style="margin-bottom:.8rem"><button class="s" id="tl" ${mode === 'login' ? 'disabled' : ''}>Accedi</button><button class="s" id="tr" ${mode !== 'login' ? 'disabled' : ''}>Registrati</button></div><div id="f"></div></div>`;
  $('#tl').onclick = () => renderAuth(root, 'login'); $('#tr').onclick = () => renderAuth(root, 'register'); const f = $('#f');
  if (mode === 'login') {
    f.innerHTML = `<h2>Accesso</h2><label>Organizzazione<input id="t" value="${esc(S.tenant || '')}"></label><label>Utente<input id="u" autocomplete="username"></label><label>Password<input id="p" type="password" autocomplete="current-password"></label><label>Codice di Google Authenticator<input id="o" inputmode="numeric" autocomplete="one-time-code" maxlength="6"></label><button class="p" id="go">Accedi</button><div class="err" id="e">${esc(msg)}</div>`;
    const doLogin = async () => { try { const r = await api('POST', '/v1/auth/login', { tenant: $('#t').value, username: $('#u').value, password: $('#p').value, otp: $('#o').value || null }); S.token = r.token; S.tenant = $('#t').value; sessionStorage.setItem('aegis_token', S.token); sessionStorage.setItem('aegis_tenant', S.tenant); render() } catch (e) { $('#e').textContent = e.message } };
    $('#go').onclick = doLogin; $('#o').onkeydown = e => { if (e.key === 'Enter') doLogin() }; return;
  }
  let o = {}; try { o = await api('GET', '/v1/register/options' + (S.tenant ? '?tenant=' + encodeURIComponent(S.tenant) : '')) } catch (e) { }
  const first = o.first_account_is_admin;
  f.innerHTML = `<h2>Registrazione</h2>${first ? '<p class="warn"><b>Primo account dell\'organizzazione:</b> diventerà <b>amministratore</b>.</p>' : '<p class="mute">Scegli il profilo. Il ruolo <b>admin</b> può essere assegnato solo da un amministratore.</p>'}
  <label>Organizzazione<input id="t" value="${esc(o.tenant || S.tenant || '')}" ${o.tenant && !first ? 'readonly' : ''}></label><label>Utente (minuscole, cifre . _ -)<input id="u" autocomplete="username"></label><label>Password (min 12)<input id="p" type="password" autocomplete="new-password"></label>
  ${first ? '' : `<label>Profilo<select id="r">${(o.roles || []).map(r => `<option value="${r}">${esc(ROLE_LABEL[r] || r)}</option>`).join('')}</select></label>`}
  <button class="p" id="go">Crea account</button><div class="err" id="e">${o.registration === 'closed' && !first ? 'La registrazione è chiusa: chiedi a un amministratore.' : ''}</div>`;
  $('#go').onclick = async () => {
    try {
      const t = $('#t').value, u = $('#u').value, p = $('#p').value; const r = await api('POST', '/v1/register', { tenant: t, username: u, password: p, role: first ? null : $('#r').value });
      f.innerHTML = `<h2>Configura Google Authenticator</h2><p>1) Apri l'app → <b>+</b> → <b>Scansiona codice QR</b>.<br>2) Oppure «Inserisci chiave di configurazione», account <code>${esc(u)}</code>, chiave:</p><p><code style="font-size:1.05rem;user-select:all">${esc(r.mfa_secret)}</code></p><p style="text-align:center"><img alt="QR code" width="220" height="220" src="${r.qr_svg_data_uri}" style="background:#fff;padding:6px;border-radius:8px"></p><p class="mute">Profilo che sarà attivato: <b>${esc(r.role_on_confirm)}</b>. L'account è inattivo finché non confermi il codice.</p>
      <label>Codice a 6 cifre mostrato dall'app<input id="o" inputmode="numeric" maxlength="6" autocomplete="one-time-code"></label><button class="p" id="cf">Conferma e attiva</button><div class="err" id="e"></div>`;
      $('#cf').onclick = async () => { try { const c = await api('POST', '/v1/register/confirm', { tenant: t, username: u, password: p, otp: $('#o').value }); S.tenant = t; sessionStorage.setItem('aegis_tenant', t); renderAuth(root, 'login', 'Account attivo (' + c.role + '): ora puoi accedere.') } catch (e) { $('#e').textContent = e.message } };
    } catch (e) { $('#e').textContent = e.message }
  };
}

/* ---------- guscio ---------- */
async function render(keepResult) {
  const root = $('#app'); if (!S.token) return renderAuth(root);
  try {
    S.me = await api('GET', '/v1/me'); const pr = await api('GET', '/v1/projects'); if (!S.project || !pr.find(p => p.slug === S.project)) S.project = pr[0]?.slug || null; sessionStorage.setItem('aegis_project', S.project || '');
    document.title = 'Aegis · ' + S.me.username;      // ogni scheda del browser è una sessione separata: il titolo dice di chi
    if (!VIEWS[S.view]) S.view = 'home';
    const prim = primaryViews(), btn = ([k, v]) => `<button data-v="${k}" class="${S.view === k ? 'on' : ''}">${v.t}</button>`;
    const nav = prim.map(k => btn([k, VIEWS[k]])).join('') + `<details class="more" ${prim.includes(S.view) ? '' : 'open'}><summary>Altro</summary>${Object.entries(VIEWS).filter(([k, v]) => !prim.includes(k) && (!v.show || v.show())).map(btn).join('')}</details>`;
    root.innerHTML = `<div class="layout"><aside><h1><img class="lg" src="/ui/logo.svg" alt="">AEGIS</h1>${nav}</aside><div><div class="top"><span class="mute">Progetto</span><select id="pj">${pr.map(p => `<option ${p.slug === S.project ? 'selected' : ''} value="${esc(p.slug)}">${esc(p.name)}</option>`).join('') || '<option>(nessuno)</option>'}</select><span class="sp"></span><span class="mute">${esc(S.me.username)} · ${esc([...new Set(S.me.roles.map(r => r.role))].join(', '))}${S.me.emergency ? ' · <b class=bad>EMERGENZA</b>' : ''}</span><button class="s" id="lo">Esci</button></div><main>${S.view === 'home' ? '' : `<h1 style="font-size:1.3rem;margin:.2rem 0 1rem">${VIEWS[S.view].t}</h1>`}<div id="v"><p class="mute">Caricamento…</p></div><div id="result"></div></main></div></div>`;
    $('#lo').onclick = async () => { try { await api('POST', '/v1/auth/logout') } catch (e) { } logout() }; $('#pj').onchange = e => { S.project = e.target.value; sessionStorage.setItem('aegis_project', S.project); render() };
    $$('aside button').forEach(b => b.onclick = () => go(b.dataset.v));
    const V = VIEWS[S.view]; S.lerr = 0; try { const html = await V.f(); $('#v').innerHTML = (S.lerr ? `<div class="card" id="lerr" style="border-color:var(--warn)"><b class="warn">Alcuni dati non sono stati caricati</b> (connessione interrotta?). Quello che vedi potrebbe essere incompleto. <button class="s" id="lerr-b">Riprova</button></div>` : '') + html; if (S.lerr) $('#lerr-b').onclick = refresh; V.after && V.after() } catch (e) { $('#v').innerHTML = `<div class="card err">${esc(e.message)}</div>` }
    showResult();
  } catch (e) { if (S.token) $('#app').innerHTML = `<div class="card err" style="margin:2rem">${esc(e.message)}</div>` }
}
render();
