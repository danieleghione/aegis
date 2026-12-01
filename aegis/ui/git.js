'use strict';
/* Sezione «Codice»: un client git nel browser, con la stessa logica dei client che già conosci (GitHub, GitLab, Gitea).
   Un repository ha: un selettore del ramo, il percorso a molliche, la tabella di cartelle e file con l'ultimo commit di ognuno, il file con i numeri di riga,
   la cronologia, il dettaglio di un commit con le differenze, l'elenco dei rami. Ogni schermata ha un indirizzo (#/code/repo/tree/ramo/cartella): i pulsanti Indietro/Avanti e i link funzionano.
   Si scrive sempre su un ramo: sul ramo protetto la modifica va su un ramo nuovo con richiesta di revisione, come da regola del progetto. */

const GI = {
  dir: '<path fill="currentColor" d="M1.5 3A1.5 1.5 0 0 1 3 1.5h3.2c.4 0 .8.2 1.1.5l1.1 1.2H13a1.5 1.5 0 0 1 1.5 1.5v7.8A1.5 1.5 0 0 1 13 14H3a1.5 1.5 0 0 1-1.5-1.5z"/>',
  file: '<path d="M4 1.5h5L12.5 5v9a.5.5 0 0 1-.5.5H4a.5.5 0 0 1-.5-.5v-12A.5.5 0 0 1 4 1.5z M9 1.5V5h3.5" fill="none" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round"/>',
  branch: '<g fill="none" stroke="currentColor" stroke-width="1.3"><circle cx="4.5" cy="3.5" r="1.6"/><circle cx="4.5" cy="12.5" r="1.6"/><circle cx="11.5" cy="5.5" r="1.6"/><path d="M4.5 5.1v5.8M11.5 7.1c0 2.4-2.6 2.6-7 3.4"/></g>',
  commit: '<g fill="none" stroke="currentColor" stroke-width="1.3"><circle cx="8" cy="8" r="2.7"/><path d="M1 8h4.3M10.7 8H15"/></g>',
  lock: '<path fill="currentColor" d="M4.5 7V5a3.5 3.5 0 0 1 7 0v2h.5A1.5 1.5 0 0 1 13.5 8.5v5A1.5 1.5 0 0 1 12 15H4a1.5 1.5 0 0 1-1.5-1.5v-5A1.5 1.5 0 0 1 4 7zm1.5 0h4V5a2 2 0 0 0-4 0z"/>',
  repo: '<path d="M3 2.5h8.5A1.5 1.5 0 0 1 13 4v9.5H4.5A1.5 1.5 0 0 1 3 12zM3 12a1.5 1.5 0 0 1 1.5-1.5H13" fill="none" stroke="currentColor" stroke-width="1.3"/>',
};
const ic = n => `<svg class="ic" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">${GI[n]}</svg>`;
const gEnc = encodeURIComponent;
const gRoute = (repo, mode, ref, path) => [repo, mode, ref, ...String(path || '').split('/').filter(Boolean)].filter(x => x !== undefined && x !== null && x !== '').map(gEnc).join('/');
const gHref = (...a) => '#/code/' + gRoute(...a);
const gParse = r => { const p = String(r || '').split('/').filter(x => x !== '').map(x => { try { return decodeURIComponent(x) } catch (e) { return x } }); return { repo: p[0] || null, mode: p[1] || 'tree', ref: p[2] || null, path: p.slice(3).join('/') } };
const gAgo = iso => { if (!iso) return ''; const s = (Date.now() - new Date(iso)) / 1000; if (s < 60) return 'adesso'; if (s < 3600) return Math.round(s / 60) + ' min fa'; if (s < 86400) return Math.round(s / 3600) + ' h fa'; if (s < 86400 * 30) return Math.round(s / 86400) + ' giorni fa'; return String(iso).slice(0, 10) };
const gSize = n => n == null ? '' : n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
const gSha = s => String(s || '').slice(0, 7);
const gCopy = t => `<button type="button" class="s" data-copy="${esc(t)}">Copia</button>`;

function gMd(src) {                                  // un Markdown minimo e sicuro (il testo viene prima neutralizzato)
  const inl = t => esc(t).replace(/`([^`]+)`/g, '<code>$1</code>').replace(/\*\*([^*]+)\*\*/g, '<b>$1</b>').replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
  const out = []; let code = false, list = false, par = [];
  const flush = () => { if (par.length) { out.push('<p>' + par.join(' ') + '</p>'); par = [] } }, endList = () => { if (list) { out.push('</ul>'); list = false } };
  for (const ln of String(src).split('\n')) {
    if (/^```/.test(ln)) { flush(); endList(); out.push(code ? '</pre>' : '<pre>'); code = !code; continue }
    if (code) { out.push(esc(ln) + '\n'); continue }
    let m;
    if ((m = ln.match(/^(#{1,4})\s+(.*)$/))) { flush(); endList(); out.push(`<h${m[1].length + 1}>${inl(m[2])}</h${m[1].length + 1}>`) }
    else if ((m = ln.match(/^\s*[-*]\s+(.*)$/))) { flush(); if (!list) { out.push('<ul>'); list = true } out.push('<li>' + inl(m[1]) + '</li>') }
    else if (!ln.trim()) { flush(); endList() } else par.push(inl(ln));
  }
  flush(); endList(); if (code) out.push('</pre>'); return out.join('');
}

function gModal(html) { const m = document.createElement('div'); m.className = 'modal'; m.innerHTML = `<div class="box">${html}</div>`; m.onclick = e => { if (e.target === m) m.remove() }; document.body.appendChild(m); return m }

function gDiff(diff, stats) {
  if (!diff) return '<p class="mute">Nessuna differenza di contenuto.</p>';
  const by = {}; (stats || []).forEach(f => by[f.path] = f);
  return diff.split(/^(?=diff --git )/m).filter(Boolean).map(f => {
    const lines = f.split('\n'), name = (lines[0].match(/ b\/(.+)$/) || [])[1] || lines[0], st = by[name];
    const body = lines.slice(1).map(l => {
      if (/^(index |--- |\+\+\+ |similarity |old mode|new mode)/.test(l)) return ''; if (/^new file/.test(l)) return '<div class="dl note">file nuovo</div>'; if (/^deleted file/.test(l)) return '<div class="dl note">file eliminato</div>';
      if (/^rename (from|to)/.test(l)) return `<div class="dl note">${esc(l)}</div>`; if (/^Binary files/.test(l)) return '<div class="dl note">file binario</div>';
      const c = l[0] === '+' ? 'add' : l[0] === '-' ? 'del' : l[0] === '@' ? 'hunk' : ''; return l === '' ? '' : `<div class="dl ${c}">${esc(l)}</div>`;
    }).join('');
    return `<details class="dfile" open><summary><b>${esc(name)}</b> ${st ? `<span class="ok">+${st.added ?? 0}</span> <span class="bad">−${st.deleted ?? 0}</span>` : ''}</summary><div class="dbody">${body}</div></details>`;
  }).join('');
}

const gCanWrite = () => S.me.roles.some(r => r.role === 'developer');
const gUrl = repo => `${location.origin}/git/${S.tenant}/${S.project}/${repo}.git`;
const gAutoBranch = () => 'modifica-' + (S.me.username || 'utente').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') + '-' + new Date().toISOString().slice(5, 16).replace(/[-:T]/g, '');


/* ---------- modifiche in sospeso (come «Changes» di GitHub Desktop / VS Code): si preparano più file, poi un solo commit ---------- */
const gPendAll = () => { if (!S.code.pend) { try { S.code.pend = JSON.parse(sessionStorage.getItem('aegis_pend') || '{}') } catch (e) { S.code.pend = {} } } return S.code.pend };
const gPend = name => gPendAll()[name] || { ref: null, files: {} };
function gPendSet(name, v) { const a = gPendAll(); if (v && Object.keys(v.files).length) a[name] = v; else delete a[name]; try { sessionStorage.setItem('aegis_pend', JSON.stringify(a)) } catch (e) { } }
const gPendN = name => Object.keys(gPend(name).files).length;

function gLineDiff(a, b) {                           // differenza per righe con poche righe di contesto
  const sp = t => { const x = t.split('\n'); if (x.length && x[x.length - 1] === '') x.pop(); return x }, A = a === null ? [] : sp(a), B = b === null ? [] : sp(b); let ops = [];
  if (a === null) ops = B.map(l => ['+', l]); else if (b === null) ops = A.map(l => ['-', l]);
  else if (A.length * B.length > 4e6) ops = [...A.map(l => ['-', l]), ...B.map(l => ['+', l])];
  else {
    const n = A.length, m = B.length, dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
    for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) dp[i][j] = A[i] === B[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    let i = 0, j = 0; while (i < n && j < m) { if (A[i] === B[j]) { ops.push([' ', A[i]]); i++; j++ } else if (dp[i + 1][j] >= dp[i][j + 1]) ops.push(['-', A[i++]]); else ops.push(['+', B[j++]]) }
    while (i < n) ops.push(['-', A[i++]]); while (j < m) ops.push(['+', B[j++]]);
  }
  const keep = ops.map(() => false); ops.forEach(([t], k) => { if (t !== ' ') for (let d = -3; d <= 3; d++) if (keep[k + d] !== undefined) keep[k + d] = true });
  let out = '', gap = false; ops.forEach(([t, l], k) => { if (!keep[k]) { gap = true; return } if (gap) { out += '<div class="dl hunk">…</div>'; gap = false } out += `<div class="dl ${t === '+' ? 'add' : t === '-' ? 'del' : ''}">${esc(t + ' ' + l)}</div>` });
  return out || '<div class="dl note">nessuna differenza</div>';
}

/* ---------- pagina ---------- */
async function gitPage() {
  const rp = await repos();
  if (!rp.length) return `<div class="card"><h2>Nessun repository</h2><p class="mute">Un amministratore lo crea dalla pagina <b>Progetti</b>: da lì potrai sfogliare e modificare il codice.</p></div>`;
  const R = gParse(S.route), repo = rp.find(r => r.name === R.repo) || rp.find(r => r.name === S.code.last) || rp[0]; S.code.last = repo.name;
  const base = `/v1/repos/${repo.id}`, br = await safe(`${base}/branches`, { default: repo.default_branch, empty: true, branches: [] });
  const g = S.gp = { repo, rp, R, base, br, canWrite: gCanWrite(), ref: R.ref || br.default, path: R.path, mode: R.mode };
  const cur = br.branches.find(b => b.name === g.ref), isBranch = !!cur, protectedRef = isBranch ? cur.protected : false;
  const openMr = br.branches.filter(b => b.mr).length;
  const tab = g.mode === 'branches' ? 'branches' : g.mode === 'changes' ? 'changes' : g.mode === 'commits' || g.mode === 'commit' ? 'commits' : 'code';
  const pend = gPend(repo.name), pn = gPendN(repo.name);
  const url = gUrl(repo.name);
  const head = `<div class="gh-head"><div class="gh-title">${ic('repo')} <span class="mute">${esc(S.project)} /</span> <b>${esc(repo.name)}</b>${rp.length > 1 ? ` <select id="g-repo" title="Cambia repository">${rp.map(r => `<option ${r.id === repo.id ? 'selected' : ''}>${esc(r.name)}</option>`).join('')}</select>` : ''}</div><span class="sp"></span>
    <details class="dd right"><summary class="p">Clona ▾</summary><div class="pop wide"><b>Dal tuo computer</b><p class="mute">Indirizzo del repository (HTTPS)</p><div class="row"><input readonly value="${esc(url)}" style="flex:1">${gCopy(url)}</div>
    <p class="mute">Al posto della password serve un token personale.</p><div class="row"><button class="s" id="g-tok">Crea un token (30 giorni)</button></div><div id="g-tokout"></div>
    <p class="mute" style="margin-bottom:0">Con il certificato interno: <code>export GIT_SSL_CAINFO=ca.crt</code></p></div></details></div>
    <nav class="gh-tabs"><a class="${tab === 'code' ? 'on' : ''}" href="${gHref(repo.name, 'tree', g.ref)}">Codice</a><a class="${tab === 'commits' ? 'on' : ''}" href="${gHref(repo.name, 'commits', g.ref)}">Cronologia</a>
    <a class="${tab === 'branches' ? 'on' : ''}" href="${gHref(repo.name, 'branches')}">Rami <span class="cnt">${br.branches.length}</span></a><a class="${tab === 'changes' ? 'on' : ''}" href="${gHref(repo.name, 'changes')}">Modifiche${pn ? ` <span class="cnt acc">${pn}</span>` : ''}</a><a href="#/mr">Revisioni${openMr ? ` <span class="cnt">${openMr}</span>` : ''}</a></nav>`;
  const pendBar = pn && g.mode !== 'changes' && !['edit', 'new', 'del'].includes(g.mode) ? `<div class="gh-note"><b>${pn} ${pn === 1 ? 'modifica in sospeso' : 'modifiche in sospeso'}</b> sul ramo <b>${esc(pend.ref)}</b>: non sono ancora salvate nel repository.<span class="sp"></span><a class="btn p" href="${gHref(repo.name, 'changes')}">Rivedi e fai il commit</a></div>` : '';

  const branchDD = (mode, path) => !br.branches.length ? '' : `<details class="dd"><summary class="s">${ic('branch')} <b>${esc(g.ref)}</b>${protectedRef ? ' ' + ic('lock') : ''} ▾</summary><div class="pop"><input class="srch" id="g-bq" placeholder="Cerca un ramo…" autocomplete="off">
    <div id="g-bl">${br.branches.map(b => `<a class="opt ${b.name === g.ref ? 'on' : ''}" data-n="${esc(b.name.toLowerCase())}" href="${gHref(repo.name, mode, b.name, path)}">${esc(b.name)}${b.default ? ' <span class="pill">predefinito</span>' : ''}${b.protected ? ' ' + ic('lock') : ''}</a>`).join('')}</div></div></details>`;
  const crumb = (path, last) => { const parts = path ? path.split('/') : []; return `<span class="crumb"><a href="${gHref(repo.name, 'tree', g.ref)}"><b>${esc(repo.name)}</b></a>${parts.map((p, i) => ` / ${i === parts.length - 1 && last ? `<b>${esc(p)}</b>` : `<a href="${gHref(repo.name, 'tree', g.ref, parts.slice(0, i + 1).join('/'))}">${esc(p)}</a>`}`).join('')}</span>` };
  const missing = (what, err) => `${head}<div class="card"><h2>${esc(what)}</h2><p class="${err && !/non trovat/.test(err) ? 'bad' : 'mute'}">${err && !/non trovat/.test(err) ? 'Errore: ' + esc(err) + ' — riprova.' : `Nel ramo <b>${esc(g.ref)}</b> questo percorso non esiste.`}</p><p><a href="${gHref(repo.name, 'tree', br.default)}">Torna alla radice di ${esc(br.default)}</a></p></div>`;
  const banner0 = !cur || cur.default ? '' : cur.mr ? `<div class="gh-note"><b>Revisione in corso</b> per questo ramo: «${esc(cur.mr.title)}». <a href="#/mr">Vai alle revisioni</a></div>`
    : cur.ahead > 0 ? `<div class="gh-note"><b>${esc(cur.name)}</b> ha ${cur.ahead} ${cur.ahead === 1 ? 'commit' : 'commit'} in più di <b>${esc(br.default)}</b>${cur.behind ? ` ed è indietro di ${cur.behind}` : ''}. ${g.canWrite ? `<button class="p" data-mr="${esc(cur.name)}">Chiedi la revisione</button>` : ''}</div>` : '';

  const banner = pendBar + banner0;

  /* ----- repository vuoto ----- */
  if (br.empty && !['new', 'edit', 'changes'].includes(g.mode)) {
    return `${head}${pendBar}<div class="card gh-empty"><h2>Questo repository è ancora vuoto</h2><p class="mute">Il primo commit crea il ramo <code>${esc(br.default)}</code>. Scegli da dove partire.</p>
      <div class="two"><div class="optcard"><h3>Dal browser</h3>${g.canWrite ? `<p class="mute">Un solo commit con un <b>README</b>, la <b>pipeline</b> (<code>.aegis.yml</code>) e lo script dei test.</p><div class="row"><button class="p" id="g-seed">Crea i file di esempio</button><a class="btn" href="${gHref(repo.name, 'new', br.default)}">Crea un file</a></div>` : '<p class="mute">Serve il profilo <b>Sviluppatore</b> per scrivere codice.</p>'}</div>
      <div class="optcard"><h3>Dal tuo computer</h3><pre>git init -b ${esc(br.default)}\ngit remote add origin ${esc(url)}\ngit add . &amp;&amp; git commit -m "Primo commit"\ngit push -u origin ${esc(br.default)}</pre>${gCopy(`git init -b ${br.default}\ngit remote add origin ${url}\ngit add . && git commit -m "Primo commit"\ngit push -u origin ${br.default}`)}<p class="mute">Il token si crea da «Clona» in alto a destra.</p></div></div></div>`;
  }

  /* ----- rami ----- */
  if (g.mode === 'branches') {
    return `${head}<div class="card flush"><table class="ftable btable"><thead><tr><th>Ramo</th><th>Ultimo commit</th><th>Rispetto a ${esc(br.default)}</th><th>Revisione</th><th></th></tr></thead><tbody>${br.branches.map(b => `<tr>
      <td><a href="${gHref(repo.name, 'tree', b.name)}">${ic('branch')} <b>${esc(b.name)}</b></a> ${b.default ? '<span class="pill">predefinito</span>' : ''} ${b.protected ? `<span class="pill" title="Si scrive solo con una richiesta di revisione">${ic('lock')} protetto</span>` : ''}</td>
      <td>${esc(b.subject)}<br><span class="mute">${esc(b.author)} · ${gAgo(b.date)}</span></td>
      <td>${b.default ? '<span class="mute">—</span>' : `<span class="ok">${b.ahead} avanti</span> · <span class="${b.behind ? 'warn' : 'mute'}">${b.behind} indietro</span>`}</td>
      <td>${b.mr ? `<a href="#/mr">${esc(b.mr.title)}</a> <span class="pill">aperta</span>` : '<span class="mute">—</span>'}</td>
      <td>${!b.default && !b.mr && b.ahead > 0 && g.canWrite ? `<button class="s" data-mr="${esc(b.name)}">Chiedi la revisione</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`;
  }

  /* ----- cronologia di un ramo o di un file ----- */
  if (g.mode === 'commits') {
    const n = S.code.hn || 30; let h; try { h = await api('GET', `${base}/history?ref=${gEnc(g.ref)}&path=${gEnc(g.path)}&n=${n}`) } catch (e) { return missing('Cronologia non disponibile', e.message) }
    const days = {}; h.commits.forEach(c => (days[String(c.date).slice(0, 10)] = days[String(c.date).slice(0, 10)] || []).push(c));
    return `${head}<div class="gh-bar">${branchDD('commits', g.path)}<span class="mute">${g.path ? 'Cronologia di ' : 'Tutti i commit di '}<b>${esc(g.path || g.ref)}</b></span></div>
      ${Object.entries(days).map(([day, cs]) => `<div class="dayh">${esc(day)}</div><div class="card flush">${cs.map(c => `<div class="crow"><div><a class="subj" href="${gHref(repo.name, 'commit', c.sha)}">${esc(c.subject)}</a><div class="mute">${esc(c.author)} · ${gAgo(c.date)}</div></div>
        <div class="acts"><a class="sha" href="${gHref(repo.name, 'commit', c.sha)}" title="Vedi le modifiche">${gSha(c.sha)}</a><a class="btn" href="${gHref(repo.name, 'tree', c.sha)}" title="Sfoglia il codice com'era a questo commit">&lt;&gt;</a></div></div>`).join('')}</div>`).join('') || '<p class="mute">Nessun commit.</p>'}
      ${h.more ? '<div class="row" style="justify-content:center"><button class="s" id="g-more">Mostra altri</button></div>' : ''}`;
  }

  /* ----- un commit con le differenze ----- */
  if (g.mode === 'commit') {
    let c; try { c = await api('GET', `${base}/commit/${gEnc(g.ref)}`) } catch (e) { return missing('Commit non trovato', e.message) }
    const [subj, ...rest] = c.message.split('\n'), tot = c.files.reduce((a, f) => [a[0] + (f.added || 0), a[1] + (f.deleted || 0)], [0, 0]);
    return `${head}<div class="card"><h2 style="font-size:1.15rem">${esc(subj)}</h2>${rest.join('\n').trim() ? `<pre class="plain">${esc(rest.join('\n').trim())}</pre>` : ''}<div class="mute">${esc(c.author)} · ${esc(String(c.date).replace('T', ' ').slice(0, 16))} · <code>${gSha(c.sha)}</code>
      ${c.parents.map(p => ` · padre <a href="${gHref(repo.name, 'commit', p)}"><code>${gSha(p)}</code></a>`).join('')} · <a href="${gHref(repo.name, 'tree', c.sha)}">sfoglia il codice a questo commit</a></div></div>
      <p class="mute">${c.files.length} ${c.files.length === 1 ? 'file modificato' : 'file modificati'}: <span class="ok">+${tot[0]}</span> <span class="bad">−${tot[1]}</span></p>${gDiff(c.diff, c.files)}${c.truncated ? '<p class="warn">Differenza troncata: troppo grande per la pagina.</p>' : ''}`;
  }

  /* ----- modifiche in sospeso: elenco, anteprima, commit ----- */
  if (g.mode === 'changes') {
    if (!pn) return `${head}<div class="card gh-empty"><h2>Nessuna modifica in sospeso</h2><p class="mute">Apri un file e premi <b>Modifica</b>, oppure <b>Aggiungi file</b>: le modifiche si raccolgono qui e si salvano insieme in un solo commit.</p><a class="btn" href="${gHref(repo.name, 'tree', br.default)}">Sfoglia il codice</a></div>`;
    const pr = br.branches.find(b => b.name === pend.ref), canDirect = br.empty || !(pr && pr.protected), modeDef = canDirect ? 'direct' : 'mr';
    const items = await Promise.all(Object.entries(pend.files).map(async ([path, content]) => { let orig = null; try { const f = await api('GET', `${base}/browse?ref=${gEnc(pend.ref)}&path=${gEnc(path)}`); if (f.type === 'blob') orig = f.content } catch (e) { } return { path, content, orig, st: orig === null ? 'A' : content === null ? 'D' : 'M' } }));
    return `${head}<div class="card flush"><div class="filehead"><b>${pn} ${pn === 1 ? 'file' : 'file'} da salvare</b><span class="mute">sul ramo</span><b>${esc(pend.ref)}</b>${pr && pr.protected ? ic('lock') : ''}<span class="sp"></span><a class="btn" href="${gHref(repo.name, 'new', pend.ref)}">+ Aggiungi un file</a><button class="s" id="g-discard-all">Scarta tutto</button></div>
      ${items.map(i => `<details class="chg" ${items.length <= 3 ? 'open' : ''}><summary><span class="st st${i.st}" title="${{ A: 'nuovo', M: 'modificato', D: 'eliminato' }[i.st]}">${i.st}</span><b>${esc(i.path)}</b><span class="sp"></span>${i.st !== 'D' ? `<a class="btn" href="${gHref(repo.name, i.orig === null ? 'new' : 'edit', pend.ref, i.orig === null ? i.path.split('/').slice(0, -1).join('/') : i.path)}">Modifica</a>` : ''}<button class="s" data-discard="${esc(i.path)}">Scarta</button></summary><div class="dbody">${gLineDiff(i.orig, i.content)}</div></details>`).join('')}</div>
      <div class="card cbox"><h3>Salva nel repository (commit)</h3><label class="blk">Che cosa hai cambiato (messaggio del commit)<input id="g-msg" placeholder="Es.: Limita lo sconto al 50%" value="${esc(S.code.msg || '')}" autocomplete="off"></label>
        <label class="chk"><input type="radio" name="cm" value="direct" ${modeDef === 'direct' ? 'checked' : ''} ${canDirect ? '' : 'disabled'}><span>Salva direttamente su <b>${esc(pend.ref)}</b>${canDirect ? '' : ' <span class="mute">— non consentito: il ramo è protetto</span>'}</span></label>
        <label class="chk"><input type="radio" name="cm" value="mr" ${modeDef === 'mr' ? 'checked' : ''}><span>Salva su un <b>nuovo ramo</b> e <b>chiedi la revisione</b> <span class="mute">(consigliato: si unisce da sola quando un'altra persona approva e i controlli sono verdi)</span></span></label>
        <label class="chk"><input type="radio" name="cm" value="branch"><span>Salva solo su un nuovo ramo <span class="mute">(la revisione la chiedi dopo)</span></span></label>
        <label class="blk" id="g-nbw">Nome del nuovo ramo<input id="g-nb" value="${esc(gAutoBranch())}" autocomplete="off"></label>
        <div class="row"><button class="p" id="g-commit">Fai il commit</button><span class="err" id="g-err"></span></div></div>`;
  }

  /* ----- scrittura: modifica, nuovo file, eliminazione (si aggiungono alle modifiche) ----- */
  if (['edit', 'new', 'del'].includes(g.mode)) {
    if (!g.canWrite) return `${head}<div class="card"><p>Per modificare il codice serve il profilo <b>Sviluppatore</b>.</p><a href="${gHref(repo.name, 'tree', g.ref)}">Indietro</a></div>`;
    if (!isBranch && !br.empty) return `${head}<div class="card"><p>Stai guardando un commit, non un ramo: per modificare scegli un ramo.</p><a href="${gHref(repo.name, 'tree', br.default)}">Vai a ${esc(br.default)}</a></div>`;
    if (pn && pend.ref !== g.ref && !(br.empty)) return `${head}<div class="card"><p>Hai già modifiche in sospeso sul ramo <b>${esc(pend.ref)}</b>. Salvale o scartale prima di lavorare su <b>${esc(g.ref)}</b>.</p><a class="btn" href="${gHref(repo.name, 'changes')}">Vai alle modifiche</a></div>`;
    let content = '', path = g.path;
    if (g.mode !== 'new') {
      if (g.path in pend.files && pend.files[g.path] !== null) content = pend.files[g.path];
      else try { const f = await api('GET', `${base}/browse?ref=${gEnc(g.ref)}&path=${gEnc(path)}`); if (f.type !== 'blob' || f.binary || f.too_large) return `${head}<div class="card"><p>Questo file non si può modificare dal browser (binario o troppo grande). Usa git dal tuo computer.</p></div>`; content = f.content } catch (e) { return missing('File non trovato', e.message) }
    } else { path = g.path ? g.path + '/' : ''; const t = S.code.tpl; S.code.tpl = null; if (t === 'pipeline') { path = '.aegis.yml'; content = SAMPLE_PIPELINE.replaceAll('NOME-PROGETTO', S.project) } else if (t === 'report') { path = 'ci/report.py'; content = SAMPLE_REPORT } }
    return `${head}<div class="gh-bar">${crumb(g.mode === 'new' ? g.path : path, g.mode !== 'new')}<span class="mute">su</span><b>${esc(g.ref)}</b>${protectedRef ? ic('lock') : ''}</div>
      ${g.mode === 'new' ? '<div class="row" style="margin-bottom:.6rem"><span class="mute">Parti da un modello:</span><button class="s" data-tpl2="pipeline">Pipeline (.aegis.yml)</button><button class="s" data-tpl2="report">Script dei test (ci/report.py)</button></div>' : ''}
      <div class="card flush"><div class="filehead">${g.mode === 'new' ? `<input id="g-path" placeholder="cartella/nome-del-file.py" value="${esc(path)}" style="flex:1" autocomplete="off">` : `<b>${esc(path)}</b>`}<span class="mute">${g.mode === 'del' ? 'Eliminazione' : g.mode === 'edit' ? 'Modifica' : 'Nuovo file'}</span></div>
      ${g.mode === 'del' ? `<div class="pad"><p class="bad">Stai per eliminare <code>${esc(path)}</code> dal ramo <b>${esc(g.ref)}</b>. Il file resta nella cronologia.</p></div>` : `<textarea id="g-body" class="editor" spellcheck="false" placeholder="Scrivi qui il contenuto del file">${esc(content)}</textarea>`}</div>
      <div class="row"><button class="p" id="g-add" data-kind="${g.mode}">${g.mode === 'del' ? 'Aggiungi l\'eliminazione alle modifiche' : 'Aggiungi alle modifiche'}</button><a class="btn" href="${g.mode === 'new' ? gHref(repo.name, 'tree', g.ref, g.path) : gHref(repo.name, 'blob', g.ref, path)}">Annulla</a><span class="err" id="g-err"></span></div>
      <p class="mute">Non salva ancora nulla nel repository: le modifiche si raccolgono nella scheda <b>Modifiche</b> e si salvano insieme in un solo commit.</p>`;
  }

  /* ----- cartella o file ----- */
  let d; try { d = await api('GET', `${base}/browse?ref=${gEnc(g.ref)}&path=${gEnc(g.path)}`) } catch (e) { return missing(g.path || 'Percorso', e.message) }
  const dirPath = d.type === 'blob' ? g.path.split('/').slice(0, -1).join('/') : g.path;
  const lastBar = d.last ? `<div class="lastc"><b>${esc(d.last.author)}</b> <a href="${gHref(repo.name, 'commit', d.last.sha)}">${esc(d.last.subject)}</a><span class="sp"></span><a class="sha" href="${gHref(repo.name, 'commit', d.last.sha)}">${gSha(d.last.sha)}</a><span class="mute">${gAgo(d.last.date)}</span> <a href="${gHref(repo.name, 'commits', g.ref, g.path)}">${ic('commit')} Cronologia</a></div>` : '';
  if (d.type === 'blob') {
    const body = d.too_large ? `<div class="pad mute">File troppo grande per essere mostrato (${gSize(d.size)}).</div>` : d.binary ? `<div class="pad mute">File binario (${gSize(d.size)}): non si mostra come testo.</div>`
      : `<div class="codev"><pre class="lns">${Array.from({ length: d.lines }, (_, i) => i + 1).join('\n')}</pre><pre class="src">${esc(d.content)}</pre></div>`;
    return `${head}${banner}<div class="gh-bar">${branchDD('blob', g.path)}${crumb(g.path, true)}</div><div class="card flush">${lastBar}<div class="filehead"><b>${esc(d.name)}</b><span class="mute">${d.lines} righe · ${gSize(d.size)}</span><span class="sp"></span>
      ${!d.binary && !d.too_large ? gCopy(d.content).replace('>Copia<', '>Copia il contenuto<') : ''}${g.canWrite && isBranch && !d.binary && !d.too_large ? ` <a class="btn" href="${gHref(repo.name, 'edit', g.ref, g.path)}">Modifica</a> <a class="btn bad" href="${gHref(repo.name, 'del', g.ref, g.path)}">Elimina</a>` : ''}</div>${body}</div>`;
  }
  const rows = d.entries.map(e => { const full = (g.path ? g.path + '/' : '') + e.name, l = e.last; return `<tr><td class="ico ${e.type === 'tree' ? 'dirc' : ''}">${ic(e.type === 'tree' ? 'dir' : 'file')}</td><td class="nm"><a href="${gHref(repo.name, e.type === 'tree' ? 'tree' : 'blob', g.ref, full)}">${esc(e.name)}</a></td>
    <td class="msg">${l ? `<a class="mute" href="${gHref(repo.name, 'commit', l.sha)}">${esc(l.subject)}</a>` : ''}</td><td class="when mute">${l ? gAgo(l.date) : ''}</td></tr>` }).join('');
  const addMenu = g.canWrite && isBranch ? `<details class="dd right"><summary class="s">Aggiungi file ▾</summary><div class="pop"><a class="opt" href="${gHref(repo.name, 'new', g.ref, g.path)}">Crea un nuovo file</a><a class="opt" data-tpl="pipeline" href="${gHref(repo.name, 'new', g.ref)}">Modello della pipeline (.aegis.yml)</a><a class="opt" data-tpl="report" href="${gHref(repo.name, 'new', g.ref)}">Modello dello script dei test</a></div></details>` : '';
  return `${head}${banner}<div class="gh-bar">${branchDD('tree', g.path)}${crumb(g.path, true)}<span class="sp"></span>${addMenu}</div>
    <div class="card flush">${lastBar}<table class="ftable"><tbody>${g.path ? `<tr><td class="ico">${ic('dir')}</td><td colspan="3"><a href="${gHref(repo.name, 'tree', g.ref, g.path.split('/').slice(0, -1).join('/'))}">..</a></td></tr>` : ''}${rows || '<tr><td colspan="4" class="mute pad">Cartella vuota.</td></tr>'}</tbody></table></div>
    ${d.readme ? `<div class="card readme"><div class="mute" style="margin-bottom:.4rem">${ic('file')} ${esc(d.readme.name)}</div>${/\.md$/i.test(d.readme.name) ? gMd(d.readme.content) : `<pre class="plain">${esc(d.readme.content)}</pre>`}</div>` : ''}`;
}

/* ---------- azioni ---------- */
function gOpenMR(branch) {
  const g = S.gp, b = g.br.branches.find(x => x.name === branch); if (!b) return;
  const m = gModal(`<h2>Chiedi la revisione</h2><p class="mute">Proponi di portare <b>${esc(branch)}</b> in <b>${esc(g.br.default)}</b>: ${b.ahead} ${b.ahead === 1 ? 'commit' : 'commit'}. Un'altra persona dovrà approvarla.</p>
    <label class="blk">Titolo<input id="m-t" value="${esc(b.subject)}"></label><label class="blk">Perché (ticket o motivazione)<input id="m-r" value="${esc('Modifica: ' + b.subject)}"></label>
    <label class="chk"><input type="checkbox" id="m-a" checked><span>Unisci da sola quando è approvata e i controlli sono verdi</span></label>
    <div class="row"><button class="p" id="m-go">Chiedi la revisione</button><button class="s" id="m-x">Annulla</button><span class="err" id="m-e"></span></div>`);
  $('#m-x', m).onclick = () => m.remove();
  $('#m-go', m).onclick = async () => { try { await api('POST', `${g.base}/merge-requests`, { title: $('#m-t', m).value, source_branch: branch, target_branch: g.br.default, reason: $('#m-r', m).value, auto_merge: $('#m-a', m).checked }); m.remove(); toast('Revisione richiesta: ora la deve approvare un\'altra persona', 'ok'); refresh() } catch (e) { $('#m-e', m).textContent = e.message } };
}

function gAdd() {
  const g = S.gp, kind = $('#g-add').dataset.kind; let path = g.path;
  if (kind === 'new') path = ($('#g-path').value || '').trim().replace(/^\/+/, ''); if (!path || path.endsWith('/')) throw new Error('scrivi il nome del file (con la cartella, se serve)');
  const pend = gPend(g.repo.name); if (!Object.keys(pend.files).length) pend.ref = g.ref;
  pend.files[path] = kind === 'del' ? null : $('#g-body').value;
  gPendSet(g.repo.name, pend); toast(kind === 'del' ? 'Eliminazione aggiunta alle modifiche' : 'Aggiunto alle modifiche', 'ok'); go('code', gRoute(g.repo.name, 'changes'));
}

async function gCommit() {
  const g = S.gp, pend = gPend(g.repo.name), ref = pend.ref, msg = $('#g-msg').value.trim(); if (!msg) throw new Error('scrivi un messaggio per il commit');
  const mode = (document.querySelector('input[name=cm]:checked') || {}).value || 'mr', nb = $('#g-nb').value.trim();
  if (mode !== 'direct' && !/^[A-Za-z0-9._\/-]{1,100}$/.test(nb)) throw new Error('nome del ramo: solo lettere, cifre, . _ - /');
  const branch = mode === 'direct' ? ref : nb;
  const r = await api('POST', `${g.base}/commits`, { branch, message: msg, files: pend.files, from_branch: ref });
  gPendSet(g.repo.name, null); S.code.msg = '';
  if (mode === 'mr') {
    await api('POST', `${g.base}/merge-requests`, { title: msg, source_branch: branch, target_branch: ref, reason: 'Modifica: ' + msg, auto_merge: true });
    toast('Fatto: ora la deve approvare un\'altra persona. Si unirà da sola.', 'ok'); go('code', gRoute(g.repo.name, 'branches')); return;
  }
  toast(mode === 'direct' ? 'Commit salvato' + (r.run_id ? ' — pipeline avviata' : '') : `Salvato sul ramo ${branch}`, 'ok'); go('code', gRoute(g.repo.name, 'commits', branch));
}

function gitAfter() {
  const g = S.gp; if (!g) return;
  $$('[data-copy]').forEach(b => b.onclick = async () => { try { await navigator.clipboard.writeText(b.dataset.copy); toast('Copiato', 'ok') } catch (e) { toast('Copia non riuscita: seleziona il testo a mano', 'bad') } });
  const sw = $('#g-repo'); if (sw) sw.onchange = e => go('code', gRoute(e.target.value, 'tree'));
  const q = $('#g-bq'); if (q) q.oninput = () => $$('#g-bl .opt').forEach(a => a.style.display = a.dataset.n.includes(q.value.toLowerCase()) ? '' : 'none');
  $$('[data-tpl]').forEach(a => a.onclick = () => { S.code.tpl = a.dataset.tpl });
  $$('[data-tpl2]').forEach(b => b.onclick = () => { S.code.tpl = b.dataset.tpl2; refresh() });
  $$('[data-mr]').forEach(b => b.onclick = () => gOpenMR(b.dataset.mr));
  const more = $('#g-more'); if (more) more.onclick = () => { S.code.hn = (S.code.hn || 30) + 30; refresh() };
  const tk = $('#g-tok'); if (tk) tk.onclick = async () => { try { const r = await api('POST', '/v1/tokens', { name: 'git-' + (S.me.username || ''), ttl: 86400 * 30 }); const cmd = `git clone https://${S.me.username}:${r.token}@${location.host}/git/${S.tenant}/${S.project}/${g.repo.name}.git`;
    $('#g-tokout').innerHTML = `<p><b>Copialo ora: non verrà più mostrato.</b></p><pre class="plain">${esc(cmd)}</pre>${gCopy(cmd)}`; $$('#g-tokout [data-copy]').forEach(b => b.onclick = async () => { await navigator.clipboard.writeText(b.dataset.copy); toast('Copiato', 'ok') }) } catch (e) { toast(e.message, 'bad') } };
  const seed = $('#g-seed'); if (seed) seed.onclick = async () => { seed.disabled = true; try { await api('POST', `${g.base}/commits`, { branch: g.br.default, message: 'Primo commit: README e pipeline', files: { 'README.md': `# ${S.project}\n\nProgetto creato con Aegis.\n\n- \`.aegis.yml\` descrive la pipeline\n- \`ci/report.py\` esegue i test\n`, '.aegis.yml': SAMPLE_PIPELINE.replaceAll('NOME-PROGETTO', S.project), 'ci/report.py': SAMPLE_REPORT } }); toast('Primo commit creato', 'ok'); go('code', gRoute(g.repo.name, 'tree', g.br.default)) } catch (e) { toast(e.message, 'bad'); seed.disabled = false } };
  const ad = $('#g-add'); if (ad) { const body = $('#g-body'); if (body) body.onkeydown = e => { if (e.key === 'Tab') { e.preventDefault(); body.setRangeText('  ', body.selectionStart, body.selectionEnd, 'end') } }; ad.onclick = () => { $('#g-err').textContent = ''; try { gAdd() } catch (e) { $('#g-err').textContent = e.message } } }
  $$('[data-discard]').forEach(b => b.onclick = e => { e.preventDefault(); const p = gPend(g.repo.name); delete p.files[b.dataset.discard]; gPendSet(g.repo.name, p); refresh() });
  const da = $('#g-discard-all'); if (da) da.onclick = () => { if (confirm('Scartare tutte le modifiche in sospeso?')) { gPendSet(g.repo.name, null); refresh() } };
  const cm = $('#g-commit'); if (cm) {
    const sync = () => { const m = (document.querySelector('input[name=cm]:checked') || {}).value; $('#g-nbw').style.display = m === 'direct' ? 'none' : '' }; $$('input[name=cm]').forEach(r => r.onchange = sync); sync();
    $('#g-msg').oninput = e => { S.code.msg = e.target.value };
    cm.onclick = async () => { $('#g-err').textContent = ''; cm.disabled = true; try { await gCommit() } catch (e) { $('#g-err').textContent = e.message; cm.disabled = false } };
  }
}

const GITVIEW = { t: 'Codice', g: 'Sviluppo', f: gitPage, after: gitAfter };
