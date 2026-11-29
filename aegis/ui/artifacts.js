'use strict';
/* Sezione «Artefatti»: un registro di immagini come Docker Hub. Elenco dei repository (nome, tag, dimensione, scaricamenti, firma, vulnerabilità) e, aprendone uno:
   Panoramica (com'è fatta l'immagine, livelli, come scaricarla), Tag, Vulnerabilità, SBOM, Provenienza (chi l'ha costruita, da quale codice, firma verificata), Dove gira.
   Ogni schermata ha il suo indirizzo: #/artifacts/<repository>/<scheda>/<digest>. Sola lettura: si pubblica con la pipeline o con docker push. */

const AIC = {
  box: '<g fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"><path d="M8 1.6 14 4.6v6.8L8 14.4 2 11.4V4.6z"/><path d="M2 4.6 8 7.6l6-3M8 7.6v6.8"/></g>',
  files: '<g fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"><path d="M4 1.8h5l3 3v8.4H4z"/><path d="M9 1.8v3h3"/></g>',
  shield: '<path fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" d="M8 1.6 13.2 3.6v4.2c0 3-2.2 5.2-5.2 6.6C5 13 2.8 10.800 2.800 7.800V3.600z"/>',
  down: '<g fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2v8M4.800 7 8 10.200 11.200 7M3 13.500h10"/></g>',
};
const aic = n => `<svg class="ic" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true">${AIC[n]}</svg>`;
const aRoute = (name, tab, digest) => [name, tab, digest].filter(Boolean).map(gEnc).join('/');
const aHref = (...a) => '#/artifacts/' + aRoute(...a);
const aParse = r => { const p = String(r || '').split('/').filter(x => x !== '').map(x => { try { return decodeURIComponent(x) } catch (e) { return x } }); return { name: p[0] || null, tab: p[1] || 'panoramica', digest: p[2] || null } };
const SEV_LAB = { critical: 'critiche', high: 'alte', medium: 'medie', low: 'basse' };
const SEV_ONE = { critical: 'Critica', high: 'Alta', medium: 'Media', low: 'Bassa' };
const sevPill = s => `<span class="sev sev-${esc(s)}">${esc(SEV_ONE[s] || s)}</span>`;
const aDigest = d => String(d || '').replace('sha256:', '').slice(0, 12);
const aHost = () => location.host;
const aBy = m => !m.pushed_by ? '' : (m.pushed_kind === 'machine' || /^job-/.test(m.pushed_by)) ? ' dalla <b>pipeline</b>' : ' da <b>' + esc(m.pushed_by) + '</b>';
const aMB = n => gSize(+n);

function vulnBadge(v) {
  if (!v) return '';
  const tot = Object.values(v).reduce((a, b) => a + b, 0);
  if (!tot) return `<span class="abadge ok" title="Nessuna vulnerabilità aperta">${aic('shield')} nessuna vulnerabilità</span>`;
  return ['critical', 'high', 'medium', 'low'].filter(s => v[s]).map(s => `<span class="abadge sev-${s}">${v[s]} ${SEV_LAB[s]}</span>`).join(' ');
}
const signBadge = ok => ok ? `<span class="abadge ok" title="Firmata dalla piattaforma: costruita da una pipeline fidata">${aic('shield')} firmata</span>` : `<span class="abadge warn" title="Nessuna firma: non costruita da una pipeline fidata">non firmata</span>`;

/* ---------- elenco ---------- */
async function artifactsPage() {
  const R = aParse(S.route);
  if (R.name) return artifactRepoPage(R);
  const st = S.art = S.art || { q: '', kind: 'all', all: false };
  const L = st.all ? await safe(`/v1/artifact-search?q=${gEnc(st.q || '')}`, { repos: [] }) : await safe(`${P()}/artifact-repos`, { repos: [] });
  const repos = L.repos || [], img = repos.filter(r => r.kind === 'image').length, fl = repos.filter(r => r.kind === 'files').length;
  const row = r => r.kind === 'files' ? `<a class="arepo" data-n="${esc(r.name.toLowerCase())}" data-k="files" data-p="${esc(r.project || '')}" href="${aHref(r.name)}"><div class="aico files">${aic('files')}</div><div class="amain"><div class="aname">${esc(r.name)}</div><div class="amute">File generici · aggiornato ${gAgo(r.last_push)}</div></div>
      <div class="astats"><span><b>${r.files}</b> file</span><span>${aMB(r.size)}</span></div></a>`
    : `<a class="arepo" data-n="${esc((r.name + ' ' + r.tags.join(' ')).toLowerCase())}" data-k="image" data-p="${esc(r.project || '')}" href="${aHref(r.name)}"><div class="aico">${aic('box')}</div>
      <div class="amain"><div class="aname">${esc(r.name)}${st.all && r.project ? ` <span class="abadge">${esc(r.project)}</span>` : ''}</div><div class="amute">Aggiornato ${gAgo(r.last_push)} · ultimo tag <code>${esc(r.latest_tag || '—')}</code></div>
      <div class="abadges">${signBadge(r.signed)} ${vulnBadge(r.vulns)} ${(r.releases || []).slice(0, 3).map(v => `<span class="abadge">release ${esc(v)}</span>`).join(' ')}</div></div>
      <div class="astats"><span title="Tag">${r.tag_count} ${r.tag_count === 1 ? 'tag' : 'tag'}</span><span title="Scaricamenti">${aic('down')} ${r.pulls}</span><span title="Dimensione compressa">${aMB(r.size)}</span></div></a>`;
  return `<div class="abar"><input id="a-q" class="srch" placeholder="Cerca un repository o un tag…" value="${esc(st.q)}" autocomplete="off">
      <label class="chk" style="margin:0" title="Cerca anche negli altri progetti a cui hai accesso"><input type="checkbox" id="a-all" ${st.all ? 'checked' : ''}><span>Tutti i progetti</span></label><div class="seg" id="a-k"><button data-k="all" class="${st.kind === 'all' ? 'on' : ''}">Tutti <span class="cnt">${repos.length}</span></button><button data-k="image" class="${st.kind === 'image' ? 'on' : ''}">Immagini <span class="cnt">${img}</span></button><button data-k="files" class="${st.kind === 'files' ? 'on' : ''}">File <span class="cnt">${fl}</span></button></div></div>
    ${repos.length ? `<div class="card flush" id="a-list">${repos.map(row).join('')}<div class="pad mute" id="a-none" hidden>Nessun risultato.</div></div>` : `<div class="card gh-empty"><h2>Ancora nessun artefatto</h2><p class="mute">Compaiono qui quando una pipeline pubblica un'immagine o un file.</p>
      <p class="mute">La pipeline fidata dopo l'unione costruisce e pubblica l'immagine da sola. Dal tuo computer: <code>docker push ${esc(aHost())}/${esc(S.project || 'progetto')}/nome:tag</code></p></div>`}
    <p class="mute">Le immagini sono nel registro di questo progetto: <code>${esc(aHost())}/${esc(S.project || 'progetto')}/…</code>. Si scaricano con <code>docker pull</code> dopo <code>docker login ${esc(aHost())}</code>.</p>`;
}

/* ---------- repository ---------- */
async function artifactRepoPage(R) {
  const name = R.name, enc = name.split('/').map(gEnc).join('/');
  let d; try { d = await api('GET', `${P()}/artifact-repos/${enc}${R.digest ? '?digest=' + gEnc(R.digest) : ''}`) } catch (e) { return `<div class="card"><h2>Artefatto non trovato</h2><p class="mute">${esc(e.message)}</p><a class="btn" href="#/artifacts">Torna all'elenco</a></div>` }
  const crumbs = `<div class="gh-head"><div class="gh-title"><a href="#/artifacts" class="mute" style="text-decoration:none">Artefatti</a> <span class="mute">/</span> ${d.kind === 'image' ? aic('box') : aic('files')} <b>${esc(name)}</b></div></div>`;
  if (d.kind === 'files') {
    return `${crumbs}<div class="card flush"><table class="ftable"><thead><tr><th>File</th><th>Dimensione</th><th>Aggiornato</th><th>Impronta</th><th></th></tr></thead><tbody>${d.files.map(f => `<tr><td><b>${esc(f.path)}</b> ${f.immutable ? '<span class="pill" title="Un file di release non si può sovrascrivere">immutabile</span>' : ''}</td><td>${aMB(f.size)}</td><td>${gAgo(f.updated_at)}</td><td><code>${esc(aDigest(f.digest))}</code></td>
      <td><button class="s" data-copy="${esc(`curl -fsSk -H "Authorization: Bearer $AEGIS_TOKEN" -o ${f.path.split('/').pop()} https://${aHost()}/v1/generic/${S.project}/${f.path}`)}">Copia il comando</button></td></tr>`).join('') || '<tr><td colspan=5 class="mute pad">Nessun file.</td></tr>'}</tbody></table></div>`;
  }
  const sel = d.manifests.find(m => m.digest === d.selected) || d.manifests[0], info = sel.info || {}, tab = R.tab;
  let X = {}; try { X = await api('GET', `${P()}/artifact-digest/${gEnc(sel.digest)}`) } catch (e) { }
  S.art_ctx = { name, sel, X, d };
  const tagFor = sel.tags[0], pullTag = `docker pull ${aHost()}/${name}${tagFor ? ':' + tagFor : '@' + sel.digest}`, pullDig = `docker pull ${aHost()}/${name}@${sel.digest}`;
  const nV = X.vulns ? X.vulns.length : null;
  const tabs = [['panoramica', 'Panoramica'], ['tag', `Tag <span class="cnt">${d.tags.length}</span>`], ['vuln', `Vulnerabilità${nV != null ? ` <span class="cnt${nV ? ' acc' : ''}">${nV}</span>` : ''}`], ['sbom', `SBOM${X.sbom ? ` <span class="cnt">${X.sbom.components.length}</span>` : ''}`], ['provenienza', 'Provenienza'], ['uso', 'Dove gira']]
    .map(([k, t]) => `<a class="${tab === k ? 'on' : ''}" href="${aHref(name, k, sel.digest)}">${t}</a>`).join('');
  const head = `${crumbs}<div class="atop"><div class="amute">Aggiornato ${gAgo(sel.created_at)}${aBy(sel)} · ${d.tags.length} tag · ${d.manifests.length} ${d.manifests.length === 1 ? 'versione' : 'versioni'} dell'immagine</div>
      <div class="pullbox"><span class="mute">Per scaricarla</span><code>${esc(pullTag)}</code>${gCopy(pullTag)}</div></div>
    <div class="abadges" style="margin:.2rem 0 .8rem">${(sel.tags || []).map(t => `<span class="pill">${esc(t)}</span>`).join(' ')} ${signBadge(sel.signed)} ${vulnBadge(sel.vulns)}</div>
    <nav class="gh-tabs">${tabs}</nav>`;
  const seld = `<div class="amute" style="margin-bottom:.6rem">Stai guardando <code>${esc(tagFor || aDigest(sel.digest))}</code> · <code>${esc(sel.digest.slice(0, 19))}…</code></div>`;
  if (tab === 'tag') {
    return `${head}<div class="card flush"><table class="ftable btable"><thead><tr><th>Tag</th><th>Impronta (digest)</th><th>Sistema</th><th>Dimensione</th><th>Pubblicato</th><th>Scaricamenti</th><th>Sicurezza</th></tr></thead><tbody>${d.manifests.map(m => {
      const tgs = m.tags.length ? m.tags : [null];
      return tgs.map(t => `<tr class="${m.digest === sel.digest ? 'selrow' : ''}"><td>${t ? `<a href="${aHref(name, 'panoramica', m.digest)}"><b>${esc(t)}</b></a>` : `<a href="${aHref(name, 'panoramica', m.digest)}" class="mute">senza tag</a>`}</td><td><code title="${esc(m.digest)}">${esc(aDigest(m.digest))}</code></td>
        <td class="mute">${m.digest === sel.digest && info.platform ? esc((info.platform.os || '') + '/' + (info.platform.architecture || '')) : '—'}</td><td>${aMB(m.size)}</td><td>${gAgo(m.created_at)}${m.pushed_by ? `<br><span class="mute">${aBy(m).replace(/^ (da |dalla )/, '').replace(/<\/?b>/g, '')}</span>` : ''}</td><td>${m.pulls}${m.last_pulled_at ? `<br><span class="mute">ultimo ${gAgo(m.last_pulled_at)}</span>` : ''}</td><td>${signBadge(m.signed)} ${vulnBadge(m.vulns)}</td></tr>`).join('') }).join('')}</tbody></table></div>`;
  }
  if (tab === 'vuln') {
    if (!X.vulns) return `${head}${seld}<div class="card"><p class="mute">Il tuo profilo non vede le vulnerabilità (serve poter leggere i problemi di sicurezza).</p></div>`;
    const cnt = { critical: 0, high: 0, medium: 0, low: 0 }; X.vulns.forEach(v => { if (['open', 'assigned'].includes(v.status) && cnt[v.severity] != null) cnt[v.severity]++ });
    return `${head}${seld}<div class="sevcards">${Object.entries(cnt).map(([s, n]) => `<div class="sevcard sev-${s}"><b>${n}</b><span>${SEV_LAB[s]}</span></div>`).join('')}</div>
      <div class="card flush"><table class="ftable btable"><thead><tr><th>Gravità</th><th>Identificativo</th><th>Componente</th><th>Stato</th><th>Descrizione</th></tr></thead><tbody>${X.vulns.map(v => `<tr><td>${sevPill(v.severity)}</td><td>${/^CVE-/.test(v.identifier || '') ? `<a href="https://nvd.nist.gov/vuln/detail/${esc(v.identifier)}" target="_blank" rel="noopener noreferrer">${esc(v.identifier)}</a>` : esc(v.identifier || '—')}</td>
        <td><code>${esc(v.component || '—')}${v.version ? '@' + esc(v.version) : ''}</code></td><td>${pill(v.status)}</td><td>${esc(v.title || '')}</td></tr>`).join('') || '<tr><td colspan=5 class="pad"><b class="ok">Nessuna vulnerabilità trovata</b> in questa immagine.</td></tr>'}</tbody></table></div>
      <p class="mute">Le vulnerabilità sono quelle trovate dalle scansioni della pipeline sui componenti dell'immagine. Si gestiscono (assegna, falso positivo, deroga) dalla pagina <b>Sicurezza</b>.</p>`;
  }
  if (tab === 'sbom') {
    if (!X.sbom) return `${head}${seld}<div class="card"><p class="mute">Il tuo profilo non vede l'SBOM.</p></div>`;
    return `${head}${seld}<div class="abar"><input id="a-sq" class="srch" placeholder="Cerca un componente…" autocomplete="off"><span class="sp"></span>${X.sbom.present ? `<button class="s" id="a-sbom">Scarica l'SBOM (CycloneDX)</button>` : ''}</div>
      ${X.sbom.present ? `<p class="mute">Elenco dei componenti (librerie) inclusi nell'immagine, firmato insieme alla provenienza. Impronta <code>${esc(String(X.sbom.doc_hash).slice(0, 16))}…</code></p>
      <div class="card flush"><table class="ftable btable" id="a-st"><thead><tr><th>Componente</th><th>Versione</th><th>Tipo</th><th>Identificatore (purl)</th></tr></thead><tbody>${X.sbom.components.map(c => `<tr data-n="${esc((c.name + ' ' + (c.purl || '')).toLowerCase())}"><td><b>${esc(c.name)}</b></td><td>${esc(c.version || '—')}</td><td class="mute">${esc(c.ecosystem || '')}</td><td class="mute"><code>${esc(c.purl || '')}</code></td></tr>`).join('') || '<tr><td colspan=4 class="pad mute">Questa immagine non dichiara componenti di terze parti (nessun file requirements/package.json nel codice).</td></tr>'}</tbody></table></div>`
      : '<div class="card"><p class="mute">Nessun SBOM per questa immagine: non è stata costruita da una pipeline fidata.</p></div>'}`;
  }
  if (tab === 'provenienza') {
    const pv = X.provenance; if (!pv) return `${head}${seld}<div class="card"><p class="mute">Il tuo profilo non vede la provenienza.</p></div>`;
    const b = X.build || {};
    return `${head}${seld}<div class="card" style="border-left:4px solid var(--${pv.present && pv.ok ? 'ok' : 'bad'})"><h2>${pv.present ? (pv.ok ? '<span class="ok">✔ Provenienza verificata</span>' : '<span class="bad">✘ Verifica non superata</span>') : '<span class="warn">Nessuna provenienza</span>'}</h2>
      <p class="mute">${pv.present ? (pv.ok ? 'La firma è valida, il firmatario è un costruttore fidato di questo progetto e l\'SBOM corrisponde a ciò che è stato firmato.' : 'Non si deve usare questa immagine finché non è chiarito:') : 'Questa immagine non è stata costruita da una pipeline fidata della piattaforma: nessuna attestazione firmata.'}</p>
      ${(pv.failures || []).map(f => `<div class="block"><b>${esc(f.check)}</b> — ${esc(f.reason)}</div>`).join('')}<div class="row"><button class="s" id="a-ver">Verifica di nuovo adesso</button></div></div>
      ${pv.present ? `<div class="card"><h2>Com'è stata costruita</h2><table class="kv">
        <tr><td>Codice</td><td>${pv.repository ? `<a href="${gHref(pv.repository, 'commit', pv.commit)}"><code>${esc(gSha(pv.commit))}</code></a> nel repository <b>${esc(pv.repository)}</b>` : `<code>${esc(gSha(pv.commit))}</code>`}</td></tr>
        <tr><td>Pipeline</td><td><code>${esc(pv.pipeline || '—')}</code> · esecuzione <code>${esc(gSha(pv.run_id))}</code>${b.created_at ? ' · ' + gAgo(b.created_at) : ''}</td></tr>
        <tr><td>Fiducia</td><td>${esc((pv.builder || {}).trust || b.trust || '—')} <span class="mute">(«trusted» = codice integrato e revisionato)</span></td></tr>
        <tr><td>Firmata da</td><td><code>${esc(pv.key_id || '')}</code> · ${gAgo(pv.signed_at)}</td></tr></table></div>
      <div class="card"><h2>Controlli della pipeline</h2>${(pv.checks || []).map(c => `<span class="abadge ${c.status === 'succeeded' ? 'ok' : 'warn'}">${esc(c.job)} · ${esc(c.status)}</span>`).join(' ') || '<span class="mute">—</span>'}</div>` : ''}`;
  }
  if (tab === 'uso') {
    const u = X.used_in || { releases: [], environments: [] };
    return `${head}${seld}<div class="card flush"><div class="filehead"><b>Ambienti</b><span class="mute">dove è stata consegnata</span></div><table class="ftable btable"><tbody>${u.environments.map(e => `<tr><td><b>${esc(e.name)}</b> <span class="pill">${esc(e.kind)}</span></td><td>release ${esc(e.version)}</td><td>${pill(e.state)}</td><td>${e.current ? '<span class="abadge ok">● in esecuzione adesso</span>' : '<span class="mute">sostituita da una consegna successiva</span>'}</td><td class="mute">${gAgo(e.finished_at || e.started_at)}</td></tr>`).join('') || '<tr><td class="pad mute">Non è ancora stata consegnata in nessun ambiente.</td></tr>'}</tbody></table></div>
      <div class="card flush"><div class="filehead"><b>Release</b><span class="mute">che la contengono</span></div><table class="ftable btable"><tbody>${u.releases.map(r => `<tr><td><a href="#/releases"><b>${esc(r.version)}</b></a></td><td>${pill(r.status)}</td><td class="mute">${gAgo(r.created_at)}</td></tr>`).join('') || '<tr><td class="pad mute">Non è inclusa in nessuna release.</td></tr>'}</tbody></table></div>`;
  }
  /* panoramica */
  const layers = info.layers || [], tot = layers.reduce((a, l) => a + (l.size || 0), 0) || 1, c = info.config || {};
  const kv = [['Sistema', info.platform ? `${info.platform.os || '—'} / ${info.platform.architecture || '—'}` : null], ['Creata', info.created ? String(info.created).replace('T', ' ').slice(0, 19) : null], ['Avvio', c.entrypoint || c.cmd ? `<code>${esc(JSON.stringify([...(c.entrypoint || []), ...(c.cmd || [])]))}</code>` : null], ['Utente', c.user ? `<code>${esc(c.user)}</code>${c.user === 'root' || c.user === '0' ? ' <span class="abadge warn">root</span>' : ''}` : null],
    ['Porte', c.ports && c.ports.length ? c.ports.map(x => `<code>${esc(x)}</code>`).join(' ') : null], ['Origine', c.labels && c.labels['org.opencontainers.image.revision'] ? `commit <a href="${gHref(c.labels['org.opencontainers.image.ref.name'] || '', 'commit', c.labels['org.opencontainers.image.revision'])}"><code>${esc(gSha(c.labels['org.opencontainers.image.revision']))}</code></a> <span class="mute">(scritto nell'immagine dalla pipeline)</span>` : null], ['Variabili', c.env && c.env.length ? c.env.map(x => `<code>${esc(x)}</code>`).join(' ') + ' <span class="mute">(solo i nomi)</span>' : null]].filter(x => x[1]);
  return `${head}${seld}<div class="agrid"><div>
      <div class="card"><h2>Immagine</h2><table class="kv"><tr><td>Impronta</td><td><code>${esc(sel.digest)}</code> ${gCopy(sel.digest)}</td></tr><tr><td>Dimensione</td><td>${aMB(sel.size)} <span class="mute">compressa</span> · ${layers.length} ${layers.length === 1 ? 'livello' : 'livelli'}</td></tr>
        <tr><td>Scaricamenti</td><td>${sel.pulls}${sel.last_pulled_at ? ` <span class="mute">· ultimo ${gAgo(sel.last_pulled_at)}</span>` : ''}</td></tr>${kv.map(([k, v]) => `<tr><td>${k}</td><td>${v}</td></tr>`).join('')}</table></div>
      <div class="card flush"><div class="filehead"><b>Livelli dell'immagine</b><span class="mute">dal più vecchio al più recente</span></div>${layers.map((l, i) => `<div class="layer"><span class="lnum">${i + 1}</span><div class="lcmd"><code>${esc(l.created_by || l.digest || '')}</code><div class="lbar"><i style="width:${Math.max(2, Math.round(100 * (l.size || 0) / tot))}%"></i></div></div><span class="mute lsz">${aMB(l.size)}</span></div>`).join('') || '<div class="pad mute">Nessun livello leggibile.</div>'}</div></div>
    <div>
      <div class="card"><h2>Scaricala</h2><div class="pullbox col"><code>${esc(pullTag)}</code>${gCopy(pullTag)}</div><p class="mute">Per essere sicuro di avere proprio questa versione, usa l'impronta:</p><div class="pullbox col"><code>${esc(pullDig)}</code>${gCopy(pullDig)}</div>
        <p class="mute" style="margin-bottom:0">Prima: <code>docker login ${esc(aHost())}</code> con il tuo utente e un token personale (da «Clona» in Codice).</p></div>
      <div class="card"><h2>Sicurezza</h2>${signBadge(sel.signed)}<br><div style="margin-top:.5rem">${vulnBadge(sel.vulns) || '<span class="mute">non visibile al tuo profilo</span>'}</div>${X.provenance && X.provenance.present ? `<p style="margin-bottom:0"><a href="${aHref(name, 'provenienza', sel.digest)}">${X.provenance.ok ? '✔ Provenienza verificata' : '✘ Verifica non superata'}</a></p>` : ''}</div>
      <div class="card"><h2>In uso</h2>${(X.used_in && X.used_in.environments || []).filter(e => e.current).map(e => `<div><span class="abadge ok">● ${esc(e.name)}</span> <span class="mute">release ${esc(e.version)}</span></div>`).join('') || '<span class="mute">Non sta girando in nessun ambiente.</span>'}<p style="margin-bottom:0"><a href="${aHref(name, 'uso', sel.digest)}">Vedi dove gira</a></p></div></div></div>`;
}

function artifactsAfter() {
  $$('[data-copy]').forEach(b => b.onclick = async () => { try { await navigator.clipboard.writeText(b.dataset.copy); toast('Copiato', 'ok') } catch (e) { toast('Copia non riuscita: seleziona il testo a mano', 'bad') } });
  const st = S.art = S.art || { q: '', kind: 'all', all: false }, q = $('#a-q'), all = $('#a-all');
  if (all) all.onchange = () => { st.all = all.checked; refresh() };
  $$('a.arepo[data-p]').forEach(a => a.onclick = () => { const p = a.dataset.p; if (p && p !== S.project) { S.project = p; try { sessionStorage.setItem('aegis_project', p) } catch (e) { } } });
  if (q && st.all) { let tm; q.oninput = () => { clearTimeout(tm); tm = setTimeout(() => { st.q = q.value; refresh() }, 450) } }
  const filt = () => { let n = 0; $$('#a-list .arepo').forEach(a => { const ok = (st.kind === 'all' || a.dataset.k === st.kind) && a.dataset.n.includes(st.q.toLowerCase()); a.style.display = ok ? '' : 'none'; if (ok) n++ }); const none = $('#a-none'); if (none) none.hidden = n > 0 };
  if (q) { if (!st.all) q.oninput = () => { st.q = q.value; filt() }; $$('#a-k button').forEach(b => b.onclick = () => { st.kind = b.dataset.k; $$('#a-k button').forEach(x => x.classList.toggle('on', x === b)); filt() }); filt() }
  const sq = $('#a-sq'); if (sq) sq.oninput = () => $$('#a-st tbody tr').forEach(r => r.style.display = !r.dataset.n || r.dataset.n.includes(sq.value.toLowerCase()) ? '' : 'none');
  const c = S.art_ctx || {};
  const sb = $('#a-sbom'); if (sb) sb.onclick = async () => { try { await download('/v1/artifacts/' + c.sel.digest + '/sbom', `sbom-${aDigest(c.sel.digest)}.json`) } catch (e) { toast(e.message, 'bad') } };
  const vf = $('#a-ver'); if (vf) vf.onclick = async () => { vf.disabled = true; try { const pid = (await api('GET', '/v1/projects')).find(p => p.slug === S.project).id; const r = await api('POST', '/v1/attestations/verify', { digest: c.sel.digest, project_id: pid }); toast(r.ok ? 'Provenienza verificata' : 'Verifica non superata', r.ok ? 'ok' : 'bad'); refresh() } catch (e) { toast(e.message, 'bad'); vf.disabled = false } };
}

const ARTIFACTSVIEW = { t: 'Artefatti', g: 'Rilascio', f: artifactsPage, after: artifactsAfter, show: () => S.me.roles.some(r => ['developer', 'reviewer', 'release_manager'].includes(r.role)) };
