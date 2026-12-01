/* Procedura guidata di prima configurazione: compare da sola alla prima apertura di un'installazione nuova (nessuno script, nessuna riga di comando). */
async function renderSetup(root, st) {
  const here = location.origin, host = location.hostname, tls = st.tls_names || [], tlsOk = !tls.length || tls.includes(host);
  root.innerHTML = `<div class="card setup"><h2>Benvenuto in Aegis</h2>
    <p class="mute" style="margin-top:0">Prima configurazione: due minuti. Va bene anche lasciare tutto com'è: le impostazioni consigliate sono già selezionate.</p>
    <div class="guide"><b>Completa questa pagina subito dopo l'avvio</b>, prima di far raggiungere il servizio ad altri: fino alla prima registrazione chiunque la veda può configurarlo.</div>

    <h3>1 · Database</h3>
    <label class="opt"><input type="radio" name="db" value="internal" checked> <span><b>Incluso</b> (consigliato): PostgreSQL parte insieme ad Aegis, con una password generata e custodita nei container.</span></label>
    <label class="opt"><input type="radio" name="db" value="external"> <span><b>Uno esistente</b>: un PostgreSQL 14+ che gestisci già (servizio gestito, cluster aziendale…).</span></label>
    <div id="s-db" class="frm" style="display:none">
      <label>Indirizzo<input id="s-host" placeholder="pg.example.org" autocomplete="off"></label><label>Porta<input id="s-port" type="number" value="5432"></label>
      <label>Nome del database<input id="s-name" value="aegis" autocomplete="off"></label><label>Utente<input id="s-user" value="aegis" autocomplete="off"></label>
      <label>Password<input id="s-pw" type="password" autocomplete="new-password"></label>
      <label>Connessione protetta (SSL)<select id="s-ssl"><option value="require">require (consigliato)</option><option value="verify-full">verify-full (verifica anche il certificato)</option><option value="disable">disable (solo reti fidate)</option></select></label>
      <div class="row"><button class="s" id="s-test" type="button">Prova la connessione</button><span id="s-testres" class="mute"></span></div>
      <p class="mute wide">Il ruolo deve poter creare tabelle nel database: le migrazioni le applica Aegis da solo.</p></div>

    <h3>2 · Chiave del vault</h3>
    <p class="mute" style="margin-top:0">Cifra i kubeconfig e le credenziali che carichi nella console.</p>
    <label class="opt"><input type="radio" name="vk" value="auto" checked> <span><b>Automatica</b> (consigliato): la crea Aegis in un volume dedicato. Ricordati di includerlo nei backup, separato dal database.</span></label>
    <label class="opt"><input type="radio" name="vk" value="generate"> <span><b>Generane una e mostramela</b>: la vedi una volta sola, da conservare nel tuo gestore di password.</span></label>
    <label class="opt"><input type="radio" name="vk" value="provided"> <span><b>Incolla la mia</b> (base64 di 32 byte, per esempio da un gestore di segreti).</span></label>
    <div id="s-vk" class="frm" style="display:none"><label class="wide">Chiave<input id="s-vkey" autocomplete="off" spellcheck="false" placeholder="base64"></label></div>

    <h3>3 · Indirizzo pubblico</h3>
    <label>Come gli utenti raggiungono Aegis (compare nei link delle notifiche)<input id="s-url" value="${esc(here)}"></label>
    ${tlsOk ? `<p class="mute">Il certificato interno è valido per: <code>${esc(tls.join(', ') || 'localhost')}</code>.</p>` : `<p class="warn">Stai usando <code>${esc(host)}</code>, che non è tra i nomi del certificato (<code>${esc(tls.join(', '))}</code>): il browser mostra un avviso. Per aggiungerlo imposta <code>AEGIS_TLS_NAMES</code> nel file compose e riavvia il servizio «certs».</p>`}

    <div class="row" style="margin-top:1rem"><button class="p big" id="s-go" type="button">Applica e continua</button><button class="s" id="s-skip" type="button">Salta: usa le impostazioni consigliate</button></div>
    <div class="err" id="s-err"></div></div>`;
  const $$$ = q => root.querySelector(q), val = n => root.querySelector(`input[name=${n}]:checked`).value;
  root.querySelectorAll('input[name=db]').forEach(r => r.onchange = () => { $$$('#s-db').style.display = val('db') === 'external' ? '' : 'none' });
  root.querySelectorAll('input[name=vk]').forEach(r => r.onchange = () => { $$$('#s-vk').style.display = val('vk') === 'provided' ? '' : 'none' });
  const dbBody = () => ({ host: $$$('#s-host').value.trim(), port: +$$$('#s-port').value || 5432, user: $$$('#s-user').value.trim(), name: $$$('#s-name').value.trim(), password: $$$('#s-pw').value, sslmode: $$$('#s-ssl').value });
  $$$('#s-test').onclick = async () => { const o = $$$('#s-testres'); o.className = 'mute'; o.textContent = 'provo…'; try { const r = await api('POST', '/v1/setup/test-db', dbBody()); o.className = 'ok'; o.textContent = '✔ connessione riuscita (PostgreSQL ' + r.version + ')' } catch (e) { o.className = 'bad'; o.textContent = e.message } };
  const done = () => renderAuth(root, 'register', '');
  const finish = async r => {
    if (r.vault_key) await new Promise(ok => { root.innerHTML = `<div class="card setup"><h2>Conserva la chiave del vault</h2><p>Questa chiave <b>non verrà più mostrata</b>. Senza di essa i kubeconfig cifrati non si possono leggere dopo un ripristino. Copiala nel tuo gestore di password.</p>
      <p><code style="font-size:1.05rem;user-select:all;word-break:break-all">${esc(r.vault_key)}</code></p><label class="opt"><input type="checkbox" id="s-saved"> <span>L'ho conservata in un posto sicuro</span></label><button class="p" id="s-next" disabled>Continua</button></div>`;
      $$$('#s-saved').onchange = e => { $$$('#s-next').disabled = !e.target.checked }; $$$('#s-next').onclick = ok });
    if (r.restart) {
      root.innerHTML = '<div class="card setup"><h2>Applico la configurazione…</h2><p class="mute">Aegis si riavvia con le nuove impostazioni: ci vogliono pochi secondi.</p></div>';
      await new Promise(w => setTimeout(w, 4000));
      for (let i = 0; i < 90; i++) { try { const x = await fetch('/readyz', { cache: 'no-store' }); if (x.ok) break } catch (e) { } await new Promise(w => setTimeout(w, 2000)) }
    }
    done();
  };
  $$$('#s-go').onclick = async () => {
    const er = $$$('#s-err'); er.textContent = ''; $$$('#s-go').disabled = true;
    try {
      const body = { db: val('db') === 'external' ? dbBody() : null, vault: val('vk'), vault_key: val('vk') === 'provided' ? $$$('#s-vkey').value : null, public_url: $$$('#s-url').value.trim() || null };
      await finish(await api('POST', '/v1/setup/apply', body));
    } catch (e) { er.textContent = e.message; $$$('#s-go').disabled = false }
  };
  $$$('#s-skip').onclick = async () => { try { await api('POST', '/v1/setup/skip'); done() } catch (e) { $$$('#s-err').textContent = e.message } };
}
