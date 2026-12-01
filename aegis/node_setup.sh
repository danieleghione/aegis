# Aegis — configura il runtime di un NODO perché si fidi della CA interna per il registry.
# Attese: HOST (host[:porta] del registry), CA_PEM (certificato della CA), RUNTIME (auto|containerd|crio|k3s).
# Compatibile con sh (dash/busybox). Eseguito come root sul nodo.
CONTAINERD_CFG="${CONTAINERD_CFG:-/etc/containerd/config.toml}"
CONTAINERD_CERTS="${CONTAINERD_CERTS:-/etc/containerd/certs.d}"
CRIO_CERTS="${CRIO_CERTS:-/etc/containerd/../containers/certs.d}"
K3S_DIR="${K3S_DIR:-/etc/rancher/k3s}"
SYSTEM_CA_DEBIAN="${SYSTEM_CA_DEBIAN:-/usr/local/share/ca-certificates}"
SYSTEM_CA_RHEL="${SYSTEM_CA_RHEL:-/etc/pki/ca-trust/source/anchors}"
PATH="$PATH:/usr/local/bin:/usr/sbin:/sbin:/usr/bin"

detect() {
  if [ -d "$K3S_DIR" ] && { systemctl is-active --quiet k3s || systemctl is-active --quiet k3s-agent; }; then echo k3s
  elif systemctl is-active --quiet crio; then echo crio
  else echo containerd; fi
}

tls_check() {   # prova DAL NODO che la CA scritta convalidi davvero il certificato del registry; ritorna 1 solo per errori di certificato
  F="$1"
  if command -v curl >/dev/null 2>&1; then
    OUT=$(curl -sS -m 8 --cacert "$F" -o /dev/null -w 'HTTP %{http_code}' "https://$HOST/v2/" 2>&1); RC=$?
    if [ "$RC" -eq 0 ]; then echo "verifica TLS dal nodo: OK ($OUT)"; return 0; fi
    echo "verifica TLS dal nodo: FALLITA (curl $RC) — $(echo "$OUT" | head -1)"
    case "$RC" in 35|51|58|59|60|77|83) echo "ERRORE: la CA di Aegis NON convalida il certificato che il registry presenta a questo nodo"; return 1 ;; esac
    echo "AVVISO: il nodo non raggiunge il registry ($HOST): controlla rete/firewall"; return 0
  elif command -v openssl >/dev/null 2>&1; then
    OUT=$(echo | openssl s_client -connect "$HOST$(case "$HOST" in *:*) ;; *) echo :443;; esac)" -CAfile "$F" -verify_return_error 2>&1 | grep -E 'Verify return code|verify error' | head -2 | tr '\n' ' ')
    echo "verifica TLS dal nodo: ${OUT:-n/d}"; case "$OUT" in *"return code: 0"*|"") return 0 ;; *) return 1 ;; esac
  else echo "verifica TLS dal nodo: non disponibile (né curl né openssl sul nodo)"; fi
  return 0
}

cri_probe() {   # prova ESATTAMENTE il percorso del kubelet (CRI): un pull che arriva al registry, non importa se risponde 401/non trovato
  command -v crictl >/dev/null 2>&1 || { echo "prova CRI: crictl non disponibile sul nodo, non posso verificare"; return 2; }
  OUT=$(crictl pull "$HOST/aegis-tls-probe:probe" 2>&1 | head -c 400)
  case "$OUT" in
    *x509*|*"unknown authority"*) echo "prova CRI (come il kubelet): FALLITA — $OUT"; return 1 ;;
    *) echo "prova CRI (come il kubelet): OK — ${OUT:-risposta del registry}"; return 0 ;;
  esac
}

install_system_ca() {   # ripiego: la CA nell'archivio di fiducia del nodo (letto da containerd all'avvio), se il hosts.toml non basta
  if [ -d "$SYSTEM_CA_DEBIAN" ] || command -v update-ca-certificates >/dev/null 2>&1; then
    mkdir -p "$SYSTEM_CA_DEBIAN"; printf '%s\n' "$CA_PEM" > "$SYSTEM_CA_DEBIAN/aegis-registry.crt"; update-ca-certificates >/dev/null 2>&1 || return 1
  elif [ -d "$SYSTEM_CA_RHEL" ] || command -v update-ca-trust >/dev/null 2>&1; then
    mkdir -p "$SYSTEM_CA_RHEL"; printf '%s\n' "$CA_PEM" > "$SYSTEM_CA_RHEL/aegis-registry.crt"; update-ca-trust extract >/dev/null 2>&1 || return 1
  else return 1; fi
}

effective_cfg() { containerd config dump 2>/dev/null | grep -i 'config_path' | head -3 | tr '\n' ' '; }

setup_containerd() {
  mkdir -p "$CONTAINERD_CERTS/$HOST"
  printf '%s\n' "$CA_PEM" > "$CONTAINERD_CERTS/$HOST/ca.crt"
  printf 'server = "https://%s"\n\n[host."https://%s"]\n  ca = "%s/%s/ca.crt"\n' "$HOST" "$HOST" "$CONTAINERD_CERTS" "$HOST" > "$CONTAINERD_CERTS/$HOST/hosts.toml"
  echo "CA scritta (sha256 $(sha256sum "$CONTAINERD_CERTS/$HOST/ca.crt" | cut -c1-16))"
  TLSBAD=""; tls_check "$CONTAINERD_CERTS/$HOST/ca.crt" || TLSBAD=1
  MAJ=$(containerd --version 2>/dev/null | sed -n 's/.* v\{0,1\}\([0-9][0-9]*\)\..*/\1/p' | head -1)
  EFF=$(effective_cfg)
  case "$EFF" in
    *certs.d*) echo "il runtime legge già la cartella dei certificati ($EFF)" ;;
    *)
      # containerd 2.x (config versione 3) ha spostato la sezione del registry
      if [ -f "$CONTAINERD_CFG" ]; then FV=$(sed -n 's/^version *= *\([0-9][0-9]*\).*/\1/p' "$CONTAINERD_CFG" | head -1); V="${FV:-1}"; else V=$([ "${MAJ:-1}" -ge 2 ] && echo 3 || echo 2); fi
      if [ "$V" -ge 3 ]; then T="plugins.'io.containerd.cri.v1.images'.registry"; else T='plugins."io.containerd.grpc.v1.cri".registry'; fi
      if [ -f "$CONTAINERD_CFG" ]; then
        cp "$CONTAINERD_CFG" "$CONTAINERD_CFG.aegis-bak"
        N=$(grep -En "^\[plugins\.['\"]io\.containerd\.(cri\.v1\.images|grpc\.v1\.cri)['\"]\.registry\]" "$CONTAINERD_CFG" | head -1 | cut -d: -f1)
        if [ -n "$N" ]; then
          # tabella già presente (con qualsiasi tipo di apici): si aggiunge la riga DENTRO, senza duplicare la tabella
          awk -v n="$N" -v p="$CONTAINERD_CERTS" '{ print } NR == n { print "  config_path = \"" p "\"" }' "$CONTAINERD_CFG" > "$CONTAINERD_CFG.aegis" && mv "$CONTAINERD_CFG.aegis" "$CONTAINERD_CFG"
        else
          printf '\n[%s]\n  config_path = "%s"\n' "$T" "$CONTAINERD_CERTS" >> "$CONTAINERD_CFG"
        fi
      else
        printf 'version = %s\n\n[%s]\n  config_path = "%s"\n' "$V" "$T" "$CONTAINERD_CERTS" > "$CONTAINERD_CFG"
      fi
      # la nuova configurazione deve essere valida PRIMA del riavvio, altrimenti si ripristina quella di prima
      if ! containerd config dump >/dev/null 2>&1; then
        echo "ERRORE: la configurazione modificata non è valida: ripristino l'originale"
        if [ -f "$CONTAINERD_CFG.aegis-bak" ]; then mv "$CONTAINERD_CFG.aegis-bak" "$CONTAINERD_CFG"; else rm -f "$CONTAINERD_CFG"; fi
        return 1
      fi ;;
  esac
  systemctl restart containerd || { echo "ERRORE: riavvio di containerd non riuscito"; return 1; }
  sleep 2
  systemctl is-active --quiet containerd || { echo "ERRORE: containerd non è attivo dopo il riavvio"; return 1; }
  EFF=$(effective_cfg); echo "configurazione effettiva: ${EFF:-(nessun config_path)}"
  case "$EFF" in *certs.d*) ;; *) echo "ERRORE: il runtime non legge $CONTAINERD_CERTS"; return 1 ;; esac
  command -v restorecon >/dev/null 2>&1 && restorecon -R "$CONTAINERD_CERTS" 2>/dev/null
  cri_probe; PR=$?
  if [ "$PR" -ne 0 ]; then
    [ "$PR" -eq 2 ] && echo "poiché non posso verificare, per sicurezza applico anche il ripiego"
    echo "diagnostica: SELinux=$(getenforce 2>/dev/null || echo n/d); permessi: $(ls -ldZ "$CONTAINERD_CERTS/$HOST/ca.crt" 2>/dev/null || ls -ld "$CONTAINERD_CERTS/$HOST/ca.crt" 2>/dev/null)"
    echo "ripiego: aggiungo la CA anche all'archivio di fiducia del nodo"
    if install_system_ca && systemctl restart containerd; then
      sleep 3
      cri_probe; PR=$?
      if [ "$PR" -eq 0 ]; then echo "il ripiego ha funzionato: la CA è ora nell'archivio di fiducia del nodo"
      elif [ "$PR" -eq 2 ]; then echo "la CA è ora nell'archivio di fiducia del nodo (verifica non possibile: crictl assente)"
      else journalctl -u containerd --no-pager -n 60 2>/dev/null | grep -iE "hosts|certs|x509|registry|config" | tail -6; echo "ERRORE: il kubelet continua a non fidarsi della CA anche dopo il ripiego"; return 1; fi
    else echo "ERRORE: ripiego non applicabile (nessun archivio di fiducia riconosciuto sul nodo)"; return 1; fi
  fi
  echo "containerd configurato per $HOST"
  [ -z "$TLSBAD" ] || { echo "ERRORE: configurazione scritta ma la CA non convalida il registry (vedi sopra)"; return 1; }
}

setup_crio() {
  mkdir -p "$CRIO_CERTS/$HOST"
  printf '%s\n' "$CA_PEM" > "$CRIO_CERTS/$HOST/ca.crt"
  echo "CRI-O configurato per $HOST (nessun riavvio necessario)"
  tls_check "$CRIO_CERTS/$HOST/ca.crt"
}

setup_k3s() {
  mkdir -p "$K3S_DIR"
  printf '%s\n' "$CA_PEM" > "$K3S_DIR/$HOST-ca.crt"
  F="$K3S_DIR/registries.yaml"
  if [ -e "$F" ]; then
    echo "ATTENZIONE: $F esiste già: aggiungi a mano sotto configs:"; echo "  \"$HOST\": {tls: {ca_file: $K3S_DIR/$HOST-ca.crt}}"; return 1
  fi
  printf 'configs:\n  "%s":\n    tls:\n      ca_file: %s/%s-ca.crt\n' "$HOST" "$K3S_DIR" "$HOST" > "$F"
  systemctl restart k3s 2>/dev/null || systemctl restart k3s-agent
  echo "k3s configurato per $HOST"
}

RT="${RUNTIME:-auto}"
[ "$RT" = auto ] && RT=$(detect)
echo "runtime del nodo: $RT"
case "$RT" in
  containerd) setup_containerd ;;
  crio) setup_crio ;;
  k3s) setup_k3s ;;
  *) echo "runtime sconosciuto: $RT"; exit 2 ;;
esac
