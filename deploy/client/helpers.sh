# Funzioni di supporto per l'client da shell. Pensate per un PC REMOTO nella stessa rete del server:
# richiedono solo bash, curl, jq, git e il client `aegis` (si installa dal server, vedi la guida). Nessun accesso al server né a Docker.
# Si caricano con:  source helpers.sh   (dalla cartella di lavoro dove hai scaricato ca.crt)

export AEGIS_URL="${AEGIS_URL:?imposta AEGIS_URL, es. export AEGIS_URL=https://192.0.2.10}"   # indirizzo del server (proxy TLS)
export TENANT="${TENANT:-default}"                                           # organizzazione: quella indicata alla PRIMA registrazione (se non è 'default': export TENANT=<nome>)
export CA="${CA:-$PWD/ca.crt}"                                              # CA interna del server (scaricata da http://<server>/ca.crt)
export SSL_CERT_FILE="$CA" GIT_SSL_CAINFO="$CA"                              # fa fidare la CLI aegis e git del certificato interno
export AEGIS="${AEGIS:-aegis}"                                              # comando client (installato nel virtualenv)
export ACC="${ACC:-$HOME/.aegis-client}"; mkdir -p "$ACC"; chmod 700 "$ACC"   # qui lo script ricorda password e segreti TOTP degli account di prova
export WORK="${WORK:-$HOME/aegis-work}"; mkdir -p "$WORK"
declare -gA TOK                                                              # token di sessione per utente

_curl() { curl -sS --cacert "$CA" --retry 6 --retry-delay 8 "$@"; }         # i 503 del limitatore del proxy vengono ritentati

# register <utente> <password> [profilo]  — registra un account, mostra il QR per Google Authenticator e conferma il codice
register() {
  local u=$1 p=$2 r=${3:-} body resp secret uri code
  body=$(jq -n --arg t "$TENANT" --arg u "$u" --arg p "$p" --arg r "$r" '{tenant:$t,username:$u,password:$p,role:(if $r=="" then null else $r end)}')
  resp=$(_curl -X POST "$AEGIS_URL/v1/register" -H 'content-type: application/json' -d "$body")
  secret=$(jq -r '.mfa_secret // empty' <<<"$resp")
  if [ -z "$secret" ]; then echo "Registrazione rifiutata: $(jq -c . <<<"$resp")"; return 1; fi
  uri=$(jq -r .otpauth_uri <<<"$resp")
  printf '%s %s\n' "$p" "$secret" > "$ACC/$u"; chmod 600 "$ACC/$u"
  echo "→ account '$u' creato, in attesa di conferma. Profilo che verrà attivato: $(jq -r .role_on_confirm <<<"$resp")"
  if [ "${AUTO_OTP:-0}" = 1 ]; then code=$("$AEGIS" otp "$secret")
  else
    echo "Scansiona il QR con Google Authenticator (oppure 'Inserisci chiave' → $secret):"; "$AEGIS" qr "$uri"
    read -rp "Codice a 6 cifre mostrato dall'app: " code
  fi
  _curl -X POST "$AEGIS_URL/v1/register/confirm" -H 'content-type: application/json' \
        -d "$(jq -n --arg t "$TENANT" --arg u "$u" --arg p "$p" --arg o "$code" '{tenant:$t,username:$u,password:$p,otp:$o}')" | jq -c .
}

# otp <utente>  — codice TOTP corrente (equivale a guardare l'app; qui lo calcola dal segreto salvato in $ACC)
otp() { local pw secret; read -r pw secret < "$ACC/$1"; "$AEGIS" otp "$secret"; }

# login <utente>  — ottiene il token di sessione (password + codice TOTP)
login() {
  local u=$1 pw secret code
  if [ -f "$ACC/$u" ]; then read -r pw secret < "$ACC/$u"; code=$("$AEGIS" otp "$secret")
  else                                   # account non creato da questa shell (es. il tuo admin): password e codice li chiede a te, dall'app
    read -rsp "Password di $u: " pw; echo; read -rp "Codice a 6 cifre da Google Authenticator: " code
  fi
  TOK[$u]=$(_curl -X POST "$AEGIS_URL/v1/auth/login" -H 'content-type: application/json' \
      -d "$(jq -n --arg t "$TENANT" --arg u "$u" --arg p "$pw" --arg o "$code" '{tenant:$t,username:$u,password:$p,otp:$o}')" | jq -r '.token // empty')
  [ -n "${TOK[$u]}" ] && echo "login ok: $u" || { echo "login fallito per $u"; return 1; }
}

# api <utente> <METODO> <percorso> [json]  — chiamata API come quell'utente (stampa il corpo; usa IDEM=chiave per l'Idempotency-Key)
api() {
  local u=$1 m=$2 p=$3 d=${4:-}
  _curl -X "$m" "$AEGIS_URL$p" -H "Authorization: Bearer ${TOK[$u]}" -H 'content-type: application/json' \
        ${IDEM:+-H "Idempotency-Key: $IDEM"} ${d:+-d "$d"}
}
# apix: come api ma mostra anche il codice HTTP (utile per vedere i dinieghi)
apix() { local u=$1 m=$2 p=$3 d=${4:-}; _curl -o /dev/stderr -w '→ HTTP %{http_code}\n' -X "$m" "$AEGIS_URL$p" -H "Authorization: Bearer ${TOK[$u]}" -H 'content-type: application/json' ${IDEM:+-H "Idempotency-Key: $IDEM"} ${d:+-d "$d"} 2>&1; echo; }

# pat <utente>  — token personale per git/registry (si usa come password HTTPS)
pat() { api "$1" POST /v1/tokens '{"name":"client","ttl":86400}' | jq -r .token > "$ACC/$1.pat"; chmod 600 "$ACC/$1.pat"; }
# giturl <utente> <progetto> <repo>
giturl() { echo "https://$1:$(cat "$ACC/$1.pat")@${AEGIS_URL#https://}/git/$TENANT/$2/$3.git"; }
# gitd <utente> <comando git...>  — git con identità dell'utente (autore dichiarato)
gitd() { local u=$1; shift; git -c "user.name=$u" -c "user.email=$u@esempio.it" "$@"; }

# wait_run <utente> <run_id>  — attende la fine di un run di pipeline e stampa i job
wait_run() {
  local s
  for _ in $(seq 120); do s=$(api "$1" GET "/v1/runs/$2" | jq -r .status); [ "$s" = running ] || [ "$s" = queued ] || break; sleep 2; done
  api "$1" GET "/v1/runs/$2" | jq -c '{status, jobs: [.jobs[] | {name, status}]}'
  [ "$s" = succeeded ]
}
# wait_state <utente> <promozione> <stato>  — attende che una promozione arrivi a uno stato
wait_state() {
  local s
  for _ in $(seq 90); do s=$(api "$1" GET "/v1/promotions/$2" | jq -r .state); [ "$s" = "$3" ] && break; sleep 2; done
  echo "promozione $2 → $s"; [ "$s" = "$3" ]
}
