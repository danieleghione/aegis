#!/usr/bin/env bash
# Crea nel cluster un account di servizio limitato a UN namespace e stampa su stdout il kubeconfig da caricare in Aegis.
# Uso:  kube-deployer-kubeconfig.sh <namespace> [url-api-server-visibile-da-aegis] > aegis-deployer.kubeconfig
# Richiede un kubectl già configurato con diritti di amministratore sul cluster (servono solo ora, non ad Aegis).
set -euo pipefail
NS="${1:?uso: $0 <namespace> [url-api-server]}"; SERVER_OVERRIDE="${2:-}"
[[ "$NS" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || { echo "namespace non valido" >&2; exit 2; }
kubectl apply -f - >&2 <<YAML
apiVersion: v1
kind: Namespace
metadata: {name: ${NS}, labels: {app.kubernetes.io/managed-by: aegis-bootstrap}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: aegis-deployer, namespace: ${NS}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: aegis-deployer, namespace: ${NS}}
rules:
  - {apiGroups: ["apps"], resources: ["deployments"], verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]}
  - {apiGroups: [""], resources: ["services"], verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]}
  - {apiGroups: [""], resources: ["pods"], verbs: ["get", "list", "watch", "create", "delete"]}   # lettura per diagnosticare ImagePullBackOff…; create/delete solo per il pod di prova «Prepara e verifica»
  - {apiGroups: [""], resources: ["events"], verbs: ["get", "list"]}                   # sola lettura: motivi di un pod che non parte
  - {apiGroups: [""], resources: ["secrets"], verbs: ["create"]}                       # il secret con le credenziali di pull del registry
  - {apiGroups: [""], resources: ["secrets"], resourceNames: ["aegis-registry"], verbs: ["get", "update", "patch", "delete"]}   # …ma solo quello
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: aegis-deployer, namespace: ${NS}}
subjects: [{kind: ServiceAccount, name: aegis-deployer, namespace: ${NS}}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: aegis-deployer}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: aegis-deployer-${NS}}
rules: [{apiGroups: [""], resources: ["namespaces"], resourceNames: ["${NS}"], verbs: ["get"]}]     # legge solo il proprio namespace
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: aegis-deployer-${NS}}
subjects: [{kind: ServiceAccount, name: aegis-deployer, namespace: ${NS}}]
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: aegis-deployer-${NS}}
---
apiVersion: v1
kind: Secret
metadata:
  name: aegis-deployer-token
  namespace: ${NS}
  annotations: {kubernetes.io/service-account.name: aegis-deployer}      # token di lunga durata: si revoca eliminando questo Secret
type: kubernetes.io/service-account-token
YAML
TOKEN=""
for _ in $(seq 1 30); do
  TOKEN="$(kubectl -n "$NS" get secret aegis-deployer-token -o jsonpath='{.data.token}' 2>/dev/null | base64 -d || true)"; [ -n "$TOKEN" ] && break; sleep 1
done
[ -n "$TOKEN" ] || { echo "token non emesso" >&2; exit 1; }
CA="$(kubectl -n "$NS" get secret aegis-deployer-token -o jsonpath='{.data.ca\.crt}')"
SERVER="${SERVER_OVERRIDE:-$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')}"
cat <<YAML
apiVersion: v1
kind: Config
current-context: aegis-deployer
clusters:
- name: target
  cluster: {server: ${SERVER}, certificate-authority-data: ${CA}}
users:
- name: aegis-deployer
  user: {token: ${TOKEN}}
contexts:
- name: aegis-deployer
  context: {cluster: target, user: aegis-deployer, namespace: ${NS}}
YAML
echo "kubeconfig emesso per il namespace ${NS}: caricalo nella console (Ambienti → Kubernetes) e poi cancella il file." >&2
