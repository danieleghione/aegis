"""Kubernetes target: renders the authorised desired state into hardened manifests and drives `kubectl` with a credential that never touches disk.
Used by BOTH deployment models: the control plane (kubeconfig uploaded into the vault) and the in-cluster/remote agent (own kubeconfig)."""
import base64, hashlib, json, os, re, subprocess, time
from . import vault

class KubeError(Exception): pass

DNS1123 = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
ENVKEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
MANAGED = "app.kubernetes.io/managed-by"
PULL_SECRET = "aegis-registry"
BAD_WAITING = {"ImagePullBackOff", "ErrImagePull", "CrashLoopBackOff", "CreateContainerConfigError", "InvalidImageName", "CreateContainerError", "RunContainerError"}

def wname(it):
    n = (it.get("repository") or it["role"]).split("/")[-1].lower()
    return re.sub(r"[^a-z0-9-]", "-", n).strip("-")[:50] or "app"

# ------------------------------------------------------------------ workload spec (part of the SIGNED desired state)
def validate_spec(spec) -> dict:
    """Operational settings of an environment. Deliberately small: security context, service accounts, host access, privileged mode… are NOT configurable."""
    if spec in (None, {}): return {}
    if not isinstance(spec, dict) or set(spec) - {"registry", "workloads", "defaults"}: raise KubeError("workload: chiavi ammesse: registry, defaults, workloads")
    out = {}
    if spec.get("registry"):
        if not re.fullmatch(r"[A-Za-z0-9.-]+(:\d{1,5})?", str(spec["registry"])): raise KubeError("registry: host[:porta]")
        out["registry"] = spec["registry"]
    def one(w, where):
        allowed = {"replicas", "port", "env", "probe_path", "service", "node_port", "cpu_request", "cpu_limit", "memory_request", "memory_limit", "run_as_user", "args"}
        if not isinstance(w, dict) or set(w) - allowed: raise KubeError(f"{where}: chiavi ammesse: {', '.join(sorted(allowed))}")
        r = {}
        for k in ("replicas", "port", "node_port", "run_as_user"):
            if k in w:
                if not isinstance(w[k], int) or isinstance(w[k], bool): raise KubeError(f"{where}.{k}: intero")
                r[k] = w[k]
        if "replicas" in r and not 0 <= r["replicas"] <= 50: raise KubeError(f"{where}.replicas: 0..50")
        if "port" in r and not 1 <= r["port"] <= 65535: raise KubeError(f"{where}.port non valida")
        if "node_port" in r and not 30000 <= r["node_port"] <= 32767: raise KubeError(f"{where}.node_port: 30000..32767")
        if "run_as_user" in r and r["run_as_user"] < 1000: raise KubeError(f"{where}.run_as_user: >= 1000 (mai root)")
        if "env" in w:
            if not isinstance(w["env"], dict) or len(w["env"]) > 100: raise KubeError(f"{where}.env: oggetto NOME: valore (max 100)")
            for k, v in w["env"].items():
                if not ENVKEY.match(k) or not isinstance(v, (str, int, float, bool)) or len(str(v)) > 2048: raise KubeError(f"{where}.env.{k} non valida")
            r["env"] = {k: str(v) for k, v in w["env"].items()}
        if "probe_path" in w:
            if not re.fullmatch(r"/[A-Za-z0-9._~/%-]{0,200}", str(w["probe_path"])): raise KubeError(f"{where}.probe_path non valido")
            r["probe_path"] = w["probe_path"]
        if "service" in w:
            if w["service"] not in ("none", "ClusterIP", "NodePort", "LoadBalancer"): raise KubeError(f"{where}.service: none|ClusterIP|NodePort|LoadBalancer")
            r["service"] = w["service"]
        for k in ("cpu_request", "cpu_limit", "memory_request", "memory_limit"):
            if k in w:
                if not re.fullmatch(r"\d+(\.\d+)?(m|Ki|Mi|Gi)?", str(w[k])): raise KubeError(f"{where}.{k}: quantità Kubernetes (es. 100m, 128Mi)")
                r[k] = str(w[k])
        if "args" in w:
            if not isinstance(w["args"], list) or not all(isinstance(a, str) and len(a) < 500 for a in w["args"]): raise KubeError(f"{where}.args: lista di stringhe")
            r["args"] = w["args"]
        if r.get("service", "none") != "none" and "port" not in r: raise KubeError(f"{where}: per esporre un servizio serve 'port'")
        return r
    if "defaults" in spec: out["defaults"] = one(spec["defaults"], "defaults")
    if "workloads" in spec:
        if not isinstance(spec["workloads"], dict): raise KubeError("workloads: oggetto nome → impostazioni")
        out["workloads"] = {}
        for n, w in spec["workloads"].items():
            if not DNS1123.match(n): raise KubeError(f"workloads.{n}: nome non valido (minuscole, cifre, '-')")
            out["workloads"][n] = one(w, f"workloads.{n}")
    return out

def settings_for(spec, name):
    spec = spec or {}; s = {"replicas": 2, "service": "none", "run_as_user": 10001, "cpu_request": "50m", "cpu_limit": "500m", "memory_request": "64Mi", "memory_limit": "256Mi"}
    s.update((spec.get("defaults") or {})); s.update((spec.get("workloads") or {}).get(name, {})); return s

# ------------------------------------------------------------------ rendering
def render(manifest, registry=None, pull_secret=False):
    """Desired-state manifest → Kubernetes objects. Pure function: same signed manifest, same objects, on every target."""
    env = manifest["environment"]; ns = env["namespace"]; spec = manifest.get("workload") or {}
    registry = (spec.get("registry") or registry or "").strip("/")
    timeout = int(manifest.get("rollout_timeout_s") or 600)
    objs = []
    for it in manifest["items"]:
        name = wname(it); s = settings_for(spec, name)
        repo = it.get("repository") or name
        image = f"{registry}/{repo}@{it['digest']}" if registry else f"{repo}@{it['digest']}"
        labels = {"app.kubernetes.io/name": name, MANAGED: "aegis", "aegis.io/environment": env["id"]}
        c = {"name": name, "image": image, "imagePullPolicy": "IfNotPresent",
             "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
             "resources": {"requests": {"cpu": s["cpu_request"], "memory": s["memory_request"]}, "limits": {"cpu": s["cpu_limit"], "memory": s["memory_limit"]}},
             "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}]}
        if s.get("args"): c["args"] = s["args"]
        if s.get("env"): c["env"] = [{"name": k, "value": v} for k, v in sorted(s["env"].items())]
        if s.get("port"):
            c["ports"] = [{"name": "http", "containerPort": s["port"]}]
            if s.get("probe_path"):
                probe = {"httpGet": {"path": s["probe_path"], "port": "http"}, "periodSeconds": 5, "timeoutSeconds": 2}
                c["readinessProbe"] = {**probe, "failureThreshold": 3}; c["livenessProbe"] = {**probe, "initialDelaySeconds": 15, "failureThreshold": 5}
        pod = {"automountServiceAccountToken": False, "enableServiceLinks": False,
               "securityContext": {"runAsNonRoot": True, "runAsUser": s["run_as_user"], "seccompProfile": {"type": "RuntimeDefault"}},
               "containers": [c], "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}]}
        if pull_secret: pod["imagePullSecrets"] = [{"name": PULL_SECRET}]
        objs.append({"apiVersion": "apps/v1", "kind": "Deployment",
                     "metadata": {"name": name, "namespace": ns, "labels": labels, "annotations": {"aegis.io/desired-replicas": str(s["replicas"]), "aegis.io/revision": str(manifest["revision"]), "aegis.io/release": manifest["release"]["version"], "aegis.io/promotion": manifest["promotion_id"]}},
                     "spec": {"replicas": s["replicas"], "revisionHistoryLimit": 3, "progressDeadlineSeconds": max(30, timeout), "selector": {"matchLabels": {"app.kubernetes.io/name": name, "aegis.io/environment": env["id"]}},
                              "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1}},
                              "template": {"metadata": {"labels": labels}, "spec": pod}}})
        if s["service"] != "none":
            sp = {"type": s["service"], "selector": {"app.kubernetes.io/name": name, "aegis.io/environment": env["id"]}, "ports": [{"name": "http", "port": s["port"], "targetPort": "http", **({"nodePort": s["node_port"]} if s.get("node_port") and s["service"] != "ClusterIP" else {})}]}
            objs.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": ns, "labels": labels}, "spec": sp})
    return objs

def pull_secret_obj(ns, reg: dict, env_id):
    auth = base64.b64encode(f"{reg['username']}:{reg['password']}".encode()).decode()
    cfg = {"auths": {reg["server"]: {"username": reg["username"], "password": reg["password"], "auth": auth}}}
    return {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/dockerconfigjson", "metadata": {"name": PULL_SECRET, "namespace": ns, "labels": {MANAGED: "aegis", "aegis.io/environment": env_id}},
            "data": {".dockerconfigjson": base64.b64encode(json.dumps(cfg).encode()).decode()}}

# ------------------------------------------------------------------ kubectl
class Kube:
    """kubectl wrapper. Credential source: bytes (vault → memfd, nothing on disk) or a path (agent with its own kubeconfig / in-cluster)."""
    def __init__(self, kubeconfig: bytes | None = None, kubeconfig_path: str | None = None, timeout=20, binary="kubectl"):
        self.kc, self.path, self.timeout, self.bin = kubeconfig, kubeconfig_path, timeout, binary
    def run(self, args, stdin=None, ok=(0,), timeout=None):
        base = [self.bin, f"--request-timeout={self.timeout}s"]
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "TZ", "KUBECONFIG", "KUBERNETES_SERVICE_HOST", "KUBERNETES_SERVICE_PORT")}
        try:
            if self.kc is not None:
                env.pop("KUBECONFIG", None)
                with vault.memfile(self.kc) as (p, fds):
                    r = subprocess.run([*base, "--kubeconfig", p, *args], input=stdin, capture_output=True, text=True, env=env, pass_fds=fds, timeout=timeout or self.timeout * 4)
            else:
                if self.path: env["KUBECONFIG"] = self.path
                r = subprocess.run([*base, *args], input=stdin, capture_output=True, text=True, env=env, timeout=timeout or self.timeout * 4)
        except FileNotFoundError: raise KubeError("kubectl non installato")
        except subprocess.TimeoutExpired: raise KubeError("kubectl: timeout")
        if r.returncode not in ok: raise KubeError(_clean(r.stderr or r.stdout))
        return r
    def json(self, args):
        return json.loads(self.run([*args, "-o", "json"]).stdout or "{}")

def _clean(t):
    t = re.sub(r"(?i)(token|bearer|password)\S*[\s:=]+\S+", r"\1 ***", (t or "").strip()); return t[:600] or "errore sconosciuto"

class KubeTarget:
    """apply / observe / drift for one environment. `manifest` is the signed, already-verified desired state."""
    def __init__(self, kube: Kube, registry=None, registry_cred: dict | None = None):
        self.k, self.registry, self.cred = kube, registry, registry_cred; self.replaced = []
    def objects(self, manifest): return render(manifest, self.registry, bool(self.cred))
    def ensure_namespace(self, ns):
        r = self.k.run(["get", "namespace", ns], ok=(0, 1))
        if r.returncode == 0 or "forbidden" in r.stderr.lower(): return      # a namespace-scoped account may not be allowed to read namespaces: apply will report any real problem
        self.k.run(["create", "namespace", ns])
    def apply(self, manifest):
        ns = manifest["environment"]["namespace"]; self.ensure_namespace(ns)
        objs = self.objects(manifest)
        if self.cred: objs = [pull_secret_obj(ns, self.cred, manifest["environment"]["id"]), *objs]
        payload = json.dumps({"apiVersion": "v1", "kind": "List", "items": objs}); self.replaced = []
        try: self.k.run(["apply", "--field-manager=aegis", "-f", "-"], stdin=payload)
        except KubeError as e:
            if "immutable" not in str(e).lower(): raise
            # a Deployment of the same name left by a previous incarnation (environment recreated, reinstall) has a selector that cannot change: replace OUR OWN objects only, never foreign ones
            for o in objs:
                if o["kind"] != "Deployment": continue
                live = self.k.json(["get", "deployment", "-n", ns, "-l", f"app.kubernetes.io/name={o['metadata']['name']},{MANAGED}=aegis"]).get("items", [])
                for d in live:
                    if d["spec"]["selector"] != o["spec"]["selector"]: self.k.run(["delete", "deployment", d["metadata"]["name"], "-n", ns, "--wait=true"]); self.replaced.append(d["metadata"]["name"])
            if not self.replaced: raise
            self.k.run(["apply", "--field-manager=aegis", "-f", "-"], stdin=payload)
        self.prune(manifest, objs)
    def prune(self, manifest, objs=None):
        """Remove ONLY objects labelled as managed by Aegis for this environment that the new release no longer contains. Foreign objects are never touched."""
        ns = manifest["environment"]["namespace"]; eid = manifest["environment"]["id"]
        keep = {(o["kind"], o["metadata"]["name"]) for o in (objs or self.objects(manifest))}
        for kind in ("deployment", "service"):
            for o in self.k.json(["get", kind, "-n", ns, "-l", f"{MANAGED}=aegis,aegis.io/environment={eid}"]).get("items", []):
                if (o["kind"], o["metadata"]["name"]) not in keep: self.k.run(["delete", kind, o["metadata"]["name"], "-n", ns, "--wait=false"])
    def observe(self, manifest_or_ns, env_id=None):
        if isinstance(manifest_or_ns, dict): ns, env_id = manifest_or_ns["environment"]["namespace"], manifest_or_ns["environment"]["id"]
        else: ns = manifest_or_ns
        sel = f"{MANAGED}=aegis" + (f",aegis.io/environment={env_id}" if env_id else "")
        pods = self.k.json(["get", "pods", "-n", ns, "-l", sel]).get("items", []); problems = {}
        for p in pods:
            app = p["metadata"]["labels"].get("app.kubernetes.io/name")
            for cs in p.get("status", {}).get("containerStatuses", []) + p.get("status", {}).get("initContainerStatuses", []):
                st = cs.get("state", {}).get("waiting") or {}
                if st.get("reason") in BAD_WAITING: problems.setdefault(app, set()).add(f"{p['metadata']['name']}: {st['reason']}" + (f" — {st['message'][:120]}" if st.get("message") else ""))
        ws = []
        for d in self.k.json(["get", "deployment", "-n", ns, "-l", sel]).get("items", []):
            st, sp, md = d.get("status", {}), d["spec"], d["metadata"]; n = md["name"]
            want = int(md.get("annotations", {}).get("aegis.io/desired-replicas", sp["replicas"]))
            conds = {c["type"]: c for c in st.get("conditions", [])}
            exceeded = conds.get("Progressing", {}).get("reason") == "ProgressDeadlineExceeded"
            replicas, avail, upd = sp["replicas"], st.get("availableReplicas", 0), st.get("updatedReplicas", 0)
            failed = bool(problems.get(n)) or exceeded
            rolling = (upd < replicas or st.get("replicas", 0) > replicas or avail < replicas) and not failed
            ws.append({"name": n, "kind": "Deployment", "generation": md["generation"], "observed_generation": st.get("observedGeneration", 0), "replicas": replicas, "desired_replicas": want, "available": avail,
                       "updated": upd, "progressing": rolling, "failed": failed, "problems": sorted(problems.get(n, [])) + (["ProgressDeadlineExceeded"] if exceeded else []),
                       "containers": [{"name": c["name"], "digest": c["image"].split("@")[-1], "image": c["image"]} for c in sp["template"]["spec"]["containers"]]})
        return ws
    def services(self, manifest_or_ns, env_id=None):
        """Services managed by Aegis with the address the cluster gave them (MetalLB / cloud load balancer: status.loadBalancer.ingress)."""
        if isinstance(manifest_or_ns, dict): ns, env_id = manifest_or_ns["environment"]["namespace"], manifest_or_ns["environment"]["id"]
        else: ns = manifest_or_ns
        out = []
        for s in self.k.json(["get", "service", "-n", ns, "-l", f"{MANAGED}=aegis" + (f",aegis.io/environment={env_id}" if env_id else "")]).get("items", []):
            ing = (s.get("status", {}).get("loadBalancer") or {}).get("ingress") or []
            out.append({"name": s["metadata"]["name"], "type": s["spec"].get("type", "ClusterIP"), "cluster_ip": s["spec"].get("clusterIP"),
                        "ports": [{"port": p.get("port"), "node_port": p.get("nodePort"), "protocol": p.get("protocol", "TCP")} for p in s["spec"].get("ports", [])],
                        "external": [i.get("ip") or i.get("hostname") for i in ing if i.get("ip") or i.get("hostname")]})
        return out
    def drift(self, manifest):
        """Server-side diff of everything Aegis manages (spec, labels, replicas, image, probes…). Secrets are excluded."""
        objs = self.objects(manifest)
        r = self.k.run(["diff", "--field-manager=aegis", "-f", "-"], stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": objs}), ok=(0, 1))
        out = []
        if r.returncode == 1:
            changed = sorted({m.group(1) for m in re.finditer(r"^diff -u -N \S*/(?:apps\.v1\.Deployment|v1\.Service)\.[^.]+\.(\S+) ", r.stdout, re.M)}) or ["?"]
            out = [{"workload": n, "kind": "spec", "observed": "modificato nel cluster rispetto al desiderato"} for n in changed]
        # objects that Aegis would own but were removed by hand
        have = {(o["kind"], o["metadata"]["name"]) for kind in ("deployment", "service") for o in self.k.json(["get", kind, "-n", manifest["environment"]["namespace"], "-l", f"{MANAGED}=aegis,aegis.io/environment={manifest['environment']['id']}"]).get("items", [])}
        for o in objs:
            if (o["kind"], o["metadata"]["name"]) not in have: out.append({"workload": o["metadata"]["name"], "kind": "missing", "observed": f"{o['kind']} assente"})
        return out
    def check(self, ns):
        """Connectivity + least-privilege report (never mutates anything)."""
        res = {"reachable": False}
        v = self.k.run(["version", "-o", "json"], ok=(0, 1))
        if v.returncode: res["error"] = _clean(v.stderr); return res
        try: res["server_version"] = json.loads(v.stdout).get("serverVersion", {}).get("gitVersion")
        except Exception: pass
        res["reachable"] = True; perms = {}
        for verb, res_ in (("create", "deployments.apps"), ("patch", "deployments.apps"), ("delete", "deployments.apps"), ("get", "pods"), ("create", "services"), ("create", "secrets")):
            r = self.k.run(["auth", "can-i", verb, res_, "-n", ns], ok=(0, 1)); perms[f"{verb} {res_}"] = r.stdout.strip() == "yes"
        res["permissions"] = perms
        res["namespace_exists"] = self.k.run(["get", "namespace", ns], ok=(0, 1)).returncode == 0
        res["cluster_admin_like"] = self.k.run(["auth", "can-i", "*", "*", "--all-namespaces"], ok=(0, 1)).stdout.strip() == "yes"
        return res

def deployer_manifests(ns):
    """Least-privilege identity for Aegis inside ONE namespace (same objects as client/kube-deployer-kubeconfig.sh)."""
    rule = lambda g, r, v, names=None: {"apiGroups": g, "resources": r, "verbs": v, **({"resourceNames": names} if names else {})}
    meta = lambda n, namespaced=True: {"name": n, **({"namespace": ns} if namespaced else {})}
    return [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns, "labels": {"app.kubernetes.io/managed-by": "aegis-bootstrap"}}},
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta("aegis-deployer")},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": meta("aegis-deployer"), "rules": [
            rule(["apps"], ["deployments"], ["get", "list", "watch", "create", "update", "patch", "delete"]), rule([""], ["services"], ["get", "list", "watch", "create", "update", "patch", "delete"]),
            rule([""], ["pods"], ["get", "list", "watch", "create", "delete"]), rule([""], ["events"], ["get", "list"]), rule([""], ["secrets"], ["create"]), rule([""], ["secrets"], ["get", "update", "patch", "delete"], ["aegis-registry"])]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": meta("aegis-deployer"), "subjects": [{"kind": "ServiceAccount", "name": "aegis-deployer", "namespace": ns}], "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "aegis-deployer"}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": meta(f"aegis-deployer-{ns}", False), "rules": [rule([""], ["namespaces"], ["get"], [ns])]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": meta(f"aegis-deployer-{ns}", False), "subjects": [{"kind": "ServiceAccount", "name": "aegis-deployer", "namespace": ns}], "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": f"aegis-deployer-{ns}"}},
        {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token", "metadata": {**meta("aegis-deployer-token"), "annotations": {"kubernetes.io/service-account.name": "aegis-deployer"}}}]

def node_setup_daemonset(image, host, ca_pem, body, runtime="auto"):
    """Temporary privileged DaemonSet that applies the node-side registry trust configuration on EVERY node, then reports ready. Created and deleted by Aegis with a one-time administrative credential."""
    cmd = 'nsenter -t 1 -m -u -i -n -- sh -c "$SETUP_SCRIPT" && touch /tmp/ok; sleep 900'
    lab = {"app": "aegis-node-registry-setup"}
    return {"apiVersion": "apps/v1", "kind": "DaemonSet", "metadata": {"name": "aegis-node-registry-setup", "namespace": "kube-system", "labels": lab},
            "spec": {"selector": {"matchLabels": lab}, "template": {"metadata": {"labels": lab}, "spec": {"hostPID": True, "tolerations": [{"operator": "Exists"}], "terminationGracePeriodSeconds": 0,
                     "containers": [{"name": "setup", "image": image, "command": ["/bin/sh", "-c", cmd], "securityContext": {"privileged": True},
                                     "env": [{"name": "HOST", "value": host}, {"name": "CA_PEM", "value": ca_pem}, {"name": "RUNTIME", "value": runtime}, {"name": "SETUP_SCRIPT", "value": body}],
                                     "readinessProbe": {"exec": {"command": ["test", "-f", "/tmp/ok"]}, "periodSeconds": 2}}]}}}}

PULL_ERR = {"ErrImagePull", "ImagePullBackOff", "InvalidImageName", "ErrImageNeverPull"}

def is_tls_problem(error: str) -> bool:
    e = (error or "").lower()
    return any(x in e for x in ("x509", "tls:", "certificate", "unknown authority"))

def diagnose_pull(error: str) -> dict:
    """Turn a container-runtime pull error into a cause and a concrete fix."""
    e = (error or "").lower()
    if "doesn't contain any ip sans" in e or "valid for" in e or "not valid for" in e or "x509: certificate is valid" in e:
        return {"cause": "il certificato del registry non include questo indirizzo (SAN diverso da quello usato dai nodi)", "fix": "usa per il registry un indirizzo presente nel certificato (AEGIS_TLS_NAMES) oppure rigenera il certificato con l'indirizzo dei nodi"}
    if "expired" in e or "not yet valid" in e:
        return {"cause": "certificato scaduto o orologio dei nodi sfasato", "fix": "sincronizza l'ora dei nodi (NTP) o rinnova il certificato"}
    if "http: server gave http response" in e or "first record does not look like a tls" in e or "http response to https" in e:
        return {"cause": "l'indirizzo/porta del registry non parla HTTPS (porta sbagliata?)", "fix": "indica nell'ambiente il registry con la porta HTTPS corretta (es. 192.0.2.10:443)"}
    if "x509" in e or "certificate" in e or "tls:" in e:
        return {"cause": "i nodi del cluster non si fidano della CA interna di Aegis", "fix": "premi «Configura i nodi» nella configurazione guidata (oppure usa «Script per i nodi» per containerd o k3s) e riesegui la verifica"}
    if "401" in e or "unauthorized" in e or "authentication required" in e or "denied" in e or "403" in e:
        return {"cause": "il registry rifiuta le credenziali di pull", "fix": "ricarica le credenziali del registry (utente e token con permesso registry:pull)"}
    if "no such host" in e or "dial tcp" in e or "i/o timeout" in e or "connection refused" in e or "timeout" in e:
        return {"cause": "i nodi non raggiungono l'indirizzo del registry", "fix": "verifica DNS, firewall e che l'indirizzo del registry sia raggiungibile dai nodi"}
    if "not found" in e or "manifest unknown" in e:
        return {"cause": "l'immagine di prova non esiste nel registry", "fix": "pubblica una release e riprova"}
    if "containercreating" in e or "podinitializing" in e or "il pod non è partito" in e:
        if "non assegnato a un nodo" in e or "unschedulable" in e: return {"cause": "il pod di prova non viene assegnato a nessun nodo", "fix": "controlla risorse, taint e regole di sicurezza del namespace (leggi il dettaglio)"}
        return {"cause": "il pod di prova è ancora in avvio: download lento, rete dei pod (CNI) o nodo sotto carico", "fix": "attendi un minuto e ripremi la verifica; se si ripete leggi il dettaglio (eventi del pod)"}
    return {"cause": "errore di download non classificato", "fix": "leggi il messaggio del runtime qui sotto"}

def _pod_state(self, ns, sel):
    """What the pod is actually doing (phase, scheduling problem, container state, recent events) when the probe does not finish."""
    out = []
    try:
        for p in self.k.json(["get", "pods", "-n", ns, "-l", sel]).get("items", []):
            st = p.get("status", {}); out.append(f"fase {st.get('phase', '?')}" + (f" su {p['spec']['nodeName']}" if p.get("spec", {}).get("nodeName") else " (non assegnato a un nodo)"))
            for c in st.get("conditions", []):
                if c.get("status") == "False" and c.get("message"): out.append(f"{c['type']}: {c['message'][:200]}")
            for cs in st.get("containerStatuses", []):
                w = cs.get("state", {}).get("waiting") or {}
                if w: out.append(f"contenitore in attesa: {w.get('reason', '?')}" + (f" — {w['message'][:200]}" if w.get("message") else ""))
        ev = self.k.run(["get", "events", "-n", ns, "--field-selector", "involvedObject.name=aegis-registry-check", "-o", "json"], ok=(0, 1))
        if ev.returncode == 0:
            for e in json.loads(ev.stdout or "{}").get("items", [])[-4:]: out.append(f"evento {e.get('reason', '?')}: {(e.get('message') or '')[:220]}")
        else: out.append("(eventi non leggibili: l'account non ha il permesso; ricrea l'accesso limitato per averli)")
    except (KubeError, ValueError, KeyError): pass
    return " | ".join(out) or "stato del pod non disponibile"

def _registry_check(self, ns, image, cred, wait_s=None):
    wait_s = wait_s or int(os.environ.get("AEGIS_PULL_CHECK_WAIT_S", "120"))
    """Starts a throw-away, hardened pod from `image` and reports whether the node could pull it. The pod is always removed."""
    name, sel = "aegis-registry-check", "aegis.io/purpose=registry-check"
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": {"aegis.io/purpose": "registry-check"}},
           "spec": {"restartPolicy": "Never", "activeDeadlineSeconds": 120, "automountServiceAccountToken": False, "enableServiceLinks": False,
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{"name": "check", "image": image, "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                                    "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"cpu": "100m", "memory": "64Mi"}}}],
                    **({"imagePullSecrets": [{"name": PULL_SECRET}]} if cred else {})}}
    self.ensure_namespace(ns)
    items = ([pull_secret_obj(ns, cred, "check")] if cred else []) + [pod]
    self.k.run(["delete", "pod", name, "-n", ns, "--ignore-not-found", "--wait=true"], ok=(0, 1))
    try:
        self.k.run(["apply", "-f", "-"], stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
        t0 = time.time()
        while time.time() - t0 < wait_s:
            for p in self.k.json(["get", "pods", "-n", ns, "-l", sel]).get("items", []):
                cs = (p.get("status", {}).get("containerStatuses") or [{}])[0]; st = cs.get("state", {}); w = st.get("waiting") or {}
                if w.get("reason") in PULL_ERR: return {"pulled": False, "reason": w["reason"], "error": (w.get("message") or w["reason"])[:900]}
                if "running" in st or "terminated" in st or w.get("reason") in ("CrashLoopBackOff", "RunContainerError", "CreateContainerConfigError", "CreateContainerError"): return {"pulled": True}
            time.sleep(3)
        return {"pulled": False, "reason": "Timeout", "error": f"il pod non è partito entro {wait_s} s. {_pod_state(self, ns, sel)}"}
    finally:
        try: self.k.run(["delete", "pod", name, "-n", ns, "--ignore-not-found", "--wait=false"], ok=(0, 1))
        except KubeError: pass
KubeTarget.registry_check = _registry_check

class KubectlDriver(KubeTarget):
    """Driver of the external agent (own kubeconfig, or in-cluster service account)."""
    def __init__(self, kubeconfig=None, registry=None): super().__init__(Kube(kubeconfig_path=kubeconfig), registry)
