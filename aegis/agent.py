"""Environment agent: pulls the authorized desired state OUTBOUND, verifies signature + digest, applies, reports observation."""
import argparse, base64, json, os, pathlib, re, subprocess, sys, time
import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .kube import KubectlDriver, KubeTarget

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str)
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")

class SimDriver:
    """Simulated cluster (JSON file) — used for qualification and tests."""
    def __init__(self, path): self.p = pathlib.Path(path); self.load()
    def load(self): self.s = json.loads(self.p.read_text()) if self.p.exists() else {"workloads": {}, "fail_rollout": False}      # re-read on every cycle: the "cluster" can be changed by hand (drift demos)
    def save(self): self.p.write_text(json.dumps(self.s))
    def apply(self, ns, items, replicas=2):
        self.load()
        for it in items:
            name = (it.get("repository") or it["role"]).split("/")[-1]; w = self.s["workloads"].get(name)
            if w and w["containers"][0]["digest"] == it["digest"] and w["replicas"] == replicas: continue
            g = (w["generation"] + 1) if w else 1
            self.s["workloads"][name] = {"name": name, "kind": "Deployment", "generation": g, "observed_generation": g, "replicas": replicas, "desired_replicas": replicas,
                                         "managed": True, "available": 0 if self.s.get("fail_rollout") else replicas, "containers": [{"name": name, "digest": it["digest"]}]}
        keep = {(it.get("repository") or it["role"]).split("/")[-1] for it in items}
        for n in [n for n, w in self.s["workloads"].items() if w.get("managed") and n not in keep]: del self.s["workloads"][n]   # replaced release; foreign resources are never touched
        self.save()
    def observe(self, ns): self.load(); return [w for w in self.s["workloads"].values() if w.get("managed")]

class Agent:
    def __init__(self, client, driver, trusted_keys, env_name=None, version="1.0.0"):
        self.c, self.d, self.keys, self.env, self.version = client, driver, set(trusted_keys), env_name, version; self.last_applied = None
    def verify(self, desired):
        m, sig, pub = desired["manifest"], desired["signature"], desired["public_key"]
        if pub not in self.keys: return "chiave di firma non attendibile"
        try: Ed25519PublicKey.from_public_bytes(base64.b64decode(pub)).verify(base64.b64decode(sig), canon(m).encode())
        except Exception: return "firma del desiderato non valida"
        if self.env and m["environment"]["name"] != self.env: return "il desiderato è per un altro ambiente"
        for it in m["items"]:
            if not DIGEST.match(it["digest"]): return f"digest non valido: {it['digest']}"
        if m["revision"] != desired["revision"]: return "revisione incoerente"
        return None

    def step(self):
        r = self.c.get("/v1/agent/desired"); r.raise_for_status(); desired = r.json(); extra = []
        if desired["manifest"]:
            err = self.verify(desired)
            if err: extra.append({"kind": "desired_rejected", "reason": err})
            else:
                m = desired["manifest"]; ns = m["environment"]["namespace"]; mode = desired["drift_mode"]
                changed = self.last_applied != desired["revision"]
                kube = isinstance(self.d, KubeTarget)
                observed = self.d.observe(m if kube else ns); want = {it["digest"] for it in m["items"]}
                ddiff = self.d.drift(m) if kube and not changed else []; extra.extend(ddiff)
                drift = bool(ddiff) or {c["digest"] for w in observed for c in w["containers"]} != want or any(w["replicas"] != w.get("desired_replicas", w["replicas"]) for w in observed) or len(observed) != len(m["items"])
                if drift and mode == "auto" and not changed:        # report the deviation first so it is recorded, then correct
                    self.c.post("/v1/agent/observations", json={"observed_revision": self.last_applied, "workloads": observed, "diff": ddiff, "version": self.version}).raise_for_status()
                if changed or (drift and mode == "auto"):
                    (self.d.apply(m) if kube else self.d.apply(ns, m["items"])); self.last_applied = desired["revision"]; extra = [e for e in extra if e.get("kind") not in ("spec", "missing")]
        ns = (desired["manifest"] or {}).get("environment", {}).get("namespace", "")
        workloads = (self.d.observe(desired["manifest"] if isinstance(self.d, KubeTarget) else ns)) if desired["manifest"] else []
        rr = self.c.post("/v1/agent/observations", json={"observed_revision": self.last_applied if self.last_applied is not None else 0, "workloads": workloads, "diff": extra, "version": self.version})
        rr.raise_for_status(); return rr.json()

def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--server", required=True); ap.add_argument("--token", required=True); ap.add_argument("--trust-key", action="append", required=True)
    ap.add_argument("--driver", default="sim"); ap.add_argument("--state", default="/tmp/aegis-sim-cluster.json"); ap.add_argument("--interval", type=float, default=30); ap.add_argument("--once", action="store_true"); ap.add_argument("--kubeconfig"); ap.add_argument("--registry", help="host del registry per i riferimenti alle immagini")
    a = ap.parse_args(argv); c = httpx.Client(base_url=a.server, headers={"Authorization": f"Bearer {a.token}"}, timeout=30)
    ag = Agent(c, SimDriver(a.state) if a.driver == "sim" else KubectlDriver(a.kubeconfig, a.registry), a.trust_key)
    while True:
        try: print(json.dumps(ag.step()), flush=True)
        except Exception as e: print("errore:", e, file=sys.stderr, flush=True)
        if a.once: return
        time.sleep(a.interval)
if __name__ == "__main__": main()
