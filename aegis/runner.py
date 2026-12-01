"""Ephemeral build runner: leases ONE job, runs it in a fresh workspace with a clean env, reports and exits (--once) or loops with a fresh workspace per job."""
import argparse, glob, json, os, pathlib, resource, shutil, signal, subprocess, sys, tempfile, threading, time, uuid
import httpx

def can_unshare():
    try: return subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=5).returncode == 0
    except Exception: return False

class Runner:
    def __init__(self, server, token, pool="untrusted", runner_id=None, work_root=None, client=None):
        self.server, self.pool, self.rid = server.rstrip("/"), pool, runner_id or f"runner-{uuid.uuid4().hex[:8]}"
        self.http = client or httpx.Client(base_url=self.server, headers={"Authorization": f"Bearer {token}"}, timeout=60)
        self.work_root = pathlib.Path(work_root or tempfile.gettempdir()) / "aegis-runner"; self.work_root.mkdir(parents=True, exist_ok=True)
        self.netns = can_unshare()

    def lease(self):
        r = self.http.post("/v1/runner/lease", json={"pool": self.pool, "runner_id": self.rid, "image": "host"})
        r.raise_for_status(); return r.json()["job"]

    def run_job(self, job):
        ws = pathlib.Path(tempfile.mkdtemp(prefix="job-", dir=self.work_root)); src = ws / "src"; log = []; spec = job["spec"]
        stop = threading.Event()
        def hb():
            while not stop.wait(max(job["lease_seconds"] / 3, 1)):
                try: self.http.post(f"/v1/runner/attempts/{job['attempt_id']}/heartbeat", json={"lease_token": job["lease_token"]})
                except Exception: pass
        threading.Thread(target=hb, daemon=True).start()
        code, timed_out, junit, cov, covfmt = 1, False, None, None, None
        try:
            from urllib.parse import urlparse
            u = urlparse(job["repo_url"]); url = f"{u.scheme}://job:{job['job_token']}@{u.netloc}{u.path}"
            genv = {"PATH": os.environ["PATH"], "HOME": str(ws), "GIT_TERMINAL_PROMPT": "0"}
            r = subprocess.run(["git", "clone", "-q", "--no-checkout", url, str(src)], capture_output=True, text=True, env=genv)
            if r.returncode == 0: r = subprocess.run(["git", "-C", str(src), "fetch", "-q", "origin", job["commit"]], capture_output=True, text=True, env=genv)
            if r.returncode == 0: r = subprocess.run(["git", "-C", str(src), "-c", "advice.detachedHead=false", "checkout", "-q", job["commit"]], capture_output=True, text=True, env=genv)
            if r.returncode: log.append("clone/checkout fallito: " + r.stderr.replace(job["job_token"], "***")); raise RuntimeError("checkout")
            env = {"PATH": f"{pathlib.Path(sys.executable).parent}:/usr/local/bin:/usr/bin:/bin", "HOME": str(ws), "CI": "1", "AEGIS_SERVER": self.server, "AEGIS_TOKEN": job["job_token"], "AEGIS_RUN_ID": job["run_id"],
                   "AEGIS_COMMIT": job["commit"], "AEGIS_JOB": job["name"], "AEGIS_PROJECT_ID": job["project_id"], "LANG": "C.UTF-8", **{k: str(v) for k, v in (spec.get("env") or {}).items()}}
            if spec.get("cache"):
                cd_ = self.work_root / "cache" / job["cache_prefix"] / spec["cache"]; cd_.mkdir(parents=True, exist_ok=True); env["AEGIS_CACHE"] = str(cd_)   # separate per trust level
            mem = int(spec["resources"].get("memory_mb", 512)) * 1024 * 1024; tmo = spec["timeout"]
            def limits():
                os.setsid(); resource.setrlimit(resource.RLIMIT_CPU, (tmo, tmo)); resource.setrlimit(resource.RLIMIT_AS, (max(mem, 1 << 30), max(mem, 1 << 30))); resource.setrlimit(resource.RLIMIT_NPROC, (512, 512))
            script = "\n".join(spec["script"]) or "true"
            cmd = ["bash", "-ec", script]
            if spec.get("network", "none") == "none" and self.netns and "AEGIS_TOKEN_NEEDS_NET" not in env and not any("aegis " in s or "aegis-" in s or "-m aegis" in s for s in spec["script"]):
                cmd = ["unshare", "-rn", "bash", "-ec", script]      # no network unless the job talks to the platform
            p = subprocess.Popen(cmd, cwd=src, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, preexec_fn=limits)
            try: out, _ = p.communicate(timeout=tmo)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL); out, _ = p.communicate(); timed_out = True; out += "\n[TIMEOUT]"
            log.append(out); code = p.returncode
            for o in spec.get("outputs", []):
                if isinstance(o, dict) and o.get("type") in ("junit", "coverage"):
                    fs = glob.glob(str(src / o["path"]))
                    if fs:
                        if o["type"] == "junit": junit = open(fs[0]).read()
                        else: cov = open(fs[0]).read(); covfmt = o.get("format")
        except Exception as e: log.append(f"[runner] {e}")
        finally:
            stop.set()
        text = "\n".join(log).replace(job["job_token"], "***")
        try:
            r = self.http.post(f"/v1/runner/attempts/{job['attempt_id']}/complete", json={"lease_token": job["lease_token"], "exit_code": code, "log": text, "timed_out": timed_out, "junit": junit, "coverage": cov, "coverage_format": covfmt})
            res = r.status_code, r.json() if r.content else {}
        except Exception as e: res = 0, {"error": str(e)}
        shutil.rmtree(ws, ignore_errors=True)      # ephemeral: workspace destroyed
        return res

    def run_once(self):
        job = self.lease()
        return self.run_job(job) if job else None

def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--server", required=True); ap.add_argument("--token"); ap.add_argument("--token-file"); ap.add_argument("--pool", default="untrusted"); ap.add_argument("--once", action="store_true"); ap.add_argument("--poll", type=float, default=2)
    a = ap.parse_args(argv)
    def tok():
        while True:
            if a.token_file and os.path.exists(a.token_file) and open(a.token_file).read().strip(): return open(a.token_file).read().strip()
            if a.token: return a.token
            time.sleep(2)            # waiting for provisioning
    r = Runner(a.server, tok(), a.pool)
    while True:
        r.http.headers["Authorization"] = f"Bearer {tok()}"      # picks up rotated tokens
        try: res = r.run_once()
        except httpx.HTTPError as e: print("server non raggiungibile:", e, flush=True); time.sleep(a.poll); continue
        if a.once and res: return
        if not res: time.sleep(a.poll)
if __name__ == "__main__": main()
