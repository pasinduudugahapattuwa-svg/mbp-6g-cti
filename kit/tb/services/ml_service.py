#!/usr/bin/env python3
"""MBP lab ML / QML service: the AI asset the W13 attacks target and the quantum job service of W14.

  POST /predict     {"cell": "...", "features": {"thp_dl": Mbit/s, "thp_ul": Mbit/s, "prb": 0-1, "cqi": 1-15}}
                    -> congestion probability and steering decision (a small traffic-steering model, W7 AI asset)
  POST /qml/submit  one quantum job record (observable job-log fields only) -> appended to qjobs.jsonl
  GET  /health

Every request is logged to mlsvc.jsonl (client, endpoint, latency, input, output, status): this log is the ML-service
sensor. The service runs on the host and UEs reach it through the 5G user plane at 10.53.1.1:8088.
Capacity is limited on purpose (4 workers, 0.5 s queue wait, then HTTP 503) so a denial-of-ML-service is observable.
"""
import argparse, json, os, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso

FEATS = ["thp_dl", "thp_ul", "prb", "cqi"]
JOB_FIELDS = ["n_qubits", "circuit_depth", "n_gates_total", "n_single_qubit_gates", "n_two_qubit_gates", "gate_density",
              "circuit_type", "n_outcomes", "entropy", "normalized_entropy", "prob_std", "prob_max", "prob_min",
              "prob_range", "prob_cv", "purity_proxy", "most_common_count", "least_common_count", "outcome_ratio",
              "exec_time_sec"]


def train_model(seed=7):
    """Traffic-steering model: congestion from throughput, PRB use and CQI (synthetic training data, fixed seed)."""
    r = np.random.default_rng(seed); n = 8000
    X = np.c_[r.gamma(2, 6, n), r.gamma(2, 3, n), r.beta(2, 3, n), r.integers(1, 16, n)]
    z = 0.08 * X[:, 0] + 0.1 * X[:, 1] + 4 * X[:, 2] - 0.25 * X[:, 3] - 1.5 + r.normal(0, 0.7, n)
    return HistGradientBoostingClassifier(max_iter=60, random_state=seed).fit(X, (z > 0).astype(int))


class State:
    def __init__(self, out, workers=4, service_ms=5.0):
        self.out = out; self.model = train_model(); self.sem = threading.Semaphore(workers)
        self.service_s = service_ms / 1000; self.lock = threading.Lock()


def make_handler(S):
    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

        def do_GET(self):
            self._send(200, {"ok": True}) if self.path == "/health" else self._send(404, {"error": "not found"})

        def do_POST(self):
            t0 = time.time(); n = int(self.headers.get("Content-Length", 0) or 0)
            raw = self.rfile.read(n) if n else b"{}"
            rec = {"t": t0, "t_iso": iso(t0), "client": self.client_address[0], "path": self.path, "bytes": n}
            try: req = json.loads(raw or b"{}")
            except json.JSONDecodeError: req = None
            if req is None:
                code, resp = 400, {"error": "bad json"}
            elif not S.sem.acquire(timeout=0.5):
                code, resp = 503, {"error": "busy"}
            else:
                try: code, resp = self.handle_req(req, rec)
                finally: S.sem.release()
            rec.update(status=code, latency_ms=round(1000 * (time.time() - t0), 2))
            append_jsonl(os.path.join(S.out, "mlsvc.jsonl"), rec)
            self._send(code, resp)

        def handle_req(self, req, rec):
            if self.path == "/predict":
                f = req.get("features", {})
                try: x = np.array([[float(f[k]) for k in FEATS]])
                except (KeyError, TypeError, ValueError): return 400, {"error": f"features {FEATS} required"}
                time.sleep(S.service_s)                                  # inference cost
                p = float(S.model.predict_proba(x)[0, 1])
                rec.update(cell=req.get("cell"), x=[round(v, 4) for v in x[0]], p=round(p, 4), margin=round(abs(p - 0.5), 4))
                return 200, {"congestion": p, "action": "steer" if p >= 0.5 else "keep"}
            if self.path == "/qml/submit":
                bad = [k for k in req if k not in JOB_FIELDS + ["job_id", "submitted"]]
                if bad:                                                  # leakage guard on the service side too
                    rec.update(rejected=bad[:5]); return 400, {"error": "fields not allowed in a job log", "fields": bad}
                job = {k: req.get(k) for k in JOB_FIELDS}
                jid = req.get("job_id") or str(uuid.uuid4())
                with S.lock:
                    append_jsonl(os.path.join(S.out, "qjobs.jsonl"), {"t": rec["t"], "t_iso": rec["t_iso"], "job_id": jid,
                                                                       "client": rec["client"], **job})
                rec.update(job_id=jid); return 200, {"accepted": True, "job_id": jid}
            return 404, {"error": "not found"}
    return H


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0"); ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--out", required=True); ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    t0 = time.time(); S = State(a.out, a.workers); print(f"model trained in {time.time() - t0:.1f} s", flush=True)
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(S)); srv.daemon_threads = True
    print(f"MBP ML/QML service on {a.host}:{a.port}, logging to {a.out}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
