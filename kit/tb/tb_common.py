"""Shared helpers for the MBP testbed tools (sensors, clients, detectors, pipeline connector)."""
import json, os, sys, time, datetime as dt

HERE = os.path.dirname(os.path.abspath(__file__))
TB = os.environ.get("TB", os.path.expanduser("~/mbp_tb"))
CODE = os.path.join(TB, "code")
PIPELINE_DIR = os.environ.get("MBP_PIPELINE_DIR", os.path.join(CODE, "mbp_cti_pipeline_v1"))
SITE = os.environ.get("SITE", "srsran-tb-1")

# Testbed asset keys used in CTI incidents (asset key -> what it is)
ASSETS = {
    "ric-1": "Near-RT RIC (oran-sc-ric, i-release) on the testbed host",
    "ml-svc-1": "MBP lab ML inference service (traffic-steering model) reached by UEs",
    "pqc-endpoint-1": "TLS endpoint offering ML-KEM hybrid key exchange",
    "core-upf-1": "Open5GS UPF / core network user plane",
    "quantum-backend-1": "Quantum ML job service (dataset replay)",
}
# technique -> asset key on the testbed
TECH_ASSET = {"rogue_xapp_e2": "ric-1", "model_extraction": "ml-svc-1", "ml_dos": "ml-svc-1", "evasion": "ml-svc-1",
              "model_abuse": "ml-svc-1", "pqc_abnormal": "pqc-endpoint-1", "bulk_capture": "core-upf-1"}


def now(): return time.time()
def iso(t=None): return dt.datetime.fromtimestamp(now() if t is None else t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"


def append_jsonl(path, rec):
    with open(path, "a") as f:
        f.write(json.dumps(rec, default=str) + "\n"); f.flush()


def read_jsonl(path):
    if not os.path.exists(path): return []
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try: out.append(json.loads(line))
                except json.JSONDecodeError: pass        # half-written last line while a writer is active
    return out


def follow(path, poll=0.5, from_start=True, stop=None):
    """Yield JSON records appended to a file (like tail -F). stop(): optional callable ending the loop."""
    while not os.path.exists(path):
        if stop and stop(): return
        time.sleep(poll)
    with open(path) as f:
        if not from_start: f.seek(0, 2)
        buf = ""
        while True:
            chunk = f.readline()
            if chunk:
                buf += chunk
                if buf.endswith("\n"):
                    line, buf = buf.strip(), ""
                    if line:
                        try: yield json.loads(line)
                        except json.JSONDecodeError: pass
                continue
            if stop and stop(): return
            time.sleep(poll)


def use_pipeline():
    """Put the W11 pipeline package on sys.path (cti_pipeline, quantum_* ...)."""
    if PIPELINE_DIR not in sys.path: sys.path.insert(0, PIPELINE_DIR)
    if HERE not in sys.path: sys.path.insert(0, HERE)
