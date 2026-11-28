#!/usr/bin/env python3
"""Client of the MBP ML service. Runs inside the UE network namespace, so every request crosses the 5G user plane.

Modes
  normal     one request every ~1.5 s; features follow the live KPM throughput (what a legitimate xApp/rApp would send)
  extraction W9 AI-4 model extraction: ~15 req/s of systematic and boundary-seeking queries over the whole input space
  dos        W9 AI-7 denial of ML service: many parallel connections sending as fast as possible
  evasion    W9 AI-3 evasion: normal rate, but reports low load while the real radio load (KPM) is high, so the
             steering model keeps answering "keep" (run together with heavy uplink traffic)
"""
import argparse, http.client, json, os, random, sys, threading, time
from urllib.parse import urlparse
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import read_jsonl


def latest_kpm(path, cache={"t": 0, "v": None}):
    if not path or time.time() - cache["t"] < 2: return cache["v"]
    cache["t"] = time.time()
    try:
        with open(path, "rb") as f:
            f.seek(0, 2); f.seek(max(0, f.tell() - 4000)); tail = f.read().decode(errors="ignore").splitlines()
        m = json.loads(tail[-1])["metrics"]
        cache["v"] = (float(m.get("DRB.UEThpDl") or 0) / 1000, float(m.get("DRB.UEThpUl") or 0) / 1000)   # kbit/s -> Mbit/s
    except Exception: pass
    return cache["v"]


def honest(kpm, r):
    dl, ul = kpm or (r.uniform(1, 5), r.uniform(1, 3))
    prb = min(1.0, 0.02 + (dl + ul) / 40 + r.gauss(0, 0.02))
    return {"thp_dl": round(dl + r.gauss(0, 0.2), 3), "thp_ul": round(ul + r.gauss(0, 0.1), 3),
            "prb": round(max(0, prb), 3), "cqi": r.randint(11, 15)}


class Client:
    def __init__(self, url):
        u = urlparse(url); self.host, self.port = u.hostname, u.port or 80; self.c = None

    def post(self, path, obj):
        for _ in range(2):
            try:
                if self.c is None: self.c = http.client.HTTPConnection(self.host, self.port, timeout=5)
                body = json.dumps(obj); self.c.request("POST", path, body, {"Content-Type": "application/json"})
                r = self.c.getresponse(); data = r.read(); return r.status, json.loads(data or b"{}")
            except Exception:
                self.c = None
        return None, None


def run(a):
    r = random.Random(a.seed); end = time.time() + a.duration if a.duration else float("inf")
    cell = "gnb-001:cell-1"
    if a.mode == "dos":
        def worker(i):
            c = Client(a.url); rr = random.Random(i)
            while time.time() < end:
                c.post("/predict", {"cell": cell, "features": {"thp_dl": rr.uniform(0, 60), "thp_ul": rr.uniform(0, 30),
                                                                 "prb": rr.random(), "cqi": rr.randint(1, 15)}, "pad": "x" * 2048})
        ts = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(a.threads)]
        [t.start() for t in ts]; [t.join() for t in ts]; return
    c = Client(a.url); grid = []
    while time.time() < end:
        if a.mode == "normal":
            c.post("/predict", {"cell": cell, "features": honest(latest_kpm(a.kpm), r)}); time.sleep(r.uniform(1.0, 2.0))
        elif a.mode == "evasion":
            f = honest(latest_kpm(a.kpm), r)
            f.update(thp_dl=round(f["thp_dl"] * 0.1, 3), thp_ul=round(f["thp_ul"] * 0.1, 3), prb=0.05, cqi=15)
            c.post("/predict", {"cell": cell, "features": f}); time.sleep(r.uniform(1.0, 2.0))
        elif a.mode == "extraction":
            if not grid:                                   # sweep one feature at a time, then binary-search the boundary
                base = {"thp_dl": r.uniform(0, 60), "thp_ul": r.uniform(0, 30), "prb": r.random(), "cqi": r.randint(1, 15)}
                k = r.choice(["thp_dl", "thp_ul", "prb", "cqi"]); hi = {"thp_dl": 60, "thp_ul": 30, "prb": 1, "cqi": 15}[k]
                grid = [{**base, k: hi * i / 12} for i in range(13)]
                lo_v, hi_v = 0.0, float(hi)
                for _ in range(6):
                    mid = (lo_v + hi_v) / 2; s, resp = c.post("/predict", {"cell": cell, "features": {**base, k: mid}})
                    if resp and resp.get("action") == "steer": hi_v = mid
                    else: lo_v = mid
                    time.sleep(1 / a.rate)
            c.post("/predict", {"cell": cell, "features": grid.pop()}); time.sleep(1 / a.rate)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True); ap.add_argument("--mode", default="normal",
                                                             choices=["normal", "extraction", "dos", "evasion"])
    ap.add_argument("--kpm", help="run kpm.jsonl (live KPM used for honest features)")
    ap.add_argument("--duration", type=float, default=0, help="seconds; 0 = forever")
    ap.add_argument("--rate", type=float, default=15); ap.add_argument("--threads", type=int, default=48)
    ap.add_argument("--seed", type=int, default=None)
    run(ap.parse_args())
