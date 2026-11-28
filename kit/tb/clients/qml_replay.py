#!/usr/bin/env python3
"""Replays held-out jobs of the quantum attack dataset to the QML service, through the 5G user plane (run in the UE
namespace). Which class is replayed is read every second from a small control file written by the scenario runner
(clean, or one attack class). Only the 20 observable job-log fields are sent; the label and attack-parameter columns
never leave this process. The ground truth of every job goes to a separate truth log used only for evaluation.

The pool (held-out rows never used to train or calibrate the detector) is built by: detect/quantum_live.py prepare
"""
import argparse, json, os, random, sys, time
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso
from clients.ml_client import Client
from services.ml_service import JOB_FIELDS


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True); ap.add_argument("--pool", required=True)
    ap.add_argument("--mode-file", required=True); ap.add_argument("--truth", required=True)
    ap.add_argument("--rate", type=float, default=1.0, help="jobs per second"); ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--duration", type=float, default=0)
    a = ap.parse_args()
    pool = pd.read_csv(a.pool); by = {c: g.reset_index(drop=True) for c, g in pool.groupby("attack_type")}
    name = os.path.basename(a.pool); r = random.Random(a.seed); c = Client(a.url)
    end = time.time() + a.duration if a.duration else float("inf"); n = 0; mode, mode_t = "clean", 0
    print(f"replaying {name}: {len(pool)} held-out jobs, classes {sorted(by)}", flush=True)
    while time.time() < end:
        if time.time() - mode_t > 1:
            try: mode = open(a.mode_file).read().strip() or "clean"
            except OSError: mode = "clean"
            mode_t = time.time()
        g = by.get(mode, by["clean"]); row = g.iloc[r.randrange(len(g))]
        jid = f"q-{os.getpid()}-{n:07d}"; job = {k: (row[k].item() if hasattr(row[k], "item") else row[k]) for k in JOB_FIELDS}
        t = time.time(); status, _ = c.post("/qml/submit", {"job_id": jid, **job})
        append_jsonl(a.truth, {"t": t, "t_iso": iso(t), "job_id": jid, "label": row["attack_type"],
                               "source_row": int(row["source_row"]), "pool": name, "status": status})
        n += 1; time.sleep(max(0.0, 1 / a.rate - (time.time() - t)))


if __name__ == "__main__":
    main()
