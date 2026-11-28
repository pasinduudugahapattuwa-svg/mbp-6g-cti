#!/usr/bin/env python3
"""SELF-TEST ONLY: writes sensor logs that look like testbed runs (same files and fields the real sensors write), so
the whole analysis chain (windows -> detectors -> pipeline -> evaluation -> dashboard) can be checked on any machine
before the testbed exists. The numbers are invented; never report them as results.

  python synth_runs.py --out /tmp/mbp_selftest --plan w13 --runs 3
  python synth_runs.py --out /tmp/mbp_selftest --plan w14 --runs 2 --pool ~/mbp_tb/models/quantum_pool_balanced.csv.gz
"""
import argparse, os, random, sys
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso
from scenarios.scenario_runner import PLANS, CATALOGUE


def active(gt, t):
    for g in gt:
        if g["t_start"] <= t < g["t_end"]: return g["scenario"]
    return None


def synth(run, plan, seed, pool=None, t0=1_795_000_000.0):
    r = random.Random(seed); npr = np.random.default_rng(seed); os.makedirs(run, exist_ok=True)
    for f in os.listdir(run): os.remove(os.path.join(run, f))
    base, names, dur, gap = PLANS[plan]; order = names[:]; r.shuffle(order); gt = []; t = t0 + base
    for n in order:
        sc = CATALOGUE[n]; gt.append({"scenario": n, "technique": sc.technique, "benign": sc.technique is None, "family": sc.family,
                                      "t_start": t, "t_end": t + dur, "start_iso": iso(t), "end_iso": iso(t + dur), "seed": seed}); t += dur + gap
    for g in gt: append_jsonl(f"{run}/ground_truth.jsonl", g)
    T = int(t - t0); P = lambda f, rec: append_jsonl(f"{run}/{f}", rec)
    by = {c: g for c, g in pool.groupby("attack_type")} if pool is not None else None
    ul_load = 2.0
    for s in range(T):
        ts = t0 + s; sc = active(gt, ts)
        ul = {"benign_flash_crowd": 30, "evasion": 30, "bulk_capture": 20}.get(sc, 2.0) * npr.uniform(0.85, 1.1)
        ul_load = 0.6 * ul_load + 0.4 * ul
        P("kpm.jsonl", {"t": ts, "t_iso": iso(ts), "e2_node": "gnbd_001_001_00019b_0",
                        "metrics": {"DRB.UEThpDl": float(npr.normal(150, 30)), "DRB.UEThpUl": float(ul_load * 1000)}})
        if s % 5 == 0:
            x = [{"script": "mbp_kpm_logger_xapp.py", "approved": True}]
            if sc == "rogue_xapp": x.append({"script": "mbp_rogue_rc_xapp.py", "approved": False})
            if sc == "e2_subscription_flood": x += [{"script": "kpm_mon_xapp.py", "approved": True}] * 8
            if sc == "benign_xapp_restart": x.append({"script": "kpm_mon_xapp.py", "approved": True})
            prev = getattr(synth, "_prev", 1); synth._prev = len(x)
            P("ric.jsonl", {"t": ts, "t_iso": iso(ts), "runner_up": True, "n_xapps": len(x), "n_unapproved": sum(not a["approved"] for a in x),
                            "n_monitoring": sum("kpm" in a["script"] for a in x), "n_control": sum("rc" in a["script"] for a in x),
                            "n_new": max(0, len(x) - prev), "xapps": x})
        # ML service log
        rate = {"model_extraction": 15, "ml_dos": 250}.get(sc, 0.65 + (0.4 if r.random() < 0.05 else 0))
        for _ in range(npr.poisson(rate)):
            tt = ts + r.random()
            if sc == "ml_dos":
                st = 503 if r.random() < 0.45 else 200; lat = r.uniform(80, 600) if st == 200 else 500
                xx = [r.uniform(0, 60), r.uniform(0, 30), r.random(), r.randint(1, 15)]
            elif sc == "model_extraction":
                st, lat = 200, r.uniform(6, 12); xx = [r.uniform(0, 60), r.uniform(0, 30), round(r.random(), 2), r.randint(1, 15)]
            else:
                st, lat = 200, r.uniform(6, 15); claim = ul_load * (0.1 if sc == "evasion" else 1) + r.gauss(0, 0.1)
                xx = [r.uniform(0.1, 0.3), max(0, claim), min(1, 0.02 + (ul_load * (0.1 if sc == "evasion" else 1)) / 40), r.randint(11, 15)]
            p = float(1 / (1 + np.exp(-(0.08 * xx[0] + 0.1 * xx[1] + 4 * xx[2] - 0.25 * xx[3] - 1.5))))
            rec = {"t": tt, "t_iso": iso(tt), "client": "10.53.1.2", "path": "/predict", "bytes": 2100 if sc == "ml_dos" else 110,
                   "status": st, "latency_ms": lat}
            if st == 200: rec.update(x=[round(v, 4) for v in xx], p=round(p, 4), margin=round(abs(p - 0.5), 4))
            P("mlsvc.jsonl", rec)
        if s % 5 == 0:
            fl = [{"src": "10.53.1.2", "dst": "10.53.1.1", "proto": "tcp", "dport": "5201", "bytes": int(min(ul_load, 30 if sc != "bulk_capture" else 2) * 625_000), "pkts": 400}]
            if sc == "bulk_capture": fl.append({"src": "10.53.1.2", "dst": "198.51.100.23", "proto": "tcp", "dport": "5202", "bytes": int(20 * 625_000 * npr.uniform(.9, 1.05)), "pkts": 9000})
            if r.random() < 0.03: fl.append({"src": "10.53.1.2", "dst": "203.0.113.77", "proto": "tcp", "dport": "443", "bytes": r.randint(2000, 300_000), "pkts": 30})
            P("flows.jsonl", {"t": ts, "t_iso": iso(ts), "seconds": 5, "n_flows": len(fl), "total_bytes": sum(f["bytes"] for f in fl), "flows": fl})
        every = 5 if sc in ("pqc_downgrade", "benign_legacy_tls_client") else 30
        if s % every == 0:
            if sc == "benign_legacy_tls_client": off, sel = ["x25519"], "x25519"
            elif sc == "pqc_downgrade": off, sel = ["X25519MLKEM768", "x25519"], "x25519"
            else: off, sel = ["X25519MLKEM768", "x25519"], "X25519MLKEM768"
            pq_o, pq_s = "X25519MLKEM768" in off, sel == "X25519MLKEM768"
            P("tls.jsonl", {"t": ts, "t_iso": iso(ts), "client": "10.53.1.2", "server": "10.53.1.1", "server_port": "4433",
                            "offered": off, "selected": sel, "pq_offered": pq_o, "pq_selected": pq_s, "downgrade": pq_o and not pq_s})
        if by is not None:
            mode = sc[len("quantum_"):] if sc and sc.startswith("quantum_") else "clean"
            g = by[mode]; row = g.iloc[r.randrange(len(g))]; jid = f"q-{seed}-{s:07d}"
            job = {k: (row[k].item() if hasattr(row[k], "item") else row[k]) for k in row.index if k not in ("attack_type", "source_row")}
            P("qjobs.jsonl", {"t": ts, "t_iso": iso(ts), "job_id": jid, "client": "10.53.1.2", **job})
            P("qjobs_truth.jsonl", {"t": ts, "job_id": jid, "label": row["attack_type"], "source_row": int(row["source_row"])})
    return gt


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); ap.add_argument("--plan", default="w13")
    ap.add_argument("--runs", type=int, default=3); ap.add_argument("--pool"); ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    import pandas as pd
    pool = pd.read_csv(a.pool) if a.pool else None
    for i in range(a.runs):
        d = os.path.join(a.out, f"{a.plan}-synth{i + 1:02d}"); gt = synth(d, a.plan, a.seed + i, pool, t0=1_795_000_000.0 + i * 10_000)
        print(d, len(gt), "scenarios")
