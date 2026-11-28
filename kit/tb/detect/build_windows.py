#!/usr/bin/env python3
"""Turn the sensor logs of one run into fixed time windows (default 30 s) of features, labelled from the ground truth.

Sources (all in the run folder): kpm.jsonl (E2SM-KPM via the RIC), ric.jsonl (xApp sensor), mlsvc.jsonl (ML service
log), flows.jsonl and tls.jsonl (core-network sensor), ground_truth.jsonl (scenario runner).
This is the testbed counterpart of the W10 feature table: same idea (per-window counters from several O-RAN sources +
a physical-consistency feature), but computed from real testbed telemetry instead of the simulator.

  python build_windows.py RUN_DIR [--win 30]   -> RUN_DIR/windows.csv
"""
import argparse, ipaddress, os, sys
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import read_jsonl

LAB_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
FEATURES = ["kpm_dl", "kpm_ul", "kpm_dl_max", "kpm_ul_max", "kpm_reports",
            "ric_xapps", "ric_unapproved", "ric_monitoring", "ric_control", "ric_new",
            "ml_rate", "ml_err_share", "ml_lat_p95", "ml_distinct_share", "ml_boundary_share", "ml_clients",
            "ml_bytes_mean", "ml_prb_std", "ml_claim_ul", "ml_inconsistency",
            "net_mbytes", "net_ext_mbytes", "net_ext_dsts", "net_flows",
            "tls_n", "tls_pq_offered", "tls_pq_selected", "tls_downgrade"]


def external(ip):
    try: a = ipaddress.ip_address(ip)
    except ValueError: return False
    return not any(a in n for n in LAB_NETS)


def _bin(df, t0, win): return ((df["t"] - t0) // win).astype(int)


def build(run_dir, win=30.0):
    kpm, ric = pd.DataFrame(read_jsonl(f"{run_dir}/kpm.jsonl")), pd.DataFrame(read_jsonl(f"{run_dir}/ric.jsonl"))
    ml, fl = pd.DataFrame(read_jsonl(f"{run_dir}/mlsvc.jsonl")), read_jsonl(f"{run_dir}/flows.jsonl")
    tls, gt = pd.DataFrame(read_jsonl(f"{run_dir}/tls.jsonl")), read_jsonl(f"{run_dir}/ground_truth.jsonl")
    starts = [d["t"].min() for d in (kpm, ric, ml) if len(d)] + [r["t"] for r in fl[:1]]
    ends = [d["t"].max() for d in (kpm, ric, ml) if len(d)] + [r["t"] for r in fl[-1:]]
    if not starts: raise SystemExit(f"{run_dir}: no sensor data")
    t0, t1 = min(starts), max(ends); n = int((t1 - t0) // win) + 1
    W = pd.DataFrame({"w": range(n)}); W["t_start"] = t0 + W.w * win; W["t_end"] = W.t_start + win
    W = W.set_index("w")

    if len(kpm):
        m = pd.json_normalize(kpm["metrics"]).astype(float)
        k = pd.DataFrame({"w": _bin(kpm, t0, win), "dl": m.get("DRB.UEThpDl", 0) / 1000, "ul": m.get("DRB.UEThpUl", 0) / 1000})
        g = k.groupby("w"); W["kpm_dl"], W["kpm_ul"] = g.dl.mean(), g.ul.mean()
        W["kpm_dl_max"], W["kpm_ul_max"], W["kpm_reports"] = g.dl.max(), g.ul.max(), g.size()
    if len(ric):
        ric["w"] = _bin(ric, t0, win); g = ric.groupby("w")
        for c in ("xapps", "unapproved", "monitoring", "control"): W[f"ric_{c}"] = g[f"n_{c}" if c != "xapps" else "n_xapps"].max()
        W["ric_new"] = g.n_new.sum()
    if len(ml):
        ml["w"] = _bin(ml, t0, win); p = ml[ml.path == "/predict"].copy()
        if len(p):
            g = p.groupby("w"); W["ml_rate"] = g.size() / win
            W["ml_err_share"] = g.status.apply(lambda s: float((s >= 500).mean()))
            W["ml_lat_p95"] = g.latency_ms.quantile(0.95); W["ml_clients"] = g.client.nunique(); W["ml_bytes_mean"] = g.bytes.mean()
            ok = p[p.status == 200].copy()
            if len(ok) and "x" in ok:
                ok["key"] = ok.x.apply(lambda v: tuple(np.round(v, 1)) if isinstance(v, list) else None)
                ok["prb"] = ok.x.apply(lambda v: v[2] if isinstance(v, list) else np.nan)
                ok["ul"] = ok.x.apply(lambda v: v[1] if isinstance(v, list) else np.nan)
                go = ok.groupby("w")
                W["ml_distinct_share"] = go.key.nunique() / go.size()
                W["ml_boundary_share"] = go.margin.apply(lambda s: float((s < 0.15).mean()))
                W["ml_prb_std"] = go.prb.std(); W["ml_claim_ul"] = go.ul.mean()
    W = W.fillna({"ml_rate": 0})
    # physical consistency: uplink load the ML clients report vs. uplink load the RAN actually measures (KPM)
    if "kpm_ul" in W and "ml_claim_ul" in W:
        W["ml_inconsistency"] = (W.kpm_ul - W.ml_claim_ul).clip(lower=0) / (W.kpm_ul.abs() + 1.0)
    rows = []
    for r in fl:
        w = int((r["t"] - t0) // win)
        ext = [f for f in r["flows"] if external(f["dst"])]
        rows.append({"w": w, "b": r["total_bytes"], "eb": sum(f["bytes"] for f in ext), "nf": r["n_flows"],
                     "dsts": {f["dst"] for f in ext if f["bytes"] > 100_000}})
    if rows:
        f = pd.DataFrame(rows); g = f.groupby("w")
        W["net_mbytes"], W["net_ext_mbytes"], W["net_flows"] = g.b.sum() / 1e6, g.eb.sum() / 1e6, g.nf.mean()
        W["net_ext_dsts"] = g.dsts.apply(lambda s: len(set().union(*s)))
        W["observables"] = g.dsts.apply(lambda s: ";".join(sorted(set().union(*s))))
    if len(tls):
        tls["w"] = _bin(tls, t0, win); g = tls.groupby("w")
        W["tls_n"], W["tls_pq_offered"] = g.size(), g.pq_offered.sum()
        W["tls_pq_selected"], W["tls_downgrade"] = g.pq_selected.sum(), g.downgrade.sum()
    for c in FEATURES:
        if c not in W: W[c] = np.nan
    W[FEATURES] = W[FEATURES].astype(float)
    count_like = [c for c in FEATURES if c.startswith(("ric_", "net_", "tls_")) or c in ("ml_rate", "ml_clients", "kpm_reports")]
    W[count_like] = W[count_like].fillna(0)
    W["observables"] = W.get("observables", pd.Series("", index=W.index)).fillna("")

    # labels from ground truth: a window takes a scenario's label when the scenario covers >= half of it
    W["label"], W["scenario"], W["benign_control"] = "normal", "", False
    for g_ in gt:
        ov = (np.minimum(W.t_end, g_["t_end"]) - np.maximum(W.t_start, g_["t_start"])).clip(lower=0) / win
        hit = ov >= 0.5
        W.loc[hit, "scenario"] = g_["scenario"]
        if g_["technique"] and g_["family"] != "quantum": W.loc[hit, "label"] = g_["technique"]
        if g_["benign"]: W.loc[hit, "benign_control"] = True
    W["run"] = os.path.basename(os.path.realpath(run_dir))
    return W.reset_index()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("run_dir"); ap.add_argument("--win", type=float, default=30)
    a = ap.parse_args(); W = build(a.run_dir, a.win)
    W.to_csv(os.path.join(a.run_dir, "windows.csv"), index=False)
    print(f"{len(W)} windows of {a.win:.0f} s -> {a.run_dir}/windows.csv")
    print(W.groupby("label").size().to_string())
