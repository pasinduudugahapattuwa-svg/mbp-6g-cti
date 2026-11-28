#!/usr/bin/env python3
"""Incident-level evaluation of a testbed experiment (W13, W14): did each scenario instance produce an incident with the
right technique, how many incidents were false, and how fast was detection.

  python eval_tb.py --runs RUN_DIR ... --incidents RESULTS/incidents.csv --out RESULTS

An attack instance is detected when an incident of the same technique overlaps it (start - 30 s to end + 60 s).
A false incident overlaps no attack instance of its technique; incidents during benign controls are reported apart.
Quantum scenario instances count as detected by any quantum incident in the window (technique match reported apart,
because noise-type classes are reported as behaviour and are often confused with each other, as in W10).
"""
import argparse, json, os, sys
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import read_jsonl

PRE, POST = 30, 60


def ttd(EV, g):
    """Seconds from scenario start to the end of the first detection window that overlaps it."""
    e = EV[(EV.t1 >= g.t_start) & (EV.t0 <= g.t_end + POST)]
    e = e[e.quantum] if g.family == "quantum" else e[e.technique == g.technique]
    return float(e.t1.min() - g.t_start) if len(e) else np.nan


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--runs", nargs="+", required=True)
    ap.add_argument("--incidents", required=True); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    gt = pd.DataFrame([g | {"run": os.path.basename(os.path.realpath(r))} for r in a.runs
                       for g in read_jsonl(os.path.join(r, "ground_truth.jsonl"))])
    inc = pd.read_csv(a.incidents)
    if len(inc):
        ep = pd.Timestamp("1970-01-01", tz="UTC")       # resolution-independent epoch seconds
        inc["t0"] = (pd.to_datetime(inc["first"], utc=True) - ep).dt.total_seconds()
        inc["t1"] = (pd.to_datetime(inc["last"], utc=True) - ep).dt.total_seconds()
    att = gt[~gt.benign].copy(); ben = gt[gt.benign]
    # detection events (their window END is the earliest moment a live detector could report them)
    ep = pd.Timestamp("1970-01-01", tz="UTC"); evr = []
    for r in a.runs:
        for f in ("events_tb.jsonl", "events_quantum.jsonl"):
            for e in read_jsonl(os.path.join(r, f)):
                evr.append({"technique": e["technique"], "quantum": e.get("zone") == "quantum",
                            "t0": (pd.Timestamp(e["timestamp"]) - ep).total_seconds(), "t1": (pd.Timestamp(e["end"]) - ep).total_seconds()})
    EV = pd.DataFrame(evr, columns=["technique", "quantum", "t0", "t1"])
    used = set(); rows = []
    for _, g in att.iterrows():
        lo, hi = g.t_start - PRE, g.t_end + POST
        ov = inc[(inc.t1 >= lo) & (inc.t0 <= hi)] if len(inc) else inc
        if g.family == "quantum":
            m = ov[ov.family == "quantum"]; tech_ok = bool((m.technique == g.technique).any())
        else:
            m = ov[ov.technique == g.technique]; tech_ok = len(m) > 0
        used |= set(m.incident)
        rows.append({"run": g.run, "scenario": g.scenario, "technique": g.technique, "family": g.family,
                     "detected": len(m) > 0, "technique_correct": tech_ok, "incidents": len(m),
                     "time_to_detect_s": ttd(EV, g) if len(m) else np.nan})
    R = pd.DataFrame(rows)
    # W15 tuning errors besides false incidents: an incident that covers more than one attack instance (the second
    # attack is hidden in an old incident), and an incident that absorbed alarms outside its attack (a long merge gap
    # hides false alarms that way: the false-incident count drops, the false alarms are still there)
    inc["merged_attacks"] = False; inc["stray_alarms"] = False
    for k, i in (inc.iterrows() if len(inc) else []):
        hit = att[(att.t_start - PRE <= i.t1) & (att.t_end + POST >= i.t0)]
        hit = hit[hit.family == "quantum"] if i.family == "quantum" else hit[hit.technique == i.technique]
        inc.at[k, "merged_attacks"] = len(hit) > 1
        inc.at[k, "stray_alarms"] = len(hit) > 0 and (i.t0 < hit.t_start.min() - PRE or i.t1 > hit.t_end.max() + POST)
    false = inc[~inc.incident.isin(used)] if len(inc) else inc
    during_benign = 0
    for _, b in ben.iterrows():
        during_benign += int(((false.t1 >= b.t_start - PRE) & (false.t0 <= b.t_end + POST)).sum()) if len(false) else 0
    tp = len(used); P = tp / len(inc) if len(inc) else 0.0; Rc = R.detected.mean() if len(R) else 0.0
    res = {"attack_instances": int(len(R)), "detected": int(R.detected.sum()) if len(R) else 0,
           "technique_correct": int(R.technique_correct.sum()) if len(R) else 0, "incidents": int(len(inc)),
           "true_incidents": tp, "false_incidents": int(len(false)), "incidents_covering_several_attacks": int(inc.merged_attacks.sum()) if len(inc) else 0,
           "incidents_with_stray_alarms": int(inc.stray_alarms.sum()) if len(inc) else 0, "false_incidents_during_benign_controls": during_benign,
           "benign_control_instances": int(len(ben)),
           "false_incidents_by_family": false.groupby("family").size().astype(int).to_dict() if len(false) else {},
           "by_family": {f: {"instances": int(len(Rf)), "detected": int(Rf.detected.sum()), "technique_correct": int(Rf.technique_correct.sum()),
                             "incidents": int((inc.family == f).sum()) if len(inc) else 0,
                             "false_incidents": int((false.family == f).sum()) if len(false) else 0,
                             "merged_attacks": int(inc[inc.family == f].merged_attacks.sum()) if len(inc) else 0,
                             "stray_alarms": int(inc[inc.family == f].stray_alarms.sum()) if len(inc) else 0}
                         for f, Rf in R.groupby("family")} if len(R) else {},
           "incident_precision": round(P, 3), "instance_recall": round(float(Rc), 3),
           "f1": round(float(2 * P * Rc / (P + Rc)), 3) if P + Rc else 0.0,
           "time_to_detect_s": {"median": float(R.time_to_detect_s.median()), "p95": float(R.time_to_detect_s.quantile(0.95))} if len(R) else None,
           "per_scenario": R.groupby("scenario").agg(instances=("detected", "size"), detected=("detected", "sum"),
                                                     technique_correct=("technique_correct", "sum"),
                                                     incidents=("incidents", "sum"),
                                                     median_ttd_s=("time_to_detect_s", "median")).round(1).to_dict("index") if len(R) else {}}
    os.makedirs(a.out, exist_ok=True)
    R.to_csv(os.path.join(a.out, "instances.csv"), index=False)
    if len(inc): inc.assign(false=~inc.incident.isin(used)).to_csv(os.path.join(a.out, "incidents_judged.csv"), index=False)
    json.dump(res, open(os.path.join(a.out, "incident_eval.json"), "w"), indent=1, default=float)
    print(pd.DataFrame(res["per_scenario"]).T.to_string())
    print({k: v for k, v in res.items() if k != "per_scenario"})


if __name__ == "__main__":
    main()
