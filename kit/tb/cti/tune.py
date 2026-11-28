#!/usr/bin/env python3
"""W15 tuning on TUNING runs, then one confirmation on a HELD-OUT run (never used for tuning).

Stage A  testbed detector (O-RAN / AI-service / PQC): probability threshold x consecutive windows x pipeline merge gap
Stage B  quantum detector: consecutive windows (1, 2, 3) x one incident per quantum attack (--quantum-merge off / on),
         with the stage-A setting
Stage C  co-occurrence rule: W11 rule (60 min) against the damped rule (different families only, 60 / 10 / 2 min);
         reported as unique co-occurrence links (no ground truth exists for links, so the rule is chosen by design:
         damped, 2 min = activity that is near-simultaneous)
Errors = false incidents + incidents that cover several attack instances + incidents that absorbed alarms outside their
attack (a long merge gap turns false incidents into the last two). Stage A counts the errors of the non-quantum
families (the quantum alarms are stage B's job); stage B counts all. Choice, among settings with recall >= --min-recall:
  A: fewest non-quantum errors, then fewest errors overall, then fastest detection, then fewest changes from W14 default
  B: fewest errors, then most correct techniques, then fewest incidents, then fastest detection

  python tune.py --model ~/mbp_tb/models/tb_detector_v2.joblib \
                 --runs ~/mbp_tb/data/w15-run01 ~/mbp_tb/data/w15-run02 --out ~/mbp_tb/results/w15/tuning
  python tune.py --apply ~/mbp_tb/results/w15/tuning/chosen.json --model ~/mbp_tb/models/tb_detector_v2.joblib \
                 --runs ~/mbp_tb/data/w15-run03 --out ~/mbp_tb/results/w15/heldout_tuned  [--push]
  python tune.py --apply default ...      (the untuned W14 settings, for the before/after comparison)
"""
import argparse, itertools, json, os, subprocess, sys, time
import pandas as pd

PY = sys.executable; HERE = os.path.dirname(os.path.abspath(__file__)); TBD = os.path.dirname(HERE)
DEFAULT = {"thr": 0.5, "min_windows": 1, "merge_gap_min": 5.0, "quantum_min_windows": 1, "quantum_merge": False,
           "cooc": "w11", "corr_window_min": 60.0}


def sh(args):
    r = subprocess.run([PY, *map(str, args)], capture_output=True, text=True)
    if r.returncode: raise SystemExit(f"FAILED: {' '.join(map(str, args))}\n{r.stdout[-2000:]}{r.stderr[-2000:]}")
    return r.stdout


def detect_tb(a, thr, mw):
    for r in a.runs: sh([f"{TBD}/detect/tb_detector.py", "detect", "--run", r, "--model", a.model, "--thr", thr, "--min-windows", mw])


def detect_q(a, qmw):
    for r in a.runs:
        sh([f"{TBD}/detect/quantum_live.py", "detect", "--run", r, "--min-windows", qmw] + (["--model", a.qmodel] if a.qmodel else []))


def pipeline_eval(a, d, s, push=False):
    args = [f"{HERE}/run_pipeline_tb.py", "--runs", *a.runs, "--out", d, "--merge-gap-min", s["merge_gap_min"],
            "--cooc", s["cooc"], "--corr-window-min", s["corr_window_min"]] + (["--quantum-merge"] if s["quantum_merge"] else [])
    sh(args + (["--push"] if push else []))
    sh([f"{HERE}/eval_tb.py", "--runs", *a.runs, "--incidents", f"{d}/incidents.csv", "--out", d])
    e = json.load(open(f"{d}/incident_eval.json")); p = json.load(open(f"{d}/pipeline_tb_results.json"))
    fq = e.get("by_family", {}).get("quantum", {})
    return {**s, "incidents": e["incidents"], "false_incidents": e["false_incidents"],
            "merged_attacks": e["incidents_covering_several_attacks"], "stray": e["incidents_with_stray_alarms"],
            "errors": e["false_incidents"] + e["incidents_covering_several_attacks"] + e["incidents_with_stray_alarms"],
            "errors_non_quantum": sum(v["false_incidents"] + v["merged_attacks"] + v["stray_alarms"]
                                      for f, v in e.get("by_family", {}).items() if f != "quantum")
                                  + sum(n for f, n in e.get("false_incidents_by_family", {}).items() if f not in e.get("by_family", {})),
            "false_during_benign": e["false_incidents_during_benign_controls"],
            "false_by_family": json.dumps(e.get("false_incidents_by_family", {})),
            "precision": e["incident_precision"], "recall": e["instance_recall"], "f1": e["f1"],
            "technique_correct": e["technique_correct"], "attack_instances": e["attack_instances"],
            "quantum_incidents": fq.get("incidents"), "quantum_technique_correct": fq.get("technique_correct"),
            "median_ttd_s": (e["time_to_detect_s"] or {}).get("median"),
            "cooc_links": p.get("co_occurrence_links_unique"), "checks": p.get("offline_checks")}


def show(row): print({k: row[k] for k in ("thr", "min_windows", "merge_gap_min", "quantum_min_windows", "quantum_merge", "cooc",
                                         "corr_window_min", "incidents", "false_incidents", "merged_attacks", "stray", "recall", "f1", "technique_correct",
                                         "median_ttd_s", "cooc_links")}, flush=True)


def pick(T, min_recall, keys):
    ok = T[T.recall >= min_recall]
    return (ok if len(ok) else T).sort_values(keys, ascending=[k != "technique_correct" for k in keys], kind="stable").iloc[0].to_dict()


def tune(a):
    os.makedirs(a.out, exist_ok=True); t0 = time.time()
    # ---- stage A
    detect_q(a, 1); A = []
    for thr, mw in itertools.product(a.thr, a.min_windows):
        detect_tb(a, thr, mw)
        for gap in a.merge_gap:
            s = dict(DEFAULT, thr=thr, min_windows=mw, merge_gap_min=gap)
            A.append(pipeline_eval(a, os.path.join(a.out, "A", f"thr{thr}_mw{mw}_gap{gap:g}"), s)); show(A[-1])
    A = pd.DataFrame(A)
    A["changes_from_default"] = ((A.thr != DEFAULT["thr"]).astype(int) + (A.min_windows != DEFAULT["min_windows"]).astype(int)
                                 + (A.merge_gap_min != DEFAULT["merge_gap_min"]).astype(int))
    A.to_csv(os.path.join(a.out, "stage_A_testbed_detector.csv"), index=False)
    bA = pick(A, a.min_recall, ["errors_non_quantum", "errors", "median_ttd_s", "changes_from_default"])
    print(f"\nstage A chosen: thr {bA['thr']}, min windows {bA['min_windows']}, merge gap {bA['merge_gap_min']} min\n")
    # ---- stage B
    detect_tb(a, bA["thr"], int(bA["min_windows"])); B = []
    for qmw in a.quantum_min_windows:
        detect_q(a, qmw)
        for qm in (False, True):
            s = dict(DEFAULT, thr=bA["thr"], min_windows=int(bA["min_windows"]), merge_gap_min=bA["merge_gap_min"],
                     quantum_min_windows=qmw, quantum_merge=qm)
            B.append(pipeline_eval(a, os.path.join(a.out, "B", f"qmw{qmw}_merge{int(qm)}"), s)); show(B[-1])
    B = pd.DataFrame(B); B.to_csv(os.path.join(a.out, "stage_B_quantum.csv"), index=False)
    bB = pick(B, a.min_recall, ["errors", "technique_correct", "incidents", "median_ttd_s"])
    print(f"\nstage B chosen: quantum min windows {bB['quantum_min_windows']}, one incident per attack {bB['quantum_merge']}\n")
    # ---- stage C
    detect_q(a, int(bB["quantum_min_windows"])); C = []
    for cooc, cw in [("w11", 60.0)] + [("damped", w) for w in a.corr_window]:
        s = {k: bB[k] for k in DEFAULT} | {"cooc": cooc, "corr_window_min": cw}
        C.append(pipeline_eval(a, os.path.join(a.out, "C", f"{cooc}_{cw:g}"), s)); show(C[-1])
    C = pd.DataFrame(C); C.to_csv(os.path.join(a.out, "stage_C_cooccurrence.csv"), index=False)
    bC = C[(C.cooc == "damped") & (C.corr_window_min == min(a.corr_window))].iloc[0].to_dict()
    chosen = {k: (bool(bC[k]) if k == "quantum_merge" else int(bC[k]) if k in ("min_windows", "quantum_min_windows")
                  else bC[k]) for k in DEFAULT}
    json.dump({"chosen": chosen, "tuning_runs": [os.path.basename(os.path.realpath(r)) for r in a.runs],
               "metrics_on_tuning_runs": {k: bC[k] for k in bC if k not in DEFAULT},
               "default_on_tuning_runs": A[(A.thr == DEFAULT["thr"]) & (A.min_windows == 1) & (A.merge_gap_min == DEFAULT["merge_gap_min"])]
                                          .iloc[0].to_dict() if ((A.thr == DEFAULT["thr"]) & (A.min_windows == 1) & (A.merge_gap_min == DEFAULT["merge_gap_min"])).any() else None,
               "rules": {"A": f"fewest non-quantum errors (false incidents + incidents covering several attacks or absorbing stray alarms) with recall >= {a.min_recall}, then fewest errors overall, then fastest detection, then fewest changes from the W14 default",
                         "B": f"fewest errors (false incidents + incidents covering several attacks or absorbing stray alarms) with recall >= {a.min_recall}, then most correct techniques, then fewest incidents",
                         "C": f"damped rule with the shortest window ({min(a.corr_window):g} min): links only near-simultaneous "
                              "incidents of different families"},
               "minutes": round((time.time() - t0) / 60, 1)},
              open(os.path.join(a.out, "chosen.json"), "w"), indent=1, default=str)
    print("\nchosen setting:", chosen, f"\n({(time.time() - t0) / 60:.1f} min) -> {a.out}/chosen.json")


def apply(a):
    s = DEFAULT if a.apply == "default" else json.load(open(a.apply))["chosen"]
    os.makedirs(a.out, exist_ok=True)
    detect_tb(a, s["thr"], s["min_windows"]); detect_q(a, s["quantum_min_windows"])
    row = pipeline_eval(a, a.out, s, push=a.push); show(row)
    json.dump({"setting": s, "source": a.apply, "runs": [os.path.basename(os.path.realpath(r)) for r in a.runs], "result": row},
              open(os.path.join(a.out, "applied_setting.json"), "w"), indent=1, default=str)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--model", required=True); ap.add_argument("--runs", nargs="+", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("--qmodel", default=None)
    ap.add_argument("--thr", nargs="+", type=float, default=[0.5, 0.6, 0.7, 0.8, 0.9])
    ap.add_argument("--min-windows", nargs="+", type=int, default=[1, 2, 3])
    ap.add_argument("--merge-gap", nargs="+", type=float, default=[2, 5, 30])
    ap.add_argument("--quantum-min-windows", nargs="+", type=int, default=[1, 2, 3])
    ap.add_argument("--corr-window", nargs="+", type=float, default=[60, 10, 2])
    ap.add_argument("--min-recall", type=float, default=0.9)
    ap.add_argument("--apply", help="chosen.json from a tuning run, or 'default' (untuned W14 settings)")
    ap.add_argument("--push", action="store_true", help="with --apply: also push the incidents to OpenCTI")
    a = ap.parse_args()
    apply(a) if a.apply else tune(a)


if __name__ == "__main__":
    main()
