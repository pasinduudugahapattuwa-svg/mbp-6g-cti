#!/usr/bin/env python3
"""Quantum detector v2 on the testbed: jobs arriving at the QML service are judged in windows of k jobs.

  prepare  load the model exported from Windows (models/quantum_detector_v2.joblib) or, if missing or the package
           versions differ, train it here exactly as in W11 (balanced file, 200,000 rows, seed 42); then build the
           replay pools of jobs the model never saw (balanced: rows outside its training and validation sample;
           unbalanced: rows from the other file = cross-dataset test)
  detect   read qjobs.jsonl of a run, score every window of k consecutive jobs, write events_quantum.jsonl
           (mean P(attack) >= batch threshold -> event; technique = most likely attack class); --follow for live
  eval     window-level results against the replay ground truth (qjobs_truth.jsonl)

  python quantum_live.py prepare --data ~/mbp_tb/transfer/datasets
  python quantum_live.py detect  --run ~/mbp_tb/data/current --follow [--min-windows 2]
  python quantum_live.py eval    --runs ~/mbp_tb/data/w14-run0{1..3}
"""
import argparse, json, os, sys, time
import numpy as np, pandas as pd, joblib
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import use_pipeline, read_jsonl, append_jsonl, iso, now, TB
use_pipeline()
import quantum_data as qd, quantum_features as qf, quantum_detector as qdt, event_sources as es

MODEL = os.path.join(TB, "models", "quantum_detector_v2.joblib")
CSV = {"balanced": "quantum_attack_balanced_1M_dataset.csv", "unbalanced": "quantum_attack_unbalanced_1M_dataset.csv"}


def _versions():
    import sklearn, numpy, pandas
    return {"scikit-learn": sklearn.__version__, "numpy": numpy.__version__, "pandas": pandas.__version__}


def prepare(a):
    os.makedirs(os.path.dirname(a.model), exist_ok=True)
    pack = None
    if os.path.exists(a.model) and not a.retrain:
        pack = joblib.load(a.model)
        if pack.get("versions", {}).get("scikit-learn") != _versions()["scikit-learn"]:
            print("model was saved with scikit-learn", pack.get("versions", {}).get("scikit-learn"), "- this host has",
                  _versions()["scikit-learn"], "-> retraining here"); pack = None
        else: print("using the model exported from Windows:", a.model)
    bal_path = os.path.join(a.data, CSV["balanced"])
    if pack is None:
        t = time.time(); bal = qd.load(bal_path, a.sample_rows, a.seed); tr, va, te = qd.split(bal, a.seed)
        fe = qf.BaselineFeatures().fit(tr); model = qdt.train(fe.transform(tr), tr.attack_type.values, seed=0)
        thr = es.batch_threshold(qdt.p_attack(model, fe.transform(va)), va.attack_type.values, k=a.k)
        ev = qdt.evaluate(model, fe.transform(te), te.attack_type.values)
        pack = {"model": model, "features": fe, "batch_threshold": thr, "k": a.k, "classes": list(model.classes_),
                "detector": qdt.VERSION, "trained_on": CSV["balanced"], "sample_rows": a.sample_rows, "seed": a.seed,
                "used_rows": sorted(set(tr.source_row) | set(va.source_row)), "test_rows": sorted(te.source_row),
                "test_macro_f1": ev["macro_f1"], "test_accuracy": ev["accuracy"], "versions": _versions(), "trained_where": "ubuntu"}
        joblib.dump(pack, a.model, compress=3)
        print(f"trained in {time.time() - t:.0f} s: macro F1 {ev['macro_f1']:.3f}, batch threshold {thr:.3f} -> {a.model}")
    print(f"detector {pack['detector']}, k={pack['k']}, batch threshold {pack['batch_threshold']:.3f}, test macro F1 {pack['test_macro_f1']:.3f}")
    used = set(pack["used_rows"])
    for name, fn in CSV.items():
        df = qd.load(os.path.join(a.data, fn))
        if name == "balanced": df = df[~df.source_row.isin(used)]          # never replay a job the model was fitted on
        pool = df.sample(frac=1, random_state=a.seed).groupby("attack_type").head(a.per_class)
        pool = pool[qd.OBSERVABLE + ["attack_type", "source_row"]].reset_index(drop=True)
        assert not set(pool.columns) & set(qd.LEAK_COLS), "leakage guard"
        out = os.path.join(os.path.dirname(a.model), f"quantum_pool_{name}.csv.gz"); pool.to_csv(out, index=False)
        print(f"pool {name}: {len(pool)} held-out jobs {pool.attack_type.value_counts().to_dict()} -> {out}")


def score_windows(jobs, pack):
    """jobs: DataFrame of received jobs in arrival order -> one row per complete window of k jobs."""
    k = pack["k"]; n = len(jobs) // k
    if n == 0: return pd.DataFrame()
    jobs = jobs.iloc[:n * k].copy()
    jobs["circuit_type"] = jobs.circuit_type.astype(str)
    X = pack["features"].transform(jobs); P = pack["model"].predict_proba(X); cls = list(pack["model"].classes_)
    ci = cls.index("clean"); att = [i for i in range(len(cls)) if i != ci]
    rows = []
    for w in range(n):
        Pw = P[w * k:(w + 1) * k]; score = float((1 - Pw[:, ci]).mean())
        rows.append({"window": w, "t_start": float(jobs.t.iloc[w * k]), "t_end": float(jobs.t.iloc[(w + 1) * k - 1]),
                     "score": score, "flagged": score >= pack["batch_threshold"],
                     "technique": cls[att[int(Pw[:, att].mean(0).argmax())]],
                     "job_ids": list(jobs.job_id.iloc[w * k:(w + 1) * k])})
    return pd.DataFrame(rows)


def streak_alarm(flags, mw):
    """W15 consecutive-window rule: a flagged window raises an alarm only when it is at least the mw-th flagged window
    in a row. Earlier windows of the streak are never emitted afterwards (a live detector could not have reported them)."""
    out, n = [], 0
    for f in flags:
        n = n + 1 if f else 0; out.append(bool(f) and n >= mw)
    return out


def truth_of(run):
    t = pd.DataFrame(read_jsonl(os.path.join(run, "qjobs_truth.jsonl")))
    return dict(zip(t.job_id, t.label)) if len(t) else {}


def detect(a):
    pack = joblib.load(a.model); out = os.path.join(a.run, "events_quantum.jsonl"); run = os.path.basename(os.path.realpath(a.run))
    if not a.follow and os.path.exists(out): os.remove(out)
    done, streak, mw = -1, 0, max(1, a.min_windows)
    while True:
        jobs = pd.DataFrame(read_jsonl(os.path.join(a.run, "qjobs.jsonl")))
        S = score_windows(jobs, pack) if len(jobs) else pd.DataFrame()
        truth = truth_of(a.run); new = 0
        for _, w in S[S.window > done].iterrows() if len(S) else []:
            done = w.window
            streak = streak + 1 if w.flagged else 0
            if not w.flagged or streak < mw: continue
            labels = pd.Series([truth.get(j, "unknown") for j in w.job_ids]); lab = labels.mode().iloc[0]
            t0, t1 = pd.Timestamp(w.t_start, unit="s", tz="UTC"), pd.Timestamp(w.t_end, unit="s", tz="UTC")
            append_jsonl(out, {"event_id": f"{run}-qwin-{int(w.window):04d}", "timestamp": str(t0), "end": str(t1),
                               "sensor_id": "qml-service-job-log", "site": os.environ.get("SITE", "srsran-tb-1"),
                               "asset": "quantum-backend-1", "zone": "quantum", "service": "qml-backend",
                               "technique": w.technique, "finding_class": qd.CLASSES[w.technique][2],
                               "confidence": round(w.score, 3), "jobs": pack["k"],
                               "detector": f"{pack['detector']}+batch{pack['k']}" + (f"+mw{mw}" if mw > 1 else ""), "streak": streak,
                               "assertion": "automated", "simulation_flag": "testbed",
                               "ground_truth": int(lab not in ("clean", "unknown")), "attack_scenario_id": lab,
                               "emitted_at": now()}); new += 1
        if not a.follow or new: print(f"[{iso()}] {len(S)} windows, {new} new events -> {out}", flush=True)
        if not a.follow: break
        time.sleep(5)


def evaluate(a):
    pack = joblib.load(a.model); rows = []
    for run in a.runs:
        jobs = pd.DataFrame(read_jsonl(os.path.join(run, "qjobs.jsonl"))); truth = truth_of(run)
        S = score_windows(jobs, pack)
        if len(S): S["alarm"] = streak_alarm(S.flagged.tolist(), a.min_windows)
        for _, w in S.iterrows():
            labs = pd.Series([truth.get(j, "unknown") for j in w.job_ids])
            rows.append({"run": os.path.basename(run), "label": labs.mode().iloc[0], "pure": labs.nunique() == 1,
                         "score": w.score, "flagged": w.flagged, "alarm": w.alarm, "technique": w.technique})
    D = pd.DataFrame(rows); P = D[D.pure]
    per = (P[P.label != "clean"].groupby("label")
           .agg(windows=("flagged", "size"), detected=("flagged", "mean"), alarmed=("alarm", "mean"),
                technique_correct=("technique", lambda s: float((s == P.loc[s.index, "label"]).mean())))).round(3)
    res = {"windows": len(D), "pure_windows": len(P), "batch_threshold": pack["batch_threshold"], "k": pack["k"],
           "clean_windows": int((P.label == "clean").sum()),
           "clean_false_alarm_rate": round(float(P[P.label == "clean"].flagged.mean()), 4) if (P.label == "clean").any() else None,
           "min_windows": a.min_windows, "clean_false_alarms_after_rule": int(P[P.label == "clean"].alarm.sum()),
           "clean_false_alarm_rate_after_rule": round(float(P[P.label == "clean"].alarm.mean()), 4) if (P.label == "clean").any() else None,
           "per_class": per.to_dict("index")}
    os.makedirs(a.out, exist_ok=True); json.dump(res, open(os.path.join(a.out, "quantum_live_eval.json"), "w"), indent=1)
    D.to_csv(os.path.join(a.out, "quantum_windows.csv"), index=False)
    print(per.to_string()); print("clean windows:", res["clean_windows"], "false alarm rate:", res["clean_false_alarm_rate"],
                                  f"| with {a.min_windows} consecutive windows:", res["clean_false_alarm_rate_after_rule"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare"); p.add_argument("--data", required=True); p.add_argument("--sample-rows", type=int, default=200_000)
    p.add_argument("--seed", type=int, default=42); p.add_argument("--k", type=int, default=20)
    p.add_argument("--per-class", type=int, default=20_000); p.add_argument("--retrain", action="store_true")
    d = sub.add_parser("detect"); d.add_argument("--run", required=True); d.add_argument("--follow", action="store_true")
    e = sub.add_parser("eval"); e.add_argument("--runs", nargs="+", required=True); e.add_argument("--out", default=os.path.join(TB, "results", "w14"))
    for s_ in (d, e): s_.add_argument("--min-windows", type=int, default=1, help="consecutive flagged windows before an alarm (W15)")
    for s in (p, d, e): s.add_argument("--model", default=MODEL)
    a = ap.parse_args(); {"prepare": prepare, "detect": detect, "eval": evaluate}[a.cmd](a)
