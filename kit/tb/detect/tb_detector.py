#!/usr/bin/env python3
"""Testbed detector (O-RAN, AI-service and PQC techniques) - detector v1 design, retrained on testbed telemetry.

The W10 detector v1 was trained on simulated telemetry with other feature names, so it cannot be applied to the
testbed as is. This detector keeps its design (per-window features from several sources, physical-consistency feature,
gradient boosting, threshold, events in the pipeline format) and is trained on labelled testbed runs.

  loro    leave-one-run-out evaluation (train on all runs but one, test on that one, repeat): window-level metrics
  train   train on runs and save the model
  detect  apply a saved model to a run and write pipeline events (events_tb.jsonl); --follow for live operation
  rules   the same evaluation for a rule baseline (thresholds), for comparison in W15

  python tb_detector.py loro   --runs ~/mbp_tb/data/w13-run0{1..5} --out ~/mbp_tb/results/w13
  python tb_detector.py train  --runs ~/mbp_tb/data/w13-run0{1..5} --model ~/mbp_tb/models/tb_detector.joblib
  python tb_detector.py detect --run ~/mbp_tb/data/current --model ~/mbp_tb/models/tb_detector.joblib [--follow]
                               [--thr 0.7] [--min-windows 2] [--rules]
"""
import argparse, json, os, sys, time
import numpy as np, pandas as pd, joblib
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso, now, SITE, TECH_ASSET
from detect.build_windows import build, FEATURES

VERSION = "mbp-tb-detector-1.1"
FINDING = {"bulk_capture": "behaviour"}             # as in W10: bulk capture is a behaviour, the rest are attacks
SENSOR = {"rogue_xapp_e2": "ric-xapp-sensor", "pqc_abnormal": "core-tls-sensor", "bulk_capture": "core-flow-sensor"}
SERVICE = {"ric-1": "near-rt-ric", "ml-svc-1": "ml-inference", "pqc-endpoint-1": "tls-endpoint", "core-upf-1": "5gc-upf"}


def load(runs, win):
    return pd.concat([build(r, win) for r in runs], ignore_index=True)


# One model per sensor source, each seeing only its own features. A single model over all features learned the RIC
# techniques in combination with ML-service and traffic features, and missed a rogue xApp when the UE was down
# (W13 run 05). Evidence for a technique now comes only from the sensor that observes it.
FAMILIES = {
    "ric": ([f for f in FEATURES if f.startswith("ric_")], ["rogue_xapp_e2"]),
    "ml": ([f for f in FEATURES if f.startswith(("ml_", "kpm_"))], ["ml_dos", "model_extraction", "evasion", "model_abuse"]),
    "net": ([f for f in FEATURES if f.startswith(("net_", "tls_"))], ["bulk_capture", "pqc_abnormal"]),
}


def fit(W, seed=0):
    out = {"kind": "per-family", "families": {}}
    for fam, (feats, techs) in FAMILIES.items():
        y = W.label.where(W.label.isin(techs), "normal")
        if y.nunique() < 2: continue                      # no training examples of this family's techniques
        m = HistGradientBoostingClassifier(max_iter=200, learning_rate=0.1, max_leaf_nodes=31, class_weight="balanced",
                                           min_samples_leaf=4,  # few windows per attack per run: default 20 cannot isolate them
                                           random_state=seed)
        out["families"][fam] = (feats, m.fit(W[feats], y))
    out["classes_"] = ["normal"] + sorted({c for _, m in out["families"].values() for c in m.classes_} - {"normal"})
    return out


def predict(model, W, thr):
    """Each family model proposes its most likely technique; the most confident proposal above thr wins."""
    if not isinstance(model, dict):                       # model saved by kit versions before per-family detection
        P = model.predict_proba(W[FEATURES]); cls = np.array(model.classes_)
        best = P.argmax(1); pred = cls[best]; conf = P[np.arange(len(P)), best]
        return np.where((pred != "normal") & (conf >= thr), pred, "normal"), conf
    pred = np.full(len(W), "normal", dtype=object); conf = np.zeros(len(W))
    for fam, (feats, m) in model["families"].items():
        P = m.predict_proba(W[feats]); cls = np.array(m.classes_); att = cls != "normal"
        if not att.any(): continue
        Pa = P[:, att]; j = Pa.argmax(1); c = Pa[np.arange(len(P)), j]; t = cls[att][j]
        better = (c >= thr) & (c > conf)
        pred[better] = t[better]; conf[better] = c[better]
    return pred, conf


def rules(W):
    """Rule baseline: one hand-set threshold per technique."""
    out = np.full(len(W), "normal", dtype=object)
    out[(W.ml_rate > 8) & (W.ml_distinct_share > 0.8)] = "model_extraction"
    out[(W.ml_rate > 40) | (W.ml_err_share > 0.2)] = "ml_dos"
    out[W.ml_inconsistency > 0.5] = "evasion"
    out[W.net_ext_mbytes > 5] = "bulk_capture"
    out[W.tls_downgrade > 0] = "pqc_abnormal"
    out[(W.ric_unapproved > 0) | (W.ric_monitoring > 3)] = "rogue_xapp_e2"
    return out, np.where(out != "normal", 0.9, 0.0)


def report(W, pred):
    y = W.label.values; labels = sorted(set(y) | set(pred))
    p, r, f, s = precision_recall_fscore_support(y, pred, labels=labels, zero_division=0)
    att, alarm = y != "normal", pred != "normal"
    bp, br, bf, _ = precision_recall_fscore_support(att, alarm, average="binary", zero_division=0)
    benign = W.benign_control.values
    return {"windows": int(len(W)), "attack_windows": int(att.sum()),
            "per_class": {l: {"precision": round(float(p[i]), 3), "recall": round(float(r[i]), 3), "f1": round(float(f[i]), 3),
                              "support": int(s[i])} for i, l in enumerate(labels)},
            "attack_vs_normal": {"precision": round(float(bp), 3), "recall": round(float(br), 3), "f1": round(float(bf), 3)},
            "false_alarm_rate_normal_windows": round(float(alarm[~att].mean()), 4) if (~att).any() else None,
            "false_alarm_rate_benign_control_windows": round(float(alarm[benign & ~att].mean()), 4) if (benign & ~att).any() else None,
            "confusion": pd.DataFrame(confusion_matrix(y, pred, labels=labels), index=labels, columns=labels).to_dict()}


def loro(a):
    W = load(a.runs, a.win); os.makedirs(a.out, exist_ok=True)
    preds = pd.Series("normal", index=W.index, dtype=object); per_run = {}
    for r in W.run.unique():
        tr, te = W[W.run != r], W[W.run == r]
        if tr.label.nunique() < 2: raise SystemExit("need labelled attack windows in the training runs")
        pr, _ = predict(fit(tr, a.seed), te, a.thr); preds[te.index] = pr
        per_run[r] = report(te, pr)["attack_vs_normal"]
    res = {"detector": VERSION, "window_s": a.win, "threshold": a.thr, "runs": list(W.run.unique()),
           "model_loro": report(W, preds.values), "per_run": per_run, "rules": report(W, rules(W)[0])}
    W.assign(pred=preds.values, pred_rules=rules(W)[0]).to_csv(os.path.join(a.out, "windows_with_predictions.csv"), index=False)
    json.dump(res, open(os.path.join(a.out, "tb_detector_loro.json"), "w"), indent=1)
    m, ru = res["model_loro"], res["rules"]
    print(f"{len(W)} windows from {len(res['runs'])} runs. Leave-one-run-out:")
    print(pd.DataFrame(m["per_class"]).T.to_string())
    print("attack vs normal (model):", m["attack_vs_normal"], " false alarms on benign controls:", m["false_alarm_rate_benign_control_windows"])
    print("attack vs normal (rules):", ru["attack_vs_normal"], " false alarms on benign controls:", ru["false_alarm_rate_benign_control_windows"])


def train(a):
    W = load(a.runs, a.win); m = fit(W, a.seed)
    joblib.dump({"model": m, "features": FEATURES, "win": a.win, "thr": a.thr, "detector": VERSION,
                 "runs": list(W.run.unique()), "classes": list(m["classes_"])}, a.model)
    print(f"trained on {len(W)} windows ({W.label.value_counts().to_dict()}) -> {a.model}")


def to_event(row, tech, conf, run, ground_truth=True):
    asset = TECH_ASSET[tech]; t0 = pd.Timestamp(row.t_start, unit="s", tz="UTC"); t1 = pd.Timestamp(row.t_end, unit="s", tz="UTC")
    obs = [{"type": "ipv4-addr", "value": v} for v in str(row.observables or "").split(";") if v]
    ev = {"event_id": f"{run}-{tech}-{int(row.t_start)}", "timestamp": str(t0), "end": str(t1),
          "sensor_id": SENSOR.get(tech, "ml-service-log"), "site": SITE, "asset": asset, "zone": "ran",
          "service": SERVICE[asset], "technique": tech, "finding_class": FINDING.get(tech, "attack"),
          "confidence": round(float(conf), 3), "minutes": max(1, int(round((row.t_end - row.t_start) / 60))),
          "detector": VERSION, "assertion": "automated", "simulation_flag": "testbed", "observables": obs,
          "emitted_at": now()}
    if ground_truth:                                    # lab ground truth, for evaluation only
        ev["ground_truth"] = int(row.label != "normal"); ev["attack_scenario_id"] = row.scenario or "none"
    return ev


def detect(a):
    pack = joblib.load(a.model) if a.model else {"win": a.win, "thr": 0.5}; done = set(); out = os.path.join(a.run, "events_tb.jsonl"); run = os.path.basename(os.path.realpath(a.run))
    if not a.follow and os.path.exists(out): os.remove(out)
    while True:
        try: W = build(a.run, pack["win"])
        except SystemExit: W = pd.DataFrame()
        except Exception as ex:                                          # live: a log line may be half written
            if not a.follow: raise
            print(f"[{iso()}] windows not readable yet ({type(ex).__name__}); retrying", flush=True); W = pd.DataFrame()
        if len(W) and a.follow: W = W[W.t_end <= time.time() - 2]       # only complete windows when live
        if len(W):                                                       # (none yet right after start-up)
            pred, conf = (rules(W) if a.rules else predict(pack["model"], W, a.thr if a.thr is not None else pack["thr"]))
            n = 0; m = a.min_windows
            for i, ((_, row), p, c) in enumerate(zip(W.iterrows(), pred, conf)):
                if p == "normal" or row.w in done: continue
                if m > 1 and (i < m - 1 or any(q != p for q in pred[i - m + 1:i])): continue   # needs m in a row
                done.add(row.w); append_jsonl(out, to_event(row, p, c, run)); n += 1
            if not a.follow or n: print(f"[{iso()}] {len(W)} windows, {n} new events -> {out}", flush=True)
        if not a.follow: break
        time.sleep(pack["win"] / 3)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    for c in ("loro", "train", "detect"):
        s = sub.add_parser(c); s.add_argument("--win", type=float, default=30); s.add_argument("--seed", type=int, default=0)
        s.add_argument("--thr", type=float, default=None if c == "detect" else 0.5)
    sub.choices["loro"].add_argument("--runs", nargs="+", required=True); sub.choices["loro"].add_argument("--out", required=True)
    sub.choices["train"].add_argument("--runs", nargs="+", required=True); sub.choices["train"].add_argument("--model", required=True)
    d = sub.choices["detect"]; d.add_argument("--run", required=True); d.add_argument("--model")
    d.add_argument("--follow", action="store_true"); d.add_argument("--rules", action="store_true")
    d.add_argument("--min-windows", type=int, default=1, help="emit only after this many consecutive windows agree (W15)")
    a = ap.parse_args(); {"loro": loro, "train": train, "detect": detect}[a.cmd](a)
