"""AI detector v1: supervised multi-class model plus an unsupervised anomaly baseline."""
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import precision_recall_fscore_support

VERSION = "ai-detector-v1"
TRAIN_RUNS = [f"run{r:02d}" for r in range(0, 5)]
VAL_RUNS = ["run05"]
TEST_RUNS = [f"run{r:02d}" for r in range(6, 10)]


def train_supervised(X, y, seed=0):
    m = RandomForestClassifier(n_estimators=200, min_samples_leaf=3, class_weight="balanced_subsample",
                               n_jobs=-1, random_state=seed)
    return m.fit(X, y)


def train_unsupervised(X_normal, X_val_normal, target_fpr=0.01, seed=0):
    m = IsolationForest(n_estimators=300, contamination="auto", random_state=seed).fit(X_normal)
    thr = np.quantile(-m.score_samples(X_val_normal), 1 - target_fpr)   # threshold set on validation normals
    return m, thr


def binary_metrics(y_true, y_alert, meta):
    p, r, f1, _ = precision_recall_fscore_support(y_true, y_alert, average="binary", zero_division=0)
    normal = y_true == 0
    cell_hours = normal.sum() / 60.0
    fp = int((y_alert & normal).sum())
    benign = meta.benign_event.ne("") & normal
    return {"precision": p, "recall": r, "f1": f1, "false_alerts": fp,
            "fp_per_cell_hour": fp / cell_hours if cell_hours else 0.0,
            "benign_event_alert_rate": float(y_alert[benign].mean()) if benign.any() else 0.0}


def per_class_recall(labels, y_alert):
    out = {}
    for lab in sorted(set(labels) - {"normal"}):
        m = labels == lab
        out[lab] = float(y_alert[m].mean())
    return out


def episode_metrics(meta, y_alert, min_consecutive=1):
    """Episode detected if alerted for min_consecutive minutes in a row; time to detect in minutes."""
    res = []
    for ep, g in meta[meta.episode_id.ne("")].groupby("episode_id"):
        a = y_alert[g.index]
        run = np.convolve(a.astype(int), np.ones(min_consecutive, int), "valid") >= min_consecutive
        hit = np.flatnonzero(run)
        res.append({"episode_id": ep, "label": g.label.iloc[0], "detected": bool(len(hit)),
                    "ttd_min": int(hit[0] + min_consecutive - 1) if len(hit) else None})
    return pd.DataFrame(res)


def to_events(meta, alerts, proba_attack, pred_label, finding_class):
    """Merge consecutive alert minutes per cell into detection events (W9 event schema fields)."""
    ev = []
    m = meta.assign(alert=alerts, p=proba_attack, pred=pred_label)
    for (run, cell), g in m.groupby(["run_id", "cell"]):
        g = g[g.alert]
        if g.empty: continue
        brk = (g.minute.diff() != 1).cumsum()
        for _, s in g.groupby(brk):
            lab = s.pred.mode().iloc[0]
            truth = s.label[s.label != "normal"]
            ev.append({
                "event_id": f"{run}-{cell}-{int(s.minute.iloc[0]):04d}",
                "timestamp": str(s.timestamp.iloc[0]), "end": str(s.timestamp.iloc[-1]),
                "sensor_id": "lab-kpm-e2-api-collector", "asset": cell, "zone": "ran", "service": "near-rt-ric",
                "attack_scenario_id": truth.iloc[0] if len(truth) else "none", "ground_truth": int(len(truth) > 0),
                "technique": lab, "finding_class": finding_class.get(lab, "attack"),
                "confidence": round(float(s.p.mean()), 3), "minutes": int(len(s)),
                "detector": VERSION, "assertion": "automated", "simulation_flag": "synthetic",
            })
    return ev
