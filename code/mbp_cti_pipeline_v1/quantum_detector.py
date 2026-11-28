"""Quantum attack detector: gradient-boosted multi-class model, anomaly baseline, and the tests."""
import time
import numpy as np, pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import precision_recall_fscore_support, confusion_matrix, f1_score
from quantum_data import CLASSES, ATTACKS, ATTACK_PARAM_COLS, LEAK_COLS

VERSION = "mbp-quantum-detector-1.0"
ORDER = list(CLASSES)


def train(X, y, class_weight=None, seed=0, max_iter=300):
    m = HistGradientBoostingClassifier(max_iter=max_iter, learning_rate=0.1, max_leaf_nodes=63,
                                       early_stopping=True, validation_fraction=0.1, n_iter_no_change=15,
                                       class_weight=class_weight, random_state=seed)
    t = time.time(); m.fit(X, y); m.fit_seconds_ = round(time.time() - t, 1)
    return m


def p_attack(model, X):
    return 1 - model.predict_proba(X)[:, list(model.classes_).index("clean")]


def evaluate(model, X, y, alert_threshold=0.5):
    """Per-class and attack-vs-clean metrics. y: attack_type strings."""
    y = np.asarray(y); pred = model.predict(X); pa = p_attack(model, X)
    labels = [c for c in ORDER if c in set(y) | set(pred)]
    p, r, f, s = precision_recall_fscore_support(y, pred, labels=labels, zero_division=0)
    per_class = pd.DataFrame({"precision": p, "recall": r, "f1": f, "support": s}, index=labels)
    alert = pa >= alert_threshold; atk = y != "clean"
    bp, br, bf, _ = precision_recall_fscore_support(atk, alert, average="binary", zero_division=0)
    cm = pd.DataFrame(confusion_matrix(y, pred, labels=labels), index=labels, columns=labels)
    return {"accuracy": float((pred == y).mean()),
            "macro_f1": float(f1_score(y, pred, labels=labels, average="macro", zero_division=0)),
            "binary": {"precision": float(bp), "recall": float(br), "f1": float(bf),
                       "clean_false_alarm_rate": float(alert[~atk].mean())},
            "per_class": per_class, "confusion": cm}


def anomaly_baseline(X_train_clean, X_val_clean, target_fpr=0.01, seed=0, max_rows=200_000):
    """Isolation forest trained on clean jobs only; threshold set on validation clean jobs."""
    Xt = X_train_clean.sample(min(max_rows, len(X_train_clean)), random_state=seed)
    m = IsolationForest(n_estimators=200, random_state=seed, n_jobs=-1).fit(Xt)
    m.threshold_ = float(np.quantile(-m.score_samples(X_val_clean), 1 - target_fpr))
    return m


def anomaly_alert(m, X):
    return -m.score_samples(X) > m.threshold_


def binary_report(y, alert):
    y = np.asarray(y); atk = y != "clean"
    p, r, f, _ = precision_recall_fscore_support(atk, alert, average="binary", zero_division=0)
    return {"precision": float(p), "recall": float(r), "f1": float(f),
            "clean_false_alarm_rate": float(alert[~atk].mean()),
            "recall_by_class": {c: float(alert[y == c].mean()) for c in ATTACKS if (y == c).any()}}


def unseen_attack_test(Xtr, ytr, Xte, yte, anomaly=None, max_train=200_000, seed=0):
    """Retrain without one attack class at a time; how much of that class is still flagged?"""
    ytr, yte = np.asarray(ytr), np.asarray(yte); rng = np.random.default_rng(seed); out = {}
    a_iso = anomaly_alert(anomaly, Xte) if anomaly is not None else np.zeros(len(yte), bool)
    for c in ATTACKS:
        keep = np.flatnonzero(ytr != c)
        if len(keep) > max_train: keep = rng.choice(keep, max_train, replace=False)
        m = train(Xtr.iloc[keep], ytr[keep], seed=seed, max_iter=150)
        cls = yte == c; sup = p_attack(m, Xte[cls]) >= 0.5
        out[c] = {"supervised": float(sup.mean()), "hybrid": float((sup | a_iso[cls]).mean())}
    return pd.DataFrame(out).T


def leakage_demo(train_df, test_df, max_rows=100_000, seed=0):
    """Train on the excluded columns only, to show why they must not be used."""
    cols = [c for c in LEAK_COLS if c in train_df]
    tr = train_df.sample(min(max_rows, len(train_df)), random_state=seed)
    m = train(tr[cols], tr.attack_type.values, max_iter=100)
    return {"columns": cols, "accuracy_on_test": float((m.predict(test_df[cols]) == test_df.attack_type.values).mean())}


def threshold_for_fpr(model, X_val, y_val, target_fpr=0.05):
    """Alert threshold on P(attack) so that about target_fpr of validation clean jobs alert."""
    pa = p_attack(model, X_val[np.asarray(y_val) == "clean"])
    return float(np.quantile(pa, 1 - target_fpr))


def batch_detection(pa_val, y_val, pa_test, y_test, sizes=(1, 5, 10, 20), n_batches=2000,
                    target_fpr=0.01, seed=0):
    """Backend-level detection: average P(attack) over k jobs run on the same backend.

    Assumes an attacked backend affects every job in the batch (persistent tampering or noise).
    The batch threshold is set on validation clean batches; detection rates are on test batches.
    ">=" because many jobs score exactly 1.0; the measured clean false-alarm rate is reported per k.
    """
    rng = np.random.default_rng(seed); y_val, y_test = np.asarray(y_val), np.asarray(y_test)
    clean_v = pa_val[y_val == "clean"]; out = {}
    for k in sizes:
        thr = np.quantile(rng.choice(clean_v, (n_batches, k)).mean(1), 1 - target_fpr)
        row = {"threshold": float(thr),
               "clean_false_alarm_rate": float((rng.choice(pa_test[y_test == "clean"], (n_batches, k)).mean(1) >= thr).mean())}
        for c in ATTACKS:
            row[c] = float((rng.choice(pa_test[y_test == c], (n_batches, k)).mean(1) >= thr).mean())
        out[k] = row
    return pd.DataFrame(out).T


def importance(model, X, y, n=20_000, seed=0):
    from sklearn.inspection import permutation_importance
    idx = np.random.default_rng(seed).choice(len(X), min(n, len(X)), replace=False)
    r = permutation_importance(model, X.iloc[idx], np.asarray(y)[idx], n_repeats=3, random_state=seed,
                               scoring="f1_macro", n_jobs=1)
    return pd.Series(r.importances_mean, index=X.columns).sort_values(ascending=False)
