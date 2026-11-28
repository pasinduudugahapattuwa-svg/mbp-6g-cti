"""W10 runner: build dataset v1 and feature set, train and evaluate AI detector v1, run rule detectors.

Usage (folder of this file as working directory):
    python run_w10.py [--bundle path/to/w8_or_v1_1_bundle.json]
In Jupyter: import run_w10; run_w10.main()
Outputs: data/, results/ and figures/ next to this file.
"""
import argparse, json, os, time
import numpy as np, pandas as pd
import telemetry_sim as ts, features as fe, detector as dt, rules

FINDING = {k: v[1] for k, v in ts.ATTACKS.items()}


def main(bundle=None, out="."):
    t0 = time.time()
    for d in ("data", "results", "figures"): os.makedirs(os.path.join(out, d), exist_ok=True)
    raw = ts.simulate(10)
    iocs = fe.load_iocs(bundle)
    meta, X = fe.build_features(raw, iocs)
    raw.to_csv(os.path.join(out, "data/telemetry_v1.csv.gz"), index=False)
    pd.concat([meta, X], axis=1).to_csv(os.path.join(out, "data/features_v1.csv.gz"), index=False)

    tr, va, te = (meta.run_id.isin(r) for r in (dt.TRAIN_RUNS, dt.VAL_RUNS, dt.TEST_RUNS))
    y = meta.label.values
    R = {"dataset": {"rows": len(meta), "runs": 10, "cells_per_run": 6, "hours_per_run": 24,
                     "features": X.shape[1], "label_counts": meta.label.value_counts().to_dict(),
                     "benign_event_rows": meta.benign_event[meta.benign_event.ne("")].value_counts().to_dict(),
                     "split": {"train": dt.TRAIN_RUNS, "validation": dt.VAL_RUNS, "test": dt.TEST_RUNS},
                     "ioc_values_from_cti": sorted(iocs), "simulation_flag": "synthetic"}}

    # supervised model (primary)
    rf = dt.train_supervised(X[tr | va], y[tr | va])
    proba = rf.predict_proba(X[te]); classes = list(rf.classes_)
    p_attack = 1 - proba[:, classes.index("normal")]
    alert = p_attack >= 0.5
    pred = np.array(classes)[np.argmax(np.where(np.array(classes) == "normal", -1, proba), axis=1)]
    mte = meta[te].reset_index(drop=True); yb = mte.ground_truth.values.astype(bool)
    sup = dt.binary_metrics(yb, alert, mte)
    sup["per_class_recall"] = dt.per_class_recall(mte.label.values, alert)
    att = yb & alert
    sup["class_attribution_accuracy"] = float((pred[att] == mte.label.values[att]).mean())
    sup["per_run_f1"] = {r: dt.binary_metrics(yb[g], alert[g], mte[g].reset_index(drop=True))["f1"]
                         for r in dt.TEST_RUNS for g in [(mte.run_id == r).values]}
    ep = dt.episode_metrics(mte, alert, 1); ep2 = dt.episode_metrics(mte, alert, 2)
    sup["episodes"] = {"total": len(ep), "detected": int(ep.detected.sum()),
                       "detected_2_consecutive": int(ep2.detected.sum()),
                       "median_ttd_min": float(ep.ttd_min.dropna().median()),
                       "per_class_detected": ep.groupby("label").detected.agg(["sum", "count"]).astype(int).to_dict("index")}
    imp = pd.Series(rf.feature_importances_, index=X.columns).sort_values(ascending=False)
    sup["top_features"] = imp.head(12).round(4).to_dict()
    R["supervised_random_forest"] = sup

    # unsupervised baseline (normal data only)
    iso, thr = dt.train_unsupervised(X[tr & (meta.label == "normal")], X[va & (meta.label == "normal")])
    a_iso = (-iso.score_samples(X[te])) > thr
    uns = dt.binary_metrics(yb, a_iso, mte); uns["per_class_recall"] = dt.per_class_recall(mte.label.values, a_iso)
    uns["threshold_target_fpr_on_validation"] = 0.01
    R["unsupervised_isolation_forest"] = uns

    # hybrid: supervised OR unsupervised, unsupervised threshold at a stricter validation FPR
    hyb = {}
    vscore = -iso.score_samples(X[va & (meta.label == "normal")]); tscore = -iso.score_samples(X[te])
    for fpr in (0.01, 0.001):
        a = alert | (tscore > np.quantile(vscore, 1 - fpr))
        h = dt.binary_metrics(yb, a, mte); h["per_class_recall"] = dt.per_class_recall(mte.label.values, a)
        hyb[str(fpr)] = h
    R["hybrid_rf_or_iforest"] = hyb

    # unseen-attack test: retrain without one class, measure detection of that class
    unseen, unseen_hybrid = {}, {}
    a_iso_strict = tscore > np.quantile(vscore, 1 - 0.001)
    for lab in ts.ATTACKS:
        keep = (tr | va) & (meta.label != lab)
        m = dt.train_supervised(X[keep], y[keep])
        pa = 1 - m.predict_proba(X[te])[:, list(m.classes_).index("normal")]
        cls = mte.label.values == lab
        unseen[lab] = float((pa[cls] >= 0.5).mean())
        unseen_hybrid[lab] = float(((pa >= 0.5) | a_iso_strict)[cls].mean())
    R["unseen_attack_recall_supervised"] = unseen
    R["unseen_attack_recall_hybrid_fpr0.001"] = unseen_hybrid

    # rule and statistical detectors
    norm = lambda mask: X.loc[mask & (meta.label == "normal").values, rules.KPM_PLUS].reset_index(drop=True)
    R["ai1_poisoning_drift"] = {"raw_kpm": rules.evaluate_drift(norm(tr), norm(va), norm(te), cols=rules.KPM),
                                "kpm_plus_consistency": rules.evaluate_drift(norm(tr), norm(va), norm(te), cols=rules.KPM_PLUS)}
    R["ai2_ai6_integrity"] = rules.integrity_test()
    R["q1_downgrade_rule"] = rules.evaluate_downgrade()
    R["posture_scan"] = [dict(zip(["asset", "class", "finding"], f)) for f in rules.posture_scan(rules.test_inventory())]

    # detection events for W11
    events = dt.to_events(mte, alert, p_attack, pred, FINDING)
    with open(os.path.join(out, "results/detections_v1.jsonl"), "w") as fh:
        for e in events: fh.write(json.dumps(e) + "\n")
    R["detection_events"] = {"count": len(events), "true": int(sum(e["ground_truth"] for e in events)),
                             "false": int(sum(1 - e["ground_truth"] for e in events)),
                             "behaviour_findings": int(sum(e["finding_class"] == "behaviour" for e in events))}
    R["runtime_s"] = round(time.time() - t0, 1)
    json.dump(R, open(os.path.join(out, "results/w10_results.json"), "w"), indent=2, default=float)
    figures(R, out)
    return R


def figures(R, out):
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    labs = list(R["supervised_random_forest"]["per_class_recall"])
    names = {"rogue_xapp_e2": "Rogue xApp (C-1)", "evasion": "Evasion (AI-3)", "model_extraction": "Extraction (AI-4)",
             "model_abuse": "Model abuse (AI-5)", "ml_dos": "ML DoS (AI-7)", "pqc_abnormal": "Abnormal PQC (Q-3)",
             "bulk_capture": "Bulk capture (Q-5)"}
    x = np.arange(len(labs)); w = 0.27
    fig, ax = plt.subplots(figsize=(11, 4.6), dpi=150)
    series = [("Supervised (all classes seen)", R["supervised_random_forest"]["per_class_recall"], "#14213D"),
              ("Supervised, class unseen in training", R["unseen_attack_recall_supervised"], "#A4491A"),
              ("Hybrid, class unseen in training", R["unseen_attack_recall_hybrid_fpr0.001"], "#8FA3BF")]
    for i, (n, d, col) in enumerate(series):
        b = ax.bar(x + (i - 1) * w, [d[l] for l in labs], w, label=n, color=col)
        ax.bar_label(b, labels=[f"{d[l]:.2f}" for l in labs], fontsize=7, padding=2)
    ax.set_xticks(x, [names[l] for l in labs], fontsize=9); ax.set_ylim(0, 1.12); ax.set_ylabel("Recall (minutes detected)")
    ax.spines[["top", "right"]].set_visible(False); ax.legend(frameon=False, fontsize=9, ncol=3, loc="lower center", bbox_to_anchor=(0.5, 1.0))
    fig.tight_layout(); fig.savefig(os.path.join(out, "figures/recall_by_class.png")); plt.close(fig)

    imp = R["supervised_random_forest"]["top_features"]
    fig, ax = plt.subplots(figsize=(8, 4.2), dpi=150)
    ax.barh(list(imp)[::-1], list(imp.values())[::-1], color="#14213D")
    ax.set_xlabel("Importance (mean decrease in impurity)"); ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout(); fig.savefig(os.path.join(out, "figures/feature_importance.png")); plt.close(fig)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--bundle"); a = ap.parse_args()
    R = main(a.bundle)
    print(json.dumps({k: R[k] for k in ("supervised_random_forest", "unsupervised_isolation_forest")}, indent=1, default=float)[:3000])
