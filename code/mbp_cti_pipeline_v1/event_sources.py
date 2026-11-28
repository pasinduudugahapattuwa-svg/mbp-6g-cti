"""Detection event sources for the pipeline, and ground-truth evaluation helpers.

oran_events():    detector v1 events (W10) with all IPs and domains contacted in each event window, rebuilt from the
                  seeded O-RAN telemetry simulator (same seeds as W10, so the values are exactly those the detector saw).
quantum_stream(): detector v2 (quantum) run on a simulated backend job stream: windows of k jobs; a window becomes an
                  event when the mean P(attack) passes the batch threshold set on validation clean windows.
"""
import json, re
import numpy as np, pandas as pd
import telemetry_sim as ts
import quantum_data as qd

IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _run_seed(run): return 1000 + int(run[3:])


def oran_events(path):
    evs = [json.loads(l) for l in open(path) if l.strip()]
    runs = sorted({e["event_id"].split("-")[0] for e in evs})
    tele = {r: ts.simulate_run(r, _run_seed(r)) for r in runs}
    benign = set(); episodes = []
    for r, d in tele.items():
        benign |= {p for ps in d.loc[d.label == "normal", "peers"] for p in str(ps).split(";")}
        for ep, g in d[d.episode_id.ne("")].groupby("episode_id"):
            episodes.append({"episode_id": ep, "run": r, "cell": g.cell.iloc[0], "label": g.label.iloc[0],
                             "start": int(g.minute.min()), "end": int(g.minute.max())})
    out = []
    for e in evs:
        run, rest = e["event_id"].split("-", 1); cell, m0 = rest.rsplit("-", 1); m0 = int(m0)
        m1 = m0 + int(e["minutes"]) - 1; d = tele[run]
        win = d[(d.cell == cell) & d.minute.between(m0, m1)]
        vals = sorted({p for ps in win.peers for p in str(ps).split(";")})
        eps = sorted(set(win.episode_id) - {""})
        out.append({**e, "site": f"lab-site-{run[3:]}", "asset": f"{run}:{cell}",
                    "observables": [{"type": "ipv4-addr" if IP.match(v) else "domain-name", "value": v} for v in vals],
                    "episode_ids": eps})
    out.sort(key=lambda x: (x["timestamp"], x["event_id"]))
    return out, benign, pd.DataFrame(episodes)


def batch_threshold(pa_val, y_val, k=20, target_fpr=0.01, n=4000, seed=0):
    rng = np.random.default_rng(seed); clean = pa_val[np.asarray(y_val) == "clean"]
    return float(np.quantile(rng.choice(clean, (n, k)).mean(1), 1 - target_fpr))


def quantum_stream(proba_te, classes, y_te, threshold, k=20, segments_per_class=6, seed=0,
                   start="2026-11-25T00:00:00Z", window_min=10, detector="mbp-quantum-detector-1.0"):
    """Simulated backend: clean stretches (6-12 windows) alternate with attack stretches (3-6 windows) of one class."""
    rng = np.random.default_rng(seed); y_te = np.asarray(y_te); classes = list(classes)
    ci = classes.index("clean"); att = [i for i, c in enumerate(classes) if c != "clean"]
    pa = 1 - proba_te[:, ci]; by_class = {c: np.flatnonzero(y_te == c) for c in classes}
    order = [c for c in qd.ATTACKS for _ in range(segments_per_class)]; rng.shuffle(order)
    t0 = pd.Timestamp(start); w = 0; windows, events, segs = [], [], []
    for s, c in enumerate(order):
        for label, n in (("clean", int(rng.integers(6, 13))), (c, int(rng.integers(3, 7)))):
            segs.append({"segment": len(segs), "label": label, "first_window": w, "last_window": w + n - 1})
            for _ in range(n):
                idx = rng.choice(by_class[label], k, replace=True)
                score = float(pa[idx].mean()); flagged = score >= threshold
                tech = classes[att[int(np.argmax(proba_te[idx][:, att].mean(0)))]]
                windows.append({"window": w, "segment": len(segs) - 1, "label": label, "score": score,
                                "flagged": flagged, "technique": tech})
                if flagged:
                    ts0 = t0 + pd.Timedelta(minutes=window_min * w)
                    events.append({"event_id": f"qwin-{w:04d}", "timestamp": str(ts0),
                                   "end": str(ts0 + pd.Timedelta(minutes=window_min)), "sensor_id": "quantum-job-log",
                                   "site": "quantum-lab", "asset": "quantum-backend-1", "zone": "quantum", "service": "qml-backend",
                                   "technique": tech, "finding_class": qd.CLASSES[tech][2], "confidence": round(score, 3),
                                   "jobs": k, "detector": f"{detector}+batch{k}", "assertion": "automated",
                                   "simulation_flag": "synthetic", "ground_truth": int(label != "clean"),
                                   "attack_scenario_id": label, "segment": len(segs) - 1})
                w += 1
    return events, pd.DataFrame(windows), pd.DataFrame(segs)


# ------------------------------------------------------------------ evaluation against ground truth
def eval_oran(pipe, events, episodes):
    """Episodes covered, incidents per detected episode, false incidents."""
    inc_eps, false_inc = {}, 0
    for st in pipe.inc.values():
        if st["family"] == "quantum": continue
        eps = {ep for e in st["events"] for ep in e.get("episode_ids", [])}
        inc_eps[st["id"]] = eps; false_inc += int(not eps)
    covered = set().union(*inc_eps.values()) if inc_eps else set()
    per_ep = pd.Series([sum(ep in v for v in inc_eps.values()) for ep in covered])
    return {"events": len(events), "episodes_in_test_runs": len(episodes), "episodes_with_incident": len(covered),
            "incidents": len(inc_eps), "false_incidents": false_inc,
            "incidents_per_detected_episode_mean": float(per_ep.mean()) if len(per_ep) else 0.0,
            "episodes_split_over_2plus_incidents": int((per_ep > 1).sum())}


def eval_quantum(pipe, windows, segs):
    att = segs[segs.label != "clean"]; q = [st for st in pipe.inc.values() if st["family"] == "quantum"]
    seg_of = {e["event_id"]: e["segment"] for st in q for e in st["events"]}
    hits = {s: [] for s in att.segment}; false_inc = 0
    for st in q:
        ss = {seg_of[e["event_id"]] for e in st["events"]} & set(hits)
        for s in ss: hits[s].append(st["technique"])
        false_inc += int(not ss)
    rows = []
    for _, r in att.iterrows():
        h = hits[r.segment]
        rows.append({"label": r.label, "detected": bool(h), "incidents": len(h),
                     "technique_correct": bool(h) and r.label in h})
    df = pd.DataFrame(rows)
    clean_w = windows[windows.label == "clean"]
    return {"attack_segments": len(df), "segments_detected": int(df.detected.sum()),
            "segments_with_correct_technique": int(df.technique_correct.sum()),
            "incidents": len(q), "false_incidents": false_inc,
            "clean_windows": len(clean_w), "clean_windows_flagged": int(clean_w.flagged.sum()),
            "per_class": df.groupby("label").agg(segments=("detected", "size"), detected=("detected", "sum"),
                                                 technique_correct=("technique_correct", "sum"),
                                                 incidents=("incidents", "sum")).astype(int).to_dict("index")}
