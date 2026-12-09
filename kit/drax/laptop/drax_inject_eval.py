#!/usr/bin/env python3
"""Trace-driven evaluation of the dRAX state detector on REAL recordings (W13/W15, no testbed changes needed).

Attack and fault scenarios are injected into COPIES of recorded dRAX sensor output (state.jsonl / config.jsonl),
the sensor's flag logic is re-applied, the detector is replayed record by record exactly as in live operation, and
detections are scored against the injected ground truth. The live testbed and its Kafka bus are never touched.

  scenarios  mixed scenario set on every recording -> precision / recall / F1 / time-to-detect per technique,
             plus false alarms per hour on the unmodified recordings (optionally detector v0.1 vs v0.2)
  evasion    detection rate vs attack duration / rate (where the detector's thresholds can be evaded)
  poison     baseline-poisoning attack on the learned profile, and the min-support defence

  python drax_inject_eval.py scenarios --runs data\\live data\\live2 data\\live3 --profile data\\drax_profile.json --out results\\scenarios --compare drax_state_detector_v01.py
  python drax_inject_eval.py evasion   --runs data\\live data\\live2 data\\live3 --profile data\\drax_profile.json --out results\\evasion
  python drax_inject_eval.py poison    --baseline data\\baseline2 --runs data\\live data\\live2 data\\live3 --out results\\poison
"""
import argparse, copy, csv, importlib.util, json, os, random, statistics, sys, time, datetime as dt
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
P = "/accelleran-cw-ran:cw-ran/du[name='{c}']"
ROGUE = ("0-299", {"tla": "192.168.60.99", "state": "OPERATIONAL", "cells": {"9": "ACTIVATED"}})
ATTACK_DIGEST = "a77ac4e70bad"          # the attacker's configuration content (keyed digest stand-in)
NEW_PATH = P.format(c="cell-3") + "/served-cell[local-cell-id='3']/mbp-injected-parameter"

# variant -> (technique, asset or None = from the DU chosen)
VARIANTS = {"du_down": "ran_node_outage", "cell_lock": "ran_node_outage", "du_vanish": "ran_node_outage",
            "rogue_du": "rogue_ran_node", "cfg_content": "oran_config_change", "cfg_newkey": "oran_config_change",
            "cfg_burst": "oran_config_burst", "beacon_loss": "ran_mgmt_loss", "cu_silence": "ran_mgmt_loss"}
TECHS = ["ran_node_outage", "rogue_ran_node", "oran_config_change", "oran_config_burst", "ran_mgmt_loss"]


def load_detector(path):
    spec = importlib.util.spec_from_file_location(os.path.splitext(os.path.basename(path))[0], path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


def read_jsonl(p):
    with open(p, encoding="utf-8") as f: return [json.loads(l) for l in f if l.strip()]


def load_run(d):
    st, cf = read_jsonl(os.path.join(d, "state.jsonl")), read_jsonl(os.path.join(d, "config.jsonl"))
    cfi = {round(r["t"], 1): r for r in cf}
    win = []
    for r in st:
        age = r.get("beacon_age_s")
        c = cfi.get(round(r["t"], 1), {"changes": []})
        win.append({"t": r["t"], "age": age, "fresh": copy.deepcopy(r.get("dus", {})) if age is not None and age < 5 else None,
                    "changes": copy.deepcopy(c.get("changes", []))})
    return win


# ---------------------------------------------------------------- sensor flag logic (same as drax_state_sensor.State)
class State:
    def __init__(self, gone):
        self.gone, self.known, self.last_seen, self.prev = gone, set(), {}, {}

    def update(self, dus, t):
        flags = {"du_new": [], "du_down": [], "cell_down": []}
        first = not self.known
        for name, d in dus.items():
            if not first and name not in self.known: flags["du_new"].append(name)
            p = self.prev.get(name)
            if p and p["state"] == "OPERATIONAL" and d["state"] != "OPERATIONAL": flags["du_down"].append(name)
            for pci, st in d["cells"].items():
                if p and p["cells"].get(pci) == "ACTIVATED" and st != "ACTIVATED": flags["cell_down"].append(f"{name}/pci{pci}")
            self.known.add(name); self.last_seen[name] = t; self.prev[name] = d
        return flags

    def missing(self, t):
        return [n for n in sorted(self.known) if t - self.last_seen.get(n, t) > self.gone]


def to_records(win, gone=30):
    st, dus, t_beacon, S, C = State(gone), {}, None, [], []
    for w in win:
        t = w["t"]
        if w["fresh"] is not None:
            flags, dus = st.update(w["fresh"], t), w["fresh"]
            t_beacon = t - (w["age"] if w["age"] is not None and w["age"] < 5 else 0.5)
        else:
            flags = {"du_new": [], "du_down": [], "cell_down": []}
        flags["du_gone"] = st.missing(t)
        S.append({"t": t, "beacon_age_s": None if t_beacon is None else round(t - t_beacon, 1), "n_du": len(dus),
                  "n_du_operational": sum(d["state"] == "OPERATIONAL" for d in dus.values()), **flags, "dus": dus})
        C.append({"t": t, "changes": w["changes"]})
    return S, C


# ---------------------------------------------------------------- injections (modify window copies in place)
def windows_between(win, t0, t1): return [w for w in win if t0 <= w["t"] < t1]


def inject(win, variant, t0, dur, rng, param=None):
    """Apply one scenario instance; returns (technique, asset)."""
    ws = windows_between(win, t0, t0 + dur) or [w for w in win if w["t"] >= t0][:1]   # at least one window
    dus = sorted({d for w in win if w["fresh"] for d in w["fresh"]} - {ROGUE[0], "0-298"}) or ["0-238"]
    du = rng.choice(dus)
    if variant in ("du_down", "cell_lock", "du_vanish"):
        for w in ws:
            if w["fresh"] is None or du not in w["fresh"]: continue
            if variant == "du_down": w["fresh"][du]["state"] = "DISABLED"
            elif variant == "cell_lock":
                for pci in w["fresh"][du]["cells"]: w["fresh"][du]["cells"][pci] = "DEACTIVATED"
            else: del w["fresh"][du]
        return VARIANTS[variant], f"du-{du}"
    if variant == "rogue_du":
        for w in ws:
            if w["fresh"] is not None: w["fresh"][ROGUE[0]] = copy.deepcopy(ROGUE[1])
        return VARIANTS[variant], f"du-{ROGUE[0]}"
    if variant == "cfg_content":
        dig = param or "%012x" % rng.getrandbits(48)
        for w in ws:
            for e in w["changes"]:
                if e.get("du") == "cell-3" and e.get("digest") and "served-cell" in e.get("path", ""): e["digest"] = dig
        return VARIANTS[variant], "cell-3"
    if variant == "cfg_newkey":
        for w in ws[:1]:
            w["changes"].append({"type": "UpdateContainerRequest", "du": "cell-3", "path": param or NEW_PATH,
                                 "digest": "%012x" % rng.getrandbits(48), "n": 1})
        return VARIANTS[variant], "cell-3"
    if variant == "cfg_burst":
        k = param or rng.randint(5, 20)
        for w in ws:
            for e in w["changes"]:
                if e.get("du") == "cell-4" and e.get("path") == P.format(c="cell-4"): e["n"] = k
        return VARIANTS[variant], "cell-4"
    if variant == "mimicry":                # raise an existing digest-less message stream to `param` per window
        for w in ws:
            hit = [e for e in w["changes"] if e["type"] == "InstanceScalerIndication"]
            if hit: hit[0]["n"] = param
            else: w["changes"].append({"type": "InstanceScalerIndication", "du": None, "path": "", "digest": None, "n": param})
        return "oran_config_burst", "drax-ric-1"
    if variant == "beacon_loss":
        for w in ws: w["changes"] = [e for e in w["changes"] if e["type"] not in ("CwBeaconInfo", "CwRanBeaconInfo")]
        return VARIANTS[variant], "drax-ric-1"
    if variant == "cu_silence":
        for w in ws: w["fresh"] = None
        return VARIANTS[variant], "drax-ric-1"
    raise ValueError(variant)


def durations(variant, rng):
    if variant in ("cfg_newkey",): return 5
    if variant == "cfg_burst": return 5 * rng.randint(1, 3)
    return rng.choice(range(60, 301, 5))


# ---------------------------------------------------------------- detector replay + scoring
def epoch(iso): return dt.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S+00:00").replace(tzinfo=dt.timezone.utc).timestamp()


def run_detector(mod, S, C, prof, run, burst=3, silent=30):
    """Replay as live operation (one poll per sensor window). Works with detector v0.1 and v0.2."""
    if hasattr(mod, "replay"): return mod.replay(S, C, prof, run, burst, silent)
    last, done, out = {"state": S[0]["t"], "beacon": S[0]["t"]}, set(), []
    for s, c in zip(S, C):
        ev = mod.check_state(s, prof, run) + mod.check_config(c, prof, run, burst)
        if s.get("beacon_age_s") is not None and s["beacon_age_s"] < silent: last["state"] = s["t"]
        if any(e["type"] in mod.BEACONS for e in c.get("changes", [])): last["beacon"] = c["t"]
        for what, tl in last.items():
            if s["t"] - tl > silent:
                ev.append(mod.event("ran_mgmt_loss", tl, s["t"], "drax-ric-1", run, {"what": f"no_{what}_for_s", "s": round(s["t"] - tl)}))
        for e in ev:
            key = (e["technique"], e["asset"], e["detail"].get("what"), e["detail"].get("path"), e["timestamp"][:16])
            if key not in done: done.add(key); out.append(e)
    return out


def match(events, truth, slack=60):
    """Assign events to instances (same technique + asset, event end within [start, end + slack])."""
    for i in truth: i.update(detected=False, ttd=None, n_events=0, other=[])
    fps = []
    for e in events:
        te, hit = epoch(e["end"]), None
        for i in truth:
            if i["technique"] == e["technique"] and i["asset"] == e["asset"] and i["t0"] - 5 <= te <= i["t0"] + i["dur"] + slack:
                hit = i; break
        if hit:
            hit["n_events"] += 1
            if not hit["detected"] or te - hit["t0"] < hit["ttd"]: hit["ttd"] = max(0.0, te - hit["t0"])
            hit["detected"] = True
        else:
            near = [i for i in truth if i["t0"] - 5 <= te <= i["t0"] + i["dur"] + slack]
            for i in near: i["other"].append(e["technique"])
            fps.append(dict(e, during=near[0]["variant"] if near else None))
    return fps


def summarise(truth, events, fps, hours):
    res = {}
    for tech in TECHS:
        inst = [i for i in truth if i["technique"] == tech]
        ev = [e for e in events if e["technique"] == tech]; fp = [e for e in fps if e["technique"] == tech]
        tp_ev = len(ev) - len(fp); det = sum(i["detected"] for i in inst)
        prec = tp_ev / len(ev) if ev else (1.0 if not inst else 0.0)
        rec = det / len(inst) if inst else None
        f1 = (2 * prec * rec / (prec + rec)) if rec and prec + rec else (0.0 if inst else None)
        ttd = [i["ttd"] for i in inst if i["detected"]]
        res[tech] = {"instances": len(inst), "detected": det, "recall": rec, "events": len(ev), "false_events": len(fp),
                     "precision": prec, "f1": f1, "ttd_median_s": statistics.median(ttd) if ttd else None,
                     "ttd_p95_s": sorted(ttd)[int(0.95 * (len(ttd) - 1))] if ttd else None,
                     "false_events_during_other_scenarios": sum(1 for e in fp if e["during"]),
                     "false_events_outside_scenarios": sum(1 for e in fp if not e["during"])}
    f1s = [v["f1"] for v in res.values() if v["f1"] is not None]
    allinst = len(truth); alldet = sum(i["detected"] for i in truth)
    res["_overall"] = {"instances": allinst, "detected": alldet, "recall": alldet / allinst if allinst else None,
                       "events": len(events), "false_events": len(fps),
                       "precision": (len(events) - len(fps)) / len(events) if events else None,
                       "macro_f1": sum(f1s) / len(f1s) if f1s else None, "hours": round(hours, 2),
                       "false_events_per_hour": round(len(fps) / hours, 3) if hours else None}
    return res


def variant_table(truth):
    out = {}
    for v in sorted({i["variant"] for i in truth}):
        inst = [i for i in truth if i["variant"] == v]; ttd = [i["ttd"] for i in inst if i["detected"]]
        out[v] = {"instances": len(inst), "detected": sum(i["detected"] for i in inst),
                  "recall": sum(i["detected"] for i in inst) / len(inst),
                  "ttd_median_s": statistics.median(ttd) if ttd else None,
                  "also_raised": dict(sorted(((t, sum(t in i["other"] for i in inst)) for t in {x for i in inst for x in i["other"]})))}
    return out


def place(win, variants, rng, spacing, lead=300, tail=600):
    t_first, t_last = win[0]["t"] + lead, win[-1]["t"] - tail
    t, plan, order = t_first, [], []
    while t < t_last:
        if not order: order = list(variants); rng.shuffle(order)
        plan.append((order.pop(), t)); t += spacing + rng.uniform(-spacing / 5, spacing / 5)
    return plan


def write_csv(path, rows, cols):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore"); w.writeheader(); w.writerows(rows)


def fmt(x, n=3): return "-" if x is None else (f"{x:.{n}f}" if isinstance(x, float) else str(x))


def print_table(title, res):
    print(f"\n{title}")
    print(f"  {'technique':20s} {'inst':>5s} {'det':>5s} {'recall':>7s} {'events':>7s} {'false':>6s} {'precision':>9s} {'F1':>6s} {'TTD med':>8s} {'TTD p95':>8s}")
    for t in TECHS:
        r = res[t]
        print(f"  {t:20s} {r['instances']:5d} {r['detected']:5d} {fmt(r['recall']):>7s} {r['events']:7d} {r['false_events']:6d} "
              f"{fmt(r['precision']):>9s} {fmt(r['f1']):>6s} {fmt(r['ttd_median_s'], 0):>8s} {fmt(r['ttd_p95_s'], 0):>8s}")
    o = res["_overall"]
    print(f"  {'overall':20s} {o['instances']:5d} {o['detected']:5d} {fmt(o['recall']):>7s} {o['events']:7d} {o['false_events']:6d} "
          f"{fmt(o['precision']):>9s} {fmt(o['macro_f1']):>6s}   (macro F1; {o['hours']} h of recordings, "
          f"{fmt(o['false_events_per_hour'])} false events/h)")


# ---------------------------------------------------------------- commands
def cmd_scenarios(a):
    os.makedirs(a.out, exist_ok=True)
    prof = json.load(open(a.profile)); dets = {"v0.2": load_detector(a.detector)}
    if a.compare: dets["v0.1"] = load_detector(a.compare)
    runs = {os.path.basename(os.path.normpath(r)): load_run(r) for r in a.runs}
    hours_rec = sum((w[-1]["t"] - w[0]["t"]) / 3600 for w in runs.values())
    summary = {"recordings": {k: {"windows": len(w), "hours": round((w[-1]["t"] - w[0]["t"]) / 3600, 2)} for k, w in runs.items()},
               "seeds": a.seeds, "spacing_s": a.spacing, "profile": a.profile}
    # 1) quiet: unmodified recordings
    for name, mod in dets.items():
        q = []
        for rn, win in runs.items():
            S, C = to_records(copy.deepcopy(win)); q += run_detector(mod, S, C, prof, rn, a.burst)
        summary[f"quiet_{name}"] = {"hours": round(hours_rec, 2), "events": len(q), "events_per_hour": round(len(q) / hours_rec, 3),
                                    "by_technique": dict(sorted(((t, sum(e["technique"] == t for e in q)) for t in {e["technique"] for e in q})))}
    # 2) injected scenarios
    for name, mod in dets.items():
        truth, events, fps = [], [], []
        for seed in range(a.seeds):
            for rn, base in runs.items():
                rng = random.Random(f"{seed}-{rn}"); win = copy.deepcopy(base); tr = []
                for variant, t0 in place(win, list(VARIANTS), rng, a.spacing):
                    dur = durations(variant, rng); tech, asset = inject(win, variant, t0, dur, rng)
                    tr.append({"run": rn, "seed": seed, "variant": variant, "technique": tech, "asset": asset, "t0": t0, "dur": dur})
                S, C = to_records(win); ev = run_detector(mod, S, C, prof, f"{rn}-s{seed}", a.burst)
                fps += match(ev, tr); truth += tr; events += ev
        res = summarise(truth, events, fps, hours_rec * a.seeds)
        summary[f"scenarios_{name}"] = res; summary[f"variants_{name}"] = variant_table(truth)
        print_table(f"Detector {name} - injected scenarios on real recordings ({len(truth)} instances, {a.seeds} seed(s))", res)
        print(f"  quiet recordings ({summary[f'quiet_{name}']['hours']} h): {summary[f'quiet_{name}']['events']} events")
        if name == "v0.2":
            write_csv(os.path.join(a.out, "instances.csv"), truth, ["run", "seed", "variant", "technique", "asset", "t0", "dur", "detected", "ttd", "n_events", "other"])
            write_csv(os.path.join(a.out, "false_events.csv"), fps, ["event_id", "technique", "asset", "timestamp", "during", "detail"])
    print("\nPer scenario variant (v0.2): recall, median TTD, other techniques raised during the instance")
    for v, r in summary["variants_v0.2"].items():
        print(f"  {v:12s} {r['detected']:4d}/{r['instances']:<4d} recall {r['recall']:.3f}  TTD {fmt(r['ttd_median_s'], 0):>4s} s  also {r['also_raised'] or '-'}")
    json.dump(summary, open(os.path.join(a.out, "scenarios_summary.json"), "w"), indent=1)
    print(f"\n-> {os.path.join(a.out, 'scenarios_summary.json')}, instances.csv, false_events.csv")


def cmd_evasion(a):
    os.makedirs(a.out, exist_ok=True)
    prof = json.load(open(a.profile)); mod = load_detector(a.detector)
    runs = {os.path.basename(os.path.normpath(r)): load_run(r) for r in a.runs}
    sweeps = {"du_vanish (DU disappears; s)": ("du_vanish", [10, 20, 30, 35, 40, 45, 60, 120]),
              "cu_silence (no CU state; s)": ("cu_silence", [10, 20, 30, 35, 40, 60]),
              "beacon_loss (no cell-wrapper beacons; s)": ("beacon_loss", [10, 20, 30, 35, 40, 60]),
              "cfg_content (config changed then reverted; s)": ("cfg_content", [5, 10, 30]),
              "cfg_burst (updates per 5 s window on one path)": ("cfg_burst", [2, 3, 4, 5, 8]),
              "mimicry (existing digest-less message stream, per window)": ("mimicry", [2, 3, 4, 6])}
    out = {}
    for label, (variant, values) in sweeps.items():
        out[label] = {}
        for v in values:
            truth = []
            for rn, base in runs.items():
                rng = random.Random(f"ev-{variant}-{v}-{rn}"); win = copy.deepcopy(base); tr = []
                for _, t0 in place(win, [variant], rng, a.spacing)[: a.per_value]:
                    if variant in ("cfg_burst", "mimicry"): dur, param = 5, v
                    else: dur, param = v, None
                    tech, asset = inject(win, variant, t0, dur, rng, param)
                    tr.append({"variant": variant, "technique": tech, "asset": asset, "t0": t0, "dur": dur})
                S, C = to_records(win); match(run_detector(mod, S, C, prof, rn, a.burst), tr); truth += tr
            det = sum(i["detected"] for i in truth)
            out[label][str(v)] = {"instances": len(truth), "detected": det, "rate": round(det / len(truth), 3) if truth else None}
        print(f"{label:58s} " + "  ".join(f"{k}:{r['rate']:.2f}" for k, r in out[label].items()))
    json.dump(out, open(os.path.join(a.out, "evasion_summary.json"), "w"), indent=1)
    print(f"-> {os.path.join(a.out, 'evasion_summary.json')}  (rate = share of instances detected; thresholds: --gone 30 s, --silent 30 s, --burst {a.burst:g}x)")


def cmd_poison(a):
    os.makedirs(a.out, exist_ok=True)
    mod = load_detector(a.detector)
    base = load_run(a.baseline); bS, bC = to_records(copy.deepcopy(base))
    runs = {os.path.basename(os.path.normpath(r)): load_run(r) for r in a.runs}
    hours = sum((w[-1]["t"] - w[0]["t"]) / 3600 for w in runs.values())
    attacks = {"config content (attacker's value)": ("cfg_content", ATTACK_DIGEST),
               "rogue DU": ("rogue_du", None), "new config parameter": ("cfg_newkey", NEW_PATH)}
    supports = [0.0] + a.supports

    def quiet_fa(prof):
        n = 0
        for rn, win in runs.items():
            S, C = to_records(copy.deepcopy(win)); n += len(run_detector(mod, S, C, prof, rn))
        return round(n / hours, 3)

    def recall(prof, variant, param, control=False):
        truth = []
        for rn, b in runs.items():
            rng = random.Random(f"po-{variant}-{rn}-{control}"); win = copy.deepcopy(b); tr = []
            for _, t0 in place(win, [variant], rng, a.spacing)[: a.per_value]:
                dur = 5 if variant == "cfg_newkey" else 120
                p = None if control else param
                if control and variant == "cfg_newkey": p = NEW_PATH + "-other"
                tech, asset = inject(win, variant, t0, dur, rng, p)
                if control and variant == "rogue_du":       # a different rogue DU name
                    for w in windows_between(win, t0, t0 + dur):
                        if w["fresh"] and ROGUE[0] in w["fresh"]: w["fresh"]["0-298"] = w["fresh"].pop(ROGUE[0])
                    asset = "du-0-298"
                tr.append({"variant": variant, "technique": tech, "asset": asset, "t0": t0, "dur": dur})
            S, C = to_records(win); match(run_detector(mod, S, C, prof, rn), tr); truth += tr
        return round(sum(i["detected"] for i in truth) / len(truth), 3)

    clean = {s: mod.build_profile(bS, bC, 3, s) for s in supports}
    out = {"baseline_windows": len(base), "quiet_false_events_per_hour": {str(s): quiet_fa(p) for s, p in clean.items()}, "attacks": {}}
    print(f"defence cost - false events/h on the clean recordings ({hours:.1f} h) by min-support: {out['quiet_false_events_per_hour']}")
    for label, (variant, param) in attacks.items():
        out["attacks"][label] = {}
        print(f"\n{label}: recall of the SAME attack later (and of a different one) by poisoned windows K and min-support")
        print(f"  {'K windows':>10s} {'share':>7s} " + " ".join(f"{('s=' + str(s)):>10s}" for s in supports) + "   different attack (s=0)")
        for K in [0] + a.poison_windows:
            win = copy.deepcopy(base)
            if K:
                rng = random.Random(f"poison-{variant}-{K}"); t0 = win[len(win) // 3]["t"]
                if variant == "cfg_newkey":
                    for w in win[len(win) // 3: len(win) // 3 + K]:
                        w["changes"].append({"type": "UpdateContainerRequest", "du": "cell-3", "path": NEW_PATH, "digest": "%012x" % rng.getrandbits(48), "n": 1})
                else:
                    inject(win, variant, t0, K * 5, rng, param)
            S, C = to_records(win)
            row = {}
            for s in supports:
                row[str(s)] = recall(mod.build_profile(S, C, 3, s), variant, param)
            row["different_attack_s0"] = recall(mod.build_profile(S, C, 3, 0.0), variant, param, control=True)
            out["attacks"][label][str(K)] = row
            print(f"  {K:10d} {K / len(base):7.1%} " + " ".join(f"{row[str(s)]:10.2f}" for s in supports) + f"   {row['different_attack_s0']:.2f}")
    json.dump(out, open(os.path.join(a.out, "poison_summary.json"), "w"), indent=1)
    print(f"\n-> {os.path.join(a.out, 'poison_summary.json')}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n in ("scenarios", "evasion", "poison"):
        p = sub.add_parser(n); p.add_argument("--runs", nargs="+", required=True); p.add_argument("--out", required=True)
        p.add_argument("--detector", default=os.path.join(HERE, "drax_state_detector.py"))
        p.add_argument("--spacing", type=float, default=600, help="seconds between injected instances")
        if n != "poison":
            p.add_argument("--profile", required=True)
            p.add_argument("--burst", type=float, default=3, help="detector burst factor (x profile maximum per window)")
    sub.choices["scenarios"].add_argument("--seeds", type=int, default=3)
    sub.choices["scenarios"].add_argument("--compare", help="older detector file to compare (e.g. drax_state_detector_v01.py)")
    sub.choices["evasion"].add_argument("--per-value", type=int, default=10, help="instances per value and recording")
    sub.choices["poison"].add_argument("--baseline", required=True)
    sub.choices["poison"].add_argument("--per-value", type=int, default=10)
    sub.choices["poison"].add_argument("--supports", type=float, nargs="+", default=[0.05, 0.1, 0.2])
    sub.choices["poison"].add_argument("--poison-windows", type=int, nargs="+", default=[1, 5, 20, 60, 180])
    a = ap.parse_args(); t = time.time()
    {"scenarios": cmd_scenarios, "evasion": cmd_evasion, "poison": cmd_poison}[a.cmd](a)
    print(f"({time.time() - t:.0f} s)")


if __name__ == "__main__":
    main()
