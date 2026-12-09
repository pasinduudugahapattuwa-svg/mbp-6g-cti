#!/usr/bin/env python3
"""Rule detector for the dRAX state sensor: turns state.jsonl / config.jsonl into detection events in the MBP
pipeline format (events_drax.jsonl), one event per finding and minute.

  learn   build the normal profile from baseline folders (which DUs, configuration messages and paths occur, how
          often, and whether each path's content stays the same)
  detect  apply it to a run folder; --follow for live operation (without --follow the folder is replayed record by
          record, so gaps inside a recording are found too)

  python3 drax_state_detector.py learn  --runs ~/drax_run/baseline2_20261206 --profile ~/drax_run/drax_profile.json
  python3 drax_state_detector.py detect --run ~/drax_run/live --profile ~/drax_run/drax_profile.json --follow

Findings (technique -> finding class):
  ran_node_outage     DU no longer OPERATIONAL, cell no longer ACTIVATED, or a known DU missing     (behaviour)
  rogue_ran_node      a DU that is not in the profile appears in the CU's DU list                     (attack)
  oran_config_change  a configuration message type / DU / path not in the profile, or new content on
                      a path whose content was stable in the profile                                    (attack)
  oran_config_burst   updates on a path at > --burst x the profile's maximum per window                 (behaviour)
  ran_mgmt_loss       no cell-wrapper beacons, or no CU state, for --silent seconds                     (behaviour)

v0.2 (8 Dec 2026, from the W13 trace-driven evaluation):
  - learn --min-support F: a DU, message key or content digest counts as normal only if it occurs in at least
    F of the baseline windows (defends the profile against poisoning by a short attacker action in the baseline)
  - a DU that is not in the profile and leaves again is not reported as an outage (it was reported as rogue)
  - "DU missing" is not reported while the CU state itself is silent (that is ran_mgmt_loss, not a DU outage)
  - CU-state silence is timed from the last CU state received (beacon age), not from the last record with a young
    beacon (alarm after --silent s instead of about twice that)
  - batch mode replays records in time order (finds silences inside a recording)
  - detect --ric-asset: asset key for management-plane findings, so a test folder that stops (e2e latency test) is
    not reported against the real RIC
"""
import argparse, json, os, sys, time
from collections import defaultdict

VERSION = "mbp-drax-state-detector-0.2"
SITE = os.environ.get("SITE", "ucd-drax-1")
FINDING = {"ran_node_outage": "behaviour", "rogue_ran_node": "attack", "oran_config_change": "attack",
           "oran_config_burst": "behaviour", "ran_mgmt_loss": "behaviour"}
CONF = {"ran_node_outage": 0.95, "rogue_ran_node": 0.9, "oran_config_change": 0.8, "oran_config_burst": 0.6,
        "ran_mgmt_loss": 0.7}
BEACONS = ("CwBeaconInfo", "CwRanBeaconInfo")


def read_jsonl(path, start=0):
    """Complete lines from byte offset `start`; returns (records, new offset)."""
    if not os.path.exists(path): return [], start
    with open(path, "rb") as f:
        f.seek(start); data = f.read()
    end = data.rfind(b"\n") + 1
    out = []
    for line in data[:end].splitlines():
        try: out.append(json.loads(line))
        except ValueError: pass
    return out, start + end


def ckey(e): return f'{e["type"]}|{e.get("du")}|{e.get("path", "")}'


def build_profile(state_recs, config_recs, max_digests=3, min_support=0.0, runs=None):
    """Profile from baseline records. min_support: fraction of windows a DU / key / digest must occur in."""
    n_st, n_cf = max(1, len(state_recs)), max(1, len(config_recs))
    du_cnt, key_cnt, dig_cnt, maxn = defaultdict(int), defaultdict(int), defaultdict(lambda: defaultdict(int)), defaultdict(int)
    for r in state_recs:
        for du in r.get("dus", {}): du_cnt[du] += 1
    for r in config_recs:
        for e in r.get("changes", []):
            k = ckey(e); key_cnt[k] += 1; maxn[k] = max(maxn[k], e["n"])
            if e.get("digest"): dig_cnt[k][e["digest"]] += 1
    dus = sorted(d for d, c in du_cnt.items() if c / n_st >= min_support)
    keys = {}
    for k, c in key_cnt.items():
        if c / n_cf < min_support: continue
        digs = sorted(d for d, c2 in dig_cnt[k].items() if c2 / n_cf >= min_support)
        keys[k] = {"max_n": maxn[k], "digests": digs, "stable": 0 < len(digs) <= max_digests}
    return {"created": time.time(), "runs": runs or [], "windows": len(config_recs), "min_support": min_support,
            "detector": VERSION, "dus": dus, "keys": dict(sorted(keys.items()))}


def learn(a):
    st, cf = [], []
    for run in a.runs:
        st += read_jsonl(os.path.join(run, "state.jsonl"))[0]; cf += read_jsonl(os.path.join(run, "config.jsonl"))[0]
    prof = build_profile(st, cf, a.max_digests, a.min_support, a.runs)
    json.dump(prof, open(a.profile, "w"), indent=1)
    stable = sum(v["stable"] for v in prof["keys"].values())
    print(f"profile: {prof['windows']} windows, DUs {prof['dus']}, {len(prof['keys'])} message keys ({stable} with stable "
          f"content), min support {a.min_support} -> {a.profile}")


RIC_ASSET = "drax-ric-1"


def asset_of(du, cell=None):
    if du: return f"du-{du}"
    if cell: return cell if str(cell).startswith("cell-") else f"cell-{cell}"
    return RIC_ASSET


def event(tech, t0, t1, asset, run, detail):
    return {"event_id": f"{run}-{tech}-{asset}-{int(t0)}", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t0)),
            "end": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t1)), "sensor_id": "drax-databus-sensor",
            "site": SITE, "asset": asset, "zone": "ran", "service": "o-ran-du" if asset.startswith(("du-", "cell-")) else "near-rt-ric",
            "technique": tech, "finding_class": FINDING[tech], "confidence": CONF[tech],
            "minutes": max(1, int(round((t1 - t0) / 60))), "detector": VERSION, "assertion": "automated",
            "simulation_flag": "testbed", "observables": [], "detail": detail, "emitted_at": time.time()}


def check_state(r, prof, run, silent=30):
    t, ev = r["t"], []
    for du in r.get("du_down", []): ev.append(event("ran_node_outage", t - 5, t, asset_of(du), run, {"what": "du_down"}))
    for c in r.get("cell_down", []):
        du, _, pci = c.partition("/pci")
        ev.append(event("ran_node_outage", t - 5, t, asset_of(du), run, {"what": "cell_down", "pci": pci}))
    cu_silent = r.get("beacon_age_s") is None or r["beacon_age_s"] >= silent
    for du in r.get("du_gone", []):
        if cu_silent: continue                                   # no CU state at all: ran_mgmt_loss, not a DU outage
        if prof["dus"] and du not in prof["dus"]: continue      # a rogue DU that left (already reported as rogue)
        ev.append(event("ran_node_outage", t - 5, t, asset_of(du), run, {"what": "du_gone"}))
    for du in r.get("dus", {}):
        if prof["dus"] and du not in prof["dus"] and not cu_silent:
            ev.append(event("rogue_ran_node", t - 5, t, asset_of(du), run,
                            {"what": "du_not_in_profile", "tla": r["dus"][du].get("tla")}))
    return ev


def check_config(r, prof, run, burst):
    t, ev = r["t"], []
    for e in r.get("changes", []):
        k = ckey(e); p = prof["keys"].get(k); asset = asset_of(None, e.get("du"))
        if p is None:
            ev.append(event("oran_config_change", t - 5, t, asset, run,
                            {"what": "new_message_key", "type": e["type"], "path": e.get("path"), "n": e["n"]}))
        else:
            if p["stable"] and e.get("digest") and e["digest"] not in p["digests"]:
                ev.append(event("oran_config_change", t - 5, t, asset, run,
                                {"what": "content_changed", "path": e.get("path"), "digest": e["digest"]}))
            if e["n"] > burst * max(1, p["max_n"]):
                ev.append(event("oran_config_burst", t - 5, t, asset, run,
                                {"what": "rate", "path": e.get("path"), "n": e["n"], "profile_max": p["max_n"]}))
    return ev


class Detector:
    """Stateful detector: feed state/config records (any order within a poll); dedups one event per finding and minute."""
    def __init__(self, prof, run, burst=3, silent=30, t_start=None):
        self.prof, self.run, self.burst, self.silent, self.done = prof, run, burst, silent, set()
        t0 = time.time() if t_start is None else t_start
        self.last = {"state": t0, "beacon": t0}

    def feed(self, st, cf, now):
        ev = []
        for r in st:
            ev += check_state(r, self.prof, self.run, self.silent)
            if r.get("beacon_age_s") is not None:                # time of the last CU state actually received
                self.last["state"] = max(self.last["state"], r["t"] - r["beacon_age_s"])
        for r in cf:
            ev += check_config(r, self.prof, self.run, self.burst)
            if any(e["type"] in BEACONS for e in r.get("changes", [])): self.last["beacon"] = r["t"]
        for what, tl in self.last.items():
            if now - tl > self.silent:
                ev.append(event("ran_mgmt_loss", tl, now, RIC_ASSET, self.run, {"what": f"no_{what}_for_s", "s": round(now - tl)}))
        out = []
        for e in ev:
            key = (e["technique"], e["asset"], e["detail"].get("what"), e["detail"].get("path"), e["timestamp"][:16])
            if key in self.done: continue
            self.done.add(key); out.append(e)
        return out


def replay(state_recs, config_recs, prof, run, burst=3, silent=30):
    """Batch: process the recording window by window in time order, as live operation would."""
    by_t = defaultdict(lambda: ([], []))
    for r in state_recs: by_t[round(r["t"], 1)][0].append(r)
    for r in config_recs: by_t[round(r["t"], 1)][1].append(r)
    ts = sorted(by_t)
    if not ts: return []
    d, out = Detector(prof, run, burst, silent, t_start=ts[0]), []
    for t in ts:
        st, cf = by_t[t]; out += d.feed(st, cf, now=t)
    return out


def detect(a):
    prof = json.load(open(a.profile)); run = os.path.basename(os.path.realpath(a.run))
    out = os.path.join(a.run, "events_drax.jsonl")
    if not a.follow:
        st, _ = read_jsonl(os.path.join(a.run, "state.jsonl")); cf, _ = read_jsonl(os.path.join(a.run, "config.jsonl"))
        ev = replay(st, cf, prof, run, a.burst, a.silent)
        with open(out, "w") as f:
            for e in ev: f.write(json.dumps(e) + "\n")
        for e in ev: print(f'{e["timestamp"]} {e["technique"]:20s} {e["asset"]:14s} {e["detail"]}')
        print(f"{len(ev)} events -> {out}", file=sys.stderr)
        return
    os.makedirs(a.run, exist_ok=True)                            # the sensor may start after the detector
    d = Detector(prof, run, a.burst, a.silent); off = {"state": 0, "config": 0}
    while True:
        st, off["state"] = read_jsonl(os.path.join(a.run, "state.jsonl"), off["state"])
        cf, off["config"] = read_jsonl(os.path.join(a.run, "config.jsonl"), off["config"])
        ev = d.feed(st, cf, now=time.time())
        with open(out, "a") as f:
            for e in ev:
                f.write(json.dumps(e) + "\n")
                print(f'{e["timestamp"]} {e["technique"]:20s} {e["asset"]:14s} {e["detail"]}', flush=True)
        time.sleep(a.poll)


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    l = sub.add_parser("learn"); l.add_argument("--runs", nargs="+", required=True); l.add_argument("--profile", required=True)
    l.add_argument("--max-digests", type=int, default=3, help="paths with at most this many distinct contents are 'stable'")
    l.add_argument("--min-support", type=float, default=0.0,
                   help="fraction of baseline windows a DU/key/content must occur in to count as normal (e.g. 0.2)")
    d = sub.add_parser("detect"); d.add_argument("--run", required=True); d.add_argument("--profile", required=True)
    d.add_argument("--follow", action="store_true"); d.add_argument("--poll", type=float, default=2)
    d.add_argument("--burst", type=float, default=3); d.add_argument("--silent", type=float, default=30)
    d.add_argument("--ric-asset", default="drax-ric-1",
                   help="asset key for management-plane findings (use a test name for test folders, e.g. e2e-test-ric)")
    a = ap.parse_args()
    global RIC_ASSET
    if a.cmd == "detect": RIC_ASSET = a.ric_asset
    learn(a) if a.cmd == "learn" else detect(a)


if __name__ == "__main__":
    main()
