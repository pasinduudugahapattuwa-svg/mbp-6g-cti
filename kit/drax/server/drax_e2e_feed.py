#!/usr/bin/env python3
"""End-to-end latency test feed (server, no testbed changes): writes sensor-format records to a TEST folder, as the
real sensor would, using the last real record of a recording as template, and every --every s marks one DU as down
for one window. The detector (--follow on the test folder) -> drax_pull -> pipeline -> OpenCTI chain then handles it
like a real outage. Injection times go to scenario_log.jsonl for drax_score_live.py (TTD and start->OpenCTI time).

  python3 drax_e2e_feed.py --template ~/drax_run/live3 --profile ~/drax_run/drax_profile_v2.json --out ~/drax_run/e2e1 --count 10 --every 60
  python3 drax_state_detector.py detect --run ~/drax_run/e2e1 --profile ~/drax_run/e2e1/e2e_profile.json --follow
The live testbed and its Databus are not touched; the test folder is separate from real runs. The DUs are renamed
e2e-test-1, e2e-test-2 (and the detector profile e2e_profile.json written for them), so test incidents in OpenCTI can
never be mistaken for outages of the real DUs.
"""
import argparse, copy, json, os, time


def last_json(path):
    with open(path, "rb") as f:
        f.seek(0, 2); n = f.tell(); f.seek(max(0, n - 200000)); lines = f.read().splitlines()
    return json.loads(lines[-1])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--template", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--profile", required=True, help="the real detector profile (copied with the test DU names)")
    ap.add_argument("--count", type=int, default=10); ap.add_argument("--every", type=float, default=60)
    ap.add_argument("--lead", type=float, default=30); ap.add_argument("--window", type=float, default=5)
    a = ap.parse_args(); os.makedirs(a.out, exist_ok=True)
    st0, cf0 = last_json(os.path.join(a.template, "state.jsonl")), last_json(os.path.join(a.template, "config.jsonl"))
    ren = {d: f"e2e-test-{i}" for i, d in enumerate(sorted(st0["dus"]), 1)}
    dus = {ren[d]: v for d, v in st0["dus"].items()}; names = sorted(dus)
    prof = json.load(open(a.profile)); prof["dus"] = names; prof["note"] = "e2e latency test profile (test DU names)"
    json.dump(prof, open(os.path.join(a.out, "e2e_profile.json"), "w"), indent=1)
    t_start = time.time(); next_inj, done = t_start + a.lead, 0
    print(f"feeding {a.out} (DUs {names}); {a.count} outage(s), one every {a.every:.0f} s", flush=True)
    while True:
        time.sleep(a.window - (time.time() - t_start) % a.window)
        t = time.time(); d = copy.deepcopy(dus); flags = {"du_new": [], "du_down": [], "cell_down": [], "du_gone": []}
        inject = done < a.count and t >= next_inj
        if inject:
            du = names[done % len(names)]; d[du]["state"] = "DISABLED"; flags["du_down"] = [du]
        rec = {"t": t, "t_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t)), "beacon_age_s": 0.5, "n_du": len(d),
               "n_du_operational": sum(x["state"] == "OPERATIONAL" for x in d.values()),
               "n_cells": sum(len(x["cells"]) for x in d.values()),
               "n_cells_active": sum(s == "ACTIVATED" for x in d.values() for s in x["cells"].values()), **flags, "dus": d}
        crec = {"t": t, "t_iso": rec["t_iso"], "n_msgs": cf0.get("n_msgs", 0), "n_update": cf0.get("n_update", 0),
                "by_path": [], "changes": cf0.get("changes", [])}
        with open(os.path.join(a.out, "state.jsonl"), "a") as f: f.write(json.dumps(rec) + "\n")
        with open(os.path.join(a.out, "config.jsonl"), "a") as f: f.write(json.dumps(crec) + "\n")
        if inject:
            done += 1; next_inj += a.every
            with open(os.path.join(a.out, "scenario_log.jsonl"), "a") as f:
                f.write(json.dumps({"scenario": "e2e_outage", "technique": "ran_node_outage", "asset": f"du-{du}",
                                    "instance": done, "t0": t, "t1": t + a.window}) + "\n")
            print(f"{time.strftime('%H:%M:%S')} injected outage {done}/{a.count} on du-{du}", flush=True)
        if done >= a.count and t > next_inj - a.every + 30: break
    print("done", flush=True)


if __name__ == "__main__":
    main()
