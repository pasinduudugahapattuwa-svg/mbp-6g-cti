#!/usr/bin/env python3
"""Score live scenario runs: ground-truth log (one JSON line per instance: technique, asset, t0, t1 in epoch seconds,
as written by drax_rogue_client.py or noted for an admin action) against detection events (events_*.jsonl).

  python drax_score_live.py --log scenario_log.jsonl --events events_groups.jsonl events_drax.jsonl [--latency latency.jsonl]

An instance is detected if an event with the same technique (and asset, unless the log's asset is "*") ends within
[t0 - 5 s, t1 + --slack s]; if both carry a Databus client group, the group must be the same. Events for a test
group after its client left (the broker keeps listing the empty group for some minutes) are counted separately as
residual; other events of the scored techniques that match no instance are false. With --latency (the
pipeline's latency.jsonl) the time from the start of each instance to its incident being searchable in OpenCTI is added
(server timestamps vs laptop timestamps: pass --offset from drax_clock.py).
"""
import argparse, datetime as dt, json, statistics


def rd(p):
    with open(p, encoding="utf-8") as f: return [json.loads(l) for l in f if l.strip()]


def ep(iso): return dt.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%S+00:00").replace(tzinfo=dt.timezone.utc).timestamp()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", nargs="+", required=True); ap.add_argument("--events", nargs="+", required=True)
    ap.add_argument("--latency"); ap.add_argument("--slack", type=float, default=60); ap.add_argument("--out")
    ap.add_argument("--offset", type=float, default=0.0,
                    help="server clock minus laptop clock in s (drax_clock.py), for start->OpenCTI times")
    a = ap.parse_args()
    inst = [r for p in a.log for r in rd(p)]; ev = []
    for p in a.events:
        try: ev += rd(p)
        except FileNotFoundError: pass
    techs = {i["technique"] for i in inst}
    ev = [e for e in ev if e["technique"] in techs]
    lat = {r["event_id"]: r for r in rd(a.latency)} if a.latency else {}
    for i in inst: i.update(detected=False, ttd=None, events=[])
    false, residual = [], []
    for e in ev:
        te = ep(e["end"]); eg = (e.get("detail") or {}).get("group")
        hit = next((i for i in inst if i["technique"] == e["technique"] and i.get("asset", "*") in ("*", e["asset"])
                    and (not eg or not i.get("group") or i["group"] == eg)          # same Databus client group
                    and i["t0"] - 5 <= te <= i["t1"] + a.slack), None)
        if hit:
            hit["events"].append(e["event_id"]); hit["detected"] = True
            d = max(0.0, te - hit["t0"]); hit["ttd"] = d if hit["ttd"] is None else min(hit["ttd"], d)
            r = lat.get(e["event_id"])
            if r and r.get("queryable_at"):
                q = r["queryable_at"] + a.offset - hit["t0"]
                hit["start_to_query_s"] = q if "start_to_query_s" not in hit else min(hit["start_to_query_s"], q)
        elif eg and any(i.get("group") == eg for i in inst):
            residual.append(e)          # the test client's group still listed (empty) after the client left
        else: false.append(e)
    n, det = len(inst), sum(i["detected"] for i in inst)
    ev_scored = len(ev) - len(residual)
    tp = ev_scored - len(false); prec = tp / ev_scored if ev_scored else None; rec = det / n if n else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else 0.0
    ttd = [i["ttd"] for i in inst if i["detected"]]
    print(f"{'instance':>8s} {'technique':24s} {'asset':14s} {'start (UTC)':20s} {'dur s':>6s} {'detected':>8s} {'TTD s':>6s} {'events':>6s}"
          + ("  start->OpenCTI s" if lat else ""))
    for k, i in enumerate(inst, 1):
        start = dt.datetime.fromtimestamp(i["t0"], dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        ttd_s = "-" if i["ttd"] is None else f"{i['ttd']:.0f}"
        q_s = f"  {i['start_to_query_s']:.1f}" if "start_to_query_s" in i else ""
        print(f"{k:8d} {i['technique']:24s} {i.get('asset', '*'):14s} {start:20s} {i['t1'] - i['t0']:6.0f} "
              f"{str(i['detected']):>8s} {ttd_s:>6s} {len(i['events']):6d}{q_s}")
    res = {"instances": n, "detected": det, "recall": rec, "events": ev_scored, "false_events": len(false),
           "residual_events_after_client_left": len(residual), "precision": prec,
           "f1": f1, "ttd_median_s": statistics.median(ttd) if ttd else None, "ttd_max_s": max(ttd) if ttd else None}
    q = [i["start_to_query_s"] for i in inst if "start_to_query_s" in i]
    if q: res.update(start_to_query_median_s=round(statistics.median(q), 2), start_to_query_max_s=round(max(q), 2))
    print("\n" + json.dumps(res, indent=1))
    if false: print("false events:", [(e["technique"], e["asset"], e["end"]) for e in false][:20])
    if residual: print("residual events (test group still listed after the client left):",
                       [((e.get("detail") or {}).get("group"), e["end"]) for e in residual][:20])
    if a.out: json.dump({"summary": res, "instances": inst, "false_events": false, "residual_events": residual},
                        open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
