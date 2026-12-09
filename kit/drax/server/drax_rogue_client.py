#!/usr/bin/env python3
"""W13 live scenario: an unauthorised client joins the dRAX Databus (read-only, no changes to the testbed).

Joins as a Kafka consumer group named mbp-unauth-test-<n>, reads the CU-state topic for --seconds, and leaves without
committing offsets (so the group disappears again). Repeats --repeat times with --gap seconds between instances and
logs the ground truth (start/end of each instance) to --log, for drax_score_live.py.

  python3 drax_rogue_client.py --broker 192.168.122.100:31090 --repeat 5 --seconds 60 --gap 120 --log ~/drax_run/live4/scenario_log.jsonl
Message contents are not stored or printed (only a count).
"""
import argparse, json, os, time
from kafka import KafkaConsumer

TOPIC = "accelleran.drax.5g.ric.raw.cu_state"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", required=True); ap.add_argument("--log", required=True)
    ap.add_argument("--repeat", type=int, default=5); ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--gap", type=float, default=120); ap.add_argument("--prefix", default="mbp-unauth-test")
    a = ap.parse_args(); os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
    for i in range(1, a.repeat + 1):
        gid = f"{a.prefix}-{int(time.time())}"
        t0 = time.time()
        c = KafkaConsumer(TOPIC, bootstrap_servers=a.broker, group_id=gid, enable_auto_commit=False,
                          auto_offset_reset="latest", consumer_timeout_ms=1000)
        n = 0
        while time.time() - t0 < a.seconds:
            for _ in c:
                n += 1
                if time.time() - t0 >= a.seconds: break
        c.close(autocommit=False); t1 = time.time()
        rec = {"scenario": "databus_unknown_client", "technique": "databus_unknown_client", "asset": "drax-databus",
               "instance": i, "group": gid, "t0": t0, "t1": t1, "messages_read": n}
        with open(a.log, "a") as f: f.write(json.dumps(rec) + "\n")
        print(f"instance {i}/{a.repeat}: group {gid} joined {time.strftime('%H:%M:%S', time.localtime(t0))}, "
              f"read {n} messages, left after {t1 - t0:.0f} s", flush=True)
        if i < a.repeat: time.sleep(a.gap)


if __name__ == "__main__":
    main()
