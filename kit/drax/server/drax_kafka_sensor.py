#!/usr/bin/env python3
"""dRAX Databus (Kafka) -> kpm.jsonl in the MBP kit format, so detect/build_windows.py and the detectors work unchanged.

Replaces the srsRAN path (OSC RIC + mbp_kpm_logger_xapp.py + kpm_tail.py): no xApp is deployed; the CTI host reads the
RAN measurements that dRAX already publishes on its Databus (Kafka, external port 31090 in the Accelleran docs).

  pip install kafka-python
  # 1) look at what arrives and which numeric fields exist (writes raw lines and prints the field names it sees):
  python drax_kafka_sensor.py --broker 192.168.122.100:31090 --raw raw_drax.jsonl --discover 60
  # 2) write the mapping (kit metric name -> flattened dRAX field), then run live into the run folder:
  python drax_kafka_sensor.py --broker 192.168.122.100:31090 --map drax_map.json --out ~/mbp_tb/data/current/kpm.jsonl

drax_map.json example (field names are placeholders: take the real ones from --discover):
  {"DRB.UEThpDl": "<field holding UE DL throughput>", "DRB.UEThpUl": "<field holding UE UL throughput>",
   "scale": {"DRB.UEThpDl": 1.0, "DRB.UEThpUl": 1.0}}
build_windows.py divides DRB.UEThpDl/Ul by 1000 (kbit/s -> Mbit/s): set "scale" so the values arrive in kbit/s.
"""
import argparse, json, os, re, sys, time, datetime as dt
from collections import Counter
from kafka import KafkaConsumer

DEFAULT_TOPICS = r"^accelleran\.drax\.5g\.(du_metrics\..*|ric\.raw\.ue_measurements|ric\.(raw|processed)\.pm_counters|ric\.o1\.ves|ric\.raw\.cu_state)$"          # all 5G RIC topics (ue_measurements, cu_state, o1.ves, ...)


def iso(t): return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"


def leaves(d, p=""):
    """Flatten nested JSON to {'a.b.c': number}; list items get their index."""
    if isinstance(d, dict):
        for k, v in d.items(): yield from leaves(v, f"{p}.{k}" if p else str(k))
    elif isinstance(d, list):
        for i, v in enumerate(d): yield from leaves(v, f"{p}[{i}]")
    elif isinstance(d, (int, float)) and not isinstance(d, bool):
        yield p, float(d)


def first(d, *keys):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ""): return str(d[k])
    return None


def pick(flat, name):
    for k, x in flat.items():
        if k.split(".")[-1] == name: return str(int(x)) if float(x).is_integer() else str(x)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", required=True); ap.add_argument("--topics", default=DEFAULT_TOPICS)
    ap.add_argument("--out"); ap.add_argument("--raw"); ap.add_argument("--map")
    ap.add_argument("--discover", type=float, default=0, help="seconds: print field names seen, then stop")
    ap.add_argument("--earliest", action="store_true")
    a = ap.parse_args()
    mp = json.load(open(a.map)) if a.map else {}
    scale = mp.pop("scale", {})
    c = KafkaConsumer(bootstrap_servers=a.broker, group_id=None, consumer_timeout_ms=1000,
                      auto_offset_reset="earliest" if a.earliest else "latest")
    c.subscribe(pattern=a.topics)
    seen, t_end = Counter(), (time.time() + a.discover if a.discover else None)
    print(f"reading {a.topics} from {a.broker}", file=sys.stderr)
    while True:
        for m in c:
            t = time.time()
            try: v = json.loads(m.value)
            except Exception: continue                     # non-JSON (e.g. protobuf) message: skipped
            if a.raw:
                with open(a.raw, "a") as f: f.write(json.dumps({"t": t, "topic": m.topic, "value": v}) + "\n")
            flat = dict(leaves(v))
            for k in flat: seen[(m.topic, re.sub(r"\[\d+\]", "[]", k))] += 1
            if a.out and mp:
                metrics = {name: flat[src] * float(scale.get(name, 1.0)) for name, src in mp.items() if src in flat}
                if metrics:
                    rec = {"t": t, "t_iso": iso(t), "e2_node": first(v, "DU", "ENB", "GnbDuId", "GnbId") or m.topic,
                           "cell": first(v, "CELL") or pick(flat, "Pci"), "ue": first(v, "UE", "ueDraxId") or pick(flat, "Rnti"), "topic": m.topic, "metrics": metrics}
                    with open(a.out, "a") as f: f.write(json.dumps(rec) + "\n")
            if t_end and t > t_end: break
        if t_end and time.time() > t_end:
            for (tp, k), n in sorted(seen.items()): print(f"{n:6d}  {tp}  {k}")
            return


if __name__ == "__main__":
    main()
