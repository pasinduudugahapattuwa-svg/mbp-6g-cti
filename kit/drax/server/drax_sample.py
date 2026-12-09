#!/usr/bin/env python3
"""What does each dRAX Databus topic hold? Reads Kafka history only (nothing is written to dRAX).
Values under keys that look like credentials are replaced by <redacted>; raw.messages is shown as key names only."""
import argparse, json, re, time
from kafka import KafkaConsumer, TopicPartition

SECRET = re.compile(r"pass|secret|token|credential|private|apikey|api_key|key$", re.I)
KEYS_ONLY = ("raw.messages",)


def redact(v):
    if isinstance(v, dict):
        return {k: ("<redacted>" if SECRET.search(str(k)) else redact(x)) for k, x in v.items()}
    if isinstance(v, list):
        return [redact(x) for x in v[:3]] + (["..."] if len(v) > 3 else [])
    return v


def key_tree(v, d=0):
    if isinstance(v, dict) and d < 4:
        return {k: key_tree(x, d + 1) for k, x in v.items()}
    if isinstance(v, list) and v:
        return [key_tree(v[0], d + 1)]
    return type(v).__name__


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", required=True); ap.add_argument("--n", type=int, default=2)
    ap.add_argument("--topics", default=r"^accelleran\."); ap.add_argument("--width", type=int, default=1500)
    a = ap.parse_args()
    c = KafkaConsumer(bootstrap_servers=a.broker, enable_auto_commit=False, consumer_timeout_ms=4000)
    for t in sorted(x for x in c.topics() if re.search(a.topics, x)):
        parts = [TopicPartition(t, p) for p in sorted(c.partitions_for_topic(t) or [])]
        beg, end = c.beginning_offsets(parts), c.end_offsets(parts)
        total = sum(end[p] - beg[p] for p in parts)
        print(f"\n== {t}: {total} messages retained in {len(parts)} partition(s)")
        if not total: continue
        c.assign(parts)
        for p in parts: c.seek(p, max(beg[p], end[p] - a.n))
        msgs = []
        for m in c:
            msgs.append(m)
            if len(msgs) >= a.n * len(parts): break
        if not msgs: continue
        print(f"   newest message {time.time() - max(m.timestamp for m in msgs) / 1000:,.0f} s ago")
        for m in sorted(msgs, key=lambda m: m.timestamp)[-a.n:]:
            try: v = json.loads(m.value)
            except Exception: print(f"   (non-JSON, {len(m.value)} bytes)"); continue
            shown = key_tree(v) if any(k in t for k in KEYS_ONLY) else redact(v)
            print("   " + json.dumps(shown, separators=(",", ":"))[: a.width])


if __name__ == "__main__":
    main()
