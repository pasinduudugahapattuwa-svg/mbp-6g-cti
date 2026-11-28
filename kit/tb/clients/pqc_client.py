#!/usr/bin/env python3
"""TLS 1.3 client using OpenSSL 3.5 (default groups offer X25519MLKEM768 + X25519). Connects every --every seconds
and records the negotiated group as seen by the client. Runs in the UE namespace (traffic crosses the 5G user plane).
  --groups X25519  emulates a legacy client that does not offer PQC (benign control: no downgrade, nothing offered)."""
import argparse, os, re, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso

GROUP = re.compile(r"(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key|group):\s*([A-Za-z0-9_-]+)", re.I)


def once(a):
    cmd = [a.openssl, "s_client", "-connect", f"{a.host}:{a.port}", "-tls1_3", "-brief"]
    if a.groups: cmd += ["-groups", a.groups]
    t = time.time()
    try:
        p = subprocess.run(cmd, input="Q\n", capture_output=True, text=True, timeout=10)
        out = p.stdout + p.stderr; m = GROUP.search(out)
        rec = {"t": t, "t_iso": iso(t), "port": a.port, "offered": a.groups or "default", "ok": "CONNECTION ESTABLISHED" in out
               or "Protocol version" in out, "group": m.group(1) if m else None}
    except subprocess.TimeoutExpired:
        rec = {"t": t, "t_iso": iso(t), "port": a.port, "offered": a.groups or "default", "ok": False, "group": None}
    append_jsonl(a.out, rec); return rec


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--openssl", default="/opt/openssl35/bin/openssl"); ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=4433); ap.add_argument("--groups", default="")
    ap.add_argument("--every", type=float, default=30); ap.add_argument("--duration", type=float, default=0)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(); end = time.time() + a.duration if a.duration else float("inf")
    while time.time() < end:
        print(once(a), flush=True); time.sleep(a.every)
