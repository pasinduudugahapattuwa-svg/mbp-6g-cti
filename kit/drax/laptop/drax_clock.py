#!/usr/bin/env python3
"""Clock offset between the server and this laptop (server minus laptop, seconds), over one persistent SSH session so
the SSH start-up time does not bias it: the sample with the smallest round trip is used (error <= RTT/2).

  python drax_clock.py --host du2          ->  prints e.g.  offset_s=-0.412 rtt_ms=38
"""
import argparse, subprocess, sys, time

REMOTE = "python3 -u -c \"import sys,time; [print(repr(time.time()), flush=True) for l in sys.stdin]\""


def measure(host, n=15):
    p = subprocess.Popen(["ssh", "-o", "BatchMode=yes", host, REMOTE], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         text=True, bufsize=1)
    best = None
    try:
        p.stdin.write("x\n"); p.stdin.flush(); p.stdout.readline()          # warm-up
        for _ in range(n):
            t1 = time.time(); p.stdin.write("x\n"); p.stdin.flush(); ts = float(p.stdout.readline()); t2 = time.time()
            s = (t2 - t1, ts - (t1 + t2) / 2)
            if best is None or s[0] < best[0]: best = s
            time.sleep(0.1)
    finally:
        p.stdin.close(); p.terminate()
    return best[1], best[0]


if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--host", default="du2"); a = ap.parse_args()
    off, rtt = measure(a.host)
    print(f"offset_s={off:.3f} rtt_ms={1000 * rtt:.0f}")
