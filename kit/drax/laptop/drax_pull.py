#!/usr/bin/env python3
"""Copy the dRAX detector's events from the testbed server to this machine as they are written, for the pipeline.

  python drax_pull.py --host du2 --remote '~/drax_run/live/events_drax.jsonl' --local RUN_DIR\\events_drax.jsonl

Uses the ssh client with your key login (the 'du2' alias). Lines already copied are skipped, so it can be stopped and
started again; it reconnects by itself if the connection drops. Stop with Ctrl-C.
"""
import argparse, os, subprocess, sys, time


def complete_lines(path):
    if not os.path.exists(path): return 0
    with open(path, "rb") as f: data = f.read()
    if data and not data.endswith(b"\n"):                 # drop a partial last line from an interrupted copy
        data = data[: data.rfind(b"\n") + 1]
        with open(path, "wb") as f: f.write(data)
    return data.count(b"\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="du2"); ap.add_argument("--remote", required=True); ap.add_argument("--local", required=True)
    ap.add_argument("--once", action="store_true", help="copy what is there now and stop")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(os.path.abspath(a.local)), exist_ok=True)
    while True:
        n = complete_lines(a.local)
        follow = "" if a.once else "-F "
        cmd = ["ssh", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=4", a.host,
               f"tail -n +{n + 1} {follow}{a.remote} 2>/dev/null"]
        print(f"[{time.strftime('%H:%M:%S')}] {'copying' if a.once else 'following'} {a.host}:{a.remote} from line {n + 1}",
              file=sys.stderr, flush=True)
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1)
        got = 0
        try:
            with open(a.local, "a", encoding="utf-8", newline="\n") as f:
                for line in p.stdout:
                    if not line.endswith("\n"): line += "\n"
                    f.write(line); f.flush(); got += 1
                    print(f"[{time.strftime('%H:%M:%S')}] event {n + got}: {line[:110].strip()}", file=sys.stderr, flush=True)
        except KeyboardInterrupt:
            p.terminate(); print("stopped", file=sys.stderr); return
        p.wait()
        if a.once: print(f"copied {got} line(s)", file=sys.stderr); return
        print("connection closed; reconnecting in 10 s (Ctrl-C to stop)", file=sys.stderr, flush=True)
        try: time.sleep(10)
        except KeyboardInterrupt: return


if __name__ == "__main__":
    main()
