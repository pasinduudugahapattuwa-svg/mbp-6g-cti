#!/usr/bin/env python3
"""FALLBACK KPM sensor: parse the console output of the stock srsRAN kpm_mon_xapp.py (report style 1) into the same
kpm.jsonl format as kpm_tail.py. Use only if mbp_kpm_logger_xapp.py does not run with your oran-sc-ric version:

  cd ~/mbp_tb/src/oran-sc-ric
  docker compose exec -T python_xapp_runner ./kpm_mon_xapp.py --kpm_report_style=1 \
      --metrics=DRB.UEThpDl,DRB.UEThpUl,DRB.RlcSduTransmittedVolumeDL,DRB.RlcSduTransmittedVolumeUL \
    | ~/mbp_tb/venv/bin/python ~/mbp_tb/code/tb/sensors/kpm_stdout_parser.py --out ~/mbp_tb/data/current/kpm.jsonl
"""
import argparse, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso

METRIC = re.compile(r"Metric:\s*([A-Za-z0-9_.]+),\s*Value[s]?:\s*(\[[^\]]*\]|[-+0-9.eE]+)")
NEW = re.compile(r"RIC Indication Received", re.I)


def parse_value(s):
    nums = [float(x) for x in re.findall(r"[-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?", s)]
    return sum(nums) / len(nums) if nums else None


def main(stream=sys.stdin):
    ap = argparse.ArgumentParser(); ap.add_argument("--out", required=True); a = ap.parse_args()
    cur = {}
    def flush():
        if cur:
            t = time.time(); append_jsonl(a.out, {"t": t, "t_iso": iso(t), "e2_node": "stdout", "metrics": dict(cur)}); cur.clear()
    for line in stream:
        sys.stdout.write(line); sys.stdout.flush()
        if NEW.search(line): flush()
        m = METRIC.search(line)
        if m:                                   # style 5 lists each UE: sum them into a cell total
            v = parse_value(m.group(2))
            if v is not None: cur[m.group(1)] = cur.get(m.group(1), 0.0) + v
    flush()


if __name__ == "__main__":
    main()
