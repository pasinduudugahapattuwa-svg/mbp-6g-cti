#!/usr/bin/env python3
"""Copy KPM reports from the xApp file into the run folder, one flat record per report:
{"t": epoch, "t_iso": ..., "e2_node": ..., "metrics": {"DRB.UEThpDl": value, ...}}  (lists are averaged)."""
import argparse, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import follow, append_jsonl, iso


def flat(v):
    if isinstance(v, list):
        v = [x for x in v if isinstance(x, (int, float))]
        return sum(v) / len(v) if v else None
    return v if isinstance(v, (int, float)) else None


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--src", required=True); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    for r in follow(a.src, from_start=False):
        append_jsonl(a.out, {"t": r["t"], "t_iso": iso(r["t"]), "e2_node": r.get("e2_node"),
                             "metrics": {k: flat(v) for k, v in r.get("metrics", {}).items()}})


if __name__ == "__main__":
    main()
