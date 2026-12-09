#!/usr/bin/env python3
"""MBP AI->CTI pipeline for the UCD dRAX testbed: run_pipeline_tb.py (W11 pipeline + W15 options, unchanged) with the
dRAX assets, attack patterns and techniques from drax_cti.py, reading events_drax.jsonl (state detector) and
events_groups.jsonl (Databus client sensor) from each run folder.

Put this file and drax_cti.py in the kit's tb/cti folder (next to run_pipeline_tb.py).

  Batch:  python run_pipeline_drax.py --runs RUN_DIR --out RESULTS_DIR [--push] [--posture posture.json]
  Live:   python run_pipeline_drax.py --runs RUN_DIR --out RESULTS_DIR --follow --push
--push needs OPENCTI_URL and OPENCTI_TOKEN in the environment. --posture adds the crypto-posture findings of
drax_crypto_check.py to the prior intelligence (they raise the severity of incidents on the affected asset).
"""
import argparse, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ.setdefault("SITE", "ucd-drax-1")
import run_pipeline_tb as rp   # noqa: E402
import drax_cti                # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", nargs="+", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--follow", action="store_true"); ap.add_argument("--push", action="store_true")
    ap.add_argument("--merge-gap-min", type=float, default=5)
    ap.add_argument("--corr-window-min", type=float, default=rp.cp.CORR_WINDOW_MIN)
    ap.add_argument("--cooc", choices=["w11", "damped"], default="damped")
    ap.add_argument("--quantum-merge", action="store_true"); ap.add_argument("--quantum-gap-min", type=float, default=2.0)
    ap.add_argument("--posture", help="posture.json from drax_crypto_check.py")
    a = ap.parse_args()
    drax_cti.register(rp, a.posture)
    rp.run(a)
