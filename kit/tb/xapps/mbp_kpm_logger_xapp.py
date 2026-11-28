#!/usr/bin/env python3
"""MBP KPM logger xApp: the srsRAN example kpm_mon_xapp.py with one change - every RIC indication is also written as
one JSON line. It reuses the example's class (same subscription code, proven on this testbed) and only replaces its
indication callback, so it stays compatible with the oran-sc-ric version you run.

    cd ~/mbp_tb/src/oran-sc-ric
    docker compose exec python_xapp_runner ./mbp_kpm_logger_xapp.py --out /opt/xApps/mbp_data/kpm.jsonl

/opt/xApps is the host folder oran-sc-ric/xApps/python, so the file is readable on the host.
Defaults: report style 5 (per UE; the gNB accepted it, and rejected node-level style 1), UE ids 0,1, RMR port 4561
(routes.rtg delivers RIC_INDICATION only to 4560-4562; 4562 stays free for the stock example xApps), HTTP port 8093.
Output line: {"t", "e2_node", "style", "metrics": {name: total over UEs}, "ues": {ue_id: {name: value}}}
"""
import argparse, json, signal, time, traceback
from kpm_mon_xapp import MyXapp          # srsRAN example in the same folder (/opt/xApps)


def _num(v):
    if isinstance(v, (list, tuple)):
        v = [float(x) for x in v if isinstance(x, (int, float))]
        return sum(v) / len(v) if v else None
    try: return float(v)
    except (TypeError, ValueError): return None


class MbpKpmLogger(MyXapp):
    def __init__(self, config, http_server_port, rmr_port, out):
        super().__init__(config, http_server_port, rmr_port)
        self.out = out; self.n = 0

    # same signature as the example's callback; called by the example's start() for every RIC indication
    def my_subscription_callback(self, e2_agent_id, subscription_id, indication_hdr, indication_msg, kpm_report_style, ue_id):
        try:
            t = time.time()
            hdr = self.e2sm_kpm.extract_hdr_info(indication_hdr)
            meas = self.e2sm_kpm.extract_meas_data(indication_msg)
            rec = {"t": t, "e2_node": e2_agent_id, "style": kpm_report_style,
                   "collect_start": str(hdr.get("colletStartTime", hdr.get("collectStartTime", "")))}
            if "ueMeasData" in meas:
                ues = {str(u): {k: _num(v) for k, v in d.get("measData", {}).items()} for u, d in meas["ueMeasData"].items()}
                tot = {}
                for d in ues.values():
                    for k, v in d.items():
                        if v is not None: tot[k] = tot.get(k, 0.0) + v
                rec.update(metrics=tot, ues=ues)
            else:
                rec["metrics"] = {k: _num(v) for k, v in meas.get("measData", {}).items()}
            with open(self.out, "a") as f:
                f.write(json.dumps(rec) + "\n")
            self.n += 1
            if self.n % 30 == 1: print(f"[mbp-kpm] {self.n} reports, last: {rec['metrics']}", flush=True)
        except Exception:
            traceback.print_exc()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="MBP KPM logger xApp")
    ap.add_argument("--config", default="")
    ap.add_argument("--http_server_port", type=int, default=8093)
    ap.add_argument("--rmr_port", type=int, default=4561)
    ap.add_argument("--e2_node_id", default="gnbd_001_001_00019b_0")
    ap.add_argument("--ran_func_id", type=int, default=2)
    ap.add_argument("--kpm_report_style", type=int, default=5)
    ap.add_argument("--ue_ids", default="0", help="style 5: the example adds a dummy second UE id itself")
    ap.add_argument("--metrics", default="DRB.UEThpDl,DRB.UEThpUl")
    ap.add_argument("--out", default="/opt/xApps/mbp_data/kpm.jsonl")
    a = ap.parse_args()
    x = MbpKpmLogger(a.config, a.http_server_port, a.rmr_port, a.out)
    x.e2sm_kpm.set_ran_func_id(a.ran_func_id)
    for s in (signal.SIGQUIT, signal.SIGTERM, signal.SIGINT): signal.signal(s, x.signal_handler)
    print(f"[mbp-kpm] {a.e2_node_id}: style {a.kpm_report_style}, UEs {a.ue_ids}, {a.metrics} -> {a.out}", flush=True)
    x.start(a.e2_node_id, a.kpm_report_style, [int(u) for u in a.ue_ids.split(",")], a.metrics.split(","))
