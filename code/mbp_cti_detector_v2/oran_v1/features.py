"""Telemetry and CTI features for AI detector v1 (one row per cell-minute)."""
import json, re
import numpy as np, pandas as pd

ROLL = ["thp_ratio_log", "e2_ctrl_msgs", "api_queries", "ctrl_flips", "infer_latency_ms",
        "pqc_hs_failures", "mirror_mb"]


def load_iocs(bundle_path=None):
    """Indicator values (IPv4, domain) from a STIX bundle: the CTI part of the feature set."""
    if not bundle_path:
        from telemetry_sim import IOC_IPS, IOC_DOMAINS
        return set(IOC_IPS) | set(IOC_DOMAINS)
    objs = json.load(open(bundle_path))["objects"]
    vals = set()
    for o in objs:
        if o.get("type") == "indicator":
            vals |= set(re.findall(r"(?:ipv4-addr:value|domain-name:value|src_ref\.value)\s*=\s*'([^']+)'", o["pattern"]))
    return vals


def build_features(d, iocs):
    d = d.sort_values(["run_id", "cell", "minute"]).reset_index(drop=True)
    f = pd.DataFrame(index=d.index)
    expected = (d.prb_util * 100 * 0.15 * d.cqi_mean).clip(lower=1e-3)
    f["thp_ratio_log"] = np.log((d.dl_thp_mbps + 1e-3) / expected)          # physical consistency (AI-3)
    f["prb_util"] = d.prb_util; f["cqi_mean"] = d.cqi_mean; f["dl_thp_mbps"] = d.dl_thp_mbps
    f["active_ues"] = d.active_ues; f["rrc_attempts"] = d.rrc_attempts
    f["ho_fail_rate"] = 1 - d.ho_success / d.ho_attempts.clip(lower=1)
    f["e2_ctrl_msgs"] = d.e2_ctrl_msgs; f["e2_ctrl_ratio"] = d.e2_ctrl_msgs / d.e2_ind_msgs.clip(lower=1)
    f["e2_unknown_xapp_msgs"] = d.e2_unknown_xapp_msgs
    f["api_queries"] = d.api_queries; f["api_top_caller_share"] = d.api_top_caller_share
    f["api_input_entropy"] = d.api_input_entropy
    f["ctrl_actions"] = d.ctrl_actions; f["ctrl_flips"] = d.ctrl_flips; f["ctrl_conflicts"] = d.ctrl_conflicts
    f["infer_latency_ms"] = d.infer_latency_ms; f["infer_errors"] = d.infer_errors
    f["pqc_hs_failures"] = d.pqc_hs_failures; f["pqc_hs_fail_ratio"] = d.pqc_hs_failures / d.pqc_handshakes.clip(lower=1)
    f["pqc_malformed"] = d.pqc_malformed; f["mirror_mb"] = d.mirror_mb
    f["cti_ioc_hits"] = d.peers.apply(lambda ps: sum(p in iocs for p in str(ps).split(";")))   # CTI feature
    hour = (d.minute / 60.0) % 24
    f["hour_sin"] = np.sin(2 * np.pi * hour / 24); f["hour_cos"] = np.cos(2 * np.pi * hour / 24)
    g = pd.concat([d[["run_id", "cell"]], f[ROLL]], axis=1).groupby(["run_id", "cell"])
    for col in ROLL:   # 5-minute trailing context per cell (no look-ahead)
        f[f"{col}_m5"] = g[col].transform(lambda s: s.rolling(5, min_periods=1).mean())
        f[f"{col}_s5"] = g[col].transform(lambda s: s.rolling(5, min_periods=2).std()).fillna(0)
    meta = d[["run_id", "seed", "cell", "minute", "timestamp", "label", "ground_truth", "episode_id",
              "benign_event", "simulation_flag"]]
    return meta, f
