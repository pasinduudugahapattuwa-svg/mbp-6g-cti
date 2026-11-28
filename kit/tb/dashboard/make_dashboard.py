#!/usr/bin/env python3
"""W15 dashboard: one self-contained HTML page per experiment showing, for every incident, the attack technique, the CTI
context (attack pattern, matched indicators, sightings, repeat / co-occurrence, severity reasons), the affected O-RAN
or quantum asset, the confidence, and a timeline with the scenario ground truth underneath.

  python make_dashboard.py --results ~/mbp_tb/results/w15 --runs ~/mbp_tb/data/w15-run01 [--title "..."]
  -> RESULTS/dashboard.html (open in any browser; no server needed)
"""
import argparse, html, json, os, sys
import pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import read_jsonl, ASSETS

SEV = {1: "#dbe9f6", 2: "#b8d4ee", 3: "#f6d28b", 4: "#f0a35e", 5: "#d9534f"}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--results", required=True); ap.add_argument("--runs", nargs="+", default=[])
    ap.add_argument("--title", default="MBP 6G CTI - srsRAN testbed incidents")
    a = ap.parse_args()
    b = json.load(open(os.path.join(a.results, "cti_dataset_tb_bundle.json")))["objects"]
    by = {o["id"]: o for o in b}
    rels = [o for o in b if o["type"] == "relationship"]
    incs = [o for o in b if o["type"] == "incident" and "sim:testbed" in o.get("labels", [])]
    gt = [g for r in a.runs for g in read_jsonl(os.path.join(r, "ground_truth.jsonl"))]
    rows = []
    for o in sorted(incs, key=lambda x: x["created"]):
        ext = next(iter(o.get("extensions", {}).values()), {})
        linked = [by.get(r["target_ref"]) for r in rels if r["source_ref"] == o["id"]]
        pat = next((x["name"] for x in linked if x and x["type"] == "attack-pattern"), "")
        inds = [x["name"] for x in linked if x and x["type"] == "indicator"]
        rows.append({"first": ext.get("first_seen", o["created"]), "last": ext.get("last_seen", o["modified"]),
                     "technique": ext.get("technique"), "pattern": pat, "asset": ext.get("asset_key"),
                     "asset_desc": ASSETS.get(ext.get("asset_key"), ""), "confidence": o.get("confidence"),
                     "severity": ext.get("severity"), "why": "; ".join(ext.get("severity_reasons", [])),
                     "events": ext.get("event_count"), "indicators": ", ".join(inds) or "-",
                     "truth_share": ext.get("lab_ground_truth_share")})
    D = pd.DataFrame(rows)
    t_all = [pd.Timestamp(x).timestamp() for x in list(D["first"]) + list(D["last"])] if len(D) else []
    t_all += [g["t_start"] for g in gt] + [g["t_end"] for g in gt]
    t0, t1 = (min(t_all), max(t_all)) if t_all else (0, 1)
    X = lambda t: 160 + 820 * (t - t0) / max(1, t1 - t0)
    lanes = sorted(set(D.technique) | {g["technique"] or g["scenario"] for g in gt}) if len(D) or gt else []
    svg = [f'<svg viewBox="0 0 1000 {40 + 22 * len(lanes)}" width="100%">']
    for i, l in enumerate(lanes):
        y = 20 + 22 * i
        svg.append(f'<text x="155" y="{y + 12}" text-anchor="end" font-size="11">{html.escape(str(l))}</text>')
        for g in gt:
            if (g["technique"] or g["scenario"]) == l:
                c = "#cfe8cf" if g["benign"] else "#e6e6e6"
                svg.append(f'<rect x="{X(g["t_start"]):.1f}" y="{y}" width="{max(2, X(g["t_end"]) - X(g["t_start"])):.1f}" height="16" fill="{c}"><title>ground truth: {g["scenario"]}</title></rect>')
        for _, r in D[D.technique == l].iterrows():
            s, e = pd.Timestamp(r["first"]).timestamp(), pd.Timestamp(r["last"]).timestamp()
            svg.append(f'<rect x="{X(s):.1f}" y="{y + 4}" width="{max(3, X(e) - X(s)):.1f}" height="8" fill="{SEV.get(r.severity, "#999")}" stroke="#333" stroke-width="0.5"><title>incident severity {r.severity}, confidence {r.confidence}</title></rect>')
    svg.append("</svg>")
    trs = "".join(
        f'<tr><td>{html.escape(str(r["first"]))[:19]}</td><td><b>{html.escape(str(r.technique))}</b><br><small>{html.escape(r.pattern)}</small></td>'
        f'<td>{html.escape(str(r.asset))}<br><small>{html.escape(r.asset_desc)}</small></td><td>{r.confidence}</td>'
        f'<td style="background:{SEV.get(r.severity, "#fff")}">{r.severity}</td><td><small>{html.escape(r.why)}</small></td>'
        f'<td><small>{html.escape(r.indicators)}</small></td><td>{r.events}</td><td>{r.truth_share}</td></tr>' for _, r in D.iterrows())
    page = f"""<!doctype html><html><head><meta charset="utf-8"><title>MBP CTI Testbed Dashboard</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#222}}table{{border-collapse:collapse;width:100%;font-size:13px}}
td,th{{border:1px solid #ccc;padding:5px;vertical-align:top}}th{{background:#1F3864;color:#fff;text-align:left}}small{{color:#555}}</style></head>
<body><h2>{html.escape(a.title)}</h2>
<p>{len(D)} incidents created by the MBP AI-&gt;CTI pipeline from testbed detections. Grey bars: attack scenarios (ground truth);
green bars: benign controls; small bars: incidents coloured by severity (1 light blue to 5 red).</p>
{''.join(svg)}
<table><tr><th>First seen (UTC)</th><th>Technique / attack pattern</th><th>Affected asset</th><th>Confidence</th><th>Severity</th>
<th>CTI context (severity reasons)</th><th>Matched indicators</th><th>Events</th><th>Lab truth share</th></tr>{trs}</table>
<p><small>Lab data from the srsRAN testbed (sim:testbed). Incidents are automated hypotheses until an analyst confirms them.</small></p></body></html>"""
    out = os.path.join(a.results, "dashboard.html"); open(out, "w").write(page); print("dashboard ->", out)


if __name__ == "__main__":
    main()
