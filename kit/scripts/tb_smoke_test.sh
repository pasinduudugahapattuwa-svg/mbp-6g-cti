#!/usr/bin/env bash
# W11 testbed smoke test: the srsRAN tutorial checks (ping both ways, iperf UL), plus the MBP sensor chain.
source "$(dirname "$0")/lib.sh"
RUN="$(readlink -f "$DATA/current")"
say "Ping UE -> core (10 packets)";       sudo ip netns exec "$UE_NS" ping -c 10 -i 0.2 "$UPF_GW" | tail -2
say "Ping core -> UE (10 packets)";       ping -c 10 -i 0.2 "$UE_IP" | tail -2
say "iperf UDP uplink 10 Mbit/s, 20 s (srsRAN tutorial test)"
sudo ip netns exec "$UE_NS" iperf -c "$CORE_NET_HOST" -u -b 10M -i 5 -t 20 | tail -4
say "KPM throughput seen by the RIC during the test (last 5 reports)"
{ tail -n 5 "$RUN/kpm.jsonl" 2>/dev/null || echo "(no KPM reports yet)"; } | { grep "^{" || true; } | "$VENV/bin/python" -c 'import sys,json
for l in sys.stdin:
    r=json.loads(l); print(r["t_iso"], {k: v for k, v in r["metrics"].items()})'
say "KPM monitor (srsRAN example xApp, window kpm) - last indication"
grep -a -B1 -A6 "RIC Indication Received" "$RUN/kpm_xapp.log" | tail -8
ok "Smoke test done"
