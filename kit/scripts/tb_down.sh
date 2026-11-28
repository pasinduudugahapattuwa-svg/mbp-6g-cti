#!/usr/bin/env bash
# Stop the testbed (OpenCTI keeps running unless --all).
source "$(dirname "$0")/lib.sh"
set +e
RUN="$(readlink -f "$DATA/current" 2>/dev/null)"
if [ -d "$RUN" ]; then   # keep the detailed srsRAN logs of this run (the next run overwrites /tmp/gnb.log and /tmp/ue.log)
  for f in gnb ue; do [ -r /tmp/$f.log ] && tail -n 50000 /tmp/$f.log > "$RUN/${f}_detail.log"; done
  { echo "gnb running: $(pgrep -x gnb >/dev/null && echo yes || echo no)"; echo "srsue running: $(pgrep -x srsue >/dev/null && echo yes || echo no)"; } > "$RUN/processes_at_stop.txt"
fi
say "Stopping clients, sensors and radio"
sudo pkill -f "$TB/code/tb/" ; sudo pkill -x srsue; sleep 2; sudo pkill -x gnb; pkill -f "openssl s_server"; pkill iperf3
tmux kill-session -t mbp 2>/dev/null
say "Stopping RIC and 5GC containers"
ric_compose down; core_compose down
sudo ip netns del "$UE_NS" 2>/dev/null; sudo ip link del "$IOC_IF" 2>/dev/null
sudo iptables -t nat -S PREROUTING | grep -q "mbp-downgrade" && sudo iptables -t nat -D PREROUTING -p tcp -d "$CORE_NET_HOST" --dport "$PQC_PORT" -m comment --comment mbp-downgrade -j REDIRECT --to-ports "$PQC_WEAK_PORT"
if [ "${1:-}" = "--all" ]; then (cd "$OPENCTI_DIR" && docker compose stop); fi
ok "Testbed stopped. Data kept in $DATA"
