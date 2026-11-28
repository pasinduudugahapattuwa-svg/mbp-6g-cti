#!/usr/bin/env bash
# Health check of every component; prints PASS/FAIL lines (use before every experiment run).
source "$(dirname "$0")/lib.sh"
set +e
RUN="$(readlink -f "$DATA/current")"; fails=0
chk() { if eval "$2" >/dev/null 2>&1; then ok "$1"; else printf '\033[1;31m[FAIL]\033[0m %s\n' "$1"; fails=$((fails+1)); fi; }
fresh() { [ -f "$1" ] && [ $(( $(date +%s) - $(stat -c %Y "$1") )) -lt "${2:-20}" ]; }   # file written in last N s

echo "Run folder: $RUN"
chk "5GC container running"            "core_compose ps --status running | grep -q 5gc"
chk "RIC containers running (>= 6)"    "[ \$(ric_compose ps --status running -q | wc -l) -ge 6 ]"
chk "gNB process"                       "pgrep -x gnb"
chk "srsUE process"                     "pgrep -x srsue"
chk "E2 connection to RIC (gNB log)"           "grep -qiE 'Near-RT-RIC.*completed|e2.*setup.*(response|success|completed)' $RUN/gnb.log"
chk "UE tun_srsue has $UE_IP"           "sudo ip netns exec $UE_NS ip -4 addr show tun_srsue | grep -q $UE_IP"
chk "UE -> UPF ping"                    "sudo ip netns exec $UE_NS ping -c1 -W1 $UPF_GW"
chk "KPM reports arriving (<20 s old)"  "fresh $RUN/kpm.jsonl 20"
chk "RIC sensor writing"                "fresh $RUN/ric.jsonl 20"
chk "Network sensor writing"            "fresh $RUN/flows.jsonl 30"
chk "ML service answering"              "curl -sf http://$CORE_NET_HOST:$ML_PORT/health"
chk "ML requests logged"                "fresh $RUN/mlsvc.jsonl 20"
chk "PQC endpoint (hybrid) up"          "timeout 3 bash -c '</dev/tcp/$CORE_NET_HOST/$PQC_PORT'"
chk "PQC endpoint (classical) up"       "timeout 3 bash -c '</dev/tcp/$CORE_NET_HOST/$PQC_WEAK_PORT'"
chk "PQC handshakes negotiated ML-KEM"  "grep -q MLKEM $RUN/pqc_client.jsonl"
[ -f "$TB/opencti.env" ] && { source "$TB/opencti.env"; chk "OpenCTI GraphQL" "curl -sf -H 'Authorization: Bearer $OPENCTI_TOKEN' -H 'Content-Type: application/json' -d '{\"query\":\"{ about { version } }\"}' $OPENCTI_URL/graphql"; }
echo; tail -n1 "$RUN/kpm.jsonl" 2>/dev/null | cut -c1-300
[ "$fails" -eq 0 ] && ok "ALL CHECKS PASSED" || warn "$fails check(s) failed - see the runbook troubleshooting table"
exit "$fails"
