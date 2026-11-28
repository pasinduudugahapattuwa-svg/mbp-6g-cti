#!/usr/bin/env bash
# Start the whole testbed in a tmux session "mbp" (one window per component) and the MBP sensors and lab services.
# Usage: scripts/tb_up.sh [RUN_ID]      e.g. scripts/tb_up.sh w12-run01
#   Attach to watch: tmux attach -t mbp   (Ctrl-b n = next window, Ctrl-b d = detach)
source "$(dirname "$0")/lib.sh"
RUN_ID="${1:-run-$(date +%Y%m%d-%H%M%S)}"
RUN="$DATA/$RUN_ID"
# A reused RUN_ID would append this run's logs and sensor data to the old ones (and old "gNB started" lines would
# fool the start checks), so an existing non-empty run folder is moved aside first.
if [ -d "$RUN" ] && [ -n "$(ls -A "$RUN" 2>/dev/null)" ]; then
  mv "$RUN" "$RUN.old-$(date +%Y%m%d-%H%M%S)"; echo "previous data of $RUN_ID moved to $RUN.old-*"
fi
mkdir -p "$RUN"; ln -sfn "$RUN" "$DATA/current"
PY="$VENV/bin/python"; CODE="$TB/code/tb"
# The gNB/UE busy-poll many CPU cores; scikit-learn's OpenMP threads then spin against them and Python start-up of the
# ML service can take minutes. Two threads per Python process is plenty here.
export OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 MKL_NUM_THREADS=2
# Always run the code of the kit you unzipped: copy it over the working copy made by 07_python_env.sh
if [ -d "$KIT_DIR/tb" ]; then mkdir -p "$CODE" && cp -r "$KIT_DIR/tb/." "$CODE/" && find "$CODE" -name __pycache__ -prune -exec rm -rf {} +; fi
# Preflight: binaries built, configs in place, and passwordless sudo (gNB/UE start in tmux windows, see 01b_sudoers.sh)
GNB_BIN="$SRSRAN_PROJECT/build/apps/gnb/gnb"; UE_BIN="$SRSRAN_4G/build/srsue/src/srsue"
[ -x "$GNB_BIN" ] || die "gNB binary missing: $GNB_BIN (run scripts/02_build_srsran_project.sh)"
[ -x "$UE_BIN" ]  || die "srsUE binary missing: $UE_BIN (run: rm -rf $SRSRAN_4G/build && scripts/03_build_srsran_4g.sh)"
[ -f "$SRSRAN_PROJECT/build/apps/gnb/gnb_zmq.yaml" ] || die "gnb_zmq.yaml missing (run scripts/04_get_core_and_ric.sh)"
[ -f "$SRSRAN_4G/build/srsue/src/ue_zmq.conf" ] || die "ue_zmq.conf missing (run scripts/04_get_core_and_ric.sh)"
sudo -k
for c in "$GNB_BIN" "$UE_BIN" /usr/sbin/ip; do      # -l only checks the permission, nothing is run
  sudo -n -l "$c" >/dev/null 2>&1 || die "sudo would ask for a password for $c: run scripts/01b_sudoers.sh (after both builds), then try again"
done
# Preflight: lab services and Python side (steps 05 and 07)
[ -x "$OPENSSL35/bin/openssl" ] || die "OpenSSL 3.5 missing ($OPENSSL35): run scripts/05_build_openssl35.sh"
[ -f "$TB/pqc/cert.pem" ] && [ -f "$TB/pqc/key.pem" ] || die "PQC lab certificate missing ($TB/pqc): run scripts/05_build_openssl35.sh"
[ -x "$PY" ] || die "Python venv missing ($VENV): run scripts/07_python_env.sh ~/mbp_transfer_to_ubuntu.zip"
[ -f "$CODE/services/ml_service.py" ] || die "kit code not in $CODE: run scripts/07_python_env.sh ~/mbp_transfer_to_ubuntu.zip"
"$PY" -c "import numpy, pandas, sklearn" 2>/dev/null || die "Python packages missing in $VENV: run scripts/07_python_env.sh"
command -v iperf3 >/dev/null && command -v tshark >/dev/null || die "iperf3/tshark missing: run scripts/01_install_base.sh"
ok "preflight passed"
# no "sudo -v": every root command used here is in /etc/sudoers.d/mbp-testbed (01b), so unattended loops need no password
# keep a tmux window open after its program exits, so the error stays visible
hold() { echo "$1; rc=\$?; echo; echo \"[exited with code \$rc] - this window stays open so you can read the error\"; sleep infinity"; }
tmux has-session -t mbp 2>/dev/null && die "testbed already running (scripts/tb_down.sh first)"
echo "$RUN_ID" > "$STATE/run_id"; echo clean > "$STATE/quantum_mode"

say "1/8 Open5GS 5G core"
tmux new-session -d -s mbp -n core "cd $SRSRAN_PROJECT/docker && docker compose up 5gc 2>&1 | tee $RUN/core.log"
tmux set-option -t mbp remain-on-exit on      # a pane whose program exits stays visible (and can still be split)
wait_for "core network $CORE_NET_HOST present" 120 bash -c "ip -4 addr | grep -q '$CORE_NET_HOST/'"
wait_soft "AMF ready (NGAP in core log)" 90 bash -c "grep -qiE 'ngap' $RUN/core.log"

say "2/8 Near-RT RIC"
tmux new-window -t mbp -n ric "cd $RIC && docker compose up 2>&1 | tee $RUN/ric.log"
wait_for "RIC ready (RMR is ready now)" 300 grep -q "RMR is ready now" "$RUN/ric.log"

say "3/8 gNB (ZMQ, E2 to e2term $E2TERM)"
# gNB/UE print to a terminal (tmux pane) and the pane is copied to the log: piping them into tee instead makes their
# output block-buffered, so the log stays empty for minutes
tmux new-window -t mbp -n gnb "$(hold "sleep 1; cd $SRSRAN_PROJECT/build/apps/gnb && sudo -n $GNB_BIN -c gnb_zmq.yaml e2 --addr=$E2TERM --bind_addr=$RIC_BRIDGE")"
tmux pipe-pane -t mbp:gnb -o "cat >> $RUN/gnb.log"
wait_soft "gNB started" 60 grep -qi "gnb started" "$RUN/gnb.log"
wait_soft "E2 connection to the RIC" 30 grep -qiE "Near-RT-RIC.*completed|e2.*setup" "$RUN/gnb.log"

say "4/8 srsUE in network namespace $UE_NS"
sudo ip netns list | grep -qw "$UE_NS" || sudo ip netns add "$UE_NS"
for i in $(seq 30); do pgrep -x gnb >/dev/null && break; sleep 1; done
pgrep -x gnb >/dev/null || { tail -n 25 "$RUN/gnb.log"; die "gNB is not running - its last output is above (also: tmux attach -t mbp, window gnb)"; }
tmux new-window -t mbp -n ue "$(hold "sleep 1; cd $SRSRAN_4G/build/srsue/src && sudo -n $UE_BIN ue_zmq.conf")"
tmux pipe-pane -t mbp:ue -o "cat >> $RUN/ue.log"
for i in $(seq 120); do sudo ip netns exec "$UE_NS" ip -4 addr show tun_srsue 2>/dev/null | grep -q inet && break; sleep 1; done
sudo ip netns exec "$UE_NS" ip -4 addr show tun_srsue 2>/dev/null | grep -q inet \
  || { echo "--- gnb.log (last 15) ---"; tail -n 15 "$RUN/gnb.log"; echo "--- ue.log (last 25) ---"; tail -n 25 "$RUN/ue.log"; die "UE has no IP after 120 s - logs above"; }
ok "UE has an IP on tun_srsue"
sudo ip ro replace 10.45.0.0/16 via "$CORE_UPF"
sudo ip netns exec "$UE_NS" ip route replace default via "$UPF_GW" dev tun_srsue
wait_for "UE -> core ping" 30 sudo ip netns exec "$UE_NS" ping -c1 -W1 "$UPF_GW"
wait_for "UE -> host services ($CORE_NET_HOST)" 30 sudo ip netns exec "$UE_NS" ping -c1 -W1 "$CORE_NET_HOST"

say "5/8 Lab services: ML/QML service, PQC TLS endpoints, IOC address, iperf3 servers"
tmux new-window -t mbp -n mlsvc "$PY $CODE/services/ml_service.py --host 0.0.0.0 --port $ML_PORT --out $RUN 2>&1 | tee $RUN/ml_service.log"
tmux new-window -t mbp -n pqc "cd $TB/pqc && $OPENSSL35/bin/openssl s_server -accept $CORE_NET_HOST:$PQC_PORT -cert cert.pem -key key.pem -tls1_3 -groups X25519MLKEM768:X25519 -www -quiet"
tmux split-window -t mbp:pqc "cd $TB/pqc && $OPENSSL35/bin/openssl s_server -accept $CORE_NET_HOST:$PQC_WEAK_PORT -cert cert.pem -key key.pem -tls1_3 -groups X25519 -www -quiet"
ip link show "$IOC_IF" >/dev/null 2>&1 || { sudo ip link add "$IOC_IF" type dummy; sudo ip addr add "$IOC_IP/32" dev "$IOC_IF"; sudo ip link set "$IOC_IF" up; }
tmux new-window -t mbp -n iperf "iperf3 -s -B $CORE_NET_HOST -p 5201"
tmux split-window -t mbp:iperf "iperf3 -s -B $IOC_IP -p 5202"
# iperf3 serves one client at a time and 5201 is used all the time by the background traffic: scenario load uses 5203
tmux split-window -t mbp:iperf "iperf3 -s -B $CORE_NET_HOST -p 5203"
tmux split-window -t mbp:iperf "iperf -s -u -B $CORE_NET_HOST"

wait_for "ML service answering on $CORE_NET_HOST:$ML_PORT" 180 curl -sf "http://$CORE_NET_HOST:$ML_PORT/health"
wait_for "PQC endpoint $PQC_PORT (hybrid ML-KEM)" 20 timeout 2 bash -c "</dev/tcp/$CORE_NET_HOST/$PQC_PORT"
wait_for "PQC endpoint $PQC_WEAK_PORT (classical)" 20 timeout 2 bash -c "</dev/tcp/$CORE_NET_HOST/$PQC_WEAK_PORT"

say "6/8 KPM monitor (srsRAN example xApp kpm_mon_xapp.py, E2SM-KPM style 5, 1 s) -> $RUN/kpm.jsonl"
# The unmodified srsRAN example xApp on its default ports (RMR 4562, HTTP 8092) - the combination verified on this
# testbed - with its console output turned into kpm.jsonl by sensors/kpm_stdout_parser.py on the host.
cp "$CODE/xapps/"*.py "$RIC/xApps/python/"; chmod +x "$RIC/xApps/python/"*.py
KPM_CMD="cd $RIC && docker compose exec -T python_xapp_runner python3 -u ./kpm_mon_xapp.py --metrics=DRB.UEThpDl,DRB.UEThpUl --kpm_report_style=5 2>&1 | $PY -u $CODE/sensors/kpm_stdout_parser.py --out $RUN/kpm.jsonl | tee -a $RUN/kpm_xapp.log"
# The subscription manager answers HTTP 503 for a while after the RIC starts; a KPM xApp started then exits with
# "ApiException: (503) Service Unavailable". Give the RIC time, and retry below if the first subscription still fails.
sleep 15
tmux new-window -t mbp -n kpm "$(hold "$KPM_CMD")"
for attempt in 1 2 3; do
  for i in $(seq 45); do [ -s "$RUN/kpm.jsonl" ] && break; sleep 1; done
  [ -s "$RUN/kpm.jsonl" ] && break
  warn "no KPM reports after 45 s (attempt $attempt/3): restarting the KPM xApp"
  echo "=== restart attempt $attempt ===" >> "$RUN/kpm_xapp.log"
  kill_xapps "kpm_mon_xapp.py"; sleep 5
  tmux respawn-window -k -t mbp:kpm "$(hold "$KPM_CMD")"
done
[ -s "$RUN/kpm.jsonl" ] && ok "KPM reports arriving" \
  || die "no KPM reports after 3 attempts - see $RUN/kpm_xapp.log and: docker logs ric_submgr 2>&1 | grep -i fail | tail -3"
"$PY" "$CODE/sensors/ric_sensor.py" --approve --ric "$RIC" --out "$STATE/approved_xapps.json"   # inventory of approved xApps (sha256)

say "7/8 Sensors: RIC process/xApp sensor, core-network TLS + flow sensor"
BR=$(core_bridge); echo "core bridge interface: $BR"
tmux new-window -t mbp -n sensors "$PY $CODE/sensors/ric_sensor.py --ric $RIC --approved $STATE/approved_xapps.json --out $RUN/ric.jsonl"
# tshark needs group wireshark. If it was added after this login, the shell does not have it yet: sg gives it.
NET="$PY $CODE/sensors/net_sensor.py --iface $BR --out $RUN --exclude-port 8080"
if ! id -nG | grep -qw wireshark; then
  getent group wireshark | grep -qw "$USER" && NET="sg wireshark -c '$NET'" \
    || warn "$USER is not in group wireshark: run 'sudo usermod -aG wireshark $USER', log out and in"
fi
tmux split-window -t mbp:sensors "$(hold "$NET")"

say "8/8 Background (normal) traffic from the UE: ping, 2 Mbit/s, ML client, PQC handshakes"
U="sudo ip netns exec $UE_NS sudo -u $USER"
tmux new-window -t mbp -n bg "$U ping -i 1 $UPF_GW > $RUN/ping.log"
tmux split-window -t mbp:bg "$U bash -c 'while true; do iperf3 -c $CORE_NET_HOST -p 5201 -b 2M -t 300 -J >> $RUN/iperf_bg.json; done'"
tmux split-window -t mbp:bg "$U $PY $CODE/clients/ml_client.py --url http://$CORE_NET_HOST:$ML_PORT --mode normal --kpm $RUN/kpm.jsonl"
tmux split-window -t mbp:bg "$U $PY $CODE/clients/pqc_client.py --openssl $OPENSSL35/bin/openssl --host $CORE_NET_HOST --port $PQC_PORT --every 30 --out $RUN/pqc_client.jsonl"
tmux select-layout -t mbp:bg tiled
ok "Testbed up. Run folder: $RUN"
echo "Check: scripts/tb_status.sh   Watch: tmux attach -t mbp   Stop: scripts/tb_down.sh"
