#!/usr/bin/env bash
# Step 4 - Open5GS 5G core (srsRAN docker setup) and the O-RAN SC Near-RT RIC (srsRAN oran-sc-ric), images built once.
source "$(dirname "$0")/lib.sh"
docker info >/dev/null 2>&1 || die "docker not usable without sudo: log out and in again after step 1"

say "Open5GS 5GC image (srsRAN_Project/docker, service 5gc)"
[ -f "$SRSRAN_PROJECT/docker/docker-compose.yml" ] || die "run step 2 first"
core_compose build 5gc
ok "5gc image built. The subscriber database already contains the srsUE SIM (IMSI 001010123456780)."

say "O-RAN SC RIC ($ORAN_SC_RIC_REF)"
[ -d "$RIC/.git" ] || git clone https://github.com/srsran/oran-sc-ric "$RIC"
git -C "$RIC" fetch --all; git -C "$RIC" checkout "$ORAN_SC_RIC_REF"
ric_compose build
record_version oran-sc-ric "$RIC"

say "Copy the gNB and UE ZMQ configs shipped with oran-sc-ric (E2 enabled) next to the binaries"
cp "$RIC/e2-agents/srsRAN/gnb_zmq.yaml" "$SRSRAN_PROJECT/build/apps/gnb/gnb_zmq.yaml"
cp "$RIC/e2-agents/srsRAN/ue_zmq.conf"  "$SRSRAN_4G/build/srsue/src/ue_zmq.conf"
grep -A6 '^e2:' "$SRSRAN_PROJECT/build/apps/gnb/gnb_zmq.yaml" || warn "no e2 section in gnb_zmq.yaml: add enable_du_e2/e2sm_kpm_enabled/e2sm_rc_enabled"
grep -E 'netns|device_name' "$SRSRAN_4G/build/srsue/src/ue_zmq.conf" || true

say "Install the MBP xApps into the RIC xApp folder (mounted live in python_xapp_runner)"
mkdir -p "$RIC/xApps/python/mbp_data"
cp "$KIT_DIR/tb/xapps/"*.py "$RIC/xApps/python/"
chmod +x "$RIC/xApps/python/"*.py
ok "Core and RIC ready. Next: scripts/05_build_openssl35.sh"
