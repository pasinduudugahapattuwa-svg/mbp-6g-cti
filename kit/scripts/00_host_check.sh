#!/usr/bin/env bash
# Step 0 - check that this machine can run the testbed (Ubuntu 24.04, >= 8 cores, >= 32 GB RAM, >= 120 GB free disk).
source "$(dirname "$0")/lib.sh"

say "Host check"
. /etc/os-release
echo "OS: $PRETTY_NAME"; [ "$VERSION_ID" = "24.04" ] || warn "Tested for Ubuntu 24.04; you have $VERSION_ID"
cores=$(nproc); echo "CPU threads: $cores ($(lscpu | awk -F: '/Model name/ {gsub(/^ +/,"",$2); print $2; exit}'))"
[ "$cores" -ge 8 ] || warn "gNB with ZMQ needs >= 5 cores; with OpenCTI and the RIC on the same host use >= 8"
mem=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo); echo "RAM: ${mem} GB"
[ "$mem" -ge 30 ] || warn "OpenCTI (about 10 GB) + RIC + gNB/UE: 32 GB recommended"
free_gb=$(df -BG --output=avail "$HOME" | tail -1 | tr -dc 0-9); echo "Free disk in \$HOME: ${free_gb} GB"
[ "$free_gb" -ge 120 ] || warn "Builds + docker images + OpenCTI data need about 120 GB"
grep -q avx2 /proc/cpuinfo && ok "AVX2 present (srsRAN uses it)" || warn "No AVX2: srsRAN will be slow"
systemd-detect-virt -q && warn "Running in a VM ($(systemd-detect-virt)): give it all cores; ZMQ timing may suffer" || ok "Bare metal"
echo "CPU governor: $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo n/a)"
ok "Host check done. Next: scripts/01_install_base.sh"
