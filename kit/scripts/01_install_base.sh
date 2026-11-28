#!/usr/bin/env bash
# Step 1 - system packages, Docker Engine + compose plugin, capture and traffic tools, kernel settings.
source "$(dirname "$0")/lib.sh"

say "Ubuntu packages (build tools, srsRAN dependencies, ZeroMQ, tools)"
export DEBIAN_FRONTEND=noninteractive
# let members of group wireshark capture packets (tshark sensor runs without sudo)
echo "wireshark-common wireshark-common/install-setuid boolean true" | sudo debconf-set-selections
sudo apt-get update
sudo -E apt-get install -y \
  git curl wget ca-certificates gnupg jq uuid-runtime tmux htop net-tools iproute2 iputils-ping \
  build-essential cmake make gcc g++ pkg-config perl \
  libfftw3-dev libmbedtls-dev libsctp-dev libyaml-cpp-dev libgtest-dev \
  libboost-program-options-dev libconfig++-dev libzmq3-dev \
  iperf iperf3 tshark \
  python3 python3-venv python3-pip python3-dev

say "Docker Engine (official repository)"
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  sudo install -m 0755 -d /etc/apt/keyrings
  sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  sudo chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    | sudo tee /etc/apt/sources.list.d/docker.list >/dev/null
  sudo apt-get update
  sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi
sudo usermod -aG docker "$USER" || true
sudo usermod -aG wireshark "$USER" || true     # lets tshark capture without sudo after re-login

say "Kernel settings (OpenCTI ElasticSearch, SCTP for E2/NGAP)"
sudo sysctl -w vm.max_map_count=1048575
grep -q '^vm.max_map_count' /etc/sysctl.conf || echo 'vm.max_map_count=1048575' | sudo tee -a /etc/sysctl.conf
sudo modprobe sctp || warn "sctp module not loaded; E2 and NGAP need SCTP"
echo sctp | sudo tee /etc/modules-load.d/sctp.conf >/dev/null

say "CPU in performance mode (helps ZMQ real-time timing)"
sudo apt-get install -y "linux-tools-$(uname -r)" >/dev/null 2>&1 || true
sudo cpupower frequency-set -g performance 2>/dev/null || warn "cpupower not available for this kernel; skip"

"$HERE/01b_sudoers.sh"

ok "Base install done. LOG OUT AND BACK IN (docker and wireshark groups), then run scripts/02_build_srsran_project.sh"
