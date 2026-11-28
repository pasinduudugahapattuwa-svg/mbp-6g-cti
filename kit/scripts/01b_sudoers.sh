#!/usr/bin/env bash
# Step 1b - let this user run the radio binaries and network commands with sudo without a password.
# Needed because tb_up.sh starts gNB and srsUE inside tmux windows: each window is a new terminal, and Ubuntu asks for
# the sudo password again in every new terminal, so the gNB/UE would wait for a password nobody types.
source "$(dirname "$0")/lib.sh"
F=/etc/sudoers.d/mbp-testbed
T=$(mktemp)
cat > "$T" <<EOS
# MBP srsRAN testbed: commands $USER may run as root without a password
$USER ALL=(root) NOPASSWD: $SRSRAN_PROJECT/build/apps/gnb/gnb, $SRSRAN_4G/build/srsue/src/srsue, /usr/sbin/ip, /usr/bin/ip, /usr/sbin/iptables, /usr/bin/kill, /usr/bin/pkill
EOS
sudo visudo -cf "$T" >/dev/null || die "sudoers syntax check failed"
sudo install -m 0440 -o root -g root "$T" "$F"; rm -f "$T"
sudo -k; sudo -n ip netns list >/dev/null && ok "passwordless sudo works for the testbed commands ($F)" \
  || warn "passwordless sudo check failed; see $F"
