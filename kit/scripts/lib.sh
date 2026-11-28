# shellcheck shell=bash
# Helper functions sourced by the scripts.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.env
source "$HERE/common.env"
mkdir -p "$TB" "$SRC" "$DATA" "$MODELS" "$TRANSFER" "$STATE"

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[fail]\033[0m %s\n' "$*"; exit 1; }

# wait_for "description" timeout_seconds command...
wait_for() {
  local what="$1" t="$2"; shift 2
  for ((i = 0; i < t; i++)); do
    if "$@" >/dev/null 2>&1; then ok "$what"; return 0; fi
    sleep 1
  done
  die "$what: not ready after ${t}s"
}

# wait_soft: like wait_for but only warns (log wording differs between versions)
wait_soft() {
  local what="$1" t="$2"; shift 2
  for ((i = 0; i < t; i++)); do
    if "$@" >/dev/null 2>&1; then ok "$what"; return 0; fi
    sleep 1
  done
  warn "$what: not confirmed from the log after ${t}s - continuing (check the tmux window)"
}

record_version() {   # record_version name dir
  local name="$1" dir="$2"
  if [ -d "$dir/.git" ]; then
    echo "$name $(git -C "$dir" describe --tags --always 2>/dev/null) $(git -C "$dir" rev-parse HEAD)" >> "$TB/versions.txt"
  fi
}

core_bridge() {   # docker bridge interface that holds $CORE_NET_HOST (Open5GS network)
  ip -o -4 addr show | awk -v ip="$CORE_NET_HOST" '$4 ~ "^"ip"/" {print $2; exit}'
}

ric_compose()  { (cd "$RIC" && docker compose "$@"); }
core_compose() { (cd "$SRSRAN_PROJECT/docker" && docker compose "$@"); }

# Stop xApps inside the RIC runner whose command line contains a pattern. Stopping "docker compose exec" (Ctrl-C or
# timeout) does NOT stop the xApp inside the container; it keeps its ports and E2 subscription.
kill_xapps() {
  local cid; cid= || return 0
  [ -n "" ] || return 0
  docker top "" -eo pid,args | awk -v p="" 'NR>1 && index(/bin/bash,p) {print }' | xargs -r sudo -n kill
}
