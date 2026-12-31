#!/data/data/com.termux/files/usr/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 yoyicue
# Modifications Copyright (C) 2026 ionx-core contributors
#
# Termux-side watcher for the runtime-root ionx daemon. By default it stays
# alive (intended as a tmux service) and rechecks swap state every 30s,
# re-applying setup_swap.sh if root or swap drops.
# Pass --once to activate once and exit as soon as swap is active.
set -u
set -o pipefail

ROOT_SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT_SCRIPT="$ROOT_SCRIPT_DIR/setup_swap.sh"
if [ -z "${IONX:-}" ] && [ -f "$HOME/.config/ionx-su.env" ]; then
  # shellcheck disable=SC1091
  . "$HOME/.config/ionx-su.env"
fi
if [ -z "${IONX:-}" ]; then
  if [ -x "$HOME/ionx" ]; then IONX="$HOME/ionx"
  elif command -v ionx >/dev/null 2>&1; then IONX="$(command -v ionx)"
  else IONX="/data/local/tmp/.ionx"; fi
fi
ONCE=0
for arg in "$@"; do
  case "$arg" in
    --once|-1) ONCE=1 ;;
    -h|--help) echo "Usage: $0 [--once]   (default: stay resident and recheck every 30s)"; exit 0 ;;
  esac
done

LOG="$HOME/swap-activate.log"
LOCK="$HOME/.swap-activate.lock"

log() {
  printf '[%s] %s\n' "$(date '+%F %T')" "$*" | tee -a "$LOG"
}

[ -r "$ROOT_SCRIPT" ] || { log "missing $ROOT_SCRIPT"; exit 1; }

# Only one watcher may poll/activate at a time.  A short wait lets a tmux
# restart or a concurrent manual invocation settle.
exec 8>"$LOCK" || { log "cannot open $LOCK"; exit 1; }
if ! flock -w 5 8; then
  log "another activate_swap.sh is already running; exiting"
  exit 0
fi

log "waiting for ionx root daemon..."
active=0
failing=0
while true; do
  root=0
  if [ -x "$IONX" ]; then
    id_out=$(timeout 5 "$IONX" --status -c "id" 2>/dev/null || true)
    case "$id_out" in
      *"uid=0(root)"*) root=1 ;;
    esac
  fi

  if [ "$root" = 1 ]; then
    # Stream the root-side output (including dd progress) to both the
    # terminal and the log instead of capturing it silently.
    if timeout 600 "$IONX" --status -c "sh '$ROOT_SCRIPT'" 2>&1 | tee -a "$LOG"; then
      if [ "$active" = 0 ]; then
        log "traditional swap active"
      fi
      active=1
      failing=0
      if [ "$ONCE" = 1 ]; then
        exit 0
      fi
    else
      rc=${PIPESTATUS[0]}
      if [ "$active" = 1 ] || [ "$failing" = 0 ]; then
        log "swap setup failed (rc=$rc)"
        failing=1
      fi
      active=0
      if [ "$ONCE" = 1 ]; then
        exit "$rc"
      fi
    fi
  else
    if [ "$ONCE" = 1 ]; then
      log "root daemon unavailable"
      exit 1
    fi
    if [ "$active" = 1 ]; then
      log "root daemon unavailable; will retry"
      active=0
    fi
  fi

  sleep 30
done
