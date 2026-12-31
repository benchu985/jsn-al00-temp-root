#!/system/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 ionx-core contributors
# Inspired by ghostlock-play3's hot-upgrade flow (never touches the root provider).
#
# Hot-upgrade a running ionx-core daemon WITHOUT rerunning the exploit or
# touching the exploit's root/payload holder.
#
# Run as ROOT on device (e.g. from an existing root shell, or via an ionx client:
#   ionx -c "sh /path/to/upgrade_su_daemon.sh --new /path/to/new_bin --socket /path/to/sock"
#
# Options:
#   --new PATH     required: new ionx-core binary to install
#   --socket PATH  socket of the daemon to restart (default: IONX_SOCK or running default)
#   --target PATH  binary path to replace (default: readlink /proc/<daemon_pid>/exe)
set -u

NEW=""
SOCK="${IONX_SOCK:-}"
TARGET=""

while [ $# -gt 0 ]; do
  case "$1" in
    --new) NEW="$2"; shift 2 ;;
    --socket) SOCK="$2"; shift 2 ;;
    --target) TARGET="$2"; shift 2 ;;
    -h|--help) echo "usage: upgrade_su_daemon.sh --new BIN [--socket SOCK] [--target OLD_BIN]"; exit 0 ;;
    *) shift ;;
  esac
done

if [ "$(id -u)" != "0" ]; then
  echo "UPGRADE_FAIL must run as root" >&2
  exit 1
fi
if [ -z "$NEW" ] || [ ! -f "$NEW" ]; then
  echo "UPGRADE_FAIL missing --new binary" >&2
  exit 1
fi
if [ -z "$SOCK" ]; then
  SOCK="/data/local/tmp/ionx-core.sock"
fi
PIDF="${SOCK%/*}/ionx.pid"

OPID=""
[ -f "$PIDF" ] && OPID=$(cat "$PIDF" 2>/dev/null)

# Locate the running daemon PID if pidfile is missing or stale. Never match
# unrelated processes: compare the running executable's resolved path.
resolve_exe() {
  _e=$(readlink "/proc/$1/exe" 2>/dev/null || true)
  echo "${_e%" (deleted)"}"
}

if [ -z "$TARGET" ] && [ -n "$OPID" ] && [ -d "/proc/$OPID" ]; then
  TARGET=$(resolve_exe "$OPID")
fi

if [ -z "$OPID" ] || [ ! -d "/proc/$OPID" ]; then
  OPID=""
  for d in /proc/[0-9]*; do
    p=${d#/proc/}
    [ "$p" != "$$" ] || continue
    u=$(awk '/^Uid:/ {print $2}' "/proc/$p/status" 2>/dev/null || true)
    [ "$u" = "0" ] || continue
    ex=$(resolve_exe "$p")
    if [ -n "$TARGET" ]; then
      if [ "$ex" = "$TARGET" ]; then OPID="$p"; break; fi
    else
      case "$ex" in
        *ionx*) TARGET="$ex"; OPID="$p"; break ;;
      esac
    fi
  done
fi

if [ -z "$TARGET" ]; then
  echo "UPGRADE_FAIL cannot determine target binary; pass --target PATH" >&2
  exit 1
fi

# Stage new binary into a temporary file FIRST; do not touch $TARGET yet.
TMP="${TARGET}.upgrade.$$"
rm -f "$TMP"
cp "$NEW" "$TMP" || { echo "UPGRADE_FAIL cp" >&2; exit 1; }
chmod 755 "$TMP" || { rm -f "$TMP"; echo "UPGRADE_FAIL chmod" >&2; exit 1; }

# Ask old daemon to stop gracefully via socket 'Q' (new daemons only), then
# send SIGTERM to its verified pid (works for legacy daemons too).
if [ -S "$SOCK" ]; then
  "$TMP" --socket "$SOCK" --stop >/dev/null 2>&1 || true
fi
if [ -n "$OPID" ] && [ -d "/proc/$OPID" ]; then
  kill -0 "$OPID" 2>/dev/null && kill "$OPID" 2>/dev/null || true
fi

# Wait until the old daemon process has exited (max ~5s). If it refuses to die,
# abort WITHOUT replacing the old binary or disrupting the running daemon.
i=0
while [ $i -lt 50 ]; do
  if [ -z "$OPID" ] || [ ! -d "/proc/$OPID" ]; then
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
if [ -n "$OPID" ] && [ -d "/proc/$OPID" ]; then
  # Escalate to SIGKILL for our own verified old daemon pid, then wait briefly.
  kill -9 "$OPID" 2>/dev/null || true
  i=0
  while [ $i -lt 20 ] && [ -d "/proc/$OPID" ]; do
    i=$((i + 1))
    sleep 0.1
  done
fi
if [ -n "$OPID" ] && [ -d "/proc/$OPID" ]; then
  rm -f "$TMP"
  echo "UPGRADE_FAIL old daemon pid $OPID did not exit; left running and untouched" >&2
  exit 1
fi

# Old daemon is gone: atomically install new binary and start it on the same socket.
mv -f "$TMP" "$TARGET" || { rm -f "$TMP"; echo "UPGRADE_FAIL mv" >&2; exit 1; }

"$TARGET" --socket "$SOCK" --daemonize || { echo "UPGRADE_FAIL start" >&2; exit 1; }

i=0
while [ $i -lt 40 ]; do
  if [ -S "$SOCK" ] && "$TARGET" --socket "$SOCK" --ping >/dev/null 2>&1; then
    echo "SU_UPGRADE_OK socket=$SOCK target=$TARGET"
    exit 0
  fi
  i=$((i + 1))
  sleep 0.1
done
echo "UPGRADE_FAIL new daemon not answering on $SOCK" >&2
exit 1
