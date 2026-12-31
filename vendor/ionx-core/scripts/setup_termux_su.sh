#!/data/data/com.termux/files/usr/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 yoyicue
# Modifications Copyright (C) 2026 ionx-core contributors
#
# OPTIONAL explicit configuration: make Termux's normal `su` command use the
# ionx-su shim. This is NOT run by `make install` (default install never touches
# $PREFIX/bin/su). Run it yourself only if you want `su` wired to ionx.
# The original stock `su` is backed up to $PREFIX/bin/su.termux-backup.
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HOME_DIR=${HOME:?}
SHIM="$HOME_DIR/.local/bin/ionx-su"
PREFIX_DIR=${PREFIX:-/data/data/com.termux/files/usr}
SU_BIN="$PREFIX_DIR/bin/su"

[ -f "$ROOT_DIR/scripts/ionx-su" ] || { echo "error: missing $ROOT_DIR/scripts/ionx-su" >&2; exit 1; }
mkdir -p "$HOME_DIR/.local/bin" "$HOME_DIR/.config"

# Ensure shim and its client/socket config exist (reuse setup_termux_sudo's logic
# for client discovery and env file, without altering sudo.config unless wanted).
SHIM_SRC="$ROOT_DIR/scripts/ionx-su"
CLIENT="${IONX:-}"
if [ -z "$CLIENT" ]; then
  if [ -x "$HOME_DIR/ionx" ] && [[ "$("$HOME_DIR/ionx" --version 2>/dev/null || true)" == *ionx-pty* ]]; then
    CLIENT="$HOME_DIR/ionx"
  elif command -v ionx >/dev/null 2>&1; then
    CLIENT="$(command -v ionx)"
  else
    CLIENT="$HOME_DIR/ionx"
  fi
fi
[ -x "$CLIENT" ] || { echo "error: client not executable: $CLIENT" >&2; exit 1; }

if ! IONX_SOCK="${IONX_SOCK:-}" "$CLIENT" --status -c "id" 2>/dev/null | grep -q 'uid=0(root)'; then
  echo "error: root daemon is not reachable via $CLIENT (start the daemon via a root provider first)" >&2
  exit 1
fi

quote_sh() { printf "'%s'" "${1//\'/\'\\\'\'}"; }
if [ -f "$HOME_DIR/.config/ionx-su.env" ]; then cp -p "$HOME_DIR/.config/ionx-su.env" "$HOME_DIR/.config/ionx-su.env.bak.$(date +%s)"; fi
{
  printf 'IONX=%s\n' "$(quote_sh "$CLIENT")"
  if [ -n "${IONX_SOCK:-}" ]; then printf 'IONX_SOCK=%s\n' "$(quote_sh "$IONX_SOCK")"; fi
} > "$HOME_DIR/.config/ionx-su.env"

cp -p "$SHIM_SRC" "$SHIM.tmp.$$"
chmod 700 "$SHIM.tmp.$$"
mv -f "$SHIM.tmp.$$" "$SHIM"

if [ -e "$SU_BIN" ] || [ -L "$SU_BIN" ]; then
  if [ ! -L "$SU_BIN" ]; then
    if ! grep -q 'ionx-su' "$SU_BIN" 2>/dev/null; then
      if [ ! -e "$SU_BIN.termux-backup" ]; then
        cp -p "$SU_BIN" "$SU_BIN.termux-backup"
        echo "[setup] backed up original su -> $SU_BIN.termux-backup"
      fi
    fi
  fi
fi
ln -sfn "$SHIM" "$SU_BIN"

echo "[setup] $SU_BIN -> $SHIM"
echo "[setup] to restore stock su: cp -p '$SU_BIN.termux-backup' '$SU_BIN' (if backup exists)"
echo "[setup] test: su -c id ; sudo id"
