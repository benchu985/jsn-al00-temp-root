#!/data/data/com.termux/files/usr/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 yoyicue
# Modifications Copyright (C) 2026 ionx-core contributors
#
# Run inside Termux to integrate termux-sudo (pkg install sudo) with an
# ionx-core daemon (also works with legacy ionx daemons).
#
# What it does:
# 1. Picks an ionx client binary (via IONX env override, or an existing usable
#    ~/ionx, or `ionx` in PATH) and verifies it can reach a root daemon.
# 2. Installs the ionx-su shim into ~/.local/bin/ionx-su and writes
#    ~/.config/ionx-su.env (client path + optional socket override) so the shim
#    does NOT depend on PATH when invoked by termux-sudo.
# 3. Points ~/.config/sudo/sudo.config at the shim (SUDO__SU_PATH).
#
# It does NOT copy files out of /data/local/tmp and does NOT require adb.
# It also does NOT touch $PREFIX/bin/su (use setup_termux_su.sh if you want that).
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
HOME_DIR=${HOME:?}
SHIM_SRC="$ROOT_DIR/scripts/ionx-su"
SHIM="$HOME_DIR/.local/bin/ionx-su"
CONF_DIR="$HOME_DIR/.config/sudo"
CONF="$CONF_DIR/sudo.config"
ENV_CONF="$HOME_DIR/.config/ionx-su.env"

[ -f "$SHIM_SRC" ] || { echo "error: missing $SHIM_SRC" >&2; exit 1; }

# Pick client binary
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

if [ ! -x "$CLIENT" ]; then
  echo "error: client not executable: $CLIENT" >&2
  echo "hint: install ionx-core first (make install / bootstrap-termux.sh) or set IONX=/path/to/client" >&2
  exit 1
fi

id_out=$(IONX_SOCK="${IONX_SOCK:-}" "$CLIENT" --status -c "id" 2>/dev/null || true)
case "$id_out" in
  *"uid=0(root)"*) ;;
  *) echo "error: root daemon not reachable via $CLIENT (set IONX_SOCK if your daemon uses a custom socket)" >&2; exit 1 ;;
esac

mkdir -p "$HOME_DIR/.local/bin" "$CONF_DIR" "$HOME_DIR/.config"

# Write client/socket config for shim (pure bash quoting, no python needed)
quote_sh() { printf "'%s'" "${1//\'/\'\\\'\'}"; }
if [ -f "$ENV_CONF" ]; then cp -p "$ENV_CONF" "$ENV_CONF.bak.$(date +%s)"; fi
{
  printf 'IONX=%s\n' "$(quote_sh "$CLIENT")"
  if [ -n "${IONX_SOCK:-}" ]; then
    printf 'IONX_SOCK=%s\n' "$(quote_sh "$IONX_SOCK")"
  fi
} > "$ENV_CONF.tmp"
mv -f "$ENV_CONF.tmp" "$ENV_CONF"

if [ -f "$SHIM" ]; then cp -p "$SHIM" "$SHIM.bak.$(date +%s)"; fi
if command -v install >/dev/null 2>&1; then
  install -m 700 "$SHIM_SRC" "$SHIM"
else
  cp "$SHIM_SRC" "$SHIM"
  chmod 700 "$SHIM"
fi

if [ -f "$CONF" ]; then
  cp -p "$CONF" "$CONF.bak.$(date +%s)"
  if grep -q 'SUDO__SU_PATH' "$CONF"; then
    # Update existing SUDO__SU_PATH line to point to our shim
    sed -i "s|^SUDO__SU_PATH=.*|SUDO__SU_PATH=\"$SHIM\"|" "$CONF"
  else
    echo "SUDO__SU_PATH=\"$SHIM\"" >> "$CONF"
  fi
  grep -q 'SUDO__SU_SKIP_OPTIONS_CHECK' "$CONF" || echo 'SUDO__SU_SKIP_OPTIONS_CHECK=1' >> "$CONF"
else
  {
    printf 'SUDO__SU_PATH="%s"\n' "$SHIM"
    echo 'SUDO__SU_SKIP_OPTIONS_CHECK=1'
  } > "$CONF"
fi

echo "[setup] client: $CLIENT"
echo "[setup] shim:   $SHIM"
echo "[setup] env:    $ENV_CONF"
echo "[setup] config: $CONF"
echo "[setup] test: sudo id ; sudo htop"
