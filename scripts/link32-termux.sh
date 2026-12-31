#!/system/bin/sh
# Link the 32-bit ARM static loader using Termux clang (21+) and the NDK 32-bit
# static libraries downloaded into build/arm32-link-sysroot (no host NDK needed).
set -e

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD="$ROOT_DIR/build"
SYSROOT32="$BUILD/arm32-link-sysroot"
SYSROOT_URL="${SYSROOT32_URL:-https://github.com/XSlimeWazReal/mali-root-termux/releases/download/v0.1.1/arm32-link-sysroot.tar.gz}"

CRT_BEGIN="$SYSROOT32/sysroot/usr/lib/arm-linux-androideabi/29/crtbegin_static.o"
CRT_END="$SYSROOT32/sysroot/usr/lib/arm-linux-androideabi/29/crtend_android.o"
BUILTINS="$SYSROOT32/lib/libclang_rt.builtins-arm-android.a"

if [ ! -f "$CRT_BEGIN" ] || [ ! -f "$BUILTINS" ]; then
  echo "[*] downloading 32-bit ARM static link libraries (3 MB)..." >&2
  TMP_TAR="$BUILD/arm32-link-sysroot.tar.gz"
  if command -v curl >/dev/null 2>&1; then
    curl -fL -H "Cache-Control: no-cache" --connect-timeout 20 --retry 2 -o "$TMP_TAR" "$SYSROOT_URL" || {
      echo "error: download failed. If GitHub is unreachable, set proxy first: export https_proxy=socks5h://<host>:<port>" >&2
      exit 1
    }
  else
    wget -O "$TMP_TAR" "$SYSROOT_URL"
  fi
  rm -rf "$SYSROOT32"
  mkdir -p "$SYSROOT32"
  tar xzf "$TMP_TAR" -C "$SYSROOT32"
  rm -f "$TMP_TAR"
fi

CC_TERMUX="${CC_TERMUX:-clang}"
TARGET_FLAG="--target=armv7a-linux-androideabi24"

exec "$CC_TERMUX" "$TARGET_FLAG" -O2 -static -nostdlib -fuse-ld=lld \
  "$CRT_BEGIN" \
  "$BUILD/main.o" "$BUILD/pte_child.o" "$BUILD/embedded_ionx.o" \
  -Wl,--start-group -L"$SYSROOT32/sysroot/usr/lib/arm-linux-androideabi" -lc -lm -ldl -Wl,--end-group \
  "$BUILTINS" \
  "$CRT_END" \
  -o "$BUILD/mali-root-termux"
