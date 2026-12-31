#!/system/bin/sh
# Bootstrap ionx-core inside Termux (no PC, no adb shell, no root needed to build/install).
set -e

if [ -z "$PREFIX" ]; then
    case "$HOME" in
        /data/data/com.termux/*) PREFIX="/data/data/com.termux/files/usr" ;;
        *) echo "PREFIX is not set; this script is meant to run inside Termux." >&2; exit 1 ;;
    esac
fi
export PREFIX

if ! command -v make >/dev/null 2>&1; then
    echo "make is required (pkg install make clang)" >&2
    exit 1
fi
if ! command -v clang >/dev/null 2>&1; then
    echo "clang is required (pkg install clang)" >&2
    exit 1
fi

DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
echo "[*] building ionx-core with Termux clang..."
make -C "$DIR" clean
make -C "$DIR" all CC=clang
echo "[*] installing into $PREFIX (runtime socket dir: $HOME/.ionx-core)..."
make -C "$DIR" install CC=clang PREFIX="$PREFIX"
echo
echo "Build & install complete."
echo "Next step (requires root ONCE to launch the root daemon):"
echo "  From an existing root shell or root provider, run:"
echo "    $PREFIX/bin/ionx-corectl start"
echo "Note: by default we do NOT touch $PREFIX/bin/su (that belongs to pkg's termux-tools).
If you want to type 'su' yourself, add 'alias su=ionx' to ~/.bashrc (or run install with INSTALL_SU=1).
After that, inside Termux as a normal app user you can simply run:"
echo "    ionx -c 'id'    or     ionx"
