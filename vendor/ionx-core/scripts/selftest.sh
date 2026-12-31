#!/system/bin/sh
# Client-side regression self-test for an ALREADY RUNNING ionx-core daemon.
# Run as a permitted user (owner uid or root). Uses 'ionx' (not pkg's 'su') by default.
# Env overrides: IONX_CMD, SU_CMD (path to an su entry linked to ionx-core), CTL_CMD.

IONX_BIN="${IONX_CMD:-$PREFIX/bin/ionx}"
CTL_BIN="${CTL_CMD:-$PREFIX/bin/ionx-corectl}"

fails=0
ok() { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fails=$((fails + 1)); }

# run_ionx [-c ...] — executes via ionx wrapper (uses -c 'S' mode, same exit code as su -c)
run_su_mode() { "$IONX_BIN" -c "$1"; }

out=$(run_su_mode 'id' 2>&1)
rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q "uid=0(root)" \
    && ok "ionx -c 'id' -> uid=0(root)" || bad "ionx -c 'id' rc=$rc out=$out"

run_su_mode 'exit 42' >/dev/null 2>&1
rc=$?
[ $rc -eq 42 ] && ok "exit code 42 propagated" || bad "expected rc=42 got $rc"

run_su_mode 'false' >/dev/null 2>&1
rc=$?
[ $rc -eq 1 ] && ok "exit code 1 propagated" || bad "expected rc=1 got $rc"

out=$("$IONX_BIN" --status -c 'id' 2>&1)
rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q "uid=0(root)" \
    && ok "legacy 'ionx --status -c' works" || bad "ionx --status failed: rc=$rc"

out=$("$IONX_BIN" -t -c 'id' 2>&1)
rc=$?
[ $rc -eq 0 ] && echo "$out" | grep -q "uid=0(root)" \
    && ok "PTY mode '-t -c' works" || bad "PTY mode failed: rc=$rc"

# su mode itself via libexec binary --su flag (without touching pkg's bin/su)
out=$("$IONX_BIN" --su root -c 'id -u' 2>&1)
[ "$out" = "0" ] && ok "su-mode 'ionx --su root -c id -u' -> 0" || bad "su-mode output: $out"

if [ -n "$SU_CMD" ] && [ -x "$SU_CMD" ]; then
    out=$("$SU_CMD" -c 'id -u' 2>&1)
    [ "$out" = "0" ] && ok "optional su entry works" || bad "optional su entry output: $out"
fi

if [ -x "$CTL_BIN" ]; then
    "$CTL_BIN" status >/dev/null 2>&1 \
        && ok "ionx-corectl status reports running" || bad "ionx-corectl status failed"
fi

if [ $fails -eq 0 ]; then
    echo "ALL TESTS PASSED"
    exit 0
else
    echo "$fails TEST(S) FAILED"
    exit 1
fi
