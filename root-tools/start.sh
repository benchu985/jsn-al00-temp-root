#!/data/data/com.termux/files/usr/bin/bash
# start.sh — 一键检测/获取 Honor 8X (JSN-AL00) 临时 root (CVE-2023-6241)
set -u
DIR="$(cd "$(dirname "$0")" && pwd)"
IONX="$DIR/ionx"
EXPLOIT="$DIR/mali-root-termux"

have_root() {
    [ -x "$IONX" ] || return 1
    [ "$("$IONX" -c 'id -u' 2>/dev/null | tr -d '\r\n ')" = "0" ]
}

if have_root; then
    echo "[+] 检测到已有 root，跳过获取"
else
    echo "[*] 未检测到 root，运行 exploit 获取（约 1-3 分钟；失败路径有小概率内核重启）..."
    chmod 755 "$EXPLOIT" 2>/dev/null
    "$EXPLOIT"
    rc=$?
    if have_root; then
        echo "[+] root 获取成功 (exploit exit $rc)"
    else
        echo "[-] root 没拿到 (exploit exit $rc)"
        echo "[*] 看日志: ~/logs/mali-root-termux-latest.log"
        exit 1
    fi
fi

echo "[*] root 用法:"
echo "    $IONX -c 'id'    # 单条命令以 root 执行"
echo "    $IONX            # 交互式 root shell"
echo "[!] 重启后失效；不要 kill gpu-root-keeper / mali-keeper / ionx-child"
# 让守护进程和 keeper 不被系统内存回收优先杀掉（oom_score_adj=-1000）
"$IONX" -c 'for p in /proc/[0-9]*; do c=$(cat $p/comm 2>/dev/null); case "$c" in *keeper*|*ionx*) echo -1000 > $p/oom_score_adj 2>/dev/null;; esac; done' 2>/dev/null
"$IONX" -c 'id' 2>/dev/null | head -1
exit 0
