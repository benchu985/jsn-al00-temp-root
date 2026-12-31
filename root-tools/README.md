# root — Honor 8X (JSN-AL00 / EMUI 10 / 4.14.116) 临时 root 工具包

纯 Termux（普通 app，无电脑、无 adb）触发 CVE-2023-6241（Mali Bifrost GPU JIT grow/free 竞态）拿到临时 root。

## 文件

| 文件 | 说明 |
|------|------|
| `start.sh` | 一键入口：先检测有没有 root，没有就自动跑 exploit 获取 |
| `mali-root-termux` | 提权程序（32 位 ARM 静态 ELF，已按本机内核适配） |
| `ionx` | root 客户端，通过 `/data/local/tmp/.ionxsock` 让命令以 uid=0 执行 |

## 用法

```bash
cd ~/root
./start.sh
```

`start.sh` 会：
1. 用 `ionx -c 'id -u'` 检查是否已有 root（输出 0 即已有）；
2. 没有则运行 `./mali-root-termux`，直到拿到 root 或退出；
3. 成功后提示用法并打印 `id`。

之后：

```bash
./ionx -c 'id'                  # 单条 root 命令
./ionx                          # 交互式 root shell
./ionx -c 'ls /data/system'     # 示例
```

## 说明

- 纯内存补丁：**重启后失效**，重启即彻底还原。
- 运行期间**不要 kill** `gpu-root-keeper`、`mali-keeper`、`ionx-child` 这些进程（它们持有补丁引用的物理页，杀可能导致内核崩溃）。想清理直接重启手机。
- 不要和 ghostlock 等其它 root 补丁在同一 boot 里混用。
- 失败时有小概率 kernel panic 自动重启，属正常现象。
- 日志：`~/logs/mali-root-termux-latest.log`
- 设备要求：干净重启后等系统空闲（约 15 分钟）再跑更稳；`/proc/uptime` 和 `/proc/loadavg` 普通 app 读不到，程序会直接开始。
- 实测本机内核布局与 Play3 (ASK-AL00) 一致（`modprobe_path` 物理地址 0x35818ac、`_text` phys 0x80000），所以在 `src/main.c` 里用的是 Play3 那套符号偏移；只把二分搜索改成了不依赖内核页内容的版本（见 `~/mali-root-termux/src/main.c`）。
