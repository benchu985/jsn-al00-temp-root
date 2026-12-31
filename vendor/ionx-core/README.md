# ionx-core

独立的 **root 服务核心（su daemon + 客户端 + 生命周期脚本）**，与具体提权漏洞完全解耦。

设计目标：把“怎么拿到初始 root”（如 `ghostlock` / ionstack、Mali GPU CVE 提权等）与“拿到 root 之后如何提供稳定、可控、易用的 `su` 服务”拆成两个独立仓库。任何提权代码（如 `ghostlock-play3`、GPU 提权 loader）只需负责拿到 root 并拉起本 daemon，之后 Termux 或普通 app 即可随时通过 `su` 获得 root。

## 核心原则与接口契约

1. **ionx-core 自身绝不提权。**
   - daemon 启动时不做 `setuid`、不依赖任何漏洞，只继承启动者已有的 `uid` 与能力（capabilities）。
   - 因此 **daemon 必须由外部 root 启动器（已 root 的 shell 或漏洞 loader）以 root（uid=0）身份启动一次**。
   - 本 daemon 的子进程直接继承 daemon 的 uid=0 和 capabilities，并设置干净的 `PATH`、`HOME`、`USER` 等环境变量（不额外调用 `setuid`，避免在特殊内核如 HKIP 保护下引入多余的身份变更调用）。
2. **客户端不需要 root，也不需要 shell（adb shell uid 2000）权限。**
   - 客户端只是通过 AF_UNIX socket 与 daemon 通信。普通 app（uid=10xxx、`untrusted_app`/`untrusted_app_27` SELinux 域）和 Termux 均可直接作为客户端。
   - 注意：若设备 SELinux 处于原生 **Enforcing** 且未被 root 方案调整策略，普通 `untrusted_app` 连接其它 SELinux 域的 socket 可能被 AVC 拒绝。现有 root 方案（ghostlock 或 GPU CVE 的 permissive 补丁）生效后没有此问题。
3. **授权模型：持有 socket 即授权，不做 uid 过滤。**
   - daemon 不做 `SO_PEERCRED` uid 白名单过滤，socket 文件权限统一为 **`0666`**。任何能连接到这个 socket 的进程都能获得与 daemon 相同的 root 身份。
   - **访问边界由 socket 所在的目录决定**：socket 放在哪里、目录权限设为多少，完全由部署方（提权 loader 或 root 脚本）控制。例如放在某个受限权限目录下，就只有能进入该目录的用户能访问。
   - 由于能连上 socket 的进程本身就能以 root 执行任意命令（包括 `kill` daemon），停止协议 `'Q'` 同样不设额外 uid 过滤（持 socket 即可调用）。
4. **防呆与生命周期。**
   - 启动前检测目标 socket 是否已有活着的 daemon 在监听：有则拒绝启动并提示，**绝不 unlink 正在运行的其它 daemon 的 socket**。
   - 写入 `pidfile`（默认 `<socket所在目录>/ionx.pid`）；收到 `SIGTERM`/`SIGINT` 时安全清理 socket 和 pidfile 后退出。
   - 新增协议 `'Q'`（停止服务）：仅允许 root（uid=0）或配置的 owner uid 请求停止。这让 **Termux 普通用户可以直接 `ionx-corectl stop` 停掉 root 运行的 daemon**，无需拥有 root 的 `kill` 权限（Linux 下普通 uid 本来不能 kill root 进程）。

## 目录与文件

```
src/ionx_core.c                  daemon + client 二合一源码（Apache-2.0，协议向后兼容 ionx）
Makefile                         支持 host NDK 交叉编译和 Termux 原生 clang 编译安装
scripts/ionx-core-wrapper.in     安装生成的客户端包装脚本模板
scripts/ionx-corectl.in          生命周期管理脚本模板（start/stop/restart/status）
scripts/bootstrap-termux.sh      Termux 内一键编译并安装到 $PREFIX
scripts/selftest.sh              客户端自测脚本（验证协议、退出码、生命周期）

# 以下脚本收编自 ghostlock-play3/scripts（GPL-3.0-or-later，保留原版权与许可证）：
scripts/ionx-su                  su 兼容 shim（供 termux-sudo 调用，处理 /dev/fd/N 落盘、--preserve-environment、自动 PTY）
scripts/setup_termux_sudo.sh     配置 termux-sudo（~/.config/sudo/sudo.config）使用 ionx shim（可选环境文件 ionx-su.env）
scripts/setup_termux_su.sh       【可选显式执行】把 $PREFIX/bin/su 链接到 ionx-su（保留 .termux-backup 备份）
scripts/upgrade_su_daemon.sh     热升级 daemon（原子替换二进制 + 按 pidfile/socket 重启，不重跑漏洞）
scripts/extras/setup_swap.sh     附加功能：以 root 配置传统 swapfile（幂等、支持 flock 锁）
scripts/extras/activate_swap.sh  附加功能：Termux 端 watcher，等待 ionx root daemon 出现后自动激活并巡检 swap（默认常驻每 30s 巡检；加 `--once` 单次激活后自动退出）
licenses/                        Apache-2.0 与 GPL-3.0-or-later 许可证全文
```

## 安装

### 1. 纯 Termux 内编译安装（不需要电脑、不需要 NDK、不需要 root 就能编译安装）

Termux 自带 `clang` 即可（若未安装 make：`pkg install make clang`）：

```sh
git clone <ionx-core-repo-url>   # 或把仓库目录拷贝到 Termux home
cd ionx-core
sh scripts/bootstrap-termux.sh
```

安装内容（默认 `PREFIX=/data/data/com.termux/files/usr`）：
- `$(PREFIX)/libexec/ionx-core/ionx-core`：真实二进制
- `$(PREFIX)/bin/ionx-core`：主 wrapper
- `$(PREFIX)/bin/ionx` → `ionx-core`（兼容旧 ionx 客户端参数）
- **默认不安装 `$(PREFIX)/bin/su`**（该文件属于 Termux `pkg` 的 `termux-tools` 包，本仓库尊重包管理器归属，绝不默认覆盖）
- 可选：若确需安装 `su` 入口，在 `make install` 时显式加 `INSTALL_SU=1`（同样受“非本工具文件拒绝覆盖”保护）。
- `$(PREFIX)/bin/ionx-corectl`：管理脚本

默认运行参数（均可用环境变量覆盖）：
- socket：`$HOME/.ionx-core/sock`（默认 `/data/data/com.termux/files/home/.ionx-core/sock`）
- 授权：不做 uid 过滤，socket 权限 `0666`（socket 目录默认 `~/.ionx-core` 为 `0755`；若需限制谁能连，请自行将 socket 放在受限权限目录中）
- 子 shell HOME/cwd：Termux `$HOME`

### 2. 在电脑上用 NDK 交叉编译

```sh
make all CC=/path/to/ndk/aarch64-linux-android29-clang
# 或 32 位：
make all ABI=arm
```

### 关于 `su` 与 Termux 包管理的约定（重要）

- 默认安装**只提供 `ionx`、`ionx-core`、`ionx-corectl`**，不创建也不修改 `$PREFIX/bin/su`。
- 所有安装目标都有归属检查：若目标文件已存在且不是本工具生成的文件，`make install` 会**报错拒绝覆盖**；只有显式加 `FORCE_INSTALL=1` 才会先备份成 `<原名>.pre-ionx-core.bak` 再覆盖。`uninstall` 也只删除属于本工具的链接/文件。
- 如果你希望敲 `su` 就能用 ionx-core，且不影响 `termux-tools` 的文件，推荐在 Termux 的 `~/.bashrc` 里加一行别名：
  ```sh
  alias su=ionx
  ```
  之后敲 `su`、`su -c 'id'` 都会走 ionx-core（`ionx` 本身原生支持 `-c`、`--status -c`、`-t -c` 和交互式 shell）。

## 启动与日常使用（以 Termux 为例）

### 首次启动 daemon（需要 root 执行一次）

任何能提供 root 命令执行的渠道（ghostlock 的 root shell、GPU 提权后的 root shell、未来集成进 exploit loader 的启动函数）执行：

```sh
# 如果以 root 身份运行且已安装了默认配置（$HOME 需指向 Termux home 才能读到对应路径，
# 因此更推荐显式通过 ionx-corectl 或参数指定）：
/data/data/com.termux/files/usr/bin/ionx-corectl start
```
`ionx-corectl` 内部烘焙了安装时的 socket 路径与 owner uid，所以**用 root 直接执行上面这一行即可**，不需要 root shell 的 `$HOME` 恰好是 Termux 的 home。

如果 daemon 由 exploit loader 在代码里以 `fork`/`exec` 拉起（推荐，最稳）：
- 二进制路径：`/data/data/com.termux/files/usr/libexec/ionx-core/ionx-core`
- 参数：`--daemonize --socket /data/data/com.termux/files/home/.ionx-core/sock --owner 10199 --home /data/data/com.termux/files/home`

daemon `--daemonize` 会自己 `fork + setsid` 脱离父进程成为独立守护进程，父进程随后退出或清理漏洞上下文都不影响它。

### 启动之后：普通 Termux 用户日常使用（无 root 也能用）

在 Termux 里直接敲（默认命令为 `ionx`）：

```sh
ionx                     # 交互式 root shell
ionx -c 'id'             # 执行命令，返回真实退出码
ionx --status -c 'id'    # 兼容旧 ionx 客户端习惯
ionx -t -c 'ls -l /'     # 带 PTY 执行
# 若安装了 INSTALL_SU=1 或设置了 alias su=ionx，也可以用：
su -c 'id'
su root -c 'id -u'       # su 兼容模式下支持带用户名写法

ionx-corectl status      # 查看状态（普通用户可用）
ionx-corectl stop        # 停止 root daemon（owner uid 或 root 可用，无需 root 权限）
```

`su -c` 和 `ionx -c` 默认使用协议 `'S'`，会把子命令的**真实退出码**传回客户端（修复了旧版 `ionx -c` 固定返回 0 的问题）。旧版 `ionx` daemon 同样支持 `'S'`，因此新客户端连接旧 daemon 也能正常拿退出码。

## 与提权仓库的集成方式（给 ghostlock / GPU 提权等）

集成方不需要包含本仓库源码（也**不需要 git submodule**，除非希望单文件内嵌分发）：

1. **方式 A：外部二进制路径调用（推荐，解耦）**
   - 提权代码在拿到 root 后，通过环境变量（如 `SU_CORE_DAEMON`）或已知安装路径找到 `ionx-core` 二进制；
   - `fork` 出子进程，设置好 `--socket` 和 `--owner` 参数后 `exec` 它（加 `--daemonize` 让它自我脱离，或者父进程直接 exec 并配合漏洞清理逻辑）。
   - 注意 6241 等特殊 root 方案：如果 root 方案的 SELinux permissive 指针依赖一块内存页/对象常驻，**“保持那块内存常驻”的责任属于提权仓库**，不应放进 ionx-core。
2. **方式 B：内嵌二进制分发（单文件）**
   - 把编译好的 `ionx-core` 作为字节数组/`.incbin` 嵌入提权程序（类似 ghostlock 原 `su_blob.S`），提权成功后释放到**目标客户端用户有写权限的目录**（例如 Termux 下释放到 `$HOME` 而不是 `/data/local/tmp`），以对应 `--socket` 和 `--owner` 启动。
   - 构建时通过 `make -C vendor/su-core`（可用 submodule，或脚本拉取固定 tag/commit）生成内嵌文件。

## 协议规范（供其它语言/应用直接实现客户端）

AF_UNIX `SOCK_STREAM` socket，路径由 daemon 启动参数指定。连接后第一字节为模式：

- `'S'` + `uint32_t` 小端长度 `len` + `len` 字节命令字符串：
  - 发送后客户端 `shutdown(fd, SHUT_WR)`；
  - daemon 执行 `/system/bin/sh -c <cmd>`，把 stdout/stderr 原样写回 socket，**末尾追加 4 字节小端退出码**，随后关闭连接；
  - 客户端解析：除最后 4 字节外的所有字节是输出，最后 4 字节（小端）是子进程退出码（信号退出为 `128+sig`）。
- `'C'`：格式同 `'S'`，但不追加 4 字节退出码（兼容旧客户端 `-c` 原始输出行为）。
- `'I'`：仅 1 字节 `'I'`，之后 socket 双向桥接到 root 交互式 shell（`sh -i`）的 PTY。
- `'P'` + `uint32_t rows` + `uint32_t cols` + `uint32_t len` + `len` 字节命令：带指定窗口大小的 PTY 执行命令，双向桥接原始字节流（无退出码尾部）。
- `'H'`：健康检查（ping）。daemon 回写 1 字节 `'1'` 后关闭连接（内部只做一次轻量 `fork`，不 exec shell）。客户端 `--ping` 据此返回 0/1，不受 Android `/proc` `hidepid=2` 导致普通 app 看不到 root 进程目录的影响。
- `'Q'`：请求停止 daemon（daemon 校验对端 uid 必须是 root 或 owner uid；通过后回写文本 `OK stopping` 并向主进程发送 `SIGTERM` 优雅退出，否则回写 `ERR ...` 不退出）。

## 环境变量一览

- `IONX_SOCK`：socket 路径（客户端和 daemon 都读取）
- `IONX_LOG`：daemon 日志文件路径（默认 `<sock-dir>/ionx.log`，`--daemonize` 以 `O_APPEND` 打开，权限 `0600`）
- `IONX_PID`：pidfile 路径（默认 `<sock-dir>/ionx.pid`）
- `IONX_HOME`：子 shell 的 `HOME` 与工作目录（默认 `/data/local/tmp`，`chdir` 失败回退 `/`）
- `IONX_CONTEXT`：可选，子 shell `exec` 前写入 `/proc/self/attr/current` 的 SELinux context（默认不修改，继承 daemon 的 context）

## 关于 ghostlock `scripts/` 的归类说明（本仓库为何收编这些脚本）

通读 `ghostlock-play3/scripts/` 全部脚本后，按耦合对象分为三类：

| 类别 | 脚本 | 归属理由 |
|---|---|---|
| **破解强关联**（留在提权仓库，如 ghostlock-play3 / 未来 GPU 提权仓库） | `run_in_shell.sh`、`lib.sh`、`run_usb.sh`、`run_termux.sh`、`build.sh` | 包含 ionstack payload 路径、`LD_PRELOAD`、几十个 `IONSTACK_*` 竞态/slide 参数、`ll_root_child` 检测、本地 adb shell 触发链。 |
| 破解工作流辅助（建议留提权仓库） | `enable_adb_tcp.sh`、`usb_watchdog.sh` | 为本地 TCP adb 破解流程开 5555 端口、host 端 USB 总线看门狗，与 su 服务本身无关。 |
| **ionx 强关联**（收编进本仓库） | `ionx-su`、`setup_termux_sudo.sh`、`setup_termux_su.sh`、热升级脚本（整合为 `upgrade_su_daemon.sh`） | 核心职责就是配置/适配/升级 ionx 客户端与 su daemon 本身（尤其 termux-sudo 的 shim 适配）。收编时去掉了对 `/data/local/tmp/.ionx`、`~/ionx` 拷贝和 adb 的硬编码耦合。 |
| **基于 ionx root 的附加功能**（收编进 `scripts/extras/`） | `setup_swap.sh`、`activate_swap.sh` | 不触碰任何漏洞细节，只通过 ionx 客户端（`--status -c`）以 root 执行系统配置，属于“ionx root 之上的附加脚本”。 |

## 许可证

按文件分别许可（见文件头 SPDX、`LICENSE`、`NOTICE` 和 `licenses/` 目录）：
- `src/ionx_core.c` 为 **Apache-2.0**（衍生自 `tools/su_daemon.c`，Apache-2.0，Copyright (C) 2026 yoyicue）。
- 收编自 `ghostlock-play3/scripts/` 的 shell 脚本保留其原 **GPL-3.0-or-later** 许可证与 `Copyright (C) 2026 yoyicue` 版权声明（见 `licenses/GPL-3.0-or-later.txt`）。
