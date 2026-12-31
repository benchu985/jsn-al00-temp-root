# JSN-AL00 适配说明（HONOR 8X / 4.14.116）

本仓库是 [XSlimeWazReal/mali-root-termux](https://github.com/XSlimeWazReal/mali-root-termux) 的修改版，适配 **HONOR 8X (JSN-AL00, EMUI 10.0.0.168, 内核 4.14.116)**。

- 本机实测内核布局与 Play3 (ASK-AL00x) 一致（`modprobe_path` phys `0x35818ac`、`_text` phys `0x80000`），因此沿用 Play3 的符号偏移。
- 相对原版 `src/main.c` 的改动：
  1. 二分搜索改为不依赖内核页内容的版本（原版比对 `"/sbi"`，本机一直 miss）。
  2. 固定物理地址 `0x35818ac` 直接校验 `/sbin/modprobe`，失败才回退原全 RAM 扫描（省几秒）。
  3. 通过 `init_task`（offset `0x34f0ec0`）+ `tasks` 链表（`0x530`）按 pid 找自己的 `task_struct`，失败才回退原 `"rootwr0"` 全 RAM 扫描（省约 40 秒）。

## 快速用法（已 root 的手机）

把 `prebuilt/mali-root-termux`、`prebuilt/ionx`、`root-tools/start.sh` 放到手机的 `~/root/`，在 Termux 里：

```bash
cd ~/root
./start.sh
```

之后 `./ionx -c 'id'` 或 `./ionx` 交互 root shell。**重启后 root 失效**，需重新运行 `./start.sh`。

## 注意

- 需要先自行编译或使用预编译二进制；预编译二进制在 Termux (aarch64) 上：`mali-root-termux` 为 32 位 ARM 静态 ELF，`ionx` 为 64 位。
- 运行中**不要 kill** `gpu-root-keeper` / `mali-keeper` / `ionx-child`，想清理直接重启。不要与 ghostlock 等其他 root 方案在同一 boot 混用。
- 细节见下方原版 README 与 `root-tools/README.md`。

---

# mali-root-termux

从**纯 Termux（普通 app 用户 uid、无 adb shell、无预先 root）** 触发 CVE-2023-6241（Mali Bifrost GPU JIT grow/free 竞态）提权，并在成功后**自动部署并启动 `ionx-core` daemon** 的单文件加载器。

目标设备：HONOR Play3（ASK-AL00x，内核 4.14.116，Mali Bifrost r18p0）。偏移与原语参数只对这一具体内核 build 负责。

## 输出与使用体验

**日志（自动保存，与 ghostlock / kernelsnitch 同风格的彩色输出）**：
- **自动存完整日志**：无需手动 `> log 2>&1`，loader 启动即自动把完整输出写入 `$HOME/logs/mali-root-termux-YYYYMMDD-HHMMSS.log`（Termux 下即 `~/logs/`），并维护软链接 `~/logs/mali-root-termux-latest.log` 指向最近一次日志。日志文件里是**纯文本（无 ANSI 颜色码）**，每行带 `[HH:MM:SS]` 前缀、实时无缓冲写入并在关键节点 `fsync` 落盘。
- **屏幕与日志内容一致（全量、无 verbose 开关）**：不做日志裁剪或过滤，屏幕打印的就是完整日志，并加上与 kernelsnitch `utils.h` 一致的标签配色：时间戳灰色、`[+]`/`[***]` 绿色、`[-]`/`[!]` 红色、`[*]`/`[run]` 黄色、正文默认色。
- **颜色自适应终端**：在 Termux 终端里直接运行自动着色；如果 stdout 被重定向到文件或管道（如 `| tee xxx`）则自动关闭颜色码避免乱码（也可设 `CLICOLOR_FORCE=1` 强制开颜色）。日志文件里始终不带颜色码。
- **自定义日志位置**：环境变量 `MALI_LOG_DIR`（改目录）或 `MALI_LOG_FILE`（指定完整文件路径）；`MALI_LOG_DIR` 不可写时回退 `$HOME/logs`，再回退 `/data/local/tmp`。

提权成功后：

- 自动部署内嵌的 `ionx-core` 二进制到 `/data/local/tmp/.ionx` 并启动 daemon，监听 **`/data/local/tmp/.ionxsock`**（默认路径与 ghostlock 完全一致，协议向后兼容）。
- 因此 Termux 里**已有的 `sudo`（termux-sudo + `ionx-su` shim）和 `~/ionx`** **无需任何额外配置即可直接使用**。
- 提权 loader 进程随后干净退出（返回码 0）。同时会留下一个 **`gpu-root-keeper`** 常驻进程（只 `pause()` 不占 CPU），用于永久持有 GPU kctx/物理页，保证 SELinux `permissive_map` 的 ebitmap 链指向的物理页**绝不释放**。

## 严格安全前提（必读！）

1. **只能在干净 boot、且没有任何其它 root 补丁在跑时运行。**
   - **绝不可与 `ghostlock-play3`（ionstack）在同一个 boot 里叠加运行。**
   - 两者都会改写 `policydb.permissive_map` 指针。本 loader 会覆盖指向自己的 drain 页 ebitmap，而另一方若再覆盖或释放其指针页，会造成内核读取已释放内存（use-after-free）导致 **kernel panic / 随机损坏**。
   - 正确切换方式：换 root 方案前先**重启手机**回到干净状态。
2. **运行中不要手动 `kill` `gpu-root-keeper` 进程**（进程名可通过 `ps` 查看）。它持有的物理页正是 SELinux `policydb.permissive_map` 正在引用的页；强杀它后页被回收，内核 SELinux 子系统下次访问 `permissive_map` 时可能崩溃。如需清理，**直接重启手机**（所有修改都是纯内存补丁，重启即彻底还原）。
3. 竞态利用本身带有概率性，极端失败路径下有触发内核异常/重启的小概率（与纯研究版相同）。请确保重要数据已保存、电量充足。

## 构建（支持 Termux 内直接编译，也支持 Linux 主机交叉编译）

### 方式 A：在 Termux 里直接 `make all`（无需 NDK、无需电脑）

仓库的 `Makefile` 会自动检测 Termux 环境（通过 `$HOME` 含 `/data/data/com.termux/` 判断），使用 Termux 自带的 `clang` 编译：

- `ionx-core` daemon：用 Termux `clang` 编为 64 位 aarch64（在 root shell 里运行，与 ghostlock 一致）；
- loader 主体与子进程：用 Termux `clang --target=armv7a-linux-androideabi24` 编为 **32 位 ARM**（保证与研究版完全一致的 32 位代码生成与 `-D_FILE_OFFSET_BITS=64`）；
- **32 位链接库**：Termux 默认 `ndk-sysroot` 只带 64 位库。首次链接时脚本（`scripts/link32-termux.sh`）会自动从本仓库的 GitHub Release（`v0.1.1`）下载一个 **3 MB** 的 32 位静态链接库小包（`crtbegin_static.o`、`libc.a`、`libm.a`、`libdl.a` 和 compiler-rt builtins，取自与编译完全一致的 NDK r27d）解压到 `build/arm32-link-sysroot/`，**不会修改你的 apt/dpkg 配置或 Termux sysroot**。

Termux 里执行：

```bash
git clone --recursive https://github.com/XSlimeWazReal/mali-root-termux.git
cd mali-root-termux
make all        # 产出 build/mali-root-termux（32 位 ARM 静态 ELF）
# 测试内嵌子进程模式（纯用户态自测，不触发漏洞）：
printf "P 1000\nQ\n" | ./build/mali-root-termux --internal-child   # 应输出 PDONE，退出码 0
```

提示：
- 如果 Termux 下载 GitHub Release 小包时网络不通，可以先设置代理再运行 `make`：
  `export https_proxy=socks5h://<代理地址>:<端口>`（`curl` 会自动使用）。
- 也可以在 Release 页面直接下载预编译好的 `mali-root-termux` 二进制，不必编译。
- `vendor/ionx-core` 是 git submodule，若 clone 时忘加 `--recursive`，Makefile 会自动执行 `git submodule update --init vendor/ionx-core`（可能同样需要代理）。

### 方式 B：在 Linux 主机上用 Android NDK 交叉编译

依赖：Android NDK（默认 `/opt/android-ndk`，可用 `NDK_ROOT` 覆盖）、make、git。

```bash
git clone --recursive https://github.com/XSlimeWazReal/mali-root-termux.git
cd mali-root-termux
make            # 非 Termux 环境自动使用 NDK 的 aarch64/armv7a clang 编译
```

## 在纯 Termux 中运行（无 adb shell 参与执行）

1. 手机**重启后（干净状态）**，打开 Termux（保持 Termux 在前台/亮屏，减少后台内存回收或 lmkd 干扰）。
2. 把 `mali-root-termux` 二进制放进 **Termux 自己的 home 目录**运行（**不要直接在 `/data/local/tmp` 里执行**：`/data/local/tmp` 是 `shell_data_file` 标签，在原生 SELinux `Enforcing` 下普通 app 没有 `execute` 权限；Termux home 是 `app_data_file` 标签，允许执行）。

   推荐直接在 Termux 里 clone 仓库本地 `make all` 后运行（见上文“方式 A”）：
   ```bash
   cd ~/mali-root-termux
   make all
   ./build/mali-root-termux
   ```
   如果是从别处拷入二进制，放到 Termux home（如 `~/mali-root-termux-bin`）`chmod 755` 后直接执行即可，同样会自动在 `~/logs/` 下生成日志文件。

3. **默认参数**（已按真机验证最优值设置）：
   - 尝试次数 `attempts = 30`（拿到 root 立即停止）
   - 起始延时 `base_us = 165`（微秒），步长 `step = 3`（`165, 168, 171, 174 ...` 覆盖已验证的 165us 与 174us 命中点，也可手动 `./mali-root-termux 30 165` 及环境变量 `ONYX_STEP=3` 覆盖）
   - **关于开机稳定性保护（Termux 实测行为）**：源码内置“`uptime <= 15min` 或 `loadavg >= 8` 时等待”的逻辑，但在 **Termux 普通 app 身份下 `/proc/uptime` 和 `/proc/loadavg` 本身不可读（Permission denied）**，此时源码按“读不到就不阻塞”处理而**直接开始运行**。因此在 Termux 里请**自行等开机满 15 分钟、系统空闲后再运行**（刚开机内存风暴期做物理扫描 wild 页风险较高）；若在内核启动早期想强制等待，可将 `/proc/uptime` 可读的环境改好，或手动晚些再执行。
4. 看到 `ionx-core daemon` 就绪、`id` 返回 `uid=0(root)` 且 loader 退出后，在 Termux 里直接敲：
   ```bash
   sudo id
   # 或
   sudo
   # 或旧客户端
   ~/ionx -c id
   ```
5. 如需重启 `ionx-core` daemon，用 `sudo` 执行 `ionx-corectl` 或直接杀掉 `.ionx` 重启均可——`ionx-core` 进程本身与 `permissive_map` 页是**解耦**的，重启它不会导致 SELinux 崩溃（只有 `gpu-root-keeper` 不能杀）。

## 相比研究版 `final65` 的关键改造

- 去掉硬编码 `if (uid != 2000)` 限制，改为校验读到的 `cred` uid 等于进程自身 `getuid()`，支持 Termux 等任意普通 app uid 起始。
- **彻底去掉 `/proc/self/pagemap` 依赖**：普通 app 读 `pagemap` 拿不到真实 PFN（Linux 4.2+ 限制），原版那次 `pagemap` 定位常驻页在 app 下会把 `permissive_map` 指错导致 panic。改为：
  - 沿用 `final64/65` 已验证的“GPU drain 页写 marker + 物理内存扫描定位 `scratch`”作为 `permissive_map` 的 ebitmap 存储（不依赖 pagemap）；
  - 由 fork 出的 `gpu-root-keeper` 进程（不 exec、保持 `mali_fd` 打开、忽略常见终止信号、永久 `pause`）持续持有该 GPU kctx，使 drain region 物理页永不释放回系统；
  - **ebitmap 必须放在页内 `+0x800` 偏移、随机 marker 放在 `+0xa00`**：`map_read`/`map_write` 内部每次都会调用 `gpu_l2_evict()`，向所有 20000 个 drain 页的 **`0x000~0x0ff`** 偏移写入 `0x5555555555555555` 以冲刷 GPU L2。若把 ebitmap 写在页基址 `+0x0`，下一次 `map_write`（比如刚写完 `permissive_map` 指针）就会立刻把 ebitmap 节点的 `next` 指针冲成 `0x5555555555555555`，内核访问 `0x555555555555558d` 当场 panic。此外每次运行生成随机 64 位 marker 并严格只接受 `(phys & 0xfff) == 0xa00` 的命中，避免匹配到历史残留 marker 所在的已释放旧页（否则几分钟后旧页被系统写文本覆盖会延迟重启）。
- **子进程内嵌**：不再依赖外部 `/data/local/tmp/pte_child2`，改为单文件自 exec `--internal-child`。
- **CPU 亲和性回退**：优先 pin CPU0（保证页分配落同一 CPU PCP 链表），若因 app cpuset 限制无法绑 CPU0，自动回退选择其它可用 CPU。
- **对接 `ionx-core` 而非私有 TCP daemon**：不再自己实现监听 4322 端口的临时 shell 守护进程，而是启动标准 `ionx-core`（支持 socket 0666、真实退出码、stop/ping 协议、与 termux-sudo 现有配置无缝兼容）。

## License / Provenance

研究代码，仅供自有设备授权测试。`ionx-core` 组件遵循其仓库的 Apache-2.0 / GPL-3.0-or-later 许可。

## 真机验证记录（2026-12-27）

在荣耀 Play3 上，重启回**干净的原生 SELinux `Enforcing`** 后，通过 Termux 普通 app 用户（`uid=10199`、`u:r:untrusted_app_27`、`Seccomp: 2`）运行本 loader：

- **无需任何 adb shell / 预先 root**，一次命中（`a0`）拿到 `uid=0(root)` 与全 capabilities（`CapEff = ffffffffffffffff`），`policydb.permissive_map` + AVC permissive 生效（实测能读取 `/data/system/packages.xml` 等 root 私有文件）。
- 自动启动的 `ionx-core` daemon 监听 `/data/local/tmp/.ionxsock`，Termux 原有的 **`sudo id` 直接返回 `uid=0(root)`**（退出码 0）。
- **`Seccomp: 0` 已实测验证**（2026-12-27）：loader 在启动 daemon 前清掉自身 `TIF_SECCOMP` 并把 `seccomp.mode` 写 0，日志显示 `flags=400800 mode_before=2 w1=0 w2=0 PR_GET_SECCOMP=0`。Termux 普通 app 进程本身仍是 `Seccomp: 2`，但通过 `sudo` 得到的 root shell 是 `Seccomp: 0` 且 `CapEff=ffffffffffffffff`；在 root shell 里用 Python 实测 `os.setgid(0); os.setuid(0)` 成功（`0 10199` → `0 0`），此前会被 zygote seccomp 以 SIGSYS 杀掉。

### Termux 自举过程中攻克的关键差异点

1. **`/proc` 的 `hidepid=2` 与权限隔离**：app 无法读取 `/sys/fs/selinux/enforce`、`/proc/uptime`、`/proc/loadavg`（首次运行时），loader 对此容错直接执行。
2. **zygote app seccomp 拦截 `setuid`/`setgid`**：app 的 seccomp filter 对 `setuid`(23/213)、`setgid`(214/46) 等返回 **TRAP（SIGSYS）**，原 exploit 的 `setuid(0)` 会在进内核前被杀（shell 下 `Seccomp: 0` 不会遇到）。
   - 实测探测发现 **`setresuid32`（syscall 号 `208`）不在 zygote app seccomp 黑名单中**（策略只列了 `setresuid16(164)`，漏了 32 位版本）。loader 改用 `syscall(208, 0, 0, 0)` 触发 `commit_creds -> hkip_update_xid_root` 完成 HKIP root 位更新（gid 保持原值不影响权限，capabilities 随后由物理写补齐）。
3. **防止清理/退出阶段的内核崩溃（真机两次 panic 复盘）**：
   - 持有伪造 PTE 的子进程若退出（`do_exit`/`exit_mmap`），内核会把伪造 PTE 指向的他人页 `mapcount` 扣成负数，报 `Bad page map`/`Bad page state` 并破坏 buddy 链表。因此子进程被设计为**永生**（EOF/`Q`/异常均永久 `pause()`），父进程不 `kill` 它。
   - `mali_fd` 关闭若导致 kctx `f_count` 归零会触发 `kbase_destroy_context` 崩溃；loader 在关闭 fd 前 fork keeper 子进程永久持有 fd。

4. **为什么 loader/child 必须编译为 32 位（64 位实测不可行）**：exploit 的 GPU 作业链直接把 CPU 虚拟地址（`desc_cpu`）当作 Mali GPU 地址提交（依赖 32 位 compat `SAME_VA` 模式地址一致）。实测 64 位用户态下 CPU 映射 VA 落在 4GB 以上（如 `0x1cf0be000`），提交后 GPU job 链立即报错（`gpu L2 evict chain rc 0x4`、`memstart read failed`），无法建立稳定读写原语。因此 loader 与 child 保持 ARMv7 32 位，仅内嵌的 `ionx-core` daemon 为 64 位。

### 当前版本已知的保留进程与限制

- **以下进程绝对不要手动杀**（杀任一都可能导致内核崩溃）：
  - `gpu-root-keeper` 和 `mali-keeper`（持有 `permissive_map` 的 ebitmap 物理页与 kctx）；
  - 名字为 `ionx-child` 的休眠进程（页表里留着伪造 PTE，退出析构会触发 `Bad page map`；它们处于 `pause()` 不占 CPU）。
  - 想彻底清理时**直接重启手机**即可，纯内存补丁全部还原。
- **`Seccomp: 0` 支持（已加入）**：loader 在拉起 `ionx-core` daemon 之前，利用已定位的自身 `task_struct` 先清掉 `thread_info.flags` 中的 `TIF_SECCOMP`（bit 11）、再将 `seccomp.mode`（`task+0x890`）置 `0`（严格按此顺序，避免 `__secure_computing` 的 `BUG()`）。此后 fork/exec 出的 `ionx-core` daemon 及其所有子 shell 的 `Seccomp` 均为 `0`（`grep Seccomp /proc/self/status` 验证）。
