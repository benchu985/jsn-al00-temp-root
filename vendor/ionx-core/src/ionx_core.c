// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 ionx-core contributors
// Derived from ghostlock-play3 tools/su_daemon.c (Apache-2.0, Copyright (C) 2026 yoyicue).
//
// ionx-core: privilege-independent "root service" daemon + client.
//
// This daemon NEVER elevates privileges by itself. It must be started by an
// external root provider (an exploit loader or an already-root shell) with
// uid=0. It then forks/exec's command shells with its own inherited uid=0 creds.
// Clients (root, shell, Termux, or regular apps) talk to it over an AF_UNIX
// socket and do NOT need root or shell privileges themselves.

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#ifndef IONX_VERSION
#define IONX_VERSION "0.1.0"
#endif
#ifndef IONX_DEFAULT_SOCK
#define IONX_DEFAULT_SOCK "/data/local/tmp/ionx-core.sock"
#endif
#define MAX_CMD_LEN (1024U * 1024U)
#define PATH_BUF 1024

typedef struct {
  const char *sock_path;
  char log_buf[PATH_BUF];
  char pid_buf[PATH_BUF];
  const char *log_path;
  const char *pid_path;
  const char *home_dir;
  const char *selinux_context; /* optional context for child shells, NULL = keep */
} cfg_t;

static char *g_clean_sock = NULL;
static char *g_clean_pid = NULL;

static void reset_cpu_affinity(void) {
  long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
  if (ncpu < 1) ncpu = 1;
  cpu_set_t set;
  CPU_ZERO(&set);
  for (long i = 0; i < ncpu; i++) CPU_SET((int)i, &set);
  (void)sched_setaffinity(0, sizeof(set), &set);
}

static void set_child_env(const cfg_t *cfg) {
  setenv("PATH",
         "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
         "/apex/com.android.virt/bin:/system_ext/bin:/system/bin:/system/xbin:"
         "/odm/bin:/vendor/bin:/vendor/xbin",
         1);
  setenv("HOME", cfg->home_dir ? cfg->home_dir : "/data/local/tmp", 1);
  setenv("USER", "root", 1);
  setenv("LOGNAME", "root", 1);
  setenv("SHELL", "/system/bin/sh", 1);
  setenv("ANDROID_DATA", "/data", 1);
  setenv("ANDROID_ROOT", "/system", 1);
}

static void apply_child_selinux_context(const cfg_t *cfg) {
  if (!cfg->selinux_context || !cfg->selinux_context[0]) return;
  int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
  if (fd < 0) return;
  (void)write(fd, cfg->selinux_context, strlen(cfg->selinux_context));
  close(fd);
}

static void xwrite(int fd, const void *buf, size_t len) {
  const char *p = (const char *)buf;
  while (len) {
    ssize_t n = write(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) _exit(111);
    p += n;
    len -= (size_t)n;
  }
}

static int write_best(int fd, const void *buf, size_t len) {
  const char *p = (const char *)buf;
  while (len) {
    ssize_t n = write(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return -1;
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int read_full(int fd, void *buf, size_t len) {
  char *p = (char *)buf;
  while (len) {
    ssize_t n = read(fd, p, len);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) return 0;
    p += n;
    len -= (size_t)n;
  }
  return 1;
}

static void default_sidecar_paths(cfg_t *cfg, char *log_tmp, char *pid_tmp) {
  const char *s = cfg->sock_path;
  if (!cfg->log_path) {
    const char *slash = strrchr(s, '/');
    if (slash) {
      size_t dl = (size_t)(slash - s);
      if (dl > PATH_BUF - 20) dl = PATH_BUF - 20;
      memcpy(log_tmp, s, dl);
      memcpy(log_tmp + dl, "/ionx.log", 10);
    } else {
      snprintf(log_tmp, PATH_BUF, "ionx.log");
    }
    cfg->log_path = log_tmp;
  }
  if (!cfg->pid_path) {
    const char *slash = strrchr(s, '/');
    if (slash) {
      size_t dl = (size_t)(slash - s);
      if (dl > PATH_BUF - 20) dl = PATH_BUF - 20;
      memcpy(pid_tmp, s, dl);
      memcpy(pid_tmp + dl, "/ionx.pid", 10);
    } else {
      snprintf(pid_tmp, PATH_BUF, "ionx.pid");
    }
    cfg->pid_path = pid_tmp;
  }
}

static void cleanup_paths(const cfg_t *cfg) {
  if (cfg->sock_path) unlink(cfg->sock_path);
  if (cfg->pid_path) unlink(cfg->pid_path);
}

static void on_term_signal(int sig) {
  (void)sig;
  /* Async-signal-safe cleanup so a stopped daemon never leaves a stale socket. */
  if (g_clean_sock) unlink(g_clean_sock);
  if (g_clean_pid) unlink(g_clean_pid);
  _exit(0);
}

static void sig_stop_handler(int sig) { on_term_signal(sig); }

/* Create the parent directory of socket path if missing. Never chmod/chown an
 * already-existing directory (never touch /data/local/tmp permissions!). */
static int ensure_socket_parent_dir(const char *sock_path) {
  char tmp[PATH_BUF];
  size_t len = strlen(sock_path);
  if (len >= sizeof(tmp)) return -1;
  memcpy(tmp, sock_path, len + 1);
  char *slash = strrchr(tmp, '/');
  if (!slash) return 0;
  if (slash == tmp) return 0;
  *slash = '\0';

  struct stat st;
  if (stat(tmp, &st) == 0) return S_ISDIR(st.st_mode) ? 0 : -1;
  if (errno != ENOENT) return -1;

  {
    char anc[PATH_BUF];
    snprintf(anc, sizeof(anc), "%s", tmp);
    for (char *p = anc + 1; *p; p++) {
      if (*p == '/') {
        *p = '\0';
        mkdir(anc, 0755);
        *p = '/';
      }
    }
  }
  if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
  (void)chmod(tmp, 0755);
  return 0;
}

/* Probe whether a live daemon is already listening on this socket. */
static int socket_alive(const char *path) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof(sun));
  sun.sun_family = AF_UNIX;
  snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
  int rc = connect(fd, (struct sockaddr *)&sun, sizeof(sun));
  close(fd);
  return rc == 0 ? 1 : 0;
}

static int connect_daemon(const char *sock_path) {
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    perror("ionx: socket");
    return -1;
  }
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof(sun));
  sun.sun_family = AF_UNIX;
  snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);
  if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
    fprintf(stderr, "ionx: connect %s: %s (is ionx-core daemon running? start it via a root provider)\n",
            sock_path, strerror(errno));
    close(fd);
    return -1;
  }
  return fd;
}

/* ---------------- client side ---------------- */

static int pump_pair(int a, int b) {
  char buf[4096];
  int a_open = 1, b_open = 1;
  while (a_open || b_open) {
    struct pollfd pfd[2];
    int nfd = 0;
    if (a_open) { pfd[nfd].fd = a; pfd[nfd].events = POLLIN; nfd++; }
    if (b_open) { pfd[nfd].fd = b; pfd[nfd].events = POLLIN; nfd++; }
    int pr = poll(pfd, (nfds_t)nfd, -1);
    if (pr < 0 && errno == EINTR) continue;
    if (pr < 0) return 1;
    int idx = 0;
    if (a_open) {
      short re = pfd[idx++].revents;
      if (re & POLLIN) {
        ssize_t n = read(a, buf, sizeof(buf));
        if (n > 0) xwrite(b, buf, (size_t)n);
        else { a_open = 0; shutdown(b, SHUT_WR); }
      } else if (re & (POLLHUP | POLLERR | POLLNVAL)) {
        a_open = 0; shutdown(b, SHUT_WR);
      }
    }
    if (b_open) {
      short re = pfd[idx++].revents;
      if (re & POLLIN) {
        ssize_t n = read(b, buf, sizeof(buf));
        if (n > 0) xwrite(a, buf, (size_t)n);
        else { b_open = 0; shutdown(a, SHUT_WR); }
      } else if (re & (POLLHUP | POLLERR | POLLNVAL)) {
        b_open = 0; shutdown(a, SHUT_WR);
      }
    }
  }
  return 0;
}

static int tty_enter_raw(struct termios *saved) {
  if (!isatty(STDIN_FILENO)) return 0;
  if (tcgetattr(STDIN_FILENO, saved) != 0) return 0;
  struct termios raw = *saved;
  cfmakeraw(&raw);
  if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) return 0;
  return 1;
}

static void tty_restore(const struct termios *saved, int raw) {
  if (raw) (void)tcsetattr(STDIN_FILENO, TCSANOW, saved);
}

static void tty_winsize(uint32_t *rows, uint32_t *cols) {
  struct winsize ws;
  memset(&ws, 0, sizeof(ws));
  if (isatty(STDIN_FILENO)) (void)ioctl(STDIN_FILENO, TIOCGWINSZ, &ws);
  *rows = ws.ws_row ? (uint32_t)ws.ws_row : 24U;
  *cols = ws.ws_col ? (uint32_t)ws.ws_col : 80U;
}

static int pump_tty(int in_fd, int out_fd, int sock) {
  char buf[4096];
  int in_open = 1, sock_open = 1;
  while (in_open || sock_open) {
    struct pollfd pfd[2];
    int nfd = 0;
    if (in_open) { pfd[nfd].fd = in_fd; pfd[nfd].events = POLLIN; nfd++; }
    if (sock_open) { pfd[nfd].fd = sock; pfd[nfd].events = POLLIN; nfd++; }
    int pr = poll(pfd, (nfds_t)nfd, -1);
    if (pr < 0 && errno == EINTR) continue;
    if (pr < 0) break;
    int idx = 0;
    if (in_open) {
      short re = pfd[idx++].revents;
      if (re & POLLIN) {
        ssize_t n = read(in_fd, buf, sizeof(buf));
        if (n > 0) { if (write_best(sock, buf, (size_t)n) != 0) break; }
        else { in_open = 0; (void)shutdown(sock, SHUT_WR); }
      } else if (re & (POLLHUP | POLLERR | POLLNVAL)) {
        in_open = 0; (void)shutdown(sock, SHUT_WR);
      }
    }
    if (sock_open) {
      short re = pfd[idx++].revents;
      if (re & POLLIN) {
        ssize_t n = read(sock, buf, sizeof(buf));
        if (n > 0) { if (write_best(out_fd, buf, (size_t)n) != 0) break; }
        else sock_open = 0;
      } else if (re & (POLLHUP | POLLERR | POLLNVAL)) {
        sock_open = 0;
      }
    }
    if (!sock_open) break;
  }
  return 0;
}

static int read_status_output(int fd) {
  unsigned char carry[4];
  size_t clen = 0;
  unsigned char buf[4096];
  for (;;) {
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    unsigned char comb[4 + 4096];
    memcpy(comb, carry, clen);
    memcpy(comb + clen, buf, (size_t)n);
    size_t total = clen + (size_t)n;
    if (total > 4) xwrite(STDOUT_FILENO, comb, total - 4);
    if (total >= 4) {
      memcpy(carry, comb + total - 4, 4);
      clen = 4;
    } else {
      memcpy(carry, comb, total);
      clen = total;
    }
  }
  if (clen < 4) {
    if (clen) xwrite(STDOUT_FILENO, carry, clen);
    else fprintf(stderr, "ionx: daemon closed connection without response (access denied?)\n");
    return 1;
  }
  uint32_t code = 0;
  memcpy(&code, carry, sizeof(code));
  return (int)(code & 0xffU);
}

static void print_usage(const char *prog) {
  printf("ionx-core %s — root-service daemon & client (requires an external root provider to start the daemon)\n\n"
         "Usage:\n"
         "  %s [opts]                 interactive root shell (mode 'I')\n"
         "  %s [opts] -c CMD          run CMD, return its real exit code (protocol 'S')\n"
         "  %s [opts] --status -c CMD same as -c (compatible with legacy ionx)\n"
         "  %s [opts] -t -c CMD       run CMD with a PTY (legacy ionx PTY mode)\n"
         "  %s [opts] --stop          ask a running daemon to stop (root or owner uid only)\n"         "  %s [opts] --ping          health check (exit 0 if daemon answers, no fork exec)\n"
         "  %s --su ...               su-compatible mode (also used when named 'su')\n"
         "  %s --daemon [opts]        run daemon in foreground (must already be root)\n"
         "  %s --daemonize [opts]     fork+setsid daemon into background\n\n"
         "Daemon options (also env vars):\n"
         "  --socket PATH  (IONX_SOCK, default %s)\n"
         "  --log PATH     (IONX_LOG, default <sock-dir>/ionx.log)\n"
         "  --pidfile PATH (IONX_PID, default <sock-dir>/ionx.pid)\n"
         "  --home DIR     (IONX_HOME, child cwd & $HOME, default /data/local/tmp)\n"
         "  --owner UID    (IONX_OWNER_UID, only allow root or this uid; -1 = allow all)\n"
         "  --context CTX  (IONX_CONTEXT, set child SELinux context via attr/current)\n",
         IONX_VERSION, prog, prog, prog, prog, prog, prog, prog, prog, prog, IONX_DEFAULT_SOCK);
}

static int client_exec_cmd(const char *sock_path, char mode, const char *cmd, int pty_mode) {
  uint32_t len = (uint32_t)strlen(cmd);
  if (len > MAX_CMD_LEN) return 2;
  int fd = connect_daemon(sock_path);
  if (fd < 0) return 127;

  if (pty_mode) {
    uint32_t rows = 0, cols = 0;
    tty_winsize(&rows, &cols);
    struct termios saved;
    int raw = tty_enter_raw(&saved);
    if (write_best(fd, &mode, 1) != 0 || write_best(fd, &rows, sizeof(rows)) != 0 ||
        write_best(fd, &cols, sizeof(cols)) != 0 || write_best(fd, &len, sizeof(len)) != 0 ||
        write_best(fd, cmd, len) != 0) {
      fprintf(stderr, "ionx: daemon closed connection during setup (access denied?)\n");
      close(fd);
      return 1;
    }
    int rc = pump_tty(STDIN_FILENO, STDOUT_FILENO, fd);
    tty_restore(&saved, raw);
    close(fd);
    return rc;
  }

  if (write_best(fd, &mode, 1) != 0 || write_best(fd, &len, sizeof(len)) != 0 ||
      write_best(fd, cmd, len) != 0) {
    fprintf(stderr, "ionx: daemon closed connection while writing request (access denied?)\n");
    close(fd);
    return 1;
  }
  shutdown(fd, SHUT_WR);
  int rc = read_status_output(fd);
  close(fd);
  return rc;
}

static int client_interactive(const char *sock_path, char mode) {
  int fd = connect_daemon(sock_path);
  if (fd < 0) return 127;
  if (write_best(fd, &mode, 1) != 0) {
    fprintf(stderr, "ionx: daemon closed connection (access denied?)\n");
    close(fd);
    return 1;
  }
  struct termios saved;
  int raw = (mode == 'I') ? tty_enter_raw(&saved) : 0;
  int rc = pump_tty(STDIN_FILENO, STDOUT_FILENO, fd);
  if (raw) tty_restore(&saved, raw);
  close(fd);
  return rc;
}

static int client_ping(const char *sock_path) {
  int fd = connect_daemon(sock_path);
  if (fd < 0) return 1;
  char m = 'H';
  if (write_best(fd, &m, 1) != 0) { close(fd); return 1; }
  shutdown(fd, SHUT_WR);
  char b = 0;
  int ok = read_full(fd, &b, 1) && b == '1';
  close(fd);
  return ok ? 0 : 1;
}

static int client_stop(const char *sock_path) {
  int fd = connect_daemon(sock_path);
  if (fd < 0) return 1;
  char m = 'Q';
  if (write_best(fd, &m, 1) != 0) { close(fd); return 1; }
  shutdown(fd, SHUT_WR);
  char buf[256];
  int got = 0;
  for (;;) {
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    got = 1;
  }
  close(fd);
  if (!got) {
    fprintf(stderr, "ionx: daemon closed connection during stop request\n");
    return 1;
  }
  return 0;
}

/* Remaining args after global options have been stripped. */
static int client_main(int argc, char **argv, const cfg_t *cfg, int su_mode) {
  if (argc >= 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0)) {
    printf("ionx-core %s (ionx-pty)\n", IONX_VERSION);
    return 0;
  }
  if (argc >= 2 && (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
    print_usage(argv[0]);
    return 0;
  }
  if (argc >= 2 && strcmp(argv[1], "--stop") == 0) return client_stop(cfg->sock_path);
  if (argc >= 2 && strcmp(argv[1], "--ping") == 0) return client_ping(cfg->sock_path);

  if (su_mode) {
    /* su-compatible syntax: su [-|-l] [root] [-c CMD] */
    int i = 1;
    while (i < argc && (strcmp(argv[i], "-") == 0 || strcmp(argv[i], "-l") == 0 ||
                        strcmp(argv[i], "--login") == 0)) i++;
    if (i < argc && (strcmp(argv[i], "root") == 0 || strcmp(argv[i], "0") == 0)) i++;
    else if (i < argc && argv[i][0] != '-') {
      fprintf(stderr, "su: only user root is supported (got '%s')\n", argv[i]);
      return 1;
    }
    if (i >= argc) return client_interactive(cfg->sock_path, 'I');
    if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--command") == 0) {
      if (i + 1 >= argc) { fprintf(stderr, "su: -c requires a command\n"); return 2; }
      return client_exec_cmd(cfg->sock_path, 'S', argv[i + 1], 0);
    }
    fprintf(stderr, "su: unsupported arguments (use 'su', 'su -', or 'su -c CMD')\n");
    return 1;
  }

  if (argc >= 4 &&
      (strcmp(argv[1], "-t") == 0 || strcmp(argv[1], "--pty") == 0) &&
      strcmp(argv[2], "-c") == 0) {
    return client_exec_cmd(cfg->sock_path, 'P', argv[3], 1);
  }
  if (argc >= 4 && strcmp(argv[1], "--status") == 0 && strcmp(argv[2], "-c") == 0) {
    return client_exec_cmd(cfg->sock_path, 'S', argv[3], 0);
  }
  if (argc >= 3 && (strcmp(argv[1], "-c") == 0 || strcmp(argv[1], "--command") == 0)) {
    /* Uses 'S' so real exit codes propagate; legacy daemons also support 'S'. */
    return client_exec_cmd(cfg->sock_path, 'S', argv[2], 0);
  }
  if (argc == 1) return client_interactive(cfg->sock_path, 'I');
  if (argc >= 2) {
    fprintf(stderr, "ionx: unknown arguments '%s' (try --help)\n", argv[1]);
    return 2;
  }
  return 2;
}

/* ---------------- daemon side ---------------- */

static void exec_command_client(int conn, const char *cmd, const cfg_t *cfg) {
  pid_t pid = fork();
  if (pid == 0) {
    reset_cpu_affinity();
    dup2(conn, STDIN_FILENO);
    dup2(conn, STDOUT_FILENO);
    dup2(conn, STDERR_FILENO);
    if (conn > STDERR_FILENO) close(conn);
    set_child_env(cfg);
    if (cfg->home_dir && chdir(cfg->home_dir) != 0) (void)chdir("/");
    apply_child_selinux_context(cfg);
    execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
    _exit(127);
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  int code = 1;
  if (WIFEXITED(status)) code = WEXITSTATUS(status);
  else if (WIFSIGNALED(status)) code = 128 + WTERMSIG(status);
  uint32_t ucode = (uint32_t)code;
  xwrite(conn, &ucode, sizeof(ucode));
}

static int open_pty_master(char *slave, size_t slave_len) {
  int master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
  if (master < 0) return -1;
  if (grantpt(master) != 0 || unlockpt(master) != 0) { close(master); return -1; }
  if (ptsname_r(master, slave, slave_len) != 0) { close(master); return -1; }
  return master;
}

static void exec_interactive_client(int conn, const cfg_t *cfg) {
  char slave_name[128];
  int master = open_pty_master(slave_name, sizeof(slave_name));
  if (master < 0) {
    const char msg[] = "ionx-core: failed to open pty\n";
    xwrite(conn, msg, sizeof(msg) - 1);
    return;
  }
  struct winsize init_ws;
  memset(&init_ws, 0, sizeof(init_ws));
  init_ws.ws_row = 24; init_ws.ws_col = 80;
  (void)ioctl(master, TIOCSWINSZ, &init_ws);

  pid_t pid = fork();
  if (pid == 0) {
    reset_cpu_affinity();
    setsid();
    int slave = open(slave_name, O_RDWR | O_NOCTTY);
    if (slave < 0) _exit(126);
    ioctl(slave, TIOCSCTTY, 0);
    dup2(slave, STDIN_FILENO);
    dup2(slave, STDOUT_FILENO);
    dup2(slave, STDERR_FILENO);
    if (slave > STDERR_FILENO) close(slave);
    close(master);
    close(conn);
    set_child_env(cfg);
    if (cfg->home_dir && chdir(cfg->home_dir) != 0) (void)chdir("/");
    apply_child_selinux_context(cfg);
    execl("/system/bin/sh", "sh", "-i", (char *)NULL);
    _exit(127);
  }
  pump_pair(conn, master);
  kill(pid, SIGHUP);
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  close(master);
}

static void exec_pty_command(int conn, const char *cmd, uint32_t rows,
                             uint32_t cols, const cfg_t *cfg) {
  char slave_name[128];
  int master = open_pty_master(slave_name, sizeof(slave_name));
  if (master < 0) {
    const char msg[] = "ionx-core: failed to open pty\n";
    xwrite(conn, msg, sizeof(msg) - 1);
    return;
  }
  struct winsize ws;
  memset(&ws, 0, sizeof(ws));
  ws.ws_row = rows ? (unsigned short)rows : 24;
  ws.ws_col = cols ? (unsigned short)cols : 80;
  (void)ioctl(master, TIOCSWINSZ, &ws);

  pid_t pid = fork();
  if (pid == 0) {
    reset_cpu_affinity();
    setsid();
    int slave = open(slave_name, O_RDWR | O_NOCTTY);
    if (slave < 0) _exit(126);
    (void)ioctl(slave, TIOCSCTTY, 0);
    dup2(slave, STDIN_FILENO);
    dup2(slave, STDOUT_FILENO);
    dup2(slave, STDERR_FILENO);
    if (slave > STDERR_FILENO) close(slave);
    close(master);
    close(conn);
    set_child_env(cfg);
    if (cfg->home_dir && chdir(cfg->home_dir) != 0) (void)chdir("/");
    apply_child_selinux_context(cfg);
    execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
    _exit(127);
  }
  pump_pair(conn, master);
  kill(pid, SIGHUP);
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  close(master);
}

static void sig_alarm_handler(int sig) {
  (void)sig;
  _exit(0);
}

static void serve_one(int conn, const cfg_t *cfg) {
  reset_cpu_affinity();
  /* Header/command read timeout: 15s (prevents hung pre-header clients from
   * accumulating child processes). Cleared before running user commands. */
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = sig_alarm_handler;
  sigaction(SIGALRM, &sa, NULL);
  alarm(15);

  char mode = 0;
  if (!read_full(conn, &mode, 1)) { alarm(0); return; }

  if (mode == 'H') {
    alarm(0);
    const char ok = '1';
    (void)write_best(conn, &ok, 1);
    return;
  }

  if (mode == 'Q') {
    /* Possession of the socket is the authorization model: no uid filtering. */
    alarm(0);
    const char msg[] = "OK stopping\n";
    (void)write_best(conn, msg, sizeof(msg) - 1);
    /* Ask the parent daemon process (not our forked child) to terminate. */
    kill(getppid(), SIGTERM);
    return;
  }

  if (mode == 'C' || mode == 'S' || mode == 'P') {
    uint32_t rows = 0, cols = 0;
    if (mode == 'P') {
      if (!read_full(conn, &rows, sizeof(rows)) || !read_full(conn, &cols, sizeof(cols))) {
        alarm(0); return;
      }
    }
    uint32_t len = 0;
    if (!read_full(conn, &len, sizeof(len)) || len > MAX_CMD_LEN) { alarm(0); return; }
    char *cmd = calloc(1, (size_t)len + 1);
    if (!cmd) { alarm(0); return; }
    if (!read_full(conn, cmd, len)) { alarm(0); free(cmd); return; }
    alarm(0);
    if (mode == 'P') exec_pty_command(conn, cmd, rows, cols, cfg);
    else exec_command_client(conn, cmd, cfg);
    free(cmd);
  } else if (mode == 'I') {
    alarm(0);
    exec_interactive_client(conn, cfg);
  } else {
    alarm(0);
  }
}

static void write_pid_file(const char *path) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (fd < 0) return;
  char b[32];
  int n = snprintf(b, sizeof(b), "%d\n", (int)getpid());
  (void)write_best(fd, b, (size_t)n);
  close(fd);
}

static int daemon_main(cfg_t *cfg) {
  char log_tmp[PATH_BUF], pid_tmp[PATH_BUF];
  default_sidecar_paths(cfg, log_tmp, pid_tmp);
  reset_cpu_affinity();
  signal(SIGPIPE, SIG_IGN);
  signal(SIGCHLD, SIG_DFL);
  struct sigaction st;
  memset(&st, 0, sizeof(st));
  st.sa_handler = sig_stop_handler;
  sigaction(SIGTERM, &st, NULL);
  sigaction(SIGINT, &st, NULL);

  g_clean_sock = (char *)cfg->sock_path;
  g_clean_pid = (char *)cfg->pid_path;

  /* Refuse to steal the socket if another live daemon is already bound to it. */
  if (socket_alive(cfg->sock_path)) {
    fprintf(stderr, "ionx-core: daemon already running on %s (refusing to replace it)\n",
            cfg->sock_path);
    return 1;
  }

  if (ensure_socket_parent_dir(cfg->sock_path) != 0) {
    fprintf(stderr, "ionx-core: cannot create socket dir for %s: %s\n",
            cfg->sock_path, strerror(errno));
    return 1;
  }
  unlink(cfg->sock_path);

  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) { perror("socket"); return 1; }

  struct sockaddr_un sun;
  memset(&sun, 0, sizeof(sun));
  sun.sun_family = AF_UNIX;
  if (strlen(cfg->sock_path) >= sizeof(sun.sun_path)) {
    fprintf(stderr, "ionx-core: socket path too long\n");
    close(fd);
    return 1;
  }
  snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", cfg->sock_path);

  if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
    fprintf(stderr, "ionx-core: bind %s: %s\n", cfg->sock_path, strerror(errno));
    close(fd);
    return 1;
  }

  /* Possession of the socket grants access: world rw (0666) by default.
   * Access control is provided by where you place the socket (directory DAC). */
  (void)chmod(cfg->sock_path, 0666);
  if (listen(fd, 16) != 0) { perror("listen"); close(fd); cleanup_paths(cfg); return 1; }

  write_pid_file(cfg->pid_path);
  fprintf(stderr, "ionx-core daemon ready pid=%d socket=%s uid=%d euid=%d\n",
          (int)getpid(), cfg->sock_path, (int)getuid(), (int)geteuid());

  for (;;) {
    int conn = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
    if (conn < 0 && errno == EINTR) continue;
    if (conn < 0) {
      perror("accept");
      sleep(1);
      continue;
    }

    pid_t pid = fork();
    if (pid == 0) {
      close(fd);
      serve_one(conn, cfg);
      close(conn);
      _exit(0);
    }
    close(conn);
    while (waitpid(-1, NULL, WNOHANG) > 0) {}
  }
  return 0;
}

static int daemonize_main(cfg_t *cfg) {
  char log_tmp[PATH_BUF], pid_tmp[PATH_BUF];
  default_sidecar_paths(cfg, log_tmp, pid_tmp);

  if (socket_alive(cfg->sock_path)) {
    fprintf(stderr, "ionx-core: daemon already running on %s\n", cfg->sock_path);
    return 1;
  }

  pid_t pid = fork();
  if (pid < 0) return 1;
  if (pid > 0) return 0; /* parent returns immediately; real daemon is child */

  if (setsid() < 0) _exit(1);
  int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
  if (null_fd >= 0) dup2(null_fd, STDIN_FILENO);

  /* Make sure the parent dir exists before opening the log there. */
  ensure_socket_parent_dir(cfg->sock_path);
  int log_fd = open(cfg->log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
  if (log_fd >= 0) {
    dup2(log_fd, STDOUT_FILENO);
    dup2(log_fd, STDERR_FILENO);
  } else {
    dup2(null_fd >= 0 ? null_fd : 0, STDOUT_FILENO);
    dup2(null_fd >= 0 ? null_fd : 0, STDERR_FILENO);
  }

  long max_fd = sysconf(_SC_OPEN_MAX);
  if (max_fd < 0 || max_fd > 65536) max_fd = 65536;
  for (int fd = STDERR_FILENO + 1; fd < max_fd; fd++) close(fd);

  _exit(daemon_main(cfg));
}

int main(int argc, char **argv) {
  cfg_t cfg;
  memset(&cfg, 0, sizeof(cfg));

  const char *env_sock = getenv("IONX_SOCK");
  const char *env_log = getenv("IONX_LOG");
  const char *env_pid = getenv("IONX_PID");
  const char *env_home = getenv("IONX_HOME");
  const char *env_ctx = getenv("IONX_CONTEXT");

  cfg.sock_path = env_sock && env_sock[0] ? env_sock : IONX_DEFAULT_SOCK;
  cfg.log_path = env_log && env_log[0] ? env_log : NULL;
  cfg.pid_path = env_pid && env_pid[0] ? env_pid : NULL;
  cfg.home_dir = env_home && env_home[0] ? env_home : "/data/local/tmp";
  cfg.selinux_context = env_ctx && env_ctx[0] ? env_ctx : NULL;

  const char *base = strrchr(argv[0], '/');
  base = base ? base + 1 : argv[0];
  int su_mode = (strcmp(base, "su") == 0) ? 1 : 0;

  int daemon_mode = 0, daemonize = 0;
  /* Parse global options. Stop option parsing at first non-option (e.g. -c). */
  int i = 1;
  for (; i < argc; i++) {
    const char *a = argv[i];
    if (a[0] != '-') break;
    if (strcmp(a, "--") == 0) { i++; break; }
    if (strcmp(a, "--su") == 0) { su_mode = 1; continue; }
    if (strcmp(a, "--daemon") == 0) { daemon_mode = 1; continue; }
    if (strcmp(a, "--daemonize") == 0) { daemonize = 1; continue; }
    if (strcmp(a, "--socket") == 0 && i + 1 < argc) { cfg.sock_path = argv[++i]; continue; }
    if (strcmp(a, "--log") == 0 && i + 1 < argc) { cfg.log_path = argv[++i]; continue; }
    if (strcmp(a, "--pidfile") == 0 && i + 1 < argc) { cfg.pid_path = argv[++i]; continue; }
    if (strcmp(a, "--home") == 0 && i + 1 < argc) { cfg.home_dir = argv[++i]; continue; }
    if (strcmp(a, "--context") == 0 && i + 1 < argc) { cfg.selinux_context = argv[++i]; continue; }
    break; /* unknown option or client flag (-c, --status, --stop, -h, etc.) */
  }

  if (daemon_mode || daemonize) {
    if (daemonize) return daemonize_main(&cfg);
    return daemon_main(&cfg);
  }
  signal(SIGPIPE, SIG_IGN);

  /* Hand remaining arguments (argv[i..]) to client, preserving argv[0] */
  int rem = argc - i;
  char **rargv = calloc((size_t)rem + 2, sizeof(char *));
  if (!rargv) return 1;
  rargv[0] = argv[0];
  for (int k = 0; k < rem; k++) rargv[k + 1] = argv[i + k];
  int rc = client_main(rem + 1, rargv, &cfg, su_mode);
  free(rargv);
  return rc;
}
