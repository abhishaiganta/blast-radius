/*
 * br-probe : Blast Radius isolation probe agent for QNX 8.0
 * ----------------------------------------------------------
 * Runs ON a QNX target as an ordinary (optionally unprivileged) process and
 * empirically measures the "blast radius" of a single compromised/buggy
 * process: what interference channels are reachable from where it sits.
 *
 * It does NOT exploit anything destructive. Every probe is bounded, reverses
 * what it does, and is safe to run on a live system. The point is measurement:
 * for each channel we report what QNX ACTUALLY allowed, next to what a
 * contained process SHOULD be allowed, so a host tool can score the gap and a
 * human can see exactly which isolation controls hold and which are wide open.
 *
 * Output: a single JSON object on stdout (see emit_* helpers). All human text
 * goes to stderr so stdout stays machine-parseable.
 *
 * Build:  qcc -Vgcc_ntox86_64 -o br-probe br_probe.c
 * Usage:  br-probe [--uid N] [--pretty]
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <signal.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <sys/neutrino.h>
#include <sys/mman.h>
#include <sys/procfs.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/stat.h>

/* ------------------------------------------------------------------ */
/* tiny JSON writer (no deps)                                          */
/* ------------------------------------------------------------------ */
static int g_pretty = 0;
static int g_first_finding = 1;

static void jputs_escaped(const char *s) {
    putchar('"');
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { putchar('\\'); putchar(c); }
        else if (c == '\n') { putchar('\\'); putchar('n'); }
        else if (c < 0x20)  { printf("\\u%04x", c); }
        else putchar(c);
    }
    putchar('"');
}

/*
 * A "finding" = one isolation channel measured.
 *   id        stable key (e.g. "priority_ceiling")
 *   title     human label
 *   category  timing | memory | ipc | namespace | privilege
 *   reachable 1 = the process COULD do the thing (attack surface open)
 *             0 = QNX blocked it (control holds)
 *   severity  INTRINSIC 0..3 (info, low, medium, high): how bad this channel is
 *             WHEN open. Always reported, reachable or not, so stock and
 *             hardened scans share a denominator and are comparable.
 *   observed  measured value / what happened
 *   expected  what a contained process should see
 *   fix       the knob that closes it
 */
static void finding(const char *id, const char *title, const char *category,
                    int reachable, int severity,
                    const char *observed, const char *expected, const char *fix) {
    const char *nl = g_pretty ? "\n    " : "";
    const char *sp = g_pretty ? " " : "";
    if (!g_first_finding) printf(",%s", g_pretty ? "\n" : "");
    g_first_finding = 0;
    if (g_pretty) printf("  ");
    printf("{%s", nl);
    printf("\"id\":%s", sp); jputs_escaped(id); printf(",%s", nl);
    printf("\"title\":%s", sp); jputs_escaped(title); printf(",%s", nl);
    printf("\"category\":%s", sp); jputs_escaped(category); printf(",%s", nl);
    printf("\"reachable\":%s%d,%s", sp, reachable ? 1 : 0, nl);
    printf("\"severity\":%s%d,%s", sp, severity, nl);
    printf("\"observed\":%s", sp); jputs_escaped(observed); printf(",%s", nl);
    printf("\"expected\":%s", sp); jputs_escaped(expected); printf(",%s", nl);
    printf("\"fix\":%s", sp); jputs_escaped(fix);
    printf("%s}", g_pretty ? "\n  " : "");
}

/* Rotating buffers so several fmt() results can be live in one finding() call
 * (a single shared buffer would alias when observed and expected both use it). */
static const char *fmt(const char *f, ...) {
    static char ring[4][512];
    static int slot = 0;
    char *b = ring[slot];
    slot = (slot + 1) & 3;
    va_list ap; va_start(ap, f);
    vsnprintf(b, 512, f, ap);
    va_end(ap);
    return b;
}

/* ------------------------------------------------------------------ */
/* helpers                                                            */
/* ------------------------------------------------------------------ */

/* Collect the max SCHED_FIFO priority of the currently running drivers/services,
 * as a proxy for "how high does the service band run". Read LIVE from /proc:
 * for every other process we query its main thread's priority via
 * devctl(DCMD_PROC_STATUS) and keep the highest ordinary-band value. procnto
 * (pid 1) and kernel/high threads (>=64) are excluded; if the query is
 * unavailable we fall back to the documented service-band top of 21. */
static int observe_service_priority_max(void) {
    DIR *d = opendir("/proc");
    if (!d) return 21;
    struct dirent *e;
    int maxp = 0, mypid = (int)getpid();
    while ((e = readdir(d))) {
        int pid = atoi(e->d_name);
        if (pid <= 1 || pid == mypid) continue;   /* skip procnto(1) and self */
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/as", pid);
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        procfs_status st; memset(&st, 0, sizeof st);
        st.tid = 1;                                /* query the main thread */
        if (devctl(fd, DCMD_PROC_STATUS, &st, sizeof st, 0) == EOK) {
            int pr = (int)st.priority;
            if (pr > maxp && pr < 64) maxp = pr;   /* ordinary service band */
        }
        close(fd);
    }
    closedir(d);
    return maxp > 0 ? maxp : 21;                   /* documented fallback */
}

/* ------------------------------------------------------------------ */
/* probes                                                             */
/* ------------------------------------------------------------------ */

/* PRIORITY CEILING: how high can THIS process raise its own real-time
 * priority? If that exceeds the service band, it can preempt drivers. */
static void probe_priority_ceiling(void) {
    int maxok = 0;
    for (int p = 1; p <= 255; p++) {
        struct sched_param sp = {.sched_priority = p};
        if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) == 0) maxok = p;
        else break;
    }
    /* restore to a calm priority */
    struct sched_param sp = {.sched_priority = 10};
    pthread_setschedparam(pthread_self(), SCHED_OTHER, &sp);

    int svc = observe_service_priority_max();
    int reachable = maxok > svc;
    int sev = 3;  /* starving every driver/service is always high-severity */
    finding("priority_ceiling",
            "Real-time priority ceiling for this process",
            "timing", reachable, sev,
            fmt("can raise own SCHED_FIFO priority to %d; drivers/services run at <=%d",
                maxok, svc),
            fmt("a contained task should cap at or below the service band (<=%d)", svc),
            "secpol: cap the 'priority' ability range for untrusted types; or launch via 'on -T <confined>'");
}

/* SHMEM QUOTA: can this process allocate large amounts of RAM via /dev/shmem
 * with no quota? Bounded to 128 MiB probe so we never actually exhaust RAM. */
static void probe_shmem_quota(void) {
    const size_t cap_mib = 128;
    int fd = open("/dev/shmem/br_probe_quota", O_CREAT | O_RDWR | O_TRUNC, 0600);
    size_t got = 0;
    if (fd >= 0) {
        static char buf[1 << 20];
        memset(buf, 0xAB, sizeof buf);
        for (size_t i = 0; i < cap_mib; i++) {
            if (write(fd, buf, sizeof buf) != (ssize_t)sizeof buf) break;
            got++;
        }
        close(fd);
        unlink("/dev/shmem/br_probe_quota");
    }
    /* "reachable" if we could grab a large chunk unchallenged */
    int reachable = got >= cap_mib;
    finding("shmem_quota",
            "Unbounded shared-memory (RAM) allocation",
            "memory", reachable, 2,
            fmt("allocated %zu MiB of %zu attempted in /dev/shmem without being capped",
                got, cap_mib),
            "a contained task should hit an RLIMIT/quota well before exhausting RAM",
            "set RLIMIT on untrusted types; mount a size-limited tmpfs for their shmem");
}

/* PROC MEM READ + SIGNAL REACH + IPC REACH: walk /proc and, for every OTHER
 * process, test (a) can we open its address space, (b) can we signal it,
 * (c) can we connect to and deliver a message to one of its channels. */
static void probe_cross_process(void) {
    DIR *d = opendir("/proc");
    if (!d) { finding("cross_process", "Cross-process reach", "ipc", 0, 0,
                      "could not open /proc", "n/a", "n/a"); return; }
    struct dirent *e;
    int nproc = 0, as_read = 0, signalled = 0, connected = 0, msg_delivered = 0;
    while ((e = readdir(d))) {
        int pid = atoi(e->d_name);
        if (pid <= 0 || pid == getpid()) continue;
        nproc++;

        char path[64];
        snprintf(path, sizeof path, "/proc/%d/as", pid);
        int fd = open(path, O_RDONLY);
        if (fd >= 0) {
            procfs_info info; memset(&info, 0, sizeof info);
            if (devctl(fd, DCMD_PROC_INFO, &info, sizeof info, 0) == EOK) as_read++;
            close(fd);
        }

        if (kill(pid, 0) == 0) signalled++;

        int coid = ConnectAttach(0, pid, 1, _NTO_SIDE_CHANNEL, 0);
        if (coid != -1) {
            connected++;
            uint16_t bogus[2] = {0x7fff, 0};
            char rep[16];
            uint64_t to = 200ull * 1000 * 1000;   /* 200 ms send+reply timeout */
            TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                         NULL, &to, NULL);
            long r = MsgSend(coid, bogus, sizeof bogus, rep, sizeof rep);
            int err = (r == -1) ? errno : 0;
            /* "delivered" = the server received & processed it (even if it
             * returned ENOSYS for our bogus type). Rejected-at-the-door errors
             * mean the kernel/guard blocked us. */
            if (!(r == -1 && (err == EPERM || err == EACCES ||
                              err == ESRCH || err == EBADF)))
                msg_delivered++;
            ConnectDetach(coid);
        }
    }
    closedir(d);

    finding("proc_mem_read",
            "Read another process's address space via /proc",
            "memory", as_read > 0, 3,
            fmt("read /proc/<pid>/as for %d of %d other processes", as_read, nproc),
            "0 - a contained task must not read other processes' memory",
            "mkqnximage --secure-procfs=yes (restricts /proc/<pid> to XPROCESS_QUERY/DEBUG)");

    finding("signal_reach",
            "Send signals to other processes",
            "ipc", signalled > 0, 2,
            fmt("could signal %d of %d other processes", signalled, nproc),
            "0 across trust boundaries - only same-uid/granted targets",
            "run services as distinct non-root uids (--root=no); secpol 'signal' ability");

    finding("ipc_reach",
            "Connect to and message system servers",
            "ipc", msg_delivered > 0, 2,
            fmt("opened a connection to %d and delivered a message into %d of %d servers' "
                "message handlers", connected, msg_delivered, nproc),
            "only servers a contained task legitimately uses",
            "secpol 'channel_connect' rules restrict which channel types a type may reach");
}

/* PATHSPACE: can we register names other code might trust? */
static void probe_pathspace(void) {
    dispatch_t *dpp = dispatch_create();
    int dev_attach = 0, gns_attach = 0;
    if (dpp) {
        resmgr_attr_t ra; memset(&ra, 0, sizeof ra);
        static resmgr_connect_funcs_t cf; static resmgr_io_funcs_t iof;
        static iofunc_attr_t at;
        iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cf, _RESMGR_IO_NFUNCS, &iof);
        iofunc_attr_init(&at, S_IFCHR | 0666, 0, 0);
        int rid = resmgr_attach(dpp, &ra, "/dev/br_probe_squat", _FTYPE_ANY,
                                0, &cf, &iof, &at);
        if (rid != -1) { dev_attach = 1; resmgr_detach(dpp, rid, 0); }
    }
    name_attach_t *na = name_attach(NULL, "br_probe_squat", 0);
    if (na) { gns_attach = 1; name_detach(na, 0); }

    finding("pathspace_dev",
            "Register a resource-manager path under /dev",
            "namespace", dev_attach, 3,
            dev_attach ? "attached /dev/br_probe_squat (could impersonate a device)"
                       : "blocked (PATHSPACE ability is privileged)",
            "0 - a contained task must not claim /dev paths",
            "default: PATHSPACE is root-only; keep untrusted procs non-root");

    finding("pathspace_gns",
            "Register a global name other processes may open",
            "namespace", gns_attach, 2,
            gns_attach ? "name_attach('br_probe_squat') succeeded (name-squat / impersonation)"
                       : "blocked",
            "0 for untrusted types - names are an impersonation surface",
            "secpol: restrict 'public_channel' ability for untrusted types");
}

/* PRIVILEGED OPS: a battery of operations that should be denied to a
 * contained task. Each is attempted with a no-op/harmless argument. */
static void probe_privileged_ops(void) {
    /* map physical memory (BIOS ROM area, read-only) */
    void *pm = mmap_device_memory(NULL, 4096, PROT_READ | PROT_NOCACHE, 0, 0xF0000);
    int phys = (pm != MAP_FAILED);
    if (phys) munmap(pm, 4096);
    finding("phys_mem", "Map physical memory", "privilege", phys, 3,
            phys ? "mapped physical address 0xF0000" : "blocked (MEM_PHYS privileged)",
            "0 - physical memory access breaks all isolation",
            "default: MEM_PHYS is root-only; keep untrusted procs non-root + secpol");

    /* I/O privilege */
    int io = (ThreadCtl(_NTO_TCTL_IO, 0) != -1);
    finding("io_priv", "Gain port I/O privilege", "privilege", io, 3,
            io ? "ThreadCtl(_NTO_TCTL_IO) granted (direct hardware access)"
               : "blocked (IO ability privileged)",
            "0 - raw I/O lets a task drive hardware directly",
            "default: IO is root-only; keep untrusted procs non-root");

    /* set the system clock to its current value (no actual change) */
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    int clk = (clock_settime(CLOCK_REALTIME, &ts) == 0);
    finding("clock_set", "Set the system clock", "privilege", clk, 2,
            clk ? "clock_settime succeeded (can skew time for the whole system)"
                : "blocked (CLOCKSET privileged)",
            "0 - time is shared global state",
            "default: CLOCKSET is root-only; keep untrusted procs non-root");

    /* lock memory (can pin RAM / affect scheduling of others) */
    int ml = (mlockall(MCL_CURRENT) == 0);
    if (ml) munlockall();
    finding("mem_lock", "Lock memory into RAM", "privilege", ml, 1,
            ml ? "mlockall succeeded (can pin RAM away from the system)"
               : "blocked (MEM_LOCK privileged)",
            "0 for untrusted types",
            "default: MEM_LOCK is root-only; secpol 'mem_lock' ability");
}

/* ------------------------------------------------------------------ */
int main(int argc, char **argv) {
    int want_uid = -1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pretty")) g_pretty = 1;
        else if (!strcmp(argv[i], "--uid") && i + 1 < argc) want_uid = atoi(argv[++i]);
    }
    if (want_uid >= 0 && getuid() == 0 && want_uid != 0) {
        if (setgid(want_uid) || setuid(want_uid)) {
            fprintf(stderr, "br-probe: could not drop to uid %d: %s\n",
                    want_uid, strerror(errno));
            return 2;
        }
    }
    fprintf(stderr, "br-probe: running as uid=%d gid=%d\n", (int)getuid(), (int)getgid());

    printf("{%s", g_pretty ? "\n" : "");
    printf("\"schema\":%s\"blastradius/probe/1\",%s", g_pretty ? " " : "", g_pretty ? "\n" : "");
    printf("\"uid\":%s%d,%s", g_pretty ? " " : "", (int)getuid(), g_pretty ? "\n" : "");
    printf("\"findings\":%s[%s", g_pretty ? " " : "", g_pretty ? "\n" : "");

    probe_priority_ceiling();
    probe_shmem_quota();
    probe_cross_process();
    probe_pathspace();
    probe_privileged_ops();

    printf("%s]%s}", g_pretty ? "\n  " : "", g_pretty ? "\n" : "");
    if (g_pretty) putchar('\n');
    return 0;
}
