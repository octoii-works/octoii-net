// macOS process metrics. The two processes coordinate over a local socketpair.
// Only the client process is sampled. ICE agents are idle beside live QUIC.
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdatomic.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef WITH_JUICE
#include "../ice/selected.h"
#endif

extern int bench(int, unsigned, int);
static int channel, count;
static const char *mode;
static double cpu, interrupts, rss;
static int threads, fds;
static unsigned workers;
static size_t tracked;

uint64_t nowNs(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC); }

static void transfer(void *data, size_t length, int sending) {
    char *p = data;
    while (length) {
        ssize_t n = sending ? write(channel, p, length) : read(channel, p, length);
        if (n <= 0) _exit(2);
        length -= n;
        p += n;
    }
}

uint16_t portExchange(uint16_t port) {
    transfer(&port, sizeof port, port != 0);
    return port;
}

#ifdef WITH_JUICE
static juice_agent_t *agents[64];
static atomic_int received[64];
static int ids[64];

static void receive(juice_agent_t *agent, const char *bytes, size_t n, void *ctx) {
    int i = *(int *)ctx;
    if (n != 1 || (unsigned char)bytes[0] != i) _exit(3);
    atomic_store(&received[i], 1);
}

static int ice(int client) {
    juice_set_log_level(JUICE_LOG_LEVEL_NONE);
    for (int i = 0; i < count; i++) {
        ids[i] = i;
        juice_config_t cfg = {
            .bind_address = "127.0.0.1",
            .cb_recv = receive, .user_ptr = &ids[i],
            // Remote POLL sockets give the measured MUX side distinct peers.
            .concurrency_mode = (!strcmp(mode, "mux-both") || (client && !strcmp(mode, "mux")))
                ? JUICE_CONCURRENCY_MODE_MUX : JUICE_CONCURRENCY_MODE_POLL
        };
        juice_agent_t *a = agents[i] = juice_create(&cfg);
        if (!a || juice_gather_candidates(a)) return 1;
        char local[JUICE_MAX_SDP_STRING_LEN] = {0}, remote[sizeof local];
        if (juice_get_local_description(a, local, sizeof local)) return 1;
        if (client) transfer(local, sizeof local, 1);
        transfer(remote, sizeof remote, 0);
        if (!client) transfer(local, sizeof local, 1);
        if (juice_set_remote_description(a, remote)) return 1;
    }
    uint64_t until = nowNs() + 5000000000ULL;
    for (int i = 0; i < count; i++) {
        while (juice_get_state(agents[i]) != JUICE_STATE_COMPLETED) {
            if (nowNs() > until) {
                fprintf(stderr, "%s: ICE did not complete at index %d\n", mode, i);
                return 1;
            }
            usleep(1000);
        }
        char b = i;
        if (juice_send(agents[i], &b, 1)) return 1;
    }
    for (int i = 0; i < count; i++) {
        while (!atomic_load(&received[i])) {
            if (nowNs() > until) return 1;
            usleep(1000);
        }
    }
    if (client && strcmp(mode, "mux-both"))
        return checkSelected(agents, count, !strcmp(mode, "mux"));
    return 0;
}
#endif

void report(uint64_t p99, uint64_t cancel) {
    printf("%s,%d,%.3f,%.1f,%d,%d,%.2f,%u,%zu,%.3f,%.3f\n",
           mode, count, cpu, interrupts, fds, threads, rss, workers, tracked,
           p99 / 1e6, cancel / 1e6);
    fflush(stdout);
}

static double cpu_seconds(void) {
    struct rusage r;
    if (getrusage(RUSAGE_SELF, &r)) abort();
    return r.ru_utime.tv_sec + r.ru_stime.tv_sec +
           (r.ru_utime.tv_usec + r.ru_stime.tv_usec) / 1e6;
}

int sample(int client, unsigned active, size_t bytes) {
#ifdef WITH_JUICE
    if (ice(client)) return 1;
#endif
    portExchange(client ? 0 : 1);
    if (client) {
        workers = active;
        tracked = bytes;
        usleep(400000);
        struct rusage_info_v4 start, end;
        struct proc_taskinfo task;
        struct proc_fdinfo list[1024];
        int pid = getpid();
        if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&start)) return 1;
        double before = cpu_seconds();
        uint64_t t = nowNs();
        sleep(3);
        double elapsed = (nowNs() - t) / 1e9;
        cpu = 100 * (cpu_seconds() - before) / elapsed;
        if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&end)) return 1;
        interrupts = (end.ri_interrupt_wkups - start.ri_interrupt_wkups) / elapsed;
        rss = end.ri_resident_size / 1048576.;
        if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &task, sizeof task) != sizeof task) return 1;
        threads = task.pti_threadnum;
        int n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, list, sizeof list);
        if (n <= 0 || n == sizeof list) return 1;
        fds = n / sizeof list[0];
        if (!count) report(0, 0);
    }
    portExchange(client ? 1 : 0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 4) return 1;
    mode = argv[1];
    count = atoi(argv[2]);
    if (count < 0 || count > 64) return 1;
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return 1;
    pid_t pid = fork();
    if (pid < 0) return 1;
    int client = pid != 0;
    alarm(30);
    channel = fd[client];
    close(fd[!client]);
    int rc = bench(client, count, atoi(argv[3]));
    close(channel);
#ifdef WITH_JUICE
    for (int i = 0; i < count; i++) if (agents[i]) juice_destroy(agents[i]);
#endif
    if (!client) _exit(rc);
    int status;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    return rc;
}
