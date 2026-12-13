// One isolated process per endpoint. Forward unchanged QUIC datagrams between
// its two local SDK sockets and one libjuice agent. Never forward unknown ports.
#include "selected.h"
#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

extern void observeInitial(const uint8_t *, size_t);
extern int toDialer(const uint8_t *, size_t);
extern int queueIce(const uint8_t *, size_t);
extern int pairTest(uint8_t);

static int switching;
static atomic_int outage;
static atomic_uint dropped;
void setOutage(int enabled) { atomic_store(&outage, enabled); }
unsigned lostPackets(void) { return atomic_load(&dropped); }
void pauseTest(void) { usleep(10000); }

static int side, control, udp = -1;
static struct sockaddr_in targets[2];
static juice_agent_t *agent;
static juice_concurrency_mode_t mode;
static pthread_t pump;
static int started;
static atomic_int stopping;
static atomic_uint received[2];

static void transfer(void *data, size_t len, int writing) {
    char *p = data;
    while (len) {
        ssize_t n = writing ? write(control, p, len) : read(control, p, len);
        if (n <= 0) _exit(2);
        p += n;
        len -= n;
    }
}

void barrier(void) {
    char b = '!';
    transfer(&b, 1, 1);
    transfer(&b, 1, 0);
    if (b != '!') _exit(3);
}

static struct sockaddr_in loopback(uint16_t port) {
    return (struct sockaddr_in){
        .sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
}

static void deliver(juice_agent_t *a, const char *p, size_t n, void *ctx) {
    (void)a;
    (void)ctx;
    if (switching) {
        if (queueIce((const uint8_t *)p, n)) atomic_fetch_add(&received[!side], 1);
        return;
    }
    int dst = toDialer((const uint8_t *)p, n);
    if (dst < 0 || n > 2048) return;
    if (sendto(udp, p, n, MSG_DONTWAIT, (struct sockaddr *)&targets[dst],
               sizeof targets[dst]) == (ssize_t)n)
        atomic_fetch_add(&received[dst], 1);
}

static void *forward(void *unused) {
    (void)unused;
    struct pollfd fd = {.fd = udp, .events = POLLIN};
    while (!atomic_load(&stopping)) {
        if (poll(&fd, 1, 25) <= 0) continue;
        struct sockaddr_in from;
        socklen_t size = sizeof from;
        uint8_t data[2048];
        ssize_t n = recvfrom(udp, data, sizeof data, 0, (struct sockaddr *)&from, &size);
        if (n <= 0 || from.sin_addr.s_addr != htonl(INADDR_LOOPBACK)) continue;
        if (from.sin_port == targets[1].sin_port) observeInitial(data, n);
        else if (from.sin_port != targets[0].sin_port) continue;
        if (juice_send(agent, (const char *)data, n) != 0 && !atomic_load(&stopping))
            _exit(4);
    }
    return NULL;
}

static atomic_int ready;
void sendIce(const uint8_t *data, size_t n) {
    if (!atomic_load(&ready)) return;
    if (atomic_load(&outage)) {
        if (data[0] & 0x40) atomic_fetch_add(&dropped, 1);
        return;
    }
    if (juice_send(agent, (const char *)data, n)) _exit(4);
}

int createIce(void) {
    juice_config_t config = {
        .bind_address = "127.0.0.1", .concurrency_mode = mode, .cb_recv = deliver
    };
    agent = juice_create(&config);
    return agent != NULL;
}

uint16_t bindIce(uint16_t listener, uint16_t dialer) {
    targets[0] = loopback(listener);
    targets[1] = loopback(dialer);
    udp = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = loopback(0);
    socklen_t len = sizeof addr;
    if (udp < 0 || bind(udp, (struct sockaddr *)&addr, len) != 0 ||
        getsockname(udp, (struct sockaddr *)&addr, &len) != 0) return 0;
    if (!createIce()) return 0;
    return ntohs(addr.sin_port);
}

unsigned deliveries(void) {
    return atomic_load(&received[0]) + atomic_load(&received[1]);
}

int gatherIce(char *local, size_t len) {
    return juice_gather_candidates(agent) ||
           juice_get_local_description(agent, local, len);
}

int applyIce(const char *remote) {
    return juice_set_remote_description(agent, remote);
}

int activateIce(void) {
    for (int i = 0; i < 5000 && juice_get_state(agent) != JUICE_STATE_COMPLETED; i++)
        usleep(1000);
    if (juice_get_state(agent) != JUICE_STATE_COMPLETED) return 0;
    if (switching) {
        if (udp >= 0) return 0;
        atomic_store(&ready, 1);
        return 1;
    }
    if (pthread_create(&pump, NULL, forward, NULL)) return 0;
    started = 1;
    return 1;
}

uint16_t startIce(uint16_t listener, uint16_t dialer) {
    uint16_t port = bindIce(listener, dialer);
    if (!port) return 0;
    // The answerer applies the offer before gathering, so only one side
    // starts in the ICE controlling role. QUIC roles remain independent.
    char local[JUICE_MAX_SDP_STRING_LEN] = {0}, remote[sizeof local];
    if (side) {
        transfer(remote, sizeof remote, 0);
        if (applyIce(remote)) return 0;
    }
    if (gatherIce(local, sizeof local)) return 0;
    transfer(local, sizeof local, 1);
    if (!side) {
        transfer(remote, sizeof remote, 0);
        if (applyIce(remote)) return 0;
    }
    return activateIce() ? port : 0;
}

extern int switchTest(uint8_t, uint16_t, const char *, int);

void stopIce(void) {
    atomic_store(&ready, 0);
    atomic_store(&stopping, 1);
    if (started) pthread_join(pump, NULL);
    if (agent) juice_destroy(agent);
    started = 0;
    agent = NULL;
}

extern int enqueueIce(void *, const uint8_t *, size_t);
extern int meshTest(uint16_t, const char *);

static void meshReceive(juice_agent_t *a, const char *p, size_t n, void *ctx) {
    (void)a;
    enqueueIce(ctx, (const uint8_t *)p, n);
}

static int mesh_mux, shared_remote, deny_poll;

// This fixture offers exactly one IPv4 loopback host candidate. Reject
// other descriptions rather than guessing which candidate ICE will use.
int meshConflict(juice_agent_t *existing, const char *sdp) {
    if (!existing || !mesh_mux) return 0;
    const char *candidate = strstr(sdp, "a=candidate:");
    if (!candidate || strstr(candidate + 1, "a=candidate:")) return -1;
    unsigned port;
    if (sscanf(candidate, "a=candidate:%*s 1 %*s %*u 127.0.0.1 %u", &port) != 1 ||
        !port || port > 65535) return -1;
    char remote[JUICE_MAX_ADDRESS_STRING_LEN], offered[64];
    if (juice_get_selected_addresses(existing, NULL, 0, remote, sizeof remote)) return -1;
    snprintf(offered, sizeof offered, "127.0.0.1:%u", port);
    return !strcmp(remote, offered);
}

int meshScenario(void) { return deny_poll ? 2 : shared_remote; }

int checkMesh(juice_agent_t *b, juice_agent_t *c) {
    juice_agent_t *agents[] = {b, c};
    if (!shared_remote) return checkSelected(agents, 2, mesh_mux);
    char local[2][64], remote[2][64];
    for (int i = 0; i < 2; i++)
        if (juice_get_selected_addresses(agents[i], local[i], 64, remote[i], 64)) return 1;
    return !strcmp(local[0], local[1]) || strcmp(remote[0], remote[1]);
}

juice_agent_t *meshAgent(void *ctx, int dial, int fallback) {
    if (fallback && deny_poll) return NULL;
    // Disjoint ranges model two hosts' MUX registries in one process.
    int mux = dial ? mesh_mux && !fallback : shared_remote;
    juice_config_t config = {
        .bind_address = "127.0.0.1",
        .local_port_range_begin = mux ? (dial ? 30000 : 31000) : 0,
        .local_port_range_end = mux ? (dial ? 30999 : 31999) : 0,
        .concurrency_mode = mux ? JUICE_CONCURRENCY_MODE_MUX : JUICE_CONCURRENCY_MODE_POLL,
        .cb_recv = meshReceive, .user_ptr = ctx
    };
    return juice_create(&config);
}

int meshReady(juice_agent_t *a) {
    return juice_get_state(a) == JUICE_STATE_COMPLETED;
}

int main(int argc, char **argv) {
    if (argc != 2 && argc != 3) return 1;
    switching = argc == 3;
    int result_fd = switching ? dup(STDOUT_FILENO) : -1;
    if (switching && (result_fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0)) return 1;
    if (switching && getenv("ICE_MESH")) {
        const char *scenario = getenv("ICE_MESH");
        deny_poll = !strcmp(scenario, "relay");
        shared_remote = deny_poll || !strcmp(scenario, "conflict");
        mesh_mux = shared_remote || !strcmp(scenario, "mux");
        alarm(35);
        juice_set_log_level(JUICE_LOG_LEVEL_WARN);
        if (meshTest((uint16_t)atoi(argv[1]), argv[2])) return 1;
        return write(result_fd, "!", 1) == 1 ? 0 : 1;
    }
    mode = !strcmp(argv[1], "mux") ? JUICE_CONCURRENCY_MODE_MUX : JUICE_CONCURRENCY_MODE_POLL;
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return 1;
    pid_t pid = fork();
    if (pid < 0) return 1;
    side = pid == 0;
    alarm(25);
    control = fd[side];
    close(fd[!side]);
    juice_set_log_level(JUICE_LOG_LEVEL_WARN);
    int rc = switching ? switchTest(side, (uint16_t)atoi(argv[1]), argv[2], getenv("ICE_AUTO") && !strcmp(getenv("ICE_AUTO"), "1")) : pairTest(side);
    stopIce();
    if (udp >= 0) close(udp);
    close(control);
    unsigned inbound = atomic_load(&received[0]), outbound = atomic_load(&received[1]);
    fprintf(stderr, "%s side=%d ICE deliveries listener=%u dialer=%u\n", switching ? "relay-ice-relay" : argv[1], side, inbound, outbound);
    if (!switching && (!inbound || !outbound)) rc = 1;
    if (side) _exit(rc);
    int status;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    if (!rc && switching) return write(result_fd, "!", 1) == 1 ? 0 : 1;
    if (!rc) printf("%s: two authenticated QUIC connections, 1 MiB each, surviving stream and FIN verified\n", argv[1]);
    return rc;
}
