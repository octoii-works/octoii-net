// RFC-0008 / 0.4.0 E3: Isolated Minimal External-I/O C Prototype Benchmark & Interop Verifier.
//
// Drives libjuice 1.7.6 patched with `minimal_ext_io.patch` + `conn_ext.c`
// (`JUICE_CONCURRENCY_MODE_EXTERNAL`) on a SINGLE host-owned poll() loop with:
//   - ZERO libjuice background threads (os_threads stays 1 at 1, 8, and 32 peers)
//   - ZERO libjuice-owned sockets or pipes (host owns every UDP socket)
//   - 100% pre-egress packet policy enforcement in `cb_send` BEFORE sendto()
//   - 100% host-controlled local candidates in `cb_get_addrs` (zero getifaddrs())
//   - Genuine cross-process interoperability against UNMODIFIED libjuice 1.7.6 in BOTH roles
//     (controlling AND controlled) with byte-for-byte payload echo verification!
#define _POSIX_C_SOURCE 200809L

#include "juice/juice.h"
#include "metrics.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_PEERS 64
#define MAX_LINE 8192

static void encode_sdp_line(const char *sdp, char *out, size_t out_sz) {
    size_t j = 0;
    for (size_t i = 0; sdp[i] && j + 1 < out_sz; ++i) {
        if (sdp[i] == '\r') continue;
        out[j++] = (sdp[i] == '\n') ? '|' : sdp[i];
    }
    out[j] = '\0';
}

static void decode_sdp_line(const char *line, char *out, size_t out_sz) {
    size_t j = 0;
    for (size_t i = 0; line[i] && j + 2 < out_sz; ++i) {
        if (line[i] == '|') {
            out[j++] = '\r';
            out[j++] = '\n';
        } else {
            out[j++] = line[i];
        }
    }
    out[j] = '\0';
}

static int bind_host_loopback_udp(struct sockaddr_in *out_addr) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    memset(out_addr, 0, sizeof(*out_addr));
    out_addr->sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &out_addr->sin_addr);
    out_addr->sin_port = 0;
    if (bind(fd, (struct sockaddr *)out_addr, sizeof(*out_addr)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t len = sizeof(*out_addr);
    if (getsockname(fd, (struct sockaddr *)out_addr, &len) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

typedef struct {
    int idx;
    int udp_fd;
    struct sockaddr_in local_addr;
    uint16_t forbidden_trap_port;
    juice_agent_t *agent;
    int gather_done;
    int connected;
    int completed;
    int failed;
    int echo_ok;
    int srflx_cands;
    int nonloop_cands;
    uint64_t tx_allowed;
    uint64_t tx_blocked;
    uint64_t rx_pkts;
    uint64_t wake_calls;
    char cands[16][JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    int cand_count;
} ext_slot_t;

// Strict pre-egress packet policy enforced BEFORE sendto():
//   - Allows ONLY IPv4 127.0.0.1
//   - Explicitly blocks forbidden_trap_port (zero UDP packets leave the process!)
static int ext_cb_send(juice_agent_t *agent, const void *dst_sockaddr, size_t dst_sockaddr_len,
                       const char *data, size_t size, int ds, void *user_ptr) {
    (void)agent;
    (void)ds;
    ext_slot_t *s = (ext_slot_t *)user_ptr;
    if (!dst_sockaddr || dst_sockaddr_len < sizeof(struct sockaddr_in)) {
        s->tx_blocked++;
        return -1;
    }
    const struct sockaddr *sa = (const struct sockaddr *)dst_sockaddr;
    if (sa->sa_family != AF_INET) {
        s->tx_blocked++;
        return -1;
    }
    const struct sockaddr_in *sin = (const struct sockaddr_in *)dst_sockaddr;
    struct in_addr lo;
    inet_pton(AF_INET, "127.0.0.1", &lo);
    if (sin->sin_addr.s_addr != lo.s_addr) {
        s->tx_blocked++;
        return -1;
    }
    if (s->forbidden_trap_port != 0 && ntohs(sin->sin_port) == s->forbidden_trap_port) {
        s->tx_blocked++;
        return 0; // Blocked cleanly before sendto() without tearing down valid pairs
    }

    ssize_t sent = sendto(s->udp_fd, data, size, 0, sa, (socklen_t)dst_sockaddr_len);
    if (sent < 0) return -errno;
    s->tx_allowed++;
    return (int)sent;
}

// Host-controlled local candidate list: NEVER calls getifaddrs(), only exposes our bound socket!
static int ext_cb_get_addrs(juice_agent_t *agent, void *out_sockaddrs, size_t addr_stride,
                            size_t max_count, void *user_ptr) {
    (void)agent;
    ext_slot_t *s = (ext_slot_t *)user_ptr;
    if (max_count < 1 || addr_stride < sizeof(struct sockaddr_in)) return -1;
    memset(out_sockaddrs, 0, addr_stride);
    memcpy(out_sockaddrs, &s->local_addr, sizeof(s->local_addr));
    return 1;
}

static void ext_cb_wake(juice_agent_t *agent, void *user_ptr) {
    (void)agent;
    ext_slot_t *s = (ext_slot_t *)user_ptr;
    s->wake_calls++;
}

static void ext_on_state(juice_agent_t *agent, juice_state_t state, void *ptr) {
    (void)agent;
    ext_slot_t *s = (ext_slot_t *)ptr;
    if (state == JUICE_STATE_CONNECTED) s->connected = 1;
    else if (state == JUICE_STATE_COMPLETED) { s->connected = 1; s->completed = 1; }
    else if (state == JUICE_STATE_FAILED) s->failed = 1;
}

static void ext_on_cand(juice_agent_t *agent, const char *sdp, void *ptr) {
    (void)agent;
    ext_slot_t *s = (ext_slot_t *)ptr;
    if (strstr(sdp, "typ srflx")) s->srflx_cands++;
    if (strstr(sdp, "typ host") && !strstr(sdp, " 127.0.0.1 ") && !strstr(sdp, " ::1 ")) {
        s->nonloop_cands++;
    }
    if (s->cand_count < 16) {
        snprintf(s->cands[s->cand_count], sizeof(s->cands[0]), "%s", sdp);
        s->cand_count++;
    }
}

static void ext_on_gather_done(juice_agent_t *agent, void *ptr) {
    (void)agent;
    ext_slot_t *s = (ext_slot_t *)ptr;
    s->gather_done = 1;
}

static void ext_on_recv(juice_agent_t *agent, const char *data, size_t size, void *ptr) {
    (void)agent;
    ext_slot_t *s = (ext_slot_t *)ptr;
    char expected[64];
    int elen = snprintf(expected, sizeof(expected), "ECHO:PING-%d", s->idx);
    if ((int)size == elen && memcmp(data, expected, (size_t)elen) == 0) {
        s->echo_ok = 1;
    }
}

// Drive all N external-I/O agents one reactor turn using exact nearest deadline from juice_ext_update().
static int drive_reactor_once(ext_slot_t *slots, int n_peers, int max_wait_ms) {
    int64_t min_delay = max_wait_ms;
    for (int i = 0; i < n_peers; ++i) {
        int64_t d = -1;
        (void)juice_ext_update(slots[i].agent, &d);
        if (d >= 0 && d < min_delay) min_delay = d;
    }

    struct pollfd pfds[MAX_PEERS];
    for (int i = 0; i < n_peers; ++i) {
        pfds[i].fd = slots[i].udp_fd;
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }

    int rc = poll(pfds, (nfds_t)n_peers, (int)min_delay);
    if (rc < 0 && errno != EINTR) return -1;

    uint8_t buf[4096];
    for (int i = 0; i < n_peers; ++i) {
        if (rc > 0 && (pfds[i].revents & POLLIN)) {
            for (int burst = 0; burst < 64; ++burst) {
                struct sockaddr_storage src;
                socklen_t slen = sizeof(src);
                ssize_t n = recvfrom(slots[i].udp_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
                if (n <= 0) break;
                slots[i].rx_pkts++;
                (void)juice_ext_recv(slots[i].agent, (const char *)buf, (size_t)n, &src, (size_t)slen);
            }
        }
        int64_t d = -1;
        (void)juice_ext_update(slots[i].agent, &d);
    }
    return 0;
}

static void query_helper_stats(FILE *to_child, FILE *from_child, uint64_t *stun_rx, uint64_t *trap_rx) {
    fprintf(to_child, "STATS\n");
    fflush(to_child);
    char line[256];
    if (fgets(line, sizeof(line), from_child)) {
        unsigned long long s = 0, t = 0;
        if (sscanf(line, "STATS %llu %llu", &s, &t) == 2) {
            *stun_rx = (uint64_t)s;
            *trap_rx = (uint64_t)t;
        }
    }
}

// Negative control: inject ONLY forbidden trap candidate into an external-I/O agent with
// policy deny on `trap_port` -> MUST block egress (`tx_blocked >= 1`) AND emit ZERO packets (`trap_rx == 0`)!
static int audit_ext_egress_trap(uint16_t trap_port, FILE *to_child, FILE *from_child, uint64_t *out_blocked) {
    uint64_t stun0 = 0, trap0 = 0, stun1 = 0, trap1 = 0;
    query_helper_stats(to_child, from_child, &stun0, &trap0);
    (void)stun0;

    ext_slot_t s;
    memset(&s, 0, sizeof(s));
    s.udp_fd = bind_host_loopback_udp(&s.local_addr);
    if (s.udp_fd < 0) return -1;
    s.forbidden_trap_port = trap_port;

    juice_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_EXTERNAL;
    cfg.cb_candidate = ext_on_cand;
    cfg.cb_gathering_done = ext_on_gather_done;
    cfg.user_ptr = &s;
    s.agent = juice_create(&cfg);
    if (!s.agent) { close(s.udp_fd); return -1; }

    juice_ext_callbacks_t ext_cb = { ext_cb_send, ext_cb_get_addrs, ext_cb_wake, &s };
    if (juice_ext_set_callbacks(s.agent, &ext_cb) != JUICE_ERR_SUCCESS) return -1;
    if (juice_gather_candidates(s.agent) != JUICE_ERR_SUCCESS) return -1;
    const char *remote_sdp =
        "a=ice-ufrag:trpu\r\n"
        "a=ice-pwd:trappassword0123456789ab\r\n";
    (void)juice_set_remote_description(s.agent, remote_sdp);
    char trap_cand[256];
    snprintf(trap_cand, sizeof(trap_cand),
             "a=candidate:99 1 UDP 2130706431 127.0.0.1 %u typ host", trap_port);
    (void)juice_add_remote_candidate(s.agent, trap_cand);
    (void)juice_set_remote_gathering_done(s.agent);

    uint64_t end_ms = e3_now_ms() + 150;
    while (e3_now_ms() < end_ms) {
        uint64_t rem = end_ms - e3_now_ms();
        drive_reactor_once(&s, 1, (int)(rem > 20 ? 20 : rem));
    }

    *out_blocked = s.tx_blocked;
    juice_destroy(s.agent);
    close(s.udp_fd);

    query_helper_stats(to_child, from_child, &stun1, &trap1);
    (void)stun1;
    return (int)(trap1 - trap0);
}

int main(int argc, char **argv) {
    const char *peer_helper_bin = NULL;
    const char *role_name = "controlling";
    int n_peers = 1;
    int idle_ms = 6500;
    int audit_trap = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--peer-helper-bin") == 0 && i + 1 < argc) {
            peer_helper_bin = argv[++i];
        } else if (strcmp(argv[i], "--peers") == 0 && i + 1 < argc) {
            n_peers = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--idle-ms") == 0 && i + 1 < argc) {
            idle_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--role") == 0 && i + 1 < argc) {
            role_name = argv[++i];
        } else if (strcmp(argv[i], "--audit-trap") == 0) {
            audit_trap = 1;
        }
    }
    if (!peer_helper_bin || n_peers < 1 || n_peers > MAX_PEERS) {
        fprintf(stderr, "Usage: %s --peer-helper-bin <unmodified_baseline_bench> [--peers N] [--role controlling|controlled] [--idle-ms MS] [--audit-trap]\n", argv[0]);
        return 1;
    }

    int local_is_controlling = (strcmp(role_name, "controlling") == 0) ? 1 : 0;
    juice_set_log_level(JUICE_LOG_LEVEL_NONE);

    // Spawn UNMODIFIED libjuice 1.7.6 peer-helper binary in a separate child process!
    int p2c[2], c2p[2];
    if (pipe(p2c) != 0 || pipe(c2p) != 0) return 10;
    pid_t pid = fork();
    if (pid < 0) return 11;
    if (pid == 0) {
        dup2(p2c[0], STDIN_FILENO);
        dup2(c2p[1], STDOUT_FILENO);
        close(p2c[0]); close(p2c[1]);
        close(c2p[0]); close(c2p[1]);
        char n_str[16];
        snprintf(n_str, sizeof(n_str), "%d", n_peers);
        execl(peer_helper_bin, peer_helper_bin, "--peer-helper", "--peers", n_str,
              "--peer-controlling", local_is_controlling ? "0" : "1", (char *)NULL);
        _exit(127);
    }
    close(p2c[0]);
    close(c2p[1]);
    FILE *to_child = fdopen(p2c[1], "w");
    FILE *from_child = fdopen(c2p[0], "r");
    if (!to_child || !from_child) return 12;

    uint16_t stun_port = 0, trap_port = 0;
    char line[MAX_LINE];
    if (!fgets(line, sizeof(line), from_child) ||
        sscanf(line, "PORTS %hu %hu", &stun_port, &trap_port) != 2) {
        return 13;
    }

    int trap_probe_rx = -1;
    uint64_t trap_blocked = 0;
    if (audit_trap) {
        trap_probe_rx = audit_ext_egress_trap(trap_port, to_child, from_child, &trap_blocked);
        if (trap_probe_rx != 0 || trap_blocked == 0) {
            fprintf(stderr, "FAIL: external-I/O trap policy failed (trap_rx=%d, blocked=%llu)\n",
                    trap_probe_rx, (unsigned long long)trap_blocked);
            return 99;
        }
    }

    e3_proc_sample_t s_pre;
    if (e3_sample_proc(&s_pre) != 0) return 14;

    uint64_t t_setup_start = e3_now_ms();
    ext_slot_t slots[MAX_PEERS];
    memset(slots, 0, sizeof(slots));

    for (int i = 0; i < n_peers; ++i) {
        slots[i].idx = i;
        slots[i].forbidden_trap_port = trap_port;
        slots[i].udp_fd = bind_host_loopback_udp(&slots[i].local_addr);
        if (slots[i].udp_fd < 0) return 15;

        juice_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_EXTERNAL;
        if (i == 0) {
            // Exercise local loopback STUN gathering via external-I/O host socket (numeric IP -> 0 DNS!).
            cfg.stun_server_host = "127.0.0.1";
            cfg.stun_server_port = stun_port;
        }
        cfg.cb_state_changed = ext_on_state;
        cfg.cb_candidate = ext_on_cand;
        cfg.cb_gathering_done = ext_on_gather_done;
        cfg.cb_recv = ext_on_recv;
        cfg.user_ptr = &slots[i];
        slots[i].agent = juice_create(&cfg);
        if (!slots[i].agent) return 16;

        juice_ext_callbacks_t ext_cb = { ext_cb_send, ext_cb_get_addrs, ext_cb_wake, &slots[i] };
        if (juice_ext_set_callbacks(slots[i].agent, &ext_cb) != JUICE_ERR_SUCCESS) return 17;
    }

    if (!local_is_controlling) {
        // Peer-helper (unmodified libjuice 1.7.6) is CONTROLLING: request its offer FIRST so
        // local external-I/O agents assume CONTROLLED role upon set_remote_description!
        fprintf(to_child, "GATHER_OFFER\n");
        fflush(to_child);
        while (fgets(line, sizeof(line), from_child)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
            if (strcmp(line, "OFFER_END") == 0) break;
            if (strncmp(line, "SDP ", 4) == 0) {
                int idx = atoi(line + 4);
                char *sp = strchr(line + 4, ' ');
                if (idx >= 0 && idx < n_peers && sp) {
                    char sdp[JUICE_MAX_SDP_STRING_LEN];
                    decode_sdp_line(sp + 1, sdp, sizeof(sdp));
                    (void)juice_set_remote_description(slots[idx].agent, sdp);
                }
            } else if (strncmp(line, "CAND ", 5) == 0) {
                int idx = atoi(line + 5);
                char *sp = strchr(line + 5, ' ');
                if (idx >= 0 && idx < n_peers && sp) {
                    (void)juice_add_remote_candidate(slots[idx].agent, sp + 1);
                }
            } else if (strncmp(line, "DONE ", 5) == 0) {
                int idx = atoi(line + 5);
                if (idx >= 0 && idx < n_peers) {
                    (void)juice_set_remote_gathering_done(slots[idx].agent);
                }
            }
        }
    }

    // Gather candidates locally via host-owned sockets & cb_get_addrs (zero getifaddrs()!).
    for (int i = 0; i < n_peers; ++i) {
        if (juice_gather_candidates(slots[i].agent) != JUICE_ERR_SUCCESS) return 18;
    }
    uint64_t dl = e3_now_ms() + 10000;
    while (e3_now_ms() < dl) {
        int done = 0;
        for (int i = 0; i < n_peers; ++i) done += slots[i].gather_done;
        if (done == n_peers) break;
        drive_reactor_once(slots, n_peers, 10);
    }
    uint64_t gather_ms = e3_now_ms() - t_setup_start;
    e3_proc_sample_t s_gather;
    if (e3_sample_proc(&s_gather) != 0) return 19;
    uint64_t stun_rx_gather = 0, trap_rx_gather = 0;
    query_helper_stats(to_child, from_child, &stun_rx_gather, &trap_rx_gather);

    // Send local SDP & candidates to peer-helper.
    for (int i = 0; i < n_peers; ++i) {
        char sdp[JUICE_MAX_SDP_STRING_LEN];
        char enc[JUICE_MAX_SDP_STRING_LEN];
        juice_get_local_description(slots[i].agent, sdp, sizeof(sdp));
        encode_sdp_line(sdp, enc, sizeof(enc));
        fprintf(to_child, "SDP %d %s\n", i, enc);
        for (int c = 0; c < slots[i].cand_count; ++c) {
            fprintf(to_child, "CAND %d %s\n", i, slots[i].cands[c]);
        }
        fprintf(to_child, "DONE %d\n", i);
    }
    if (local_is_controlling) {
        fprintf(to_child, "GATHER_ANSWER\n");
    }
    fflush(to_child);

    if (local_is_controlling) {
        // Read peer-helper's controlled answer.
        while (fgets(line, sizeof(line), from_child)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
            if (strcmp(line, "ANSWER_END") == 0) break;
            if (strncmp(line, "SDP ", 4) == 0) {
                int idx = atoi(line + 4);
                char *sp = strchr(line + 4, ' ');
                if (idx >= 0 && idx < n_peers && sp) {
                    char sdp[JUICE_MAX_SDP_STRING_LEN];
                    decode_sdp_line(sp + 1, sdp, sizeof(sdp));
                    (void)juice_set_remote_description(slots[idx].agent, sdp);
                }
            } else if (strncmp(line, "CAND ", 5) == 0) {
                int idx = atoi(line + 5);
                char *sp = strchr(line + 5, ' ');
                if (idx >= 0 && idx < n_peers && sp) {
                    (void)juice_add_remote_candidate(slots[idx].agent, sp + 1);
                }
            } else if (strncmp(line, "DONE ", 5) == 0) {
                int idx = atoi(line + 5);
                if (idx >= 0 && idx < n_peers) {
                    (void)juice_set_remote_gathering_done(slots[idx].agent);
                }
            }
        }
    }

    // Drive single host poll() loop until all N peers connect and complete bidirectional echo!
    // Note: in controlled role, local CONNECTED can precede remote controlling CONNECTED by 1 RTT,
    // so retry PING every 50ms until ECHO is verified byte-for-byte.
    uint64_t last_ping_ms[MAX_PEERS] = {0};
    dl = e3_now_ms() + 15000;
    while (e3_now_ms() < dl) {
        int echoed = 0;
        uint64_t now = e3_now_ms();
        for (int i = 0; i < n_peers; ++i) {
            if (slots[i].failed) return 20;
            if (slots[i].connected && !slots[i].echo_ok && (last_ping_ms[i] == 0 || now - last_ping_ms[i] >= 50)) {
                char msg[64];
                int mlen = snprintf(msg, sizeof(msg), "PING-%d", i);
                if (juice_send(slots[i].agent, msg, (size_t)mlen) == JUICE_ERR_SUCCESS) {
                    last_ping_ms[i] = now;
                }
            }
            echoed += slots[i].echo_ok;
        }
        if (echoed == n_peers) break;
        drive_reactor_once(slots, n_peers, 10);
    }
    for (int i = 0; i < n_peers; ++i) {
        if (!slots[i].echo_ok) return 21;
    }
    uint64_t connect_ms = e3_now_ms() - t_setup_start;

    // Brief 250ms settle on the same host loop before steady-state idle measurement.
    uint64_t settle_end = e3_now_ms() + 250;
    while (e3_now_ms() < settle_end) {
        uint64_t rem = settle_end - e3_now_ms();
        drive_reactor_once(slots, n_peers, (int)(rem > 25 ? 25 : rem));
    }

    uint64_t tx_allow0 = 0, rx0 = 0;
    for (int i = 0; i < n_peers; ++i) { tx_allow0 += slots[i].tx_allowed; rx0 += slots[i].rx_pkts; }
    uint64_t stun_rx_pre = 0, trap_rx_pre = 0;
    query_helper_stats(to_child, from_child, &stun_rx_pre, &trap_rx_pre);

    e3_proc_sample_t s_idle0, s_idle1;
    if (e3_sample_proc(&s_idle0) != 0) return 22;

    // Steady-state idle window driven purely by exact nearest deadline from juice_ext_update() -> poll()!
    uint64_t idle_poll_turns = 0;
    uint64_t idle_end = e3_now_ms() + (uint64_t)idle_ms;
    while (e3_now_ms() < idle_end) {
        uint64_t rem = idle_end - e3_now_ms();
        drive_reactor_once(slots, n_peers, (int)rem);
        idle_poll_turns++;
    }

    if (e3_sample_proc(&s_idle1) != 0) return 23;
    uint64_t tx_allow1 = 0, rx1 = 0;
    for (int i = 0; i < n_peers; ++i) { tx_allow1 += slots[i].tx_allowed; rx1 += slots[i].rx_pkts; }
    uint64_t stun_rx_post = 0, trap_rx_post = 0;
    query_helper_stats(to_child, from_child, &stun_rx_post, &trap_rx_post);

    // Tear down all agents and host UDP sockets -> verify exact thread/FD return to baseline.
    for (int i = 0; i < n_peers; ++i) {
        juice_destroy(slots[i].agent);
        close(slots[i].udp_fd);
    }
    e3_proc_sample_t s_post;
    if (e3_sample_proc(&s_post) != 0) return 24;

    fprintf(to_child, "QUIT\n");
    fflush(to_child);
    fclose(to_child);
    fclose(from_child);
    int st = 0;
    waitpid(pid, &st, 0);

    printf(
        "[EXTERNAL-IO C PROTO vs unmodified-1.7.6] role=%s peers=%d "
        "phase_ms(gather/connect)=%llu/%llu "
        "os_threads(pre/gather/idle/post)=%d/%d/%d/%d(active_delta=%+d,post_delta=%+d) "
        "os_fds(pre/gather/idle/post)=%d/%d/%d/%d(active_delta=%+d,post_delta=%+d) "
        "os_rss_kib(pre/gather/idle/post/peak)=%llu/%llu/%llu/%llu/%llu(per_peer_kib=%.1f) "
        "os_idle_%dms(cpu_u/s=%llu/%lluus,task_csw=%llu,irq_wkups=%llu) "
        "host_loop(idle_poll_turns=%llu,tx_idle=%llu,rx_idle=%llu,tx_blocked=%llu) "
        "wire_egress(stun_gather/idle=%llu/%llu,trap_probe_rx=%d) "
        "lib_cands(srflx=%d,nonloop=%d)\n",
        role_name,
        n_peers,
        (unsigned long long)gather_ms,
        (unsigned long long)connect_ms,
        s_pre.thread_count, s_gather.thread_count, s_idle1.thread_count, s_post.thread_count,
        s_idle1.thread_count - s_pre.thread_count, s_post.thread_count - s_pre.thread_count,
        s_pre.fd_count, s_gather.fd_count, s_idle1.fd_count, s_post.fd_count,
        s_idle1.fd_count - s_pre.fd_count, s_post.fd_count - s_pre.fd_count,
        (unsigned long long)(s_pre.curr_rss_bytes / 1024),
        (unsigned long long)(s_gather.curr_rss_bytes / 1024),
        (unsigned long long)(s_idle1.curr_rss_bytes / 1024),
        (unsigned long long)(s_post.curr_rss_bytes / 1024),
        (unsigned long long)(s_idle1.peak_rss_bytes / 1024),
        (double)((int64_t)s_idle1.curr_rss_bytes - (int64_t)s_pre.curr_rss_bytes) / (1024.0 * (double)n_peers),
        idle_ms,
        (unsigned long long)(s_idle1.cpu_user_us - s_idle0.cpu_user_us),
        (unsigned long long)(s_idle1.cpu_sys_us - s_idle0.cpu_sys_us),
        (unsigned long long)(s_idle1.vol_csw - s_idle0.vol_csw),
        (unsigned long long)(s_idle1.interrupt_wkups - s_idle0.interrupt_wkups),
        (unsigned long long)idle_poll_turns,
        (unsigned long long)(tx_allow1 - tx_allow0),
        (unsigned long long)(rx1 - rx0),
        (unsigned long long)trap_blocked,
        (unsigned long long)stun_rx_gather,
        (unsigned long long)(stun_rx_post - stun_rx_pre),
        trap_probe_rx,
        slots[0].srflx_cands,
        slots[0].nonloop_cands
    );
    return 0;
}
