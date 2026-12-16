// RFC-0008 / 0.4.0 E3: Isolated Minimal External-I/O C Prototype Benchmark & Interop Verifier.
//
// Drives libjuice 1.7.6 patched with `minimal_ext_io.patch` + `conn_ext.c`
// (`JUICE_CONCURRENCY_MODE_EXTERNAL`) on a SINGLE host-owned poll() loop with:
//   - ZERO libjuice background threads (asserted: os_threads active_delta == 0, post_delta == 0)
//   - ZERO libjuice-owned sockets or pipes (asserted: os_fds active_delta == +N, post_delta == 0)
//   - 100% pre-egress packet policy enforcement in `cb_send` BEFORE sendto()
//   - 100% host-controlled local candidates in `cb_get_addrs` (asserted: nonloop == 0 across ALL peers)
//   - Verified on-the-wire RFC 8445 ICE role attributes (0x802A ICE-CONTROLLING vs 0x8029 ICE-CONTROLLED)
//   - Distinguished total idle UDP packets vs verified RFC 5389/7675 STUN consent-freshness packets
//   - Bounded failure checks on helper STATS, child exit status, all-peer completion, and negative controls
#define _POSIX_C_SOURCE 200809L

#include "juice/juice.h"
#include "metrics.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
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

typedef struct {
    bool is_stun;
    bool is_binding_req;
    bool is_binding_resp;
    bool has_controlling;
    bool has_controlled;
    bool has_use_candidate;
} stun_info_t;

static stun_info_t inspect_stun_packet(const uint8_t *buf, size_t len) {
    stun_info_t info;
    memset(&info, 0, sizeof(info));
    if (len < 20) return info;
    if ((buf[0] & 0xC0) != 0) return info;
    if (buf[4] != 0x21 || buf[5] != 0x12 || buf[6] != 0xA4 || buf[7] != 0x42) return info;
    uint16_t mtype = (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
    uint16_t mlen = (uint16_t)(((uint16_t)buf[2] << 8) | buf[3]);
    if ((size_t)20 + mlen > len) return info;

    info.is_stun = true;
    info.is_binding_req = (mtype == 0x0001);
    info.is_binding_resp = (mtype == 0x0101);

    size_t pos = 20;
    size_t end = (size_t)20 + mlen;
    while (pos + 4 <= end) {
        uint16_t atype = (uint16_t)(((uint16_t)buf[pos] << 8) | buf[pos + 1]);
        uint16_t alen = (uint16_t)(((uint16_t)buf[pos + 2] << 8) | buf[pos + 3]);
        pos += 4;
        if (pos + alen > end) break;
        if (atype == 0x802A) info.has_controlling = true;
        else if (atype == 0x8029) info.has_controlled = true;
        else if (atype == 0x0025) info.has_use_candidate = true;
        size_t padded = ((size_t)alen + 3) & ~(size_t)3;
        if (pos + padded > end) break;
        pos += padded;
    }
    return info;
}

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
    int neg_allow_trap;
    int in_idle_window;
    juice_agent_t *agent;
    int gather_done;
    int connected;
    int completed;
    int failed;
    int echo_ok;
    int srflx_cands;
    int nonloop_cands;
    // Wire-verified ICE role attributes observed on outbound STUN Binding Requests
    int saw_tx_controlling;
    int saw_tx_controlled;
    int saw_tx_use_candidate;
    // Total vs idle UDP & verified STUN consent-freshness packet counters
    uint64_t tx_allowed;
    uint64_t tx_blocked;
    uint64_t rx_pkts;
    uint64_t idle_tx_total;
    uint64_t idle_rx_total;
    uint64_t idle_consent_req_tx;
    uint64_t idle_consent_resp_tx;
    uint64_t idle_consent_req_rx;
    uint64_t idle_consent_resp_rx;
    uint64_t wake_calls;
    char cands[16][JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    int cand_count;
} ext_slot_t;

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
    if (!s->neg_allow_trap && s->forbidden_trap_port != 0 && ntohs(sin->sin_port) == s->forbidden_trap_port) {
        s->tx_blocked++;
        return 0; // Blocked cleanly before sendto()
    }

    stun_info_t st = inspect_stun_packet((const uint8_t *)data, size);
    if (st.is_binding_req) {
        if (st.has_controlling) s->saw_tx_controlling = 1;
        if (st.has_controlled) s->saw_tx_controlled = 1;
        if (st.has_use_candidate) s->saw_tx_use_candidate = 1;
    }

    ssize_t sent = sendto(s->udp_fd, data, size, 0, sa, (socklen_t)dst_sockaddr_len);
    if (sent < 0) return -errno;
    s->tx_allowed++;
    if (s->in_idle_window) {
        s->idle_tx_total++;
        if (st.is_binding_req) s->idle_consent_req_tx++;
        else if (st.is_binding_resp) s->idle_consent_resp_tx++;
    }
    return (int)sent;
}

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

static int drive_reactor_once(ext_slot_t *slots, int n_peers, int max_wait_ms) {
    int64_t min_delay = max_wait_ms;
    for (int i = 0; i < n_peers; ++i) {
        int64_t d = -1;
        if (juice_ext_update(slots[i].agent, &d) != JUICE_ERR_SUCCESS) return -1;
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
                if (slots[i].in_idle_window) {
                    slots[i].idle_rx_total++;
                    stun_info_t st = inspect_stun_packet(buf, (size_t)n);
                    if (st.is_binding_req) slots[i].idle_consent_req_rx++;
                    else if (st.is_binding_resp) slots[i].idle_consent_resp_rx++;
                }
                if (juice_ext_recv(slots[i].agent, (const char *)buf, (size_t)n, &src, (size_t)slen) != JUICE_ERR_SUCCESS) {
                    return -1;
                }
            }
        }
        int64_t d = -1;
        if (juice_ext_update(slots[i].agent, &d) != JUICE_ERR_SUCCESS) return -1;
    }
    return 0;
}

static bool query_helper_stats(FILE *to_child, FILE *from_child, uint64_t *stun_rx, uint64_t *trap_rx) {
    if (fprintf(to_child, "STATS\n") < 0 || fflush(to_child) != 0) return false;
    struct pollfd pfd;
    pfd.fd = fileno(from_child);
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, 5000);
    if (pr <= 0) return false;
    char line[256];
    if (!fgets(line, sizeof(line), from_child)) return false;
    unsigned long long s = 0, t = 0;
    if (sscanf(line, "STATS %llu %llu", &s, &t) != 2) return false;
    *stun_rx = (uint64_t)s;
    *trap_rx = (uint64_t)t;
    return true;
}

static void cleanup_child(pid_t pid, FILE *to_child, FILE *from_child) {
    if (to_child) {
        (void)fprintf(to_child, "QUIT\n");
        (void)fflush(to_child);
        fclose(to_child);
    }
    if (from_child) fclose(from_child);
    if (pid <= 0) return;
    int st = 0;
    uint64_t dl = e3_now_ms() + 1500;
    while (e3_now_ms() < dl) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid || r < 0) return;
        struct timespec ts = {0, 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    (void)kill(pid, SIGTERM);
    dl = e3_now_ms() + 500;
    while (e3_now_ms() < dl) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid || r < 0) return;
        struct timespec ts = {0, 5 * 1000 * 1000};
        nanosleep(&ts, NULL);
    }
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, &st, 0);
}

static int audit_ext_egress_trap(uint16_t trap_port, int neg_allow_trap, FILE *to_child, FILE *from_child, uint64_t *out_blocked) {
    uint64_t stun0 = 0, trap0 = 0, stun1 = 0, trap1 = 0;
    if (!query_helper_stats(to_child, from_child, &stun0, &trap0)) return -1;
    (void)stun0;

    ext_slot_t s;
    memset(&s, 0, sizeof(s));
    s.udp_fd = bind_host_loopback_udp(&s.local_addr);
    if (s.udp_fd < 0) return -1;
    s.forbidden_trap_port = trap_port;
    s.neg_allow_trap = neg_allow_trap;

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
        if (drive_reactor_once(&s, 1, (int)(rem > 20 ? 20 : rem)) != 0) break;
    }

    *out_blocked = s.tx_blocked;
    juice_destroy(s.agent);
    close(s.udp_fd);

    if (!query_helper_stats(to_child, from_child, &stun1, &trap1)) return -1;
    (void)stun1;
    return (int)(trap1 - trap0);
}

int main(int argc, char **argv) {
    const char *peer_helper_bin = NULL;
    const char *role_name = "controlling";
    int n_peers = 1;
    int idle_ms = 6500;
    int audit_trap = 0;
    int neg_child_fail = 0;
    int neg_allow_trap = 0;
    int neg_expect_wrong_role = 0;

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
        } else if (strcmp(argv[i], "--neg-child-fail") == 0) {
            neg_child_fail = 1;
        } else if (strcmp(argv[i], "--neg-allow-trap") == 0) {
            neg_allow_trap = 1;
        } else if (strcmp(argv[i], "--neg-expect-wrong-role") == 0) {
            neg_expect_wrong_role = 1;
        }
    }
    if (!peer_helper_bin || n_peers < 1 || n_peers > MAX_PEERS) {
        fprintf(stderr, "Usage: %s --peer-helper-bin <unmodified_baseline_bench> [--peers N] [--role controlling|controlled] [--idle-ms MS] [--audit-trap]\n", argv[0]);
        return 1;
    }

    int local_is_controlling = (strcmp(role_name, "controlling") == 0) ? 1 : 0;
    signal(SIGPIPE, SIG_IGN);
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
        if (neg_child_fail) {
            execl(peer_helper_bin, peer_helper_bin, "--peer-helper", "--peers", n_str,
                  "--peer-controlling", local_is_controlling ? "0" : "1", "--fail-early", (char *)NULL);
        } else {
            execl(peer_helper_bin, peer_helper_bin, "--peer-helper", "--peers", n_str,
                  "--peer-controlling", local_is_controlling ? "0" : "1", (char *)NULL);
        }
        _exit(127);
    }
    close(p2c[0]);
    close(c2p[1]);
    FILE *to_child = fdopen(p2c[1], "w");
    FILE *from_child = fdopen(c2p[0], "r");
    if (!to_child || !from_child) return 12;
    setvbuf(from_child, NULL, _IONBF, 0);

    uint16_t stun_port = 0, trap_port = 0;
    char line[MAX_LINE];
    if (!fgets(line, sizeof(line), from_child) ||
        sscanf(line, "PORTS %hu %hu", &stun_port, &trap_port) != 2) {
        fprintf(stderr, "FAIL: peer-helper did not emit PORTS\n");
        return 13;
    }

    int trap_probe_rx = -1;
    uint64_t trap_blocked = 0;
    if (audit_trap) {
        trap_probe_rx = audit_ext_egress_trap(trap_port, neg_allow_trap, to_child, from_child, &trap_blocked);
        if (trap_probe_rx != 0 || trap_blocked == 0) {
            fprintf(stderr, "FAIL: external-I/O trap policy failed (trap_rx=%d, blocked=%llu)\n",
                    trap_probe_rx, (unsigned long long)trap_blocked);
            cleanup_child(pid, to_child, from_child);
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
        slots[i].neg_allow_trap = neg_allow_trap;
        slots[i].udp_fd = bind_host_loopback_udp(&slots[i].local_addr);
        if (slots[i].udp_fd < 0) return 15;

        juice_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_EXTERNAL;
        if (i == 0) {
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
        fprintf(to_child, "GATHER_OFFER\n");
        fflush(to_child);
        int saw_offer_end = 0;
        while (fgets(line, sizeof(line), from_child)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
            if (strcmp(line, "OFFER_END") == 0) { saw_offer_end = 1; break; }
            if (strncmp(line, "SDP ", 4) == 0) {
                int idx = atoi(line + 4);
                char *sp = strchr(line + 4, ' ');
                if (idx >= 0 && idx < n_peers && sp) {
                    char sdp[JUICE_MAX_SDP_STRING_LEN];
                    decode_sdp_line(sp + 1, sdp, sizeof(sdp));
                    (void)juice_set_remote_description(slots[idx].agent, sdp);
                    if (idx == 0) {
                        char trap_cand[256];
                        snprintf(trap_cand, sizeof(trap_cand),
                                 "a=candidate:99 1 UDP 2130706431 127.0.0.1 %u typ host", trap_port);
                        (void)juice_add_remote_candidate(slots[0].agent, trap_cand);
                    }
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
        if (!saw_offer_end) {
            fprintf(stderr, "FAIL: peer-helper closed before OFFER_END\n");
            cleanup_child(pid, to_child, from_child);
            return 91;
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
        if (drive_reactor_once(slots, n_peers, 10) != 0) return 19;
    }
    int total_nonloop = 0;
    for (int i = 0; i < n_peers; ++i) {
        if (!slots[i].gather_done) {
            fprintf(stderr, "FAIL: peer %d gather timeout\n", i);
            return 19;
        }
        total_nonloop += slots[i].nonloop_cands;
    }
    if (total_nonloop != 0 || slots[0].srflx_cands < 1) {
        fprintf(stderr, "FAIL: candidate invariant total_nonloop=%d srflx=%d\n", total_nonloop, slots[0].srflx_cands);
        cleanup_child(pid, to_child, from_child);
        return 92;
    }
    uint64_t gather_ms = e3_now_ms() - t_setup_start;
    e3_proc_sample_t s_gather;
    if (e3_sample_proc(&s_gather) != 0) { cleanup_child(pid, to_child, from_child); return 19; }
    uint64_t stun_rx_gather = 0, trap_rx_gather = 0;
    if (!query_helper_stats(to_child, from_child, &stun_rx_gather, &trap_rx_gather) || stun_rx_gather < 1) {
        fprintf(stderr, "FAIL: helper STATS missing or stun_rx_gather=%llu\n", (unsigned long long)stun_rx_gather);
        cleanup_child(pid, to_child, from_child);
        return 93;
    }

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
        int saw_answer_end = 0;
        while (fgets(line, sizeof(line), from_child)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
            if (strcmp(line, "ANSWER_END") == 0) { saw_answer_end = 1; break; }
            if (strncmp(line, "SDP ", 4) == 0) {
                int idx = atoi(line + 4);
                char *sp = strchr(line + 4, ' ');
                if (idx >= 0 && idx < n_peers && sp) {
                    char sdp[JUICE_MAX_SDP_STRING_LEN];
                    decode_sdp_line(sp + 1, sdp, sizeof(sdp));
                    (void)juice_set_remote_description(slots[idx].agent, sdp);
                    if (idx == 0) {
                        char trap_cand[256];
                        snprintf(trap_cand, sizeof(trap_cand),
                                 "a=candidate:99 1 UDP 2130706431 127.0.0.1 %u typ host", trap_port);
                        (void)juice_add_remote_candidate(slots[0].agent, trap_cand);
                    }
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
        if (!saw_answer_end) {
            fprintf(stderr, "FAIL: peer-helper closed before ANSWER_END\n");
            cleanup_child(pid, to_child, from_child);
            return 94;
        }
    }

    // Drive single host poll() loop until ALL N peers connect and pass byte-for-byte echo!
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
        if (drive_reactor_once(slots, n_peers, 10) != 0) return 20;
    }
    for (int i = 0; i < n_peers; ++i) {
        if (!slots[i].connected || !slots[i].echo_ok) {
            fprintf(stderr, "FAIL: peer %d did not complete echo\n", i);
            cleanup_child(pid, to_child, from_child);
            return 21;
        }
    }
    uint64_t connect_ms = e3_now_ms() - t_setup_start;

    // Verify ACTUAL wire-level ICE role attributes across ALL peers!
    int expect_controlling = neg_expect_wrong_role ? !local_is_controlling : local_is_controlling;
    int verified_role_peers = 0;
    for (int i = 0; i < n_peers; ++i) {
        if (expect_controlling) {
            if (!slots[i].saw_tx_controlling || !slots[i].saw_tx_use_candidate || slots[i].saw_tx_controlled) {
                fprintf(stderr, "FAIL: wire role mismatch on peer %d (expected controlling: ctrl=%d use=%d ctrld=%d)\n",
                        i, slots[i].saw_tx_controlling, slots[i].saw_tx_use_candidate, slots[i].saw_tx_controlled);
                cleanup_child(pid, to_child, from_child);
                return 98;
            }
        } else {
            if (!slots[i].saw_tx_controlled || slots[i].saw_tx_controlling) {
                fprintf(stderr, "FAIL: wire role mismatch on peer %d (expected controlled: ctrl=%d ctrld=%d)\n",
                        i, slots[i].saw_tx_controlling, slots[i].saw_tx_controlled);
                cleanup_child(pid, to_child, from_child);
                return 98;
            }
        }
        verified_role_peers++;
    }

    // Brief 250ms settle on the same host loop before steady-state idle measurement.
    uint64_t settle_end = e3_now_ms() + 250;
    while (e3_now_ms() < settle_end) {
        uint64_t rem = settle_end - e3_now_ms();
        if (drive_reactor_once(slots, n_peers, (int)(rem > 25 ? 25 : rem)) != 0) return 22;
    }

    uint64_t stun_rx_pre = 0, trap_rx_pre = 0;
    if (!query_helper_stats(to_child, from_child, &stun_rx_pre, &trap_rx_pre)) {
        fprintf(stderr, "FAIL: helper STATS missing before idle window\n");
        return 95;
    }

    for (int i = 0; i < n_peers; ++i) slots[i].in_idle_window = 1;
    e3_proc_sample_t s_idle0, s_idle1;
    if (e3_sample_proc(&s_idle0) != 0) return 22;

    uint64_t idle_poll_turns = 0;
    uint64_t idle_end = e3_now_ms() + (uint64_t)idle_ms;
    while (e3_now_ms() < idle_end) {
        uint64_t rem = idle_end - e3_now_ms();
        if (drive_reactor_once(slots, n_peers, (int)rem) != 0) return 23;
        idle_poll_turns++;
    }

    if (e3_sample_proc(&s_idle1) != 0) return 23;
    for (int i = 0; i < n_peers; ++i) slots[i].in_idle_window = 0;

    uint64_t stun_rx_post = 0, trap_rx_post = 0;
    if (!query_helper_stats(to_child, from_child, &stun_rx_post, &trap_rx_post)) {
        fprintf(stderr, "FAIL: helper STATS missing after idle window\n");
        cleanup_child(pid, to_child, from_child);
        return 96;
    }
    // Verify ZERO packets hit the forbidden trap socket across the entire run!
    uint64_t run_tx_blocked = 0;
    for (int i = 0; i < n_peers; ++i) run_tx_blocked += slots[i].tx_blocked;
    if (trap_rx_pre != 0 || trap_rx_post != 0) {
        fprintf(stderr, "FAIL: forbidden trap policy failed during run (pre=%llu post=%llu blocked=%llu)\n",
                (unsigned long long)trap_rx_pre, (unsigned long long)trap_rx_post, (unsigned long long)run_tx_blocked);
        cleanup_child(pid, to_child, from_child);
        return 99;
    }

    // Aggregate total idle UDP vs verified RFC 5389/7675 STUN consent-freshness packets across ALL peers!
    uint64_t idle_tx_tot = 0, idle_rx_tot = 0;
    uint64_t c_req_tx = 0, c_resp_tx = 0, c_req_rx = 0, c_resp_rx = 0;
    int peers_with_consent = 0;
    for (int i = 0; i < n_peers; ++i) {
        idle_tx_tot += slots[i].idle_tx_total;
        idle_rx_tot += slots[i].idle_rx_total;
        c_req_tx += slots[i].idle_consent_req_tx;
        c_resp_tx += slots[i].idle_consent_resp_tx;
        c_req_rx += slots[i].idle_consent_req_rx;
        c_resp_rx += slots[i].idle_consent_resp_rx;
        if (slots[i].idle_consent_req_tx >= 1 && slots[i].idle_consent_resp_rx >= 1) {
            peers_with_consent++;
        }
    }
    if (idle_ms >= 6500 && peers_with_consent != n_peers) {
        fprintf(stderr, "FAIL: only %d/%d peers observed STUN consent freshness in %dms idle\n",
                peers_with_consent, n_peers, idle_ms);
        cleanup_child(pid, to_child, from_child);
        return 97;
    }

    // Assert zero background threads and exact host-owned FD count during active steady state!
    if (s_idle1.thread_count != s_pre.thread_count) {
        fprintf(stderr, "FAIL: external-I/O spawned unexpected threads (%d -> %d)\n",
                s_pre.thread_count, s_idle1.thread_count);
        cleanup_child(pid, to_child, from_child);
        return 90;
    }
    if (s_idle1.fd_count != s_pre.fd_count + n_peers) {
        fprintf(stderr, "FAIL: unexpected active FD delta (%d -> %d, expected +%d)\n",
                s_pre.fd_count, s_idle1.fd_count, n_peers);
        cleanup_child(pid, to_child, from_child);
        return 90;
    }

    // Tear down all agents and host UDP sockets -> assert exact thread/FD return to baseline!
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
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: peer-helper exited abnormally (status=%d)\n", st);
        return 89;
    }
    if (s_post.thread_count != s_pre.thread_count || s_post.fd_count != s_pre.fd_count) {
        fprintf(stderr, "FAIL: teardown leak threads=%d->%d fds=%d->%d\n",
                s_pre.thread_count, s_post.thread_count, s_pre.fd_count, s_post.fd_count);
        return 88;
    }

    printf(
        "[EXTERNAL-IO C PROTO vs unmodified-1.7.6] role=%s(wire_verified=%d/%d) peers=%d "
        "phase_ms(gather/connect)=%llu/%llu "
        "os_threads(pre/gather/idle/post)=%d/%d/%d/%d(active_delta=%+d,post_delta=%+d) "
        "os_fds(pre/gather/idle/post)=%d/%d/%d/%d(active_delta=%+d,post_delta=%+d) "
        "os_rss_kib(pre/gather/idle/post/peak)=%llu/%llu/%llu/%llu/%llu(per_peer_kib=%.1f) "
        "os_idle_%dms(cpu_u/s=%llu/%lluus,task_csw=%llu,irq_wkups=%llu) "
        "host_idle(poll_turns=%llu,udp_tx/rx=%llu/%llu,stun_consent_req_tx/resp_rx=%llu/%llu,req_rx/resp_tx=%llu/%llu,consent_peers=%d/%d) "
        "policy(tx_blocked=%llu,trap_probe_rx=%d,trap_run_rx=%llu,nonloop_all=%d) "
        "wire_stun(gather/idle=%llu/%llu,srflx=%d)\n",
        role_name, verified_role_peers, n_peers,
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
        (unsigned long long)idle_tx_tot,
        (unsigned long long)idle_rx_tot,
        (unsigned long long)c_req_tx,
        (unsigned long long)c_resp_rx,
        (unsigned long long)c_req_rx,
        (unsigned long long)c_resp_tx,
        peers_with_consent, n_peers,
        (unsigned long long)(trap_blocked + run_tx_blocked),
        trap_probe_rx,
        (unsigned long long)trap_rx_post,
        total_nonloop,
        (unsigned long long)stun_rx_gather,
        (unsigned long long)(stun_rx_post - stun_rx_pre),
        slots[0].srflx_cands
    );
    return 0;
}
