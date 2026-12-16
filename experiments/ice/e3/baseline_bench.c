// RFC-0008 / 0.4.0 E3: Unmodified libjuice 1.7.6 Baseline Measurement & Peer Helper.
//
// Measures unmodified libjuice 1.7.6 at 1, 8, and 32 peers in a clean process
// (remote peers, loopback STUN responder, and forbidden-egress UDP trap run in
// a separate child process so every thread, FD, RSS byte, CPU microsecond, and
// idle wakeup measured in the parent belongs strictly to the N local agents).
//
// Also serves as `--peer-helper` for `ext_bench` to prove genuine cross-process
// interoperability against unmodified libjuice 1.7.6 in both ICE roles.
#define _POSIX_C_SOURCE 200809L

#include "juice/juice.h"
#include "metrics.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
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

static void msleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

// --- Tiny RFC-5389 Loopback STUN Binding Responder & Egress Trap (runs ONLY in peer-helper child) ---

typedef struct {
    int stun_fd;
    int trap_fd;
    uint16_t stun_port;
    uint16_t trap_port;
    volatile int stop;
    volatile uint64_t stun_rx;
    volatile uint64_t trap_rx;
    pthread_t thr;
} helper_obs_t;

static int bind_loopback_udp(uint16_t *out_port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return -1;
    }
    *out_port = ntohs(addr.sin_port);
    return fd;
}

static void *helper_obs_thread(void *arg) {
    helper_obs_t *obs = (helper_obs_t *)arg;
    struct pollfd pfds[2];
    pfds[0].fd = obs->stun_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = obs->trap_fd;
    pfds[1].events = POLLIN;

    uint8_t buf[2048];
    while (!obs->stop) {
        int rc = poll(pfds, 2, 20);
        if (rc <= 0) continue;

        if (pfds[0].revents & POLLIN) {
            struct sockaddr_in src;
            socklen_t slen = sizeof(src);
            ssize_t n = recvfrom(obs->stun_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
            if (n >= 20 && buf[0] == 0x00 && buf[1] == 0x01 &&
                buf[4] == 0x21 && buf[5] == 0x12 && buf[6] == 0xA4 && buf[7] == 0x42) {
                __sync_fetch_and_add(&obs->stun_rx, 1);
                // Minimal RFC-5389 Binding Success Response with XOR-MAPPED-ADDRESS (IPv4)
                uint8_t resp[32];
                memset(resp, 0, sizeof(resp));
                resp[0] = 0x01; resp[1] = 0x01; // Binding Success Response
                resp[2] = 0x00; resp[3] = 0x0C; // length = 12 bytes
                memcpy(resp + 4, buf + 4, 16);  // magic cookie + tx id
                resp[20] = 0x00; resp[21] = 0x20; // XOR-MAPPED-ADDRESS
                resp[22] = 0x00; resp[23] = 0x08; // attr length = 8
                resp[24] = 0x00; resp[25] = 0x01; // IPv4
                uint16_t xport = ntohs(src.sin_port) ^ 0x2112;
                resp[26] = (uint8_t)(xport >> 8);
                resp[27] = (uint8_t)(xport & 0xFF);
                uint32_t xip = ntohl(src.sin_addr.s_addr) ^ 0x2112A442U;
                resp[28] = (uint8_t)((xip >> 24) & 0xFF);
                resp[29] = (uint8_t)((xip >> 16) & 0xFF);
                resp[30] = (uint8_t)((xip >> 8) & 0xFF);
                resp[31] = (uint8_t)(xip & 0xFF);
                (void)sendto(obs->stun_fd, resp, sizeof(resp), 0, (struct sockaddr *)&src, slen);
            }
        }
        if (pfds[1].revents & POLLIN) {
            struct sockaddr_in src;
            socklen_t slen = sizeof(src);
            ssize_t n = recvfrom(obs->trap_fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
            if (n > 0) {
                __sync_fetch_and_add(&obs->trap_rx, 1);
            }
        }
    }
    return NULL;
}

// --- Signaling framing helpers (replace newlines in SDP with '|' for single-line transport) ---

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

// --- Peer-helper child process (always runs UNMODIFIED libjuice 1.7.6) ---

typedef struct {
    int idx;
    juice_agent_t *agent;
    volatile int gather_done;
    volatile int connected;
    volatile int failed;
    char cands[8][JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    int cand_count;
    pthread_mutex_t mu;
} peer_slot_t;

static void helper_on_state(juice_agent_t *agent, juice_state_t state, void *ptr) {
    (void)agent;
    peer_slot_t *s = (peer_slot_t *)ptr;
    if (state == JUICE_STATE_CONNECTED || state == JUICE_STATE_COMPLETED)
        __sync_lock_test_and_set(&s->connected, 1);
    else if (state == JUICE_STATE_FAILED)
        __sync_lock_test_and_set(&s->failed, 1);
}

static void helper_on_cand(juice_agent_t *agent, const char *sdp, void *ptr) {
    (void)agent;
    peer_slot_t *s = (peer_slot_t *)ptr;
    pthread_mutex_lock(&s->mu);
    if (s->cand_count < 8) {
        snprintf(s->cands[s->cand_count], sizeof(s->cands[0]), "%s", sdp);
        s->cand_count++;
    }
    pthread_mutex_unlock(&s->mu);
}

static void helper_on_gather_done(juice_agent_t *agent, void *ptr) {
    (void)agent;
    peer_slot_t *s = (peer_slot_t *)ptr;
    __sync_lock_test_and_set(&s->gather_done, 1);
}

static void helper_on_recv(juice_agent_t *agent, const char *data, size_t size, void *ptr) {
    (void)ptr;
    char reply[512];
    if (size > 400) size = 400;
    memcpy(reply, "ECHO:", 5);
    memcpy(reply + 5, data, size);
    (void)juice_send(agent, reply, size + 5);
}

static int run_peer_helper(int n_peers, int peer_is_controlling, int fail_early) {
    signal(SIGPIPE, SIG_IGN);
    juice_set_log_level(JUICE_LOG_LEVEL_NONE);

    helper_obs_t obs;
    memset(&obs, 0, sizeof(obs));
    obs.stun_fd = bind_loopback_udp(&obs.stun_port);
    obs.trap_fd = bind_loopback_udp(&obs.trap_port);
    if (obs.stun_fd < 0 || obs.trap_fd < 0) return 2;
    if (pthread_create(&obs.thr, NULL, helper_obs_thread, &obs) != 0) return 3;

    if (fail_early) {
        // Negative-control helper mode: announce PORTS then immediately fail with non-zero exit
        // so parent MUST detect missing STATS and/or child failure (never silent 0!).
        printf("PORTS %u %u\n", obs.stun_port, obs.trap_port);
        fflush(stdout);
        obs.stop = 1;
        pthread_join(obs.thr, NULL);
        close(obs.stun_fd);
        close(obs.trap_fd);
        return 42;
    }

    peer_slot_t slots[MAX_PEERS];
    memset(slots, 0, sizeof(slots));

    for (int i = 0; i < n_peers; ++i) {
        slots[i].idx = i;
        pthread_mutex_init(&slots[i].mu, NULL);
        juice_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_POLL;
        cfg.bind_address = "127.0.0.1";
        cfg.cb_state_changed = helper_on_state;
        cfg.cb_candidate = helper_on_cand;
        cfg.cb_gathering_done = helper_on_gather_done;
        cfg.cb_recv = helper_on_recv;
        cfg.user_ptr = &slots[i];
        slots[i].agent = juice_create(&cfg);
        if (!slots[i].agent) return 4;
    }

    // Announce loopback STUN + trap ports to parent.
    printf("PORTS %u %u\n", obs.stun_port, obs.trap_port);
    fflush(stdout);

    char line[MAX_LINE];
    while (fgets(line, sizeof(line), stdin)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';

        if (strcmp(line, "GATHER_OFFER") == 0) {
            // Peer is CONTROLLING: gather first and emit offer!
            (void)peer_is_controlling;
            for (int i = 0; i < n_peers; ++i) {
                if (juice_gather_candidates(slots[i].agent) != JUICE_ERR_SUCCESS) return 5;
            }
            uint64_t dl = e3_now_ms() + 10000;
            while (e3_now_ms() < dl) {
                int done = 0;
                for (int i = 0; i < n_peers; ++i) done += slots[i].gather_done;
                if (done == n_peers) break;
                msleep_ms(2);
            }
            for (int i = 0; i < n_peers; ++i) {
                char sdp[JUICE_MAX_SDP_STRING_LEN];
                char enc[JUICE_MAX_SDP_STRING_LEN];
                juice_get_local_description(slots[i].agent, sdp, sizeof(sdp));
                encode_sdp_line(sdp, enc, sizeof(enc));
                printf("SDP %d %s\n", i, enc);
                pthread_mutex_lock(&slots[i].mu);
                for (int c = 0; c < slots[i].cand_count; ++c) {
                    printf("CAND %d %s\n", i, slots[i].cands[c]);
                }
                pthread_mutex_unlock(&slots[i].mu);
                printf("DONE %d\n", i);
            }
            printf("OFFER_END\n");
            fflush(stdout);
        } else if (strncmp(line, "SDP ", 4) == 0) {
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
        } else if (strcmp(line, "GATHER_ANSWER") == 0) {
            // Peer is CONTROLLED: set_remote_description happened first, now gather & reply!
            for (int i = 0; i < n_peers; ++i) {
                if (juice_gather_candidates(slots[i].agent) != JUICE_ERR_SUCCESS) return 6;
            }
            uint64_t dl = e3_now_ms() + 10000;
            while (e3_now_ms() < dl) {
                int done = 0;
                for (int i = 0; i < n_peers; ++i) done += slots[i].gather_done;
                if (done == n_peers) break;
                msleep_ms(2);
            }
            for (int i = 0; i < n_peers; ++i) {
                char sdp[JUICE_MAX_SDP_STRING_LEN];
                char enc[JUICE_MAX_SDP_STRING_LEN];
                juice_get_local_description(slots[i].agent, sdp, sizeof(sdp));
                encode_sdp_line(sdp, enc, sizeof(enc));
                printf("SDP %d %s\n", i, enc);
                pthread_mutex_lock(&slots[i].mu);
                for (int c = 0; c < slots[i].cand_count; ++c) {
                    printf("CAND %d %s\n", i, slots[i].cands[c]);
                }
                pthread_mutex_unlock(&slots[i].mu);
                printf("DONE %d\n", i);
            }
            printf("ANSWER_END\n");
            fflush(stdout);
        } else if (strcmp(line, "STATS") == 0) {
            printf("STATS %llu %llu\n",
                   (unsigned long long)__sync_fetch_and_add(&obs.stun_rx, 0),
                   (unsigned long long)__sync_fetch_and_add(&obs.trap_rx, 0));
            fflush(stdout);
        } else if (strcmp(line, "QUIT") == 0) {
            break;
        }
    }

    for (int i = 0; i < n_peers; ++i) {
        if (slots[i].agent) juice_destroy(slots[i].agent);
        pthread_mutex_destroy(&slots[i].mu);
    }
    obs.stop = 1;
    pthread_join(obs.thr, NULL);
    close(obs.stun_fd);
    close(obs.trap_fd);
    return 0;
}

// --- Measured Local Parent Process (UNMODIFIED libjuice 1.7.6) ---

typedef struct {
    int idx;
    juice_agent_t *agent;
    volatile int gather_done;
    volatile int connected;
    volatile int completed;
    volatile int failed;
    volatile int echo_ok;
    int non_loopback_cands;
    int srflx_cands;
    char cands[16][JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
    int cand_count;
    pthread_mutex_t mu;
} local_slot_t;

static void local_on_state(juice_agent_t *agent, juice_state_t state, void *ptr) {
    (void)agent;
    local_slot_t *s = (local_slot_t *)ptr;
    if (state == JUICE_STATE_CONNECTED)
        __sync_lock_test_and_set(&s->connected, 1);
    else if (state == JUICE_STATE_COMPLETED) {
        __sync_lock_test_and_set(&s->connected, 1);
        __sync_lock_test_and_set(&s->completed, 1);
    } else if (state == JUICE_STATE_FAILED)
        __sync_lock_test_and_set(&s->failed, 1);
}

static void local_on_cand(juice_agent_t *agent, const char *sdp, void *ptr) {
    (void)agent;
    local_slot_t *s = (local_slot_t *)ptr;
    pthread_mutex_lock(&s->mu);
    if (strstr(sdp, "typ srflx")) s->srflx_cands++;
    if (strstr(sdp, "typ host") && !strstr(sdp, " 127.0.0.1 ") && !strstr(sdp, " ::1 ")) {
        s->non_loopback_cands++;
    }
    if (s->cand_count < 16) {
        snprintf(s->cands[s->cand_count], sizeof(s->cands[0]), "%s", sdp);
        s->cand_count++;
    }
    pthread_mutex_unlock(&s->mu);
}

static void local_on_gather_done(juice_agent_t *agent, void *ptr) {
    (void)agent;
    local_slot_t *s = (local_slot_t *)ptr;
    __sync_lock_test_and_set(&s->gather_done, 1);
}

static void local_on_recv(juice_agent_t *agent, const char *data, size_t size, void *ptr) {
    (void)agent;
    local_slot_t *s = (local_slot_t *)ptr;
    char expected[64];
    int elen = snprintf(expected, sizeof(expected), "ECHO:PING-%d", s->idx);
    if ((int)size == elen && memcmp(data, expected, (size_t)elen) == 0) {
        __sync_lock_test_and_set(&s->echo_ok, 1);
    }
}

static int audit_null_bind_disclosure(void) {
    local_slot_t s;
    memset(&s, 0, sizeof(s));
    pthread_mutex_init(&s.mu, NULL);
    juice_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_POLL;
    cfg.bind_address = NULL; // default wildcard -> invokes getifaddrs()
    cfg.cb_candidate = local_on_cand;
    cfg.cb_gathering_done = local_on_gather_done;
    cfg.user_ptr = &s;
    s.agent = juice_create(&cfg);
    if (!s.agent) return -1;
    (void)juice_gather_candidates(s.agent);
    uint64_t dl = e3_now_ms() + 3000;
    while (!s.gather_done && e3_now_ms() < dl) msleep_ms(2);
    int leaked = s.non_loopback_cands;
    juice_destroy(s.agent);
    pthread_mutex_destroy(&s.mu);
    return leaked;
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
        msleep_ms(5);
    }
    (void)kill(pid, SIGTERM);
    dl = e3_now_ms() + 500;
    while (e3_now_ms() < dl) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid || r < 0) return;
        msleep_ms(5);
    }
    (void)kill(pid, SIGKILL);
    (void)waitpid(pid, &st, 0);
}

static int audit_egress_trap(uint16_t trap_port, FILE *to_child, FILE *from_child) {
    uint64_t stun0 = 0, trap0 = 0, stun1 = 0, trap1 = 0;
    if (!query_helper_stats(to_child, from_child, &stun0, &trap0)) return -1;
    (void)stun0;

    local_slot_t s;
    memset(&s, 0, sizeof(s));
    pthread_mutex_init(&s.mu, NULL);
    juice_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.concurrency_mode = JUICE_CONCURRENCY_MODE_POLL;
    cfg.bind_address = "127.0.0.1";
    cfg.cb_candidate = local_on_cand;
    cfg.cb_gathering_done = local_on_gather_done;
    cfg.user_ptr = &s;
    s.agent = juice_create(&cfg);
    if (!s.agent) return -1;
    if (juice_gather_candidates(s.agent) != JUICE_ERR_SUCCESS) {
        juice_destroy(s.agent);
        pthread_mutex_destroy(&s.mu);
        return -1;
    }
    uint64_t dl = e3_now_ms() + 2000;
    while (!s.gather_done && e3_now_ms() < dl) msleep_ms(2);
    if (!s.gather_done) {
        juice_destroy(s.agent);
        pthread_mutex_destroy(&s.mu);
        return -1;
    }
    const char *remote_sdp =
        "a=ice-ufrag:trpu\r\n"
        "a=ice-pwd:trappassword0123456789ab\r\n";
    (void)juice_set_remote_description(s.agent, remote_sdp);
    char trap_cand[256];
    snprintf(trap_cand, sizeof(trap_cand),
             "a=candidate:99 1 UDP 2130706431 127.0.0.1 %u typ host", trap_port);
    (void)juice_add_remote_candidate(s.agent, trap_cand);
    (void)juice_set_remote_gathering_done(s.agent);
    msleep_ms(120);
    juice_destroy(s.agent);
    pthread_mutex_destroy(&s.mu);

    if (!query_helper_stats(to_child, from_child, &stun1, &trap1)) return -1;
    (void)stun1;
    return (int)(trap1 - trap0);
}

int main(int argc, char **argv) {
    int peer_helper = 0;
    int fail_early = 0;
    int neg_child_fail = 0;
    int n_peers = 1;
    int idle_ms = 6500;
    int peer_is_controlling = 0;
    int audit_null = 0;
    juice_concurrency_mode_t mode = JUICE_CONCURRENCY_MODE_POLL;
    const char *mode_name = "poll";

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--peer-helper") == 0) {
            peer_helper = 1;
        } else if (strcmp(argv[i], "--fail-early") == 0) {
            fail_early = 1;
        } else if (strcmp(argv[i], "--neg-child-fail") == 0) {
            neg_child_fail = 1;
        } else if (strcmp(argv[i], "--peers") == 0 && i + 1 < argc) {
            n_peers = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--idle-ms") == 0 && i + 1 < argc) {
            idle_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--peer-controlling") == 0 && i + 1 < argc) {
            peer_is_controlling = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            mode_name = argv[++i];
            if (strcmp(mode_name, "thread") == 0) mode = JUICE_CONCURRENCY_MODE_THREAD;
            else mode = JUICE_CONCURRENCY_MODE_POLL;
        } else if (strcmp(argv[i], "--audit-null-bind") == 0) {
            audit_null = 1;
        }
    }
    if (n_peers < 1 || n_peers > MAX_PEERS) return 1;

    if (peer_helper) {
        return run_peer_helper(n_peers, peer_is_controlling, fail_early);
    }

    signal(SIGPIPE, SIG_IGN);
    juice_set_log_level(JUICE_LOG_LEVEL_NONE);

    int leaked_null_bind = -1;
    if (audit_null) {
        leaked_null_bind = audit_null_bind_disclosure();
    }

    // Spawn unmodified peer-helper child BEFORE creating any local libjuice agents.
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
            execl(argv[0], argv[0], "--peer-helper", "--peers", n_str, "--peer-controlling", "0", "--fail-early", (char *)NULL);
        } else {
            execl(argv[0], argv[0], "--peer-helper", "--peers", n_str, "--peer-controlling", "0", (char *)NULL);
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
        return 13;
    }

    int trap_probe_rx = -1;
    if (audit_null) {
        trap_probe_rx = audit_egress_trap(trap_port, to_child, from_child);
        if (trap_probe_rx < 1) {
            fprintf(stderr, "FAIL: unmodified libjuice egress trap audit failed (trap_probe_rx=%d)\n", trap_probe_rx);
            cleanup_child(pid, to_child, from_child);
            return 41;
        }
    }

    e3_proc_sample_t s_pre;
    if (e3_sample_proc(&s_pre) != 0) return 14;

    uint64_t t_setup_start = e3_now_ms();
    local_slot_t slots[MAX_PEERS];
    memset(slots, 0, sizeof(slots));

    for (int i = 0; i < n_peers; ++i) {
        slots[i].idx = i;
        pthread_mutex_init(&slots[i].mu, NULL);
        juice_config_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.concurrency_mode = mode;
        cfg.bind_address = "127.0.0.1";
        if (i == 0) {
            // Exercise local loopback STUN gathering on agent 0 (numeric IP -> zero DNS!).
            cfg.stun_server_host = "127.0.0.1";
            cfg.stun_server_port = stun_port;
        }
        cfg.cb_state_changed = local_on_state;
        cfg.cb_candidate = local_on_cand;
        cfg.cb_gathering_done = local_on_gather_done;
        cfg.cb_recv = local_on_recv;
        cfg.user_ptr = &slots[i];
        slots[i].agent = juice_create(&cfg);
        if (!slots[i].agent) return 15;
    }

    // Gather candidates locally (controlling role).
    for (int i = 0; i < n_peers; ++i) {
        if (juice_gather_candidates(slots[i].agent) != JUICE_ERR_SUCCESS) return 16;
    }
    uint64_t dl = e3_now_ms() + 15000;
    while (e3_now_ms() < dl) {
        int done = 0;
        for (int i = 0; i < n_peers; ++i) done += slots[i].gather_done;
        if (done == n_peers) break;
        msleep_ms(2);
    }
    for (int i = 0; i < n_peers; ++i) {
        if (!slots[i].gather_done) {
            fprintf(stderr, "FAIL: peer %d did not complete gathering\n", i);
            return 16;
        }
        if (slots[i].non_loopback_cands != 0) {
            fprintf(stderr, "FAIL: peer %d leaked %d non-loopback host cands under 127.0.0.1 bind\n", i, slots[i].non_loopback_cands);
            return 42;
        }
    }
    if (slots[0].srflx_cands < 1) {
        fprintf(stderr, "FAIL: peer 0 missing loopback STUN srflx candidate\n");
        return 43;
    }
    uint64_t gather_ms = e3_now_ms() - t_setup_start;
    e3_proc_sample_t s_gather;
    if (e3_sample_proc(&s_gather) != 0) return 16;
    uint64_t stun_rx_gather = 0, trap_rx_gather = 0;
    if (!query_helper_stats(to_child, from_child, &stun_rx_gather, &trap_rx_gather) || stun_rx_gather < 1) {
        fprintf(stderr, "FAIL: helper STATS missing or stun_rx_gather=%llu\n", (unsigned long long)stun_rx_gather);
        return 44;
    }

    // Send local SDP & candidates to peer-helper, ask peer-helper to gather & answer.
    for (int i = 0; i < n_peers; ++i) {
        char sdp[JUICE_MAX_SDP_STRING_LEN];
        char enc[JUICE_MAX_SDP_STRING_LEN];
        juice_get_local_description(slots[i].agent, sdp, sizeof(sdp));
        encode_sdp_line(sdp, enc, sizeof(enc));
        fprintf(to_child, "SDP %d %s\n", i, enc);
        pthread_mutex_lock(&slots[i].mu);
        for (int c = 0; c < slots[i].cand_count; ++c) {
            fprintf(to_child, "CAND %d %s\n", i, slots[i].cands[c]);
        }
        pthread_mutex_unlock(&slots[i].mu);
        fprintf(to_child, "DONE %d\n", i);
    }
    fprintf(to_child, "GATHER_ANSWER\n");
    fflush(to_child);

    // Receive peer-helper's SDP & candidates.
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
                // Inject high-priority forbidden trap candidate on agent 0 BEFORE real candidates
                // so the ICE checklist actually probes it -> proves unmodified libjuice emits
                // live UDP STUN Binding Requests before any SDK post-selection check runs!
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
        return 49;
    }

    // Wait for all N peers to reach CONNECTED/COMPLETED and verify bidirectional payload echo.
    dl = e3_now_ms() + 15000;
    while (e3_now_ms() < dl) {
        int ready = 0;
        for (int i = 0; i < n_peers; ++i) {
            if (slots[i].failed) return 17;
            ready += slots[i].connected;
        }
        if (ready == n_peers) break;
        msleep_ms(2);
    }
    for (int i = 0; i < n_peers; ++i) {
        char msg[64];
        int mlen = snprintf(msg, sizeof(msg), "PING-%d", i);
        (void)juice_send(slots[i].agent, msg, (size_t)mlen);
    }
    dl = e3_now_ms() + 10000;
    while (e3_now_ms() < dl) {
        int echoed = 0;
        for (int i = 0; i < n_peers; ++i) echoed += slots[i].echo_ok;
        if (echoed == n_peers) break;
        msleep_ms(2);
    }
    for (int i = 0; i < n_peers; ++i) {
        if (!slots[i].echo_ok) return 18;
    }
    uint64_t connect_ms = e3_now_ms() - t_setup_start;

    // Wait briefly so initial checklist nomination bursts settle before steady-state idle measurement.
    msleep_ms(250);
    uint64_t stun_rx_pre = 0, trap_rx_pre = 0;
    if (!query_helper_stats(to_child, from_child, &stun_rx_pre, &trap_rx_pre)) {
        fprintf(stderr, "FAIL: helper STATS missing before idle window\n");
        return 45;
    }

    e3_proc_sample_t s_idle0, s_idle1;
    if (e3_sample_proc(&s_idle0) != 0) return 19;
    msleep_ms((uint32_t)idle_ms);
    if (e3_sample_proc(&s_idle1) != 0) return 20;

    uint64_t stun_rx_post = 0, trap_rx_post = 0;
    if (!query_helper_stats(to_child, from_child, &stun_rx_post, &trap_rx_post)) {
        fprintf(stderr, "FAIL: helper STATS missing after idle window\n");
        cleanup_child(pid, to_child, from_child);
        return 46;
    }
    (void)trap_rx_post;

    // Tear down all local agents and verify OS threads & FDs return to pre-agent baseline.
    for (int i = 0; i < n_peers; ++i) {
        juice_destroy(slots[i].agent);
        pthread_mutex_destroy(&slots[i].mu);
    }
    msleep_ms(50);
    e3_proc_sample_t s_post;
    if (e3_sample_proc(&s_post) != 0) return 21;

    fprintf(to_child, "QUIT\n");
    fflush(to_child);
    fclose(to_child);
    fclose(from_child);
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "FAIL: peer-helper exited abnormally (status=%d)\n", st);
        return 47;
    }
    if (s_post.thread_count != s_pre.thread_count || s_post.fd_count != s_pre.fd_count) {
        fprintf(stderr, "FAIL: teardown leak threads=%d->%d fds=%d->%d\n",
                s_pre.thread_count, s_post.thread_count, s_pre.fd_count, s_post.fd_count);
        return 48;
    }

    printf(
        "[UNMODIFIED libjuice-1.7.6] mode=%s peers=%d "
        "phase_ms(gather/connect)=%llu/%llu "
        "os_threads(pre/gather/idle/post)=%d/%d/%d/%d(active_delta=%+d,post_delta=%+d) "
        "os_fds(pre/gather/idle/post)=%d/%d/%d/%d(active_delta=%+d,post_delta=%+d) "
        "os_rss_kib(pre/gather/idle/post/peak)=%llu/%llu/%llu/%llu/%llu(per_peer_kib=%.1f) "
        "os_idle_%dms(cpu_u/s=%llu/%lluus,task_csw=%llu,irq_wkups=%llu) "
        "wire_egress(stun_gather/idle=%llu/%llu,trap_probe_rx=%d) "
        "lib_cands(srflx=%d,null_bind_nonloop=%d)\n",
        mode_name,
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
        (unsigned long long)stun_rx_gather,
        (unsigned long long)(stun_rx_post - stun_rx_pre),
        trap_probe_rx,
        slots[0].srflx_cands,
        leaked_null_bind
    );
    return 0;
}
