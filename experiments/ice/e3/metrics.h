#ifndef OCTOII_E3_METRICS_H
#define OCTOII_E3_METRICS_H

#include <stdint.h>

typedef struct {
    uint64_t curr_rss_bytes;
    uint64_t peak_rss_bytes;
    int32_t fd_count;
    int32_t thread_count;
    uint64_t cpu_user_us;
    uint64_t cpu_sys_us;
    uint64_t vol_csw;
    uint64_t invol_csw;
    uint64_t interrupt_wkups;
} e3_proc_sample_t;

int32_t e3_sample_proc(e3_proc_sample_t *out);
uint64_t e3_now_ms(void);

#endif
