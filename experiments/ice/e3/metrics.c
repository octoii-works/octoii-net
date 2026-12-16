#include "metrics.h"

#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

uint64_t e3_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

#if defined(__APPLE__)
#include <libproc.h>
#include <unistd.h>

int32_t e3_sample_proc(e3_proc_sample_t *out) {
    memset(out, 0, sizeof(*out));
    pid_t pid = getpid();

    struct rusage_info_v4 ri;
    if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&ri) != 0)
        return -1;

    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0)
        return -2;

    struct proc_taskinfo task;
    if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &task, (int)sizeof(task)) != (int)sizeof(task))
        return -3;

    int buf_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (buf_bytes <= 0)
        return -4;

    int cap_bytes = buf_bytes + (int)(64 * sizeof(struct proc_fdinfo));
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc((size_t)cap_bytes);
    if (!fds)
        return -5;

    int actual_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, cap_bytes);
    free(fds);
    if (actual_bytes < 0)
        return -6;

    out->curr_rss_bytes = ri.ri_resident_size;
    uint64_t peak = (uint64_t)ru.ru_maxrss;
    if (ri.ri_resident_size > peak) peak = ri.ri_resident_size;
    out->peak_rss_bytes = peak;
    out->fd_count = actual_bytes / (int)sizeof(struct proc_fdinfo);
    out->thread_count = task.pti_threadnum;
    out->cpu_user_us = (uint64_t)ru.ru_utime.tv_sec * 1000000ULL + (uint64_t)ru.ru_utime.tv_usec;
    out->cpu_sys_us = (uint64_t)ru.ru_stime.tv_sec * 1000000ULL + (uint64_t)ru.ru_stime.tv_usec;
    // On macOS, getrusage().ru_nvcsw is not populated per-task; use Mach task.pti_csw.
    out->vol_csw = (uint64_t)task.pti_csw;
    out->invol_csw = (uint64_t)ru.ru_nivcsw;
    out->interrupt_wkups = ri.ri_interrupt_wkups;
    return 0;
}

#elif defined(__linux__)
#include <dirent.h>
#include <stdio.h>

int32_t e3_sample_proc(e3_proc_sample_t *out) {
    memset(out, 0, sizeof(*out));
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0)
        return -1;

    FILE *f = fopen("/proc/self/status", "r");
    if (!f)
        return -2;
    uint64_t vm_rss_kib = 0, vm_hwm_kib = 0;
    int32_t threads = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0)
            vm_rss_kib = strtoull(line + 6, NULL, 10);
        else if (strncmp(line, "VmHWM:", 6) == 0)
            vm_hwm_kib = strtoull(line + 6, NULL, 10);
        else if (strncmp(line, "Threads:", 8) == 0)
            threads = (int32_t)strtol(line + 8, NULL, 10);
    }
    fclose(f);
    if (threads <= 0)
        return -3;

    DIR *d = opendir("/proc/self/fd");
    if (!d)
        return -4;
    int32_t count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] != '.') count++;
    }
    closedir(d);
    if (count > 0) count -= 1;

    out->curr_rss_bytes = vm_rss_kib * 1024ULL;
    out->peak_rss_bytes = (vm_hwm_kib > vm_rss_kib ? vm_hwm_kib : vm_rss_kib) * 1024ULL;
    out->fd_count = count;
    out->thread_count = threads;
    out->cpu_user_us = (uint64_t)ru.ru_utime.tv_sec * 1000000ULL + (uint64_t)ru.ru_utime.tv_usec;
    out->cpu_sys_us = (uint64_t)ru.ru_stime.tv_sec * 1000000ULL + (uint64_t)ru.ru_stime.tv_usec;
    out->vol_csw = (uint64_t)ru.ru_nvcsw;
    out->invol_csw = (uint64_t)ru.ru_nivcsw;
    out->interrupt_wkups = (uint64_t)ru.ru_nvcsw;
    return 0;
}

#else
int32_t e3_sample_proc(e3_proc_sample_t *out) {
    memset(out, 0, sizeof(*out));
    return -1;
}
#endif
