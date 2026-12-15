// Portable in-process resource sampler for Stage 5B stability & soak tests.
// Samples CURRENT RSS (not only monotonic maxrss), peak RSS, open FD count,
// and live OS thread count without spawning external tools.
#include <stdint.h>
#include <stdlib.h>

#if defined(__APPLE__)
#include <libproc.h>
#include <sys/resource.h>
#include <unistd.h>

int32_t octoii_sample_proc(
    uint64_t *curr_rss_bytes,
    uint64_t *peak_rss_bytes,
    int32_t *fd_count,
    int32_t *thread_count
) {
    pid_t pid = getpid();

    struct rusage_info_v4 ri;
    if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&ri) != 0) {
        return -1;
    }
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        return -2;
    }

    struct proc_taskinfo task;
    if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &task, (int)sizeof(task)) != (int)sizeof(task)) {
        return -3;
    }

    int buf_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (buf_bytes <= 0) {
        return -4;
    }
    // Add headroom in case another thread opens a few FDs between sizing and read.
    int cap_bytes = buf_bytes + (int)(64 * sizeof(struct proc_fdinfo));
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc((size_t)cap_bytes);
    if (!fds) {
        return -5;
    }
    int actual_bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, cap_bytes);
    free(fds);
    if (actual_bytes < 0) {
        return -6;
    }

    *curr_rss_bytes = ri.ri_resident_size;
    // On macOS, ru_maxrss is in bytes.
    uint64_t peak = (uint64_t)ru.ru_maxrss;
    if (ri.ri_resident_size > peak) peak = ri.ri_resident_size;
    *peak_rss_bytes = peak;
    *fd_count = actual_bytes / (int)sizeof(struct proc_fdinfo);
    *thread_count = task.pti_threadnum;
    return 0;
}

#elif defined(__linux__)
#include <dirent.h>
#include <stdio.h>
#include <string.h>

int32_t octoii_sample_proc(
    uint64_t *curr_rss_bytes,
    uint64_t *peak_rss_bytes,
    int32_t *fd_count,
    int32_t *thread_count
) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    uint64_t vm_rss_kib = 0, vm_hwm_kib = 0;
    int32_t threads = 0;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            vm_rss_kib = strtoull(line + 6, NULL, 10);
        } else if (strncmp(line, "VmHWM:", 6) == 0) {
            vm_hwm_kib = strtoull(line + 6, NULL, 10);
        } else if (strncmp(line, "Threads:", 8) == 0) {
            threads = (int32_t)strtol(line + 8, NULL, 10);
        }
    }
    fclose(f);
    if (threads <= 0) return -3;

    DIR *d = opendir("/proc/self/fd");
    if (!d) return -2;
    int32_t count = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] != '.') count++;
    }
    closedir(d);
    if (count > 0) count -= 1; // exclude opendir() FD itself

    *curr_rss_bytes = vm_rss_kib * 1024ULL;
    *peak_rss_bytes = (vm_hwm_kib > vm_rss_kib ? vm_hwm_kib : vm_rss_kib) * 1024ULL;
    *fd_count = count;
    *thread_count = threads;
    return 0;
}

#else
int32_t octoii_sample_proc(
    uint64_t *curr_rss_bytes,
    uint64_t *peak_rss_bytes,
    int32_t *fd_count,
    int32_t *thread_count
) {
    *curr_rss_bytes = 0;
    *peak_rss_bytes = 0;
    *fd_count = -1;
    *thread_count = -1;
    return -99;
}
#endif
