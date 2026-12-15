// Minimal static tar extractor for the isolated Stage 5E ARM64 Linux initramfs.
// Supports ustar, GNU long name/link ('L'/'K'), PAX ('x' path/linkpath/size),
// regular files, directories, symlinks, hardlinks, and mode bits.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static uint64_t parse_octal(const char *p, size_t n) {
    uint64_t v = 0;
    size_t i = 0;
    while (i < n && (p[i] == ' ' || p[i] == '\0')) i++;
    if (i < n && ((unsigned char)p[i] & 0x80)) {
        v = (unsigned char)p[i] & 0x7f;
        for (i++; i < n; i++) v = (v << 8) | (unsigned char)p[i];
        return v;
    }
    for (; i < n && p[i] >= '0' && p[i] <= '7'; i++) {
        v = (v << 3) | (uint64_t)(p[i] - '0');
    }
    return v;
}

static int read_full(int fd, void *buf, size_t len) {
    unsigned char *p = (unsigned char *)buf;
    while (len > 0) {
        ssize_t r = read(fd, p, len);
        if (r <= 0) return -1;
        p += r;
        len -= (size_t)r;
    }
    return 0;
}

static int skip_full(int fd, uint64_t len) {
    static unsigned char trash[65536];
    while (len > 0) {
        size_t chunk = len > sizeof(trash) ? sizeof(trash) : (size_t)len;
        if (read_full(fd, trash, chunk) != 0) return -1;
        len -= chunk;
    }
    return 0;
}

static void mkdirs(const char *path) {
    char tmp[4096];
    size_t n = strlen(path);
    if (n >= sizeof(tmp)) return;
    memcpy(tmp, path, n + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static void ensure_parent(const char *path) {
    char tmp[4096];
    size_t n = strlen(path);
    if (n >= sizeof(tmp)) return;
    memcpy(tmp, path, n + 1);
    char *slash = strrchr(tmp, '/');
    if (slash && slash != tmp) {
        *slash = '\0';
        mkdirs(tmp);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: vz_untar <tar-dev> <dest-dir>\n");
        return 2;
    }
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        perror("open tar");
        return 1;
    }
    if (chdir(argv[2]) != 0) {
        perror("chdir dest");
        close(fd);
        return 1;
    }

    unsigned char hdr[512];
    char *long_name = NULL;
    char *long_link = NULL;
    int64_t pax_size = -1;
    static unsigned char io_buf[65536];

    while (1) {
        if (read_full(fd, hdr, 512) != 0) break;
        int all_zero = 1;
        for (int i = 0; i < 512; i++) {
            if (hdr[i] != 0) {
                all_zero = 0;
                break;
            }
        }
        if (all_zero) break;

        char type = (char)hdr[156];
        uint64_t size = parse_octal((const char *)hdr + 124, 12);
        if (pax_size >= 0) size = (uint64_t)pax_size;
        uint64_t mode = parse_octal((const char *)hdr + 100, 8);
        uint64_t pad = (512 - (size % 512)) % 512;

        if (type == 'L' || type == 'K') {
            char *s = (char *)malloc((size_t)size + 1);
            if (!s || read_full(fd, s, (size_t)size) != 0) return 1;
            s[size] = '\0';
            if (pad && skip_full(fd, pad) != 0) return 1;
            if (type == 'L') {
                free(long_name);
                long_name = s;
            } else {
                free(long_link);
                long_link = s;
            }
            continue;
        }
        if (type == 'x' || type == 'g') {
            char *pbuf = (char *)malloc((size_t)size + 1);
            if (!pbuf || read_full(fd, pbuf, (size_t)size) != 0) return 1;
            pbuf[size] = '\0';
            if (pad && skip_full(fd, pad) != 0) return 1;
            if (type == 'x') {
                size_t pos = 0;
                while (pos < (size_t)size) {
                    char *sp = strchr(pbuf + pos, ' ');
                    if (!sp) break;
                    size_t rec_len = (size_t)strtoull(pbuf + pos, NULL, 10);
                    if (rec_len == 0 || pos + rec_len > (size_t)size) break;
                    char *kv = sp + 1;
                    size_t kv_len = (pos + rec_len) - (size_t)(kv - pbuf);
                    if (kv_len > 0 && kv[kv_len - 1] == '\n') kv_len--;
                    if (kv_len > 5 && strncmp(kv, "path=", 5) == 0) {
                        free(long_name);
                        long_name = strndup(kv + 5, kv_len - 5);
                    } else if (kv_len > 9 && strncmp(kv, "linkpath=", 9) == 0) {
                        free(long_link);
                        long_link = strndup(kv + 9, kv_len - 9);
                    } else if (kv_len > 5 && strncmp(kv, "size=", 5) == 0) {
                        char tmp[64];
                        size_t n = kv_len - 5 < 63 ? kv_len - 5 : 63;
                        memcpy(tmp, kv + 5, n);
                        tmp[n] = '\0';
                        pax_size = strtoll(tmp, NULL, 10);
                    }
                    pos += rec_len;
                }
            }
            free(pbuf);
            continue;
        }

        char namebuf[4096];
        char linkbuf[4096];
        if (long_name) {
            snprintf(namebuf, sizeof(namebuf), "%s", long_name);
        } else {
            char pre[156], nm[101];
            memcpy(pre, hdr + 345, 155);
            pre[155] = '\0';
            memcpy(nm, hdr, 100);
            nm[100] = '\0';
            if (pre[0]) snprintf(namebuf, sizeof(namebuf), "%s/%s", pre, nm);
            else snprintf(namebuf, sizeof(namebuf), "%s", nm);
        }
        if (long_link) {
            snprintf(linkbuf, sizeof(linkbuf), "%s", long_link);
        } else {
            memcpy(linkbuf, hdr + 157, 100);
            linkbuf[100] = '\0';
        }
        free(long_name);
        long_name = NULL;
        free(long_link);
        long_link = NULL;
        pax_size = -1;

        char *clean = namebuf;
        while (clean[0] == '.' && clean[1] == '/') clean += 2;
        while (clean[0] == '/') clean++;
        size_t clen = strlen(clean);
        while (clen > 0 && clean[clen - 1] == '/') clean[--clen] = '\0';

        if (clen == 0 || strcmp(clean, ".") == 0) {
            if (size + pad > 0 && skip_full(fd, size + pad) != 0) return 1;
            continue;
        }

        if (type == '5') {
            mkdirs(clean);
            chmod(clean, (mode_t)(mode & 07777));
            if (size + pad > 0 && skip_full(fd, size + pad) != 0) return 1;
        } else if (type == '2') {
            ensure_parent(clean);
            unlink(clean);
            if (symlink(linkbuf, clean) != 0) {
                fprintf(stderr, "symlink %s -> %s failed: %s\n", clean, linkbuf, strerror(errno));
                return 1;
            }
            if (size + pad > 0 && skip_full(fd, size + pad) != 0) return 1;
        } else if (type == '1') {
            ensure_parent(clean);
            unlink(clean);
            char *lt = linkbuf;
            while (lt[0] == '.' && lt[1] == '/') lt += 2;
            while (lt[0] == '/') lt++;
            if (link(lt, clean) != 0) {
                fprintf(stderr, "link %s -> %s failed: %s\n", clean, lt, strerror(errno));
                return 1;
            }
            if (size + pad > 0 && skip_full(fd, size + pad) != 0) return 1;
        } else if (type == '0' || type == '\0') {
            ensure_parent(clean);
            unlink(clean);
            int out = open(clean, O_WRONLY | O_CREAT | O_TRUNC, (mode_t)((mode & 0777) | 0600));
            if (out < 0) {
                fprintf(stderr, "open %s failed: %s\n", clean, strerror(errno));
                return 1;
            }
            uint64_t rem = size;
            while (rem > 0) {
                size_t chunk = rem > sizeof(io_buf) ? sizeof(io_buf) : (size_t)rem;
                if (read_full(fd, io_buf, chunk) != 0) {
                    close(out);
                    return 1;
                }
                size_t off = 0;
                while (off < chunk) {
                    ssize_t w = write(out, io_buf + off, chunk - off);
                    if (w <= 0) {
                        close(out);
                        return 1;
                    }
                    off += (size_t)w;
                }
                rem -= chunk;
            }
            fchmod(out, (mode_t)(mode & 07777));
            close(out);
            if (pad && skip_full(fd, pad) != 0) return 1;
        } else {
            if (size + pad > 0 && skip_full(fd, size + pad) != 0) return 1;
        }
    }

    close(fd);
    return 0;
}
