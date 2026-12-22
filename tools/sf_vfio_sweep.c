/*
 * VFIO-AHCI 16-bit TopologyTable signature sweeper for SF-2281 MFB.
 *
 * Build:
 *   gcc -O2 -Wall -Wextra -o sf_vfio_sweep sf_vfio_sweep.c
 *
 * Selftest:
 *   ./sf_vfio_sweep --selftest
 */

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/vfio.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define PAGE_SZ 4096u
#define AHCI_PORT0 0x100u
#define AHCI_PORT_REG 0x80u
#define SATA_SIG_ATAPI 0xEB140101u


#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

static uint8_t g_unlock_key[16];
static uint8_t g_unlock_iv[16];
static int g_has_unlock = 0;
static const char *g_relay_cmd = NULL;

/* --- FIPS-197 AES-128-CBC (used only when user supplies key/IV) --- */

static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};
static const uint8_t RCON[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};

static uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00)); }

static void aes128_key_expand(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16);
    for (int i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, &rk[(i - 1) * 4], 4);
        if ((i % 4) == 0) {
            uint8_t z = t[0];
            t[0] = SBOX[t[1]] ^ RCON[i / 4];
            t[1] = SBOX[t[2]];
            t[2] = SBOX[t[3]];
            t[3] = SBOX[z];
        }
        for (int j = 0; j < 4; j++)
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
    }
}

static void add_rk(uint8_t s[16], const uint8_t *rk) {
    for (int i = 0; i < 16; i++) s[i] ^= rk[i];
}

static void aes128_encrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    memcpy(s, in, 16);
    add_rk(s, rk);
    for (int r = 1; r <= 10; r++) {
        for (int i = 0; i < 16; i++) s[i] = SBOX[s[i]];
        uint8_t t;
        t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (r < 10) {
            for (int c = 0; c < 4; c++) {
                uint8_t *col = &s[c * 4];
                uint8_t a = col[0], b = col[1], c2 = col[2], d = col[3];
                uint8_t u = (uint8_t)(a ^ b ^ c2 ^ d);
                col[0] ^= u ^ xtime((uint8_t)(a ^ b));
                col[1] ^= u ^ xtime((uint8_t)(b ^ c2));
                col[2] ^= u ^ xtime((uint8_t)(c2 ^ d));
                col[3] ^= u ^ xtime((uint8_t)(d ^ a));
            }
        }
        add_rk(s, &rk[r * 16]);
    }
    memcpy(out, s, 16);
}

static void aes128_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16],
                               const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t rk[176], prev[16], blk[16];
    aes128_key_expand(key, rk);
    memcpy(prev, iv, 16);
    for (size_t off = 0; off < len; off += 16) {
        for (int i = 0; i < 16; i++) blk[i] = in[off + i] ^ prev[i];
        aes128_encrypt_block(rk, blk, &out[off]);
        memcpy(prev, &out[off], 16);
    }
}

/* --- Utilities --- */

static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
    exit(1);
}

static int parse_hex16(const char *hex, uint8_t out[16]) {
    if (!hex || strlen(hex) != 32) return -1;
    for (int i = 0; i < 16; i++) {
        unsigned v = 0;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

static void flush_range(void *p, size_t n) {
    uintptr_t a = (uintptr_t)p & ~(uintptr_t)63u;
    uintptr_t end = (uintptr_t)p + n;
    for (; a < end; a += 64)
        __asm__ __volatile__("clflush (%0)" :: "r"(a) : "memory");
    __asm__ __volatile__("mfence" ::: "memory");
}

static inline uint32_t r32(volatile uint8_t *bar, uint32_t off) {
    return *(volatile uint32_t *)(bar + off);
}

static inline void w32(volatile uint8_t *bar, uint32_t off, uint32_t v) {
    *(volatile uint32_t *)(bar + off) = v;
    (void)*(volatile uint32_t *)(bar + off);
}

static int wait_bit_clear(volatile uint8_t *bar, uint32_t off, uint32_t mask, int ms) {
    uint64_t t0 = now_us();
    while (r32(bar, off) & mask) {
        if ((now_us() - t0) > (uint64_t)ms * 1000ull) return -1;
        usleep(100);
    }
    return 0;
}

static int wait_bit_set(volatile uint8_t *bar, uint32_t off, uint32_t mask, int ms) {
    uint64_t t0 = now_us();
    while ((r32(bar, off) & mask) != mask) {
        if ((now_us() - t0) > (uint64_t)ms * 1000ull) return -1;
        usleep(100);
    }
    return 0;
}

/* --- UART holder duplication (RX-only, keeps DTR/RTS unchanged) --- */

struct uart_ctx {
    int fd;
    pid_t pid;
    char port[128];
    struct termios orig_ios;
    int ios_saved;
};

static int modem_bits(int fd) {
    int bits = 0;
    if (ioctl(fd, TIOCMGET, &bits) != 0) die("TIOCMGET: %s", strerror(errno));
    return bits & (TIOCM_DTR | TIOCM_RTS);
}

static void uart_attach(struct uart_ctx *u) {
    memset(u, 0, sizeof *u);
    u->fd = -1;
    FILE *fp = fopen("/tmp/dtrctl/pid", "r");
    if (!fp) die("open /tmp/dtrctl/pid: %s (start relay holder daemon first)", strerror(errno));
    long p = 0;
    if (fscanf(fp, "%ld", &p) != 1 || p <= 0) die("invalid /tmp/dtrctl/pid");
    fclose(fp);
    u->pid = (pid_t)p;
    if (kill(u->pid, 0) != 0) die("dtrctl holder pid %d not alive: %s", u->pid, strerror(errno));

    fp = fopen("/tmp/dtrctl/port", "r");
    if (!fp) die("open /tmp/dtrctl/port: %s", strerror(errno));
    if (!fgets(u->port, sizeof u->port, fp)) die("empty /tmp/dtrctl/port");
    fclose(fp);
    size_t plen = strlen(u->port);
    while (plen && (u->port[plen - 1] == '\n' || u->port[plen - 1] == '\r'))
        u->port[--plen] = '\0';

    struct stat pst;
    if (stat(u->port, &pst) != 0) die("stat %s: %s", u->port, strerror(errno));

    char fddir[64];
    snprintf(fddir, sizeof fddir, "/proc/%d/fd", (int)u->pid);
    DIR *dir = opendir(fddir);
    if (!dir) die("opendir %s: %s", fddir, strerror(errno));
    int match_fd = -1, matches = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.') continue;
        char ep[384];
        snprintf(ep, sizeof ep, "%s/%s", fddir, de->d_name);
        struct stat st;
        if (stat(ep, &st) == 0 && st.st_dev == pst.st_dev && st.st_ino == pst.st_ino) {
            match_fd = atoi(de->d_name);
            matches++;
        }
    }
    closedir(dir);
    if (matches != 1) die("expected 1 holder UART fd, found %d", matches);

    int pidfd = (int)syscall(__NR_pidfd_open, u->pid, 0);
    if (pidfd < 0) die("pidfd_open(%d): %s", u->pid, strerror(errno));
    u->fd = (int)syscall(__NR_pidfd_getfd, pidfd, match_fd, 0u);
    int saved_err = errno;
    close(pidfd);
    if (u->fd < 0) die("pidfd_getfd: %s", strerror(saved_err));

    int before_bits = modem_bits(u->fd);
    if (tcgetattr(u->fd, &u->orig_ios) != 0) die("tcgetattr: %s", strerror(errno));
    u->ios_saved = 1;
    struct termios raw = u->orig_ios;
    raw.c_iflag = 0;
    raw.c_oflag = 0;
    raw.c_lflag = 0;
    raw.c_cflag &= (tcflag_t)~(CSIZE | PARENB | PARODD | CSTOPB | CRTSCTS | HUPCL);
    raw.c_cflag |= (CS8 | CLOCAL | CREAD);
    cfsetispeed(&raw, B115200);
    cfsetospeed(&raw, B115200);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(u->fd, TCSANOW, &raw) != 0) die("tcsetattr: %s", strerror(errno));
    int after_bits = modem_bits(u->fd);
    if (before_bits != after_bits)
        die("UART modem bits changed (%#x -> %#x)!", before_bits, after_bits);
    tcflush(u->fd, TCIFLUSH);
}

static void uart_detach(struct uart_ctx *u) {
    if (u->fd >= 0) {
        if (u->ios_saved) (void)tcsetattr(u->fd, TCSANOW, &u->orig_ios);
        close(u->fd);
        u->fd = -1;
    }
}

static void uart_drain(int fd) {
    uint8_t buf[1024];
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    while (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN)) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n <= 0) break;
    }
    tcflush(fd, TCIFLUSH);
}

static void relay_set_exec(const char *port, const char *cmd) {
    if (!g_relay_cmd) die("relay FIFO unavailable and no --relay-cmd specified");
    pid_t pid = fork();
    if (pid < 0) die("fork relay_cmd: %s", strerror(errno));
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            close(devnull);
        }
        execl(g_relay_cmd, g_relay_cmd, port, cmd, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        die("relay_cmd %s failed (st=%d)", cmd, st);
}

static void relay_set(const char *port, const char *cmd) {
    const char *want = NULL, *exp = NULL;
    if (!strcmp(cmd, "on") || !strcmp(cmd, "high")) {
        want = "high\n";
        exp = "HIGH";
    } else if (!strcmp(cmd, "off") || !strcmp(cmd, "low")) {
        want = "low\n";
        exp = "LOW";
    } else {
        relay_set_exec(port, cmd);
        return;
    }

    FILE *pfp = fopen("/tmp/dtrctl/pid", "r");
    long pid = 0;
    if (pfp) {
        if (fscanf(pfp, "%ld", &pid) != 1) pid = 0;
        fclose(pfp);
    }
    if (pid > 1 && kill((pid_t)pid, 0) == 0) {
        int ffd = open("/tmp/dtrctl/fifo", O_WRONLY | O_NONBLOCK);
        if (ffd >= 0) {
            size_t wlen = strlen(want);
            ssize_t wn = write(ffd, want, wlen);
            close(ffd);
            if (wn == (ssize_t)wlen) {
                size_t elen = strlen(exp);
                uint64_t t0 = now_us();
                while (now_us() - t0 < 500000ull) {
                    int lfd = open("/tmp/dtrctl/level", O_RDONLY);
                    if (lfd >= 0) {
                        char buf[16];
                        ssize_t rn = read(lfd, buf, sizeof buf - 1);
                        close(lfd);
                        if (rn >= (ssize_t)elen && strncmp(buf, exp, elen) == 0)
                            return;
                    }
                    usleep(500);
                }
            }
        }
    }
    relay_set_exec(port, cmd);
}

/* --- VFIO / AHCI structures --- */

struct dma_bufs {
    uint8_t *cl;
    uint8_t *fis;
    uint8_t *tbl;
    uint8_t *data;
    uint64_t iova_cl;
    uint64_t iova_fis;
    uint64_t iova_tbl;
    uint64_t iova_data;
    size_t data_len;
};

struct ahci_ctx {
    int container;
    int group;
    int dev;
    off_t cfg_off;
    volatile uint8_t *bar;
    size_t bar_size;
    struct dma_bufs b;
    int clo;
};

static void *alloc_locked(size_t sz) {
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, -1, 0);
    if (p == MAP_FAILED) die("mmap(%zu): %s", sz, strerror(errno));
    memset(p, 0, sz);
    if (mlock(p, sz) != 0) die("mlock(%zu): %s", sz, strerror(errno));
    return p;
}

static int stop_port(volatile uint8_t *bar, int port, int clo) {
    uint32_t base = AHCI_PORT0 + (uint32_t)port * AHCI_PORT_REG;
    uint32_t cmd = r32(bar, base + 0x18);
    if (cmd & 1u) {
        w32(bar, base + 0x18, cmd & ~1u);
        if (wait_bit_clear(bar, base + 0x18, 1u << 15, 1000) != 0) {
            if (clo) {
                w32(bar, base + 0x18, r32(bar, base + 0x18) | (1u << 3));
                (void)wait_bit_clear(bar, base + 0x18, 1u << 3, 500);
                if (wait_bit_clear(bar, base + 0x18, 1u << 15, 500) != 0) return -1;
            } else {
                return -1;
            }
        }
    }
    cmd = r32(bar, base + 0x18);
    if (cmd & (1u << 4)) {
        w32(bar, base + 0x18, cmd & ~(1u << 4));
        if (wait_bit_clear(bar, base + 0x18, 1u << 14, 1000) != 0) return -1;
    }
    return 0;
}

static int program_lists(volatile uint8_t *bar, int port, struct dma_bufs *b) {
    uint32_t base = AHCI_PORT0 + (uint32_t)port * AHCI_PORT_REG;
    if (r32(bar, base + 0x18) & ((1u << 4) | 1u)) return -1;
    flush_range(b->cl, PAGE_SZ);
    flush_range(b->fis, PAGE_SZ);
    w32(bar, base + 0x00, (uint32_t)b->iova_cl);
    w32(bar, base + 0x04, (uint32_t)(b->iova_cl >> 32));
    w32(bar, base + 0x08, (uint32_t)b->iova_fis);
    w32(bar, base + 0x0c, (uint32_t)(b->iova_fis >> 32));
    if (r32(bar, base + 0x00) != (uint32_t)b->iova_cl ||
        r32(bar, base + 0x04) != (uint32_t)(b->iova_cl >> 32) ||
        r32(bar, base + 0x08) != (uint32_t)b->iova_fis ||
        r32(bar, base + 0x0c) != (uint32_t)(b->iova_fis >> 32))
        return -1;
    return 0;
}

static void enable_bus_master(int dev, off_t cfg_off) {
    uint16_t pcicmd = 0;
    if (pread(dev, &pcicmd, sizeof pcicmd, cfg_off + 4) != (ssize_t)sizeof pcicmd)
        die("read PCI COMMAND: %s", strerror(errno));
    if (pcicmd & 0x0004) return;
    pcicmd |= 0x0004;
    if (pwrite(dev, &pcicmd, sizeof pcicmd, cfg_off + 4) != (ssize_t)sizeof pcicmd)
        die("write PCI COMMAND: %s", strerror(errno));
    if (pread(dev, &pcicmd, sizeof pcicmd, cfg_off + 4) != (ssize_t)sizeof pcicmd)
        die("reread PCI COMMAND: %s", strerror(errno));
    if ((pcicmd & 0x0004) == 0) die("bus master did not stick (%04x)", pcicmd);
}

static int ensure_port_started(volatile uint8_t *bar, int port, struct dma_bufs *b) {
    uint32_t base = AHCI_PORT0 + (uint32_t)port * AHCI_PORT_REG;
    uint32_t cmd = r32(bar, base + 0x18);
    if (!(cmd & (1u << 4))) {
        if (r32(bar, base + 0x08) != (uint32_t)b->iova_fis ||
            r32(bar, base + 0x0c) != (uint32_t)(b->iova_fis >> 32))
            if (program_lists(bar, port, b) != 0) return -1;
        w32(bar, base + 0x18, r32(bar, base + 0x18) | (1u << 4));
        if (wait_bit_set(bar, base + 0x18, 1u << 14, 500) != 0) return -1;
    }
    cmd = r32(bar, base + 0x18);
    if (!(cmd & 1u)) {
        w32(bar, base + 0x18, cmd | 1u);
        if (wait_bit_set(bar, base + 0x18, 1u << 15, 500) != 0) return -1;
    }
    return 0;
}

static int comreset(volatile uint8_t *bar, int port, struct dma_bufs *b) {
    uint32_t base = AHCI_PORT0 + (uint32_t)port * AHCI_PORT_REG;
    if (r32(bar, base + 0x08) != (uint32_t)b->iova_fis ||
        r32(bar, base + 0x0c) != (uint32_t)(b->iova_fis >> 32))
        return -1;
    uint32_t cmd = r32(bar, base + 0x18);
    if ((cmd & (1u << 4)) == 0) {
        w32(bar, base + 0x18, cmd | (1u << 4));
        if (wait_bit_set(bar, base + 0x18, 1u << 14, 1000) != 0) return -1;
    }
    w32(bar, base + 0x2c, 0x301u);
    usleep(2000);
    w32(bar, base + 0x2c, 0x300u);
    uint64_t t0 = now_us();
    while ((r32(bar, base + 0x28) & 0xfu) != 3u) {
        if (now_us() - t0 > 3000000ull) return -1;
        usleep(500);
    }
    w32(bar, base + 0x30, 0xffffffffu);
    t0 = now_us();
    while (r32(bar, base + 0x20) & 0x88u) {
        if (r32(bar, base + 0x10) & (1u << 29)) return -1;
        if (now_us() - t0 > 5000000ull) return -1;
        usleep(500);
    }
    return 0;
}

enum xfer_dir { DIR_NONE = 0, DIR_READ = 1, DIR_WRITE = 2 };

static int ahci_submit_slot0(struct ahci_ctx *a, const uint8_t fis[20],
                             enum xfer_dir dir, uint32_t nbytes) {
    volatile uint8_t *bar = a->bar;
    struct dma_bufs *b = &a->b;
    uint32_t base = AHCI_PORT0;
    if (nbytes > b->data_len) die("nbytes=%u exceeds data_len=%zu", nbytes, b->data_len);
    if (ensure_port_started(bar, 0, b) != 0) return -1;
    if (r32(bar, base + 0x38) & 1u) return -1;

    uint32_t *hdr = (uint32_t *)b->cl;
    memset(b->cl, 0, 64);
    memset(b->tbl, 0, 256);
    if (dir == DIR_NONE) {
        hdr[0] = 5u;
    } else if (dir == DIR_READ) {
        hdr[0] = 5u | (1u << 16);
        memset(b->data, 0, nbytes);
    } else {
        hdr[0] = 5u | (1u << 6) | (1u << 16);
    }
    hdr[1] = 0;
    hdr[2] = (uint32_t)b->iova_tbl;
    hdr[3] = (uint32_t)(b->iova_tbl >> 32);

    memcpy(b->tbl, fis, 20);
    if (dir != DIR_NONE) {
        uint32_t *prdt = (uint32_t *)(b->tbl + 0x80);
        prdt[0] = (uint32_t)b->iova_data;
        prdt[1] = (uint32_t)(b->iova_data >> 32);
        prdt[2] = 0;
        prdt[3] = nbytes - 1u;
        flush_range(b->data, nbytes);
    }
    flush_range(b->cl, 64);
    flush_range(b->tbl, 256);

    w32(bar, base + 0x10, 0xffffffffu);
    w32(bar, base + 0x30, 0xffffffffu);
    w32(bar, base + 0x38, 1u);
    return 0;
}

static int ahci_exec(struct ahci_ctx *a, const uint8_t fis[20],
                     enum xfer_dir dir, uint32_t nbytes, int timeout_ms,
                     int quiet) {
    volatile uint8_t *bar = a->bar;
    struct dma_bufs *b = &a->b;
    uint32_t base = AHCI_PORT0;
    if (ahci_submit_slot0(a, fis, dir, nbytes) != 0) {
        if (!quiet) fprintf(stderr, "ahci_submit_slot0 failed\n");
        return -1;
    }
    uint64_t t0 = now_us();
    while (r32(bar, base + 0x38) & 1u) {
        if (now_us() - t0 > (uint64_t)timeout_ms * 1000ull) {
            if (!quiet) {
                fprintf(stderr, "ahci TIMEOUT IS=%08x TFD=%08x SERR=%08x SSTS=%08x\n",
                        r32(bar, base + 0x10), r32(bar, base + 0x20),
                        r32(bar, base + 0x30), r32(bar, base + 0x28));
            }
            stop_port(bar, 0, a->clo);
            w32(bar, base + 0x10, 0xffffffffu);
            w32(bar, base + 0x30, 0xffffffffu);
            return -1;
        }
        usleep(50);
    }
    if (dir == DIR_READ && nbytes) flush_range(b->data, nbytes);
    flush_range(b->fis, 256);
    uint32_t is = r32(bar, base + 0x10);
    uint32_t tfd = r32(bar, base + 0x20);
    uint32_t *hdr = (uint32_t *)b->cl;
    if ((is & (1u << 30)) || (tfd & 0x81u)) {
        if (!quiet) {
            fprintf(stderr, "ahci ERR IS=%08x TFD=%08x SERR=%08x PRDBC=%u\n",
                    is, tfd, r32(bar, base + 0x30), hdr[1]);
        }
        stop_port(bar, 0, a->clo);
        w32(bar, base + 0x10, 0xffffffffu);
        w32(bar, base + 0x30, 0xffffffffu);
        return -1;
    }
    return 0;
}

static void ata_str(const uint8_t *id, int word, int nwords, char *out, size_t outsz) {
    size_t pos = 0;
    for (int w = 0; w < nwords && pos + 2 < outsz; w++) {
        out[pos++] = (char)id[(word + w) * 2 + 1];
        out[pos++] = (char)id[(word + w) * 2];
    }
    while (pos > 0 && (out[pos - 1] == ' ' || out[pos - 1] == '\0')) pos--;
    out[pos] = '\0';
}

struct ident_info {
    char model[48];
    char fw[16];
    char serial[24];
    uint64_t sectors;
};

static int ata_identify(struct ahci_ctx *a, struct ident_info *out, int quiet) {
    uint8_t fis[20];
    memset(fis, 0, sizeof fis);
    fis[0] = 0x27;
    fis[1] = 0x80;
    fis[2] = 0xEC;
    fis[7] = 0x00;
    if (ahci_exec(a, fis, DIR_READ, 512, 1000, quiet) != 0) return -1;
    const uint8_t *id = a->b.data;
    ata_str(id, 27, 20, out->model, sizeof out->model);
    ata_str(id, 23, 4, out->fw, sizeof out->fw);
    ata_str(id, 10, 10, out->serial, sizeof out->serial);
    uint32_t lba28 = (uint32_t)id[120] | ((uint32_t)id[121] << 8) |
                     ((uint32_t)id[122] << 16) | ((uint32_t)id[123] << 24);
    uint64_t lba48 = 0;
    for (int i = 0; i < 8; i++) lba48 |= (uint64_t)id[200 + i] << (i * 8);
    out->sectors = lba48 ? lba48 : lba28;
    return 0;
}

static void make_sct_fis(uint8_t fis[20], uint8_t cmd, uint8_t feat, uint8_t lba_lo, uint8_t nsec) {
    memset(fis, 0, 20);
    fis[0] = 0x27;
    fis[1] = 0x80;
    fis[2] = cmd;
    fis[3] = feat;
    fis[4] = lba_lo;
    fis[5] = 0x4F;
    fis[6] = 0xC2;
    fis[7] = 0x00;
    fis[12] = nsec;
}

static int wait_rom_ready(struct ahci_ctx *a, int uart_fd, const char *port_dev, int off_ms,
                          int allow_comreset, struct ident_info *id_out) {
    volatile uint8_t *bar = a->bar;
    uint32_t base = AHCI_PORT0;
    if (stop_port(bar, 0, a->clo) != 0) return -1;

    relay_set(port_dev, "off");
    if (off_ms > 0) usleep((useconds_t)off_ms * 1000u);
    uart_drain(uart_fd);
    relay_set(port_dev, "on");

    if (program_lists(bar, 0, &a->b) != 0) return -1;
    w32(bar, base + 0x18, r32(bar, base + 0x18) | (1u << 4));
    if (wait_bit_set(bar, base + 0x18, 1u << 14, 500) != 0) return -1;

    uint64_t t0 = now_us();
    while ((r32(bar, base + 0x28) & 0xfu) != 3u) {
        if (now_us() - t0 > 3000000ull) return -1;
        usleep(500);
    }
    w32(bar, base + 0x30, 0xffffffffu);

    t0 = now_us();
    while (r32(bar, base + 0x20) & 0x88u) {
        if (now_us() - t0 > 600000ull) {
            if (!allow_comreset) return -1;
            if (comreset(bar, 0, &a->b) != 0) return -1;
            break;
        }
        usleep(500);
    }

    if (ensure_port_started(bar, 0, &a->b) != 0) return -1;
    for (int attempt = 0; attempt < 250; attempt++) {
        if (ata_identify(a, id_out, 1) == 0 &&
            strcmp(id_out->model, "SandForce{200026BB}") == 0 &&
            strcmp(id_out->fw, "306ABBR0") == 0) {
            return 0;
        }
        usleep(2000);
    }
    return -1;
}

static int download_mfb_direct(struct ahci_ctx *a, int uart_fd, const uint8_t *vic, size_t vic_padded_len) {
    uart_drain(uart_fd);
    uint64_t t_mfb_start = now_us();

    size_t total_sec = vic_padded_len / 512u;
    size_t off_sec = 0;
    while (off_sec < total_sec) {
        size_t nsec = total_sec - off_sec;
        if (nsec > 128u) nsec = 128u;
        uint32_t bytes = (uint32_t)(nsec * 512u);
        memcpy(a->b.data, vic + off_sec * 512u, bytes);
        uint8_t fis[20];
        memset(fis, 0, sizeof fis);
        fis[0] = 0x27;
        fis[1] = 0x80;
        fis[2] = 0x92;
        fis[3] = 0x03;
        fis[4] = 0x00;
        fis[5] = (uint8_t)(off_sec & 0xffu);
        fis[6] = (uint8_t)((off_sec >> 8) & 0xffu);
        fis[7] = 0x00;
        fis[12] = (uint8_t)nsec;
        if (ahci_exec(a, fis, DIR_WRITE, bytes, 5000, 0) != 0) {
            fprintf(stderr, "MFB chunk failed at off_sec=%zu\n", off_sec);
            return -1;
        }
        off_sec += nsec;
    }

    uint64_t dl_us = now_us() - t_mfb_start;
    static int logged_dl = 0;
    if (!logged_dl) {
        fprintf(stderr, "info: MFB 0x92/03 upload took %.1fms\n", (double)dl_us / 1000.0);
        logged_dl = 1;
    }

    usleep(80000);

    uint64_t t0 = now_us();
    struct ident_info id, last_id;
    memset(&last_id, 0, sizeof last_id);
    int id_tries = 0, id_fails = 0;
    while (now_us() - t0 < 5000000ull) {
        if ((r32(a->bar, AHCI_PORT0 + 0x28) & 0xfu) == 3u &&
            !(r32(a->bar, AHCI_PORT0 + 0x20) & 0x88u)) {
            id_tries++;
            if (ata_identify(a, &id, 1) == 0) {
                last_id = id;
                if (strcmp(id.model, "SandForce") == 0 &&
                    strcmp(id.fw, "60AABBM0") == 0) {
                    return 0;
                }
            } else {
                id_fails++;
            }
        }
        usleep(2000);
    }

    char ustr[513];
    size_t ulen = 0, tail_len = 0;
    if (uart_fd >= 0) {
        uint8_t raw[16384];
        struct pollfd pfd = { .fd = uart_fd, .events = POLLIN };
        while (ulen < sizeof raw && poll(&pfd, 1, 10) > 0 && (pfd.revents & POLLIN)) {
            ssize_t r = read(uart_fd, raw + ulen, sizeof raw - ulen);
            if (r <= 0) break;
            ulen += (size_t)r;
        }
        size_t off = (ulen > 512u) ? (ulen - 512u) : 0u;
        tail_len = ulen - off;
        for (size_t i = 0; i < tail_len; i++) {
            uint8_t c = raw[off + i];
            ustr[i] = (c >= 32 && c < 127) ? (char)c : '.';
        }
    }
    ustr[tail_len] = '\0';
    fprintf(stderr,
            "MFB did not reach 60AABBM0 within 5s (dl=%.1fms id_tries=%d id_fails=%d SSTS=%08x TFD=%08x IS=%08x SERR=%08x CI=%08x last=%s/%s uart_len=%zu uart_tail=\"%s\")\n",
            (double)dl_us / 1000.0, id_tries, id_fails,
            r32(a->bar, AHCI_PORT0 + 0x28),
            r32(a->bar, AHCI_PORT0 + 0x20),
            r32(a->bar, AHCI_PORT0 + 0x10),
            r32(a->bar, AHCI_PORT0 + 0x30),
            r32(a->bar, AHCI_PORT0 + 0x38),
            last_id.model, last_id.fw, ulen, ustr);
    return -1;
}

static int diag_unlock(struct ahci_ctx *a) {
    if (!g_has_unlock) die("DiagUnlock required: pass --unlock-key and --unlock-iv (or SF_UNLOCK_KEY / SF_UNLOCK_IV)");
    uint8_t fis[20];
    make_sct_fis(fis, 0xB0, 0xD8, 0x00, 0);
    if (ahci_exec(a, fis, DIR_NONE, 0, 2000, 0) != 0) return -1;

    memset(a->b.data, 0, 512);
    a->b.data[0] = 0x00;
    a->b.data[1] = 0xC0;
    make_sct_fis(fis, 0xB0, 0xD6, 0xE0, 1);
    if (ahci_exec(a, fis, DIR_WRITE, 512, 2000, 0) != 0) return -1;

    make_sct_fis(fis, 0xB0, 0xD5, 0xE0, 1);
    if (ahci_exec(a, fis, DIR_READ, 512, 2000, 0) != 0) return -1;

    make_sct_fis(fis, 0xB0, 0xD5, 0xE1, 1);
    if (ahci_exec(a, fis, DIR_READ, 512, 2000, 0) != 0) return -1;

    uint8_t challenge[256], encrypted[256];
    memcpy(challenge, a->b.data + 0x100, 256);
    aes128_cbc_encrypt(g_unlock_key, g_unlock_iv, challenge, encrypted, 256);

    memset(a->b.data, 0, 512);
    a->b.data[0] = 0x01;
    a->b.data[1] = 0xC0;
    a->b.data[2] = 0x01;
    memcpy(a->b.data + 0x100, encrypted, 256);
    make_sct_fis(fis, 0xB0, 0xD6, 0xE0, 1);
    if (ahci_exec(a, fis, DIR_WRITE, 512, 2000, 0) != 0) return -1;

    make_sct_fis(fis, 0xB0, 0xD5, 0xE0, 1);
    if (ahci_exec(a, fis, DIR_READ, 512, 2000, 0) != 0) return -1;

    uint16_t w5 = (uint16_t)a->b.data[10] | ((uint16_t)a->b.data[11] << 8);
    uint16_t w7 = (uint16_t)a->b.data[14] | ((uint16_t)a->b.data[15] << 8);
    uint16_t w8 = (uint16_t)a->b.data[16] | ((uint16_t)a->b.data[17] << 8);
    if (w5 != 0 || w7 != 0 || w8 != 0xC001) {
        fprintf(stderr, "DiagUnlock rejected: w5=%04x w7=%04x w8=%04x\n", w5, w7, w8);
        return -1;
    }
    return 0;
}

/* --- Topology builder --- */

static void build_topo(uint8_t topo[84], int physical_order, uint16_t sig16) {
    memset(topo, 0, 84);
    topo[0] = 16;
    topo[1] = (uint8_t)(sig16 >> 8);
    topo[2] = (uint8_t)(sig16 & 0xffu);
    topo[3] = 0;
    for (int i = 0; i < 16; i++) topo[4 + i] = 2;
    int pos = 0;
    if (physical_order) {
        const int ces[4] = {0, 2, 1, 3};
        for (int ci = 0; ci < 4; ci++) {
            int ce = ces[ci];
            for (int lane = 0; lane < 4; lane++) {
                for (int bus = 0; bus < 2; bus++) {
                    topo[20 + pos++] = (uint8_t)((bus & 1) | ((lane & 3) << 1) | ((ce & 3) << 3));
                }
            }
        }
    } else {
        for (int idx = 0; idx < 32; idx++) topo[20 + idx] = (uint8_t)idx;
    }
}

static void build_c003_payload(uint8_t pl[512], int physical_order, uint16_t sig16) {
    memset(pl, 0, 512);
    pl[0] = 0x03; pl[1] = 0xC0;
    pl[2] = 0x01; pl[3] = 0x00;
    uint32_t sectors = 500118192u;
    pl[0x10] = (uint8_t)(sectors & 0xffu);
    pl[0x11] = (uint8_t)((sectors >> 8) & 0xffu);
    pl[0x12] = (uint8_t)((sectors >> 16) & 0xffu);
    pl[0x13] = (uint8_t)((sectors >> 24) & 0xffu);
    pl[0x14] = 0x00; pl[0x15] = 0x02;
    pl[0x18] = 0xAD; pl[0x19] = 0xDE;
    pl[0x1C] = 0x01;
    pl[0x1E] = 0x04;
    pl[0x28] = 0x40;
    pl[0x38] = 0x01; pl[0x39] = 0x00;
    pl[0x3A] = 0x6F; pl[0x3B] = 0x03;
    pl[0x3C] = 0x01; pl[0x3D] = 0x00;
    build_topo(pl + 0x3E, physical_order, sig16);
}

/* --- VFIO setup --- */

static void ahci_open(struct ahci_ctx *a, const char *group_path, const char *bdf) {
    memset(a, 0, sizeof *a);
    a->container = open("/dev/vfio/vfio", O_RDWR);
    if (a->container < 0) die("open /dev/vfio/vfio: %s", strerror(errno));
    if (ioctl(a->container, VFIO_GET_API_VERSION) != VFIO_API_VERSION) die("VFIO API mismatch");
    if (!ioctl(a->container, VFIO_CHECK_EXTENSION, VFIO_TYPE1_IOMMU)) die("no VFIO Type1");

    a->group = open(group_path, O_RDWR);
    if (a->group < 0) die("open %s: %s", group_path, strerror(errno));
    struct vfio_group_status gst = { .argsz = sizeof(gst) };
    if (ioctl(a->group, VFIO_GROUP_GET_STATUS, &gst) != 0) die("VFIO_GROUP_GET_STATUS");
    if (!(gst.flags & VFIO_GROUP_FLAGS_VIABLE)) die("VFIO group not viable");
    if (ioctl(a->group, VFIO_GROUP_SET_CONTAINER, &a->container) != 0) die("VFIO_GROUP_SET_CONTAINER");
    if (ioctl(a->container, VFIO_SET_IOMMU, VFIO_TYPE1_IOMMU) != 0) die("VFIO_SET_IOMMU");

    a->dev = ioctl(a->group, VFIO_GROUP_GET_DEVICE_FD, bdf);
    if (a->dev < 0) die("VFIO_GROUP_GET_DEVICE_FD %s: %s", bdf, strerror(errno));

    struct vfio_region_info cfg = { .argsz = sizeof(cfg), .index = VFIO_PCI_CONFIG_REGION_INDEX };
    if (ioctl(a->dev, VFIO_DEVICE_GET_REGION_INFO, &cfg) != 0) die("PCI config region");
    a->cfg_off = (off_t)cfg.offset;
    uint16_t pcicmd = 0;
    if (pread(a->dev, &pcicmd, sizeof pcicmd, a->cfg_off + 4) != 2) die("read PCI CMD");
    if ((pcicmd & 0x0002) == 0) {
        pcicmd |= 0x0002;
        if (pwrite(a->dev, &pcicmd, sizeof pcicmd, a->cfg_off + 4) != 2) die("write PCI CMD");
    }

    a->b.cl = alloc_locked(PAGE_SZ);
    a->b.fis = alloc_locked(PAGE_SZ);
    a->b.tbl = alloc_locked(PAGE_SZ);
    a->b.data_len = 32u * PAGE_SZ;
    a->b.data = alloc_locked(a->b.data_len);

    uint64_t iova = 0x20000000ull;
    a->b.iova_cl = iova;
    a->b.iova_fis = iova + PAGE_SZ;
    a->b.iova_tbl = iova + 2u * PAGE_SZ;
    a->b.iova_data = iova + 3u * PAGE_SZ;

    struct vfio_iommu_type1_dma_map map = { .argsz = sizeof(map), .flags = VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE };
    void *pgs[3] = { a->b.cl, a->b.fis, a->b.tbl };
    uint64_t iovas[3] = { a->b.iova_cl, a->b.iova_fis, a->b.iova_tbl };
    for (int i = 0; i < 3; i++) {
        map.vaddr = (uint64_t)pgs[i];
        map.iova = iovas[i];
        map.size = PAGE_SZ;
        if (ioctl(a->container, VFIO_IOMMU_MAP_DMA, &map) != 0) die("MAP_DMA pg %d: %s", i, strerror(errno));
    }
    map.vaddr = (uint64_t)a->b.data;
    map.iova = a->b.iova_data;
    map.size = a->b.data_len;
    if (ioctl(a->container, VFIO_IOMMU_MAP_DMA, &map) != 0) die("MAP_DMA data: %s", strerror(errno));

    struct vfio_region_info reg = { .argsz = sizeof(reg), .index = 5 };
    if (ioctl(a->dev, VFIO_DEVICE_GET_REGION_INFO, &reg) != 0) die("BAR5 region");
    if (!(reg.flags & VFIO_REGION_INFO_FLAG_MMAP) || reg.size < 0x400) die("BAR5 invalid");
    void *m = mmap(NULL, reg.size, PROT_READ | PROT_WRITE, MAP_SHARED, a->dev, (off_t)reg.offset);
    if (m == MAP_FAILED) die("mmap BAR5: %s", strerror(errno));
    a->bar = m;
    a->bar_size = reg.size;

    uint32_t cap = r32(a->bar, 0x00);
    uint32_t ghc = r32(a->bar, 0x04);
    a->clo = (int)((cap >> 24) & 1u);
    if (!(ghc & (1u << 31))) w32(a->bar, 0x04, ghc | (1u << 31));
    for (int p = 1; p < 6; p++) {
        if (r32(a->bar, AHCI_PORT0 + (uint32_t)p * AHCI_PORT_REG + 0x18) & 1u)
            die("another AHCI port (%d) is running; refusing ownership", p);
    }
    uint32_t sig = r32(a->bar, AHCI_PORT0 + 0x24);
    if (sig == SATA_SIG_ATAPI) die("port 0 is ATAPI (%08x); refusing!", sig);
    if (stop_port(a->bar, 0, a->clo) != 0) die("stop_port failed at init");
    if (program_lists(a->bar, 0, &a->b) != 0) die("program_lists failed at init");
    enable_bus_master(a->dev, a->cfg_off);
}

/* --- Selftest & sweep --- */

static int read_hex_file(const char *path, uint8_t *buf, size_t max_bytes) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    size_t n = fread(buf, 1, max_bytes, fp);
    fclose(fp);
    return (int)n;
}

static int run_selftest(const char *ch_path, const char *rs_path) {
    uint8_t topo[84];
    build_topo(topo, 1, 0xBEEF);
    const uint8_t exp_pins[32] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
    };
    if (topo[0] != 16 || topo[1] != 0xBE || topo[2] != 0xEF || topo[3] != 0)
        die("selftest: topo header mismatch");
    for (int i = 0; i < 16; i++) if (topo[4 + i] != 2) die("selftest: ce count mismatch");
    if (memcmp(topo + 20, exp_pins, 32) != 0) die("selftest: physical pins mismatch");
    for (int i = 52; i < 84; i++) if (topo[i] != 0) die("selftest: tail nonzero");

    static const uint8_t fk[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
    static const uint8_t fp[16] = {0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34};
    static const uint8_t fc[16] = {0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32};
    uint8_t rk[176], out[16];
    aes128_key_expand(fk, rk);
    aes128_encrypt_block(rk, fp, out);
    if (memcmp(out, fc, 16) != 0) die("selftest: FIPS-197 AES vector failed");

    if (ch_path && rs_path && g_has_unlock) {
        uint8_t ch[256], rs[256], my_rs[256];
        if (read_hex_file(ch_path, ch, 256) != 256 || read_hex_file(rs_path, rs, 256) != 256)
            die("selftest: could not read 256B challenge/response files");
        aes128_cbc_encrypt(g_unlock_key, g_unlock_iv, ch, my_rs, 256);
        if (memcmp(my_rs, rs, 256) != 0) die("selftest: 256B DiagUnlock AES mismatch");
        printf("selftest: FIPS-197 OK, 256B DiagUnlock AES EXACT MATCH, topo_phys OK\n");
    } else {
        printf("selftest: FIPS-197 OK, topo_phys OK\n");
    }
    return 0;
}

static int parse_wrong_sig(const uint8_t *buf, size_t len, uint16_t *sig_out) {
    static const char needle[] = "Wrong signature";
    size_t nlen = sizeof(needle) - 1;
    if (len < nlen + 4) return 0;
    for (size_t i = 0; i + nlen <= len; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) {
            const char *p = (const char *)(buf + i + nlen);
            const char *end = (const char *)(buf + len);
            while (p < end && (*p == ' ' || *p == '\t')) p++;
            if (p + 2 <= end && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
                p += 2;
                unsigned val = 0;
                int digits = 0;
                while (p < end) {
                    char c = *p;
                    if (c >= '0' && c <= '9') val = (val << 4) | (unsigned)(c - '0');
                    else if (c >= 'a' && c <= 'f') val = (val << 4) | (unsigned)(c - 'a' + 10);
                    else if (c >= 'A' && c <= 'F') val = (val << 4) | (unsigned)(c - 'A' + 10);
                    else break;
                    digits++; p++;
                }
                if (digits > 0) {
                    *sig_out = (uint16_t)(val & 0xffffu);
                    return 1;
                }
            }
        }
    }
    return 0;
}

static uint8_t tested_sigs[65536];

static void load_existing_jsonl(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    char line[1024];
    while (fgets(line, sizeof line, fp)) {
        if (!strstr(line, "\"WRONG_SIG\"")) continue;
        char *p = strstr(line, "\"sig_int\"");
        if (!p) continue;
        p = strchr(p, ':');
        if (!p) continue;
        long v = strtol(p + 1, NULL, 10);
        if (v >= 0 && v < 65536) tested_sigs[v] = 1;
    }
    fclose(fp);
}

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static void handle_hit(struct ahci_ctx *a, int uart_fd, const char *out_dir,
                       uint16_t sig16, uint8_t *uart_buf, size_t ulen, size_t ucap_max) {
    fprintf(stderr, "*** HIT_OR_CHANGED at 0x%04X! Leaving power ON! ***\n", sig16);
    uint64_t t0 = now_us();
    while (now_us() - t0 < 30000000ull && ulen < ucap_max) {
        struct pollfd pfd = { .fd = uart_fd, .events = POLLIN };
        if (poll(&pfd, 1, 100) > 0 && (pfd.revents & POLLIN)) {
            ssize_t r = read(uart_fd, uart_buf + ulen, ucap_max - ulen);
            if (r > 0) ulen += (size_t)r;
        }
    }
    char path[512];
    snprintf(path, sizeof path, "%s/vfio-hit-0x%04x-rx.txt", out_dir, sig16);
    FILE *fp = fopen(path, "wb");
    if (fp) {
        for (size_t i = 0; i < ulen; i++) {
            uint8_t c = uart_buf[i];
            fputc((c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c < 127)) ? c : '.', fp);
        }
        fclose(fp);
    }
    (void)a;
}

int main(int argc, char **argv) {
    int selftest = 0, test_comreset = 0;
    const char *ch_path = NULL, *rs_path = NULL;
    const char *vic_path = NULL;
    const char *group_path = NULL, *bdf = NULL;
    const char *out_jsonl = "./sig_sweep_results.jsonl";
    const char *layout = "phys";
    const char *key_hex = getenv("SF_UNLOCK_KEY");
    const char *iv_hex = getenv("SF_UNLOCK_IV");
    int start_sig = 0, count = 10, off_ms = 75;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) selftest = 1;
        else if (!strcmp(argv[i], "--test-comreset")) test_comreset = 1;
        else if (!strcmp(argv[i], "--vic") && i + 1 < argc) vic_path = argv[++i];
        else if (!strcmp(argv[i], "--relay-cmd") && i + 1 < argc) g_relay_cmd = argv[++i];
        else if (!strcmp(argv[i], "--unlock-key") && i + 1 < argc) key_hex = argv[++i];
        else if (!strcmp(argv[i], "--unlock-iv") && i + 1 < argc) iv_hex = argv[++i];
        else if (!strcmp(argv[i], "--aes-ch") && i + 1 < argc) ch_path = argv[++i];
        else if (!strcmp(argv[i], "--aes-rs") && i + 1 < argc) rs_path = argv[++i];
        else if (!strcmp(argv[i], "--group") && i + 1 < argc) group_path = argv[++i];
        else if (!strcmp(argv[i], "--bdf") && i + 1 < argc) bdf = argv[++i];
        else if (!strcmp(argv[i], "--out") && i + 1 < argc) out_jsonl = argv[++i];
        else if (!strcmp(argv[i], "--layout") && i + 1 < argc) layout = argv[++i];
        else if (!strcmp(argv[i], "--start") && i + 1 < argc) start_sig = (int)strtol(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--count") && i + 1 < argc) count = (int)strtol(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--off-ms") && i + 1 < argc) off_ms = (int)strtol(argv[++i], NULL, 0);
        else die("unknown arg: %s", argv[i]);
    }

    if (key_hex && iv_hex) {
        if (parse_hex16(key_hex, g_unlock_key) != 0 || parse_hex16(iv_hex, g_unlock_iv) != 0)
            die("unlock-key and unlock-iv must each be 32 hex chars");
        g_has_unlock = 1;
    }

    if (selftest) return run_selftest(ch_path, rs_path);
    if (!group_path || !bdf) die("Refusing to select a controller or group by default.");
    if (!vic_path) die("must pass --vic <mfb.vic>");
    if (!g_has_unlock) die("must pass --unlock-key and --unlock-iv (or SF_UNLOCK_KEY / SF_UNLOCK_IV)");

    int physical_order = !strcmp(layout, "phys") ? 1 : (!strcmp(layout, "asc") ? 0 : -1);
    if (physical_order < 0) die("--layout must be phys or asc");

    struct rlimit locked = { RLIM_INFINITY, RLIM_INFINITY };
    if (setrlimit(RLIMIT_MEMLOCK, &locked) != 0) die("setrlimit MEMLOCK: %s", strerror(errno));

    FILE *vfp = fopen(vic_path, "rb");
    if (!vfp) die("open VIC %s: %s", vic_path, strerror(errno));
    fseek(vfp, 0, SEEK_END);
    long vsz = ftell(vfp);
    fseek(vfp, 0, SEEK_SET);
    size_t vpad = (size_t)(((vsz + 511) / 512) * 512);
    uint8_t *vic = calloc(1, vpad);
    if (!vic || fread(vic, 1, (size_t)vsz, vfp) != (size_t)vsz) die("read VIC failed");
    fclose(vfp);

    load_existing_jsonl(out_jsonl);

    struct ahci_ctx a;
    ahci_open(&a, group_path, bdf);
    struct uart_ctx u;
    uart_attach(&u);

    char out_dir[512];
    strncpy(out_dir, out_jsonl, sizeof out_dir - 1);
    out_dir[sizeof out_dir - 1] = '\0';
    char *sl = strrchr(out_dir, '/');
    if (sl) *sl = '\0'; else strcpy(out_dir, ".");

    struct ident_info id;
    if (ata_identify(&a, &id, 1) != 0) {
        if (wait_rom_ready(&a, u.fd, u.port, off_ms, 1, &id) != 0)
            die("initial port 0 could not reach 306ABBR0");
    }
    if (!((!strcmp(id.model, "SandForce{200026BB}") && !strcmp(id.fw, "306ABBR0")) ||
          (!strcmp(id.model, "SandForce") && !strcmp(id.fw, "60AABBM0")))) {
        die("unexpected drive identity: %s / %s", id.model, id.fw);
    }
    printf("VFIO-AHCI ready: %s / %s (sectors=%" PRIu64 "), layout=%s, off_ms=%d, UART=%s\n",
           id.model, id.fw, id.sectors, layout, off_ms, u.port);
    fflush(stdout);

    if (test_comreset) {
        if (strcmp(id.fw, "60AABBM0") != 0) {
            if (strcmp(id.fw, "306ABBR0") != 0 &&
                wait_rom_ready(&a, u.fd, u.port, off_ms, 1, &id) != 0)
                die("test-comreset: failed reaching 306ABBR0");
            if (download_mfb_direct(&a, u.fd, vic, vpad) != 0)
                die("test-comreset: MFB boot failed");
        }
        if (diag_unlock(&a) != 0) die("test-comreset: DiagUnlock failed");

        uint8_t pl[512];
        build_c003_payload(pl, 1, 0x0000);
        memcpy(a.b.data, pl, 512);
        uart_drain(u.fd);
        uint8_t fis[20];
        make_sct_fis(fis, 0xB0, 0xD6, 0xE0, 1);
        if (ahci_submit_slot0(&a, fis, DIR_WRITE, 512) != 0)
            die("test-comreset: failed submitting C003");

        uint8_t ubuf[8192];
        size_t ulen = 0;
        uint16_t gsig = 0;
        int got_ws = 0;
        uint64_t tc = now_us();
        while (now_us() - tc < 3000000ull) {
            struct pollfd pfd = { .fd = u.fd, .events = POLLIN };
            if (poll(&pfd, 1, 1) > 0 && (pfd.revents & POLLIN) && ulen < sizeof ubuf) {
                ssize_t r = read(u.fd, ubuf + ulen, sizeof ubuf - ulen);
                if (r > 0) ulen += (size_t)r;
                if (parse_wrong_sig(ubuf, ulen, &gsig)) {
                    got_ws = 1;
                    break;
                }
            }
        }
        if (!got_ws) die("test-comreset: did not observe Wrong signature (ulen=%zu)", ulen);
        printf("test-comreset: MFB halted at Wrong signature (0x%04X); issuing COMRESET without power cut...\n", gsig);
        fflush(stdout);

        int recovered = 0;
        if (stop_port(a.bar, 0, a.clo) == 0 &&
            program_lists(a.bar, 0, &a.b) == 0 &&
            comreset(a.bar, 0, &a.b) == 0 &&
            ensure_port_started(a.bar, 0, &a.b) == 0) {
            uint64_t tr = now_us();
            while (now_us() - tr < 1500000ull) {
                if (ata_identify(&a, &id, 1) == 0) {
                    recovered = 1;
                    break;
                }
                usleep(50000);
            }
        }
        if (recovered) {
            printf("COMRESET RESULT: RECOVERED model=%s fw=%s\n", id.model, id.fw);
        } else {
            printf("COMRESET RESULT: FAILED (halted MFB did not recover without power cycle)\n");
        }
        fflush(stdout);

        if (wait_rom_ready(&a, u.fd, u.port, 1000, 1, &id) != 0)
            die("test-comreset: failed restoring clean 306ABBR0");
        uart_detach(&u);
        free(vic);
        return recovered ? 43 : 0;
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    int done = 0, consec_anom = 0;
    uint8_t uart_buf[32768];
    for (int s = start_sig; s < 65536 && done < count; s++) {
        if (g_stop) break;
        if (tested_sigs[s]) continue;
        uint16_t sig16 = (uint16_t)s;
        uint64_t t_iter = now_us();
        double mfb_ms = 0.0, unlock_ms = 0.0, c003_ms = 0.0, cycle_ms = 0.0;

        if (ata_identify(&a, &id, 1) != 0 || strcmp(id.fw, "60AABBM0") != 0) {
            if (strcmp(id.fw, "306ABBR0") != 0) {
                if (wait_rom_ready(&a, u.fd, u.port, off_ms, 1, &id) != 0)
                    die("failed restoring ROM before MFB");
            }
            uint64_t tm = now_us();
            if (download_mfb_direct(&a, u.fd, vic, vpad) != 0) {
                consec_anom++;
                fprintf(stderr, "MFB boot anomaly at 0x%04X (%d)\n", sig16, consec_anom);
                if (consec_anom >= 2) die("2 consecutive MFB anomalies");
                wait_rom_ready(&a, u.fd, u.port, 2000, 1, &id);
                s--;
                continue;
            }
            mfb_ms = (double)(now_us() - tm) / 1000.0;
        }

        uint64_t tu = now_us();
        if (diag_unlock(&a) != 0) {
            consec_anom++;
            fprintf(stderr, "DiagUnlock anomaly at 0x%04X (%d)\n", sig16, consec_anom);
            if (consec_anom >= 2) die("2 consecutive unlock anomalies");
            wait_rom_ready(&a, u.fd, u.port, 2000, 1, &id);
            s--;
            continue;
        }
        unlock_ms = (double)(now_us() - tu) / 1000.0;

        uint8_t pl[512];
        build_c003_payload(pl, physical_order, sig16);
        memcpy(a.b.data, pl, 512);
        uint64_t tc = now_us();
        uart_drain(u.fd);
        uint8_t fis[20];
        make_sct_fis(fis, 0xB0, 0xD6, 0xE0, 1);
        if (ahci_submit_slot0(&a, fis, DIR_WRITE, 512) != 0)
            die("failed submitting C003 slot 0");

        size_t ulen = 0;
        uint16_t got_sig = 0;
        int matched = 0, cmd_done = 0;
        while (now_us() - tc < 3000000ull) {
            struct pollfd pfd = { .fd = u.fd, .events = POLLIN };
            if (poll(&pfd, 1, 1) > 0 && (pfd.revents & POLLIN)) {
                if (ulen < sizeof uart_buf) {
                    ssize_t r = read(u.fd, uart_buf + ulen, sizeof uart_buf - ulen);
                    if (r > 0) ulen += (size_t)r;
                }
                if (parse_wrong_sig(uart_buf, ulen, &got_sig)) {
                    matched = 1;
                    break;
                }
            }
            if (!(r32(a.bar, AHCI_PORT0 + 0x38) & 1u)) {
                usleep(50000);
                while (poll(&pfd, 1, 5) > 0 && (pfd.revents & POLLIN) && ulen < sizeof uart_buf) {
                    ssize_t r = read(u.fd, uart_buf + ulen, sizeof uart_buf - ulen);
                    if (r <= 0) break;
                    ulen += (size_t)r;
                }
                if (parse_wrong_sig(uart_buf, ulen, &got_sig)) {
                    matched = 1;
                } else {
                    cmd_done = 1;
                }
                break;
            }
        }
        c003_ms = (double)(now_us() - tc) / 1000.0;

        if (!matched && (cmd_done || memmem(uart_buf, ulen, "Raw data:", 9))) {
            handle_hit(&a, u.fd, out_dir, sig16, uart_buf, ulen, sizeof uart_buf);
            uart_detach(&u);
            return 42;
        }

        if (!matched) {
            consec_anom++;
            fprintf(stderr, "ANOMALY at 0x%04X: no Wrong signature (ulen=%zu)\n", sig16, ulen);
            if (consec_anom >= 2) {
                wait_rom_ready(&a, u.fd, u.port, 2000, 1, &id);
                die("aborting after 2 consecutive ANOMALY outcomes");
            }
            wait_rom_ready(&a, u.fd, u.port, 2000, 1, &id);
            s--;
            continue;
        }

        uint64_t tcy = now_us();
        if (wait_rom_ready(&a, u.fd, u.port, off_ms, 1, &id) != 0)
            die("wait_rom_ready failed after 0x%04X", sig16);
        cycle_ms = (double)(now_us() - tcy) / 1000.0;
        double total_ms = (double)(now_us() - t_iter) / 1000.0;
        consec_anom = 0;
        done++;

        FILE *jfp = fopen(out_jsonl, "a");
        if (!jfp) die("open %s: %s", out_jsonl, strerror(errno));
        fprintf(jfp,
                "{\"sig_int\":%d,\"sig_hex\":\"0x%04x\",\"got_hex\":\"0x%04x\","
                "\"layout\":\"%s\",\"off_ms\":%d,\"mfb_ms\":%.1f,\"unlock_ms\":%.1f,"
                "\"c003_ms\":%.1f,\"cycle_ms\":%.1f,\"total_ms\":%.1f,\"status\":\"WRONG_SIG\"}\n",
                s, sig16, got_sig, layout, off_ms, mfb_ms, unlock_ms, c003_ms, cycle_ms, total_ms);
        fclose(jfp);

        printf("[%d/%d] 0x%04X -> WRONG_SIG (0x%04X) total=%.0fms (mfb=%.0f unlk=%.0f c003=%.0f cyc=%.0f)\n",
               done, count, sig16, got_sig, total_ms, mfb_ms, unlock_ms, c003_ms, cycle_ms);
        fflush(stdout);
    }

    uart_detach(&u);
    free(vic);
    return 0;
}
