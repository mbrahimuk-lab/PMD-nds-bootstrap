// PMD-Sky-Sync: Native 3DS WPA2 Wireless Save & Code Sync companion for PMDSkyHelper
// Protocol: PMDS (TCP port 49521, trusted LAN only)
// Safety: Never writes .sav without validating 128 KiB size, Primary + Backup 32-bit
//         word-sum checksums, and writing a verified timestamped backup first.

#include <3ds.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <malloc.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SOC_ALIGN       0x1000
#define SOC_BUFFERSIZE  0x100000

#define SYNC_PORT       49521
#define SAV_SIZE        0x20000
#define PRIMARY_START   0x00000
#define PRIMARY_END     0x0B65C
#define BACKUP_START    0x0C800
#define BACKUP_END      0x17E5C

#define CMD_PING        0x01
#define CMD_UPLOAD_SAV  0x02
#define CMD_PULL_CODES  0x03
#define CMD_PULL_SAV    0x04

#define RSP_PONG        0x81
#define RSP_ACK         0x82
#define RSP_CODES       0x83
#define RSP_SAV         0x84

static const char *SAVES_DIR    = "sdmc:/roms/nds/saves";
static const char *BACKUP_DIR   = "sdmc:/roms/nds/saves/PMDSkySync-backups";
static const char *APP_DIR      = "sdmc:/3ds/PMD-Sky-Sync";
static const char *IP_CONFIG    = "sdmc:/3ds/PMD-Sky-Sync/phone_ip.txt";
static const char *INBOX_PATH   = "sdmc:/3ds/PMD-Sky-Sync/inbox.txt";

static u32 *g_soc_buf = NULL;
static PrintConsole g_top, g_bottom;
static char g_sav_path[512] = "";
static unsigned char g_phone_ip[4] = {192, 168, 1, 68};

static void log_bottom(const char *msg) {
    consoleSelect(&g_bottom);
    printf("%s\n", msg);
    consoleSelect(&g_top);
}

static void ensure_dir(const char *path) {
    mkdir(path, 0777);
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void write_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static uint32_t calc_sky_checksum(const uint8_t *buf, size_t start, size_t end) {
    uint32_t sum = 0;
    for (size_t off = start + 4; off + 4 <= end; off += 4) {
        sum += read_u32_le(buf + off);
    }
    return sum;
}

static bool verify_sky_save_checksums(const uint8_t *buf, size_t len, bool *primary_ok, bool *backup_ok) {
    if (len != SAV_SIZE) {
        if (primary_ok) *primary_ok = false;
        if (backup_ok) *backup_ok = false;
        return false;
    }
    uint32_t p_stored = read_u32_le(buf + PRIMARY_START);
    uint32_t p_calc   = calc_sky_checksum(buf, PRIMARY_START, PRIMARY_END);
    uint32_t b_stored = read_u32_le(buf + BACKUP_START);
    uint32_t b_calc   = calc_sky_checksum(buf, BACKUP_START, BACKUP_END);
    bool p_ok = (p_stored == p_calc);
    bool b_ok = (b_stored == b_calc);
    if (primary_ok) *primary_ok = p_ok;
    if (backup_ok) *backup_ok = b_ok;
    return p_ok && b_ok;
}

static bool has_ci_substr(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    if (!nlen) return true;
    for (const char *p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            char a = p[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) break;
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

static bool find_sky_sav(void) {
    g_sav_path[0] = '\0';
    DIR *dir = opendir(SAVES_DIR);
    if (!dir) return false;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        const char *name = ent->d_name;
        size_t len = strlen(name);
        if (len < 5) continue;
        if (strcmp(name + len - 4, ".sav") != 0 && strcmp(name + len - 4, ".SAV") != 0) continue;
        if (has_ci_substr(name, "explorers of sky") || has_ci_substr(name, "c2sp")) {
            snprintf(g_sav_path, sizeof(g_sav_path), "%s/%s", SAVES_DIR, name);
            closedir(dir);
            return true;
        }
    }
    closedir(dir);
    return false;
}

static void load_saved_ip(void) {
    FILE *f = fopen(IP_CONFIG, "r");
    if (!f) return;
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (fscanf(f, "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
        a <= 255 && b <= 255 && c <= 255 && d <= 255) {
        g_phone_ip[0] = (unsigned char)a;
        g_phone_ip[1] = (unsigned char)b;
        g_phone_ip[2] = (unsigned char)c;
        g_phone_ip[3] = (unsigned char)d;
    }
    fclose(f);
}

static void save_phone_ip(void) {
    ensure_dir("sdmc:/3ds");
    ensure_dir(APP_DIR);
    FILE *f = fopen(IP_CONFIG, "w");
    if (!f) return;
    fprintf(f, "%u.%u.%u.%u\n", g_phone_ip[0], g_phone_ip[1], g_phone_ip[2], g_phone_ip[3]);
    fclose(f);
}

static bool is_private_ipv4(const unsigned char ip[4]) {
    if (ip[0] == 10) return true;
    if (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) return true;
    if (ip[0] == 192 && ip[1] == 168) return true;
    return false;
}

static bool wait_socket(int fd, short events, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;
    int r = poll(&pfd, 1, timeout_ms);
    if (r <= 0) return false;
    if (pfd.revents & (POLLERR | POLLNVAL)) return false;
    return (pfd.revents & events) != 0;
}

static bool send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        if (!wait_socket(fd, POLLOUT, 5000)) return false;
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static bool recv_all(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        if (!wait_socket(fd, POLLIN, 5000)) return false;
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return false;
        got += (size_t)n;
    }
    return true;
}

static int connect_phone(void) {
    if (!is_private_ipv4(g_phone_ip)) {
        log_bottom("ERR: Choose a private LAN IPv4.");
        return -1;
    }
    save_phone_ip();

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        log_bottom("ERR: socket() failed.");
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(SYNC_PORT);
    memcpy(&addr.sin_addr.s_addr, g_phone_ip, 4);

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        if (errno != EINPROGRESS && errno != EWOULDBLOCK) {
            int err = errno;
            close(fd);
            char msg[96];
            snprintf(msg, sizeof(msg), "ERR: connect failed (errno=%d)", err);
            log_bottom(msg);
            log_bottom("Open Tools -> 3DS Sync -> Start!");
            return -1;
        }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, 5000);
        if (pr <= 0) {
            close(fd);
            log_bottom("ERR: Timed out reaching :49521");
            log_bottom("Open Tools -> 3DS Sync -> Start!");
            return -1;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            close(fd);
            char msg[96];
            snprintf(msg, sizeof(msg), "ERR: Refused/closed (rev=0x%x)", (unsigned)pfd.revents);
            log_bottom(msg);
            log_bottom("Keep iPhone awake on 3DS Sync!");
            return -1;
        }
    }
    return fd;
}

static bool send_frame(int fd, uint8_t cmd, const void *payload, uint32_t len) {
    uint8_t hdr[12];
    hdr[0] = 'P'; hdr[1] = 'M'; hdr[2] = 'D'; hdr[3] = 'S';
    hdr[4] = cmd; hdr[5] = 0; hdr[6] = 0; hdr[7] = 0;
    write_u32_le(hdr + 8, len);
    if (!send_all(fd, hdr, sizeof(hdr))) return false;
    if (len > 0 && payload != NULL) {
        if (!send_all(fd, payload, len)) return false;
    }
    return true;
}

static bool recv_frame(int fd, uint8_t *out_cmd, uint8_t **out_buf, uint32_t *out_len, uint32_t max_len) {
    uint8_t hdr[12];
    if (!recv_all(fd, hdr, sizeof(hdr))) return false;
    if (memcmp(hdr, "PMDS", 4) != 0) return false;
    uint8_t cmd = hdr[4];
    uint32_t len = read_u32_le(hdr + 8);
    if (len > max_len) return false;

    uint8_t *data = NULL;
    if (len > 0) {
        data = (uint8_t *)malloc(len + 1);
        if (!data) return false;
        if (!recv_all(fd, data, len)) {
            free(data);
            return false;
        }
        data[len] = 0;
    }
    *out_cmd = cmd;
    *out_buf = data;
    *out_len = len;
    return true;
}

static void action_ping(void) {
    log_bottom("[PING] Connecting to iPhone...");
    int fd = connect_phone();
    if (fd < 0) return;

    uint8_t cmd = 0;
    uint8_t *buf = NULL;
    uint32_t len = 0;
    if (send_frame(fd, CMD_PING, NULL, 0) && recv_frame(fd, &cmd, &buf, &len, 256) && cmd == RSP_PONG) {
        char line[128];
        snprintf(line, sizeof(line), "OK: Connected (%s)", buf ? (char *)buf : "PONG");
        log_bottom(line);
    } else {
        log_bottom("ERR: Ping failed.");
    }
    free(buf);
    close(fd);
}

static void action_upload_sav(void) {
    if (!g_sav_path[0] && !find_sky_sav()) {
        log_bottom("ERR: No Explorers of Sky .sav found.");
        return;
    }
    FILE *f = fopen(g_sav_path, "rb");
    if (!f) {
        log_bottom("ERR: Could not open .sav file.");
        return;
    }
    uint8_t *sav = (uint8_t *)malloc(SAV_SIZE);
    if (!sav) {
        fclose(f);
        log_bottom("ERR: Out of memory.");
        return;
    }
    size_t n = fread(sav, 1, SAV_SIZE, f);
    fclose(f);
    if (n != SAV_SIZE) {
        free(sav);
        log_bottom("ERR: .sav is not 128 KiB (131072 B).");
        return;
    }

    bool p_ok = false, b_ok = false;
    verify_sky_save_checksums(sav, n, &p_ok, &b_ok);
    char checkLine[96];
    snprintf(checkLine, sizeof(checkLine), "[SAV] Primary:%s Backup:%s", p_ok ? "OK" : "BAD", b_ok ? "OK" : "BAD");
    log_bottom(checkLine);

    int fd = connect_phone();
    if (fd < 0) {
        free(sav);
        return;
    }

    log_bottom("[SAV] Sending 128 KiB to iPhone...");
    uint8_t cmd = 0;
    uint8_t *rsp = NULL;
    uint32_t rsp_len = 0;
    if (send_frame(fd, CMD_UPLOAD_SAV, sav, SAV_SIZE) &&
        recv_frame(fd, &cmd, &rsp, &rsp_len, 1024) &&
        cmd == RSP_ACK) {
        log_bottom(rsp ? (char *)rsp : "OK: Uploaded .sav to iPhone.");
    } else {
        log_bottom("ERR: Upload failed.");
    }

    free(rsp);
    free(sav);
    close(fd);
}

static void action_pull_codes(void) {
    log_bottom("[CODES] Pulling saved codes...");
    int fd = connect_phone();
    if (fd < 0) return;

    uint8_t cmd = 0;
    uint8_t *rsp = NULL;
    uint32_t rsp_len = 0;
    if (send_frame(fd, CMD_PULL_CODES, NULL, 0) &&
        recv_frame(fd, &cmd, &rsp, &rsp_len, 32768) &&
        cmd == RSP_CODES) {
        ensure_dir("sdmc:/3ds");
        ensure_dir(APP_DIR);
        if (rsp && rsp_len > 0) {
            FILE *out = fopen(INBOX_PATH, "wb");
            if (out) {
                fwrite(rsp, 1, rsp_len, out);
                fclose(out);
            }
            consoleSelect(&g_bottom);
            consoleClear();
            printf("--- SAVED CODES FROM IPHONE ---\n");
            fwrite(rsp, 1, rsp_len > 900 ? 900 : rsp_len, stdout);
            printf("\nSaved to 3ds/PMD-Sky-Sync/inbox.txt\n");
            consoleSelect(&g_top);
        } else {
            log_bottom("No saved codes on iPhone yet.");
        }
    } else {
        log_bottom("ERR: Could not pull codes.");
    }

    free(rsp);
    close(fd);
}

static void action_pull_sav_restore(void) {
    if (!g_sav_path[0] && !find_sky_sav()) {
        log_bottom("ERR: No existing .sav to back up.");
        return;
    }
    log_bottom("[RESTORE] Requesting staged .sav...");
    int fd = connect_phone();
    if (fd < 0) return;

    uint8_t cmd = 0;
    uint8_t *incoming = NULL;
    uint32_t len = 0;
    if (!send_frame(fd, CMD_PULL_SAV, NULL, 0) ||
        !recv_frame(fd, &cmd, &incoming, &len, SAV_SIZE) ||
        cmd != RSP_SAV) {
        log_bottom("ERR: Restore request failed.");
        free(incoming);
        close(fd);
        return;
    }
    close(fd);

    if (len == 0 || !incoming) {
        log_bottom("Nothing staged on iPhone.");
        free(incoming);
        return;
    }
    if (len != SAV_SIZE) {
        log_bottom("ABORT: Incoming .sav != 128 KiB.");
        free(incoming);
        return;
    }

    bool p_ok = false, b_ok = false;
    if (!verify_sky_save_checksums(incoming, len, &p_ok, &b_ok)) {
        log_bottom("ABORT: Invalid Primary/Backup CRC!");
        free(incoming);
        return;
    }

    // Mandatory verified timestamped backup of current .sav BEFORE any write
    FILE *orig = fopen(g_sav_path, "rb");
    if (!orig) {
        log_bottom("ABORT: Cannot read current .sav.");
        free(incoming);
        return;
    }
    uint8_t *orig_buf = (uint8_t *)malloc(SAV_SIZE);
    if (!orig_buf) {
        fclose(orig);
        free(incoming);
        log_bottom("ABORT: Out of memory for backup.");
        return;
    }
    size_t orig_n = fread(orig_buf, 1, SAV_SIZE, orig);
    fclose(orig);

    ensure_dir(BACKUP_DIR);
    char bak_path[512];
    snprintf(bak_path, sizeof(bak_path), "%s/backup-%lu.sav.bak", BACKUP_DIR, (unsigned long)time(NULL));
    FILE *bak = fopen(bak_path, "wb");
    if (!bak || fwrite(orig_buf, 1, orig_n, bak) != orig_n) {
        if (bak) fclose(bak);
        free(orig_buf);
        free(incoming);
        log_bottom("ABORT: Backup write failed!");
        return;
    }
    fclose(bak);
    free(orig_buf);
    log_bottom("Backup saved to PMDSkySync-backups");

    FILE *dst = fopen(g_sav_path, "wb");
    if (!dst || fwrite(incoming, 1, SAV_SIZE, dst) != SAV_SIZE) {
        if (dst) fclose(dst);
        free(incoming);
        log_bottom("ERR: .sav write failed! Use backup.");
        return;
    }
    fclose(dst);
    free(incoming);
    log_bottom("OK: Verified .sav restored safely!");
}

static void draw_top(int selected, const char *local_ip) {
    consoleSelect(&g_top);
    printf("\x1b[1;1H");
    printf("=== PMD Sky Wireless Sync (3DS) ===\n");
    printf("3DS Wi-Fi : %-16s\n\n", local_ip);

    printf("iPhone IPv4 (TCP %d):\n", SYNC_PORT);
    printf("  %03u.%03u.%03u.%03u\n  ",
           g_phone_ip[0], g_phone_ip[1], g_phone_ip[2], g_phone_ip[3]);
    for (int i = 0; i < 4; ++i) {
        printf(i == selected ? "^^^ " : "    ");
    }
    printf("\n\n");

    printf("Save: %.38s\n\n", g_sav_path[0] ? g_sav_path : "(Not found in roms/nds/saves)");
    printf("D-Pad  : Edit iPhone IPv4\n");
    printf("  [B]  : Ping iPhone\n");
    printf("  [A]  : Upload .sav -> iPhone (Read-Only)\n");
    printf("  [X]  : Pull Saved Codes <- iPhone\n");
    printf("  [Y]  : Restore Staged .sav <- iPhone\n");
    printf("START  : Exit\n");
}

int main(int argc, char **argv) {
    (void)argc;
    (void)argv;

    gfxInitDefault();
    consoleInit(GFX_TOP, &g_top);
    consoleInit(GFX_BOTTOM, &g_bottom);

    g_soc_buf = (u32 *)memalign(SOC_ALIGN, SOC_BUFFERSIZE);
    bool soc_ready = (g_soc_buf != NULL && socInit(g_soc_buf, SOC_BUFFERSIZE) == 0);

    load_saved_ip();
    find_sky_sav();

    struct in_addr local_addr;
    local_addr.s_addr = soc_ready ? (uint32_t)gethostid() : 0;
    char local_ip[32];
    if (soc_ready && local_addr.s_addr != 0) {
        snprintf(local_ip, sizeof(local_ip), "%s", inet_ntoa(local_addr));
    } else {
        snprintf(local_ip, sizeof(local_ip), "No Wi-Fi");
    }

    log_bottom("PMD-Sky-Sync ready (normal 3DS WPA2).");
    if (!soc_ready) {
        log_bottom("ERR: socInit failed. Check 3DS Wi-Fi.");
    }

    int selected = 3;
    draw_top(selected, local_ip);

    while (aptMainLoop()) {
        hidScanInput();
        u32 kDown = hidKeysDown();
        u32 kRep  = hidKeysDownRepeat();

        if (kDown & KEY_START) break;

        bool redraw = false;
        if (kDown & KEY_LEFT)  { selected = (selected + 3) % 4; redraw = true; }
        if (kDown & KEY_RIGHT) { selected = (selected + 1) % 4; redraw = true; }
        if (kRep  & KEY_UP)    { ++g_phone_ip[selected]; redraw = true; }
        if (kRep  & KEY_DOWN)  { --g_phone_ip[selected]; redraw = true; }

        if (soc_ready) {
            if (kDown & KEY_B) action_ping();
            if (kDown & KEY_A) action_upload_sav();
            if (kDown & KEY_X) action_pull_codes();
            if (kDown & KEY_Y) action_pull_sav_restore();
        }

        if (redraw) draw_top(selected, local_ip);

        gfxFlushBuffers();
        gfxSwapBuffers();
        gspWaitForVBlank();
    }

    if (soc_ready) socExit();
    free(g_soc_buf);
    gfxExit();
    return 0;
}
