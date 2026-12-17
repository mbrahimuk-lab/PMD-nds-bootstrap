"""
PMDSkyHelper ARM7 telemetry + automatic TWL WPA2 PMD2 Live Link overlay patch.

Patches upstream nds-bootstrap (pinned 754e9dc):
  1. retail/cardenginei/arm7/source/cardengine.c:
       - Compiler-allocated pmd_frame_count, guarded PMD1/PMD2 snapshot builders,
         stack-lean pmd_stats_label, and lightweight (~300 B) loader/hooks for the
         standalone TWL WPA2 Live Link overlay at 0x0DF60000 (3DS C2SP only).
  2. retail/cardenginei/arm7/source/inGameMenu.c:
       - X toggles banner between Dungeon Stats and Live Link Wi-Fi status;
         Y toggles Live Link ON/OFF; SELECT forces clean reconnect.
  3. retail/cardenginei/arm9_igm/source/inGameMenu.c:
       - Invalidates ARM9 D-cache for igmText.version + igmText.ndsBootstrap
         before drawing main menu so live ARM7 status updates appear immediately.
  4. retail/arm9/source/conf_sd.cpp:
       - For 3DS + C2SP, loads nitro:/pmd_wifi.bin and sd:/3ds/PMD-Sky-Sync/phone_ip.txt
         into unused TWL pagefile.sys slot 0x5A0000 (64 KiB).
  5. retail/bootloaderi/source/arm7/hook_arm9.c:
       - For 3DS + C2SP, caps the 32 MiB ROM cache strictly below 0x0DF60000 so
         0x0DF60000..0x0DF7FFFF (128 KiB) is permanently reserved for the overlay.
"""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent

TARGET_CE7      = ROOT / "retail/cardenginei/arm7/source/cardengine.c"
TARGET_IGM7     = ROOT / "retail/cardenginei/arm7/source/inGameMenu.c"
TARGET_IGM9     = ROOT / "retail/cardenginei/arm9_igm/source/inGameMenu.c"
TARGET_CONF     = ROOT / "retail/arm9/source/conf_sd.cpp"
TARGET_HOOK9    = ROOT / "retail/bootloaderi/source/arm7/hook_arm9.c"

MARKER = "PMD_TELEMETRY_FRAME_COUNTER_V2"
WIFI_MARKER = "PMD_WIFI_OVERLAY_V1"

HEADER = re.compile(
    r"\bvoid\s+myIrqHandlerVBlank\s*"
    r"\(\s*(?:void\s*)?\)\s*\{",
    re.MULTILINE
)

TELEMETRY = """
/* PMD_TELEMETRY_FRAME_COUNTER_V2 */
/* PMD_WIFI_OVERLAY_V1 */

/* Storage owned by this compiled component. */
static volatile unsigned int pmd_frame_count
    __attribute__((section(".data.pmd_frame_count"))) = 0;

static void pmd_telemetry_tick(void)
{
    pmd_frame_count++;
}

#ifndef TWLSDK
static unsigned char pmd_saved_version[sizeof(igmText->version)];
static unsigned char pmd_saved_banner[sizeof(igmText->ndsBootstrap)];
static bool pmd_showing;

typedef bool (*pmd_pkt_v2_fn_t)(unsigned char *out288);
typedef void (*pmd_wifi_tick_fn_t)(u32 frame, pmd_pkt_v2_fn_t pkt_fn);
typedef void (*pmd_wifi_ctrl_fn_t)(u32 cmd, unsigned char *status14);

typedef struct {
    u32 magic;
    u32 version;
    u32 bss_start;
    u32 bss_end;
    u8  phone_ip[4];
    u16 phone_port;
    u16 flags;
    pmd_wifi_tick_fn_t fn_tick;
    pmd_wifi_ctrl_fn_t fn_ctrl;
} PmdWifiOverlayHdr;

static bool pmd_wifi_ready;
static bool pmd_banner_wifi;
static u32  pmd_prev_keys;

static void pmd_put_u16(unsigned char *p, unsigned int v)
{
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
}

/* EU overlay 29 and dungeon.h, see TELEMETRY.md. Never follow a game-supplied address. */
static __attribute__((noinline, noclone)) bool pmd_packet(unsigned char *out)
{
    const volatile unsigned int *working = (const volatile unsigned int *)0x02354138;
    const volatile unsigned int *master = (const volatile unsigned int *)0x0235413C;
    const unsigned int base = 0x021BA674;
    if (*working != base || *master != base) return false;
    const volatile unsigned short *pair = (const volatile unsigned short *)(base + 0x748);
    unsigned short sample = *pair;
    unsigned int id = sample & 255, floor = sample >> 8;
    if (!id || id > 212 || id == 105 || id == 106 || (id >= 171 && id <= 173)
        || !floor || floor > 99 || *pair != sample || *working != base || *master != base)
        return false;
    unsigned int frame = pmd_frame_count;
    out[0] = 'P'; out[1] = 'M'; out[2] = 'D'; out[3] = '1';
    for (int i = 0; i < 4; ++i) out[4+i] = frame >> (8*i);
    out[8] = id;
    out[9] = floor;
    return true;
}

/* Guarded 288-byte PMD2 snapshot builder (caller supplies 288-byte buffer; zero BSS/stack bloat). */
static __attribute__((used, noinline, noclone)) bool pmd_packet_v2(unsigned char *out)
{
    const volatile unsigned int *working = (const volatile unsigned int *)0x02354138;
    const volatile unsigned int *master = (const volatile unsigned int *)0x0235413C;
    const unsigned int base = 0x021BA674;
    if (*working != base || *master != base) return false;
    const volatile unsigned short *pair = (const volatile unsigned short *)(base + 0x748);
    unsigned short sample = *pair;
    unsigned int id = sample & 255, floor = sample >> 8;
    if (!id || id > 212 || id == 105 || id == 106 || (id >= 171 && id <= 173)
        || !floor || floor > 99)
        return false;

    for (unsigned int i = 0; i < 288; ++i) out[i] = 0;
    unsigned int frame = pmd_frame_count;
    out[0] = 'P'; out[1] = 'M'; out[2] = 'D'; out[3] = '2';
    for (int i = 0; i < 4; ++i) out[4 + i] = (unsigned char)(frame >> (8 * i));
    out[8] = (unsigned char)id;
    out[9] = (unsigned char)floor;
    out[12] = 0xFF; out[13] = 0xFF;
    out[14] = 0xFF; out[15] = 0xFF;

    unsigned int party_count = 0;
    for (unsigned int m = 0; m < 20 && party_count < 4; ++m) {
        unsigned int maddr = base + 0x7F4 + m * 0x240;
        unsigned int species = *(const volatile unsigned short *)(maddr + 0x002);
        unsigned int not_team = *(const volatile unsigned char *)(maddr + 0x006);
        unsigned int is_leader = *(const volatile unsigned char *)(maddr + 0x007);
        unsigned int level = *(const volatile unsigned char *)(maddr + 0x00A);
        int hp = *(const volatile short *)(maddr + 0x010);
        int max_hp_stat = *(const volatile short *)(maddr + 0x012);
        int max_hp_boost = *(const volatile short *)(maddr + 0x016);
        int max_hp = max_hp_stat + max_hp_boost;
        int belly = *(const volatile short *)(maddr + 0x146);
        int max_belly = *(const volatile short *)(maddr + 0x14A);

        if (not_team != 0 || species == 0 || species > 1154 || level == 0 || level > 100)
            continue;
        if (hp < 0) hp = 0;
        if (hp > 999) hp = 999;
        if (max_hp < hp) max_hp = hp;
        if (max_hp > 999) max_hp = 999;
        if (belly < 0) belly = 0;
        if (belly > 200) belly = 200;
        if (max_belly < belly) max_belly = belly;
        if (max_belly > 200) max_belly = 200;

        unsigned char *slot = out + 16 + party_count * 12;
        pmd_put_u16(slot + 0, species);
        slot[2] = (unsigned char)level;
        slot[3] = (unsigned char)((is_leader ? 1 : 0) | (hp == 0 ? 2 : 0));
        pmd_put_u16(slot + 4, (unsigned int)hp);
        pmd_put_u16(slot + 6, (unsigned int)max_hp);
        pmd_put_u16(slot + 8, (unsigned int)belly);
        pmd_put_u16(slot + 10, (unsigned int)max_belly);
        party_count++;

        if (is_leader) {
            unsigned int eaddr = base + 0x12DCC + m * 0xB8;
            unsigned int etype = *(const volatile unsigned int *)(eaddr + 0x000);
            int px = *(const volatile short *)(eaddr + 0x004);
            int py = *(const volatile short *)(eaddr + 0x006);
            if (etype == 1 && px >= 0 && px < 56 && py >= 0 && py < 32) {
                out[12] = (unsigned char)px;
                out[13] = (unsigned char)py;
            }
        }
    }

    unsigned int flags = (party_count > 0 ? 1u : 0u) | 2u;
    out[11] = (unsigned char)party_count;

    for (unsigned int y = 0; y < 32; ++y) {
        for (unsigned int x = 0; x < 56; ++x) {
            unsigned int taddr = base + 0x40E0 + (y * 56 + x) * 20;
            unsigned short terrain = *(const volatile unsigned short *)(taddr + 0x000);
            unsigned short vis = *(const volatile unsigned short *)(taddr + 0x002);
            if ((terrain & 3u) != 0 && (vis & 3u) != 0) {
                unsigned int bit = y * 56 + x;
                out[64 + (bit >> 3)] |= (unsigned char)(1u << (bit & 7u));
            }
        }
    }

    int sx = *(const volatile short *)(base + 0xCCE4);
    int sy = *(const volatile short *)(base + 0xCCE6);
    if (sx >= 0 && sx < 56 && sy >= 0 && sy < 32) {
        unsigned int staddr = base + 0x40E0 + ((unsigned int)sy * 56 + (unsigned int)sx) * 20;
        unsigned short svis = *(const volatile unsigned short *)(staddr + 0x002);
        if ((svis & 3u) != 0) {
            out[14] = (unsigned char)sx;
            out[15] = (unsigned char)sy;
            flags |= 4u;
        }
    }

    if (*pair != sample || *working != base || *master != base)
        return false;

    out[10] = (unsigned char)flags;
    return true;
}

static __attribute__((noinline, noclone)) void pmd_label(unsigned char *out)
{
    unsigned char packet[10];
    bool valid = pmd_packet(packet);
    unsigned int value = pmd_frame_count;
    out[0] = 'V';
    for (int i = 10; i >= 1; --i) {
        out[i] = '0' + value % 10;
        value /= 10;
    }
    out[11] = ' '; out[12] = 'D'; out[16] = 'F'; out[19] = 0;
    out[13] = valid ? '0' + packet[8] / 100 : '-';
    out[14] = valid ? '0' + packet[8] / 10 % 10 : '-';
    out[15] = valid ? '0' + packet[8] % 10 : '-';
    out[17] = valid ? '0' + packet[9] / 10 : '-';
    out[18] = valid ? '0' + packet[9] % 10 : '-';
}

/* Stack-lean 13-char + NUL summary ("P4 H122 T0128") for igmText->ndsBootstrap. */
static __attribute__((used, noinline, noclone)) void pmd_stats_label(unsigned char *out)
{
    const volatile unsigned int *working = (const volatile unsigned int *)0x02354138;
    const volatile unsigned int *master = (const volatile unsigned int *)0x0235413C;
    const unsigned int base = 0x021BA674;
    out[0] = 'P'; out[1] = '-'; out[2] = ' ';
    out[3] = 'H'; out[4] = '-'; out[5] = '-'; out[6] = '-'; out[7] = ' ';
    out[8] = 'T'; out[9] = '-'; out[10] = '-'; out[11] = '-'; out[12] = '-';
    out[13] = 0;
    if (*working != base || *master != base) return;
    const volatile unsigned short *pair = (const volatile unsigned short *)(base + 0x748);
    unsigned short sample = *pair;
    unsigned int id = sample & 255, floor = sample >> 8;
    if (!id || id > 212 || id == 105 || id == 106 || (id >= 171 && id <= 173)
        || !floor || floor > 99)
        return;

    unsigned int party = 0, leader_hp = 0;
    bool found_leader = false;
    for (unsigned int m = 0; m < 20 && party < 4; ++m) {
        unsigned int maddr = base + 0x7F4 + m * 0x240;
        unsigned int species = *(const volatile unsigned short *)(maddr + 0x002);
        unsigned int not_team = *(const volatile unsigned char *)(maddr + 0x006);
        unsigned int is_leader = *(const volatile unsigned char *)(maddr + 0x007);
        unsigned int level = *(const volatile unsigned char *)(maddr + 0x00A);
        if (not_team != 0 || species == 0 || species > 1154 || level == 0 || level > 100)
            continue;
        int hp = *(const volatile short *)(maddr + 0x010);
        if (hp < 0) hp = 0;
        if (hp > 999) hp = 999;
        if (is_leader || !found_leader) {
            leader_hp = (unsigned int)hp;
            if (is_leader) found_leader = true;
        }
        party++;
    }

    unsigned int tiles = 0;
    for (unsigned int i = 0; i < 32 * 56; ++i) {
        unsigned int taddr = base + 0x40E0 + i * 20;
        unsigned short terrain = *(const volatile unsigned short *)(taddr + 0x000);
        unsigned short vis = *(const volatile unsigned short *)(taddr + 0x002);
        if ((terrain & 3u) != 0 && (vis & 3u) != 0) tiles++;
    }

    if (*pair != sample || *working != base || *master != base) return;

    out[1] = (unsigned char)('0' + party);
    out[4] = (unsigned char)('0' + (leader_hp / 100) % 10);
    out[5] = (unsigned char)('0' + (leader_hp / 10) % 10);
    out[6] = (unsigned char)('0' + leader_hp % 10);
    out[9] = (unsigned char)('0' + (tiles / 1000) % 10);
    out[10] = (unsigned char)('0' + (tiles / 100) % 10);
    out[11] = (unsigned char)('0' + (tiles / 10) % 10);
    out[12] = (unsigned char)('0' + tiles % 10);
}

static void pmd_wifi_load_overlay(void)
{
    if (pmd_wifi_ready || consoleModel == 0 || strncmp(ndsHeader->gameCode, "C2SP", 4) != 0)
        return;
    if (fileRead((char*)0x0DF60000, &pageFile, 0x5A0000, 0x10000) < 32)
        return;
    const PmdWifiOverlayHdr *h = (const PmdWifiOverlayHdr *)0x0DF60000;
    if (h->magic != 0x57444D50u || h->version != 1u ||
        h->bss_start < 0x0DF60000u || h->bss_end > 0x0DF80000u ||
        h->bss_end < h->bss_start || !h->fn_tick || !h->fn_ctrl)
        return;
    toncset((u8*)h->bss_start, 0, h->bss_end - h->bss_start);
    pmd_wifi_ready = true;
}

static void pmd_wifi_vblank_step(void)
{
    if (!pmd_wifi_ready || saveTimer != 0 || wifiIrq || REG_WIFIIRQ != 0)
        return;
    const PmdWifiOverlayHdr *h = (const PmdWifiOverlayHdr *)0x0DF60000;
    h->fn_tick(pmd_frame_count, pmd_packet_v2);
}

void pmd_menu_poll(u32 keys, volatile int *refresh, vu32 *statusWord)
{
    if (!pmd_showing) return;
    u32 pressed = keys & ~pmd_prev_keys;
    pmd_prev_keys = keys;
    const PmdWifiOverlayHdr *h = (const PmdWifiOverlayHdr *)0x0DF60000;
    bool redraw = false;

    if (pressed & BIT(10)) { /* KEY_X: toggle Stats <-> Wi-Fi Live Link banner */
        pmd_banner_wifi = !pmd_banner_wifi;
        if (pmd_banner_wifi && pmd_wifi_ready) {
            h->fn_ctrl(0u, igmText->ndsBootstrap);
        } else {
            pmd_stats_label(igmText->ndsBootstrap);
        }
        redraw = true;
    } else if (pmd_banner_wifi && pmd_wifi_ready && (pressed & BIT(11))) { /* KEY_Y: ON/OFF */
        h->fn_ctrl(1u, igmText->ndsBootstrap);
        redraw = true;
    } else if (pmd_banner_wifi && pmd_wifi_ready && (pressed & BIT(2))) { /* KEY_SELECT: reconnect */
        h->fn_ctrl(2u, igmText->ndsBootstrap);
        redraw = true;
    }

    if (pmd_banner_wifi && pmd_wifi_ready) {
        pmd_frame_count++;
        pmd_wifi_vblank_step();
        if (refresh && *refresh == 0) {
            h->fn_ctrl(0u, igmText->ndsBootstrap);
            redraw = true;
        }
    }

    if (redraw && statusWord) {
        *statusWord ^= (1u << 31);
    }
}
#endif
"""

LOAD = "fileRead((char*)igmLocation, &pageFile, 0, INGAME_MENU_BUFFER_SIZE);"
STORE = "fileWrite((char*)igmLocation, &pageFile, 0, INGAME_MENU_BUFFER_SIZE);"
DISPLAY = """
#ifndef TWLSDK
    pmd_showing = (menuBytes == INGAME_MENU_BUFFER_SIZE &&
                   !strncmp(ndsHeader->gameCode, "C2SP", 4) &&
                   !strncmp((char*)igmText->ndsBootstrap, "nds-bootstrap", 13));
    if (pmd_showing) {
        pmd_prev_keys = 0xFFFFFFFFu;
        for (unsigned i = 0; i < sizeof(pmd_saved_version); ++i)
            pmd_saved_version[i] = igmText->version[i];
        for (unsigned i = 0; i < sizeof(pmd_saved_banner); ++i)
            pmd_saved_banner[i] = igmText->ndsBootstrap[i];
        pmd_label(igmText->version);
        if (pmd_banner_wifi && pmd_wifi_ready) {
            const PmdWifiOverlayHdr *h = (const PmdWifiOverlayHdr *)0x0DF60000;
            h->fn_ctrl(0u, igmText->ndsBootstrap);
        } else {
            pmd_stats_label(igmText->ndsBootstrap);
        }
    }
#endif
"""
RESTORE = """
#ifndef TWLSDK
    if (pmd_showing) {
        for (unsigned i = 0; i < sizeof(pmd_saved_version); ++i)
            igmText->version[i] = pmd_saved_version[i];
        for (unsigned i = 0; i < sizeof(pmd_saved_banner); ++i)
            igmText->ndsBootstrap[i] = pmd_saved_banner[i];
        pmd_showing = false;
    }
#endif
"""

DRIVE_INIT_HEAD_ANCHOR = "static void driveInitialize(void) {"
DRIVE_INIT_HEAD_PATCH = """#ifndef TWLSDK
static void pmd_wifi_load_overlay(void);
#endif

static void driveInitialize(void) {"""

DRIVE_INIT_ANCHOR = "\tdriveInited = true;"
DRIVE_INIT_PATCH = """\t#ifndef TWLSDK
\tpmd_wifi_load_overlay();
\t#endif
\tdriveInited = true;"""

VBLANK_END_ANCHOR = "\tif (sharedAddr[0] == 0x524F5245) { // 'EROR'"
VBLANK_END_PATCH = """\t#ifndef TWLSDK
\tif (!readOngoing) pmd_wifi_vblank_step();
\t#endif

\tif (sharedAddr[0] == 0x524F5245) { // 'EROR'"""

IGM7_DECL_ANCHOR = "extern void unloadInGameMenu(void);"
IGM7_DECL_PATCH = """extern void unloadInGameMenu(void);
#ifndef TWLSDK
extern void pmd_menu_poll(u32 keys, volatile int *refresh, vu32 *statusWord);
#endif"""

IGM7_LOOP_ANCHOR = "\t\t\twhile (REG_VCOUNT != 191) swiDelay(100);"
IGM7_LOOP_PATCH = """\t\t\t#ifndef TWLSDK
\t\t\tpmd_menu_poll(sharedAddr[5], &timeTillStatusRefresh, &sharedAddr[6]);
\t\t\t#endif
\t\t\twhile (REG_VCOUNT != 191) swiDelay(100);"""

IGM9_DRAW_ANCHOR = "\tprint(1, 0x18 - 3, igmText.ndsBootstrap, FONT_LIGHT_GRAY, false);"
IGM9_DRAW_PATCH = """\tDC_InvalidateRange(igmText.version, sizeof(igmText.version) + sizeof(igmText.ndsBootstrap));
\tprint(1, 0x18 - 3, igmText.ndsBootstrap, FONT_LIGHT_GRAY, false);"""

CONF_ANCHOR = """\t\t\tcebin = fopen(pageFilePath.c_str(), found ? "r+" : "wb");
\t\t\tfseek(cebin, twlPageFileSize - 1, SEEK_SET);
\t\t\tfputc('\\0', cebin);
\t\t\tfclose(cebin);"""

CONF_PATCH = CONF_ANCHOR + """

\t\t\t/* PMD_WIFI_OVERLAY_V1: stage TWL WPA2 overlay + phone_ip.txt into unused pagefile 0x5A0000 */
\t\t\tif (conf->consoleModel > 0 && memcmp(romTid, "C2SP", 4) == 0) {
\t\t\t\tFILE* wbin = fopen("nitro:/pmd_wifi.bin", "rb");
\t\t\t\tif (wbin) {
\t\t\t\t\tu8* wbuf = (u8*)malloc(0x10000);
\t\t\t\t\tif (wbuf) {
\t\t\t\t\t\tmemset(wbuf, 0, 0x10000);
\t\t\t\t\t\tsize_t wlen = fread(wbuf, 1, 0x10000, wbin);
\t\t\t\t\t\tif (wlen >= 32 && *(u32*)wbuf == 0x57444D50u) {
\t\t\t\t\t\t\tFILE* ipf = fopen("sd:/3ds/PMD-Sky-Sync/phone_ip.txt", "rb");
\t\t\t\t\t\t\tif (ipf) {
\t\t\t\t\t\t\t\tchar ipbuf[32];
\t\t\t\t\t\t\t\tmemset(ipbuf, 0, sizeof(ipbuf));
\t\t\t\t\t\t\t\tfread(ipbuf, 1, sizeof(ipbuf) - 1, ipf);
\t\t\t\t\t\t\t\tfclose(ipf);
\t\t\t\t\t\t\t\tu8 oct[4] = {0, 0, 0, 0};
\t\t\t\t\t\t\t\tint idx = 0, digits = 0;
\t\t\t\t\t\t\t\tunsigned val = 0;
\t\t\t\t\t\t\t\tbool ok = true;
\t\t\t\t\t\t\t\tfor (int k = 0; ipbuf[k] != '\\0' && ipbuf[k] != '\\r' && ipbuf[k] != '\\n' && ipbuf[k] != ' '; ++k) {
\t\t\t\t\t\t\t\t\tchar ch = ipbuf[k];
\t\t\t\t\t\t\t\t\tif (ch >= '0' && ch <= '9') {
\t\t\t\t\t\t\t\t\t\tval = val * 10u + (unsigned)(ch - '0');
\t\t\t\t\t\t\t\t\t\tif (val > 255u) { ok = false; break; }
\t\t\t\t\t\t\t\t\t\tdigits++;
\t\t\t\t\t\t\t\t\t} else if (ch == '.' && digits > 0 && idx < 3) {
\t\t\t\t\t\t\t\t\t\toct[idx++] = (u8)val;
\t\t\t\t\t\t\t\t\t\tval = 0; digits = 0;
\t\t\t\t\t\t\t\t\t} else {
\t\t\t\t\t\t\t\t\t\tok = false; break;
\t\t\t\t\t\t\t\t\t}
\t\t\t\t\t\t\t\t}
\t\t\t\t\t\t\t\tif (ok && idx == 3 && digits > 0) {
\t\t\t\t\t\t\t\t\toct[3] = (u8)val;
\t\t\t\t\t\t\t\t\twbuf[16] = oct[0]; wbuf[17] = oct[1];
\t\t\t\t\t\t\t\t\twbuf[18] = oct[2]; wbuf[19] = oct[3];
\t\t\t\t\t\t\t\t}
\t\t\t\t\t\t\t}
\t\t\t\t\t\t\tFILE* pf = fopen(pageFilePath.c_str(), "rb+");
\t\t\t\t\t\t\tif (pf) {
\t\t\t\t\t\t\t\tfseek(pf, 0x5A0000, SEEK_SET);
\t\t\t\t\t\t\t\tfwrite(wbuf, 1, 0x10000, pf);
\t\t\t\t\t\t\t\tfclose(pf);
\t\t\t\t\t\t\t}
\t\t\t\t\t\t}
\t\t\t\t\t\tfree(wbuf);
\t\t\t\t\t}
\t\t\t\t\tfclose(wbin);
\t\t\t\t}
\t\t\t}"""

HOOK9_ANCHOR = "if (addr >= 0x0C000000 && addr < (consoleModel > 0 ? 0x0E000000 : 0x0D000000-cacheBlockSize)) {"
HOOK9_PATCH = "if (addr >= 0x0C000000 && addr < (consoleModel > 0 ? (strncmp(romTid, \"C2SP\", 4) == 0 ? 0x0DF60000 : 0x0E000000) : 0x0D000000-cacheBlockSize)) { /* PMD_WIFI_OVERLAY_V1 */"


def patch_file(path: Path, anchor: str, replacement: str, marker: str, expected_count: int = 1, only_first: bool = False):
    if not path.is_file():
        raise RuntimeError(f"Required source missing: {path}")
    src = path.read_text(encoding="utf-8")
    if marker in src:
        return False
    cnt = src.count(anchor)
    if cnt != expected_count:
        raise RuntimeError(f"Expected {expected_count} match(es) for anchor in {path}, found {cnt}")
    if only_first:
        src = src.replace(anchor, replacement, 1)
    else:
        src = src.replace(anchor, replacement)
    path.write_text(src, encoding="utf-8")
    return True


def patch_ce7():
    if not TARGET_CE7.is_file():
        raise RuntimeError(f"Required ARM7 source missing: {TARGET_CE7}")
    source = TARGET_CE7.read_text(encoding="utf-8")
    if MARKER in source:
        if (
            source.count(MARKER) != 1
            or source.count("pmd_telemetry_tick();") != 1
            or WIFI_MARKER not in source
            or DISPLAY not in source
            or RESTORE not in source
        ):
            raise RuntimeError("Existing telemetry/Wi-Fi patch malformed in cardengine.c")
        return False

    matches = list(HEADER.finditer(source))
    if len(matches) != 1:
        raise RuntimeError(f"Expected one VBlank handler, found {len(matches)}")

    menu = "void loadInGameMenu(void) {"
    for anchor in (menu, LOAD, STORE, DRIVE_INIT_HEAD_ANCHOR, DRIVE_INIT_ANCHOR, VBLANK_END_ANCHOR):
        if source.count(anchor) != 1:
            raise RuntimeError(f"Unexpected anchor count in cardengine.c: {anchor!r} ({source.count(anchor)})")

    source = source.replace(DRIVE_INIT_HEAD_ANCHOR, DRIVE_INIT_HEAD_PATCH, 1)
    source = source.replace(menu, TELEMETRY + menu, 1)
    source = source.replace(LOAD, "#ifndef TWLSDK\n    u32 menuBytes =\n#endif\n    " + LOAD + DISPLAY, 1)
    source = source.replace(STORE, RESTORE + "    " + STORE, 1)
    source = source.replace(DRIVE_INIT_ANCHOR, DRIVE_INIT_PATCH, 1)
    source = source.replace(VBLANK_END_ANCHOR, VBLANK_END_PATCH, 1)

    matches = list(HEADER.finditer(source))
    match = matches[0]
    source = source[:match.end()] + "\n    pmd_telemetry_tick();" + source[match.end():]

    if "0x02FFFEE0" in source:
        raise RuntimeError("Unsafe historical telemetry address detected")

    TARGET_CE7.write_text(source, encoding="utf-8")
    return True


def patch_igm7():
    if not TARGET_IGM7.is_file():
        raise RuntimeError(f"Required ARM7 IGM source missing: {TARGET_IGM7}")
    src = TARGET_IGM7.read_text(encoding="utf-8")
    if "pmd_menu_poll" in src:
        return False
    if src.count(IGM7_DECL_ANCHOR) != 1:
        raise RuntimeError("Unexpected inGameMenu.c declaration layout")
    if src.count(IGM7_LOOP_ANCHOR) != 1:
        raise RuntimeError(f"Expected 1 main-loop VCOUNT wait in ARM7 inGameMenu.c, found {src.count(IGM7_LOOP_ANCHOR)}")
    src = src.replace(IGM7_DECL_ANCHOR, IGM7_DECL_PATCH, 1)
    src = src.replace(IGM7_LOOP_ANCHOR, IGM7_LOOP_PATCH, 1)
    TARGET_IGM7.write_text(src, encoding="utf-8")
    return True


def main():
    c1 = patch_ce7()
    c2 = patch_igm7()
    c3 = patch_file(TARGET_IGM9, IGM9_DRAW_ANCHOR, IGM9_DRAW_PATCH,
                    "DC_InvalidateRange(igmText.version", expected_count=1)
    # conf_sd.cpp creates twlPageFileSize in two places (retail NDS/DSi at line 1670, DSiWare at line 1745); patch retail (first)
    c4 = patch_file(TARGET_CONF, CONF_ANCHOR, CONF_PATCH, WIFI_MARKER, expected_count=2, only_first=True)
    # hook_arm9.c has 2 occurrences of the cache addr check (main cache + small cache); only patch the main NTR cache loop (first occurrence)
    c5 = patch_file(TARGET_HOOK9, HOOK9_ANCHOR, HOOK9_PATCH, WIFI_MARKER, expected_count=2, only_first=True)

    if any((c1, c2, c3, c4, c5)):
        print("PMD frame counter + guarded PMD1/PMD2 snapshot + TWL WPA2 overlay hooks installed.")
    else:
        print("All PMD telemetry + TWL WPA2 overlay patches already applied.")


if __name__ == "__main__":
    main()
