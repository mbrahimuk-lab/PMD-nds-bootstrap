"""
PMDSkyHelper ARM7 telemetry - C2SP read-only dungeon snapshot on menu entry.

Uses compiler-allocated storage.
Checks the header game code and temporarily labels the loaded bootstrap menu.
Does not transmit data.
"""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent

TARGET = ROOT / "retail/cardenginei/arm7/source/cardengine.c"

MARKER = "PMD_TELEMETRY_FRAME_COUNTER_V2"

HEADER = re.compile(
    r"\bvoid\s+myIrqHandlerVBlank\s*"
    r"\(\s*(?:void\s*)?\)\s*\{",
    re.MULTILINE
)

TELEMETRY = """
/* PMD_TELEMETRY_FRAME_COUNTER_V2 */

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
        for (unsigned i = 0; i < sizeof(pmd_saved_version); ++i)
            pmd_saved_version[i] = igmText->version[i];
        for (unsigned i = 0; i < sizeof(pmd_saved_banner); ++i)
            pmd_saved_banner[i] = igmText->ndsBootstrap[i];
        pmd_label(igmText->version);
        pmd_stats_label(igmText->ndsBootstrap);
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


def main():
    if not TARGET.is_file():
        raise RuntimeError(
            f"Required ARM7 source missing: {TARGET}"
        )

    source = TARGET.read_text(encoding="utf-8")

    if MARKER in source:
        if (
            source.count(MARKER) != 1
            or source.count("pmd_telemetry_tick();") != 1
            or DISPLAY not in source or RESTORE not in source
        ):
            raise RuntimeError("Existing telemetry patch malformed")

        print("Telemetry patch already applied.")
        return

    matches = list(HEADER.finditer(source))

    if len(matches) != 1:
        raise RuntimeError(
            f"Expected one VBlank handler, found {len(matches)}"
        )

    menu = "void loadInGameMenu(void) {"
    if any(source.count(anchor) != 1 for anchor in (menu, LOAD, STORE)):
        raise RuntimeError("Unexpected bootstrap menu layout")
    source = source.replace(menu, TELEMETRY + menu)
    source = source.replace(LOAD, "#ifndef TWLSDK\n    u32 menuBytes =\n#endif\n    " + LOAD + DISPLAY)
    source = source.replace(STORE, RESTORE + "    " + STORE)

    matches = list(HEADER.finditer(source))
    match = matches[0]

    # Insert call at function entry.
    source = (
        source[:match.end()]
        + "\n    pmd_telemetry_tick();"
        + source[match.end():]
    )

    if "0x02FFFEE0" in source:
        raise RuntimeError(
            "Unsafe historical telemetry address detected"
        )

    TARGET.write_text(source, encoding="utf-8")

    print("PMD frame counter installed.")
    print("C2SP in-game menu counter and guarded dungeon snapshot enabled.")
    print("No fixed telemetry RAM address used.")


if __name__ == "__main__":
    main()
