"""
PMDSkyHelper ARM7 telemetry - experimental frame counter.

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
static bool pmd_showing;

static __attribute__((noinline, noclone)) void pmd_label(unsigned char *out)
{
    unsigned int value = pmd_frame_count;
    out[0] = 'P'; out[1] = 'M'; out[2] = 'D'; out[3] = ' ';
    for (int i = 13; i >= 4; --i) {
        out[i] = '0' + value % 10;
        value /= 10;
    }
    out[14] = 0;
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
        pmd_label(igmText->version);
    }
#endif
"""
RESTORE = """
#ifndef TWLSDK
    if (pmd_showing) {
        for (unsigned i = 0; i < sizeof(pmd_saved_version); ++i)
            igmText->version[i] = pmd_saved_version[i];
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
    print("C2SP in-game menu counter enabled.")
    print("No fixed telemetry RAM address used.")


if __name__ == "__main__":
    main()
