"""
PMDSkyHelper ARM7 telemetry - experimental frame counter.

Uses compiler-allocated storage.
Does not read game memory.
Does not access fixed shared RAM.
Does not transmit data.
"""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent

TARGET = ROOT / "retail/cardenginei/arm7/source/cardengine.c"

MARKER = "PMD_TELEMETRY_FRAME_COUNTER_V1"

HEADER = re.compile(
    r"\bvoid\s+myIrqHandlerVBlank\s*"
    r"\(\s*(?:void\s*)?\)\s*\{",
    re.MULTILINE
)

TELEMETRY = """
/* PMD_TELEMETRY_FRAME_COUNTER_V1 */

/* Storage owned by this compiled component. */
static volatile unsigned int pmd_frame_count
    __attribute__((section(".data.pmd_frame_count"))) = 0;

static void pmd_telemetry_tick(void)
{
    pmd_frame_count++;
}

/* End PMD telemetry */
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
        ):
            raise RuntimeError("Existing telemetry patch malformed")

        print("Telemetry patch already applied.")
        return

    matches = list(HEADER.finditer(source))

    if len(matches) != 1:
        raise RuntimeError(
            f"Expected one VBlank handler, found {len(matches)}"
        )

    match = matches[0]

    # Insert definitions before the function.
    source = (
        source[:match.start()]
        + TELEMETRY
        + "\n"
        + source[match.start():]
    )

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
    print("No game memory reading enabled.")
    print("No fixed telemetry RAM address used.")


if __name__ == "__main__":
    main()
