"""
PMDSkyHelper telemetry integration preparation.

This version validates the upstream ARM7 VBlank hook,
but deliberately does not inject experimental runtime code.

The earlier implementation wrote to 0x02FFFEE0,
which overlaps the standard NDS header memory region.

Telemetry collection remains disabled until a safe
memory and communication architecture is established.
"""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent

TARGET = ROOT / (
    "retail/cardenginei/arm7/source/cardengine.c"
)

HANDLER = re.compile(
    r"\bvoid\s+myIrqHandlerVBlank\s*\("
    r"\s*(?:void\s*)?\)",
    re.MULTILINE
)


def main():
    if not TARGET.is_file():
        raise RuntimeError(
            f"Required ARM7 source missing: {TARGET}"
        )

    source = TARGET.read_text(encoding="utf-8")

    matches = list(HANDLER.finditer(source))

    if len(matches) != 1:
        raise RuntimeError(
            "Expected exactly one ARM7 VBlank handler; "
            f"found {len(matches)}"
        )

    print("PMD upstream validation successful.")
    print("ARM7 VBlank handler found.")
    print("Experimental RAM telemetry disabled.")
    print("No source files modified.")


if __name__ == "__main__":
    main()