"""Fail-closed, repeatable diagnostic telemetry patch for nds-bootstrap.

This only writes telemetry into RAM. It does NOT transmit over Wi-Fi, and the
RAM address and EU game-specific field offsets require hardware validation.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
TARGETS = (
    ROOT / 'retail/cardenginei/arm7/source/cardengine.c',
    ROOT / 'retail/cardenginei/arm7_alt/source/cardengine.c',
)
MARKER = '/* PMD_C2SP_TELEMETRY_V2 */'
HANDLER = re.compile(
    r'(?m)^(?P<header>[ \t]*(?:static[ \t]+)?void[ \t]+myIrqHandlerVBlank[ \t]*'
    r'\([ \t]*(?:void[ \t]*)?\)[ \t]*\{)'
)

TELEMETRY = r'''/* PMD_C2SP_TELEMETRY_V2 */
/* Experimental diagnostic only. No Wi-Fi transmitter is installed. */
#define PMD_DUNGEON_PTR_ADDR 0x02354138u
#define PMD_OFFSET_DUNGEON_ID 0x748u
#define PMD_OFFSET_FLOOR_NUM 0x749u
#define PMD_SHARED_TELEMETRY_ADDR 0x02FFFEE0u

typedef struct {
    u32 magic;
    u32 frame_count;
    u16 dungeon_id;
    u8 floor_num;
    u8 in_dungeon;
} __attribute__((packed)) pmd_telemetry_t;

static volatile pmd_telemetry_t *const pmd_telemetry =
    (volatile pmd_telemetry_t *)PMD_SHARED_TELEMETRY_ADDR;

static void pmd_poll_telemetry(void) {
    static u32 ticks = 0;
    u32 ptr;
    ticks++;
    if ((ticks % 30u) != 0u) return;

    ptr = *(volatile u32 *)PMD_DUNGEON_PTR_ADDR;
    pmd_telemetry->frame_count = ticks;
    if (ptr >= 0x02000000u && ptr <= (0x023FFFFFu - PMD_OFFSET_FLOOR_NUM)) {
        pmd_telemetry->dungeon_id = *(volatile u8 *)(ptr + PMD_OFFSET_DUNGEON_ID);
        pmd_telemetry->floor_num = *(volatile u8 *)(ptr + PMD_OFFSET_FLOOR_NUM);
        pmd_telemetry->in_dungeon = 1;
    } else {
        pmd_telemetry->dungeon_id = 0xFFFFu;
        pmd_telemetry->floor_num = 0xFFu;
        pmd_telemetry->in_dungeon = 0;
    }
    pmd_telemetry->magic = 0x504D4453u;
}
'''


def patched_source(path: Path) -> str:
    if not path.is_file():
        raise RuntimeError(f'Required ARM7 source missing: {path}')
    source = path.read_text(encoding='utf-8')
    if MARKER in source:
        if source.count(MARKER) != 1 or source.count('pmd_poll_telemetry();') != 1:
            raise RuntimeError(f'Existing PMD patch appears malformed: {path}')
        print(f'Already patched: {path.relative_to(ROOT)}')
        return source
    matches = list(HANDLER.finditer(source))
    if len(matches) != 1:
        raise RuntimeError(f'Expected one VBlank handler in {path}, found {len(matches)}')
    match = matches[0]
    # Place definitions after existing includes/declarations, immediately before
    # the function, rather than before headers where u32/u8 would be undefined.
    source = source[:match.start()] + TELEMETRY + '\n' + source[match.start():]
    matches = list(HANDLER.finditer(source))
    if len(matches) != 1:
        raise RuntimeError(f'VBlank signature became ambiguous in {path}')
    match = matches[0]
    source = source[:match.end()] + '\n    pmd_poll_telemetry();' + source[match.end():]
    return source


def main() -> None:
    # Validate all targets before writing either, to avoid partial patching.
    staged = [(path, patched_source(path)) for path in TARGETS]
    for path, text in staged:
        if path.read_text(encoding='utf-8') != text:
            path.write_text(text, encoding='utf-8')
            print(f'Patched: {path.relative_to(ROOT)}')
    print('C2SP RAM telemetry patch validation completed; Wi-Fi is not implemented.')


if __name__ == '__main__':
    main()
