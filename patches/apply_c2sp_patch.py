import os
import glob
import re

def assert_replace(content, old, new, label):
    if old not in content:
        raise RuntimeError(f"Patch target missing: {label}")
    return content.replace(old, new, 1)

# ==============================================================================
# 1. ARM7 Cardengine: Inject Telemetry Polling into myIrqHandlerVBlank
# ==============================================================================
arm7_targets = [
    "retail/cardenginei/arm7/source/cardengine.c",
    "retail/cardenginei/arm7_alt/source/cardengine.c"
]

telemetry_code = r'''
// === PMD: Explorers of Sky (C2SP - Europe) Live Telemetry ===
#define PMD_DUNGEON_PTR_ADDR 0x02354138
#define PMD_OFFSET_DUNGEON_ID 0x748
#define PMD_OFFSET_FLOOR_NUM  0x749

typedef struct {
    u32 magic;       // 0x504D4453 ('PMDS')
    u32 frame_count;
    u16 dungeon_id;
    u8  floor_num;
    u8  in_dungeon;
} __attribute__((packed)) pmd_telemetry_t;

volatile pmd_telemetry_t* const pmd_telemetry = (volatile pmd_telemetry_t*)0x02FFFEE0;

static inline void pmd_poll_telemetry(void) {
    static u32 frame_tick = 0;
    frame_tick++;

    // Throttle to every 30 frames (~0.5s)
    if ((frame_tick % 30) != 0) return;

    pmd_telemetry->magic = 0x504D4453;
    pmd_telemetry->frame_count = frame_tick;

    u32 dungeon_ptr = *(vu32*)PMD_DUNGEON_PTR_ADDR;
    if (dungeon_ptr >= 0x02000000 && dungeon_ptr < 0x023F0000) {
        pmd_telemetry->in_dungeon = 1;
        pmd_telemetry->dungeon_id = *(vu8*)(dungeon_ptr + PMD_OFFSET_DUNGEON_ID);
        pmd_telemetry->floor_num  = *(vu8*)(dungeon_ptr + PMD_OFFSET_FLOOR_NUM);
    } else {
        pmd_telemetry->in_dungeon = 0;
        pmd_telemetry->dungeon_id = 0xFFFF;
        pmd_telemetry->floor_num  = 0xFF;
    }
}
'''

for rel_path in arm7_targets:
    if not os.path.exists(rel_path):
        continue
    with open(rel_path, "r", encoding="utf-8") as f:
        src = f.read()

    # Hook real upstream VBlank handler
    target = "void myIrqHandlerVBlank"
    if target not in src:
        raise RuntimeError(f"Could not find '{target}' in {rel_path}")

    # Inject definitions before handler and call at handler entry
    src = telemetry_code + "\n" + src
    src = assert_replace(
        src,
        "void myIrqHandlerVBlank(void) {",
        "void myIrqHandlerVBlank(void) {\n\tpmd_poll_telemetry();",
        f"VBlank hook in {rel_path}"
    )

    with open(rel_path, "w", encoding="utf-8") as f:
        f.write(src)
    print(f"Patched: {rel_path}")

print("Telemetry patch applied successfully.")