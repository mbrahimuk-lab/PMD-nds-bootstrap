import os, re

import glob; ce_path = (glob.glob("retail/cardengine*/arm7/source/cardengine.c"))[0]
with open(ce_path, "r", encoding="utf-8", errors="ignore") as f:
    code = f.read()

# Inject PMD2 C2SP (Europe) Telemetry & Ring-Buffer SD Logger
pmd_hook = r'''
// === PMD2 C2SP (Europe) Live Telemetry & SD Logger ===
#include <stdio.h>
#include <string.h>

static char pmd_log_buf[2048];
static int pmd_log_pos = 0;
static u32 pmd_frame_tick = 0;
static u8 pmd_last_floor = 0xFF;
static u8 pmd_last_dungeon = 0xFF;

static void pmd_append_log(const char* msg) {
    int len = strlen(msg);
    if (pmd_log_pos + len + 2 >= (int)sizeof(pmd_log_buf)) {
        pmd_log_pos = 0; // wrap ring buffer
    }
    memcpy(&pmd_log_buf[pmd_log_pos], msg, len);
    pmd_log_pos += len;
    pmd_log_buf[pmd_log_pos++] = '\n';
    pmd_log_buf[pmd_log_pos] = '\0';
}

static void pmd_flush_log_to_sd(void) {
    if (pmd_log_pos == 0) return;
    FILE* f = fopen("sd:/_nds/nds-bootstrap/pmd_debug.log", "a");
    if (f) {
        fwrite(pmd_log_buf, 1, pmd_log_pos, f);
        fclose(f);
        pmd_log_pos = 0;
    }
}

static void pmd_poll_c2sp_telemetry(void) {
    // Check game code at 0x02FFFE0C (NDS header copy in RAM): "C2SP" = 0x50533243
    u32 gameCode = *(vu32*)0x02FFFE0C;
    if (gameCode != 0x50533243) return;

    pmd_frame_tick++;
    if ((pmd_frame_tick % 60) != 0) return; // Poll once per second

    // C2SP (Europe) overlay_0029 DUNGEON_PTR base pointer
    u32 dungeonPtr = *(vu32*)0x022AB49C;
    if (dungeonPtr >= 0x02000000 && dungeonPtr < 0x023F0000) {
        u8 dungeonId = *(vu8*)(dungeonPtr + 0x748);
        u8 floorNum  = *(vu8*)(dungeonPtr + 0x749);
        u16 turns    = *(vu16*)(dungeonPtr + 0x754);

        if (dungeonId != pmd_last_dungeon || floorNum != pmd_last_floor) {
            pmd_last_dungeon = dungeonId;
            pmd_last_floor = floorNum;
            char line[128];
            snprintf(line, sizeof(line), "[C2SP] ptr=0x%08lX dungeon=%u floor=%u turns=%u",
                     (unsigned long)dungeonPtr, dungeonId, floorNum, turns);
            pmd_append_log(line);
        }
    } else if (pmd_frame_tick == 600) {
        char line[96];
        snprintf(line, sizeof(line), "[C2SP] Boot OK. Waiting for dungeon (raw ptr=0x%08lX)",
                 (unsigned long)dungeonPtr);
        pmd_append_log(line);
    }
}
'''

# Insert helper block right before my_irqHandler or cardEngineMain
if "void my_irqHandler" in code:
    code = code.replace("void my_irqHandler", pmd_hook + "\nvoid my_irqHandler", 1)
    # Hook inside VBlank/IRQ handler
    code = re.sub(r'(void my_irqHandler\s*\([^)]*\)\s*\{)', r'\1\n\tpmd_poll_c2sp_telemetry();', code, count=1)

# Flush log to SD right when the in-game menu triggers (safe SD bus window)
if "inGameMenu" in code:
    code = re.sub(r'(inGameMenu\s*\([^;]*\);)', r'pmd_flush_log_to_sd();\n\t\1', code, count=1)

with open(ce_path, "w", encoding="utf-8") as f:
    f.write(code)
print("Successfully patched cardengine.c for C2SP telemetry logging.")

