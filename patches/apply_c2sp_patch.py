import os, re, glob

# 1. Patch retail/arm9/source/main.cpp (or conf_sd.cpp) to resolve pmd_debug.log cluster via libfat stat()
#    and store its starting cluster at 0x02FFFE20 (unused NDS header reserved bytes in main RAM)
arm9_candidates = glob.glob("retail/arm9/source/*.cpp") + glob.glob("retail/arm9/source/*.c")
patched_arm9 = False
for path in arm9_candidates:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        src = f.read()
    if "fat:/_nds/nds-bootstrap/nds-bootstrap.ini" in src:
        hook_arm9 = r'''
    {
        struct stat st_pmd;
        if (stat("fat:/_nds/nds-bootstrap/pmd_debug.log", &st_pmd) == 0 && st_pmd.st_ino != 0) {
            *(volatile uint32_t*)0x02FFFE20 = (uint32_t)st_pmd.st_ino;
        }
    }
'''
        if "#include <sys/stat.h>" not in src:
            src = "#include <sys/stat.h>\n" + src
        src = src.replace('"fat:/_nds/nds-bootstrap/nds-bootstrap.ini"', '"fat:/_nds/nds-bootstrap/nds-bootstrap.ini"', 1)
        # Inject right after the first fatInitDefault() or ini load block
        src = re.sub(r'(fatInitDefault\s*\(\s*\)\s*;)', r'\1\n' + hook_arm9, src, count=1)
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)
        print("Patched ARM9 cluster resolver in:", path)
        patched_arm9 = True
        break

if not patched_arm9:
    print("WARNING: Could not find ARM9 ini loader to resolve pmd_debug.log cluster!")

# 2. Patch BOTH cardenginei/arm7 and cardenginei/arm7_alt
ce_files = [
    ("retail/cardenginei/arm7/source/cardengine.c", "retail/cardenginei/arm7/source/inGameMenu.c"),
    ("retail/cardenginei/arm7_alt/source/cardengine.c", "retail/cardenginei/arm7_alt/source/inGameMenu.c"),
]

pmd_poll_code = r'''
// === PMD2 C2SP (Europe) Live Telemetry & Ring Buffer ===
char pmd_log_buf[512];
int pmd_log_pos = 0;
static u32 pmd_frame_tick = 0;
static u8 pmd_last_floor = 0xFF;
static u8 pmd_last_dungeon = 0xFF;

static void pmd_append_hex8(u8 val) {
    const char hex[] = "0123456789ABCDEF";
    if (pmd_log_pos + 3 >= (int)sizeof(pmd_log_buf)) pmd_log_pos = 0;
    pmd_log_buf[pmd_log_pos++] = hex[(val >> 4) & 0xF];
    pmd_log_buf[pmd_log_pos++] = hex[val & 0xF];
}

static void pmd_append_hex32(u32 val) {
    pmd_append_hex8((val >> 24) & 0xFF);
    pmd_append_hex8((val >> 16) & 0xFF);
    pmd_append_hex8((val >> 8) & 0xFF);
    pmd_append_hex8(val & 0xFF);
}

static void pmd_append_str(const char* s) {
    while (*s) {
        if (pmd_log_pos + 2 >= (int)sizeof(pmd_log_buf)) pmd_log_pos = 0;
        pmd_log_buf[pmd_log_pos++] = *s++;
    }
}

static void pmd_poll_c2sp_telemetry(void) {
    u32 gameCode = *(vu32*)0x02FFFE0C;
    if (pmd_frame_tick == 0) {
        pmd_append_str("[BOOT] GC:");
        pmd_append_hex32(gameCode);
        pmd_append_str(" CL:");
        pmd_append_hex32(*(vu32*)0x02FFFE20);
        pmd_append_str("\n");
    }

    pmd_frame_tick++;
    if ((pmd_frame_tick % 60) != 0) return;

    // C2SP (Europe) overlay_0029 DUNGEON_PTR
    u32 dungeonPtr = *(vu32*)0x022AB49C;
    if (dungeonPtr >= 0x02000000 && dungeonPtr < 0x023F0000) {
        u8 dungeonId = *(vu8*)(dungeonPtr + 0x748);
        u8 floorNum  = *(vu8*)(dungeonPtr + 0x749);
        if (dungeonId != pmd_last_dungeon || floorNum != pmd_last_floor) {
            pmd_last_dungeon = dungeonId;
            pmd_last_floor = floorNum;
            pmd_append_str("[C2SP] D:");
            pmd_append_hex8(dungeonId);
            pmd_append_str(" F:");
            pmd_append_hex8(floorNum);
            pmd_append_str("\n");
        }
    } else if (pmd_frame_tick == 300) {
        pmd_append_str("[C2SP] PTR:");
        pmd_append_hex32(dungeonPtr);
        pmd_append_str("\n");
    }
}
'''

igm_flush_helper = r'''
#include "my_fat.h"
extern char pmd_log_buf[512];
extern int pmd_log_pos;
static void pmd_flush_log_to_sd(void) {
    u32 fileClus = *(vu32*)0x02FFFE20;
    if (fileClus != 0 && fileClus != CLUSTER_FREE && fileClus != CLUSTER_EOF) {
        aFile logFile;
        getFileFromCluster(&logFile, fileClus, false);
        int len = (pmd_log_pos > 0) ? pmd_log_pos : 14;
        if (pmd_log_pos <= 0) {
            const char* ping = "[IGM_PING_OK]\n";
            for (int i = 0; i < 14; i++) pmd_log_buf[i] = ping[i];
        }
        fileWrite(pmd_log_buf, &logFile, 0, (u32)len);
        pmd_log_pos = 0;
    }
}
'''

for ce_path, igm_path in ce_files:
    if os.path.exists(ce_path):
        with open(ce_path, "r", encoding="utf-8", errors="ignore") as f:
            ce_code = f.read()
        if "void my_irqHandler" in ce_code:
            ce_code = ce_code.replace("void my_irqHandler", pmd_poll_code + "\nvoid my_irqHandler", 1)
            ce_code = re.sub(r'(void my_irqHandler\s*\([^)]*\)\s*\{)', r'\1\n\tpmd_poll_c2sp_telemetry();', ce_code, count=1)
        with open(ce_path, "w", encoding="utf-8") as f:
            f.write(ce_code)
        print("Patched:", ce_path)

    if os.path.exists(igm_path):
        with open(igm_path, "r", encoding="utf-8", errors="ignore") as f:
            igm_code = f.read()
        if "void inGameMenu(" in igm_code:
            igm_code = igm_code.replace("void inGameMenu(", igm_flush_helper + "\nvoid inGameMenu(", 1)
            igm_code = re.sub(r'(void inGameMenu\s*\([^)]*\)\s*\{)', r'\1\n\tpmd_flush_log_to_sd();', igm_code, count=1)
        with open(igm_path, "w", encoding="utf-8") as f:
            f.write(igm_code)
        print("Patched:", igm_path)
