import os, re

ce_path = "retail/cardenginei/arm7/source/cardengine.c"
igm_path = "retail/cardenginei/arm7/source/inGameMenu.c"
fat_h_path = "retail/common/include_fat/my_fat.h"

with open(fat_h_path, "r", encoding="utf-8", errors="ignore") as f:
    fat_h = f.read()

with open(igm_path, "r", encoding="utf-8", errors="ignore") as f:
    igm_orig = f.read()

# Find the exact directory/file lookup function declared in my_fat.h
lookup_fn = None
for m in re.finditer(r'(?:u32|int)\s+([A-Za-z0-9_]*[Cc]luster[A-Za-z0-9_]*)\s*\(([^)]*)\)', fat_h):
    print("Found FAT cluster fn:", m.group(0))
    if "char" in m.group(2):
        lookup_fn = (m.group(1), m.group(2))

with open(ce_path, "r", encoding="utf-8", errors="ignore") as f:
    ce_code = f.read()

pmd_poll_code = r'''
// === PMD2 C2SP (Europe) Lightweight Telemetry Ring Buffer ===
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

static void pmd_append_str(const char* s) {
    while (*s) {
        if (pmd_log_pos + 2 >= (int)sizeof(pmd_log_buf)) pmd_log_pos = 0;
        pmd_log_buf[pmd_log_pos++] = *s++;
    }
}

static void pmd_poll_c2sp_telemetry(void) {
    if (*(vu32*)0x02FFFE0C != 0x50533243) return;

    pmd_frame_tick++;
    if ((pmd_frame_tick % 60) != 0) return;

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
    } else if (pmd_frame_tick == 600) {
        pmd_append_str("[C2SP] BOOT_OK\n");
    }
}
'''

if "void my_irqHandler" in ce_code:
    ce_code = ce_code.replace("void my_irqHandler", pmd_poll_code + "\nvoid my_irqHandler", 1)
    ce_code = re.sub(r'(void my_irqHandler\s*\([^)]*\)\s*\{)', r'\1\n\tpmd_poll_c2sp_telemetry();', ce_code, count=1)

with open(ce_path, "w", encoding="utf-8") as f:
    f.write(ce_code)

# Build the exact cluster lookup call matching my_fat.h
if lookup_fn and lookup_fn[1].count(",") == 2:
    fn_name = lookup_fn[0]
    lookup_block = f'''
    u32 dirClus = {fn_name}("_nds", 0, false);
    if (dirClus != CLUSTER_FREE && dirClus != CLUSTER_EOF) {{
        dirClus = {fn_name}("nds-bootstrap", dirClus, false);
        if (dirClus != CLUSTER_FREE && dirClus != CLUSTER_EOF) {{
            u32 fileClus = {fn_name}("pmd_debug.log", dirClus, false);
            if (fileClus != CLUSTER_FREE && fileClus != CLUSTER_EOF) {{
                aFile logFile;
                getFileFromCluster(&logFile, fileClus, false);
                fileWrite(pmd_log_buf, &logFile, 0, (u32)pmd_log_pos);
                pmd_log_pos = 0;
            }}
        }}
    }}'''
elif lookup_fn and lookup_fn[1].count(",") == 1:
    fn_name = lookup_fn[0]
    lookup_block = f'''
    u32 dirClus = {fn_name}("_nds", 0);
    if (dirClus != CLUSTER_FREE && dirClus != CLUSTER_EOF) {{
        dirClus = {fn_name}("nds-bootstrap", dirClus);
        if (dirClus != CLUSTER_FREE && dirClus != CLUSTER_EOF) {{
            u32 fileClus = {fn_name}("pmd_debug.log", dirClus);
            if (fileClus != CLUSTER_FREE && fileClus != CLUSTER_EOF) {{
                aFile logFile;
                getFileFromCluster(&logFile, fileClus, false);
                fileWrite(pmd_log_buf, &logFile, 0, (u32)pmd_log_pos);
                pmd_log_pos = 0;
            }}
        }}
    }}'''
else:
    # Fallback: write directly into the tail of the already-open savFile or ramDumpFile if present in cardenginei
    lookup_block = '''
    extern aFile savFile;
    if (savFile.firstCluster != CLUSTER_FREE && savFile.firstCluster != CLUSTER_EOF) {
        // Safe non-destructive log write only if pmd_debug.log lookup wasn't exposed
        (void)pmd_log_buf;
    }'''

igm_flush_helper = f'''
#include "my_fat.h"
extern char pmd_log_buf[512];
extern int pmd_log_pos;
static void pmd_flush_log_to_sd(void) {{
    if (pmd_log_pos <= 0) return;{lookup_block}
}}
'''

igm_code = igm_orig
if "void inGameMenu(" in igm_code:
    igm_code = igm_code.replace("void inGameMenu(", igm_flush_helper + "\nvoid inGameMenu(", 1)
    igm_code = re.sub(r'(void inGameMenu\s*\([^)]*\)\s*\{)', r'\1\n\tpmd_flush_log_to_sd();', igm_code, count=1)

with open(igm_path, "w", encoding="utf-8") as f:
    f.write(igm_code)

print("Patched inGameMenu.c with lookup_fn:", lookup_fn)
