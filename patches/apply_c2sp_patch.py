import os, re, glob

# 1. Patch retail/arm9/source/*.cpp to resolve pmd_debug.log cluster via stat() -> 0x02FFFE20
arm9_candidates = glob.glob("retail/arm9/source/*.cpp") + glob.glob("retail/arm9/source/*.c")
for path in arm9_candidates:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        src = f.read()
    if "fatInitDefault()" in src:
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
        src = src.replace("fatInitDefault();", "fatInitDefault();\n" + hook_arm9, 1)
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)
        print("Patched ARM9 cluster resolver in:", path)
        break

ce_files = [
    ("retail/cardenginei/arm7/source/cardengine.c", "retail/cardenginei/arm7/source/inGameMenu.c"),
    ("retail/cardenginei/arm7_alt/source/cardengine.c", "retail/cardenginei/arm7_alt/source/inGameMenu.c"),
]

pmd_poll_code = r'''
// === PMD2 C2SP (Europe) Telemetry into Shared Header Tail (0x02FFFEE0..0x02FFFFDF) ===
#define PMD_BUF_ADDR ((volatile u8*)0x02FFFEE0)
#define PMD_BUF_MAX  240
#define PMD_POS_ADDR (*(volatile int*)0x02FFFFD8)
static u32 pmd_frame_tick = 0;
static u8 pmd_last_floor = 0xFF;
static u8 pmd_last_dungeon = 0xFF;

static void pmd_append_hex8(u8 val) {
    const char hex[] = "0123456789ABCDEF";
    int pos = PMD_POS_ADDR;
    if (pos < 0 || pos + 3 >= PMD_BUF_MAX) pos = 0;
    PMD_BUF_ADDR[pos++] = hex[(val >> 4) & 0xF];
    PMD_BUF_ADDR[pos++] = hex[val & 0xF];
    PMD_POS_ADDR = pos;
}

static void pmd_append_hex32(u32 val) {
    pmd_append_hex8((val >> 24) & 0xFF);
    pmd_append_hex8((val >> 16) & 0xFF);
    pmd_append_hex8((val >> 8) & 0xFF);
    pmd_append_hex8(val & 0xFF);
}

static void pmd_append_str(const char* s) {
    int pos = PMD_POS_ADDR;
    if (pos < 0 || pos >= PMD_BUF_MAX) pos = 0;
    while (*s) {
        if (pos + 2 >= PMD_BUF_MAX) pos = 0;
        PMD_BUF_ADDR[pos++] = *s++;
    }
    PMD_POS_ADDR = pos;
}

static void pmd_poll_c2sp_telemetry(void) {
    if (pmd_frame_tick == 0) {
        PMD_POS_ADDR = 0;
        pmd_append_str("[BOOT] GC:");
        pmd_append_hex32(*(vu32*)0x02FFFE0C);
        pmd_append_str(" CL:");
        pmd_append_hex32(*(vu32*)0x02FFFE20);
        pmd_append_str("\n");
    }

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
    } else if (pmd_frame_tick == 300) {
        pmd_append_str("[C2SP] PTR:");
        pmd_append_hex32(dungeonPtr);
        pmd_append_str("\n");
    }
}
'''

igm_flush_helper = r'''
#include "my_fat.h"
static void pmd_flush_log_to_sd(void) {
    u32 fileClus = *(vu32*)0x02FFFE20;
    int len = *(volatile int*)0x02FFFFD8;
    if (len <= 0 || len > 240) {
        const char* ping = "[IGM_HIT] CL:";
        volatile u8* dst = (volatile u8*)0x02FFFEE0;
        int i = 0;
        while (ping[i]) { dst[i] = (u8)ping[i]; i++; }
        const char hex[] = "0123456789ABCDEF";
        for (int b = 28; b >= 0; b -= 4) {
            dst[i++] = (u8)hex[(fileClus >> b) & 0xF];
        }
        dst[i++] = '\n';
        len = i;
    }
    if (fileClus != 0 && fileClus != CLUSTER_FREE && fileClus != CLUSTER_EOF) {
        aFile logFile;
        getFileFromCluster(&logFile, fileClus, false);
        fileWrite((const char*)0x02FFFEE0, &logFile, 0, (u32)len);
        *(volatile int*)0x02FFFFD8 = 0;
    }
}
'''

for ce_path, igm_path in ce_files:
    if os.path.exists(ce_path):
        with open(ce_path, "r", encoding="utf-8", errors="ignore") as f:
            ce_code = f.read()
        for m in re.finditer(r'^[^\n]*my_irqHandler[^\n]*$', ce_code, re.M):
            print("IRQ sig in", ce_path, ":", m.group(0))
        if "void my_irqHandler" in ce_code:
            ce_code = ce_code.replace("void my_irqHandler", pmd_poll_code + "\nvoid my_irqHandler", 1)
            ce_code = re.sub(r'(void\s+my_irqHandler\s*\([^)]*\)\s*\{)', r'\1\n\tpmd_poll_c2sp_telemetry();', ce_code, count=1)
        with open(ce_path, "w", encoding="utf-8") as f:
            f.write(ce_code)

    if os.path.exists(igm_path):
        with open(igm_path, "r", encoding="utf-8", errors="ignore") as f:
            igm_code = f.read()
        for m in re.finditer(r'^[^\n]*inGameMenu[^\n]*\{', igm_code, re.M):
            print("IGM def in", igm_path, ":", m.group(0))
        # Match any function definition named inGameMenu (excluding forward declarations ending with ';')
        pattern = r'(^[^\n;]*\binGameMenu\s*\([^)]*\)\s*\{)'
        if re.search(pattern, igm_code, re.M):
            igm_code = igm_code.replace("void inGameMenu(", igm_flush_helper + "\nvoid inGameMenu(", 1) if "void inGameMenu(" in igm_code else igm_flush_helper + "\n" + igm_code
            igm_code = re.sub(pattern, r'\1\n\tpmd_flush_log_to_sd();', igm_code, count=1, flags=re.M)
        with open(igm_path, "w", encoding="utf-8") as f:
            f.write(igm_code)
import os, re, glob

arm9_candidates = glob.glob("retail/arm9/source/*.cpp") + glob.glob("retail/arm9/source/*.c")
for path in arm9_candidates:
with open(path, "r", encoding="utf-8", errors="ignore") as f:
    src = f.read()
if "fatInitDefault()" in src:
    hook_arm9 = r'''
{
    FILE* f_test = fopen("fat:/_nds/nds-bootstrap/pmd_debug.log", "r+b");
    if (f_test) {
        const char* msg = "[ARM9_FAT_OK]\n";
        fwrite(msg, 1, 14, f_test);
        fclose(f_test);
    }
}
'''
    src = src.replace("fatInitDefault();", "fatInitDefault();\n" + hook_arm9, 1)
    with open(path, "w", encoding="utf-8") as f:
        f.write(src)
    print("Patched ARM9 direct log writer in:", path)
    break
