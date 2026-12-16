#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

// Standard Nintendo LZ77 (0x10) encoder compatible with nds-bootstrap ARM9 LZ77UnCompWram
static uint8_t* lz77_compress(const uint8_t* src, size_t src_len, size_t* out_len) {
    size_t max_out = src_len + (src_len / 8) + 32;
    uint8_t* dst = (uint8_t*)malloc(max_out);
    if (!dst) return NULL;

    // 4-byte header: 0x10 | (uncompressed_size << 8)
    dst[0] = 0x10;
    dst[1] = (uint8_t)(src_len & 0xFF);
    dst[2] = (uint8_t)((src_len >> 8) & 0xFF);
    dst[3] = (uint8_t)((src_len >> 16) & 0xFF);

    size_t sp = 0, dp = 4;
    while (sp < src_len) {
        size_t flag_pos = dp++;
        uint8_t flags = 0;

        for (int bit = 7; bit >= 0 && sp < src_len; bit--) {
            size_t best_len = 0, best_disp = 0;
            size_t max_disp = (sp > 4096) ? 4096 : sp;
            size_t max_len = (src_len - sp > 18) ? 18 : (src_len - sp);

            if (max_len >= 3) {
                for (size_t d = 1; d <= max_disp; d++) {
                    size_t l = 0;
                    while (l < max_len && src[sp - d + l] == src[sp + l]) l++;
                    if (l > best_len) {
                        best_len = l;
                        best_disp = d;
                        if (best_len == max_len) break;
                    }
                }
            }

            if (best_len >= 3) {
                flags |= (1 << bit);
                uint16_t token = (uint16_t)(((best_len - 3) << 12) | ((best_disp - 1) & 0x0FFF));
                dst[dp++] = (uint8_t)(token >> 8);
                dst[dp++] = (uint8_t)(token & 0xFF);
                sp += best_len;
            } else {
                dst[dp++] = src[sp++];
            }
        }
        dst[flag_pos] = flags;
    }

    while (dp & 3) dst[dp++] = 0; // 4-byte align
    *out_len = dp;
    return dst;
}

int main(int argc, char** argv) {
    const char* file = NULL;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] != '-') file = argv[i];
    }
    if (!file) return 1;

    FILE* f = fopen(file, "rb");
    if (!f) return 1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t* buf = (uint8_t*)malloc(sz);
    if (fread(buf, 1, sz, f) != (size_t)sz) { fclose(f); return 1; }
    fclose(f);

    size_t out_sz = 0;
    uint8_t* comp = lz77_compress(buf, (size_t)sz, &out_sz);
    free(buf);
    if (!comp) return 1;

    f = fopen(file, "wb");
    if (!f) return 1;
    fwrite(comp, 1, out_sz, f);
    fclose(f);
    free(comp);
    return 0;
}
