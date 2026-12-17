#include "crypto.h"

void *pw_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) *d++ = *s++;
    return dst;
}

void *pw_memset(void *dst, int val, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    while (n--) *d++ = (uint8_t)val;
    return dst;
}

int pw_memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *p = (const uint8_t *)a;
    const uint8_t *q = (const uint8_t *)b;
    while (n--) {
        if (*p != *q) return (int)*p - (int)*q;
        p++; q++;
    }
    return 0;
}

uint16_t pw_crc16(const uint8_t *data, size_t len) {
    uint16_t crc = 0;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            if (crc & 1u) crc = (uint16_t)((crc >> 1) ^ 0xA001u);
            else          crc >>= 1;
        }
    }
    return crc;
}

/* =========================================================================
 * SHA-1 (RFC 3174) using static BSS scratch so IRQ stack stays < 128 B
 * ========================================================================= */
typedef struct {
    uint32_t h[5];
    uint32_t total;
    uint8_t  buf[64];
    uint32_t buflen;
} Sha1Ctx;

static Sha1Ctx  s_sha;
static uint32_t s_sha_w[80];
static uint8_t  s_hmac_key[64];
static uint8_t  s_hmac_inner[20];

static inline uint32_t rol32(uint32_t v, unsigned n) {
    return (v << n) | (v >> (32u - n));
}

static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v);
}

static void sha1_block(const uint8_t blk[64]) {
    for (int i = 0; i < 16; ++i)
        s_sha_w[i] = rd_be32(blk + i * 4);
    for (int i = 16; i < 80; ++i)
        s_sha_w[i] = rol32(s_sha_w[i - 3] ^ s_sha_w[i - 8] ^ s_sha_w[i - 14] ^ s_sha_w[i - 16], 1);

    uint32_t a = s_sha.h[0];
    uint32_t b = s_sha.h[1];
    uint32_t c = s_sha.h[2];
    uint32_t d = s_sha.h[3];
    uint32_t e = s_sha.h[4];

    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d);           k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d);    k = 0x8F1BBCDCu; }
        else             { f = b ^ c ^ d;                      k = 0xCA62C1D6u; }
        uint32_t t = rol32(a, 5) + f + e + k + s_sha_w[i];
        e = d; d = c; c = rol32(b, 30); b = a; a = t;
    }

    s_sha.h[0] += a; s_sha.h[1] += b; s_sha.h[2] += c;
    s_sha.h[3] += d; s_sha.h[4] += e;
}

static void sha1_init(void) {
    s_sha.h[0] = 0x67452301u;
    s_sha.h[1] = 0xEFCDAB89u;
    s_sha.h[2] = 0x98BADCFEu;
    s_sha.h[3] = 0x10325476u;
    s_sha.h[4] = 0xC3D2E1F0u;
    s_sha.total = 0;
    s_sha.buflen = 0;
}

static void sha1_update(const uint8_t *data, size_t len) {
    s_sha.total += (uint32_t)len;
    while (len > 0) {
        if (s_sha.buflen == 0 && len >= 64) {
            sha1_block(data);
            data += 64;
            len -= 64;
        } else {
            size_t take = 64 - s_sha.buflen;
            if (take > len) take = len;
            pw_memcpy(s_sha.buf + s_sha.buflen, data, take);
            s_sha.buflen += (uint32_t)take;
            data += take;
            len -= take;
            if (s_sha.buflen == 64) {
                sha1_block(s_sha.buf);
                s_sha.buflen = 0;
            }
        }
    }
}

static void sha1_final(uint8_t out20[20]) {
    uint32_t bits_lo = s_sha.total << 3;
    uint32_t bits_hi = s_sha.total >> 29;
    uint8_t pad = 0x80;
    sha1_update(&pad, 1);
    pad = 0;
    while (s_sha.buflen != 56) sha1_update(&pad, 1);
    uint8_t lenbuf[8];
    wr_be32(lenbuf + 0, bits_hi);
    wr_be32(lenbuf + 4, bits_lo);
    sha1_update(lenbuf, 8);
    for (int i = 0; i < 5; ++i)
        wr_be32(out20 + i * 4, s_sha.h[i]);
}

void pw_sha1(uint8_t out20[20], const uint8_t *data, size_t len) {
    sha1_init();
    sha1_update(data, len);
    sha1_final(out20);
}

void pw_hmac_sha1(uint8_t out20[20],
                  const uint8_t *key, size_t key_len,
                  const uint8_t *data, size_t data_len) {
    pw_memset(s_hmac_key, 0, 64);
    if (key_len > 64) {
        pw_sha1(s_hmac_key, key, key_len);
    } else {
        pw_memcpy(s_hmac_key, key, key_len);
    }

    for (int i = 0; i < 64; ++i) s_hmac_key[i] ^= 0x36u;
    sha1_init();
    sha1_update(s_hmac_key, 64);
    sha1_update(data, data_len);
    sha1_final(s_hmac_inner);

    for (int i = 0; i < 64; ++i) s_hmac_key[i] ^= (0x36u ^ 0x5Cu);
    sha1_init();
    sha1_update(s_hmac_key, 64);
    sha1_update(s_hmac_inner, 20);
    sha1_final(out20);
}

void pw_wpa_prf(uint8_t *out, size_t out_len,
                const uint8_t *key, size_t key_len,
                uint8_t *pad, size_t pad_len) {
    uint8_t tmp[20];
    uint8_t *ctr = pad + pad_len - 1;
    *ctr = 0;
    while (out_len > 0) {
        size_t take = out_len > 20 ? 20 : out_len;
        pw_hmac_sha1(tmp, key, key_len, pad, pad_len);
        (*ctr)++;
        pw_memcpy(out, tmp, take);
        out += take;
        out_len -= take;
    }
}

/* =========================================================================
 * Compact AES-128 Decrypt + RFC 3394 Key Unwrap (pure C, zero lookup bloat)
 * ========================================================================= */
static const uint8_t s_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t s_rsbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static uint8_t s_aes_rk[176];

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0u));
}

static uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) p ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return p;
}

static void aes128_expand(const uint8_t key[16]) {
    static const uint8_t rcon[10] = { 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36 };
    pw_memcpy(s_aes_rk, key, 16);
    for (int r = 1; r <= 10; ++r) {
        const uint8_t *prev = s_aes_rk + (r - 1) * 16;
        uint8_t *cur = s_aes_rk + r * 16;
        cur[0] = prev[0] ^ s_sbox[prev[13]] ^ rcon[r - 1];
        cur[1] = prev[1] ^ s_sbox[prev[14]];
        cur[2] = prev[2] ^ s_sbox[prev[15]];
        cur[3] = prev[3] ^ s_sbox[prev[12]];
        for (int i = 4; i < 16; ++i) cur[i] = prev[i] ^ cur[i - 4];
    }
}

static void aes128_decrypt_block(uint8_t st[16]) {
    uint8_t t[4];
    for (int i = 0; i < 16; ++i) st[i] ^= s_aes_rk[160 + i];

    for (int r = 9; r >= 0; --r) {
        /* InvShiftRows */
        uint8_t x;
        x = st[13]; st[13] = st[9];  st[9]  = st[5];  st[5]  = st[1];  st[1]  = x;
        x = st[2];  st[2]  = st[10]; st[10] = x;
        x = st[6];  st[6]  = st[14]; st[14] = x;
        x = st[3];  st[3]  = st[7];  st[7]  = st[11]; st[11] = st[15]; st[15] = x;

        /* InvSubBytes + AddRoundKey */
        const uint8_t *rk = s_aes_rk + r * 16;
        for (int i = 0; i < 16; ++i) st[i] = s_rsbox[st[i]] ^ rk[i];

        /* InvMixColumns (skip on final round r == 0) */
        if (r > 0) {
            for (int c = 0; c < 4; ++c) {
                uint8_t *col = st + c * 4;
                t[0] = gmul(col[0], 0x0E) ^ gmul(col[1], 0x0B) ^ gmul(col[2], 0x0D) ^ gmul(col[3], 0x09);
                t[1] = gmul(col[0], 0x09) ^ gmul(col[1], 0x0E) ^ gmul(col[2], 0x0B) ^ gmul(col[3], 0x0D);
                t[2] = gmul(col[0], 0x0D) ^ gmul(col[1], 0x09) ^ gmul(col[2], 0x0E) ^ gmul(col[3], 0x0B);
                t[3] = gmul(col[0], 0x0B) ^ gmul(col[1], 0x0D) ^ gmul(col[2], 0x09) ^ gmul(col[3], 0x0E);
                col[0] = t[0]; col[1] = t[1]; col[2] = t[2]; col[3] = t[3];
            }
        }
    }
}

bool pw_aes128_unwrap(const uint8_t kek[16], const uint8_t *in, uint8_t *out, size_t num_blk) {
    if (num_blk == 0 || num_blk > 32) return false;
    uint8_t A[8], B[16];
    aes128_expand(kek);
    pw_memcpy(A, in, 8);
    /* Safe even if out == in (shifts left by 8 bytes) */
    for (size_t i = 0; i < num_blk * 8; ++i) out[i] = in[8 + i];

    for (int j = 5; j >= 0; --j) {
        for (int i = (int)num_blk; i >= 1; --i) {
            uint8_t *R = out + (size_t)(i - 1) * 8;
            pw_memcpy(B, A, 8);
            pw_memcpy(B + 8, R, 8);
            uint32_t t = (uint32_t)((size_t)j * num_blk + (size_t)i);
            B[7] ^= (uint8_t)(t & 0xFFu);
            B[6] ^= (uint8_t)((t >> 8) & 0xFFu);
            aes128_decrypt_block(B);
            pw_memcpy(A, B, 8);
            pw_memcpy(R, B + 8, 8);
        }
    }

    for (int i = 0; i < 8; ++i) {
        if (A[i] != 0xA6u) return false;
    }
    return true;
}
