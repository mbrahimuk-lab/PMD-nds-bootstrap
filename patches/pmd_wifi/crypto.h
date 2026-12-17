#ifndef PMD_WIFI_CRYPTO_H
#define PMD_WIFI_CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

void *pw_memcpy(void *dst, const void *src, size_t n);
void *pw_memset(void *dst, int val, size_t n);
int   pw_memcmp(const void *a, const void *b, size_t n);

uint16_t pw_crc16(const uint8_t *data, size_t len);

/* SHA-1 & HMAC-SHA1 (all working buffers live in static BSS to keep IRQ stack tiny) */
void pw_sha1(uint8_t out20[20], const uint8_t *data, size_t len);
void pw_hmac_sha1(uint8_t out20[20],
                  const uint8_t *key, size_t key_len,
                  const uint8_t *data, size_t data_len);

/* WPA2 PRF-X (IEEE 802.11i) — caller provides pad with final counter byte */
void pw_wpa_prf(uint8_t *out, size_t out_len,
                const uint8_t *key, size_t key_len,
                uint8_t *pad, size_t pad_len);

/* RFC 3394 AES-128 Key Unwrap (in and out may alias; num_blk = 64-bit blocks excluding 8-byte IV) */
bool pw_aes128_unwrap(const uint8_t kek[16], const uint8_t *in, uint8_t *out, size_t num_blk);

#endif /* PMD_WIFI_CRYPTO_H */
