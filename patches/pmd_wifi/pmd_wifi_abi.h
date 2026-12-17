#ifndef PMD_WIFI_ABI_H
#define PMD_WIFI_ABI_H

#include <stdint.h>
#include <stdbool.h>

#define PMD_WIFI_BASE       0x0DF60000u
#define PMD_WIFI_MAX_BIN    0x00010000u /* 64 KiB code + rodata + data */
#define PMD_WIFI_END        0x0DF80000u /* 128 KiB total reserved (code+data+bss) */
#define PMD_WIFI_PAGE_OFF   0x005A0000u /* Unused TWLSDK ARM7i region in 6 MiB pagefile */

#define PMD_WIFI_MAGIC      0x57444D50u /* 'PMDW' */
#define PMD_WIFI_VERSION    1u
#define PMD_WIFI_PORT       49520u

#define PMD_WIFI_FLAG_AUTO  (1u << 0)

/* Control commands passed from cardenginei_arm7 inGameMenu */
#define PMD_WIFI_CMD_STATUS     0u /* Fill 13-char + NUL status string */
#define PMD_WIFI_CMD_TOGGLE     1u /* Toggle enabled / disabled cleanly */
#define PMD_WIFI_CMD_RECONNECT  2u /* Force clean reconnect */

typedef bool (*pmd_pkt_v2_fn)(unsigned char *out288);
typedef void (*pmd_wifi_tick_fn)(uint32_t frame, pmd_pkt_v2_fn pkt_fn);
typedef void (*pmd_wifi_ctrl_fn)(uint32_t cmd, unsigned char *status14);

typedef struct PmdWifiHeader {
    uint32_t         magic;
    uint32_t         version;
    uint32_t         bss_start;
    uint32_t         bss_end;
    uint8_t          phone_ip[4];
    uint16_t         phone_port;
    uint16_t         flags;
    pmd_wifi_tick_fn fn_tick;
    pmd_wifi_ctrl_fn fn_ctrl;
} PmdWifiHeader;

#endif /* PMD_WIFI_ABI_H */
