#ifndef PMD_WIFI_TMIO_SDIO_H
#define PMD_WIFI_TMIO_SDIO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define SDIO_BLOCK_SZ 128u

typedef struct SdioState {
    uint16_t cur_clock;
    uint8_t  cur_width;
    uint8_t  caps;
    uint8_t  revision;
    uint16_t rca;
    uint16_t manfid_code;
    uint16_t manfid_id;
    uint16_t target_clock;
    uint8_t  target_width;
    bool     inited;
    uint32_t last_err;
} SdioState;

/* Bare-metal NVRAM (SPI Firmware Flash) read — safe with IME=0 */
void pw_nvram_read(uint32_t addr, void *out, size_t len);

/* Select TWL Atheros Wi-Fi module vs NTR Mitsumi module (0x04004C04) */
void pw_gpio_set_atheros(bool enable);
bool pw_gpio_is_atheros(void);

/* Polling TMIO1 (0x04004A00) + SDIO card interface */
bool tmio1_init(SdioState *s);
bool sdio_probe_or_boot_step0(SdioState *s, bool *needs_boot);
bool sdio_boot_cmd5_poll(SdioState *s, bool *ready);
bool sdio_finish_init(SdioState *s);
bool sdio_enable_func1_start(SdioState *s);
bool sdio_enable_func1_poll(SdioState *s, bool *ready);

bool sdio_set_irq_enable(SdioState *s, unsigned func, bool enable);
bool sdio_card_irq_pending(void);
void sdio_card_irq_ack(void);

bool sdio_read_direct(SdioState *s, unsigned func, unsigned addr, void *out, size_t size);
bool sdio_write_direct(SdioState *s, unsigned func, unsigned addr, const void *in, size_t size);
bool sdio_read_ext(SdioState *s, unsigned func, unsigned addr, void *out, size_t size);
bool sdio_write_ext(SdioState *s, unsigned func, unsigned addr, const void *in, size_t size);

#endif /* PMD_WIFI_TMIO_SDIO_H */
