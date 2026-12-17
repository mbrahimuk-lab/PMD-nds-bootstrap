#include "tmio_sdio.h"
#include "crypto.h"

/* =========================================================================
 * ARM7 TWL MMIO definitions (verified against Calico & GBATEK)
 * ========================================================================= */
#define REG_SPICNT       (*(volatile uint16_t *)0x040001C0u)
#define REG_SPIDATA      (*(volatile uint16_t *)0x040001C2u)
#define REG_GPIO_WL      (*(volatile uint16_t *)0x04004C04u)
#define GPIO_WL_MITSUMI  (1u << 8)

#define TMIO1_BASE       0x04004A00u
#define TMIO1_FIFO32     (*(volatile uint32_t *)0x04004B0Cu)

#define TREG16(off)      (*(volatile uint16_t *)(TMIO1_BASE + (off)))
#define TREG32(off)      (*(volatile uint32_t *)(TMIO1_BASE + (off)))

#define TMIO_CMD         0x000u
#define TMIO_PORTSEL     0x002u
#define TMIO_CMDARG_LO   0x004u
#define TMIO_CMDARG_HI   0x006u
#define TMIO_STOP        0x008u
#define TMIO_BLKCNT      0x00Au
#define TMIO_CMDRESP0    0x00Cu
#define TMIO_STAT_LO     0x01Cu
#define TMIO_STAT_HI     0x01Eu
#define TMIO_MASK_LO     0x020u
#define TMIO_MASK_HI     0x022u
#define TMIO_CLKCTL      0x024u
#define TMIO_BLKLEN      0x026u
#define TMIO_OPTION      0x028u
#define TMIO_FIFO16      0x030u
#define TMIO_SDIOCTL     0x034u
#define TMIO_SDIO_STAT   0x036u
#define TMIO_SDIO_MASK   0x038u
#define TMIO_FIFOCTL     0x0D8u
#define TMIO_RESET       0x0E0u
#define TMIO_EXT_SDIO    0x0F4u
#define TMIO_EXT_MASK_LO 0x0FCu
#define TMIO_EXT_MASK_HI 0x0FEu
#define TMIO_CNT32       0x100u
#define TMIO_BLKLEN32    0x104u
#define TMIO_BLKCNT32    0x108u

/* TMIO_CMD flags */
#define TMIO_CMD_RESP_NONE     (3u << 8)
#define TMIO_CMD_RESP_48       (4u << 8)
#define TMIO_CMD_RESP_48_BUSY  (5u << 8)
#define TMIO_CMD_RESP_48_NOCRC (7u << 8)
#define TMIO_CMD_TX            (1u << 11)
#define TMIO_CMD_TX_READ       (1u << 12)
#define TMIO_CMD_TX_MULTI      (1u << 13)
#define TMIO_CMD_TX_SDIO       (1u << 14)

#define SDIO_CMD_GO_IDLE           (0u  | TMIO_CMD_RESP_NONE)
#define SDIO_CMD_GET_RELATIVE_ADDR (3u  | TMIO_CMD_RESP_48)
#define SDIO_CMD_SEND_OP_COND      (5u  | TMIO_CMD_RESP_48_NOCRC)
#define SDIO_CMD_SELECT_CARD       (7u  | TMIO_CMD_RESP_48_BUSY)
#define SDIO_CMD_RW_DIRECT         (52u | TMIO_CMD_RESP_48)
#define SDIO_CMD_RW_EXTENDED       (53u | TMIO_CMD_RESP_48 | TMIO_CMD_TX | TMIO_CMD_TX_SDIO)

/* TMIO_STAT bits */
#define STAT_RESPEND    (1u << 0)
#define STAT_DATAEND    (1u << 2)
#define STAT_FIFO16_RX  (1u << 24)
#define STAT_FIFO16_TX  (1u << 25)
#define STAT_CMD_BUSY   (1u << 30)
#define STAT_ERRORS     ((1u << 16) | (1u << 17) | (1u << 18) | (1u << 19) | \
                         (1u << 20) | (1u << 21) | (1u << 22) | (1u << 31))

/* TMIO_CNT32 bits */
#define CNT32_ENABLE       (1u << 1)
#define CNT32_STAT_RECV    (1u << 8)
#define CNT32_STAT_NOTSEND (1u << 9)
#define CNT32_FIFO_CLEAR   (1u << 10)

#define SYSTEM_CLOCK 33513982u

static void spin_delay(uint32_t loops) {
    while (loops--) {
        __asm__ volatile("" ::: "memory");
    }
}

/* =========================================================================
 * Bare-metal SPI NVRAM reader (safe with IME=0)
 * ========================================================================= */
static uint8_t spi_xfer(uint16_t cnt, uint8_t val) {
    REG_SPICNT = cnt;
    REG_SPIDATA = val;
    while (REG_SPICNT & 0x80u) {}
    return (uint8_t)(REG_SPIDATA & 0xFFu);
}

void pw_nvram_read(uint32_t addr, void *out, size_t len) {
    if (!len) return;
    while (REG_SPICNT & 0x80u) {}
    const uint16_t hold = 0x8900u; /* ENABLE | HOLD | NVRAM | 4MHz */
    const uint16_t last = 0x8100u; /* ENABLE | NVRAM | 4MHz */
    spi_xfer(hold, 0x03u); /* READ */
    spi_xfer(hold, (uint8_t)(addr >> 16));
    spi_xfer(hold, (uint8_t)(addr >> 8));
    spi_xfer(hold, (uint8_t)(addr));
    uint8_t *dst = (uint8_t *)out;
    for (size_t i = 0; i + 1 < len; ++i) {
        dst[i] = spi_xfer(hold, 0);
    }
    dst[len - 1] = spi_xfer(last, 0);
    REG_SPICNT = 0;
}

void pw_gpio_set_atheros(bool enable) {
    uint16_t cur = REG_GPIO_WL;
    uint16_t nxt = enable ? (uint16_t)(cur & ~GPIO_WL_MITSUMI)
                          : (uint16_t)(cur | GPIO_WL_MITSUMI);
    if (cur != nxt) {
        REG_GPIO_WL = nxt;
        if (!enable) spin_delay(40000); /* ~5ms settling for Mitsumi */
    }
}

bool pw_gpio_is_atheros(void) {
    return (REG_GPIO_WL & GPIO_WL_MITSUMI) == 0;
}

/* =========================================================================
 * TMIO1 Polling Engine (Zero IRQ, Zero NDMA, 2x16-bit reg writes)
 * ========================================================================= */
static uint16_t tmio_select_clock(uint32_t freq) {
    if (freq < (SYSTEM_CLOCK >> 8)) return 0x80u;
    if (freq < (SYSTEM_CLOCK >> 7)) return 0x40u;
    if (freq < (SYSTEM_CLOCK >> 6)) return 0x20u;
    if (freq < (SYSTEM_CLOCK >> 5)) return 0x10u;
    if (freq < (SYSTEM_CLOCK >> 4)) return 0x08u;
    if (freq < (SYSTEM_CLOCK >> 3)) return 0x04u;
    if (freq < (SYSTEM_CLOCK >> 2)) return 0x02u;
    if (freq < (SYSTEM_CLOCK >> 1)) return 0x01u;
    return 0x00u;
}

static uint32_t decode_tran_speed(uint8_t ts) {
    static const uint16_t units[4] = { 10, 100, 1000, 10000 };
    static const uint8_t mult[16]  = { 0,10,12,13,15,20,25,30,35,40,45,50,55,60,70,80 };
    uint8_t u = ts & 7u;
    uint8_t m = (ts >> 3) & 0xFu;
    if (u < 4u) return 1000u * (uint32_t)units[u] * (uint32_t)mult[m];
    return 0;
}

static void tmio_apply_port(SdioState *s) {
    if (s->cur_width != s->target_width) {
        s->cur_width = s->target_width;
        uint16_t opt = TREG16(TMIO_OPTION) & (uint16_t)~(1u << 15);
        if (s->cur_width == 1u) opt |= (uint16_t)(1u << 15);
        TREG16(TMIO_OPTION) = opt;
    }
    if (s->cur_clock != s->target_clock) {
        s->cur_clock = s->target_clock;
        uint16_t clkmask = 0x02FFu;
        uint16_t clk0 = TREG16(TMIO_CLKCTL) & (uint16_t)~(1u << 8);
        uint16_t clk1 = (uint16_t)((clk0 & ~clkmask) | (s->cur_clock & clkmask));
        uint16_t clk2 = (uint16_t)(clk1 | (1u << 8));
        TREG16(TMIO_CLKCTL) = clk0;
        TREG16(TMIO_CLKCTL) = clk1;
        TREG16(TMIO_CLKCTL) = clk2;
    }
}

bool tmio1_init(SdioState *s) {
    pw_memset(s, 0, sizeof(*s));
    unsigned num_ports = (TREG16(TMIO_PORTSEL) >> 8) & 7u;
    if (num_ports == 0) {
        s->last_err = 0xE001u;
        return false;
    }

    s->cur_clock = 0xFFFFu;
    s->cur_width = 0xFFu;
    s->target_clock = tmio_select_clock(400000u);
    s->target_width = 1u;

    /* Soft reset TMIO1 */
    TREG16(TMIO_RESET) &= (uint16_t)~1u;
    TREG16(TMIO_RESET) |= 1u;

    /* Mask all hardware IRQs (we poll registers directly with IME=0) */
    TREG16(TMIO_MASK_LO) = 0xFFFFu;
    TREG16(TMIO_MASK_HI) = 0xFFFFu;
    TREG16(TMIO_SDIOCTL) = 0u;
    TREG16(TMIO_SDIO_MASK) = 0xFFFFu;
    TREG16(TMIO_EXT_SDIO) = (uint16_t)(7u << 8);
    TREG16(TMIO_EXT_MASK_LO) = 0xFFFFu;
    TREG16(TMIO_EXT_MASK_HI) = 0xFFFFu;

    /* Select port 0 */
    TREG16(TMIO_PORTSEL) = (uint16_t)(TREG16(TMIO_PORTSEL) & ~3u);

    /* Configure 32-bit FIFO default + options */
    TREG16(TMIO_CNT32) = (uint16_t)(CNT32_ENABLE | CNT32_FIFO_CLEAR);
    TREG16(TMIO_FIFOCTL) = (1u << 1); /* MODE32 */
    TREG16(TMIO_OPTION) = (uint16_t)(14u | (14u << 4) | (1u << 14));

    s->inited = true;
    return true;
}

bool sdio_card_irq_pending(void) {
    return (TREG16(TMIO_SDIO_STAT) & 1u) != 0;
}

void sdio_card_irq_ack(void) {
    TREG16(TMIO_SDIO_STAT) = (uint16_t)~1u;
}

static bool tmio_transact(SdioState *s, uint16_t cmd, uint32_t arg,
                          void *buf, uint16_t blk_size, uint16_t num_blks,
                          uint32_t *resp_out) {
    /* Bounded wait for TMIO idle */
    for (uint32_t w = 0; w < 100000u; ++w) {
        if (!(TREG32(TMIO_STAT_LO) & STAT_CMD_BUSY)) break;
        if (w == 99999u) { s->last_err = 0xE002u; return false; }
    }

    tmio_apply_port(s);

    if ((cmd & 0x3Fu) == 0u) {
        spin_delay(8000); /* ~1ms after clock setup before GO_IDLE */
    }

    bool has_tx = (cmd & TMIO_CMD_TX) != 0;
    bool is_read = (cmd & TMIO_CMD_TX_READ) != 0;
    bool use_fifo32 = false;

    if (has_tx) {
        uint16_t stop = (uint16_t)(TREG16(TMIO_STOP) & ~0x0101u);
        if (cmd & TMIO_CMD_TX_MULTI) stop |= 0x0100u; /* AUTO_STOP */
        TREG16(TMIO_STOP) = stop;
        TREG16(TMIO_BLKLEN) = blk_size;
        TREG16(TMIO_BLKCNT) = num_blks;
        TREG16(TMIO_BLKLEN32) = blk_size;
        TREG16(TMIO_BLKCNT32) = num_blks;

        bool aligned = ((((uintptr_t)buf) | blk_size) & 3u) == 0;
        if (blk_size >= 0x80u && aligned) {
            use_fifo32 = true;
            TREG16(TMIO_FIFOCTL) = (1u << 1); /* MODE32 */
            TREG16(TMIO_CNT32) = (uint16_t)(CNT32_ENABLE | CNT32_FIFO_CLEAR);
        } else {
            use_fifo32 = false;
            TREG16(TMIO_CNT32) = 0u;
            TREG16(TMIO_FIFOCTL) = 0u; /* MODE16 */
        }
    }

    /* Clear STAT flags via two 16-bit writes (TMIO hardware erratum #1) */
    uint32_t clr = ~(STAT_RESPEND | STAT_DATAEND | STAT_FIFO16_RX | STAT_FIFO16_TX | STAT_ERRORS);
    TREG16(TMIO_STAT_LO) = (uint16_t)(clr & 0xFFFFu);
    TREG16(TMIO_STAT_HI) = (uint16_t)(clr >> 16);

    /* Issue command via two 16-bit CMDARG writes */
    TREG16(TMIO_CMDARG_LO) = (uint16_t)(arg & 0xFFFFu);
    TREG16(TMIO_CMDARG_HI) = (uint16_t)(arg >> 16);
    TREG16(TMIO_CMD) = cmd;

    uint32_t pending = has_tx ? (uint32_t)num_blks : 0u;
    uint8_t *p8 = (uint8_t *)buf;
    bool got_resp = false;
    uint32_t spin = 0;

    while (spin++ < 250000u) {
        uint32_t st = TREG32(TMIO_STAT_LO);
        if (st & STAT_ERRORS) {
            s->last_err = st & STAT_ERRORS;
            TREG16(TMIO_CNT32) = (uint16_t)(CNT32_ENABLE | CNT32_FIFO_CLEAR);
            TREG16(TMIO_FIFOCTL) = (1u << 1);
            TREG16(TMIO_STAT_LO) = (uint16_t)(clr & 0xFFFFu);
            TREG16(TMIO_STAT_HI) = (uint16_t)(clr >> 16);
            return false;
        }

        if (!got_resp && (st & STAT_RESPEND)) {
            got_resp = true;
            if (resp_out) *resp_out = TREG32(TMIO_CMDRESP0);
            TREG16(TMIO_STAT_LO) = (uint16_t)~STAT_RESPEND;
        }

        if (pending > 0u) {
            if (use_fifo32) {
                uint16_t c32 = TREG16(TMIO_CNT32);
                if (is_read && (c32 & CNT32_STAT_RECV)) {
                    uint32_t *p32 = (uint32_t *)p8;
                    for (uint32_t i = 0; i < blk_size; i += 4u) {
                        *p32++ = TMIO1_FIFO32;
                    }
                    p8 += blk_size;
                    pending--;
                    spin = 0;
                } else if (!is_read && !(c32 & CNT32_STAT_NOTSEND)) {
                    const uint32_t *p32 = (const uint32_t *)p8;
                    for (uint32_t i = 0; i < blk_size; i += 4u) {
                        TMIO1_FIFO32 = *p32++;
                    }
                    p8 += blk_size;
                    pending--;
                    spin = 0;
                }
            } else {
                if (is_read && (st & STAT_FIFO16_RX)) {
                    TREG16(TMIO_STAT_HI) = (uint16_t)~(STAT_FIFO16_RX >> 16);
                    for (uint32_t i = 0; i < blk_size; i += 2u) {
                        uint16_t v = TREG16(TMIO_FIFO16);
                        *p8++ = (uint8_t)(v & 0xFFu);
                        if (i + 1u < blk_size) *p8++ = (uint8_t)(v >> 8);
                    }
                    pending--;
                    spin = 0;
                } else if (!is_read && (st & STAT_FIFO16_TX)) {
                    TREG16(TMIO_STAT_HI) = (uint16_t)~(STAT_FIFO16_TX >> 16);
                    for (uint32_t i = 0; i < blk_size; i += 2u) {
                        uint16_t v = *p8++;
                        if (i + 1u < blk_size) v |= (uint16_t)((uint16_t)(*p8++) << 8);
                        TREG16(TMIO_FIFO16) = v;
                    }
                    pending--;
                    spin = 0;
                }
            }
        }

        if (got_resp && pending == 0u) {
            if (!has_tx) break;
            /* For writes or small reads wait briefly for DATAEND or idle */
            if ((st & STAT_DATAEND) || !(st & STAT_CMD_BUSY)) {
                TREG16(TMIO_STAT_LO) = (uint16_t)~STAT_DATAEND;
                break;
            }
        }
    }

    if (!use_fifo32 && has_tx) {
        TREG16(TMIO_CNT32) = (uint16_t)(CNT32_ENABLE | CNT32_FIFO_CLEAR);
        TREG16(TMIO_FIFOCTL) = (1u << 1);
    }

    if (!got_resp || pending != 0u) {
        s->last_err = 0xE003u;
        return false;
    }
    return true;
}

bool sdio_read_direct(SdioState *s, unsigned func, unsigned addr, void *out, size_t size) {
    uint8_t *dst = (uint8_t *)out;
    for (size_t i = 0; i < size; ++i) {
        uint32_t arg = (((addr + i) & 0x1FFFFu) << 9) | ((func & 7u) << 28);
        uint32_t resp = 0;
        if (!tmio_transact(s, SDIO_CMD_RW_DIRECT, arg, NULL, 0, 0, &resp)) return false;
        if ((resp >> 8) & 0xCFu) { s->last_err = 0xE010u | (resp >> 8); return false; }
        dst[i] = (uint8_t)(resp & 0xFFu);
    }
    return true;
}

bool sdio_write_direct(SdioState *s, unsigned func, unsigned addr, const void *in, size_t size) {
    const uint8_t *src = (const uint8_t *)in;
    for (size_t i = 0; i < size; ++i) {
        uint32_t arg = (uint32_t)src[i] | (((addr + i) & 0x1FFFFu) << 9) |
                       ((func & 7u) << 28) | (1u << 31);
        uint32_t resp = 0;
        if (!tmio_transact(s, SDIO_CMD_RW_DIRECT, arg, NULL, 0, 0, &resp)) return false;
        if ((resp >> 8) & 0xCFu) { s->last_err = 0xE011u | (resp >> 8); return false; }
    }
    return true;
}

static bool sdio_rw_ext(SdioState *s, unsigned func, unsigned addr,
                        void *buf, size_t size, bool is_write) {
    uint32_t arg = ((addr & 0x1FFFFu) << 9) | (1u << 26) | ((func & 7u) << 28) |
                   (is_write ? (1u << 31) : 0u);
    uint16_t cmd = SDIO_CMD_RW_EXTENDED | (is_write ? 0u : TMIO_CMD_TX_READ);
    uint16_t blk_size, num_blks;

    if (size < SDIO_BLOCK_SZ) {
        blk_size = (uint16_t)size;
        num_blks = 1u;
        arg |= (size & 0x1FFu);
    } else {
        if ((size & (SDIO_BLOCK_SZ - 1u)) != 0u) { s->last_err = 0xE012u; return false; }
        blk_size = SDIO_BLOCK_SZ;
        num_blks = (uint16_t)(size / SDIO_BLOCK_SZ);
        arg |= (1u << 27) | (num_blks & 0x1FFu);
        if (num_blks > 1u) cmd |= TMIO_CMD_TX_MULTI;
    }

    uint32_t resp = 0;
    if (!tmio_transact(s, cmd, arg, buf, blk_size, num_blks, &resp)) return false;
    if ((resp >> 8) & 0xCFu) { s->last_err = 0xE013u | (resp >> 8); return false; }
    return true;
}

bool sdio_read_ext(SdioState *s, unsigned func, unsigned addr, void *out, size_t size) {
    return sdio_rw_ext(s, func, addr, out, size, false);
}

bool sdio_write_ext(SdioState *s, unsigned func, unsigned addr, const void *in, size_t size) {
    return sdio_rw_ext(s, func, addr, (void *)in, size, true);
}

bool sdio_set_irq_enable(SdioState *s, unsigned func, bool enable) {
    uint8_t ie = 0;
    if (!sdio_read_direct(s, 0, 0x00004u, &ie, 1)) return false;
    uint8_t mask = (uint8_t)(1u << func);
    if (enable) {
        ie |= (uint8_t)(mask | 1u);
    } else {
        ie &= (uint8_t)~mask;
        if (ie == 1u) ie = 0u;
    }
    if (!sdio_write_direct(s, 0, 0x00004u, &ie, 1)) return false;
    if (enable) {
        TREG16(TMIO_SDIO_STAT) = (uint16_t)~1u;
        TREG16(TMIO_SDIOCTL) |= 1u; /* Enable DAT1 SDIO IRQ sensing (polled via SDIO_STAT) */
    } else {
        TREG16(TMIO_SDIOCTL) &= (uint16_t)~1u;
    }
    return true;
}

/* =========================================================================
 * Non-blocking SDIO Card Enumeration & Initialization (Calico sequence)
 * ========================================================================= */
bool sdio_probe_or_boot_step0(SdioState *s, bool *needs_boot) {
    uint8_t irq_en = 0;
    if (sdio_read_direct(s, 0, 0x00004u, &irq_en, 1)) {
        *needs_boot = false;
        return true;
    }
    *needs_boot = true;
    uint32_t resp = 0;
    if (!tmio_transact(s, SDIO_CMD_GO_IDLE, 0, NULL, 0, 0, NULL)) return false;
    if (!tmio_transact(s, SDIO_CMD_SEND_OP_COND, 0, NULL, 0, 0, &resp)) return false;
    return true;
}

bool sdio_boot_cmd5_poll(SdioState *s, bool *ready) {
    uint32_t resp = 0;
    if (!tmio_transact(s, SDIO_CMD_SEND_OP_COND, (1u << 20), NULL, 0, 0, &resp)) return false;
    if (!(resp & (1u << 31))) {
        *ready = false;
        return true;
    }
    if (!tmio_transact(s, SDIO_CMD_GET_RELATIVE_ADDR, 0, NULL, 0, 0, &resp)) return false;
    s->rca = (uint16_t)(resp >> 16);
    if (!tmio_transact(s, SDIO_CMD_SELECT_CARD, (uint32_t)s->rca << 16, NULL, 0, 0, &resp)) return false;
    *ready = true;
    return true;
}

bool sdio_finish_init(SdioState *s) {
    uint8_t zero = 0;
    if (!sdio_write_direct(s, 0, 0x00004u, &zero, 1)) return false;
    if (!sdio_read_direct(s, 0, 0x00000u, &s->revision, 1)) return false;

    if ((s->revision & 0xF0u) >= 0x10u) {
        uint8_t pwr = 0;
        if (sdio_read_direct(s, 0, 0x00012u, &pwr, 1) && (pwr & 1u)) {
            pwr = 2u;
            if (!sdio_write_direct(s, 0, 0x00012u, &pwr, 1)) return false;
        }
    }

    if (!sdio_read_direct(s, 0, 0x00008u, &s->caps, 1)) return false;

    uint8_t cis_bytes[3] = {0, 0, 0};
    if (!sdio_read_direct(s, 0, 0x00009u, cis_bytes, 3)) return false;
    uint32_t cis = (uint32_t)cis_bytes[0] | ((uint32_t)cis_bytes[1] << 8) | ((uint32_t)cis_bytes[2] << 16);

    uint32_t max_speed = 0;
    for (int guard = 0; guard < 32; ++guard) {
        uint8_t tup[2];
        if (!sdio_read_direct(s, 0, cis, tup, 2)) return false;
        cis += 2u;
        if (tup[0] == 0xFFu) break;
        if (tup[0] == 0x20u && tup[1] >= 4u) {
            uint8_t m[4];
            if (!sdio_read_direct(s, 0, cis, m, 4)) return false;
            s->manfid_code = (uint16_t)(m[0] | ((uint16_t)m[1] << 8));
            s->manfid_id   = (uint16_t)(m[2] | ((uint16_t)m[3] << 8));
        } else if (tup[0] == 0x22u && tup[1] >= 4u) {
            uint8_t f[4];
            if (!sdio_read_direct(s, 0, cis, f, 4)) return false;
            if (f[0] == 0x00u) max_speed = decode_tran_speed(f[3]);
        }
        cis += tup[1];
    }

    if (s->caps & 0x40u) {
        max_speed = 400000u;
        s->target_width = (s->caps & 0x80u) ? 4u : 1u;
    } else {
        s->target_width = 4u;
    }
    if (!max_speed) max_speed = 25000000u;
    s->target_clock = tmio_select_clock(max_speed);

    uint8_t bus_ctl = (uint8_t)(0x80u | (s->target_width == 4u ? 0x02u : 0u));
    if (!sdio_write_direct(s, 0, 0x00007u, &bus_ctl, 1)) return false;

    s->caps &= (uint8_t)~0x20u;
    if (!sdio_write_direct(s, 0, 0x00008u, &s->caps, 1)) return false;

    uint8_t blk[2] = { (uint8_t)(SDIO_BLOCK_SZ & 0xFFu), (uint8_t)(SDIO_BLOCK_SZ >> 8) };
    if (!sdio_write_direct(s, 0, 0x00010u, blk, 2)) return false;
    if (!sdio_write_direct(s, 0, 0x00110u, blk, 2)) return false;
    return true;
}

bool sdio_enable_func1_start(SdioState *s) {
    uint8_t mask = (1u << 1);
    return sdio_write_direct(s, 0, 0x00002u, &mask, 1);
}

bool sdio_enable_func1_poll(SdioState *s, bool *ready) {
    uint8_t rdy = 0;
    if (!sdio_read_direct(s, 0, 0x00003u, &rdy, 1)) return false;
    *ready = ((rdy & (1u << 1)) != 0u);
    return true;
}
