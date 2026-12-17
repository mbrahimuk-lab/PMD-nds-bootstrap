#include "pmd_wifi_abi.h"
#include "tmio_sdio.h"
#include "crypto.h"

/* Linker symbols */
extern uint8_t __bss_start[];
extern uint8_t __bss_end[];

void pmd_wifi_tick(uint32_t frame, pmd_pkt_v2_fn pkt_fn);
void pmd_wifi_ctrl(uint32_t cmd, unsigned char *status14);

/* Must be volatile (non-const) because conf_sd.cpp patches phone_ip/port/flags
 * in the binary header before cardenginei_arm7 loads it into 0x0DF60000! */
__attribute__((section(".pmd_wifi_head"), used))
volatile PmdWifiHeader g_pmd_wifi_hdr = {
    .magic      = PMD_WIFI_MAGIC,
    .version    = PMD_WIFI_VERSION,
    .bss_start  = (uint32_t)(uintptr_t)__bss_start,
    .bss_end    = (uint32_t)(uintptr_t)__bss_end,
    .phone_ip   = { 0, 0, 0, 0 },
    .phone_port = PMD_WIFI_PORT,
    .flags      = PMD_WIFI_FLAG_AUTO,
    .fn_tick    = pmd_wifi_tick,
    .fn_ctrl    = pmd_wifi_ctrl,
};

static void read_phone_ip(uint8_t out[4]) {
    out[0] = g_pmd_wifi_hdr.phone_ip[0];
    out[1] = g_pmd_wifi_hdr.phone_ip[1];
    out[2] = g_pmd_wifi_hdr.phone_ip[2];
    out[3] = g_pmd_wifi_hdr.phone_ip[3];
}

/* =========================================================================
 * Endian helpers (safe on ARM7TDMI with no unaligned loads/stores)
 * ========================================================================= */
static uint16_t rd_le16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void wr_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static uint16_t rd_be16(const uint8_t *p) { return ((uint16_t)p[0] << 8) | (uint16_t)p[1]; }
static uint32_t rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void wr_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

static uint16_t chan_to_freq(uint8_t ch) {
    if (ch >= 1 && ch <= 13) return (uint16_t)(2407u + ch * 5u);
    if (ch == 14) return 2484u;
    return 0u;
}
static uint8_t freq_to_chan(uint16_t f) {
    if (f >= 2412u && f <= 2472u) return (uint8_t)((f - 2407u) / 5u);
    if (f == 2484u) return 14u;
    return 0u;
}

/* =========================================================================
 * WFC Slot storage (DSi/3DS WPA2 Slots 4-6 + DS Slots 1-3)
 * ========================================================================= */
#define MAX_WFC_SLOTS 6

typedef struct WfcSlot {
    char     ssid[32];
    uint8_t  ssid_len;
    uint8_t  conn_type;   /* 0x00=Open/WEP, 0x10=WPA, 0x13=WPA-WPS */
    uint8_t  wep_mode;    /* 0=Open, 1=40b, 2=104b, 3=128b */
    uint8_t  wpa_mode;    /* 4=WPA-TKIP, 5=WPA2-TKIP, 6=WPA-AES, 7=WPA2-AES */
    uint8_t  wep_key[16];
    uint8_t  wpa_pmk[32];
    uint8_t  ip[4];
    uint8_t  gw[4];
    uint8_t  mask[4];
    bool     has_static_ip;
} WfcSlot;

/* Auth type matched during beacon scan */
enum {
    AUTH_OPEN      = 0,
    AUTH_WEP_40    = 1,
    AUTH_WEP_104   = 2,
    AUTH_WEP_128   = 3,
    AUTH_WPA_TKIP  = 4,
    AUTH_WPA2_TKIP = 5,
    AUTH_WPA_AES   = 6,
    AUTH_WPA2_AES  = 7,
};

typedef struct ScanHit {
    bool     valid;
    uint8_t  bssid[6];
    uint8_t  channel;
    uint8_t  auth_type;
    uint8_t  rssi;
} ScanHit;

/* =========================================================================
 * FSM States & Persistent BSS State (all large buffers live here, NEVER stack!)
 * ========================================================================= */
typedef enum WifiState {
    ST_IDLE = 0,
    ST_DISABLED,
    ST_NO_IP,
    ST_NO_SLOTS,
    ST_SDIO_BOOT,
    ST_SDIO_CMD5,
    ST_SDIO_FINISH,
    ST_SDIO_F1,
    ST_AR6K_RESET_WAIT,
    ST_AR6K_BMI,
    ST_AR6K_BOARD_WAIT,
    ST_AR6K_HTC_WAIT,
    ST_WMI_READY_WAIT,
    ST_WMI_CHAN_WAIT,
    ST_SCAN_START,
    ST_SCAN_WAIT,
    ST_ASSOC_START,
    ST_ASSOC_WAIT,
    ST_WPA_WAIT,
    ST_DHCP_START,
    ST_DHCP_OFFER_WAIT,
    ST_DHCP_ACK_WAIT,
    ST_ARP_WAIT,
    ST_LIVE,
    ST_BACKOFF,
} WifiState;

static SdioState s_sdio;
static WifiState s_st;
static uint8_t   s_err_code;
static bool      s_enabled;
static bool      s_initialized;
static uint32_t  s_last_frame;
static uint32_t  s_state_ticks;
static uint32_t  s_wait_ticks;
static uint32_t  s_tx_count;
static uint32_t  s_last_tx_frame;
static uint32_t  s_dhcp_xid;

/* Per-slot FNV-1a hashed message log FIFO (immune to ring cursor resets & off-by-one) */
static uint8_t   s_log_dungeon = 0xFFu;
static uint8_t   s_log_floor   = 0xFFu;
static bool      s_log_seeded  = false;
static int16_t   s_log_last_idx = -1;
static uint32_t  s_slot_hash[10];
static uint16_t  s_log_seq = 0u;
static uint8_t   s_log_fifo_cnt = 0u;
static uint8_t   s_log_fifo[4][96];
static uint8_t   s_log_fifo_grp[4];
static uint16_t  s_ip_id;

/* WFC slots & scan state */
static WfcSlot   s_slots[MAX_WFC_SLOTS];
static uint8_t   s_num_slots;
static uint8_t   s_cur_slot;
static ScanHit   s_best_ap;

/* AR6K HTC / WMI state */
static uint32_t  s_hia_addr;
static uint16_t  s_credit_size;
static uint16_t  s_credit_avail;
static uint8_t   s_ep_ctrl;
static uint8_t   s_ep_data_be;
static uint8_t   s_ep_data_bk;
static uint8_t   s_ep_data_vi;
static uint8_t   s_ep_data_vo;
static uint8_t   s_mac[6];
static uint32_t  s_chan_mask;
static uint32_t  s_lookahead;
static bool      s_wmi_ready;

/* WPA2 state */
static uint8_t   s_rsn_ie[260];
static uint16_t  s_rsn_ie_len;
static uint8_t   s_anonce[32];
static uint8_t   s_snonce[32];
static uint8_t   s_ptk[64]; /* KCK[16] + KEK[16] + TK[16] + MIC[16] */
static uint8_t   s_gtk[32];
static uint8_t   s_rsc[8];
static uint64_t  s_wpa_replay;
static bool      s_wpa_replay_init;
static bool      s_wpa_done;
static bool      s_pending_ptk;
static bool      s_pending_gtk;
static uint8_t   s_pending_gtk_idx;
static uint8_t   s_pending_gtk_len;
static bool      s_in_rx;

/* Network state */
static uint8_t   s_my_ip[4];
static uint8_t   s_my_mask[4];
static uint8_t   s_my_gw[4];
static uint8_t   s_dhcp_srv[4];
static uint8_t   s_offered_ip[4];
static uint8_t   s_arp_target_ip[4];
static uint8_t   s_dst_mac[6];
static bool      s_have_dst_mac;
static uint8_t   s_retry_ctr;

/* Aligned static packet buffers in BSS (zero IRQ stack usage!) */
static uint8_t   s_nv_buf[512]   __attribute__((aligned(4)));
static uint8_t   s_rx_buf[2048]  __attribute__((aligned(4)));
static uint8_t   s_tx_buf[1280]  __attribute__((aligned(4)));
static uint8_t   s_eapol_tx[384] __attribute__((aligned(4)));
static uint8_t   s_pkt288[288]   __attribute__((aligned(4)));
static uint8_t   s_pkt4[944]     __attribute__((aligned(4)));

/* =========================================================================
 * PMD4 Enricher (944 bytes): extends verified 288-byte PMD2 with live
 * weather, wind turns, full-floor X-Ray blips (up to 64 with visibility,
 * rare/shop flags, and exact species/item/trap IDs), Secret Stairs /
 * Kecleon Shop / Monster House markers, and per-floor deduplicated
 * in-game message log (EU C2SP verified against pmdsky-debug).
 * ========================================================================= */
static bool is_rare_item_id(uint16_t id) {
    switch (id) {
        case 16u:  /* Mobile Scarf */
        case 24u:  /* X-Ray Specs */
        case 30u:  /* Tight Belt */
        case 53u:  /* Friend Bow */
        case 57u:  /* Golden Mask */
        case 58u:  /* Amber Tear */
        case 66u:  /* Miracle Chest */
        case 67u:  /* Wonder Chest */
        case 71u:  /* Sitrus Berry */
        case 73u:  /* Reviver Seed */
        case 75u:  /* Doom Seed */
        case 77u:  /* Life Seed */
        case 88u:  /* Ginseng */
        case 89u:  /* Joy Seed */
        case 93u:  /* Golden Seed */
        case 95u:  /* Pure Seed */
        case 96u:  /* Violent Seed */
        case 100u: /* Protein */
        case 101u: /* Calcium */
        case 102u: /* Iron */
        case 103u: /* Nectar */
        case 108u: /* Zinc */
        case 173u: /* Mystery Part */
        case 174u: /* Secret Slab */
        case 180u: /* Sky Gift */
        case 182u: /* Key */
        case 186u: /* Lost Loot */
        case 362u: /* Link Box */
            return true;
        default:
            break;
    }
    if (id >= 119u && id <= 136u) return true; /* Gummis + Wonder Gummi */
    if (id >= 146u && id <= 165u) return true; /* Evolution items */
    if (id >= 188u && id <= 254u) return true; /* TMs (excluding Used TM 187) */
    if (id >= 364u && id <= 399u) return true; /* Treasure Boxes */
    if (id >= 444u && id <= 1399u) return true; /* Exclusive items */
    return false;
}

static uint32_t hash_log_slot(const volatile uint8_t *src) {
    if (src[0] == 0u) return 0u;
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < 95u; ++i) {
        uint8_t b = src[i];
        if (b == 0u) break;
        h ^= (uint32_t)b;
        h *= 16777619u;
    }
    return (h == 0u) ? 1u : h;
}

static bool peek_log_changed(void) {
    if (!s_log_seeded) return false;
    const volatile uint32_t *working = (const volatile uint32_t *)0x02354138u;
    const volatile uint32_t *master  = (const volatile uint32_t *)0x0235413Cu;
    if (*working != 0x021BA674u || *master != 0x021BA674u) return false;
    uint32_t ab = *(const volatile uint32_t *)0x023543E8u; /* MESSAGE_LOG_INFO + 0x4 */
    if (ab < 0x02000000u || ab > 0x023FE000u || (ab & 3u) != 0u) return false;
    for (uint32_t slot = 0; slot < 10u; ++slot) {
        const volatile uint8_t *src = (const volatile uint8_t *)(ab + slot * 320u);
        if (src[0] != 0u && hash_log_slot(src) != s_slot_hash[slot]) {
            return true;
        }
    }
    return false;
}

static void push_log_slot(uint32_t ab, int slot) {
    const volatile uint8_t *src = (const volatile uint8_t *)(ab + (uint32_t)slot * 320u);
    if (src[0] == 0u) return;
    uint8_t idx = s_log_fifo_cnt;
    if (idx >= 4u) {
        for (uint32_t j = 0; j < 3u; ++j) {
            pw_memcpy(s_log_fifo[j], s_log_fifo[j + 1u], 96u);
            s_log_fifo_grp[j] = s_log_fifo_grp[j + 1u];
        }
        idx = 3u;
    } else {
        s_log_fifo_cnt++;
    }
    uint8_t *dst = s_log_fifo[idx];
    uint32_t n = 0u;
    while (n < 95u) {
        uint8_t ch = src[n];
        if (ch == 0u) break;
        dst[n++] = ch;
    }
    dst[n] = 0u;
    s_log_fifo_grp[idx] = (*(const volatile uint8_t *)(ab + 0xC80u + (uint32_t)slot) != 0u) ? 1u : 0u;
    s_log_seq++;
}

static void sync_message_log(uint8_t dungeon, uint8_t floor) {
    uint32_t ab = *(const volatile uint32_t *)0x023543E8u;
    if (ab < 0x02000000u || ab > 0x023FE000u || (ab & 3u) != 0u) return;

    int16_t cur = *(const volatile int16_t *)(ab + 0xC8Cu);
    if (cur < 0 || cur >= 10) cur = -1;

    if (!s_log_seeded) {
        /* First tick entering a dungeon: snapshot all 10 slots so old text
           from previous runs never replays. */
        for (uint32_t slot = 0; slot < 10u; ++slot) {
            s_slot_hash[slot] = hash_log_slot((const volatile uint8_t *)(ab + slot * 320u));
        }
        s_log_dungeon = dungeon;
        s_log_floor = floor;
        s_log_fifo_cnt = 0u;
        s_log_last_idx = cur;
        s_log_seeded = true;
        return;
    }

    if (dungeon != s_log_dungeon || floor != s_log_floor) {
        /* Floor transition: clear outgoing FIFO but KEEP s_slot_hash[0..9]!
           Unchanged slots from the previous floor stay ignored, cleared slots
           reset their hash to 0, and any genuinely new message on the new floor
           is captured immediately without missing a beat. */
        s_log_dungeon = dungeon;
        s_log_floor = floor;
        s_log_fifo_cnt = 0u;
    }

    /* Walk all 10 slots starting from previous ring cursor to preserve exact
       chronological order whether LogMessage writes before or after incrementing cur. */
    int start = (s_log_last_idx >= 0 && s_log_last_idx < 10) ? (int)s_log_last_idx : 0;
    for (int k = 0; k < 10; ++k) {
        int slot = (start + k) % 10;
        const volatile uint8_t *src = (const volatile uint8_t *)(ab + (uint32_t)slot * 320u);
        uint32_t h = hash_log_slot(src);
        if (h == 0u) {
            s_slot_hash[slot] = 0u;
        } else if (h != s_slot_hash[slot]) {
            s_slot_hash[slot] = h;
            push_log_slot(ab, slot);
        }
    }
    if (cur >= 0) s_log_last_idx = cur;
}

static void emit_pmd4_blip(uint8_t *blip_cnt, uint8_t kind, uint8_t x, uint8_t y,
                           uint8_t flags, uint16_t detail_id) {
    uint8_t idx = *blip_cnt;
    if (idx >= 64u) return;
    uint8_t *dst = s_pkt4 + 304u + (uint32_t)idx * 4u;
    dst[0] = (uint8_t)(((kind & 3u) << 6) | (x & 0x3Fu));
    dst[1] = (uint8_t)(((flags & 7u) << 5) | (y & 0x1Fu));
    wr_le16(dst + 2, detail_id);
    *blip_cnt = (uint8_t)(idx + 1u);
}

static uint16_t build_pmd4_from_v2(void) {
    const volatile uint32_t *working = (const volatile uint32_t *)0x02354138u;
    const volatile uint32_t *master  = (const volatile uint32_t *)0x0235413Cu;
    const uint32_t base = 0x021BA674u;
    if (*working != base || *master != base) return 288u;

    pw_memset(s_pkt4, 0, sizeof(s_pkt4));
    pw_memcpy(s_pkt4, s_pkt288, 288u);
    s_pkt4[3] = '4'; /* 'PMD4' */

    uint8_t weather = *(const volatile uint8_t *)(base + 0xCD38u);
    if (weather > 8u) weather = 0u;
    int16_t wind = *(const volatile int16_t *)(base + 0x784u);
    if (wind < 0) wind = 0;

    uint8_t blip_cnt = 0u;

    /* 1. Active monsters (entities[0..19], type == 1) — full floor for X-Ray */
    for (uint32_t m = 0; m < 20u && blip_cnt < 64u; ++m) {
        uint32_t eaddr = base + 0x12DCCu + m * 0xB8u;
        uint32_t etype = *(const volatile uint32_t *)(eaddr + 0x000u);
        if (etype != 1u) continue;
        int16_t ex = *(const volatile int16_t *)(eaddr + 0x004u);
        int16_t ey = *(const volatile int16_t *)(eaddr + 0x006u);
        if (ex < 0 || ex >= 56 || ey < 0 || ey >= 32) continue;

        uint32_t maddr = *(const volatile uint32_t *)(eaddr + 0x0B4u);
        if (maddr < base + 0x7F4u || maddr > base + 0x34F4u) {
            maddr = base + 0x7F4u + m * 0x240u;
        }
        uint16_t species_id = *(const volatile uint16_t *)(maddr + 0x002u);
        uint8_t not_team    = *(const volatile uint8_t *)(maddr + 0x006u);
        uint8_t is_leader   = *(const volatile uint8_t *)(maddr + 0x007u);
        uint8_t is_npc_ally = *(const volatile uint8_t *)(maddr + 0x008u);
        uint8_t shopkeeper  = *(const volatile uint8_t *)(maddr + 0x009u);

        if (not_team == 0u || is_npc_ally != 0u) {
            if (not_team == 0u && is_leader != 0u) continue; /* Leader in header [12..13] */
            emit_pmd4_blip(&blip_cnt, 0u, (uint8_t)ex, (uint8_t)ey, 1u, species_id);
        } else {
            uint32_t taddr = base + 0x40E0u + ((uint32_t)ey * 56u + (uint32_t)ex) * 20u;
            uint16_t vis = *(const volatile uint16_t *)(taddr + 0x002u);
            uint8_t bflags = ((vis & 3u) != 0u) ? 1u : 0u;
            if (shopkeeper != 0u || species_id == 383u || species_id == 384u) {
                bflags |= 2u; /* Rare / Kecleon highlight */
            }
            emit_pmd4_blip(&blip_cnt, 1u, (uint8_t)ex, (uint8_t)ey, bflags, species_id);
        }
    }

    /* 2. Ground items (entities[20..83], type == 3): rare/shop items first, then regular */
    for (int pass = 0; pass < 2 && blip_cnt < 64u; ++pass) {
        for (uint32_t i = 20u; i < 84u && blip_cnt < 64u; ++i) {
            uint32_t eaddr = base + 0x12DCCu + i * 0xB8u;
            uint32_t etype = *(const volatile uint32_t *)(eaddr + 0x000u);
            if (etype != 3u) continue;
            int16_t ex = *(const volatile int16_t *)(eaddr + 0x004u);
            int16_t ey = *(const volatile int16_t *)(eaddr + 0x006u);
            if (ex < 0 || ex >= 56 || ey < 0 || ey >= 32) continue;

            uint16_t item_id = 0u;
            uint8_t item_flags = 0u;
            uint32_t iaddr = *(const volatile uint32_t *)(eaddr + 0x0B4u);
            if (iaddr >= base + 0x3E40u && iaddr <= base + 0x3FBCu) {
                item_flags = *(const volatile uint8_t *)(iaddr + 0x000u);
                item_id    = *(const volatile uint16_t *)(iaddr + 0x004u);
            }
            bool is_shop = (item_flags & 0x02u) != 0u;
            bool is_rare = is_rare_item_id(item_id);
            bool priority = is_rare || is_shop;
            if ((pass == 0) != priority) continue;

            uint32_t taddr = base + 0x40E0u + ((uint32_t)ey * 56u + (uint32_t)ex) * 20u;
            uint16_t vis = *(const volatile uint16_t *)(taddr + 0x002u);
            uint8_t bflags = ((vis & 3u) != 0u) ? 1u : 0u;
            if (is_rare) bflags |= 2u;
            if (is_shop) bflags |= 4u;
            emit_pmd4_blip(&blip_cnt, 2u, (uint8_t)ex, (uint8_t)ey, bflags, item_id);
        }
    }

    /* 3. Traps (entities[84..147], type == 2): revealed first, then hidden for X-Ray */
    for (int pass = 0; pass < 2 && blip_cnt < 64u; ++pass) {
        for (uint32_t i = 84u; i < 148u && blip_cnt < 64u; ++i) {
            uint32_t eaddr = base + 0x12DCCu + i * 0xB8u;
            uint32_t etype = *(const volatile uint32_t *)(eaddr + 0x000u);
            if (etype != 2u) continue;
            int16_t ex = *(const volatile int16_t *)(eaddr + 0x004u);
            int16_t ey = *(const volatile int16_t *)(eaddr + 0x006u);
            if (ex < 0 || ex >= 56 || ey < 0 || ey >= 32) continue;

            uint8_t tvis = *(const volatile uint8_t *)(eaddr + 0x020u);
            uint32_t taddr = base + 0x40E0u + ((uint32_t)ey * 56u + (uint32_t)ex) * 20u;
            uint16_t vis = *(const volatile uint16_t *)(taddr + 0x002u);
            bool shown_normal = (tvis != 0u) && ((vis & 3u) != 0u);
            if ((pass == 0) != shown_normal) continue;

            uint16_t trap_id = 0u;
            uint32_t traddr = *(const volatile uint32_t *)(eaddr + 0x0B4u);
            if (traddr >= base + 0x3FC4u && traddr <= base + 0x40C0u) {
                trap_id = *(const volatile uint8_t *)(traddr + 0x000u);
            }
            emit_pmd4_blip(&blip_cnt, 3u, (uint8_t)ex, (uint8_t)ey, shown_normal ? 1u : 0u, trap_id);
        }
    }

    /* 4. Floor specials from dungeon_generation_info (base + 0x40C4) */
    uint8_t flags_ext = 0u;
    if (*(const volatile uint8_t *)(base + 0x40C4u + 0x02u) != 0u) flags_ext |= 0x01u; /* Kecleon shop */
    if (*(const volatile uint8_t *)(base + 0x40C4u + 0x05u) != 0xFFu) flags_ext |= 0x02u; /* Monster House */

    uint32_t hs_type = *(const volatile uint32_t *)(base + 0x40C4u + 0x08u);
    if (hs_type > 2u) hs_type = 0u;
    int16_t hs_x = *(const volatile int16_t *)(base + 0x40C4u + 0x8C24u);
    int16_t hs_y = *(const volatile int16_t *)(base + 0x40C4u + 0x8C26u);
    uint8_t hs_vis = 0u;
    uint32_t hs_ent = base + 0x12DCCu + 148u * 0xB8u;
    if (*(const volatile uint32_t *)(hs_ent + 0x000u) == 5u) {
        hs_vis = (*(const volatile uint8_t *)(hs_ent + 0x020u) != 0u) ? 1u : 0u;
        if (hs_x < 0 || hs_y < 0) {
            hs_x = *(const volatile int16_t *)(hs_ent + 0x004u);
            hs_y = *(const volatile int16_t *)(hs_ent + 0x006u);
        }
    }
    uint8_t out_hs_x = 0xFFu, out_hs_y = 0xFFu;
    if (hs_type != 0u && hs_x >= 0 && hs_x < 56 && hs_y >= 0 && hs_y < 32) {
        out_hs_x = (uint8_t)hs_x;
        out_hs_y = (uint8_t)hs_y;
        flags_ext |= (uint8_t)((hs_type & 3u) << 2);
        if (hs_vis) flags_ext |= 0x10u;
    }

    int16_t ts_x = *(const volatile int16_t *)(base + 0x40C4u + 0x8C20u);
    int16_t ts_y = *(const volatile int16_t *)(base + 0x40C4u + 0x8C22u);
    uint8_t out_ts_x = (ts_x >= 0 && ts_x < 56 && ts_y >= 0 && ts_y < 32) ? (uint8_t)ts_x : 0xFFu;
    uint8_t out_ts_y = (out_ts_x != 0xFFu) ? (uint8_t)ts_y : 0xFFu;

    /* 5. Per-floor deduplicated live in-game message log */
    sync_message_log(s_pkt288[8], s_pkt288[9]);

    uint8_t log_group_mask = 0u;
    for (uint8_t k = 0; k < s_log_fifo_cnt && k < 4u; ++k) {
        pw_memcpy(s_pkt4 + 560u + (uint32_t)k * 96u, s_log_fifo[k], 96u);
        if (s_log_fifo_grp[k]) log_group_mask |= (uint8_t)(1u << k);
    }

    if (*working != base || *master != base) return 288u;

    /* Extra PMD4 HUD header at [288..303] */
    s_pkt4[288] = weather;
    s_pkt4[289] = blip_cnt;
    s_pkt4[290] = flags_ext;
    s_pkt4[291] = out_hs_x;
    s_pkt4[292] = out_hs_y;
    s_pkt4[293] = out_ts_x;
    s_pkt4[294] = s_log_fifo_cnt;
    s_pkt4[295] = log_group_mask;
    wr_le16(s_pkt4 + 296, s_log_seq);
    wr_le16(s_pkt4 + 298, (uint16_t)wind);
    s_pkt4[300] = out_ts_y;
    return 944u;
}

/* =========================================================================
 * NVRAM WFC Slot Loader (Slots 4-6 WPA2 first, then Slots 1-3 Open/WEP)
 * ========================================================================= */
static void load_wfc_slots(void) {
    s_num_slots = 0;
    uint8_t off_bytes[2];
    pw_nvram_read(0x20u, off_bytes, 2);
    uint32_t off_slots = ((uint32_t)rd_le16(off_bytes) * 8u) - 4u * 256u;
    uint32_t off_ex    = off_slots - 3u * 512u;

    /* 1. DSi/3DS Extended Slots 4-6 (WPA2 / WPA / Open / WEP) */
    for (unsigned i = 0; i < 3u && s_num_slots < MAX_WFC_SLOTS; ++i) {
        pw_nvram_read(off_ex + i * 512u, s_nv_buf, 512u);
        uint8_t ct = s_nv_buf[0xE7];
        if (ct != 0x00u && ct != 0x10u && ct != 0x13u) continue;
        if (pw_crc16(s_nv_buf, 0xFEu) != rd_le16(s_nv_buf + 0xFEu)) continue;
        if (pw_crc16(s_nv_buf + 0x100u, 0xFEu) != rd_le16(s_nv_buf + 0x1FEu)) continue;

        WfcSlot *sl = &s_slots[s_num_slots];
        pw_memset(sl, 0, sizeof(*sl));
        pw_memcpy(sl->ssid, s_nv_buf + 0x40u, 32u);
        uint8_t slen = 0;
        while (slen < 32u && sl->ssid[slen] != 0) slen++;
        if (slen == 0) continue;
        sl->ssid_len  = slen;
        sl->conn_type = ct;
        sl->wep_mode  = s_nv_buf[0xE6] & 3u;
        sl->wpa_mode  = s_nv_buf[0x181];
        pw_memcpy(sl->wep_key, s_nv_buf + 0x80u, 16u);
        pw_memcpy(sl->wpa_pmk, s_nv_buf + 0x100u, 32u);

        uint32_t ip_raw = rd_le32(s_nv_buf + 0xC0u);
        uint32_t gw_raw = rd_le32(s_nv_buf + 0xC4u);
        uint8_t  sbits  = s_nv_buf[0xD0];
        if (ip_raw != 0u && gw_raw != 0u && sbits >= 8u && sbits <= 30u) {
            pw_memcpy(sl->ip, s_nv_buf + 0xC0u, 4u);
            pw_memcpy(sl->gw, s_nv_buf + 0xC4u, 4u);
            uint32_t m = ~((1u << (32u - sbits)) - 1u);
            wr_be32(sl->mask, m);
            sl->has_static_ip = true;
        }
        s_num_slots++;
    }

    /* 2. Legacy DS Slots 1-3 (Open / WEP) */
    for (unsigned i = 0; i < 3u && s_num_slots < MAX_WFC_SLOTS; ++i) {
        pw_nvram_read(off_slots + i * 256u, s_nv_buf, 256u);
        if (s_nv_buf[0xE7] != 0x00u) continue;
        if (pw_crc16(s_nv_buf, 0xFEu) != rd_le16(s_nv_buf + 0xFEu)) continue;

        WfcSlot *sl = &s_slots[s_num_slots];
        pw_memset(sl, 0, sizeof(*sl));
        pw_memcpy(sl->ssid, s_nv_buf + 0x40u, 32u);
        uint8_t slen = 0;
        while (slen < 32u && sl->ssid[slen] != 0) slen++;
        if (slen == 0) continue;
        sl->ssid_len  = slen;
        sl->conn_type = 0x00u;
        sl->wep_mode  = s_nv_buf[0xE6] & 3u;
        pw_memcpy(sl->wep_key, s_nv_buf + 0x80u, 16u);

        uint32_t ip_raw = rd_le32(s_nv_buf + 0xC0u);
        uint32_t gw_raw = rd_le32(s_nv_buf + 0xC4u);
        uint8_t  sbits  = s_nv_buf[0xD0];
        if (ip_raw != 0u && gw_raw != 0u && sbits >= 8u && sbits <= 30u) {
            pw_memcpy(sl->ip, s_nv_buf + 0xC0u, 4u);
            pw_memcpy(sl->gw, s_nv_buf + 0xC4u, 4u);
            uint32_t m = ~((1u << (32u - sbits)) - 1u);
            wr_be32(sl->mask, m);
            sl->has_static_ip = true;
        }
        s_num_slots++;
    }
}

/* =========================================================================
 * AR6K Low-Level Diag / BMI / HTC / WMI Helpers
 * ========================================================================= */
static bool ar6k_set_win(uint32_t reg, uint32_t addr) {
    uint8_t b[4];
    wr_le32(b, addr);
    if (!sdio_write_ext(&s_sdio, 1, reg + 1u, b + 1, 3)) return false;
    return sdio_write_ext(&s_sdio, 1, reg, b, 1);
}

static bool ar6k_read_diag(uint32_t addr, uint32_t *out) {
    uint8_t b[4];
    if (!ar6k_set_win(0x0047Cu, addr)) return false;
    if (!sdio_read_ext(&s_sdio, 1, 0x00474u, b, 4)) return false;
    *out = rd_le32(b);
    return true;
}

static bool ar6k_write_diag(uint32_t addr, uint32_t val) {
    uint8_t b[4];
    wr_le32(b, val);
    if (!sdio_write_ext(&s_sdio, 1, 0x00474u, b, 4)) return false;
    return ar6k_set_win(0x00478u, addr);
}

static bool ar6k_set_irq_en(bool en) {
    uint8_t regs[4] = { 0, 0, 0, 0 };
    if (en) {
        regs[0] = (1u << 7) | (1u << 6) | (1u << 4) | (1u << 0);
        regs[2] = (1u << 1) | (1u << 0);
        regs[3] = (1u << 0);
    }
    return sdio_write_ext(&s_sdio, 1, 0x00418u, regs, 4);
}

static bool ar6k_bmi_send(const void *buf, size_t sz) {
    uint8_t c[4] = {0,0,0,0};
    for (int i = 0; i < 200; ++i) {
        if (!sdio_read_ext(&s_sdio, 1, 0x00450u, c, 4)) return false;
        if (c[0] != 0u) break;
        if (i == 199) return false;
    }
    return sdio_write_ext(&s_sdio, 1, 0x00800u + 0x800u - sz, buf, sz);
}

static bool ar6k_bmi_recv(void *buf, size_t sz) {
    return sdio_read_ext(&s_sdio, 1, 0x00800u + 0x800u - sz, buf, sz);
}

static bool ar6k_bmi_write_mem32(uint32_t addr, uint32_t val) {
    uint8_t cmd[16];
    wr_le32(cmd + 0, 3u); /* WriteMemory */
    wr_le32(cmd + 4, addr);
    wr_le32(cmd + 8, 4u);
    wr_le32(cmd + 12, val);
    return ar6k_bmi_send(cmd, 16);
}

static bool ar6k_bmi_write_soc(uint32_t addr, uint32_t val) {
    uint8_t cmd[12];
    wr_le32(cmd + 0, 7u); /* WriteSocRegister */
    wr_le32(cmd + 4, addr);
    wr_le32(cmd + 8, val);
    return ar6k_bmi_send(cmd, 12);
}

static bool ar6k_dev_send(const void *pkt, size_t sz) {
    size_t padded = (sz + SDIO_BLOCK_SZ - 1u) & ~(SDIO_BLOCK_SZ - 1u);
    if (padded > sizeof(s_tx_buf)) return false;
    return sdio_write_ext(&s_sdio, 1, 0x00800u + 0x800u - padded, pkt, padded);
}

static bool ar6k_dev_recv(void *pkt, size_t sz) {
    size_t padded = (sz + SDIO_BLOCK_SZ - 1u) & ~(SDIO_BLOCK_SZ - 1u);
    if (padded > sizeof(s_rx_buf)) return false;
    return sdio_read_ext(&s_sdio, 1, 0x00800u + 0x800u - padded, pkt, padded);
}

static uint16_t bytes_to_credits(size_t len) {
    if (!s_credit_size) return 1u;
    uint16_t c = 0;
    size_t rem = len + s_credit_size - 1u;
    while (rem >= s_credit_size) { rem -= s_credit_size; c++; }
    return c ? c : 1u;
}

static bool htc_poll_ctrl_once(uint8_t *out128, uint16_t *out_payload_len) {
    uint8_t regs[16];
    if (!sdio_read_ext(&s_sdio, 1, 0x00400u, regs, 16)) return false;
    if (!((regs[0] & 1u) && (regs[5] & 1u))) return false;
    uint32_t la = rd_le32(regs + 8);
    if ((la & 0xFFu) != 0u) return false;
    uint16_t plen = (uint16_t)(la >> 16);
    if (6u + plen > 128u) return false;
    if (!ar6k_dev_recv(out128, 6u + plen)) return false;
    if (rd_le32(out128) != la) return false;
    *out_payload_len = plen;
    return true;
}

static bool htc_connect_srv(uint16_t srv_id, uint16_t flags, uint8_t *out_ep) {
    pw_memset(s_tx_buf, 0, SDIO_BLOCK_SZ);
    s_tx_buf[0] = 0u; /* ctrl ep */
    s_tx_buf[1] = 0u;
    wr_le16(s_tx_buf + 2, 6u + 8u); /* payload_len = sizeof(HtcFrameHdr)+sizeof(ConnSrv) per Calico */
    wr_le16(s_tx_buf + 6, 2u); /* ConnectService */
    wr_le16(s_tx_buf + 8, srv_id);
    wr_le16(s_tx_buf + 10, flags);
    s_tx_buf[12] = 0u;
    s_tx_buf[13] = 0u;
    if (!ar6k_dev_send(s_tx_buf, 14u)) return false;

    uint16_t plen = 0;
    for (int i = 0; i < 400; ++i) {
        if (htc_poll_ctrl_once(s_rx_buf, &plen)) {
            if (rd_le16(s_rx_buf + 6) == 3u && rd_le16(s_rx_buf + 8) == srv_id && s_rx_buf[10] == 0u) {
                *out_ep = s_rx_buf[11];
                return (*out_ep >= 1u && *out_ep <= 8u);
            }
            return false;
        }
    }
    return false;
}

static void ar6k_poll_rx(unsigned max_pkts);

/* Send a raw WMI control command using s_tx_buf[0..] */
static bool wmi_send_cmd(uint16_t cmd_id, const void *body, uint16_t body_len) {
    uint16_t htc_payload = (uint16_t)(2u + body_len);
    uint16_t total = (uint16_t)(6u + htc_payload);
    uint16_t need = bytes_to_credits(total);
    if (s_credit_avail < need && !s_in_rx) {
        for (int tries = 0; tries < 25 && s_credit_avail < need; ++tries) {
            ar6k_poll_rx(2u);
        }
    }
    if (s_credit_avail < need) return false;
    s_credit_avail = (uint16_t)(s_credit_avail - need);

    s_tx_buf[0] = s_ep_ctrl;
    s_tx_buf[1] = 1u; /* AR6K_HTC_FLAG_NEED_CREDIT_UPDATE */
    wr_le16(s_tx_buf + 2, htc_payload);
    s_tx_buf[4] = 0u;
    s_tx_buf[5] = 0u;
    wr_le16(s_tx_buf + 6, cmd_id);
    if (body_len > 0u) pw_memcpy(s_tx_buf + 8, body, body_len);
    /* Zero tail to SDIO block boundary */
    size_t padded = (total + SDIO_BLOCK_SZ - 1u) & ~(SDIO_BLOCK_SZ - 1u);
    if (padded > total) pw_memset(s_tx_buf + total, 0, padded - total);
    return ar6k_dev_send(s_tx_buf, total);
}

/* Send Ethernet II frame (dst6 + src6 + ethertype2 + payload) over WMI Data BE */
static bool wmi_send_eth(const uint8_t dst[6], uint16_t ethertype,
                         const uint8_t *payload, uint16_t payload_len) {
    /* Layout: HTC(6) + WMI_DATA(2) + MAC(14) + LLC_SNAP(8) + payload */
    uint16_t llc_plus_pay = (uint16_t)(8u + payload_len);
    uint16_t htc_payload  = (uint16_t)(2u + 14u + llc_plus_pay);
    uint16_t total        = (uint16_t)(6u + htc_payload);
    if (total > sizeof(s_tx_buf)) return false;

    uint16_t need = bytes_to_credits(total);
    if (s_credit_avail < need) return false;
    s_credit_avail = (uint16_t)(s_credit_avail - need);

    s_tx_buf[0] = s_ep_data_be;
    s_tx_buf[1] = (s_credit_avail < 4u) ? 1u : 0u; /* Ask for credit report when low */
    wr_le16(s_tx_buf + 2, htc_payload);
    s_tx_buf[4] = 0u;
    s_tx_buf[5] = 0u;

    /* WMI Data header (2B) */
    s_tx_buf[6] = 0u;
    s_tx_buf[7] = 0u;

    /* 802.3 MAC header (14B) with length = LLC+SNAP+payload */
    pw_memcpy(s_tx_buf + 8,  dst, 6);
    pw_memcpy(s_tx_buf + 14, s_mac, 6);
    wr_be16(s_tx_buf + 20, llc_plus_pay);

    /* LLC/SNAP header (8B) */
    s_tx_buf[22] = 0xAAu; s_tx_buf[23] = 0xAAu; s_tx_buf[24] = 0x03u;
    s_tx_buf[25] = 0x00u; s_tx_buf[26] = 0x00u; s_tx_buf[27] = 0x00u;
    wr_be16(s_tx_buf + 28, ethertype);

    pw_memcpy(s_tx_buf + 30, payload, payload_len);
    size_t padded = (total + SDIO_BLOCK_SZ - 1u) & ~(SDIO_BLOCK_SZ - 1u);
    if (padded > total) pw_memset(s_tx_buf + total, 0, padded - total);
    return ar6k_dev_send(s_tx_buf, total);
}

/* =========================================================================
 * IPv4 / UDP / ARP / DHCP Packet Builders
 * ========================================================================= */
static uint16_t ip_checksum(const uint8_t *data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += ((uint32_t)data[i] << 8) | (uint32_t)data[i + 1];
    }
    if (len & 1u) sum += (uint32_t)data[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)~sum;
}

static bool send_udp(const uint8_t dst_mac[6], const uint8_t src_ip[4], const uint8_t dst_ip[4],
                     uint16_t src_port, uint16_t dst_port,
                     const uint8_t *payload, uint16_t payload_len) {
    /* Assemble IP(20) + UDP(8) + payload directly in s_eapol_tx? Use s_tx_buf offset +30! */
    uint16_t udp_len = (uint16_t)(8u + payload_len);
    uint16_t ip_len  = (uint16_t)(20u + udp_len);
    uint16_t htc_payload = (uint16_t)(2u + 14u + 8u + ip_len);
    uint16_t total       = (uint16_t)(6u + htc_payload);
    size_t padded = (total + SDIO_BLOCK_SZ - 1u) & ~(SDIO_BLOCK_SZ - 1u);
    if (padded > sizeof(s_tx_buf)) return false;

    uint16_t need = bytes_to_credits(total);
    if (s_credit_avail < need) return false;
    s_credit_avail = (uint16_t)(s_credit_avail - need);

    s_tx_buf[0] = s_ep_data_be;
    s_tx_buf[1] = 1u; /* Always request credit update so 1Hz streaming never stalls */
    wr_le16(s_tx_buf + 2, htc_payload);
    s_tx_buf[4] = 0u; s_tx_buf[5] = 0u;
    s_tx_buf[6] = 0u; s_tx_buf[7] = 0u;

    pw_memcpy(s_tx_buf + 8,  dst_mac, 6);
    pw_memcpy(s_tx_buf + 14, s_mac, 6);
    wr_be16(s_tx_buf + 20, (uint16_t)(8u + ip_len));

    s_tx_buf[22] = 0xAAu; s_tx_buf[23] = 0xAAu; s_tx_buf[24] = 0x03u;
    s_tx_buf[25] = 0x00u; s_tx_buf[26] = 0x00u; s_tx_buf[27] = 0x00u;
    wr_be16(s_tx_buf + 28, 0x0800u); /* IPv4 */

    uint8_t *ip = s_tx_buf + 30;
    ip[0] = 0x45u; ip[1] = 0x00u;
    wr_be16(ip + 2, ip_len);
    wr_be16(ip + 4, ++s_ip_id);
    ip[6] = 0x00u; ip[7] = 0x00u;
    ip[8] = 64u;   ip[9] = 17u; /* UDP */
    ip[10] = 0u;   ip[11] = 0u;
    pw_memcpy(ip + 12, src_ip, 4);
    pw_memcpy(ip + 16, dst_ip, 4);
    wr_be16(ip + 10, ip_checksum(ip, 20));

    uint8_t *udp = ip + 20;
    wr_be16(udp + 0, src_port);
    wr_be16(udp + 2, dst_port);
    wr_be16(udp + 4, udp_len);
    wr_be16(udp + 6, 0u); /* IPv4 UDP checksum 0 = optional per RFC 768 */
    pw_memcpy(udp + 8, payload, payload_len);

    if (padded > total) pw_memset(s_tx_buf + total, 0, padded - total);
    return ar6k_dev_send(s_tx_buf, total);
}

static bool send_arp(uint16_t op, const uint8_t target_mac[6], const uint8_t target_ip[4]) {
    uint8_t arp[28];
    wr_be16(arp + 0, 1u);       /* Ethernet */
    wr_be16(arp + 2, 0x0800u);  /* IPv4 */
    arp[4] = 6u; arp[5] = 4u;
    wr_be16(arp + 6, op);       /* 1=Req, 2=Reply */
    pw_memcpy(arp + 8,  s_mac, 6);
    pw_memcpy(arp + 14, s_my_ip, 4);
    pw_memcpy(arp + 18, target_mac, 6);
    pw_memcpy(arp + 24, target_ip, 4);
    static const uint8_t bcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
    return wmi_send_eth(op == 1u ? bcast : target_mac, 0x0806u, arp, 28u);
}

static bool send_dhcp(uint8_t msg_type) {
    /* Build compact 300-byte DHCP DISCOVER/REQUEST in s_eapol_tx (384B BSS) */
    pw_memset(s_eapol_tx, 0, 300);
    s_eapol_tx[0] = 1u; /* BOOTREQUEST */
    s_eapol_tx[1] = 1u; /* Ethernet */
    s_eapol_tx[2] = 6u;
    wr_be32(s_eapol_tx + 4, s_dhcp_xid);
    wr_be16(s_eapol_tx + 10, 0x8000u); /* Broadcast flag so router replies cleanly */
    pw_memcpy(s_eapol_tx + 28, s_mac, 6);
    /* Magic cookie 99.130.83.99 */
    s_eapol_tx[236] = 99u; s_eapol_tx[237] = 130u; s_eapol_tx[238] = 83u; s_eapol_tx[239] = 99u;

    uint16_t o = 240u;
    s_eapol_tx[o++] = 53u; s_eapol_tx[o++] = 1u; s_eapol_tx[o++] = msg_type; /* 1=DISCOVER, 3=REQUEST */
    if (msg_type == 3u) {
        s_eapol_tx[o++] = 50u; s_eapol_tx[o++] = 4u;
        pw_memcpy(s_eapol_tx + o, s_offered_ip, 4); o += 4u;
        s_eapol_tx[o++] = 54u; s_eapol_tx[o++] = 4u;
        pw_memcpy(s_eapol_tx + o, s_dhcp_srv, 4); o += 4u;
    }
    s_eapol_tx[o++] = 55u; s_eapol_tx[o++] = 2u; s_eapol_tx[o++] = 1u; s_eapol_tx[o++] = 3u; /* Subnet + Router */
    s_eapol_tx[o++] = 255u; /* END */

    static const uint8_t bcast_mac[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
    static const uint8_t zero_ip[4]   = {0,0,0,0};
    static const uint8_t bcast_ip[4]  = {255,255,255,255};
    return send_udp(bcast_mac, zero_ip, bcast_ip, 68u, 67u, s_eapol_tx, 300u);
}

/* =========================================================================
 * WPA2 4-Way & Group Key Handshake (Calico wpa.c logic, zero stack bloat)
 * ========================================================================= */
static void wpa_install_key(bool is_group, uint8_t slot, uint8_t len, const uint8_t *key_bytes) {
    uint8_t sync0 = 0u;
    uint8_t cmd[45];
    pw_memset(cmd, 0, sizeof(cmd));
    cmd[0] = slot;
    cmd[1] = (len > 16u) ? 3u : 4u; /* 3=TKIP, 4=AES */
    cmd[2] = is_group ? 1u : 0u;    /* usage: group vs pairwise */
    cmd[3] = len;
    if (is_group) pw_memcpy(cmd + 4, s_rsc, 8);
    pw_memcpy(cmd + 12, key_bytes, len);
    cmd[44] = 3u; /* INIT_TSC | INIT_RSC */

    wmi_send_cmd(0x0004u, &sync0, 1u); /* Synchronize */
    wmi_send_cmd(0x0016u, cmd, 45u);   /* AddCipherKey */
    wmi_send_cmd(0x0004u, &sync0, 1u); /* Synchronize */
}

static void wpa_calc_mic(uint8_t *eapol, uint16_t eapol_total_len) {
    uint8_t mic20[20];
    pw_memset(eapol + 4 + 77, 0, 16);
    pw_hmac_sha1(mic20, s_ptk, 16, eapol, eapol_total_len);
    pw_memcpy(eapol + 4 + 77, mic20, 16);
}

static const uint8_t *rsn_find_gtk_kde(const uint8_t *kd, uint16_t len) {
    while (len > 2u) {
        uint8_t eid = kd[0];
        uint8_t elen = kd[1];
        kd += 2u; len = (uint16_t)(len - 2u);
        if (elen > len) break;
        if (eid == 0xDDu && elen >= 0x16u &&
            kd[0] == 0x00u && kd[1] == 0x0Fu && kd[2] == 0xACu && kd[3] == 0x01u) {
            return kd - 2u;
        }
        kd += elen; len = (uint16_t)(len - elen);
    }
    return NULL;
}

static void handle_eapol_rx(const uint8_t *src_mac, const uint8_t *dst_mac,
                            const uint8_t *eapol, uint16_t len) {
    if (len < 4u + 95u) return;
    uint16_t body_len = rd_be16(eapol + 2);
    if (len < (uint16_t)(4u + body_len)) return;

    const uint8_t *kh = eapol + 4;
    uint8_t descr_type = kh[0];
    if (descr_type != 0x02u && descr_type != 0xFEu) return;
    bool is_rsn = (descr_type == 0x02u);

    uint16_t kinfo = rd_be16(kh + 1);
    uint8_t  dver  = (uint8_t)(kinfo & 7u);
    uint16_t kdlen = rd_be16(kh + 93);
    if (dver != 2u) return; /* WPA2 AES-CCMP (HMAC-SHA1 + AES-KW) */
    if (!(kinfo & (1u << 7))) return; /* ACK must be set from AP */
    if (4u + 95u + kdlen > len) return;

    /* Verify MIC if MIC bit set */
    if (kinfo & (1u << 8)) {
        uint8_t saved_mic[16];
        pw_memcpy(saved_mic, kh + 77, 16);
        uint16_t total_eapol = (uint16_t)(4u + 95u + kdlen);
        if (total_eapol > sizeof(s_eapol_tx)) return;
        pw_memcpy(s_eapol_tx, eapol, total_eapol);
        wpa_calc_mic(s_eapol_tx, total_eapol);
        if (pw_memcmp(saved_mic, s_eapol_tx + 4 + 77, 16) != 0) return;
    }

    /* Replay counter check */
    uint64_t rpl = 0;
    for (int i = 0; i < 8; ++i) rpl = (rpl << 8) | kh[5 + i];
    if (s_wpa_replay_init && rpl <= s_wpa_replay) return;
    s_wpa_replay = rpl;
    s_wpa_replay_init = true;

    /* Copy mutable keydata into s_eapol_tx[256..383] if decrypt needed */
    uint8_t *kd_buf = s_eapol_tx + 192;
    uint16_t dec_kdlen = kdlen;
    bool encrypted = is_rsn ? ((kinfo & (1u << 12)) != 0u) : ((kinfo & (1u << 3)) == 0u);
    if (kdlen > 0u) {
        if (kdlen > 192u) return;
        pw_memcpy(kd_buf, kh + 95, kdlen);
        if (encrypted) {
            if (kdlen < 16u || (kdlen & 7u) != 0u) return;
            dec_kdlen = (uint16_t)(kdlen - 8u);
            if (!pw_aes128_unwrap(s_ptk + 16, kd_buf, kd_buf, dec_kdlen / 8u)) return;
        }
    }

    uint16_t ktype_mic = kinfo & ((1u << 3) | (1u << 8));
    if (ktype_mic == (1u << 3)) {
        /* 1/4: Pairwise M1 -> derive PTK, send M2 */
        pw_memcpy(s_anonce, kh + 13, 32);
        /* Deterministic-free SNonce mixed from frame, MAC, ANonce via SHA-1 */
        uint8_t seed[48];
        wr_le32(seed + 0, s_last_frame);
        wr_le32(seed + 4, (uint32_t)(*(volatile uint16_t *)0x04000006u));
        pw_memcpy(seed + 8, s_mac, 6);
        pw_memcpy(seed + 14, s_anonce, 32);
        wr_le16(seed + 46, (uint16_t)(s_state_ticks ^ 0x5A3Cu));
        pw_sha1(s_snonce, seed, 48);
        seed[0] ^= 0xA5u;
        pw_sha1(s_snonce + 12, seed, 48);

        /* PTK = PRF-384(PMK, "Pairwise key expansion", Min(AA,SPA)||Max(AA,SPA)||Min(AN,SN)||Max(AN,SN)) */
        uint8_t pad[100];
        pw_memcpy(pad, "Pairwise key expansion", 22);
        pad[22] = 0u;
        if (pw_memcmp(dst_mac, src_mac, 6) < 0) {
            pw_memcpy(pad + 23, dst_mac, 6);
            pw_memcpy(pad + 29, src_mac, 6);
        } else {
            pw_memcpy(pad + 23, src_mac, 6);
            pw_memcpy(pad + 29, dst_mac, 6);
        }
        if (pw_memcmp(s_snonce, s_anonce, 32) < 0) {
            pw_memcpy(pad + 35, s_snonce, 32);
            pw_memcpy(pad + 67, s_anonce, 32);
        } else {
            pw_memcpy(pad + 35, s_anonce, 32);
            pw_memcpy(pad + 67, s_snonce, 32);
        }
        pad[99] = 0u;
        pw_wpa_prf(s_ptk, 48u, s_slots[s_cur_slot].wpa_pmk, 32u, pad, 100u);

        /* Build M2 in s_eapol_tx[0..] */
        uint16_t rep_body = (uint16_t)(95u + s_rsn_ie_len);
        uint16_t rep_tot  = (uint16_t)(4u + rep_body);
        if (rep_tot > sizeof(s_eapol_tx)) return;
        pw_memset(s_eapol_tx, 0, rep_tot);
        s_eapol_tx[0] = eapol[0];
        s_eapol_tx[1] = eapol[1];
        wr_be16(s_eapol_tx + 2, rep_body);
        s_eapol_tx[4] = descr_type;
        uint16_t rep_ki = (uint16_t)(dver | (1u << 8) | (kinfo & 0x0E38u));
        wr_be16(s_eapol_tx + 5, rep_ki);
        pw_memcpy(s_eapol_tx + 9,  kh + 5, 8);        /* replay counter */
        pw_memcpy(s_eapol_tx + 17, s_snonce, 32);     /* SNonce */
        wr_be16(s_eapol_tx + 97, s_rsn_ie_len);
        pw_memcpy(s_eapol_tx + 99, s_rsn_ie, s_rsn_ie_len);
        wpa_calc_mic(s_eapol_tx, rep_tot);
        wmi_send_eth(src_mac, 0x888Eu, s_eapol_tx, rep_tot);
    } else if (ktype_mic == ((1u << 3) | (1u << 8))) {
        /* 3/4: Pairwise M3 -> send M4, install PTK + GTK */
        if (pw_memcmp(s_anonce, kh + 13, 32) != 0) return;
        const uint8_t *gtk_ie = NULL;
        uint8_t gtk_idx = 0, gtk_len = 0;
        if (is_rsn) {
            gtk_ie = rsn_find_gtk_kde(kd_buf, dec_kdlen);
            if (!gtk_ie) return;
            gtk_idx = gtk_ie[6] & 3u;
            gtk_len = (uint8_t)(gtk_ie[1] - 6u);
            if (gtk_len > 32u) return;
            pw_memcpy(s_gtk, gtk_ie + 8, gtk_len);
            pw_memcpy(s_rsc, kh + 61, 8);
        }

        /* Build & send M4 */
        uint16_t rep_tot = 4u + 95u;
        pw_memset(s_eapol_tx, 0, rep_tot);
        s_eapol_tx[0] = eapol[0];
        s_eapol_tx[1] = eapol[1];
        wr_be16(s_eapol_tx + 2, 95u);
        s_eapol_tx[4] = descr_type;
        uint16_t rep_ki = (uint16_t)(dver | (1u << 8) | (kinfo & 0x0E38u));
        wr_be16(s_eapol_tx + 5, rep_ki);
        pw_memcpy(s_eapol_tx + 9, kh + 5, 8);
        wpa_calc_mic(s_eapol_tx, rep_tot);
        wmi_send_eth(src_mac, 0x888Eu, s_eapol_tx, rep_tot);

        /* Queue PTK + GTK installation outside RX dispatch so credits can replenish cleanly */
        s_pending_ptk = true;
        if (gtk_ie) {
            s_pending_gtk = true;
            s_pending_gtk_idx = gtk_idx;
            s_pending_gtk_len = gtk_len;
        }
    } else if (ktype_mic == (1u << 8)) {
        /* Group Key Renew 1/2 -> send 2/2 and queue new GTK */
        uint8_t gtk_idx = 0, gtk_len = 0;
        if (is_rsn) {
            const uint8_t *gtk_ie = rsn_find_gtk_kde(kd_buf, dec_kdlen);
            if (!gtk_ie) return;
            gtk_idx = gtk_ie[6] & 3u;
            gtk_len = (uint8_t)(gtk_ie[1] - 6u);
            if (gtk_len > 32u) return;
            pw_memcpy(s_gtk, gtk_ie + 8, gtk_len);
        } else {
            gtk_idx = (uint8_t)((kinfo >> 4) & 3u);
            gtk_len = (uint8_t)(dec_kdlen > 32u ? 32u : dec_kdlen);
            pw_memcpy(s_gtk, kd_buf, gtk_len);
        }
        pw_memcpy(s_rsc, kh + 61, 8);

        uint16_t rep_tot = 4u + 95u;
        pw_memset(s_eapol_tx, 0, rep_tot);
        s_eapol_tx[0] = eapol[0];
        s_eapol_tx[1] = eapol[1];
        wr_be16(s_eapol_tx + 2, 95u);
        s_eapol_tx[4] = descr_type;
        uint16_t rep_ki = (uint16_t)(dver | (1u << 8) | (kinfo & 0x0E38u));
        wr_be16(s_eapol_tx + 5, rep_ki);
        pw_memcpy(s_eapol_tx + 9, kh + 5, 8);
        wpa_calc_mic(s_eapol_tx, rep_tot);
        wmi_send_eth(src_mac, 0x888Eu, s_eapol_tx, rep_tot);

        s_pending_gtk = true;
        s_pending_gtk_idx = gtk_idx;
        s_pending_gtk_len = gtk_len;
    }
}

/* =========================================================================
 * Beacon Parser & WMI / Data RX Dispatcher
 * ========================================================================= */
static void parse_bss_info(const uint8_t *p, uint16_t len) {
    /* Ar6kWmiBssInfoHdr = 16 bytes, followed by 802.11 Beacon fixed fields (12 bytes) + IEs */
    if (len < 16u + 12u) return;
    uint16_t ch_mhz = rd_le16(p + 0);
    int8_t   snr    = (int8_t)p[3];
    uint8_t  rssi   = snr > 0 ? (uint8_t)snr : 0u;
    const uint8_t *bssid = p + 6;

    const uint8_t *bcn = p + 16;
    uint16_t blen = (uint16_t)(len - 16u);
    uint16_t caps = rd_le16(bcn + 10);

    const uint8_t *ie = bcn + 12;
    uint16_t rem = (uint16_t)(blen - 12u);

    const uint8_t *ssid_ptr = NULL;
    uint8_t ssid_len = 0;
    uint8_t ch = freq_to_chan(ch_mhz);
    uint32_t auth_mask = 0;
    bool has_rsn = false;

    while (rem >= 2u) {
        uint8_t id = ie[0], el = ie[1];
        ie += 2u; rem = (uint16_t)(rem - 2u);
        if (el > rem) break;
        if (id == 0u && el <= 32u) {
            ssid_ptr = ie;
            ssid_len = el;
        } else if (id == 3u && el >= 1u) {
            ch = ie[0];
        } else if (id == 48u && el >= 8u) { /* RSN (WPA2) */
            has_rsn = true;
            uint16_t n_pw = rd_le16(ie + 6);
            if (rd_le16(ie) == 1u && el >= 8u + 4u * n_pw) {
                for (uint16_t k = 0; k < n_pw; ++k) {
                    const uint8_t *cs = ie + 8u + 4u * k;
                    if (cs[0] == 0x00u && cs[1] == 0x0Fu && cs[2] == 0xACu) {
                        if (cs[3] == 4u) auth_mask |= (1u << AUTH_WPA2_AES);
                        if (cs[3] == 2u) auth_mask |= (1u << AUTH_WPA2_TKIP);
                    }
                }
            }
        } else if (id == 221u && el >= 12u &&
                   ie[0] == 0x00u && ie[1] == 0x50u && ie[2] == 0xF2u && ie[3] == 0x01u) {
            has_rsn = true;
            const uint8_t *w = ie + 4;
            uint16_t wl = (uint16_t)(el - 4u);
            uint16_t n_pw = rd_le16(w + 6);
            if (rd_le16(w) == 1u && wl >= 8u + 4u * n_pw) {
                for (uint16_t k = 0; k < n_pw; ++k) {
                    const uint8_t *cs = w + 8u + 4u * k;
                    if (cs[0] == 0x00u && cs[1] == 0x50u && cs[2] == 0xF2u) {
                        if (cs[3] == 4u) auth_mask |= (1u << AUTH_WPA_AES);
                        if (cs[3] == 2u) auth_mask |= (1u << AUTH_WPA_TKIP);
                    }
                }
            }
        }
        ie += el; rem = (uint16_t)(rem - el);
    }

    if (!has_rsn) {
        if (caps & (1u << 4)) {
            auth_mask |= (1u << AUTH_WEP_40) | (1u << AUTH_WEP_104) | (1u << AUTH_WEP_128);
        } else {
            auth_mask |= (1u << AUTH_OPEN);
        }
    }

    const WfcSlot *sl = &s_slots[s_cur_slot];
    if (!ssid_ptr || ssid_len != sl->ssid_len) return;
    if (pw_memcmp(ssid_ptr, sl->ssid, ssid_len) != 0) return;

    /* Match slot security to beacon advertised auth */
    uint8_t chosen_auth = 0xFFu;
    if (sl->conn_type == 0x00u) {
        if (sl->wep_mode == 0u && (auth_mask & (1u << AUTH_OPEN))) chosen_auth = AUTH_OPEN;
        else if (sl->wep_mode >= 1u && sl->wep_mode <= 3u && (auth_mask & (1u << sl->wep_mode)))
            chosen_auth = sl->wep_mode;
    } else {
        /* Prefer WPA2-AES if advertised (handles mixed WPA/WPA2 routers cleanly!) */
        if (auth_mask & (1u << AUTH_WPA2_AES)) chosen_auth = AUTH_WPA2_AES;
        else if (auth_mask & (1u << sl->wpa_mode)) chosen_auth = sl->wpa_mode;
    }
    if (chosen_auth == 0xFFu) return;

    if (!s_best_ap.valid || rssi > s_best_ap.rssi) {
        s_best_ap.valid = true;
        pw_memcpy(s_best_ap.bssid, bssid, 6);
        s_best_ap.channel = ch;
        s_best_ap.auth_type = chosen_auth;
        s_best_ap.rssi = rssi;
    }
}

static void find_rsn_ie_in_assoc(const uint8_t *buf, uint16_t len) {
    s_rsn_ie_len = 0;
    const uint8_t *wpa_fallback = NULL;
    uint16_t wpa_fallback_len = 0;
    while (len > 2u) {
        uint8_t id = buf[0], el = buf[1];
        if ((uint16_t)(2u + el) > len) break;
        if (id == 48u) { /* RSN */
            pw_memcpy(s_rsn_ie, buf, (size_t)(2u + el));
            s_rsn_ie_len = (uint16_t)(2u + el);
            return;
        }
        if (id == 221u && el >= 4u &&
            buf[2] == 0x00u && buf[3] == 0x50u && buf[4] == 0xF2u && buf[5] == 0x01u) {
            wpa_fallback = buf;
            wpa_fallback_len = (uint16_t)(2u + el);
        }
        buf += 2u + el;
        len = (uint16_t)(len - (2u + el));
    }
    if (wpa_fallback) {
        pw_memcpy(s_rsn_ie, wpa_fallback, wpa_fallback_len);
        s_rsn_ie_len = wpa_fallback_len;
    }
}

static void handle_wmi_event(const uint8_t *p, uint16_t len) {
    if (len < 2u) return;
    uint16_t ev_id = rd_le16(p);
    p += 2u; len = (uint16_t)(len - 2u);

    switch (ev_id) {
        case 0x1001u: /* WMI_READY */
            if (!s_wmi_ready && len >= 6u) {
                uint32_t ahi = 0;
                if (ar6k_read_diag(s_hia_addr + 0x00u, &ahi)) {
                    ar6k_write_diag(ahi, 2u); /* AR6K_WMI_PROTOCOL_VER */
                }
                pw_memcpy(s_mac, p, 6);
                s_wmi_ready = true;
            }
            break;

        case 0x000Eu: /* GetChannelListReply */
            if (len >= 2u) {
                uint8_t n = p[1];
                uint32_t mask = 0;
                for (uint8_t i = 0; i < n && (uint16_t)(2u + (i + 1u) * 2u) <= len; ++i) {
                    uint8_t c = freq_to_chan(rd_le16(p + 2u + i * 2u));
                    if (c >= 1u && c <= 14u) mask |= (1u << c);
                }
                s_chan_mask = mask ? mask : 0x3FFEu;
            }
            break;

        case 0x1004u: /* BssInfo */
            if (s_st == ST_SCAN_WAIT) parse_bss_info(p, len);
            break;

        case 0x100Au: /* ScanComplete */
            if (s_st == ST_SCAN_WAIT) {
                if (s_best_ap.valid) {
                    s_st = ST_ASSOC_START;
                    s_state_ticks = 0;
                } else {
                    s_cur_slot++;
                    if (s_cur_slot < s_num_slots) {
                        s_st = ST_SCAN_START;
                        s_state_ticks = 0;
                    } else {
                        s_cur_slot = 0;
                        s_err_code = 0x20u; /* AP not found */
                        s_st = ST_BACKOFF;
                        s_wait_ticks = 300u; /* 5s retry */
                    }
                }
            }
            break;

        case 0x1002u: /* Connected */
            if (s_st == ST_ASSOC_WAIT && len >= 19u) {
                uint8_t bcn_ie_len = p[16];
                uint8_t areq_len   = p[17];
                if (areq_len > 4u && (uint16_t)(19u + bcn_ie_len + areq_len) <= len) {
                    find_rsn_ie_in_assoc(p + 19u + bcn_ie_len + 4u, (uint16_t)(areq_len - 4u));
                }
                if (s_best_ap.auth_type >= AUTH_WPA_TKIP) {
                    s_st = ST_WPA_WAIT;
                    s_state_ticks = 0;
                } else {
                    s_st = ST_DHCP_START;
                    s_state_ticks = 0;
                }
            }
            break;

        case 0x1003u: /* Disconnected */
            if (len >= 9u && p[8] != 3u) {
                wmi_send_cmd(0x0003u, NULL, 0u); /* WMI_DISCONNECT cleanup */
            }
            if (s_st >= ST_ASSOC_WAIT && s_st <= ST_LIVE) {
                s_err_code = 0x21u;
                s_st = ST_BACKOFF;
                s_wait_ticks = 180u; /* 3s reconnect */
            }
            break;

        default:
            break;
    }
}

static void handle_arp_rx(const uint8_t *arp, uint16_t len) {
    if (len < 28u) return;
    if (rd_be16(arp + 0) != 1u || rd_be16(arp + 2) != 0x0800u) return;
    uint16_t op = rd_be16(arp + 6);
    if (op == 2u && s_st == ST_ARP_WAIT) {
        if (pw_memcmp(arp + 14, s_arp_target_ip, 4) == 0) {
            pw_memcpy(s_dst_mac, arp + 8, 6);
            s_have_dst_mac = true;
            s_st = ST_LIVE;
            s_state_ticks = 0;
            s_last_tx_frame = 0; /* Send immediately on first live tick */
        }
    } else if (op == 1u && (s_st == ST_ARP_WAIT || s_st == ST_LIVE)) {
        /* Reply to ARP requests asking for our IP so router/iPhone stay reachable */
        if (pw_memcmp(arp + 24, s_my_ip, 4) == 0) {
            send_arp(2u, arp + 8, arp + 14);
        }
    }
}

static void handle_dhcp_rx(const uint8_t *d, uint16_t len) {
    if (len < 244u) return;
    if (d[0] != 2u) return; /* BOOTREPLY */
    if (rd_be32(d + 4) != s_dhcp_xid) return;
    if (pw_memcmp(d + 28, s_mac, 6) != 0) return;
    if (d[236] != 99u || d[237] != 130u || d[238] != 83u || d[239] != 99u) return;

    uint8_t mtype = 0;
    uint8_t mask[4] = {255,255,255,0};
    uint8_t gw[4]   = {0,0,0,0};
    uint8_t srv[4]  = {0,0,0,0};
    bool has_srv = false;

    uint16_t o = 240u;
    while (o < len) {
        uint8_t opt = d[o++];
        if (opt == 0u) continue;
        if (opt == 255u) break;
        if (o >= len) break;
        uint8_t olen = d[o++];
        if ((uint16_t)(o + olen) > len) break;
        if (opt == 53u && olen >= 1u) mtype = d[o];
        else if (opt == 1u && olen == 4u) pw_memcpy(mask, d + o, 4);
        else if (opt == 3u && olen >= 4u) pw_memcpy(gw, d + o, 4);
        else if (opt == 54u && olen == 4u) { pw_memcpy(srv, d + o, 4); has_srv = true; }
        o = (uint16_t)(o + olen);
    }

    if (mtype == 2u && s_st == ST_DHCP_OFFER_WAIT) { /* OFFER */
        pw_memcpy(s_offered_ip, d + 16, 4);
        if (has_srv) pw_memcpy(s_dhcp_srv, srv, 4);
        else         pw_memcpy(s_dhcp_srv, d + 20, 4);
        pw_memcpy(s_my_mask, mask, 4);
        pw_memcpy(s_my_gw, gw, 4);
        send_dhcp(3u); /* REQUEST */
        s_st = ST_DHCP_ACK_WAIT;
        s_state_ticks = 0;
        s_retry_ctr = 0;
    } else if (mtype == 5u && s_st == ST_DHCP_ACK_WAIT) { /* ACK */
        pw_memcpy(s_my_ip, d + 16, 4);
        pw_memcpy(s_my_mask, mask, 4);
        if (gw[0] || gw[1] || gw[2] || gw[3]) pw_memcpy(s_my_gw, gw, 4);

        /* Determine ARP target: iPhone directly if same subnet, else gateway */
        uint8_t pip[4];
        read_phone_ip(pip);
        bool same_sub = true;
        for (int i = 0; i < 4; ++i) {
            if (((pip[i] ^ s_my_ip[i]) & s_my_mask[i]) != 0u)
                same_sub = false;
        }
        pw_memcpy(s_arp_target_ip, same_sub ? pip : s_my_gw, 4);
        s_have_dst_mac = false;
        s_st = ST_ARP_WAIT;
        s_state_ticks = 0;
        s_retry_ctr = 0;
        static const uint8_t zero_mac[6] = {0,0,0,0,0,0};
        send_arp(1u, zero_mac, s_arp_target_ip);
    }
}

static void handle_wmi_data_rx(const uint8_t *p, uint16_t len) {
    /* WMI data hdr (2B) + MAC (14B) + optional LLC/SNAP (8B) */
    if (len < 2u + 14u) return;
    p += 2u; len = (uint16_t)(len - 2u);

    const uint8_t *dst_mac = p;
    const uint8_t *src_mac = p + 6;
    uint16_t etype = rd_be16(p + 12);
    const uint8_t *pay = p + 14;
    uint16_t plen = (uint16_t)(len - 14u);

    if (etype < 0x0600u) {
        if (plen < 8u) return;
        etype = rd_be16(pay + 6);
        pay += 8u;
        plen = (uint16_t)(plen - 8u);
    }

    if (etype == 0x888Eu) {
        handle_eapol_rx(src_mac, dst_mac, pay, plen);
    } else if (etype == 0x0806u) {
        handle_arp_rx(pay, plen);
    } else if (etype == 0x0800u && plen >= 28u) {
        uint8_t ihl = (uint8_t)((pay[0] & 0x0Fu) * 4u);
        if (ihl >= 20u && pay[9] == 17u && (uint16_t)(ihl + 8u) <= plen) {
            const uint8_t *udp = pay + ihl;
            uint16_t dport = rd_be16(udp + 2);
            if (dport == 68u && (s_st == ST_DHCP_OFFER_WAIT || s_st == ST_DHCP_ACK_WAIT)) {
                handle_dhcp_rx(udp + 8, (uint16_t)(plen - ihl - 8u));
            }
        }
    }
}

static void process_htc_trailer(const uint8_t *tr, uint8_t tr_len) {
    while (tr_len >= 2u) {
        uint8_t rid = tr[0], rlen = tr[1];
        tr += 2u; tr_len = (uint8_t)(tr_len - 2u);
        if (rlen > tr_len) break;
        if (rid == 1u) { /* Credit report */
            for (uint8_t i = 0; (uint8_t)(i + 2u) <= rlen; i = (uint8_t)(i + 2u)) {
                s_credit_avail = (uint16_t)(s_credit_avail + tr[i + 1u]);
            }
        } else if (rid == 2u && rlen >= 6u) { /* Lookahead report */
            if ((uint8_t)(tr[0] ^ tr[5]) == 0xFFu) {
                s_lookahead = rd_le32(tr + 1);
            }
        }
        tr += rlen; tr_len = (uint8_t)(tr_len - rlen);
    }
}

/* Drain up to max_pkts pending AR6K RX frames without ever blocking! */
static void ar6k_poll_rx(unsigned max_pkts) {
    if (s_in_rx) return;
    s_in_rx = true;
    for (unsigned n = 0; n < max_pkts; ++n) {
        if (s_lookahead == 0u) {
            uint8_t regs[16];
            if (!sdio_read_ext(&s_sdio, 1, 0x00400u, regs, 16)) { s_in_rx = false; return; }
            /* Clear any debug counter interrupt so it doesn't stick */
            if (regs[0] & (1u << 4)) {
                uint8_t dummy[4];
                sdio_read_ext(&s_sdio, 1, 0x00440u, dummy, 4);
            }
            if ((regs[0] & 1u) && (regs[5] & 1u)) {
                s_lookahead = rd_le32(regs + 8);
            }
            sdio_card_irq_ack();
            if (s_lookahead == 0u) { s_in_rx = false; return; }
        }

        uint32_t la = s_lookahead;
        s_lookahead = 0u;
        uint8_t epid = (uint8_t)(la & 0xFFu);
        uint16_t plen = (uint16_t)(la >> 16);
        uint16_t total = (uint16_t)(6u + plen);
        if (total > sizeof(s_rx_buf)) { s_in_rx = false; return; }

        if (!ar6k_dev_recv(s_rx_buf, total)) { s_in_rx = false; return; }
        if (rd_le32(s_rx_buf) != la) { s_in_rx = false; return; }

        uint8_t flags = s_rx_buf[1];
        uint8_t tr_len = s_rx_buf[4];
        uint16_t body_len = plen;
        if ((flags & 2u) && tr_len <= body_len) {
            process_htc_trailer(s_rx_buf + 6u + (body_len - tr_len), tr_len);
            body_len = (uint16_t)(body_len - tr_len);
        }
        if (body_len == 0u) continue;

        if (epid == s_ep_ctrl) {
            handle_wmi_event(s_rx_buf + 6, body_len);
        } else if (epid == s_ep_data_be || epid == s_ep_data_bk ||
                   epid == s_ep_data_vi || epid == s_ep_data_vo) {
            handle_wmi_data_rx(s_rx_buf + 6, body_len);
        }
    }
    s_in_rx = false;
}

static void flush_pending_wpa_keys(void) {
    if (s_pending_ptk) {
        s_pending_ptk = false;
        wpa_install_key(false, 0u, 16u, s_ptk + 32);
    }
    if (s_pending_gtk) {
        s_pending_gtk = false;
        wpa_install_key(true, s_pending_gtk_idx, s_pending_gtk_len, s_gtk);
        s_wpa_done = true;
    }
}

/* =========================================================================
 * WMI Scan & Connect Command Sequences
 * ========================================================================= */
static bool start_scan_for_slot(void) {
    const WfcSlot *sl = &s_slots[s_cur_slot];
    pw_memset(&s_best_ap, 0, sizeof(s_best_ap));

    /* 1. SetProbedSsid (35B) */
    uint8_t pssid[35];
    pw_memset(pssid, 0, sizeof(pssid));
    pssid[0] = 0u; /* entry 0 */
    pssid[1] = 1u; /* Specific */
    pssid[2] = sl->ssid_len;
    pw_memcpy(pssid + 3, sl->ssid, sl->ssid_len);
    if (!wmi_send_cmd(0x000Au, pssid, 35u)) return false;

    /* 2. SetChannelParams */
    uint8_t chbuf[4 + 28];
    pw_memset(chbuf, 0, sizeof(chbuf));
    uint8_t nch = 0;
    for (uint8_t c = 1u; c <= 14u; ++c) {
        if (s_chan_mask & (1u << c)) {
            wr_le16(chbuf + 4u + nch * 2u, chan_to_freq(c));
            nch++;
        }
    }
    chbuf[2] = 2u; /* 11G */
    chbuf[3] = nch;
    if (!wmi_send_cmd(0x0011u, chbuf, (uint16_t)(4u + nch * 2u))) return false;

    /* 3. SetScanParams (20B) */
    uint8_t sp[20];
    pw_memset(sp, 0, sizeof(sp));
    wr_le16(sp + 0, 0xFFFFu);
    wr_le16(sp + 2, 0xFFFFu);
    wr_le16(sp + 4, 0xFFFFu);
    wr_le16(sp + 6, 30u); /* maxact */
    wr_le16(sp + 8, 30u); /* pas */
    sp[11] = (1u << 0) | (1u << 2); /* CONNECT | ACTIVE */
    wr_le16(sp + 12, 30u); /* minact */
    if (!wmi_send_cmd(0x0008u, sp, 20u)) return false;

    /* 4. SetBssFilter (8B: ProbedSsid = 6) */
    uint8_t bf[8] = { 6u, 0, 0, 0, 0, 0, 0, 0 };
    if (!wmi_send_cmd(0x0009u, bf, 8u)) return false;

    /* 5. StartScan (18B) */
    uint8_t ss[18];
    pw_memset(ss, 0, sizeof(ss));
    wr_le32(ss + 8, 20u); /* home_dwell_time_ms */
    return wmi_send_cmd(0x0007u, ss, 18u);
}

static bool start_associate(void) {
    const WfcSlot *sl = &s_slots[s_cur_slot];
    uint8_t z[64];
    pw_memset(z, 0, sizeof(z));

    if (!wmi_send_cmd(0x0009u, z, 8u)) return false;  /* BssFilter = None */
    if (!wmi_send_cmd(0x000Au, z, 35u)) return false; /* ProbedSsid = Disable */

    /* Dummy scan params (20B) */
    wr_le16(z + 0, 0xFFFFu); wr_le16(z + 2, 0xFFFFu); wr_le16(z + 4, 0xFFFFu);
    wr_le16(z + 6, 200u); wr_le16(z + 8, 200u);
    z[11] = (1u << 0) | (1u << 2) | (1u << 3);
    wr_le16(z + 12, 200u);
    if (!wmi_send_cmd(0x0008u, z, 20u)) return false;

    /* SetChannelParams(0, 0) */
    pw_memset(z, 0, 4);
    z[2] = 2u; /* 11G */
    if (!wmi_send_cmd(0x0011u, z, 4u)) return false;

    /* SetBitRate(Auto=-1, 1M=0, 1M=0) */
    z[0] = 0xFFu; z[1] = 0u; z[2] = 0u;
    if (!wmi_send_cmd(0xF000u, z, 3u)) return false;

    /* SetPowerMode(MaxPerformance=2) + Sync */
    z[0] = 0u; wmi_send_cmd(0x0004u, z, 1u);
    z[0] = 2u; wmi_send_cmd(0x0012u, z, 1u);
    z[0] = 0u; wmi_send_cmd(0x0004u, z, 1u);

    /* CreatePstream (63B, exact Calico values) */
    pw_memset(z, 0, 64);
    wr_le32(z + 0, 20u); wr_le32(z + 4, 20u);
    wr_le32(z + 8, 9999999u); wr_le32(z + 12, 0xFFFFFFFFu);
    wr_le32(z + 20, 83200u); wr_le32(z + 24, 83200u); wr_le32(z + 28, 83200u);
    wr_le32(z + 40, 6000000u); wr_le32(z + 44, 0x2000u);
    wr_le16(z + 52, 0x80D0u); wr_le16(z + 54, 0x00D0u);
    z[57] = 2u; z[58] = 0xFFu; z[59] = 1u; z[61] = 5u;
    wmi_send_cmd(0x0005u, z, 63u);

    z[0] = 0u; wmi_send_cmd(0x0041u, z, 1u); /* WscStatus = 0 */
    z[0] = 2u; wmi_send_cmd(0x000Du, z, 1u); /* DiscTimeout = 2 */
    z[0] = 0u; wmi_send_cmd(0x003Du, z, 1u); /* KeepAlive = 0 */

    /* Build Ar6kWmiConnectParams (52B) */
    uint8_t cp[52];
    pw_memset(cp, 0, sizeof(cp));
    cp[0] = 0x01u; /* Infrastructure */
    cp[7] = sl->ssid_len;
    pw_memcpy(cp + 8, sl->ssid, sl->ssid_len);
    wr_le16(cp + 40, chan_to_freq(s_best_ap.channel));
    pw_memcpy(cp + 42, s_best_ap.bssid, 6);

    s_wpa_done = false;
    s_pending_ptk = false;
    s_pending_gtk = false;
    s_wpa_replay = 0;
    s_wpa_replay_init = false;

    if (s_best_ap.auth_type == AUTH_OPEN) {
        cp[1] = 1u; cp[2] = 1u; cp[3] = 1u; cp[5] = 1u;
    } else if (s_best_ap.auth_type <= AUTH_WEP_128) {
        static const uint8_t klens[3] = { 5u, 13u, 16u };
        uint8_t klen = klens[s_best_ap.auth_type - 1u];
        uint8_t kcmd[45];
        pw_memset(kcmd, 0, sizeof(kcmd));
        kcmd[1] = 2u; /* WEP */
        kcmd[2] = 3u; /* GROUP | TX */
        kcmd[3] = klen;
        pw_memcpy(kcmd + 12, sl->wep_key, klen);
        kcmd[44] = 3u;
        wmi_send_cmd(0x0016u, kcmd, 45u);
        cp[1] = 2u; cp[2] = 1u; cp[3] = 2u; cp[4] = klen; cp[5] = 2u; cp[6] = klen;
    } else {
        /* WPA / WPA2 */
        static const uint8_t am[4] = { 3u, 5u, 3u, 5u }; /* WPA_PSK / WPA2_PSK */
        static const uint8_t ct[4] = { 3u, 3u, 4u, 4u }; /* TKIP / AES */
        uint8_t idx = (uint8_t)(s_best_ap.auth_type - AUTH_WPA_TKIP);
        cp[1] = 1u; /* IEEE Open */
        cp[2] = am[idx];
        cp[3] = ct[idx];
        cp[5] = ct[idx];
    }

    return wmi_send_cmd(0x0001u, cp, 52u); /* WMI_CONNECT */
}

/* =========================================================================
 * Main Non-Blocking VBlank Tick (called at 60 Hz from cardenginei_arm7)
 * ========================================================================= */
static void fail_to_backoff(uint8_t code, uint32_t ticks) {
    s_err_code = code;
    s_st = ST_BACKOFF;
    s_wait_ticks = ticks;
    s_state_ticks = 0;
}

void pmd_wifi_tick(uint32_t frame, pmd_pkt_v2_fn pkt_fn) {
    s_last_frame = frame;

    if (!s_initialized) {
        s_initialized = true;
        s_enabled = (g_pmd_wifi_hdr.flags & PMD_WIFI_FLAG_AUTO) != 0u;
        if (!s_enabled) {
            s_st = ST_DISABLED;
            return;
        }
        if (g_pmd_wifi_hdr.phone_ip[0] == 0u && g_pmd_wifi_hdr.phone_ip[1] == 0u &&
            g_pmd_wifi_hdr.phone_ip[2] == 0u && g_pmd_wifi_hdr.phone_ip[3] == 0u) {
            s_st = ST_NO_IP;
            return;
        }
        load_wfc_slots();
        if (s_num_slots == 0u) {
            s_st = ST_NO_SLOTS;
            return;
        }
        s_st = ST_IDLE;
        s_state_ticks = 0;
    }

    if (!s_enabled) return;
    s_state_ticks++;

    if (s_wait_ticks > 0u) {
        s_wait_ticks--;
        return;
    }

    switch (s_st) {
        case ST_DISABLED:
        case ST_NO_IP:
        case ST_NO_SLOTS:
            return;

        case ST_IDLE:
            /* Wait 3 seconds after game boot, and start connecting once inside a dungeon! */
            if (frame < 180u) return;
            if ((frame & 31u) != 0u) return;
            if (pkt_fn && pkt_fn(s_pkt288)) {
                s_st = ST_SDIO_BOOT;
                s_state_ticks = 0;
            }
            return;

        case ST_BACKOFF:
            s_st = ST_SDIO_BOOT;
            s_state_ticks = 0;
            return;

        case ST_SDIO_BOOT: {
            pw_gpio_set_atheros(true);
            if (!tmio1_init(&s_sdio)) { fail_to_backoff(0x01u, 300u); return; }
            bool needs_boot = false;
            if (!sdio_probe_or_boot_step0(&s_sdio, &needs_boot)) { fail_to_backoff(0x02u, 300u); return; }
            s_st = needs_boot ? ST_SDIO_CMD5 : ST_SDIO_FINISH;
            s_state_ticks = 0;
            return;
        }

        case ST_SDIO_CMD5: {
            bool ready = false;
            if (!sdio_boot_cmd5_poll(&s_sdio, &ready)) { fail_to_backoff(0x03u, 300u); return; }
            if (ready) {
                s_st = ST_SDIO_FINISH;
                s_state_ticks = 0;
            } else if (s_state_ticks > 60u) {
                fail_to_backoff(0x04u, 300u);
            }
            return;
        }

        case ST_SDIO_FINISH:
            if (!sdio_finish_init(&s_sdio)) { fail_to_backoff(0x05u, 300u); return; }
            if (s_sdio.manfid_code != 0x0271u) { fail_to_backoff(0x06u, 600u); return; }
            if (s_sdio.manfid_id == 0x0200u)      s_hia_addr = 0x500400u;
            else if (s_sdio.manfid_id == 0x0201u) s_hia_addr = 0x520000u;
            else { fail_to_backoff(0x07u, 600u); return; }
            if (!sdio_enable_func1_start(&s_sdio)) { fail_to_backoff(0x08u, 300u); return; }
            s_st = ST_SDIO_F1;
            s_state_ticks = 0;
            return;

        case ST_SDIO_F1: {
            bool rdy = false;
            if (!sdio_enable_func1_poll(&s_sdio, &rdy)) { fail_to_backoff(0x09u, 300u); return; }
            if (!rdy) {
                if (s_state_ticks > 60u) fail_to_backoff(0x0Au, 300u);
                return;
            }
            if (!ar6k_set_irq_en(false)) { fail_to_backoff(0x0Bu, 300u); return; }
            uint32_t bdi = 0;
            if (!ar6k_read_diag(s_hia_addr + 0x58u, &bdi)) { fail_to_backoff(0x0Cu, 300u); return; }
            if (bdi != 0u) {
                /* Soft-reset into BMI keeping firmware loaded */
                if (!ar6k_write_diag(0x00004000u, 0x00000100u)) { fail_to_backoff(0x0Du, 300u); return; }
                s_st = ST_AR6K_RESET_WAIT;
                s_wait_ticks = 4u; /* ~67ms */
                s_state_ticks = 0;
            } else {
                s_st = ST_AR6K_BMI;
                s_state_ticks = 0;
            }
            return;
        }

        case ST_AR6K_RESET_WAIT: {
            uint32_t rc = 0;
            if (!ar6k_read_diag(0x000040C0u, &rc) || (rc & 7u) != 2u) {
                fail_to_backoff(0x0Eu, 300u);
                return;
            }
            s_st = ST_AR6K_BMI;
            s_state_ticks = 0;
            return;
        }

        case ST_AR6K_BMI: {
            uint8_t cmd[4], r[8];
            wr_le32(cmd, 8u); /* GetTargetInfo */
            if (!ar6k_bmi_send(cmd, 4) || !ar6k_bmi_recv(r, 4)) { fail_to_backoff(0x10u, 300u); return; }
            if (rd_le32(r) == 0xFFFFFFFFu) {
                uint8_t sz[4];
                if (!ar6k_bmi_recv(sz, 4) || !ar6k_bmi_recv(r, 8)) { fail_to_backoff(0x11u, 300u); return; }
            }
            if (!ar6k_bmi_write_mem32(s_hia_addr + 0x00u, 2u))   { fail_to_backoff(0x12u, 300u); return; }
            if (!ar6k_bmi_write_soc(0x4028u, 5u))                { fail_to_backoff(0x12u, 300u); return; }
            if (!ar6k_bmi_write_soc(0x4020u, 0u))                { fail_to_backoff(0x12u, 300u); return; }
            if (!ar6k_bmi_write_mem32(s_hia_addr + 0x6Cu, 128u)) { fail_to_backoff(0x12u, 300u); return; }
            if (!ar6k_bmi_write_mem32(s_hia_addr + 0x74u, 0x63u)){ fail_to_backoff(0x12u, 300u); return; }
            wr_le32(cmd, 1u); /* BMI_DONE */
            if (!ar6k_bmi_send(cmd, 4)) { fail_to_backoff(0x13u, 300u); return; }
            s_st = ST_AR6K_BOARD_WAIT;
            s_state_ticks = 0;
            return;
        }

        case ST_AR6K_BOARD_WAIT: {
            uint32_t bdi = 0;
            if (!ar6k_read_diag(s_hia_addr + 0x58u, &bdi)) { fail_to_backoff(0x14u, 300u); return; }
            if (bdi != 0u) {
                s_st = ST_AR6K_HTC_WAIT;
                s_state_ticks = 0;
            } else if (s_state_ticks > 120u) {
                fail_to_backoff(0x15u, 300u);
            }
            return;
        }

        case ST_AR6K_HTC_WAIT: {
            uint16_t plen = 0;
            if (!htc_poll_ctrl_once(s_rx_buf, &plen)) {
                if (s_state_ticks > 120u) fail_to_backoff(0x16u, 300u);
                return;
            }
            if (rd_le16(s_rx_buf + 6) != 1u) { fail_to_backoff(0x17u, 300u); return; }
            s_credit_avail = rd_le16(s_rx_buf + 8);
            s_credit_size  = rd_le16(s_rx_buf + 10);

            const uint16_t dflags = (1u << 2) | 1u; /* REDUCE_CREDIT_DRIBBLE | THRESH_0_5 */
            if (!htc_connect_srv(0x0100u, 0u, &s_ep_ctrl) ||
                !htc_connect_srv(0x0101u, dflags, &s_ep_data_be) ||
                !htc_connect_srv(0x0102u, dflags, &s_ep_data_bk) ||
                !htc_connect_srv(0x0103u, dflags, &s_ep_data_vi) ||
                !htc_connect_srv(0x0104u, dflags, &s_ep_data_vo)) {
                fail_to_backoff(0x18u, 300u);
                return;
            }

            /* HTC SetupComplete */
            pw_memset(s_tx_buf, 0, SDIO_BLOCK_SZ);
            s_tx_buf[0] = 0u;
            wr_le16(s_tx_buf + 2, 8u);
            wr_le16(s_tx_buf + 6, 4u);
            if (!ar6k_dev_send(s_tx_buf, 8u)) { fail_to_backoff(0x19u, 300u); return; }

            if (!ar6k_set_irq_en(true) || !sdio_set_irq_enable(&s_sdio, 1u, true)) {
                fail_to_backoff(0x1Au, 300u);
                return;
            }
            s_wmi_ready = false;
            s_chan_mask = 0u;
            s_lookahead = 0u;
            s_st = ST_WMI_READY_WAIT;
            s_state_ticks = 0;
            return;
        }

        case ST_WMI_READY_WAIT:
            ar6k_poll_rx(4u);
            if (s_wmi_ready) {
                uint8_t b4[4], b8[8];
                wr_le32(b4, 0x7Fu); wmi_send_cmd(0x0022u, b4, 4u); /* ErrorReportBitmask */
                wr_le32(b4, 0x2009u); wr_le32(b8 + 0, 0xFFFFFFFFu); wr_le32(b8 + 4, 0u);
                uint8_t dbg[12];
                pw_memcpy(dbg, b4, 4); pw_memcpy(dbg + 4, b8, 8);
                wmi_send_cmd(0x002Eu, dbg, 12u); /* WMIX DbgLogCfgModule */
                wr_le32(b4, 0u); wmi_send_cmd(0x0047u, b4, 4u); /* SetHbTimeout(0) */
                wmi_send_cmd(0x000Eu, NULL, 0u); /* GetChannelList */
                s_st = ST_WMI_CHAN_WAIT;
                s_state_ticks = 0;
            } else if (s_state_ticks > 180u) {
                fail_to_backoff(0x1Bu, 300u);
            }
            return;

        case ST_WMI_CHAN_WAIT:
            ar6k_poll_rx(4u);
            if (s_chan_mask != 0u) {
                s_cur_slot = 0u;
                s_st = ST_SCAN_START;
                s_state_ticks = 0;
            } else if (s_state_ticks > 120u) {
                s_chan_mask = 0x3FFEu; /* Fallback ch 1..13 */
                s_cur_slot = 0u;
                s_st = ST_SCAN_START;
                s_state_ticks = 0;
            }
            return;

        case ST_SCAN_START:
            if (!start_scan_for_slot()) { fail_to_backoff(0x1Cu, 300u); return; }
            s_st = ST_SCAN_WAIT;
            s_state_ticks = 0;
            return;

        case ST_SCAN_WAIT:
            ar6k_poll_rx(4u);
            if (s_st == ST_SCAN_WAIT && s_state_ticks > 240u) { /* 4s scan timeout */
                if (s_best_ap.valid) {
                    s_st = ST_ASSOC_START;
                    s_state_ticks = 0;
                } else {
                    fail_to_backoff(0x1Du, 300u);
                }
            }
            return;

        case ST_ASSOC_START:
            ar6k_poll_rx(2u);
            if (s_credit_avail < 6u) {
                if (s_state_ticks > 120u) fail_to_backoff(0x1Eu, 300u);
                return;
            }
            if (!start_associate()) { fail_to_backoff(0x1Fu, 300u); return; }
            s_st = ST_ASSOC_WAIT;
            s_state_ticks = 0;
            return;

        case ST_ASSOC_WAIT:
            ar6k_poll_rx(4u);
            if (s_st == ST_ASSOC_WAIT && s_state_ticks > 300u) {
                fail_to_backoff(0x22u, 300u);
            }
            return;

        case ST_WPA_WAIT:
            ar6k_poll_rx(4u);
            flush_pending_wpa_keys();
            if (s_wpa_done) {
                s_st = ST_DHCP_START;
                s_state_ticks = 0;
            } else if (s_state_ticks > 360u) { /* 6s WPA2 timeout */
                fail_to_backoff(0x23u, 300u);
            }
            return;

        case ST_DHCP_START: {
            const WfcSlot *sl = &s_slots[s_cur_slot];
            if (sl->has_static_ip) {
                pw_memcpy(s_my_ip, sl->ip, 4);
                pw_memcpy(s_my_mask, sl->mask, 4);
                pw_memcpy(s_my_gw, sl->gw, 4);
                uint8_t pip[4];
                read_phone_ip(pip);
                bool same_sub = true;
                for (int i = 0; i < 4; ++i) {
                    if (((pip[i] ^ s_my_ip[i]) & s_my_mask[i]) != 0u)
                        same_sub = false;
                }
                pw_memcpy(s_arp_target_ip, same_sub ? pip : s_my_gw, 4);
                s_have_dst_mac = false;
                s_st = ST_ARP_WAIT;
                s_state_ticks = 0;
                s_retry_ctr = 0;
                static const uint8_t zero_mac[6] = {0,0,0,0,0,0};
                send_arp(1u, zero_mac, s_arp_target_ip);
            } else {
                s_dhcp_xid = 0x504D4400u ^ frame ^ ((uint32_t)s_mac[5] << 8) ^ s_mac[4];
                send_dhcp(1u); /* DISCOVER */
                s_st = ST_DHCP_OFFER_WAIT;
                s_state_ticks = 0;
                s_retry_ctr = 0;
            }
            return;
        }

        case ST_DHCP_OFFER_WAIT:
            ar6k_poll_rx(4u);
            flush_pending_wpa_keys();
            if (s_st == ST_DHCP_OFFER_WAIT && s_state_ticks >= 90u) {
                s_state_ticks = 0;
                if (++s_retry_ctr >= 5u) { fail_to_backoff(0x24u, 300u); return; }
                send_dhcp(1u);
            }
            return;

        case ST_DHCP_ACK_WAIT:
            ar6k_poll_rx(4u);
            flush_pending_wpa_keys();
            if (s_st == ST_DHCP_ACK_WAIT && s_state_ticks >= 90u) {
                s_state_ticks = 0;
                if (++s_retry_ctr >= 5u) { fail_to_backoff(0x25u, 300u); return; }
                send_dhcp(3u);
            }
            return;

        case ST_ARP_WAIT:
            ar6k_poll_rx(4u);
            flush_pending_wpa_keys();
            if (s_st == ST_ARP_WAIT && s_state_ticks >= 30u) {
                s_state_ticks = 0;
                if (++s_retry_ctr >= 10u) { fail_to_backoff(0x26u, 300u); return; }
                static const uint8_t zero_mac[6] = {0,0,0,0,0,0};
                send_arp(1u, zero_mac, s_arp_target_ip);
            }
            return;

        case ST_LIVE:
            /* Drain incoming ARP/credits/GTK packets cleanly without blocking */
            if (sdio_card_irq_pending() || (frame & 7u) == 0u) {
                ar6k_poll_rx(2u);
                flush_pending_wpa_keys();
            }
            if (s_st != ST_LIVE) return;

            /* Automatic 2.0 Hz live PMD4 streaming + instant push on new dungeon log message! */
            bool log_changed = ((frame & 7u) == 0u) && peek_log_changed();
            uint32_t since_tx = (s_last_tx_frame == 0u) ? 60u : (frame - s_last_tx_frame);
            bool due = (s_last_tx_frame == 0u) || (since_tx >= 30u) || (log_changed && since_tx >= 12u);
            if (pkt_fn && due) {
                if (s_credit_avail >= 1u && pkt_fn(s_pkt288)) {
                    uint8_t pip[4];
                    read_phone_ip(pip);
                    uint16_t port = g_pmd_wifi_hdr.phone_port ? g_pmd_wifi_hdr.phone_port : PMD_WIFI_PORT;
                    uint16_t sz = build_pmd4_from_v2();
                    const uint8_t *payload = (sz == 944u) ? s_pkt4 : s_pkt288;
                    if (send_udp(s_dst_mac, s_my_ip, pip,
                                 PMD_WIFI_PORT, port, payload, sz)) {
                        s_tx_count++;
                        s_last_tx_frame = frame;
                    }
                } else {
                    /* Outside dungeon or waiting for credit: check again in 20 frames */
                    if (*(const volatile uint32_t *)0x02354138u != 0x021BA674u) {
                        s_log_seeded = false;
                        s_log_dungeon = 0xFFu;
                        s_log_floor = 0xFFu;
                        s_log_fifo_cnt = 0u;
                        s_log_last_idx = -1;
                    }
                    s_last_tx_frame = frame - 10u;
                }
            }
            return;
    }
}

/* =========================================================================
 * Menu Control & Compact 13-Char Status Formatter (fits igmText->ndsBootstrap)
 * ========================================================================= */
static void fmt_u4(unsigned char *dst, uint32_t v) {
    if (v > 9999u) v = 9999u;
    dst[0] = (unsigned char)('0' + (v / 1000u) % 10u);
    dst[1] = (unsigned char)('0' + (v / 100u) % 10u);
    dst[2] = (unsigned char)('0' + (v / 10u) % 10u);
    dst[3] = (unsigned char)('0' + v % 10u);
}

static void fmt_hex2(unsigned char *dst, uint8_t v) {
    static const char hx[16] = "0123456789ABCDEF";
    dst[0] = (unsigned char)hx[(v >> 4) & 0xFu];
    dst[1] = (unsigned char)hx[v & 0xFu];
}

void pmd_wifi_ctrl(uint32_t cmd, unsigned char *out14) {
    if (cmd == PMD_WIFI_CMD_TOGGLE) {
        if (!s_initialized) {
            s_initialized = true;
            load_wfc_slots();
        }
        s_enabled = !s_enabled;
        if (!s_enabled) {
            if (s_st >= ST_WMI_READY_WAIT && s_st <= ST_LIVE) {
                wmi_send_cmd(0x0003u, NULL, 0u); /* Disconnect */
            }
            pw_gpio_set_atheros(false);
            s_st = ST_DISABLED;
        } else {
            s_st = (g_pmd_wifi_hdr.phone_ip[0] == 0u && g_pmd_wifi_hdr.phone_ip[1] == 0u)
                   ? ST_NO_IP : (s_num_slots ? ST_SDIO_BOOT : ST_NO_SLOTS);
            s_wait_ticks = 0u;
            s_state_ticks = 0u;
        }
    } else if (cmd == PMD_WIFI_CMD_RECONNECT) {
        if (s_enabled && s_num_slots > 0u) {
            s_st = ST_SDIO_BOOT;
            s_wait_ticks = 0u;
            s_state_ticks = 0u;
        }
    }

    if (!out14) return;
    const char *tag = "W:IDLE       ";
    switch (s_st) {
        case ST_DISABLED:       tag = "W:OFF   Y=ON "; break;
        case ST_NO_IP:          tag = "W:NO PHONE IP"; break;
        case ST_NO_SLOTS:       tag = "W:NO WFC SLOT"; break;
        case ST_IDLE:           tag = "W:WAIT DUNGN "; break;
        case ST_SDIO_BOOT:
        case ST_SDIO_CMD5:
        case ST_SDIO_FINISH:
        case ST_SDIO_F1:        tag = "W:SDIO INIT  "; break;
        case ST_AR6K_RESET_WAIT:
        case ST_AR6K_BMI:
        case ST_AR6K_BOARD_WAIT:
        case ST_AR6K_HTC_WAIT:  tag = "W:AR6K INIT  "; break;
        case ST_WMI_READY_WAIT:
        case ST_WMI_CHAN_WAIT:  tag = "W:WMI READY  "; break;
        case ST_SCAN_START:
        case ST_SCAN_WAIT:      tag = "W:SCANNING..."; break;
        case ST_ASSOC_START:
        case ST_ASSOC_WAIT:     tag = "W:JOINING AP "; break;
        case ST_WPA_WAIT:       tag = "W:WPA2 AUTH  "; break;
        case ST_DHCP_START:
        case ST_DHCP_OFFER_WAIT:
        case ST_DHCP_ACK_WAIT:  tag = "W:DHCP IP... "; break;
        case ST_ARP_WAIT:       tag = "W:ARP PHONE  "; break;
        case ST_LIVE:           tag = "W:LIVE  #0000"; break;
        case ST_BACKOFF:        tag = "W:RETRY E00  "; break;
    }
    pw_memcpy(out14, tag, 13u);
    out14[13] = 0u;

    if (s_st == ST_LIVE) {
        fmt_u4(out14 + 9, s_tx_count);
    } else if (s_st == ST_BACKOFF) {
        fmt_hex2(out14 + 9, s_err_code);
    }
}
