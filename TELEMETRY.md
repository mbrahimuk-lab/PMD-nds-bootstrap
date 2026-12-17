# C2SP diagnostic build

The normal and alternate ARM7 engines sample once on menu entry for C2SP.
Open the nds-bootstrap menu (default L + Down + Select), resume gameplay,
then open it again. Compare the VBlank count and check the floor before and
after taking stairs. For example, `V0000000600 D001F03` means 600 handler
entries, dungeon ID 1 (Beach Cave), floor 3. Dashes indicate no accepted
sample. The original menu version is restored on exit.

## Evidence and limits

The [EU symbols](https://github.com/UsernameFodder/pmdsky-debug/blob/f26d4835ffb3db4a27298b1fbbf260737b5ab239/symbols/overlay29.yml#L13149-L13175)
place the working and master pointers at 0x02354138 and 0x0235413C.
Both must equal the [documented EU base](https://github.com/UsernameFodder/pmdsky-debug/blob/f26d4835ffb3db4a27298b1fbbf260737b5ab239/symbols/ram.yml#L75-L86)
0x021BA674. The [field definitions](https://github.com/UsernameFodder/pmdsky-debug/blob/f26d4835ffb3db4a27298b1fbbf260737b5ab239/headers/types/dungeon_mode/dungeon.h#L512-L515)
give offsets 0x748 and 0x749. Reads are restricted to those fixed locations.
The sample and pointers are rechecked. Unsupported layouts may show dashes.
Stale overlay data or ARM9 caching could still yield plausible old values.
The CI fixtures cannot establish hardware cache visibility or active dungeon state.

## Wi-Fi compatibility

The [pinned engine](https://github.com/DS-Homebrew/nds-bootstrap/blob/754e9dce68f851ccc1e0b37ecabfd6b4576fd7eb/retail/cardenginei/arm7/source/cardengine.c)
checks REG_WIFIIRQ and suppresses menu access during Wi-Fi activity. This is
neither association nor a UDP transport. The build uses libnds 1.8.2.
Current [dswifi9](https://github.com/devkitPro/dswifi/blob/a80539fa8ede95f65bba416b7ffcba2c05dbdecf/include/dswifi9.h)
depends on Calico and an ARM9 network stack. Integrating it requires testing
radio ownership, memory, IPC and scheduling alongside the game. No network
initialization or blocking I/O is added to the interrupt. No console packets
are transmitted. Test association and UDP in standalone DS-mode homebrew first.

The proposed unicast payload on UDP 49520 is exactly 10 bytes. Bytes 0–3
are ASCII PMD1, bytes 4–7 are the little-endian unsigned VBlank count,
byte 8 is the dungeon ID and byte 9 the floor. The iPhone accepts advancing
counts from one peer and forgets it after five seconds of inactivity.
Packets are unauthenticated. Use a trusted local network for testing.

## Current build status

* `nds-bootstrap-release.nds` (**Phase 3B — Automatic In-Game TWL WPA2 `PMD2` Live Link**):
  * Phase 3A real-hardware reads **verified on EU C2SP Rev 0 (17 Dec 2026)** (`P4 H132 T0038 / V0000003872 D001F01` → `P4 H132 T0036 / V0000005181 D001F02` in Beach Cave).
  * Phase 3B bundles a standalone, zero-IRQ polling TWL Atheros AR6002 (`TMIO1` `0x04004A00`) + WPA2-PSK (3DS NVRAM Slots 4–6, plus DS Slots 1–3) + DHCP + ARP + UDP `49520` overlay (`nitro:/pmd_wifi.bin`, linked at `0x0DF60000..0x0DF7FFFF`, 128 KiB reserved above the 3DS 32 MiB ROM cache).
  * `cardenginei_arm7` stays lean (~300 bytes of glue, >10 KB BSS-to-SP headroom preserved). Target iPhone IPv4 is loaded automatically at boot from `sd:/3ds/PMD-Sky-Sync/phone_ip.txt` (shared with `sky-sync-3ds.3dsx`).
  * Automatically connects non-blockingly when you enter a dungeon and streams live 288-byte `PMD2` snapshots every ~1.0 s (60 frames) while `!readOngoing && saveTimer == 0 && !wifiIrq && REG_WIFIIRQ == 0`.
  * Inside `L + Down + Select`: press **`X`** to toggle the banner between Dungeon Stats (`P4 H132 T0038`) and Live Link status (`W:LIVE  #0042` / `W:SCANNING...` / `W:WPA2 AUTH` / `W:OFF   Y=ON`); while viewing Wi-Fi status, press **`Y`** to toggle Live Link ON/OFF or **`SELECT`** to force reconnect.
* `wifi-test.nds` (standalone DS homebrew): **hardware-verified on 3DS (17 Dec 2026)** — DS/TWL WFC association and UDP `49520` `PMD1` packets reach `PMDSkyHelper` on iPhone cleanly.
* `sky-sync-3ds.3dsx` (native 3DS WPA2 homebrew): **hardware-verified on 3DS (17 Dec 2026)** — TCP `49521` LAN sync with `PMDSkyHelper` (Ping, 128 KiB `.sav` backup + Primary/Backup checksum verification + Team Sync, and Saved Wonder Mail S / A-OK code pull).
* `PMDSkyHelper` (iOS companion): **hardware-verified (17 Dec 2026)** — offline C2SP items/sprites import, Wonder Mail S, SOS/A-OK, Live Link `PMD1` + `PMD2` (real Party HP/Belly HUD + 56×32 explored pixel minimap), and Wireless 3DS Sync verified.

## Proposed `PMD2` telemetry payload (UDP 49520, 288 bytes)

Backward-compatible alongside 10-byte `PMD1` on UDP `49520` (little-endian, unauthenticated, trusted LAN only):

* **Header (`0..15`, 16 bytes):**
  * `0..3`: ASCII `PMD2`
  * `4..7`: `uint32` VBlank frame count
  * `8`: `uint8` dungeon ID (`1..212`, excluding invalid IDs)
  * `9`: `uint8` floor (`1..99`)
  * `10`: `uint8` flags (`bit 0` = hasParty, `bit 1` = hasMinimap, `bit 2` = stairsVisible)
  * `11`: `uint8` partyCount (`0..4`)
  * `12..13`: `uint8` player `x` (`0..55`), `y` (`0..31`), or `0xFF` if unknown
  * `14..15`: `uint8` stairs `x` (`0..55`), `y` (`0..31`), or `0xFF` if unknown/hidden
* **Party block (`16..63`, 4 × 12 bytes):**
  * `+0..1`: `uint16` raw C2SP species ID (`0` = empty slot)
  * `+2`: `uint8` level (`0..100`)
  * `+3`: `uint8` memberFlags (`bit 0` = isLeader, `bit 1` = isFainted)
  * `+4..5`: `uint16` current HP (`0..999`)
  * `+6..7`: `uint16` max HP (`max_hp_stat + max_hp_boost`, `0..999`)
  * `+8..9`: `uint16` belly integer part (`0..200`)
  * `+10..11`: `uint16` max belly integer part (`0..200`)
* **Explored minimap bitfield (`64..287`, 224 bytes):**
  * Row-major `56 × 32` (`1,792` bits, `bitIndex = y * 56 + x`), `1` = open tile (`terrain_type != 0`) that is revealed or visited (`f_revealed || f_visited`).

### Verified EU `C2SP` offsets under `base = 0x021BA674` (`pmdsky-debug` `f26d4835`)

* `base + 0x748` / `0x749`: `dungeon_id`, `floor`
* `base + 0x784`: `wind_turns` (`s16`)
* `base + 0x7F4` (`monsters[20]`, stride `0x240`): `id` (`+0x2`), `is_not_team_member` (`+0x6`), `is_team_leader` (`+0x7`), `level` (`+0xA`), `hp` (`+0x10`), `max_hp_stat` (`+0x12`), `max_hp_boost` (`+0x16`), `belly` (`+0x146`), `max_belly` (`+0x14A`)
* `base + 0x3E40` (`items[64]`, stride `0x6`): `flags` (`+0x0`: bit 1 `f_in_shop`), `id` (`+0x4`, `u16`)
* `base + 0x3FC4` (`traps[64]`, stride `0x4`): `id` (`+0x0`, `u8`)
* `base + 0x40C4` (`gen_info`): `kecleon_shop_spawned` (`+0x2`), `monster_house_room` (`+0x5`, `0xFF` = none), `hidden_stairs_type` (`+0x8`: `0`=none, `1`=Secret Bazaar, `2`=Secret Room), `tiles[32][56]` (`+0x1C` = `base + 0x40E0`, stride `0x14`), `stairs_pos` (`+0x8C20` = `base + 0xCCE4`), `hidden_stairs_pos` (`+0x8C24` = `base + 0xCCE8`)
* `base + 0xCD38`: `weather` (`u8`, `0..7`)
* `base + 0x12DCC` (`entity_table.entities[0..148]`, stride `0xB8`): `type` (`+0x0`: `1`=monster, `2`=trap, `3`=item, `5`=hidden stairs at index `148`), `pos.x` (`+0x4`), `pos.y` (`+0x6`), `is_visible` (`+0x20`), `info` ptr (`+0xB4`)
* `0x023543E8` (`MESSAGE_LOG_INFO + 0x4`): pointer to `struct alert_box_info` (`alert_box_messages[10][320]` at `+0x0`, `message_starts_group[10]` at `+0xC80`, `alert_box_current_idx` at `+0xC8C`)

## `PMD3` extended live telemetry payload (UDP 49520, 752 bytes — legacy)

Superset of 288-byte `PMD2` (`bytes[0..287]` identical except magic `PMD3`):

* `288..303` (16 B HUD header): `weather` (u8), `blipCount` (u8, `0..32`), `allyCount` (u8), `enemyCount` (u8), `itemCount` (u8), `trapCount` (u8), `logCount` (u8, `0..4`), `logGroupMask` (u8), `logRingIdx` (u16 LE), `windTurns` (u16 LE), `reserved` (4 B).
* `304..367` (64 B): up to 32 live minimap blips (`2 B` each: byte 0 = `(kind << 6) | x` where `0=ally, 1=enemy, 2=item, 3=trap`, byte 1 = `y`).
* `368..751` (384 B): 4 newest dungeon log entries (`4 × 96 B` NUL-terminated CP1252 strings with PMD `[CS:X]`/`[CR]` color tags preserved).

## `PMD4` X-Ray & deduplicated log telemetry payload (UDP 49520, 944 bytes)

Current default payload sent by `pmd_wifi.bin` at 2 Hz + instant push on new dungeon log messages:

* `0..287`: identical to `PMD2` except magic `PMD4` at `0..3`.
* `288..303` (16 B HUD header):
  * `288`: `weather` (`u8`, `0..7`)
  * `289`: `blipCount` (`u8`, `0..64`)
  * `290`: `flagsExt` (`bit 0` = Kecleon Shop on floor, `bit 1` = Monster House on floor, `bits 2..3` = `hiddenStairsType` `1`=Secret Bazaar / `2`=Secret Room, `bit 4` = hidden stairs revealed)
  * `291..292`: `hiddenStairsX`, `hiddenStairsY` (`0xFF` if none)
  * `293`, `300`: `trueStairsX`, `trueStairsY` (`0xFF` if none — lets iPhone X-Ray Specs reveal unvisited stairs while normal mode obeys `flags & 0x04`)
  * `294`: `logCount` (`0..4`, strictly per-floor deduplicated FIFO — never replays previous-floor ring slots on stairs)
  * `295`: `logGroupMask` (bits `0..3`)
  * `296..297`: `logSeq` (`u16 LE` monotonic message sequence counter)
  * `298..299`: `windTurns` (`u16 LE`)
* `304..559` (256 B): up to 64 full-floor blips (`4 B` each):
  * `+0`: `(kind << 6) | (x & 0x3F)` (`0=ally, 1=enemy, 2=item, 3=trap`)
  * `+1`: `(bFlags << 5) | (y & 0x1F)` (`bit 5` = visible on explored tile, `bit 6` = rare/valuable highlight, `bit 7` = Kecleon shop item)
  * `+2..3`: `detailID` (`u16 LE`: `item_id` for items, `species_id` for monsters, `trap_id` for traps)
* `560..943` (384 B): 4 newest per-floor log entries (`4 × 96 B` NUL-terminated CP1252 strings).
