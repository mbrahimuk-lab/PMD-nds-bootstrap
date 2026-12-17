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

* `nds-bootstrap-release.nds` (retail menu patch): samples `V`, `D`, and `F` on menu entry only; no Wi-Fi transmission.
* `wifi-test.nds` (standalone homebrew): tests DS WFC association and UDP `49520` `PMD1` packets with simulated floor values.
* Direct 3DS-to-iPhone live sync without a PC remains deferred pending baseline hardware verification and ARM7/ARM9 IPC/memory/scheduling design.
