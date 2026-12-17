"""Run the linked VBlank prefix, menu formatters, and PMD1/PMD2 builders in Unicorn."""
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_PC


def exercise(folder, variant):
    symbols = {}
    for line in (folder / (variant + ".linked.symbols")).read_text().splitlines():
        fields = line.split()
        if len(fields) >= 3:
            symbols[fields[-1]] = int(fields[0], 16)
    base = symbols["__text_start"]
    counter = symbols["pmd_frame_count"]
    wrapper = symbols["code_handler_start_vblank"]
    emu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    emu.mem_map(base & ~4095, 0x10000)
    emu.mem_write(base, (folder / (variant + ".bin")).read_bytes())
    scratch = 0x02000000
    emu.mem_map(scratch, 0x4000)
    stack = scratch + 0x4000
    ret_addr = scratch + 0x400
    pointers = 0x02354138
    base_eu = 0x021BA674
    emu.mem_map(pointers & ~4095, 4096)
    emu.mem_map(base_eu & ~4095, 0x20000)

    def invoke(function, read_len=21, max_insns=20000):
        emu.reg_write(UC_ARM_REG_SP, stack)
        emu.reg_write(UC_ARM_REG_R0, scratch)
        emu.reg_write(UC_ARM_REG_LR, ret_addr | 1)
        emu.mem_write(scratch, b"!" * read_len)
        emu.emu_start(symbols[function] | 1, ret_addr, count=max_insns)
        if emu.reg_read(UC_ARM_REG_PC) != ret_addr:
            raise RuntimeError(f"{function} failed to return")
        return emu.reg_read(UC_ARM_REG_R0), bytes(emu.mem_read(scratch, read_len))

    def render(function):
        _, buf = invoke(function, read_len=21, max_insns=10000)
        return buf

    writes = []

    def on_write(cpu, access, addr, size, value, data):
        if addr == counter:
            writes.append((size, value))
            cpu.emu_stop()

    emu.hook_add(UC_HOOK_MEM_WRITE, on_write)
    for frame in range(1, 601):
        emu.reg_write(UC_ARM_REG_SP, stack)
        emu.emu_start(wrapper, 0, count=128)
        if (len(writes) != frame or writes[-1] != (4, frame)
                or emu.mem_read(counter, 4) != frame.to_bytes(4, "little")):
            raise RuntimeError(f"{variant}: wrong counter at invocation {frame}")
        if frame in (1, 60, 600):
            expected = f"V{frame:010d} D---F--".encode() + bytes(1) + b"!"
            if render("pmd_label") != expected:
                raise RuntimeError(f"{variant}: wrong menu label at {frame}")

    for working, master, dungeon, floor, valid in [
        (base_eu, base_eu, 1, 3, True), (base_eu, base_eu, 180, 99, True),
        (0, base_eu, 1, 3, False), (base_eu, 0, 1, 3, False),
        (0x02200000, 0x02200000, 1, 3, False),
        (base_eu, base_eu, 105, 1, False), (base_eu, base_eu, 1, 0, False),
        (base_eu, base_eu, 1, 100, False), (base_eu, base_eu, 249, 1, False)
    ]:
        emu.mem_write(pointers, working.to_bytes(4, "little") + master.to_bytes(4, "little"))
        emu.mem_write(base_eu + 0x748, bytes([dungeon, floor]))
        suffix = f"D{dungeon:03d}F{floor:02d}" if valid else "D---F--"
        if render("pmd_label") != f"V0000000600 {suffix}".encode() + bytes(1) + b"!":
            raise RuntimeError(f"Unexpected dungeon label for {suffix}")
        packet = render("pmd_packet")
        expected = b"PMD1" + (600).to_bytes(4, "little") + bytes([dungeon, floor])
        if packet != (expected + b"!" * 11 if valid else b"!" * 21):
            raise RuntimeError(f"Unexpected packet for {suffix}")

    # Exercise PMD2 snapshot builder & pmd_stats_label with synthetic EU C2SP RAM
    emu.mem_write(base_eu & ~4095, bytes(0x20000))
    emu.mem_write(pointers, base_eu.to_bytes(4, "little") * 2)
    emu.mem_write(base_eu + 0x748, bytes([1, 3]))  # Beach Cave B3F

    # Slot 0: Shinx (438), team leader, Lv 45, HP 122 / (112+10), Belly 88/100
    m0 = base_eu + 0x7F4
    emu.mem_write(m0 + 0x002, struct.pack("<H", 438))
    emu.mem_write(m0 + 0x006, bytes([0, 1]))       # is_not_team_member=0, is_team_leader=1
    emu.mem_write(m0 + 0x00A, bytes([45]))
    emu.mem_write(m0 + 0x010, struct.pack("<hh", 122, 112))
    emu.mem_write(m0 + 0x016, struct.pack("<h", 10))
    emu.mem_write(m0 + 0x146, struct.pack("<h", 88))
    emu.mem_write(m0 + 0x14A, struct.pack("<h", 100))

    # Slot 1: Female Skitty (928), partner, Lv 43, HP 129/129, Belly 100/100
    m1 = base_eu + 0x7F4 + 0x240
    emu.mem_write(m1 + 0x002, struct.pack("<H", 928))
    emu.mem_write(m1 + 0x006, bytes([0, 0]))
    emu.mem_write(m1 + 0x00A, bytes([43]))
    emu.mem_write(m1 + 0x010, struct.pack("<hh", 129, 129))
    emu.mem_write(m1 + 0x146, struct.pack("<h", 100))
    emu.mem_write(m1 + 0x14A, struct.pack("<h", 100))

    # Slot 2: Wild enemy (is_not_team_member=1) — must be skipped
    m2 = base_eu + 0x7F4 + 2 * 0x240
    emu.mem_write(m2 + 0x002, struct.pack("<H", 90))
    emu.mem_write(m2 + 0x006, bytes([1, 0]))
    emu.mem_write(m2 + 0x00A, bytes([5]))
    emu.mem_write(m2 + 0x010, struct.pack("<hh", 30, 30))

    # Leader entity position (14, 10)
    e0 = base_eu + 0x12DCC
    emu.mem_write(e0 + 0x000, struct.pack("<Ihh", 1, 14, 10))

    # Tiles: 3 explored floor tiles + 1 revealed wall (must be ignored)
    for tx, ty, terrain, vis in [
        (14, 10, 1, 3),
        (15, 10, 1, 2),
        (42, 20, 1, 1),
        (1, 1, 0, 3),
    ]:
        taddr = base_eu + 0x40E0 + (ty * 56 + tx) * 20
        emu.mem_write(taddr, struct.pack("<HH", terrain, vis))

    # Stairs position (42, 20) — tile is revealed, so stairsVisible bit must be set
    emu.mem_write(base_eu + 0xCCE4, struct.pack("<hh", 42, 20))

    _, stats = invoke("pmd_stats_label", read_len=15, max_insns=250000)
    if stats != b"P2 H122 T0003\x00!":
        raise RuntimeError(f"{variant}: unexpected pmd_stats_label {stats!r}")

    ok, pkt2 = invoke("pmd_packet_v2", read_len=288, max_insns=250000)
    if ok != 1 or pkt2[:4] != b"PMD2":
        raise RuntimeError(f"{variant}: pmd_packet_v2 failed (ok={ok})")
    if struct.unpack_from("<I", pkt2, 4)[0] != 600:
        raise RuntimeError(f"{variant}: wrong PMD2 frame")
    if tuple(pkt2[8:16]) != (1, 3, 0x07, 2, 14, 10, 42, 20):
        raise RuntimeError(f"{variant}: wrong PMD2 header {tuple(pkt2[8:16])}")
    if struct.unpack_from("<HBBHHHH", pkt2, 16) != (438, 45, 1, 122, 122, 88, 100):
        raise RuntimeError(f"{variant}: wrong PMD2 slot 0")
    if struct.unpack_from("<HBBHHHH", pkt2, 28) != (928, 43, 0, 129, 129, 100, 100):
        raise RuntimeError(f"{variant}: wrong PMD2 slot 1")
    for tx, ty, expected_bit in [(14, 10, 1), (15, 10, 1), (42, 20, 1), (1, 1, 0), (0, 0, 0)]:
        bit = ty * 56 + tx
        actual = (pkt2[64 + (bit >> 3)] >> (bit & 7)) & 1
        if actual != expected_bit:
            raise RuntimeError(f"{variant}: wrong minimap bit at ({tx},{ty}): {actual}")

    # Invalid pointer rejection for PMD2 & stats label
    emu.mem_write(pointers, bytes(8))
    _, bad_stats = invoke("pmd_stats_label", read_len=15, max_insns=20000)
    if bad_stats != b"P- H--- T----\x00!":
        raise RuntimeError(f"{variant}: bad stats on null ptr {bad_stats!r}")
    ok_bad, _ = invoke("pmd_packet_v2", read_len=288, max_insns=20000)
    if ok_bad != 0:
        raise RuntimeError(f"{variant}: pmd_packet_v2 accepted null ptr")

    print(f"::notice::{variant} passed 9 synthetic EU PMD1 cases + full 288-byte PMD2 party/minimap check")
    print(f"::notice::{variant} passed 600 simulated VBlank entries and labels at 1, 60 and 600 (synthetic Unicorn check only; no DS hardware/Wi-Fi)")


for name in ("arm7", "arm7_alt"):
    try:
        exercise(Path(sys.argv[1]), name)
    except Exception as error:
        print(f"::error::{name}: {error}")
        raise
