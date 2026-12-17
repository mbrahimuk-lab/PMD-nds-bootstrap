"""Run the linked VBlank prefix and menu formatter, without emulating DS hardware."""
from pathlib import Path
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
    emu.mem_map(scratch, 0x2000)
    stack = scratch + 8192
    pointers = 0x02354138
    base_eu = 0x021BA674
    emu.mem_map(pointers & ~4095, 4096)
    emu.mem_map((base_eu + 0x748) & ~4095, 4096)
    def render(function):
        emu.reg_write(UC_ARM_REG_SP, stack)
        emu.reg_write(UC_ARM_REG_R0, scratch)
        emu.reg_write(UC_ARM_REG_LR, scratch + 256 | 1)
        emu.mem_write(scratch, b"!" * 21)
        emu.emu_start(symbols[function] | 1, scratch + 256, count=10000)
        if emu.reg_read(UC_ARM_REG_PC) != scratch + 256:
            raise RuntimeError(f"{function} failed to return")
        return bytes(emu.mem_read(scratch, 21))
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
    print(f"::notice::{variant} passed 9 synthetic EU dungeon, label and PMD1 cases")
    print(f"::notice::{variant} passed 600 simulated VBlank entries and labels at 1, 60 and 600 (synthetic Unicorn check only; no DS hardware/Wi-Fi)")


for name in ("arm7", "arm7_alt"):
    try:
        exercise(Path(sys.argv[1]), name)
    except Exception as error:
        print(f"::error::{name}: {error}")
        raise
