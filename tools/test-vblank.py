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
            emu.reg_write(UC_ARM_REG_SP, stack)
            emu.reg_write(UC_ARM_REG_R0, scratch)
            emu.reg_write(UC_ARM_REG_LR, scratch + 256 | 1)
            emu.mem_write(scratch, b"!" * 20)
            emu.emu_start(symbols["pmd_label"] | 1, scratch + 256, count=10000)
            expected = f"PMD {frame:010d}".encode() + bytes(1) + b"!!!!!"
            if emu.reg_read(UC_ARM_REG_PC) != scratch + 256 or emu.mem_read(scratch, 20) != expected:
                raise RuntimeError(f"{variant}: wrong menu label at {frame}")
    print(f"::notice::{variant} passed 600 simulated VBlank entries and labels at 1, 60 and 600")


for name in ("arm7", "arm7_alt"):
    try:
        exercise(Path(sys.argv[1]), name)
    except Exception as error:
        print(f"::error::{name}: {error}")
        raise
