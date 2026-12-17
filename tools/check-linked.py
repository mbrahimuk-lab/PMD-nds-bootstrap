"""Check linked ARM7 images against the reviewed loader and linker layouts."""
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def check(variant):
    base = {"arm7": 0x037E0400, "arm7_alt": 0x03020400}[variant]
    top = base + 0xF400
    retail = Path("upstream/retail")
    build = retail / "cardenginei" / variant / "build"
    name = "cardenginei_" + variant
    elf = build / (name + ".elf")
    report = Path("telemetry-report")

    def inspect(tool, *args):
        return subprocess.check_output(["arm-none-eabi-" + tool, *args, elf], text=True)

    symbols = inspect("nm", "-a", "-S", "--defined-only")
    assembly = inspect("objdump", "-h", "-d")
    (report / (variant + ".linked.symbols")).write_text(symbols)
    (report / (variant + ".linked.asm")).write_text(assembly)
    for file in build.glob("*.map"):
        (report / file.name).write_bytes(file.read_bytes())

    def address(key, fields=r"(?:[0-9a-f]+\s+)?\w"):
        matches = re.findall(r"^([0-9a-f]+) +" + fields + " " + key + "$", symbols, re.M)
        require(len(matches) == 1, f"Expected one {key} with type/size {fields}")
        return int(matches[0], 16)

    counter = address("pmd_frame_count", r"0*4 [dD]")
    handler = address("myIrqHandlerVBlank", r"[0-9a-f]+ [tT]")
    end = address("__bss_end")
    stack = address("__sp_usr")
    gap = stack - end
    if gap < 0x100:
        print(f"::warning::{variant}: small BSS-to-SP gap ({gap:#x} / {gap} bytes)")
    print(f"::notice::{variant}: base={base:#010x} VBlank={handler:#010x} counter={counter:#010x} "
          f"bss_end={end:#010x} sp_usr={stack:#010x} top={top:#010x} gap={gap}")
    require(address("__text_start") == base and address("__vram_top") == top, "Wrong region")
    require(base <= handler < address("__text_end") <= address("__data_start")
            <= counter < counter + 4 <= address("__data_end") <= address("__bss_start")
            <= end < stack == top - 0x260 and counter % 4 == 0, "Invalid layout")
    raw = (retail / "nitrofiles_dec" / (name + ".bin")).read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "linked.bin"
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
        require(binary.read_bytes() == raw, "ELF differs from pre-compression image")
    require(len(raw) <= stack - base and int.from_bytes(raw[:4], "little") == base,
            "Invalid loader destination or image size")
    require(raw[counter-base:counter-base+4] == bytes(4), "Counter not initialized")
    # card_engine_header.s pushes registers, then calls the Thumb C handler.
    # Decode the specific ARM BL and the GNU ld interworking stub it targets.
    def word(pc):
        require(base <= pc <= base + len(raw) - 4, "Instruction outside image")
        return int.from_bytes(raw[pc-base:pc-base+4], "little")

    call = address("code_handler_start_vblank") + 4
    op = word(call)
    require(op >> 24 == 0xEB, f"Expected ARM BL at {call:#x}, found {op:#x}")
    offset = ((op & 0xFFFFFF) ^ 0x800000) - 0x800000
    stub = call + 8 + offset * 4
    # ldr ip, [pc, #0] / bx ip / Thumb entry address
    words = [word(stub + i) for i in (0, 4, 8)]
    require(words == [0xE59FC000, 0xE12FFF1C, handler | 1],
            f"Unexpected VBlank stub at {stub:#x}: {list(map(hex, words))}")
    packed = (retail / "nitrofiles" / (name + ".lz77")).read_bytes()
    release = Path("upstream/bin/nds-bootstrap-release.nds").read_bytes()
    require(bool(packed) and packed in release, "Compressed image missing from release")
    (report / (variant + ".bin")).write_bytes(raw)
    print(f"{variant}: linked layout and release inclusion passed")


if __name__ == "__main__":
    try:
        check(sys.argv[1])
    except Exception as exc:
        print(f"::error::{sys.argv[1]}: {exc}")
        raise
