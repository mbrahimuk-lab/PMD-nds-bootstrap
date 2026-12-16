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
    print(f"{variant}: base={base:#010x} VBlank={handler:#010x} counter={counter:#010x} "
          f"bss_end={end:#010x} sp_usr={stack:#010x} top={top:#010x} gap={stack-end}")
    require(address("__text_start") == base and address("__vram_top") == top, "Wrong region")
    require(base <= handler < address("__text_end") <= address("__data_start")
            <= counter < counter + 4 <= address("__data_end") <= address("__bss_start")
            <= end < stack == top - 0x260 and counter % 4 == 0, "Invalid layout")
    require(re.search(r"\bblx?\s+[0-9a-f]+ <myIrqHandlerVBlank>", assembly),
            "Missing linked VBlank call")
    raw = (retail / "nitrofiles_dec" / (name + ".bin")).read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "linked.bin"
        subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, binary], check=True)
        require(binary.read_bytes() == raw, "ELF differs from pre-compression image")
    require(len(raw) <= stack - base and int.from_bytes(raw[:4], "little") == base,
            "Invalid loader destination or image size")
    require(raw[counter-base:counter-base+4] == bytes(4), "Counter not initialized")
    packed = (retail / "nitrofiles" / (name + ".lz77")).read_bytes()
    release = Path("upstream/bin/nds-bootstrap-release.nds").read_bytes()
    require(bool(packed) and packed in release, "Compressed image missing from release")
    print(f"{variant}: linked layout and release inclusion passed")


if __name__ == "__main__":
    check(sys.argv[1])
