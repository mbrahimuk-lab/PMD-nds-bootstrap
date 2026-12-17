OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)

MEMORY
{
    RAM (rwx) : ORIGIN = 0x0DF60000, LENGTH = 0x00020000
}

SECTIONS
{
    . = 0x0DF60000;

    .head : ALIGN(4)
    {
        KEEP(*(.pmd_wifi_head))
    } > RAM

    .text : ALIGN(4)
    {
        *(.text .text.*)
        *(.glue_7 .glue_7t)
    } > RAM

    .rodata : ALIGN(4)
    {
        *(.rodata .rodata.*)
    } > RAM

    .data : ALIGN(4)
    {
        *(.data .data.*)
    } > RAM

    __bin_end = .;
    ASSERT(__bin_end <= 0x0DF70000, "pmd_wifi.bin exceeds 64 KiB binary budget")

    .bss (NOLOAD) : ALIGN(4)
    {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > RAM

    ASSERT(__bss_end <= 0x0DF80000, "pmd_wifi BSS exceeds 128 KiB reserved TWL RAM")

    /DISCARD/ :
    {
        *(.ARM.exidx* .ARM.extab* .comment .note* .eh_frame*)
    }
}
