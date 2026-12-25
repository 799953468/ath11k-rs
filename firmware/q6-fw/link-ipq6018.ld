/*
 * Qualcomm IPQ6018 (Cypress hw1.0) Hexagon QDSP6v55 Firmware Linker Script
 *
 * Matches real IPQ6018/hw1.0 q6_fw DDR physical window:
 *   0x4ac0_0000 .. 0x4b27_0000 (0x0067_0000 = 6,750,208 bytes)
 * Entry point:
 *   _evb_start = 0x4ac0_0000 (Hexagon EVB exception vector jump table)
 */

ENTRY(_evb_start)

MEMORY
{
    DDR (rwx) : ORIGIN = 0x4ac00000, LENGTH = 0x00670000
}

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R-X: Hexagon EVB table + boot + firmware code */
    rodata PT_LOAD FLAGS(4); /* R--: Read-only constants + QC/OEM version strings */
    data   PT_LOAD FLAGS(6); /* RW-: Initialized writable firmware data */
    bss    PT_LOAD FLAGS(6); /* RW-: Zero-initialized DDR (NOLOAD, p_filesz == 0) */
}

SECTIONS
{
    . = ORIGIN(DDR);

    .text : ALIGN(0x1000)
    {
        __text_start = .;
        KEEP(*(.text.evb))
        KEEP(*(.text.evb.*))
        *(.text.boot)
        *(.text.boot.*)
        *(.text .text.*)
        . = ALIGN(16);
        __text_end = .;
    } > DDR :text

    . = ALIGN(0x1000);

    .rodata : ALIGN(0x1000)
    {
        __rodata_start = .;
        KEEP(*(.rodata.version))
        KEEP(*(.rodata.version.*))
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        . = ALIGN(16);
        __rodata_end = .;
    } > DDR :rodata

    . = ALIGN(0x1000);

    .data : ALIGN(0x1000)
    {
        __data_start = .;
        KEEP(*(.data.boot_marker))
        *(.data .data.*)
        *(.sdata .sdata.*)
        . = ALIGN(16);
        __data_end = .;
    } > DDR :data

    . = ALIGN(0x1000);

    .bss (NOLOAD) : ALIGN(0x1000)
    {
        __bss_start = .;
        KEEP(*(.bss.q6_shm))
        . = ALIGN(64);
        KEEP(*(.bss.q6_heap))
        . = ALIGN(16);
        *(.sbss .sbss.*)
        *(.scommon)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        _stack_bottom = .;
        . = . + 0x20000; /* 128 KiB Q6 stack */
        . = ALIGN(16);
        _stack_top = .;
        __bss_end = .;
    } > DDR :bss

    /DISCARD/ :
    {
        *(.eh_frame)
        *(.eh_frame.*)
        *(.note.gnu.*)
        *(.comment)
    }
}
