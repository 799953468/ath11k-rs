/*
 * Linker script for Qualcomm IPQ8074 (hw2.0) ath11k PHY PCSS Cortex-M3 Firmware
 * Target: ARM Cortex-M3 (thumbv7m-none-eabi)
 * Internal PDMEM SRAM: 320 KiB at 0x0000_0000 .. 0x0005_0000
 *
 * Exact Qualcomm m3_fw.elf compatible memory map:
 *   0x0000_0000 .. 0x0000_0400 : Full 256-entry Vector Table (16 sys + 240 NVIC)
 *   0x0000_0400 .. 0x0000_0480 : .text.reset trampoline (<= 128 B, entry 0x0401)
 *   0x0000_0480 .. 0x0000_0A00 : .pcss_pdmem_hdr (NOLOAD, Qualcomm Shared VRs)
 *   0x0000_0A00 ..             : .text, .rodata (QC_IMAGE_VERSION_STRING), .data, .bss
 *   0x0003_F3F0 .. 0x0003_F400 : .pcss_rf_clk_flag (NOLOAD, rfClkSwitch ready word)
 *   0x0004_1000 ..             : .m3_mailbox (NOLOAD, Rust M3RS telemetry/IPC)
 *   0x0004_EEE0 .. 0x0004_F6E0 : .pcss_ipc_arena (NOLOAD, 2 KiB 12-ring IPC dir)
 *   0x0004_F6E0 .. 0x0004_F6F4 : .pcss_fw_footer (PROGBITS, Branch/Build + Caps)
 *   0x0004_FFF0                : Initial Main Stack Pointer (_stack_top)
 */

MEMORY
{
    SRAM (rwx) : ORIGIN = 0x00000000, LENGTH = 0x00050000
}

_stack_top            = 0x0004FFF0;
_rf_clk_flag_addr     = 0x0003F3F0;
_mailbox_addr         = 0x00041000;
_pcss_ipc_arena_addr  = 0x0004EEE0;
_pcss_fw_footer_addr  = 0x0004F6E0;

ENTRY(Reset_Handler)

SECTIONS
{
    .vector_table 0x00000000 : ALIGN(4)
    {
        __vector_table_start = .;
        KEEP(*(.vector_table))
        KEEP(*(.vector_table.*))
        __vector_table_end = .;
    } > SRAM

    .text.reset 0x00000400 : ALIGN(4)
    {
        __reset_start = .;
        KEEP(*(.text.reset))
        KEEP(*(.text.reset.*))
        __reset_end = .;
    } > SRAM

    .pcss_pdmem_hdr 0x00000480 (NOLOAD) : ALIGN(4)
    {
        __pcss_pdmem_hdr_start = .;
        KEEP(*(.pcss_pdmem_hdr))
        KEEP(*(.pcss_pdmem_hdr.*))
        __pcss_pdmem_hdr_end = .;
    } > SRAM

    .text 0x00000A00 : ALIGN(4)
    {
        __stext = .;
        *(.text .text.*)
        . = ALIGN(4);
        __etext = .;
    } > SRAM

    .rodata : ALIGN(4)
    {
        __srodata = .;
        KEEP(*(.rodata.version))
        KEEP(*(.rodata.version.*))
        *(.rodata .rodata.*)
        . = ALIGN(4);
        __erodata = .;
    } > SRAM

    ASSERT(. <= 0x0000B220, "IPQ8074 .text + .rodata exceeds pinned .data base 0xB220")

    .data 0x0000B220 : ALIGN(8)
    {
        __sdata = .;
        *(.data .data.*)
        . = ALIGN(4);
        __edata = .;
    } > SRAM
    __sidata = LOADADDR(.data);

    .bss (NOLOAD) : ALIGN(4)
    {
        __sbss = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
        __ebss = .;
    } > SRAM

    .pcss_rf_clk_flag _rf_clk_flag_addr (NOLOAD) : ALIGN(4)
    {
        __rf_clk_flag_start = .;
        KEEP(*(.pcss_rf_clk_flag))
        KEEP(*(.pcss_rf_clk_flag.*))
        __rf_clk_flag_end = .;
    } > SRAM

    .m3_mailbox _mailbox_addr (NOLOAD) : ALIGN(16)
    {
        __m3_mailbox_start = .;
        KEEP(*(.m3_mailbox))
        KEEP(*(.m3_mailbox.*))
        . = ALIGN(16);
        __m3_mailbox_end = .;
    } > SRAM

    .pcss_ipc_arena _pcss_ipc_arena_addr (NOLOAD) : ALIGN(16)
    {
        __pcss_ipc_arena_start = .;
        KEEP(*(.pcss_ipc_arena))
        KEEP(*(.pcss_ipc_arena.*))
        __pcss_ipc_arena_end = .;
    } > SRAM

    .pcss_fw_footer _pcss_fw_footer_addr : ALIGN(4)
    {
        __pcss_fw_footer_start = .;
        KEEP(*(.pcss_fw_footer))
        KEEP(*(.pcss_fw_footer.*))
        __pcss_fw_footer_end = .;
    } > SRAM

    /DISCARD/ :
    {
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.eh_frame*)
    }
}

ASSERT(ADDR(.vector_table) == 0x00000000, "IPQ8074 vector table must start at 0x00000000")
ASSERT((__vector_table_end - __vector_table_start) == 1024, "Vector table must be 256 entries (1024 bytes)")
ASSERT(ADDR(.text.reset) == 0x00000400, "Reset_Handler must start at exact 0x00000400")
ASSERT((__reset_end - __reset_start) <= 0x80, ".text.reset trampoline must fit in 0x0400..0x0480 (<= 128 bytes)")
ASSERT(ADDR(.pcss_pdmem_hdr) == 0x00000480, ".pcss_pdmem_hdr must start at exact 0x00000480")
ASSERT((__pcss_pdmem_hdr_end - __pcss_pdmem_hdr_start) == 0x580, ".pcss_pdmem_hdr must span exact 0x0480..0x0A00 (0x580 bytes)")
ASSERT(ADDR(.text) == 0x00000A00, ".text must start at 0x00000A00 above PDMEM header")
ASSERT(__ebss <= ADDR(.pcss_rf_clk_flag), "IPQ8074 .bss overlaps .pcss_rf_clk_flag at 0x3F3F0")
ASSERT(__rf_clk_flag_end <= ADDR(.m3_mailbox), "IPQ8074 .pcss_rf_clk_flag overlaps .m3_mailbox")
ASSERT(__m3_mailbox_end <= ADDR(.pcss_ipc_arena), "IPQ8074 .m3_mailbox overlaps .pcss_ipc_arena at 0x4EEE0")
ASSERT(ADDR(.pcss_ipc_arena) == 0x0004EEE0, "IPQ8074 .pcss_ipc_arena must start at 0x0004EEE0")
ASSERT((__pcss_ipc_arena_end - __pcss_ipc_arena_start) <= 0x800, "IPQ8074 .pcss_ipc_arena exceeds 0x800 bytes")
ASSERT(ADDR(.pcss_fw_footer) == 0x0004F6E0, "IPQ8074 .pcss_fw_footer must start at 0x0004F6E0")
ASSERT(__pcss_fw_footer_end <= (_stack_top - 0x800), "IPQ8074 insufficient stack space above .pcss_fw_footer")
