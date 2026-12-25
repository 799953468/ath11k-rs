//! Target hardware constants and embedded Qualcomm-compatible version strings.
//!
//! The version strings are placed in `.rodata.version` and marked `#[used]` so
//! LTO and `--gc-sections` preserve them for inspection by `ath11k-fw inspect`.

/// Firmware semantic version encoded as `0xMMmm_pppp` (`0.2.0`).
pub const FW_VERSION_U32: u32 = 0x0002_0000;

#[cfg(feature = "ipq8074")]
pub const TARGET_ID: u32 = 0x8074;

#[cfg(feature = "ipq6018")]
pub const TARGET_ID: u32 = 0x6018;

/// Total M3 internal PDMEM SRAM size in bytes.
#[cfg(feature = "ipq8074")]
pub const SRAM_SIZE_BYTES: u32 = 0x0005_0000;

/// Total M3 internal PDMEM SRAM size in bytes.
#[cfg(feature = "ipq6018")]
pub const SRAM_SIZE_BYTES: u32 = 0x0004_8000;

/// Initial Main Stack Pointer (vector table entry 0), matching real Qualcomm `m3_fw.b02`.
#[cfg(feature = "ipq8074")]
pub const INITIAL_SP: u32 = 0x0004_FFF0;

/// Initial Main Stack Pointer (vector table entry 0), matching real Qualcomm `m3_fw.b02`.
#[cfg(feature = "ipq6018")]
pub const INITIAL_SP: u32 = 0x0004_7FF0;

/// Fixed SRAM address of the RF clock-switch completion flag (`rfClkSwitch.c`).
#[cfg(feature = "ipq8074")]
pub const PCSS_RF_CLK_FLAG_ADDR: u32 = 0x0003_F3F0;

/// Fixed SRAM address of the RF clock-switch completion flag (`rfClkSwitch.c`).
#[cfg(feature = "ipq6018")]
pub const PCSS_RF_CLK_FLAG_ADDR: u32 = 0x0003_73F0;

/// Fixed SRAM address of the `.m3_mailbox` shared telemetry and IPC control block.
///
/// Placed at `0x0004_1000` on IPQ8074 (`0x0003_8000` on IPQ6018) so `0x3F3F0`
/// and `0x4EEE0..0x4F6FF` remain 100% conflict-free.
#[cfg(feature = "ipq8074")]
pub const MAILBOX_BASE_ADDR: u32 = 0x0004_1000;

/// Fixed SRAM address of the `.m3_mailbox` shared telemetry and IPC control block.
#[cfg(feature = "ipq6018")]
pub const MAILBOX_BASE_ADDR: u32 = 0x0003_8000;

/// Fixed SRAM address of the Qualcomm 2 KiB Shared IPC Ring Arena (`0x0484`).
#[cfg(feature = "ipq8074")]
pub const PCSS_IPC_ARENA_ADDR: u32 = 0x0004_EEE0;

/// Fixed SRAM address of the Qualcomm 2 KiB Shared IPC Ring Arena (`0x0484`).
#[cfg(feature = "ipq6018")]
pub const PCSS_IPC_ARENA_ADDR: u32 = 0x0004_6EE0;

/// Fixed SRAM address of the Qualcomm Build Info & Capabilities Footer.
#[cfg(feature = "ipq8074")]
#[allow(dead_code)]
pub const PCSS_FW_FOOTER_ADDR: u32 = 0x0004_F6E0;

/// Fixed SRAM address of the Qualcomm Build Info & Capabilities Footer.
#[cfg(feature = "ipq6018")]
#[allow(dead_code)]
pub const PCSS_FW_FOOTER_ADDR: u32 = 0x0004_76E0;

/// Qualcomm-format image version tag embedded in `.rodata`.
#[cfg(feature = "ipq8074")]
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static QC_IMAGE_VERSION_STRING: [u8; 56] =
    *b"QC_IMAGE_VERSION_STRING=WLAN.HK.RUST.M3.IPQ8074-0.2.0\0\0\0";

/// Qualcomm-format image version tag embedded in `.rodata`.
#[cfg(feature = "ipq6018")]
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static QC_IMAGE_VERSION_STRING: [u8; 56] =
    *b"QC_IMAGE_VERSION_STRING=WLAN.HK.RUST.M3.IPQ6018-0.2.0\0\0\0";

/// OEM image version tag embedded in `.rodata`.
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static OEM_IMAGE_VERSION_STRING: [u8; 40] =
    *b"OEM_IMAGE_VERSION_STRING=ATH11K-RUST-M3\0";

/// Image variant string embedded in `.rodata`.
#[cfg(feature = "ipq8074")]
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static IMAGE_VARIANT_STRING: [u8; 44] =
    *b"IMAGE_VARIANT_STRING=8074.wlanfw.rust_m3\0\0\0\0";

/// Image variant string embedded in `.rodata`.
#[cfg(feature = "ipq6018")]
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static IMAGE_VARIANT_STRING: [u8; 44] =
    *b"IMAGE_VARIANT_STRING=6018.wlanfw.rust_m3\0\0\0\0";
