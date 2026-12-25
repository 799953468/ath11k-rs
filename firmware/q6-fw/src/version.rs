//! Embedded Qualcomm-compatible firmware version metadata in `.rodata.version`
//! and initialized target boot marker in `.data.boot_marker`.
//!
//! `ath11k-fw inspect` scans `.rodata` for `QC_IMAGE_VERSION_STRING=`,
//! `OEM_IMAGE_VERSION_STRING=`, and `IMAGE_VARIANT_STRING=`.

#[cfg(all(feature = "ipq8074", feature = "ipq6018"))]
compile_error!("Enable only one target feature: either `ipq8074` or `ipq6018`, not both.");

#[cfg(not(any(feature = "ipq8074", feature = "ipq6018")))]
compile_error!("Enable one target feature: `ipq8074` or `ipq6018`.");

#[cfg(feature = "ipq8074")]
pub const TARGET_ID: u32 = 0x8074;

#[cfg(feature = "ipq8074")]
pub const TARGET_HW_REV: u32 = 2;

#[cfg(feature = "ipq8074")]
pub const TARGET_DDR_BASE: u32 = 0x4b10_0000;

#[cfg(feature = "ipq8074")]
pub const SHORT_FW_VERSION: &str = "WLAN.HK.RUST.Q6.IPQ8074-0.1.0";

#[cfg(feature = "ipq8074")]
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static QC_IMAGE_VERSION_STRING: [u8; 54] =
    *b"QC_IMAGE_VERSION_STRING=WLAN.HK.RUST.Q6.IPQ8074-0.1.0\0";

#[cfg(feature = "ipq8074")]
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static IMAGE_VARIANT_STRING: [u8; 41] = *b"IMAGE_VARIANT_STRING=8074.wlanfw.rust_v2\0";

#[cfg(feature = "ipq6018")]
pub const TARGET_ID: u32 = 0x6018;

#[cfg(feature = "ipq6018")]
pub const TARGET_HW_REV: u32 = 1;

#[cfg(feature = "ipq6018")]
pub const TARGET_DDR_BASE: u32 = 0x4ac0_0000;

#[cfg(feature = "ipq6018")]
pub const SHORT_FW_VERSION: &str = "WLAN.HK.RUST.Q6.IPQ6018-0.1.0";

#[cfg(feature = "ipq6018")]
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static QC_IMAGE_VERSION_STRING: [u8; 54] =
    *b"QC_IMAGE_VERSION_STRING=WLAN.HK.RUST.Q6.IPQ6018-0.1.0\0";

#[cfg(feature = "ipq6018")]
#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static IMAGE_VARIANT_STRING: [u8; 41] = *b"IMAGE_VARIANT_STRING=6018.wlanfw.rust_v1\0";

#[used]
#[no_mangle]
#[link_section = ".rodata.version"]
pub static OEM_IMAGE_VERSION_STRING: [u8; 40] = *b"OEM_IMAGE_VERSION_STRING=ATH11K-RUST-Q6\0";

/// Non-zero initialized writable marker placed in `.data.boot_marker` so the ELF
/// `data` `PT_LOAD FLAGS(6)` segment always has non-zero `p_filesz` and carries
/// mutable target boot state separate from zero-filesz `.bss`.
#[used]
#[no_mangle]
#[link_section = ".data.boot_marker"]
pub static mut Q6_BOOT_DATA_MARKER: [u32; 4] = [
    0x5136_5253, // "Q6RS"
    TARGET_ID,
    TARGET_DDR_BASE,
    TARGET_HW_REV,
];
