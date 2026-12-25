//! Firmware boot and image loading state machine for IPQ8074 / IPQ6018 AHB targets.
//!
//! Models the Qualcomm PIL / remoteproc boot lifecycle:
//! `Cold` -> `MdtLoaded` -> `M3Booted` -> `Q6Booted` -> `QmiReady` -> `MissionMode` | `FtmMode`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{FwError, Result};

/// ELF `e_machine` constant for Intel 386 (used by real IPQ8074/IPQ6018 `m3_fw.mdt` ELF wrappers).
pub const ELF_MACHINE_386: u16 = 3;

/// ELF `e_machine` constant for ARM (used by ARM M3 firmware images).
pub const ELF_MACHINE_ARM: u16 = 40;

/// ELF `e_machine` constant for Qualcomm Hexagon DSP (used by `q6_fw.mdt` and `iu_fw.mdt`).
pub const ELF_MACHINE_HEXAGON: u16 = 164;

/// Firmware boot lifecycle stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootStage {
    /// SoC radio subsystem is powered off / held in reset.
    Cold,
    /// Split ELF / MBN metadata and segments (`q6_fw.mdt`, `m3_fw.mdt`) have been verified and loaded.
    MdtLoaded,
    /// M3 auxiliary controller core has booted.
    M3Booted,
    /// Hexagon Q6 WLAN processor has booted.
    Q6Booted,
    /// QMI WLANFW v01 service is active and listening for host requests.
    QmiReady,
    /// Firmware has entered normal 802.11ax Mission Mode.
    MissionMode,
    /// Firmware has entered Factory Test Mode (FTM).
    FtmMode,
}

impl BootStage {
    /// Short human-readable stage name.
    pub fn as_str(&self) -> &'static str {
        match self {
            BootStage::Cold => "Cold",
            BootStage::MdtLoaded => "MdtLoaded",
            BootStage::M3Booted => "M3Booted",
            BootStage::Q6Booted => "Q6Booted",
            BootStage::QmiReady => "QmiReady",
            BootStage::MissionMode => "MissionMode",
            BootStage::FtmMode => "FtmMode",
        }
    }
}

/// Plain metadata descriptor for a loaded Qualcomm ELF/MBN firmware image.
///
/// Kept free of external crate types so callers (such as `ath11k-cli`) can populate it directly
/// from real unpacked `q6_fw.mdt`, `m3_fw.mdt`, and `iu_fw.mdt` binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirmwareImageMeta {
    /// Image filename or identifier (e.g. `"q6_fw.mdt"`, `"m3_fw.mdt"`).
    pub name: String,
    /// ELF machine architecture (`40` for ARM M3, `164` for Hexagon Q6).
    pub elf_machine: u16,
    /// ELF entry point virtual/physical address.
    pub entry_point: u64,
    /// Number of ELF program header segments.
    pub segment_count: u16,
    /// Total image byte size across all loadable segments.
    pub total_size: u64,
    /// Whether the Qualcomm MBN hash segment successfully verified all loadable `.bXX` segments.
    pub hash_verified: bool,
    /// Optional extracted firmware build version string (e.g. `WLAN.HK.2.9.0.1-...`).
    pub build_version: Option<String>,
}

/// Loaded Board Data File (BDF) blob ready for QMI chunked download or inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardDataBlob {
    /// Board name identifier (e.g. `"bus=ahb,qmi-chip-id=0,qmi-board-id=0x292"`).
    pub board_name: String,
    /// QMI chip ID associated with this BDF.
    pub qmi_chip_id: u32,
    /// QMI board ID associated with this BDF.
    pub qmi_board_id: u32,
    /// Raw BDF payload bytes.
    pub data: Vec<u8>,
    /// IEEE CRC-32 checksum over `data`.
    pub crc32: u32,
}

impl BoardDataBlob {
    /// Construct a `BoardDataBlob` and compute its CRC-32 checksum.
    pub fn new(board_name: String, qmi_chip_id: u32, qmi_board_id: u32, data: Vec<u8>) -> Self {
        let crc = crc32(&data);
        Self {
            board_name,
            qmi_chip_id,
            qmi_board_id,
            data,
            crc32: crc,
        }
    }
}

/// Loaded regulatory database (`regdb.bin`) blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegdbBlob {
    /// Regulatory blob name or tag.
    pub name: String,
    /// Raw regdb payload bytes.
    pub data: Vec<u8>,
    /// IEEE CRC-32 checksum over `data`.
    pub crc32: u32,
}

impl RegdbBlob {
    /// Construct a `RegdbBlob` and compute its CRC-32 checksum.
    pub fn new(name: String, data: Vec<u8>) -> Self {
        let crc = crc32(&data);
        Self {
            name,
            data,
            crc32: crc,
        }
    }
}

/// Recorded boot stage transition entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootTransition {
    pub from: BootStage,
    pub to: BootStage,
    pub note: String,
}

/// Firmware boot and image validation state machine.
#[derive(Debug, Clone)]
pub struct BootStateMachine {
    stage: BootStage,
    strict_hash_check: bool,
    q6_meta: Option<FirmwareImageMeta>,
    m3_meta: Option<FirmwareImageMeta>,
    iu_meta: Option<FirmwareImageMeta>,
    bdf_blob: Option<BoardDataBlob>,
    regdb_blob: Option<RegdbBlob>,
    history: Vec<BootTransition>,
}

impl BootStateMachine {
    /// Create a new boot state machine starting in `BootStage::Cold`.
    pub fn new(strict_hash_check: bool) -> Self {
        Self {
            stage: BootStage::Cold,
            strict_hash_check,
            q6_meta: None,
            m3_meta: None,
            iu_meta: None,
            bdf_blob: None,
            regdb_blob: None,
            history: Vec::new(),
        }
    }

    /// Current firmware boot stage.
    pub fn stage(&self) -> BootStage {
        self.stage
    }

    /// Loaded Q6 firmware metadata, if any.
    pub fn q6_meta(&self) -> Option<&FirmwareImageMeta> {
        self.q6_meta.as_ref()
    }

    /// Loaded M3 firmware metadata, if any.
    pub fn m3_meta(&self) -> Option<&FirmwareImageMeta> {
        self.m3_meta.as_ref()
    }

    /// Loaded IU firmware metadata, if any.
    pub fn iu_meta(&self) -> Option<&FirmwareImageMeta> {
        self.iu_meta.as_ref()
    }

    /// Loaded BDF blob, if any.
    pub fn bdf_blob(&self) -> Option<&BoardDataBlob> {
        self.bdf_blob.as_ref()
    }

    /// Loaded regdb blob, if any.
    pub fn regdb_blob(&self) -> Option<&RegdbBlob> {
        self.regdb_blob.as_ref()
    }

    /// Recorded stage transition history.
    pub fn history(&self) -> &[BootTransition] {
        &self.history
    }

    /// Best-available firmware build version string from Q6 metadata.
    pub fn build_version(&self) -> Option<&str> {
        if let Some(meta) = &self.q6_meta {
            if let Some(ver) = &meta.build_version {
                return Some(ver.as_str());
            }
        }
        None
    }

    /// Load and validate `q6_fw.mdt`, `m3_fw.mdt`, and optional `iu_fw.mdt` metadata.
    ///
    /// Transitions `Cold` -> `MdtLoaded`.
    pub fn load_mdt(
        &mut self,
        q6_meta: FirmwareImageMeta,
        m3_meta: FirmwareImageMeta,
        iu_meta: Option<FirmwareImageMeta>,
    ) -> Result<()> {
        if self.stage != BootStage::Cold {
            return Err(FwError::InvalidState {
                current: self.stage.as_str(),
                expected: BootStage::Cold.as_str(),
            });
        }

        self.validate_image(&q6_meta, &[ELF_MACHINE_HEXAGON], "Q6")?;
        self.validate_image(&m3_meta, &[ELF_MACHINE_ARM, ELF_MACHINE_386], "M3")?;
        if let Some(ref iu) = iu_meta {
            self.validate_image(iu, &[ELF_MACHINE_HEXAGON], "IU")?;
        }

        self.q6_meta = Some(q6_meta);
        self.m3_meta = Some(m3_meta);
        self.iu_meta = iu_meta;
        self.transition_to(
            BootStage::MdtLoaded,
            "Loaded and validated MDT/MBN firmware images",
        );
        Ok(())
    }

    /// Attach or update the active BDF blob (typically once QMI BDF download completes).
    pub fn set_bdf_blob(&mut self, bdf: BoardDataBlob) {
        self.bdf_blob = Some(bdf);
    }

    /// Attach or update the active regulatory database blob.
    pub fn set_regdb_blob(&mut self, regdb: RegdbBlob) {
        self.regdb_blob = Some(regdb);
    }

    /// Boot the auxiliary M3 controller. Transitions `MdtLoaded` -> `M3Booted`.
    pub fn boot_m3(&mut self) -> Result<()> {
        if self.stage != BootStage::MdtLoaded {
            return Err(FwError::InvalidState {
                current: self.stage.as_str(),
                expected: BootStage::MdtLoaded.as_str(),
            });
        }
        self.transition_to(
            BootStage::M3Booted,
            "M3 core released from reset and running",
        );
        Ok(())
    }

    /// Boot the Hexagon Q6 WLAN processor. Transitions `M3Booted` -> `Q6Booted`.
    pub fn boot_q6(&mut self) -> Result<()> {
        if self.stage != BootStage::M3Booted {
            return Err(FwError::InvalidState {
                current: self.stage.as_str(),
                expected: BootStage::M3Booted.as_str(),
            });
        }
        self.transition_to(BootStage::Q6Booted, "Hexagon Q6 WLAN DSP booted");
        Ok(())
    }

    /// Bring up the QMI WLANFW v01 server. Transitions `Q6Booted` -> `QmiReady`.
    pub fn mark_qmi_ready(&mut self) -> Result<()> {
        if self.stage != BootStage::Q6Booted {
            return Err(FwError::InvalidState {
                current: self.stage.as_str(),
                expected: BootStage::Q6Booted.as_str(),
            });
        }
        self.transition_to(BootStage::QmiReady, "QMI WLANFW v01 service ready");
        Ok(())
    }

    /// Enter normal 802.11ax Mission Mode. Transitions `QmiReady` -> `MissionMode`.
    pub fn enter_mission_mode(&mut self) -> Result<()> {
        if self.stage != BootStage::QmiReady {
            return Err(FwError::InvalidState {
                current: self.stage.as_str(),
                expected: BootStage::QmiReady.as_str(),
            });
        }
        self.transition_to(BootStage::MissionMode, "Entered WLAN Mission Mode");
        Ok(())
    }

    /// Enter Factory Test Mode (FTM). Transitions `QmiReady` -> `FtmMode`.
    pub fn enter_ftm_mode(&mut self) -> Result<()> {
        if self.stage != BootStage::QmiReady {
            return Err(FwError::InvalidState {
                current: self.stage.as_str(),
                expected: BootStage::QmiReady.as_str(),
            });
        }
        self.transition_to(BootStage::FtmMode, "Entered WLAN Factory Test Mode");
        Ok(())
    }

    /// Return from `MissionMode` or `FtmMode` back to `QmiReady` (e.g. `WLAN_MODE_OFF`).
    pub fn exit_wlan_mode(&mut self) -> Result<()> {
        if self.stage != BootStage::MissionMode && self.stage != BootStage::FtmMode {
            return Err(FwError::InvalidState {
                current: self.stage.as_str(),
                expected: "MissionMode or FtmMode",
            });
        }
        self.transition_to(
            BootStage::QmiReady,
            "WLAN mode stopped; returned to QmiReady",
        );
        Ok(())
    }

    /// Reset the boot state machine back to `Cold` (subsystem restart / SSR).
    pub fn reset(&mut self) {
        let prev = self.stage;
        self.stage = BootStage::Cold;
        self.q6_meta = None;
        self.m3_meta = None;
        self.iu_meta = None;
        self.bdf_blob = None;
        self.regdb_blob = None;
        self.history.push(BootTransition {
            from: prev,
            to: BootStage::Cold,
            note: String::from("Subsystem reset to Cold"),
        });
    }

    fn validate_image(
        &self,
        meta: &FirmwareImageMeta,
        allowed_machines: &[u16],
        _role: &'static str,
    ) -> Result<()> {
        if meta.name.is_empty() {
            return Err(FwError::InvalidBootImage("firmware image name is empty"));
        }
        if meta.segment_count == 0 {
            return Err(FwError::InvalidBootImage(
                "firmware image has zero ELF program segments",
            ));
        }
        if meta.total_size == 0 {
            return Err(FwError::InvalidBootImage(
                "firmware image has zero total size",
            ));
        }
        if !allowed_machines.contains(&meta.elf_machine) {
            return Err(FwError::InvalidBootImage(
                "firmware ELF machine type does not match target core",
            ));
        }
        if self.strict_hash_check && !meta.hash_verified {
            return Err(FwError::HashVerificationFailed);
        }
        Ok(())
    }

    fn transition_to(&mut self, next: BootStage, note: &str) {
        let prev = self.stage;
        self.stage = next;
        self.history.push(BootTransition {
            from: prev,
            to: next,
            note: String::from(note),
        });
    }
}

/// Pure-Rust IEEE 802.3 CRC-32 checksum used to verify BDF and regdb transfers.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
