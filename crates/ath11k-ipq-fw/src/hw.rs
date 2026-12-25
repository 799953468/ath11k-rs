//! Hardware profiles for Qualcomm IPQ8074 (hw2.0) and IPQ6018 (hw1.0) AHB Wi-Fi 6 SoCs.
//!
//! Constants, radio topologies, Copy Engine pipe configurations (CE0..CE11), service mappings,
//! and HAL SRNG ring definitions match Linux `drivers/net/wireless/ath/ath11k/hw.c` and `hal.h`.

use alloc::vec;
use alloc::vec::Vec;

/// Number of Copy Engine pipes on IPQ8074 and IPQ6018 AHB targets.
pub const CE_COUNT: usize = 12;

/// Number of TCL data rings on IPQ8074 and IPQ6018.
pub const DP_TCL_DATA_RING_COUNT: usize = 3;

/// Number of WBM TX completion rings on IPQ8074 and IPQ6018.
pub const DP_WBM_TX_COMP_RING_COUNT: usize = 3;

/// Number of REO destination rings on IPQ8074 and IPQ6018.
pub const DP_REO_DST_RING_COUNT: usize = 4;

/// Supported Qualcomm IPQ AHB hardware targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HardwareTarget {
    /// Qualcomm IPQ8074 Hawkeye hw2.0 (tri-radio 2.4 GHz + 5 GHz-low + 5 GHz-high, 4x4 802.11ax).
    Ipq8074Hw2,
    /// Qualcomm IPQ6018 Cypress hw1.0 (dual-radio 2.4 GHz + 5 GHz, 2x2 802.11ax).
    Ipq6018Hw1,
}

impl HardwareTarget {
    /// Human-readable target identifier matching ath11k directory naming.
    pub fn as_str(&self) -> &'static str {
        match self {
            HardwareTarget::Ipq8074Hw2 => "IPQ8074/hw2.0",
            HardwareTarget::Ipq6018Hw1 => "IPQ6018/hw1.0",
        }
    }

    /// Build the full hardware profile for this target.
    pub fn profile(&self) -> HardwareProfile {
        match self {
            HardwareTarget::Ipq8074Hw2 => HardwareProfile::ipq8074_hw2(),
            HardwareTarget::Ipq6018Hw1 => HardwareProfile::ipq6018_hw1(),
        }
    }
}

/// Bus interconnect type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusType {
    /// Integrated ARM AHB bus (IPQ8074, IPQ6018, IPQ5018).
    Ahb,
}

impl BusType {
    /// Bus tag string used in Qualcomm `board-2.bin` names.
    pub fn as_str(&self) -> &'static str {
        match self {
            BusType::Ahb => "ahb",
        }
    }
}

/// RF frequency band for a radio (pdev).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioBand {
    Band2Ghz,
    Band5GhzLow,
    Band5GhzHigh,
    Band5GhzFull,
}

/// IEEE 802.11ax (HE / Wi-Fi 6) capabilities advertised per pdev.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeCapabilities {
    /// Maximum spatial streams (4 on IPQ8074, 2 on IPQ6018).
    pub max_nss: u8,
    /// Maximum channel bandwidth in MHz (40 on 2.4G, 80 or 160 on 5G).
    pub max_bandwidth_mhz: u16,
    /// Support for 1024-QAM modulation (MCS 10/11).
    pub qam_1024: bool,
    /// Downlink OFDMA support.
    pub dl_ofdma: bool,
    /// Uplink OFDMA support.
    pub ul_ofdma: bool,
    /// Downlink MU-MIMO support.
    pub dl_mu_mimo: bool,
    /// Uplink MU-MIMO support.
    pub ul_mu_mimo: bool,
    /// Target Wake Time (TWT) responder support.
    pub twt_responder: bool,
    /// BSS coloring support for spatial reuse.
    pub bss_coloring: bool,
    /// LDPC coding in payload.
    pub ldpc: bool,
    /// SU Beamformer capability.
    pub su_beamformer: bool,
    /// MU Beamformer capability.
    pub mu_beamformer: bool,
}

/// Static description of a single radio (pdev / MAC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PdevProfile {
    /// Logical pdev index (0-based).
    pub pdev_id: u32,
    /// Hardware MAC index.
    pub mac_id: u32,
    /// Human-readable radio label.
    pub label: &'static str,
    /// Operating band.
    pub band: RadioBand,
    /// Lowest supported center frequency in MHz.
    pub low_freq_mhz: u32,
    /// Highest supported center frequency in MHz.
    pub high_freq_mhz: u32,
    /// Default operating channel frequency in MHz.
    pub default_freq_mhz: u32,
    /// Number of TX/RX antenna chains.
    pub num_chains: u8,
    /// 802.11ax HE capabilities for this radio.
    pub he_caps: HeCapabilities,
}

/// Direction of a Copy Engine pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeDirection {
    /// Host -> Target (Linux `PIPEDIR_OUT`).
    HostToTarget,
    /// Target -> Host (Linux `PIPEDIR_IN`).
    TargetToHost,
    /// Bidirectional (Linux `PIPEDIR_INOUT`).
    Bidirectional,
    /// Reserved for autonomous target-internal DMA / memcpy.
    Reserved,
}

/// Copy Engine pipe flags matching `CE_ATTR_*` in Linux `ath11k/ce.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CePipeFlags {
    /// Disable host interrupts on this pipe (`CE_ATTR_DIS_INTR`).
    pub disable_interrupts: bool,
    /// Byte-swap descriptor payloads (`CE_ATTR_BYTE_SWAP_DATA`).
    pub byte_swap_data: bool,
}

impl CePipeFlags {
    pub const NONE: Self = Self {
        disable_interrupts: false,
        byte_swap_data: false,
    };

    pub const DIS_INTR: Self = Self {
        disable_interrupts: true,
        byte_swap_data: false,
    };

    /// Encode flags to the QMI/CE bitmask representation.
    pub fn to_bits(&self) -> u32 {
        let mut bits = 0u32;
        if self.disable_interrupts {
            bits |= 1 << 3;
        }
        if self.byte_swap_data {
            bits |= 1 << 2;
        }
        bits
    }
}

/// Configuration of a single Copy Engine pipe (`CE0..CE11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CePipeConfig {
    /// Copy Engine index (0..11).
    pub ce_id: u8,
    /// Pipe transfer direction.
    pub direction: CeDirection,
    /// Maximum transfer unit per buffer in bytes.
    pub max_buf_size: u32,
    /// Source ring entry count (non-zero for HostToTarget / Bidirectional).
    pub src_nentries: u32,
    /// Destination ring entry count (non-zero for TargetToHost / Bidirectional).
    pub dest_nentries: u32,
    /// Pipe attribute flags.
    pub flags: CePipeFlags,
    /// Descriptive role matching Linux `ath11k_host_ce_config_*`.
    pub role: &'static str,
}

/// HTC/CE service identifiers matching Linux `enum ath11k_htc_svc_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u16)]
pub enum CeServiceId {
    /// HTC EP0 control service (`ATH11K_HTC_SVC_ID_RSVD_CTRL`).
    HtcCtrl = 0x0000,
    /// WMI control service for MAC 0 (`ATH11K_HTC_SVC_ID_WMI_CONTROL`).
    WmiControl = 0x0100,
    /// WMI control service for MAC 1 (`ATH11K_HTC_SVC_ID_WMI_CONTROL_MAC1`).
    WmiControlMac1 = 0x0101,
    /// WMI control service for MAC 2 (`ATH11K_HTC_SVC_ID_WMI_CONTROL_MAC2`).
    WmiControlMac2 = 0x0102,
    /// HTT control & data-path messaging (`ATH11K_HTC_SVC_ID_HTT_DATA_MSG`).
    HttDataMsg = 0x0300,
    /// Packet log diagnostic stream (`ATH11K_HTC_SVC_ID_PKTLOG`).
    Pktlog = 0x0400,
}

impl CeServiceId {
    /// Convert a raw 16-bit wire service ID into a typed `CeServiceId`.
    pub fn from_u16(val: u16) -> Option<Self> {
        match val {
            0x0000 => Some(CeServiceId::HtcCtrl),
            0x0100 => Some(CeServiceId::WmiControl),
            0x0101 => Some(CeServiceId::WmiControlMac1),
            0x0102 => Some(CeServiceId::WmiControlMac2),
            0x0300 => Some(CeServiceId::HttDataMsg),
            0x0400 => Some(CeServiceId::Pktlog),
            _ => None,
        }
    }

    /// Raw 16-bit wire service ID.
    pub fn as_u16(&self) -> u16 {
        *self as u16
    }

    /// Human-readable service name.
    pub fn as_str(&self) -> &'static str {
        match self {
            CeServiceId::HtcCtrl => "HTC_CTRL",
            CeServiceId::WmiControl => "WMI_CONTROL",
            CeServiceId::WmiControlMac1 => "WMI_CONTROL_MAC1",
            CeServiceId::WmiControlMac2 => "WMI_CONTROL_MAC2",
            CeServiceId::HttDataMsg => "HTT_DATA_MSG",
            CeServiceId::Pktlog => "PKTLOG",
        }
    }
}

/// Mapping from a logical service and direction to a specific Copy Engine pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceToCeMapping {
    pub service: CeServiceId,
    pub direction: CeDirection,
    pub ce_id: u8,
}

/// HAL SRNG ring categories matching Linux `drivers/net/wireless/ath/ath11k/hal.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum HalRingType {
    ReoDst = 0,
    ReoException = 1,
    ReoReinject = 2,
    ReoCmd = 3,
    ReoStatus = 4,
    TclData = 5,
    TclCmd = 6,
    TclStatus = 7,
    CeSrc = 8,
    CeDst = 9,
    CeDstStatus = 10,
    WbmIdleLink = 11,
    Sw2WbmRelease = 12,
    Wbm2SwRelease = 13,
    RxdmaBuf = 14,
    RxdmaDst = 15,
    RxdmaMonitorBuf = 16,
    RxdmaMonitorStatus = 17,
    RxdmaMonitorDst = 18,
}

impl HalRingType {
    /// Convert a raw wire ring type byte into a typed `HalRingType`.
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(HalRingType::ReoDst),
            1 => Some(HalRingType::ReoException),
            2 => Some(HalRingType::ReoReinject),
            3 => Some(HalRingType::ReoCmd),
            4 => Some(HalRingType::ReoStatus),
            5 => Some(HalRingType::TclData),
            6 => Some(HalRingType::TclCmd),
            7 => Some(HalRingType::TclStatus),
            8 => Some(HalRingType::CeSrc),
            9 => Some(HalRingType::CeDst),
            10 => Some(HalRingType::CeDstStatus),
            11 => Some(HalRingType::WbmIdleLink),
            12 => Some(HalRingType::Sw2WbmRelease),
            13 => Some(HalRingType::Wbm2SwRelease),
            14 => Some(HalRingType::RxdmaBuf),
            15 => Some(HalRingType::RxdmaDst),
            16 => Some(HalRingType::RxdmaMonitorBuf),
            17 => Some(HalRingType::RxdmaMonitorStatus),
            18 => Some(HalRingType::RxdmaMonitorDst),
            _ => None,
        }
    }

    /// Whether the host is the producer (source ring) or consumer (destination ring).
    pub fn is_host_producer(&self) -> bool {
        matches!(
            self,
            HalRingType::ReoReinject
                | HalRingType::ReoCmd
                | HalRingType::TclData
                | HalRingType::TclCmd
                | HalRingType::CeSrc
                | HalRingType::CeDst
                | HalRingType::WbmIdleLink
                | HalRingType::Sw2WbmRelease
                | HalRingType::RxdmaBuf
                | HalRingType::RxdmaMonitorBuf
        )
    }
}

/// Static blueprint for a HAL SRNG ring instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrngRingSpec {
    /// Unique ring identifier used in HTT SRING_SETUP and HAL registry.
    pub ring_id: u32,
    /// Ring category.
    pub ring_type: HalRingType,
    /// Descriptor size in bytes (4-byte aligned).
    pub entry_size: u32,
    /// Number of descriptor slots in the ring.
    pub num_entries: u32,
    /// Associated pdev index (or `0` for SoC-global rings).
    pub pdev_id: u32,
    /// Descriptive ring label.
    pub name: &'static str,
}

/// QMI memory region request specification for target bring-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiMemRegionSpec {
    /// QMI segment type (1 = MSA, 2 = BDF, 3 = CALDB, 4 = M3_DUMP).
    pub mem_type: u32,
    /// Required allocation size in bytes.
    pub size: u32,
    /// Human-readable label.
    pub label: &'static str,
}

/// Complete hardware profile for an IPQ8074 or IPQ6018 AHB ath11k target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareProfile {
    pub target: HardwareTarget,
    pub name: &'static str,
    pub bus: BusType,
    pub hw_rev: u32,
    pub target_version: u32,
    pub soc_id: u32,
    pub chip_family: u32,
    pub default_qmi_chip_id: u32,
    pub default_qmi_board_id: u32,
    pub default_base_mac: [u8; 6],
    pub default_fw_build_id: &'static str,
    pub htt_version_major: u8,
    pub htt_version_minor: u8,
    pub max_vdevs_per_pdev: usize,
    pub max_peers_total: usize,
    pub pdevs: Vec<PdevProfile>,
    pub ce_configs: [CePipeConfig; CE_COUNT],
    pub service_to_ce_map: Vec<ServiceToCeMapping>,
    pub srng_specs: Vec<SrngRingSpec>,
    pub qmi_mem_regions: Vec<QmiMemRegionSpec>,
}

impl HardwareProfile {
    /// Build the Qualcomm IPQ8074 (Hawkeye hw2.0) AHB hardware profile.
    pub fn ipq8074_hw2() -> Self {
        let he_5g_high = HeCapabilities {
            max_nss: 4,
            max_bandwidth_mhz: 160,
            qam_1024: true,
            dl_ofdma: true,
            ul_ofdma: true,
            dl_mu_mimo: true,
            ul_mu_mimo: true,
            twt_responder: true,
            bss_coloring: true,
            ldpc: true,
            su_beamformer: true,
            mu_beamformer: true,
        };

        let he_2g = HeCapabilities {
            max_nss: 4,
            max_bandwidth_mhz: 40,
            qam_1024: true,
            dl_ofdma: true,
            ul_ofdma: true,
            dl_mu_mimo: true,
            ul_mu_mimo: true,
            twt_responder: true,
            bss_coloring: true,
            ldpc: true,
            su_beamformer: true,
            mu_beamformer: true,
        };

        let he_5g_low = HeCapabilities {
            max_nss: 4,
            max_bandwidth_mhz: 80,
            qam_1024: true,
            dl_ofdma: true,
            ul_ofdma: true,
            dl_mu_mimo: true,
            ul_mu_mimo: true,
            twt_responder: true,
            bss_coloring: true,
            ldpc: true,
            su_beamformer: true,
            mu_beamformer: true,
        };

        let pdevs = vec![
            PdevProfile {
                pdev_id: 0,
                mac_id: 0,
                label: "5GHz-High (4x4 HE160)",
                band: RadioBand::Band5GhzHigh,
                low_freq_mhz: 5490,
                high_freq_mhz: 5850,
                default_freq_mhz: 5745,
                num_chains: 4,
                he_caps: he_5g_high,
            },
            PdevProfile {
                pdev_id: 1,
                mac_id: 1,
                label: "2.4GHz (4x4 HE40)",
                band: RadioBand::Band2Ghz,
                low_freq_mhz: 2412,
                high_freq_mhz: 2484,
                default_freq_mhz: 2437,
                num_chains: 4,
                he_caps: he_2g,
            },
            PdevProfile {
                pdev_id: 2,
                mac_id: 2,
                label: "5GHz-Low (4x4 HE80)",
                band: RadioBand::Band5GhzLow,
                low_freq_mhz: 5180,
                high_freq_mhz: 5320,
                default_freq_mhz: 5180,
                num_chains: 4,
                he_caps: he_5g_low,
            },
        ];

        let ce_configs = Self::ipq8074_ce_configs();
        let service_to_ce_map = Self::ipq8074_service_map();
        let srng_specs = Self::build_srng_specs(pdevs.len() as u32);

        let qmi_mem_regions = vec![
            QmiMemRegionSpec {
                mem_type: 1,
                size: 16 * 1024 * 1024,
                label: "MSA",
            },
            QmiMemRegionSpec {
                mem_type: 2,
                size: 256 * 1024,
                label: "BDF",
            },
            QmiMemRegionSpec {
                mem_type: 3,
                size: 4 * 1024 * 1024,
                label: "CALDB",
            },
            QmiMemRegionSpec {
                mem_type: 4,
                size: 1024 * 1024,
                label: "M3_DUMP",
            },
        ];

        Self {
            target: HardwareTarget::Ipq8074Hw2,
            name: "IPQ8074 hw2.0",
            bus: BusType::Ahb,
            hw_rev: 0x0000_0000,
            target_version: 0x1104_0000,
            soc_id: 0x0002_0000,
            chip_family: 0x0000_0000,
            default_qmi_chip_id: 0x0000_0000,
            default_qmi_board_id: 0x0000_0292,
            default_base_mac: [0x00, 0x03, 0x7f, 0x80, 0x74, 0x00],
            default_fw_build_id: "WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1",
            htt_version_major: 3,
            htt_version_minor: 58,
            max_vdevs_per_pdev: 16,
            max_peers_total: 512,
            pdevs,
            ce_configs,
            service_to_ce_map,
            srng_specs,
            qmi_mem_regions,
        }
    }

    /// Build the Qualcomm IPQ6018 (Cypress hw1.0) AHB hardware profile.
    pub fn ipq6018_hw1() -> Self {
        let he_5g = HeCapabilities {
            max_nss: 2,
            max_bandwidth_mhz: 80,
            qam_1024: true,
            dl_ofdma: true,
            ul_ofdma: true,
            dl_mu_mimo: true,
            ul_mu_mimo: true,
            twt_responder: true,
            bss_coloring: true,
            ldpc: true,
            su_beamformer: true,
            mu_beamformer: true,
        };

        let he_2g = HeCapabilities {
            max_nss: 2,
            max_bandwidth_mhz: 40,
            qam_1024: true,
            dl_ofdma: true,
            ul_ofdma: true,
            dl_mu_mimo: true,
            ul_mu_mimo: true,
            twt_responder: true,
            bss_coloring: true,
            ldpc: true,
            su_beamformer: true,
            mu_beamformer: false,
        };

        let pdevs = vec![
            PdevProfile {
                pdev_id: 0,
                mac_id: 0,
                label: "5GHz (2x2 HE80)",
                band: RadioBand::Band5GhzFull,
                low_freq_mhz: 5180,
                high_freq_mhz: 5850,
                default_freq_mhz: 5180,
                num_chains: 2,
                he_caps: he_5g,
            },
            PdevProfile {
                pdev_id: 1,
                mac_id: 1,
                label: "2.4GHz (2x2 HE40)",
                band: RadioBand::Band2Ghz,
                low_freq_mhz: 2412,
                high_freq_mhz: 2484,
                default_freq_mhz: 2437,
                num_chains: 2,
                he_caps: he_2g,
            },
        ];

        let ce_configs = Self::ipq6018_ce_configs();
        let service_to_ce_map = Self::ipq6018_service_map();
        let srng_specs = Self::build_srng_specs(pdevs.len() as u32);

        let qmi_mem_regions = vec![
            QmiMemRegionSpec {
                mem_type: 1,
                size: 12 * 1024 * 1024,
                label: "MSA",
            },
            QmiMemRegionSpec {
                mem_type: 2,
                size: 256 * 1024,
                label: "BDF",
            },
            QmiMemRegionSpec {
                mem_type: 3,
                size: 2 * 1024 * 1024,
                label: "CALDB",
            },
            QmiMemRegionSpec {
                mem_type: 4,
                size: 1024 * 1024,
                label: "M3_DUMP",
            },
        ];

        Self {
            target: HardwareTarget::Ipq6018Hw1,
            name: "IPQ6018 hw1.0",
            bus: BusType::Ahb,
            hw_rev: 0x0000_0001,
            target_version: 0x1105_0000,
            soc_id: 0x0001_0000,
            chip_family: 0x0000_0000,
            default_qmi_chip_id: 0x0000_0000,
            default_qmi_board_id: 0x0000_0020,
            default_base_mac: [0x00, 0x03, 0x7f, 0x60, 0x18, 0x00],
            default_fw_build_id: "WLAN.HK.2.7.0.1-02409-QCAHKSWPL_SILICONZ-1",
            htt_version_major: 3,
            htt_version_minor: 54,
            max_vdevs_per_pdev: 16,
            max_peers_total: 256,
            pdevs,
            ce_configs,
            service_to_ce_map,
            srng_specs,
            qmi_mem_regions,
        }
    }

    /// Exact 12 Copy Engine (CE0..CE11) pipe configurations for IPQ8074 AHB.
    fn ipq8074_ce_configs() -> [CePipeConfig; CE_COUNT] {
        [
            CePipeConfig {
                ce_id: 0,
                direction: CeDirection::HostToTarget,
                max_buf_size: 2048,
                src_nentries: 16,
                dest_nentries: 0,
                flags: CePipeFlags::NONE,
                role: "HTC_CTRL_HOST2SVC",
            },
            CePipeConfig {
                ce_id: 1,
                direction: CeDirection::TargetToHost,
                max_buf_size: 2048,
                src_nentries: 0,
                dest_nentries: 512,
                flags: CePipeFlags::NONE,
                role: "HTC_CTRL_AND_HTT_SVC2HOST",
            },
            CePipeConfig {
                ce_id: 2,
                direction: CeDirection::TargetToHost,
                max_buf_size: 2048,
                src_nentries: 0,
                dest_nentries: 32,
                flags: CePipeFlags::NONE,
                role: "WMI_SVC2HOST",
            },
            CePipeConfig {
                ce_id: 3,
                direction: CeDirection::HostToTarget,
                max_buf_size: 2048,
                src_nentries: 32,
                dest_nentries: 0,
                flags: CePipeFlags::NONE,
                role: "WMI_HOST2SVC_MAC0",
            },
            CePipeConfig {
                ce_id: 4,
                direction: CeDirection::HostToTarget,
                max_buf_size: 2048,
                src_nentries: 256,
                dest_nentries: 0,
                flags: CePipeFlags::DIS_INTR,
                role: "HTT_HOST2SVC",
            },
            CePipeConfig {
                ce_id: 5,
                direction: CeDirection::TargetToHost,
                max_buf_size: 2048,
                src_nentries: 0,
                dest_nentries: 512,
                flags: CePipeFlags::NONE,
                role: "PKTLOG_SVC2HOST",
            },
            CePipeConfig {
                ce_id: 6,
                direction: CeDirection::Reserved,
                max_buf_size: 0,
                src_nentries: 0,
                dest_nentries: 0,
                flags: CePipeFlags::NONE,
                role: "RESERVED_TARGET_MEMCPY",
            },
            CePipeConfig {
                ce_id: 7,
                direction: CeDirection::HostToTarget,
                max_buf_size: 2048,
                src_nentries: 32,
                dest_nentries: 0,
                flags: CePipeFlags::NONE,
                role: "WMI_HOST2SVC_MAC1",
            },
            CePipeConfig {
                ce_id: 8,
                direction: CeDirection::Reserved,
                max_buf_size: 0,
                src_nentries: 0,
                dest_nentries: 0,
                flags: CePipeFlags::NONE,
                role: "RESERVED_TARGET_USE",
            },
            CePipeConfig {
                ce_id: 9,
                direction: CeDirection::HostToTarget,
                max_buf_size: 2048,
                src_nentries: 32,
                dest_nentries: 0,
                flags: CePipeFlags::NONE,
                role: "WMI_HOST2SVC_MAC2",
            },
            CePipeConfig {
                ce_id: 10,
                direction: CeDirection::Reserved,
                max_buf_size: 0,
                src_nentries: 0,
                dest_nentries: 0,
                flags: CePipeFlags::NONE,
                role: "RESERVED_TARGET_USE",
            },
            CePipeConfig {
                ce_id: 11,
                direction: CeDirection::Reserved,
                max_buf_size: 0,
                src_nentries: 0,
                dest_nentries: 0,
                flags: CePipeFlags::NONE,
                role: "RESERVED_TARGET_USE",
            },
        ]
    }

    /// Exact 12 Copy Engine (CE0..CE11) pipe configurations for IPQ6018 AHB.
    fn ipq6018_ce_configs() -> [CePipeConfig; CE_COUNT] {
        let mut configs = Self::ipq8074_ce_configs();
        // IPQ6018 is dual-radio (MAC0 + MAC1), so CE9 is unused/reserved.
        configs[9] = CePipeConfig {
            ce_id: 9,
            direction: CeDirection::Reserved,
            max_buf_size: 0,
            src_nentries: 0,
            dest_nentries: 0,
            flags: CePipeFlags::NONE,
            role: "RESERVED_TARGET_USE",
        };
        configs
    }

    /// Service-to-CE pipe mappings for IPQ8074 (3 MACs).
    fn ipq8074_service_map() -> Vec<ServiceToCeMapping> {
        vec![
            ServiceToCeMapping {
                service: CeServiceId::HtcCtrl,
                direction: CeDirection::HostToTarget,
                ce_id: 0,
            },
            ServiceToCeMapping {
                service: CeServiceId::HtcCtrl,
                direction: CeDirection::TargetToHost,
                ce_id: 1,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControl,
                direction: CeDirection::HostToTarget,
                ce_id: 3,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControl,
                direction: CeDirection::TargetToHost,
                ce_id: 2,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControlMac1,
                direction: CeDirection::HostToTarget,
                ce_id: 7,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControlMac1,
                direction: CeDirection::TargetToHost,
                ce_id: 2,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControlMac2,
                direction: CeDirection::HostToTarget,
                ce_id: 9,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControlMac2,
                direction: CeDirection::TargetToHost,
                ce_id: 2,
            },
            ServiceToCeMapping {
                service: CeServiceId::HttDataMsg,
                direction: CeDirection::HostToTarget,
                ce_id: 4,
            },
            ServiceToCeMapping {
                service: CeServiceId::HttDataMsg,
                direction: CeDirection::TargetToHost,
                ce_id: 1,
            },
            ServiceToCeMapping {
                service: CeServiceId::Pktlog,
                direction: CeDirection::TargetToHost,
                ce_id: 5,
            },
        ]
    }

    /// Service-to-CE pipe mappings for IPQ6018 (2 MACs).
    fn ipq6018_service_map() -> Vec<ServiceToCeMapping> {
        vec![
            ServiceToCeMapping {
                service: CeServiceId::HtcCtrl,
                direction: CeDirection::HostToTarget,
                ce_id: 0,
            },
            ServiceToCeMapping {
                service: CeServiceId::HtcCtrl,
                direction: CeDirection::TargetToHost,
                ce_id: 1,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControl,
                direction: CeDirection::HostToTarget,
                ce_id: 3,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControl,
                direction: CeDirection::TargetToHost,
                ce_id: 2,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControlMac1,
                direction: CeDirection::HostToTarget,
                ce_id: 7,
            },
            ServiceToCeMapping {
                service: CeServiceId::WmiControlMac1,
                direction: CeDirection::TargetToHost,
                ce_id: 2,
            },
            ServiceToCeMapping {
                service: CeServiceId::HttDataMsg,
                direction: CeDirection::HostToTarget,
                ce_id: 4,
            },
            ServiceToCeMapping {
                service: CeServiceId::HttDataMsg,
                direction: CeDirection::TargetToHost,
                ce_id: 1,
            },
            ServiceToCeMapping {
                service: CeServiceId::Pktlog,
                direction: CeDirection::TargetToHost,
                ce_id: 5,
            },
        ]
    }

    /// Construct HAL SRNG ring definitions for Data Path and control rings.
    fn build_srng_specs(num_pdevs: u32) -> Vec<SrngRingSpec> {
        let mut specs = Vec::new();

        // TCL Data rings (SW2TCL1..SW2TCL3)
        for idx in 0..DP_TCL_DATA_RING_COUNT as u32 {
            specs.push(SrngRingSpec {
                ring_id: 0x0100 + idx,
                ring_type: HalRingType::TclData,
                entry_size: 28,
                num_entries: 128,
                pdev_id: 0,
                name: "SW2TCL_DATA",
            });
        }

        // TCL Command & Status rings
        specs.push(SrngRingSpec {
            ring_id: 0x0110,
            ring_type: HalRingType::TclCmd,
            entry_size: 28,
            num_entries: 64,
            pdev_id: 0,
            name: "SW2TCL_CMD",
        });
        specs.push(SrngRingSpec {
            ring_id: 0x0111,
            ring_type: HalRingType::TclStatus,
            entry_size: 28,
            num_entries: 64,
            pdev_id: 0,
            name: "TCL2SW_STATUS",
        });

        // WBM TX Completion rings (WBM2SW_RELEASE0..2)
        for idx in 0..DP_WBM_TX_COMP_RING_COUNT as u32 {
            specs.push(SrngRingSpec {
                ring_id: 0x0200 + idx,
                ring_type: HalRingType::Wbm2SwRelease,
                entry_size: 32,
                num_entries: 128,
                pdev_id: 0,
                name: "WBM2SW_TX_COMP",
            });
        }

        // WBM Idle Link & SW2WBM Release rings
        specs.push(SrngRingSpec {
            ring_id: 0x0210,
            ring_type: HalRingType::WbmIdleLink,
            entry_size: 16,
            num_entries: 128,
            pdev_id: 0,
            name: "WBM_IDLE_LINK",
        });
        specs.push(SrngRingSpec {
            ring_id: 0x0211,
            ring_type: HalRingType::Sw2WbmRelease,
            entry_size: 16,
            num_entries: 64,
            pdev_id: 0,
            name: "SW2WBM_RELEASE",
        });

        // REO Destination rings (REO2SW1..REO2SW4)
        for idx in 0..DP_REO_DST_RING_COUNT as u32 {
            specs.push(SrngRingSpec {
                ring_id: 0x0300 + idx,
                ring_type: HalRingType::ReoDst,
                entry_size: 32,
                num_entries: 128,
                pdev_id: 0,
                name: "REO2SW_DST",
            });
        }

        // REO Command, Status, Exception, and Reinject rings
        specs.push(SrngRingSpec {
            ring_id: 0x0310,
            ring_type: HalRingType::ReoCmd,
            entry_size: 36,
            num_entries: 64,
            pdev_id: 0,
            name: "SW2REO_CMD",
        });
        specs.push(SrngRingSpec {
            ring_id: 0x0311,
            ring_type: HalRingType::ReoStatus,
            entry_size: 36,
            num_entries: 64,
            pdev_id: 0,
            name: "REO2SW_STATUS",
        });
        specs.push(SrngRingSpec {
            ring_id: 0x0312,
            ring_type: HalRingType::ReoException,
            entry_size: 32,
            num_entries: 64,
            pdev_id: 0,
            name: "REO_EXCEPTION",
        });
        specs.push(SrngRingSpec {
            ring_id: 0x0313,
            ring_type: HalRingType::ReoReinject,
            entry_size: 32,
            num_entries: 32,
            pdev_id: 0,
            name: "SW2REO_REINJECT",
        });

        // Per-pdev RXDMA buffer, destination, and status rings
        for pdev_id in 0..num_pdevs {
            specs.push(SrngRingSpec {
                ring_id: 0x0400 + pdev_id * 16,
                ring_type: HalRingType::RxdmaBuf,
                entry_size: 16,
                num_entries: 128,
                pdev_id,
                name: "RXDMA_BUF",
            });
            specs.push(SrngRingSpec {
                ring_id: 0x0401 + pdev_id * 16,
                ring_type: HalRingType::RxdmaDst,
                entry_size: 32,
                num_entries: 128,
                pdev_id,
                name: "RXDMA_DST",
            });
            specs.push(SrngRingSpec {
                ring_id: 0x0402 + pdev_id * 16,
                ring_type: HalRingType::RxdmaMonitorStatus,
                entry_size: 32,
                num_entries: 64,
                pdev_id,
                name: "RXDMA_STATUS",
            });
        }

        specs
    }

    /// Look up the Copy Engine pipe assigned to a service in the given direction.
    pub fn find_ce_for_service(&self, service: CeServiceId, direction: CeDirection) -> Option<u8> {
        for entry in &self.service_to_ce_map {
            if entry.service == service && entry.direction == direction {
                return Some(entry.ce_id);
            }
        }
        None
    }

    /// Derive a unique MAC address for the given pdev index from `base_mac`.
    pub fn pdev_mac_addr(base_mac: [u8; 6], pdev_id: u32) -> [u8; 6] {
        let mut mac = base_mac;
        mac[5] = mac[5].wrapping_add(pdev_id as u8);
        mac
    }
}
