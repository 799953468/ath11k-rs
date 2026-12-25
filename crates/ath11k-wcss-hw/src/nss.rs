//! Typed IPQ8074 `nss-wifi-drv` (`qca-nss-drv` / `nss_wifili`) hardware offload contract
//! and SRNG ring-ownership descriptors.
//!
//! On IPQ8074, the Q6 Hexagon firmware image is **identical** between standard Linux
//! `ath11k` (`nss_offload=0`) and NSS hardware offload (`nss_offload=1`). The difference
//! is exclusively which host-side processor (APPS ARM64 vs. NSS `wifili` coprocessor)
//! owns the UMAC data-path SRNG rings (`SW2TCL1..3`, `WBM2SW0..2`, `WBM_IDLE_LINK`,
//! `REO2SW1..3`, `RXDMA_BUF`) and a small set of WMI/HTT offload flags.

use crate::srng_hw::{reo, tcl, wbm, SrngRingMmio};

/// Host data-path mode selected via `/sys/module/ath11k/parameters/nss_offload`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatapathMode {
    /// Standard Linux `ath11k` host CPU data path (`nss_offload=0`).
    StandardHost,
    /// Qualcomm NSS `wifili` hardware-accelerated data path (`nss_offload=1`).
    NssWifiliOffload,
}

/// Processor owning a hardware SRNG ring's producer/consumer pointers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RingOwner {
    /// Host ARM64 APPS CPU (`ath11k`).
    AppsCpu,
    /// Qualcomm NSS coprocessor (`qca-nss-drv` / `nss_wifili`).
    NssWifili,
    /// Shared exception/fallback path between NSS and APPS.
    SharedNssApps,
    /// Q6 Hexagon Wi-Fi firmware.
    Q6Firmware,
}

/// Assignment of one IPQ8074 UMAC SRNG ring across standard vs. NSS-offload modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NssRingAssignment {
    pub ring: SrngRingMmio,
    pub standard_owner: RingOwner,
    pub nss_owner: RingOwner,
    pub role: &'static str,
}

impl NssRingAssignment {
    /// Return the owning processor for the requested [`DatapathMode`].
    pub const fn owner_in(&self, mode: DatapathMode) -> RingOwner {
        match mode {
            DatapathMode::StandardHost => self.standard_owner,
            DatapathMode::NssWifiliOffload => self.nss_owner,
        }
    }
}

/// Ring configuration block passed from `ath11k_nss` to `qca-nss-drv` inside `nss_wifili_init_msg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NssWifiliRingConfig {
    /// Physical DDR base address of the SRNG descriptor array.
    pub ring_base_paddr: u64,
    /// Physical MMIO address of the ring's R2 Head Pointer (`HP`) register.
    pub hp_mmio_paddr: u32,
    /// Physical MMIO address of the ring's R2 Tail Pointer (`TP`) register.
    pub tp_mmio_paddr: u32,
    /// Descriptor size in 32-bit dwords.
    pub entry_size_dwords: u16,
    /// Number of descriptor slots in the ring.
    pub num_entries: u16,
}

impl NssWifiliRingConfig {
    /// Construct an `nss_wifili` ring handoff descriptor from a verified [`SrngRingMmio`].
    pub const fn from_srng(
        ring: SrngRingMmio,
        ring_base_paddr: u64,
        entry_size_dwords: u16,
        num_entries: u16,
    ) -> Self {
        Self {
            ring_base_paddr,
            hp_mmio_paddr: ring.r2_hp_phys(),
            tp_mmio_paddr: ring.r2_tp_phys(),
            entry_size_dwords,
            num_entries,
        }
    }
}

/// Verified IPQ8074 UMAC SRNG ring-ownership table for standard `ath11k` vs. `nss_offload=1`.
pub const IPQ8074_NSS_RING_ASSIGNMENTS: &[NssRingAssignment] = &[
    NssRingAssignment {
        ring: tcl::SW2TCL1,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "TX_DATA_RING_0",
    },
    NssRingAssignment {
        ring: tcl::SW2TCL2,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "TX_DATA_RING_1",
    },
    NssRingAssignment {
        ring: tcl::SW2TCL3,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "TX_DATA_RING_2",
    },
    NssRingAssignment {
        ring: tcl::SW2TCL_CMD,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::AppsCpu,
        role: "TCL_CMD_RING",
    },
    NssRingAssignment {
        ring: tcl::FW2TCL1,
        standard_owner: RingOwner::Q6Firmware,
        nss_owner: RingOwner::Q6Firmware,
        role: "Q6_FW_TO_TCL",
    },
    NssRingAssignment {
        ring: tcl::TCL_STATUS,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::AppsCpu,
        role: "TCL_STATUS_RING",
    },
    NssRingAssignment {
        ring: wbm::IDLE_LINK,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "WBM_IDLE_LINK_DESC_POOL",
    },
    NssRingAssignment {
        ring: wbm::SW2WBM_RELEASE,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "SW2WBM_LINK_RELEASE",
    },
    NssRingAssignment {
        ring: wbm::WBM2SW0,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "TX_COMPLETION_RING_0",
    },
    NssRingAssignment {
        ring: wbm::WBM2SW1,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "TX_COMPLETION_RING_1",
    },
    NssRingAssignment {
        ring: wbm::WBM2SW2,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "TX_COMPLETION_RING_2",
    },
    NssRingAssignment {
        ring: wbm::WBM2SW3,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::SharedNssApps,
        role: "RX_ERROR_RELEASE_RING",
    },
    NssRingAssignment {
        ring: reo::REO2SW1,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "RX_REO_DST_RING_0",
    },
    NssRingAssignment {
        ring: reo::REO2SW2,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "RX_REO_DST_RING_1",
    },
    NssRingAssignment {
        ring: reo::REO2SW3,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "RX_REO_DST_RING_2",
    },
    NssRingAssignment {
        ring: reo::REO2SW4,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::AppsCpu,
        role: "RX_REO_DST_RING_3_HOST",
    },
    NssRingAssignment {
        ring: reo::REO_EXCEPTION,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "REO_EXCEPTION_RING",
    },
    NssRingAssignment {
        ring: reo::REO_REINJECT,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::NssWifili,
        role: "REO_REINJECT_RING",
    },
    NssRingAssignment {
        ring: reo::REO_CMD,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::AppsCpu,
        role: "REO_CMD_RING",
    },
    NssRingAssignment {
        ring: reo::REO_STATUS,
        standard_owner: RingOwner::AppsCpu,
        nss_owner: RingOwner::AppsCpu,
        role: "REO_STATUS_RING",
    },
];

/// Summary of protocol requirements that Q6 firmware must satisfy for transparent
/// compatibility with both `nss_offload=0` and `nss_offload=1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NssOffloadContract {
    /// QMI handshake (`wlfw` v01) is identical in both modes.
    pub qmi_identical: bool,
    /// APPS always retains ownership of CE0..CE11, HTC, and WMI control path.
    pub apps_owns_ce_htc_wmi: bool,
    /// WMI must honor `WMI_VDEV_PARAM_TX_ENCAP_TYPE = ETHERNET` and `RX_DECAP_TYPE = ETHERNET`.
    pub requires_ethernet_encap_decap: bool,
    /// HTT must emit `PEER_MAP_V2` / `PEER_UNMAP_V2` and `EXT_STATS` / `PPDU_STATS` on CE1.
    pub requires_htt_peer_map_v2: bool,
    /// HTT `SRING_SETUP` must accept arbitrary DDR physical base addresses (allocated by NSS or APPS).
    pub requires_arbitrary_ddr_rxdma_bases: bool,
}

/// Canonical IPQ8074 hw2.0 NSS compatibility contract for Q6 firmware.
pub const IPQ8074_NSS_CONTRACT: NssOffloadContract = NssOffloadContract {
    qmi_identical: true,
    apps_owns_ce_htc_wmi: true,
    requires_ethernet_encap_decap: true,
    requires_htt_peer_map_v2: true,
    requires_arbitrary_ddr_rxdma_bases: true,
};
