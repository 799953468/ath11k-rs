//! Virtual Over-the-Air 802.11ax Radio & Wi-Fi 6 Client Simulator for IPQ8074.
//!
//! Exercises the complete local hardware bring-up and OTA data/management pipeline
//! without touching any physical router:
//! 1. Real BDF (`XOR16 == 0xFFFF`) loading & TPC/AGC parameter extraction.
//! 2. Q6 -> Cortex-M3 `PCSS_DMAC0` boot & Ring 0/1 `0x0000_A6A6` IPC handshake (`PHYA0` + `PHYB`).
//! 3. UMAC (`init_umac_datapath`) + LMAC (`WMAC0` 5G 160 MHz + `WMAC1` 2.4G 20 MHz) bring-up.
//! 4. RF PLL channel tuning for 5 GHz 160 MHz ch 36 (`5180 MHz`, `center1=5250 MHz`,
//!    `0x1400_0000 -> 0xb400_0000`) & 2.4 GHz ch 6 (`2437 MHz`), verifying exact SDM & grid math.
//! 5. Real 40-byte `HwschSchedulerCmd` + `cmd_type = 2` TX TLV Beacon submission -> virtual air capture.
//! 6. Virtual Wi-Fi 6 phone `Probe Req -> Auth -> Assoc Req` -> `RXDMA0 LOCAL_PKT / FW_DEST` ->
//!    FCS strip -> `WMI_MGMT_RX_EVENTID (0x0000_7001)` Linux `ath11k` byte-level validation.
//! 7. `CryptoController` 128-byte `HwPeerEntry` CCMP-128 & GCMP-256 key installation + cache flush.

use std::path::Path;

use ath11k_wcss_hw::bdf::{BdfImage, IPQ8074_BDF_SIZE};
use ath11k_wcss_hw::lmac::WmacId;
use ath11k_wcss_hw::rf_cal::{
    self, enable_txtd_and_phyrf_tx, phy_regs, rfa_clk_regs, set_synth_channel, BdfTpcAgcParams,
    ChannelBandwidth, MinimalBringUpReport, PhyId, PllConfig, ZincRfaClocks,
};
use ath11k_wcss_hw::umac_lmac_hw::{
    self, build_hwsch_cmd_type2_tx, decode_hw_tlv_header, drain_hwsch_status_ring, hw_tlv_header,
    parse_rxdma_local_pkt_buffer, rx_local_pkt_off, CryptoController, HwCipherType, HwPeerEntry,
    HwschController, HwschStatusSummary, HwschTxFrameParams, OleTranslationMode, ParsedRxMgmtFrame,
    RegIo, RxFwDestDesc, RxLocalPktSrcDesc, RxOleController, RxPcuController, RxdmaController,
    RxdmaRingConfig, RxdmaRingKind, SfmController, TsfTimerId, TxOleController, TxPcuController,
    UmacInitStatus, HWSCH_CMD_TYPE2_MSDU_LINK_OFF, HWSCH_CMD_TYPE2_TLV_BUF_SIZE,
};

use crate::wcss_bus::{
    read_rxdma_ring_config, WcssSimBus, DESC_BUF_OFFSET, DESC_INITIALIZED, DESC_NUM_ENTRIES,
    DESC_READ_IDX, DESC_WRITE_IDX, DIR_IRQ_PENDING_BASE, DIR_NUM_RINGS_OFF, DIR_RING_DESC_OFF_BASE,
    DMAC_CTRL_OFF, DMAC_DST_HI_OFF, DMAC_DST_LO_OFF, DMAC_EN_OFF, DMAC_GO_OFF, DMAC_SRC_HI_OFF,
    DMAC_SRC_LO_OFF, IPC_MAGIC_EXPECTED, IPC_PONG_VALUE, PCSS_DMAC0_OFF, PCSS_M3_CTRL_OFF,
    PCSS_Q6_TO_M3_IPC_OFF, PDMEM_BOOT_STATUS_OFF, PDMEM_FEATURE_MASK_OFF, PDMEM_IPC_MAGIC_OFF,
    PDMEM_IPC_RING_ARENA_OFF, PDMEM_IPC_RING_DIR_OFF,
};
use crate::{SimError, SimResult};

// ============================================================================
// Proven-Safe Stock 512 KiB CE DMA Pool Layout (`0x4b94_8000..=0x4b97_ffff`)
// ============================================================================

pub const SIM_M3_DDR_BASE: u32 = 0x4b00_0000;
pub const SIM_M3_IMAGE_SIZE: u32 = 0x0005_0000;
pub const SIM_BDF_DDR_BASE: u32 = 0x4b0c_0000;

pub const SIM_AST_DDR_BASE: u32 = 0x4b94_8000;
pub const SIM_AST_ENTRIES: u16 = 1024;
pub const SIM_PEER_TABLE_DDR_BASE: u32 = 0x4b95_0000;
pub const SIM_BCN_FRAME_DDR_BASE: u32 = 0x4b95_8000;
pub const SIM_TX_TLV_CHAIN_DDR_BASE: u32 = 0x4b95_9000;
pub const SIM_TX_TLV_STRIDE: u32 = 0x0800;
pub const SIM_HWSCH_CMD_RING_BASE: u32 = 0x4b95_b000;
pub const SIM_HWSCH_CMD_RING_STRIDE: u32 = 0x0400;
pub const SIM_HWSCH_CMD_RING_ENTRIES: u16 = 16;
pub const SIM_HWSCH_STATUS_RING_BASE: u32 = 0x4b95_d000;
pub const SIM_HWSCH_STATUS_RING_STRIDE: u32 = 0x1000;
pub const SIM_HWSCH_STATUS_RING_DWORDS: u32 = 0x0400;
pub const SIM_HWSCH_STATUS_SHADOW_BASE: u32 = 0x4b95_f000;

pub const SIM_RXDMA_LOCAL_PKT_RING_BASE: u32 = 0x4b96_0000;
pub const SIM_RXDMA_FW_DEST_RING_BASE: u32 = 0x4b96_0800;
pub const SIM_RXDMA_RING_MAC_STRIDE: u32 = 0x0400;
pub const SIM_RXDMA_SHADOW_BASE: u32 = 0x4b96_1000;
pub const SIM_RXDMA_LOCAL_BUF_BASE: u32 = 0x4b96_2000;
pub const SIM_RXDMA_LOCAL_BUF_POOL_STRIDE: u32 = 0x8000; // 16 * 2048 B = 32 KiB per MAC
pub const SIM_RXDMA_RING_ENTRIES: u16 = 16;
pub const SIM_RXDMA_BUF_SIZE: u32 = 2048;

pub const HWSCH_RING_BEACON: u8 = 8;
pub const HWSCH_RING_MGMT: u8 = 9;

// Linux `ath11k` HTC & WMI_MGMT_RX_EVENTID constants (`firmware/q6-fw/src/htc_wmi_htt.rs`)
pub const HTC_HDR_SIZE: usize = 8;
pub const EP_WMI0: u8 = 2;
pub const WMI_MGMT_RX_EVENTID: u32 = 0x0000_7001;
pub const WMI_TAG_MGMT_RX_HDR: u16 = 0x002c;
pub const WMI_TAG_ARRAY_BYTE: u16 = 0x0011;
pub const WMI_MGMT_RX_HDR_LEN: usize = 68;

// ============================================================================
// IEEE 802.11 CRC-32 FCS & Management Frame Builders / Decoders
// ============================================================================

/// Compute IEEE 802.11 32-bit CRC FCS over `frame_no_fcs`.
pub fn ieee80211_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        let mut bit = 0u8;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
    }
    !crc
}

/// Verify trailing 4-byte IEEE 802.11 CRC-32 FCS on `frame_with_fcs`.
pub fn verify_ieee80211_fcs(frame_with_fcs: &[u8]) -> bool {
    if frame_with_fcs.len() < 28 {
        return false;
    }
    let body_len = frame_with_fcs.len() - 4;
    let expected = ieee80211_crc32(&frame_with_fcs[..body_len]);
    let actual = u32::from_le_bytes([
        frame_with_fcs[body_len],
        frame_with_fcs[body_len + 1],
        frame_with_fcs[body_len + 2],
        frame_with_fcs[body_len + 3],
    ]);
    expected == actual
}

/// Build an authentic 802.11ax Beacon frame (without FCS; hardware appends 4B FCS).
///
/// Includes SSID IE (0), Supported Rates IE (1), DS Parameter Set IE (3),
/// HT Capabilities IE (45), VHT Capabilities IE (191, with 160 MHz + SGI160),
/// VHT Operation IE (192, center seg0 for 160 MHz), HE Capabilities (Ext Tag 35),
/// and HE Operation (Ext Tag 36, with BSS Color).
pub fn build_80211ax_beacon_frame(
    bssid: [u8; 6],
    ssid: &str,
    primary_channel: u8,
    vht160_center_chan: Option<u8>,
    bss_color: u8,
    seq_num: u16,
) -> Vec<u8> {
    let mut f = Vec::with_capacity(256);

    // 24-byte 802.11 Management Header (Beacon FC = 0x0080)
    f.extend_from_slice(&0x0080u16.to_le_bytes()); // Frame Control
    f.extend_from_slice(&0x0000u16.to_le_bytes()); // Duration
    f.extend_from_slice(&[0xff; 6]); // Address 1 (Broadcast DA)
    f.extend_from_slice(&bssid); // Address 2 (SA)
    f.extend_from_slice(&bssid); // Address 3 (BSSID)
    f.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes()); // Seq Ctrl

    // 12-byte Beacon Fixed Parameters
    f.extend_from_slice(&0u64.to_le_bytes()); // Timestamp (stamped by HWSCH/TSF)
    f.extend_from_slice(&100u16.to_le_bytes()); // Beacon Interval = 100 TU
    f.extend_from_slice(&0x1411u16.to_le_bytes()); // Cap Info: ESS | Privacy | ShortSlot

    // IE 0: SSID
    let ssid_bytes = ssid.as_bytes();
    let ssid_len = ssid_bytes.len().min(32);
    f.push(0x00);
    f.push(ssid_len as u8);
    f.extend_from_slice(&ssid_bytes[..ssid_len]);

    // IE 1: Supported Rates (6M..54M OFDM basic/supported)
    let rates: [u8; 8] = [0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c];
    f.push(0x01);
    f.push(rates.len() as u8);
    f.extend_from_slice(&rates);

    // IE 3: DS Parameter Set (current primary channel)
    f.push(0x03);
    f.push(1);
    f.push(primary_channel);

    // IE 45: HT Capabilities (26 bytes)
    f.push(45);
    f.push(26);
    f.extend_from_slice(&0x01efu16.to_le_bytes()); // HT Cap Info
    f.push(0x1b); // A-MPDU params
    let mut mcs_set = [0u8; 16];
    mcs_set[0] = 0xff;
    mcs_set[1] = 0xff;
    mcs_set[2] = 0xff;
    mcs_set[3] = 0xff;
    f.extend_from_slice(&mcs_set);
    f.extend_from_slice(&[0u8; 7]);

    // IE 191: VHT Capabilities (12 bytes) + IE 192: VHT Operation (5 bytes) for 5 GHz 160 MHz
    if let Some(center_seg0) = vht160_center_chan {
        // VHT Cap Info matches firmware `0x339b_79f6` (+160M bits[3:2]=01, SGI160 bit[6]=1)
        let vht_cap_info: u32 = 0x339b_79f6;
        f.push(191);
        f.push(12);
        f.extend_from_slice(&vht_cap_info.to_le_bytes());
        f.extend_from_slice(&[0xaa, 0xff, 0x00, 0x00, 0xaa, 0xff, 0x00, 0x20]);

        // VHT Operation: channel width = 1 (80/160), center0 = primary 80M center (42), center1 = 160M center (50)
        f.push(192);
        f.push(5);
        f.push(1); // 80/160 MHz VHT op width
        f.push(42); // seg0 for ch 36 primary 80 MHz
        f.push(center_seg0); // seg1 = ch 50 (5250 MHz 160 MHz center)
        f.extend_from_slice(&[0x00, 0x00]); // Basic VHT-MCS
    }

    // IE 255 / Ext Tag 35: 802.11ax HE Capabilities (22 bytes payload after ext tag)
    f.push(255);
    f.push(22);
    f.push(35); // Ext Tag: HE Capabilities
    let he_mac_cap: [u8; 6] = [0x01, 0x08, 0x1a, 0x00, 0x00, 0x00];
    let he_phy_cap: [u8; 11] = [
        0x0c, // 160 MHz + 40/80 MHz in 5 GHz supported
        0x30, 0x20, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let he_mcs_80: [u8; 4] = [0xaa, 0xff, 0xaa, 0xff];
    f.extend_from_slice(&he_mac_cap);
    f.extend_from_slice(&he_phy_cap);
    f.extend_from_slice(&he_mcs_80);

    // IE 255 / Ext Tag 36: 802.11ax HE Operation (7 bytes payload after ext tag)
    f.push(255);
    f.push(7);
    f.push(36); // Ext Tag: HE Operation
    f.extend_from_slice(&[0xf4, 0x3f, 0x00]); // HE Op Params
    f.push(bss_color & 0x3f); // BSS Color Info
    f.extend_from_slice(&[0xfc, 0xff]); // Basic HE-MCS & NSS set

    f
}

/// Decoded summary of an 802.11ax Beacon captured on the virtual air medium.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBeacon {
    pub frame_ctl: u16,
    pub bssid: [u8; 6],
    pub ssid: String,
    pub primary_channel: u8,
    pub has_vht_160_cap: bool,
    pub vht_op_center_seg1: Option<u8>,
    pub has_he_cap: bool,
    pub he_bss_color: Option<u8>,
    pub fcs_valid: bool,
}

/// Parse and validate an over-the-air 802.11ax Beacon (including 4-byte FCS).
pub fn decode_captured_beacon(frame_with_fcs: &[u8]) -> SimResult<DecodedBeacon> {
    if frame_with_fcs.len() < 40 {
        return Err(SimError::Protocol {
            context: "decode_captured_beacon",
            detail: format!("beacon too short: {} bytes", frame_with_fcs.len()),
        });
    }
    let fcs_valid = verify_ieee80211_fcs(frame_with_fcs);
    let body = &frame_with_fcs[..frame_with_fcs.len() - 4];

    let frame_ctl = u16::from_le_bytes([body[0], body[1]]);
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&body[16..22]);

    let mut ssid = String::new();
    let mut primary_channel = 0u8;
    let mut has_vht_160_cap = false;
    let mut vht_op_center_seg1 = None;
    let mut has_he_cap = false;
    let mut he_bss_color = None;

    let mut off = 36usize; // 24B MAC hdr + 12B fixed beacon params
    while off + 2 <= body.len() {
        let elem_id = body[off];
        let elem_len = body[off + 1] as usize;
        off += 2;
        if off + elem_len > body.len() {
            return Err(SimError::Protocol {
                context: "decode_captured_beacon",
                detail: format!("truncated IE id={elem_id} len={elem_len}"),
            });
        }
        let val = &body[off..off + elem_len];
        match elem_id {
            0 => {
                ssid = String::from_utf8_lossy(val).into_owned();
            }
            3 => {
                if !val.is_empty() {
                    primary_channel = val[0];
                }
            }
            191 => {
                if val.len() >= 4 {
                    let cap = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                    let sup_bw = (cap >> 2) & 0x3;
                    let sgi160 = (cap >> 6) & 0x1;
                    has_vht_160_cap = sup_bw >= 1 && sgi160 == 1;
                }
            }
            192 => {
                if val.len() >= 3 {
                    vht_op_center_seg1 = Some(val[2]);
                }
            }
            255 if !val.is_empty() => {
                let ext_id = val[0];
                if ext_id == 35 && val.len() >= 18 {
                    has_he_cap = true;
                } else if ext_id == 36 && val.len() >= 5 {
                    he_bss_color = Some(val[4] & 0x3f);
                }
            }
            _ => {}
        }
        off += elem_len;
    }

    Ok(DecodedBeacon {
        frame_ctl,
        bssid,
        ssid,
        primary_channel,
        has_vht_160_cap,
        vht_op_center_seg1,
        has_he_cap,
        he_bss_color,
        fcs_valid,
    })
}

/// Virtual Wi-Fi 6 phone client generating authentic 802.11 Management frames (with FCS).
#[derive(Debug, Clone)]
pub struct VirtualWifi6Client {
    pub sta_mac: [u8; 6],
    seq_num: u16,
}

impl VirtualWifi6Client {
    /// Construct a virtual Wi-Fi 6 phone station with MAC address `sta_mac`.
    pub const fn new(sta_mac: [u8; 6]) -> Self {
        Self {
            sta_mac,
            seq_num: 1,
        }
    }

    fn next_seq_ctrl(&mut self) -> u16 {
        let s = (self.seq_num & 0x0fff) << 4;
        self.seq_num = self.seq_num.wrapping_add(1);
        s
    }

    fn append_fcs(mut frame: Vec<u8>) -> Vec<u8> {
        let fcs = ieee80211_crc32(&frame);
        frame.extend_from_slice(&fcs.to_le_bytes());
        frame
    }

    /// Build an 802.11 Probe Request (`FC = 0x0040`) with SSID, Rates, and HE Capabilities + FCS.
    pub fn build_probe_req(&mut self, ap_bssid: [u8; 6], ssid: &str) -> Vec<u8> {
        let mut f = Vec::with_capacity(96);
        f.extend_from_slice(&0x0040u16.to_le_bytes()); // Probe Request
        f.extend_from_slice(&0x0000u16.to_le_bytes());
        f.extend_from_slice(&ap_bssid);
        f.extend_from_slice(&self.sta_mac);
        f.extend_from_slice(&ap_bssid);
        f.extend_from_slice(&self.next_seq_ctrl().to_le_bytes());

        // SSID IE
        f.push(0x00);
        f.push(ssid.len().min(32) as u8);
        f.extend_from_slice(&ssid.as_bytes()[..ssid.len().min(32)]);

        // Supported Rates IE
        f.push(0x01);
        f.push(4);
        f.extend_from_slice(&[0x0c, 0x18, 0x30, 0x60]);

        // HE Capabilities IE (Ext Tag 35)
        f.push(255);
        f.push(22);
        f.push(35);
        f.extend_from_slice(&[0x01, 0x08, 0x1a, 0x00, 0x00, 0x00]);
        f.extend_from_slice(&[0x0c, 0x30, 0x20, 0x02, 0, 0, 0, 0, 0, 0, 0]);
        f.extend_from_slice(&[0xfa, 0xff, 0xfa, 0xff]);

        Self::append_fcs(f)
    }

    /// Build an 802.11 Authentication frame (`FC = 0x00b0`, Open System / seq 1) + FCS.
    pub fn build_auth_req(&mut self, ap_bssid: [u8; 6]) -> Vec<u8> {
        let mut f = Vec::with_capacity(48);
        f.extend_from_slice(&0x00b0u16.to_le_bytes()); // Authentication
        f.extend_from_slice(&0x013au16.to_le_bytes()); // Duration
        f.extend_from_slice(&ap_bssid);
        f.extend_from_slice(&self.sta_mac);
        f.extend_from_slice(&ap_bssid);
        f.extend_from_slice(&self.next_seq_ctrl().to_le_bytes());

        f.extend_from_slice(&0x0000u16.to_le_bytes()); // Auth Algo: Open System
        f.extend_from_slice(&0x0001u16.to_le_bytes()); // Auth Seq: 1
        f.extend_from_slice(&0x0000u16.to_le_bytes()); // Status Code: Success

        Self::append_fcs(f)
    }

    /// Build an 802.11 Association Request (`FC = 0x0000`) with SSID, RSN, VHT160, and HE Caps + FCS.
    pub fn build_assoc_req(&mut self, ap_bssid: [u8; 6], ssid: &str) -> Vec<u8> {
        let mut f = Vec::with_capacity(140);
        f.extend_from_slice(&0x0000u16.to_le_bytes()); // Assoc Request
        f.extend_from_slice(&0x013au16.to_le_bytes());
        f.extend_from_slice(&ap_bssid);
        f.extend_from_slice(&self.sta_mac);
        f.extend_from_slice(&ap_bssid);
        f.extend_from_slice(&self.next_seq_ctrl().to_le_bytes());

        // Fixed Assoc Req fields: Capability Info (2B) + Listen Interval (2B)
        f.extend_from_slice(&0x1411u16.to_le_bytes());
        f.extend_from_slice(&0x000au16.to_le_bytes());

        // SSID IE
        f.push(0x00);
        f.push(ssid.len().min(32) as u8);
        f.extend_from_slice(&ssid.as_bytes()[..ssid.len().min(32)]);

        // Supported Rates
        f.push(0x01);
        f.push(4);
        f.extend_from_slice(&[0x8c, 0x12, 0x98, 0x24]);

        // VHT Capabilities (160 MHz capable phone)
        f.push(191);
        f.push(12);
        f.extend_from_slice(&0x339b_79f6u32.to_le_bytes());
        f.extend_from_slice(&[0xfa, 0xff, 0x00, 0x00, 0xfa, 0xff, 0x00, 0x20]);

        // HE Capabilities (Wi-Fi 6 phone)
        f.push(255);
        f.push(22);
        f.push(35);
        f.extend_from_slice(&[0x01, 0x08, 0x1a, 0x00, 0x00, 0x00]);
        f.extend_from_slice(&[0x0c, 0x30, 0x20, 0x02, 0, 0, 0, 0, 0, 0, 0]);
        f.extend_from_slice(&[0xfa, 0xff, 0xfa, 0xff]);

        Self::append_fcs(f)
    }
}

// ============================================================================
// Linux `ath11k` WMI_MGMT_RX_EVENTID (0x0000_7001) Wire Encoder & Validator
// ============================================================================

/// Metadata carried in `WMI_TAG_MGMT_RX_HDR (0x002c)` (68 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WmiMgmtRxMeta {
    pub pdev_id: u32,
    pub channel: u32,
    pub freq_mhz: u32,
    pub rssi_dbm: i32,
    pub snr_db: i32,
    pub rate_kbps: u32,
    pub phy_mode: u32,
    pub tsf_l32: u32,
    pub tsf_u32: u32,
}

/// Encode an exact HTC + `WMI_MGMT_RX_EVENTID (0x0000_7001)` wire message matching
/// `firmware/q6-fw/src/htc_wmi_htt.rs::send_wmi_mgmt_rx` and Linux `ath11k`.
pub fn encode_wmi_mgmt_rx_event(meta: &WmiMgmtRxMeta, frame_no_fcs: &[u8]) -> SimResult<Vec<u8>> {
    if frame_no_fcs.len() < 24 || frame_no_fcs.len() > 2048 {
        return Err(SimError::Protocol {
            context: "encode_wmi_mgmt_rx_event",
            detail: format!("invalid mgmt frame len {}", frame_no_fcs.len()),
        });
    }
    let frame_len = frame_no_fcs.len();
    let padded_len = (frame_len + 3) & !3;
    let fixed_overhead = HTC_HDR_SIZE + 4 + 4 + WMI_MGMT_RX_HDR_LEN + 4;
    let total_len = fixed_overhead + padded_len;
    let mut buf = vec![0u8; total_len];

    // 8B HTC header (`eid = EP_WMI0 = 2`, `payload_len = total_len - 8`)
    let htc_w0 = u32::from(EP_WMI0) | (((total_len - HTC_HDR_SIZE) as u32) << 16);
    buf[0..4].copy_from_slice(&htc_w0.to_le_bytes());
    buf[4..8].copy_from_slice(&0u32.to_le_bytes());

    // 4B WMI Event ID (`0x0000_7001`)
    buf[8..12].copy_from_slice(&WMI_MGMT_RX_EVENTID.to_le_bytes());

    // TLV 1: WMI_TAG_MGMT_RX_HDR (0x002c), len = 68 bytes
    let tlv1_hdr = (u32::from(WMI_TAG_MGMT_RX_HDR) << 16) | (WMI_MGMT_RX_HDR_LEN as u32);
    buf[12..16].copy_from_slice(&tlv1_hdr.to_le_bytes());

    // Exact upstream Linux `ath11k.ko` (`pull_mgmt_rx_params_tlv` `.text + 0x678c..0x6798`,
    // `struct wmi_mgmt_rx_hdr`, 68 B):
    // +0x00 = channel (IEEE 1..14 / 36..165), +0x1c = rssi, +0x24 = tsf,
    // +0x28..+0x34 = rssi_ctl[0..3], +0x3c = pdev_id (1 = 5 GHz, 2 = 2.4 GHz),
    // +0x40 = chan_freq (MHz, e.g. 5180 / 2412).
    let hdr_words: [u32; 17] = [
        meta.channel,
        meta.snr_db as u32,
        meta.rate_kbps,
        meta.phy_mode,
        frame_len as u32,
        0, // status = OK
        0, // flags = 0
        meta.rssi_dbm as u32,
        0, // tsf_delta
        meta.tsf_l32,
        meta.snr_db as u32,
        meta.snr_db as u32,
        meta.snr_db as u32,
        meta.snr_db as u32,
        meta.tsf_u32,
        meta.pdev_id,
        meta.freq_mhz,
    ];
    let mut off = 16usize;
    for w in hdr_words {
        buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
        off += 4;
    }

    // TLV 2: WMI_TAG_ARRAY_BYTE (0x0011) — 4-byte-aligned `padded_len` required by Linux
    // `ath11k_wmi_tlv_iter` (exact unpadded `frame_len` is carried in `wmi_mgmt_rx_hdr.buf_len`).
    let tlv2_hdr = (u32::from(WMI_TAG_ARRAY_BYTE) << 16) | (padded_len as u32);
    buf[off..off + 4].copy_from_slice(&tlv2_hdr.to_le_bytes());
    off += 4;
    buf[off..off + frame_len].copy_from_slice(frame_no_fcs);

    Ok(buf)
}

/// Decoded & strictly validated Linux `ath11k` `WMI_MGMT_RX_EVENTID (0x0000_7001)` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWmiMgmtRxEvent {
    pub htc_eid: u8,
    pub event_id: u32,
    pub meta: WmiMgmtRxMeta,
    pub frame_no_fcs: Vec<u8>,
}

/// Strictly validate every byte, header, TLV tag/length, alignment, and padding of an
/// HTC + `WMI_MGMT_RX_EVENTID (0x0000_7001)` buffer against Linux `ath11k` rules.
pub fn validate_wmi_mgmt_rx_event(wire: &[u8]) -> SimResult<ValidatedWmiMgmtRxEvent> {
    let min_len = HTC_HDR_SIZE + 4 + 4 + WMI_MGMT_RX_HDR_LEN + 4 + 24;
    if wire.len() < min_len || !wire.len().is_multiple_of(4) {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!("invalid wire length {}", wire.len()),
        });
    }

    let read_u32 =
        |o: usize| -> u32 { u32::from_le_bytes([wire[o], wire[o + 1], wire[o + 2], wire[o + 3]]) };

    let htc_w0 = read_u32(0);
    let htc_eid = (htc_w0 & 0xff) as u8;
    let htc_payload_len = ((htc_w0 >> 16) & 0xffff) as usize;
    if htc_eid != EP_WMI0 {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!("expected HTC EP_WMI0 ({EP_WMI0}), got {htc_eid}"),
        });
    }
    if htc_payload_len != wire.len() - HTC_HDR_SIZE {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!(
                "HTC payload_len {htc_payload_len} != actual {}",
                wire.len() - HTC_HDR_SIZE
            ),
        });
    }

    let event_id = read_u32(8);
    if event_id != WMI_MGMT_RX_EVENTID {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!(
                "expected WMI_MGMT_RX_EVENTID 0x{WMI_MGMT_RX_EVENTID:08x}, got 0x{event_id:08x}"
            ),
        });
    }

    // Validate TLV 1: tag 0x002c, len 68
    let tlv1 = read_u32(12);
    let tlv1_tag = (tlv1 >> 16) as u16;
    let tlv1_len = (tlv1 & 0xffff) as usize;
    if tlv1_tag != WMI_TAG_MGMT_RX_HDR || tlv1_len != WMI_MGMT_RX_HDR_LEN {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!(
                "TLV1 mismatch: tag=0x{tlv1_tag:04x} len={tlv1_len} (expected 0x002c / 68)"
            ),
        });
    }

    let channel = read_u32(16);
    let snr_db = read_u32(20) as i32;
    let rate_kbps = read_u32(24);
    let phy_mode = read_u32(28);
    let buf_len = read_u32(32) as usize;
    let status = read_u32(36);
    let rssi_dbm = read_u32(44) as i32;
    let tsf_l32 = read_u32(52);
    let tsf_u32 = read_u32(72);
    let pdev_id = read_u32(76);
    let freq_mhz = read_u32(80);
    let expected_channel = if (2412..=2472).contains(&freq_mhz) {
        (freq_mhz - 2407) / 5
    } else if freq_mhz == 2484 {
        14
    } else if (5000..=5900).contains(&freq_mhz) {
        (freq_mhz - 5000) / 5
    } else {
        0
    };
    if pdev_id == 0 || pdev_id > 3 {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!("invalid pdev_id {pdev_id} at wmi_mgmt_rx_hdr +0x3c"),
        });
    }
    if expected_channel != 0 && channel != expected_channel {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!(
                "channel {channel} != expected {expected_channel} for freq {freq_mhz} MHz"
            ),
        });
    }

    if status != 0 {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!("unexpected non-zero RX status {status}"),
        });
    }
    if pdev_id == 0 || pdev_id > 3 {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!("pdev_id must be 1-based (1..=3), got {pdev_id}"),
        });
    }

    // Validate TLV 2: tag 0x0011, 4-byte-aligned `padded_len = (buf_len + 3) & !3`
    // matching Linux `ath11k_wmi_tlv_iter` exact framing rules.
    let padded_len = (buf_len + 3) & !3;
    let tlv2 = read_u32(84);
    let tlv2_tag = (tlv2 >> 16) as u16;
    let tlv2_len = (tlv2 & 0xffff) as usize;
    if tlv2_tag != WMI_TAG_ARRAY_BYTE || tlv2_len != padded_len || !tlv2_len.is_multiple_of(4) {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!(
                "TLV2 mismatch: tag=0x{tlv2_tag:04x} len={tlv2_len} (expected 0x0011 / 4B-aligned {padded_len} for buf_len={buf_len})"
            ),
        });
    }

    if 88 + padded_len != wire.len() {
        return Err(SimError::Protocol {
            context: "validate_wmi_mgmt_rx_event",
            detail: format!("wire len {} != expected {}", wire.len(), 88 + padded_len),
        });
    }

    // Verify all trailing alignment pad bytes are 0.
    let mut p = 88 + buf_len;
    while p < wire.len() {
        if wire[p] != 0 {
            return Err(SimError::Protocol {
                context: "validate_wmi_mgmt_rx_event",
                detail: format!("non-zero TLV padding byte at offset {p}"),
            });
        }
        p += 1;
    }

    Ok(ValidatedWmiMgmtRxEvent {
        htc_eid,
        event_id,
        meta: WmiMgmtRxMeta {
            pdev_id,
            channel,
            freq_mhz,
            rssi_dbm,
            snr_db,
            rate_kbps,
            phy_mode,
            tsf_l32,
            tsf_u32,
        },
        frame_no_fcs: wire[88..88 + buf_len].to_vec(),
    })
}

// ============================================================================
// Virtual Over-the-Air IPQ8074 System Simulator
// ============================================================================

/// Captured frame transmitted onto the virtual RF air medium.
#[derive(Debug, Clone)]
pub struct AirTxCapture {
    pub mac: WmacId,
    pub freq_mhz: u16,
    pub bw_mhz: u16,
    pub schedule_id: u32,
    pub frame_with_fcs: Vec<u8>,
}

/// Result of Q6 -> Cortex-M3 PCSS boot + Ring 0/1 IPC ping on one PHY.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimM3BootOutcome {
    pub phy: PhyId,
    pub dma_bytes_copied: u64,
    pub alive: bool,
    pub opcode1_pong: u32,
    pub opcode2_pong: u32,
}

/// Parameters for installing a 128-byte [`HwPeerEntry`] key into DDR + flushing `CRYPTO`.
#[derive(Debug, Clone, Copy)]
pub struct PeerKeyInstallReq<'a> {
    pub slot: u16,
    pub peer_mac: [u8; 6],
    pub vdev_id: u8,
    pub cipher: HwCipherType,
    pub key_id: u8,
    pub pairwise: bool,
    pub key_bytes: &'a [u8],
}

/// Complete report from running a full end-to-end local IPQ8074 OTA simulation.
#[derive(Debug, Clone)]
pub struct FullOtaSimReport {
    pub bdf_sections_count: usize,
    pub bdf_5g_tpc_agc: BdfTpcAgcParams,
    pub bdf_2g_tpc_agc: BdfTpcAgcParams,
    pub m3_phya0: SimM3BootOutcome,
    pub m3_phyb: SimM3BootOutcome,
    pub umac_status: UmacInitStatus,
    pub phya0_bringup: MinimalBringUpReport,
    pub phyb_bringup: MinimalBringUpReport,
    pub pll_5g_160m: PllConfig,
    pub pll_2g_ch6: PllConfig,
    pub tx_status: HwschStatusSummary,
    pub captured_beacon: DecodedBeacon,
    pub rx_mgmt_events: Vec<ValidatedWmiMgmtRxEvent>,
    pub crypto_flushes_wmac0: u32,
}

/// Full local IPQ8074 WCSS + Virtual Air Medium simulator.
pub struct OtaSystemSim {
    pub bus: WcssSimBus,
    pub air_captures: Vec<AirTxCapture>,
    hwsch_bcn_hp: [u16; 2],
    hwsch_status_tp: [u16; 2],
    hwsch_status_hw_hp: [u16; 2],
    rx_local_hp: [u16; 2],
    rx_local_hw_tp: [u16; 2],
    rx_fw_dest_hw_hp: [u16; 2],
    rx_fw_dest_tp: [u16; 2],
    active_freq_mhz: [u16; 2],
    active_bw_mhz: [u16; 2],
}

impl Default for OtaSystemSim {
    fn default() -> Self {
        Self::new()
    }
}

impl OtaSystemSim {
    /// Create a fresh local IPQ8074 OTA simulation harness.
    pub fn new() -> Self {
        let mut bus = WcssSimBus::new();
        bus.seed_host_umac_rings();
        Self {
            bus,
            air_captures: Vec::new(),
            hwsch_bcn_hp: [0; 2],
            hwsch_status_tp: [0; 2],
            hwsch_status_hw_hp: [0; 2],
            rx_local_hp: [0; 2],
            rx_local_hw_tp: [0; 2],
            rx_fw_dest_hw_hp: [0; 2],
            rx_fw_dest_tp: [0; 2],
            active_freq_mhz: [5180, 2437],
            active_bw_mhz: [160, 20],
        }
    }

    fn mac_idx(mac: WmacId) -> usize {
        match mac {
            WmacId::Wmac0 => 0,
            WmacId::Wmac2 => 1,
            WmacId::Wmac1 => 0,
        }
    }

    /// Stage a valid Cortex-M3 firmware image (from real `m3_fw.b02` or synthetic Thumb-2 vectors)
    /// into simulated DDR `SIM_M3_DDR_BASE`, DMA-copy via `PCSS_DMAC0`, release reset, and
    /// verify Ring 0/1 inline IPC `0x0000_A6A6` responses for both opcode `1` and opcode `2`.
    pub fn boot_and_ping_m3(
        &mut self,
        phy: PhyId,
        m3_image_opt: Option<&[u8]>,
    ) -> SimResult<SimM3BootOutcome> {
        let mut img = vec![0u8; SIM_M3_IMAGE_SIZE as usize];
        if let Some(real_img) = m3_image_opt {
            let n = real_img.len().min(img.len());
            img[..n].copy_from_slice(&real_img[..n]);
        } else {
            // Minimal valid ARM Cortex-M3 Thumb-2 vector table (`SP = 0x4fff0`, `Reset = 0x401`).
            img[0..4].copy_from_slice(&0x0004_fff0u32.to_le_bytes());
            img[4..8].copy_from_slice(&0x0000_0401u32.to_le_bytes());
        }
        self.bus.ddr_write_bytes(SIM_M3_DDR_BASE, &img);

        let phy_base = phy.phys_base();
        let dmac = phy_base + PCSS_DMAC0_OFF;

        // 1. Hold M3 in reset & enable PDMEM (`PCSS+0x10 = 0x41`).
        RegIo::write32(&mut self.bus, phy_base + PCSS_M3_CTRL_OFF, 0x0000_0041);

        // 2. Chunked `PCSS_DMAC0` copy (`0x7f80`-byte chunks matching `m3_loader.rs`).
        const DMAC_MAX_CHUNK: u32 = 0x7f80;
        let mut offset = 0u32;
        while offset < SIM_M3_IMAGE_SIZE {
            let chunk = (SIM_M3_IMAGE_SIZE - offset).min(DMAC_MAX_CHUNK);
            let qwords = (chunk + 7) >> 3;
            let ctrl = ((qwords & 0x0fff) << 20) | 0x0000_0a01;

            RegIo::write32(
                &mut self.bus,
                dmac + DMAC_SRC_LO_OFF,
                SIM_M3_DDR_BASE + offset,
            );
            RegIo::write32(&mut self.bus, dmac + DMAC_SRC_HI_OFF, 0x0000_0020);
            RegIo::write32(&mut self.bus, dmac + DMAC_DST_LO_OFF, offset);
            RegIo::write32(&mut self.bus, dmac + DMAC_DST_HI_OFF, 0);
            RegIo::write32(&mut self.bus, dmac + DMAC_CTRL_OFF, ctrl);
            RegIo::write32(&mut self.bus, dmac + DMAC_EN_OFF, 1);
            RegIo::write32(&mut self.bus, dmac + DMAC_GO_OFF, 1);
            if RegIo::read32(&self.bus, dmac + DMAC_GO_OFF) != 0 {
                return Err(SimError::Protocol {
                    context: "boot_and_ping_m3",
                    detail: format!("PCSS_DMAC0 GO did not clear on {phy:?}"),
                });
            }
            RegIo::write32(&mut self.bus, dmac + DMAC_EN_OFF, 0);
            offset += chunk;
        }

        // 3. Initialize shared PDMEM header & release M3 reset.
        RegIo::write32(
            &mut self.bus,
            phy_base + PDMEM_IPC_MAGIC_OFF,
            IPC_MAGIC_EXPECTED,
        );
        RegIo::write32(
            &mut self.bus,
            phy_base + PDMEM_IPC_RING_DIR_OFF,
            PDMEM_IPC_RING_ARENA_OFF,
        );
        RegIo::write32(&mut self.bus, phy_base + PDMEM_BOOT_STATUS_OFF, 0);
        RegIo::write32(&mut self.bus, phy_base + PDMEM_FEATURE_MASK_OFF, 1);

        let ctrl = RegIo::read32(&self.bus, phy_base + PCSS_M3_CTRL_OFF);
        RegIo::write32(
            &mut self.bus,
            phy_base + PCSS_M3_CTRL_OFF,
            ctrl | (1 << 7) | (1 << 1) | (1 << 8),
        );

        let boot_st = RegIo::read32(&self.bus, phy_base + PDMEM_BOOT_STATUS_OFF);
        let alive = (boot_st & 0x01) != 0;
        if !alive {
            return Err(SimError::Protocol {
                context: "boot_and_ping_m3",
                detail: format!("M3 on {phy:?} failed to report alive (status=0x{boot_st:x})"),
            });
        }

        // 4. Execute Ring 0 -> Ring 1 inline IPC pings for opcode 1 AND opcode 2.
        let op1 = self.send_m3_ring0_ipc(phy, 1)?;
        let op2 = self.send_m3_ring0_ipc(phy, 2)?;
        if op1 != IPC_PONG_VALUE || op2 != IPC_PONG_VALUE {
            return Err(SimError::Protocol {
                context: "boot_and_ping_m3",
                detail: format!(
                    "M3 IPC pong mismatch on {phy:?}: op1=0x{op1:08x}, op2=0x{op2:08x}"
                ),
            });
        }

        Ok(SimM3BootOutcome {
            phy,
            dma_bytes_copied: self.bus.m3_state(phy).dma_bytes_copied,
            alive,
            opcode1_pong: op1,
            opcode2_pong: op2,
        })
    }

    fn send_m3_ring0_ipc(&mut self, phy: PhyId, opcode: u8) -> SimResult<u32> {
        let phy_base = phy.phys_base();
        let dir = phy_base + PDMEM_IPC_RING_ARENA_OFF;
        let num_rings = RegIo::read32(&self.bus, dir + DIR_NUM_RINGS_OFF);
        if num_rings < 2 {
            return Err(SimError::Protocol {
                context: "send_m3_ring0_ipc",
                detail: format!("unexpected M3 IPC ring count {num_rings}"),
            });
        }

        let r0 = phy_base + RegIo::read32(&self.bus, dir + DIR_RING_DESC_OFF_BASE);
        let r1 = phy_base + RegIo::read32(&self.bus, dir + DIR_RING_DESC_OFF_BASE + 4);
        if RegIo::read32(&self.bus, r0 + DESC_INITIALIZED) == 0
            || RegIo::read32(&self.bus, r1 + DESC_INITIALIZED) == 0
        {
            return Err(SimError::Protocol {
                context: "send_m3_ring0_ipc",
                detail: "Ring 0/1 not initialized".to_string(),
            });
        }

        let r0_cap = RegIo::read32(&self.bus, r0 + DESC_NUM_ENTRIES);
        let r1_cap = RegIo::read32(&self.bus, r1 + DESC_NUM_ENTRIES);
        let r0_buf = phy_base + RegIo::read32(&self.bus, r0 + DESC_BUF_OFFSET);
        let r1_buf = phy_base + RegIo::read32(&self.bus, r1 + DESC_BUF_OFFSET);

        let r1_rd = RegIo::read32(&self.bus, r1 + DESC_READ_IDX) % r1_cap;
        let r0_wr = RegIo::read32(&self.bus, r0 + DESC_WRITE_IDX) % r0_cap;
        let r0_slot = r0_buf + r0_wr * 8;

        RegIo::write32(&mut self.bus, r0_slot, u32::from(opcode) << 24);
        RegIo::write32(&mut self.bus, r0_slot + 4, 0);
        RegIo::write32(&mut self.bus, r0 + DESC_WRITE_IDX, (r0_wr + 1) % r0_cap);
        RegIo::write32(&mut self.bus, dir + DIR_IRQ_PENDING_BASE, 1);

        // Ring Q6 -> M3 doorbell (bit 2).
        RegIo::write32(&mut self.bus, phy_base + PCSS_Q6_TO_M3_IPC_OFF, 1 << 2);

        let r1_wr = RegIo::read32(&self.bus, r1 + DESC_WRITE_IDX) % r1_cap;
        if r1_wr == r1_rd {
            return Err(SimError::Protocol {
                context: "send_m3_ring0_ipc",
                detail: format!("M3 did not respond to opcode {opcode}"),
            });
        }

        let r1_slot = r1_buf + r1_rd * 8;
        let resp_w1 = RegIo::read32(&self.bus, r1_slot + 4);
        RegIo::write32(&mut self.bus, r1 + DESC_READ_IDX, (r1_rd + 1) % r1_cap);
        RegIo::write32(&mut self.bus, dir + DIR_IRQ_PENDING_BASE + 4, 0);
        Ok(resp_w1)
    }

    /// Initialize UMAC (`init_umac_datapath`) + LMAC (`WMAC0` 5G 160 MHz + `WMAC2` 2.4G 20 MHz)
    /// using verified stock SIFS/AMPI constants and rings strictly inside `0x4b94_8000..=0x4b97_ffff`.
    pub fn init_umac_and_lmacs(
        &mut self,
        mac_5g: [u8; 6],
        mac_2g: [u8; 6],
    ) -> SimResult<UmacInitStatus> {
        let umac_status = umac_lmac_hw::init_umac_datapath(
            &mut self.bus,
            u64::from(SIM_AST_DDR_BASE),
            SIM_AST_ENTRIES,
        )?;

        self.init_single_lmac(WmacId::Wmac0, true, mac_5g)?;
        self.init_single_lmac(WmacId::Wmac2, false, mac_2g)?;

        self.bus
            .verify_steady_state_safety()
            .map_err(SimError::Safety)?;

        Ok(umac_status)
    }

    fn init_single_lmac(&mut self, mac: WmacId, is_5ghz: bool, addr: [u8; 6]) -> SimResult<()> {
        let idx = Self::mac_idx(mac);
        let hwsch = HwschController::new(mac);
        hwsch.init_fes_scheduler(&mut self.bus, 0x030f);

        let bcn_cmd_ring = SIM_HWSCH_CMD_RING_BASE + (idx as u32) * SIM_HWSCH_CMD_RING_STRIDE;
        let status_ring = SIM_HWSCH_STATUS_RING_BASE + (idx as u32) * SIM_HWSCH_STATUS_RING_STRIDE;
        let status_shadow = SIM_HWSCH_STATUS_SHADOW_BASE + (idx as u32) * 16;

        hwsch.setup_cmd_ring(
            &mut self.bus,
            HWSCH_RING_BEACON,
            u64::from(bcn_cmd_ring),
            SIM_HWSCH_CMD_RING_ENTRIES,
            0,
        )?;
        hwsch.setup_status_ring(
            &mut self.bus,
            u64::from(status_ring),
            SIM_HWSCH_STATUS_RING_DWORDS,
            u64::from(status_shadow),
        );
        hwsch.set_edca_backoff_timer(&mut self.bus, 0, 15)?;
        hwsch.set_edca_backoff_timer(&mut self.bus, 1, 31)?;
        hwsch.set_edca_backoff_timer(&mut self.bus, 2, 7)?;
        hwsch.set_edca_backoff_timer(&mut self.bus, 3, 3)?;
        hwsch.configure_beacon_tsf_tbtt(&mut self.bus, TsfTimerId::Tsf1, 102_400, 102_400, 2_000);

        let sfm = SfmController::new(mac);
        let (sfm_done, sfm_avail) = sfm.init_sfm(&mut self.bus, SfmController::DEFAULT_INIT_POLLS);
        if !sfm_done || sfm_avail == 0 {
            return Err(SimError::Protocol {
                context: "init_single_lmac",
                detail: format!("SFM init failed on {mac:?}: done={sfm_done}, avail={sfm_avail}"),
            });
        }

        let rxpcu = RxPcuController::new(mac);
        rxpcu.enable_mib_counters_and_hwsch_clk(&mut self.bus);
        rxpcu.set_mac_and_bssid(&mut self.bus, addr, addr);
        let filters = [0xffff_ffffu32; 8];
        rxpcu.set_rx_filters(&mut self.bus, &filters);
        rxpcu.enable_selfgen_ack_ba_cts(&mut self.bus, 0x0000_0007, 0x0000_0001, 0x0000_0001);
        rxpcu.enable_ota_mgmt_rx(&mut self.bus, 0x0f);

        let txpcu = TxPcuController::new(mac);
        txpcu.configure_ota_tx(&mut self.bus, is_5ghz);
        txpcu.set_bss_color(&mut self.bus, if is_5ghz { 0x15 } else { 0x0a }, false);

        let crypto = CryptoController::new(mac);
        crypto.configure_global(&mut self.bus, false, 0x0001_0000);
        let _ = crypto.flush_key_cache(&mut self.bus, 16);

        let rxole = RxOleController::new(mac);
        rxole.configure_decap(&mut self.bus, OleTranslationMode::Ethernet, true, true);
        let rss_seed = [0x6d5a_56da, 0x255b_0ec2, 0x4167_253d, 0x43a3_8fb0];
        rxole.configure_toeplitz_rss(&mut self.bus, &rss_seed, 0x0000_000f);

        let txole = TxOleController::new(mac);
        txole.configure_encap(&mut self.bus, OleTranslationMode::Ethernet, true, true);

        // Program RXDMA0 LOCAL_PKT + FW_DEST rings strictly inside `0x4b96_0000..=0x4b97_ffff`.
        let rxdma = RxdmaController::new(mac);
        let local_ring = SIM_RXDMA_LOCAL_PKT_RING_BASE + (idx as u32) * SIM_RXDMA_RING_MAC_STRIDE;
        let fw_dest_ring = SIM_RXDMA_FW_DEST_RING_BASE + (idx as u32) * SIM_RXDMA_RING_MAC_STRIDE;
        let local_shadow = SIM_RXDMA_SHADOW_BASE + (idx as u32) * 16;
        let fw_dest_shadow = local_shadow + 8;

        rxdma.setup_ring(
            &mut self.bus,
            &RxdmaRingConfig {
                kind: RxdmaRingKind::LocalPkt,
                ring_id: 0,
                base_paddr: u64::from(local_ring),
                ring_size_dwords: SIM_RXDMA_RING_ENTRIES * 2,
                entry_size_dwords: 2,
                ptr_writeback_paddr: u64::from(local_shadow),
                misc_flags: 0x0000_0040,
            },
        );
        rxdma.setup_ring(
            &mut self.bus,
            &RxdmaRingConfig {
                kind: RxdmaRingKind::FwDest,
                ring_id: 1,
                base_paddr: u64::from(fw_dest_ring),
                ring_size_dwords: SIM_RXDMA_RING_ENTRIES * 8,
                entry_size_dwords: 8,
                ptr_writeback_paddr: u64::from(fw_dest_shadow),
                misc_flags: 0x0000_0040,
            },
        );
        rxdma.enable_rxdma0_local_fw_rx(&mut self.bus, SIM_RXDMA_BUF_SIZE);

        // Replenish `LOCAL_PKT` source descriptors pointing into `0x4b96_2000..`.
        let pool_base = SIM_RXDMA_LOCAL_BUF_BASE + (idx as u32) * SIM_RXDMA_LOCAL_BUF_POOL_STRIDE;
        let mut slot = 0u16;
        while slot < SIM_RXDMA_RING_ENTRIES - 1 {
            let buf_paddr = pool_base + u32::from(slot) * SIM_RXDMA_BUF_SIZE;
            let desc = RxLocalPktSrcDesc::new(u64::from(buf_paddr), u32::from(slot));
            let desc_addr = local_ring + u32::from(slot) * 8;
            self.bus.ddr_write_dma_checked(
                rxdma.ring_r0_base_lsb(RxdmaRingKind::LocalPkt),
                desc_addr,
                &desc.paddr_lo.to_le_bytes(),
            );
            self.bus.ddr_write_dma_checked(
                rxdma.ring_r0_base_lsb(RxdmaRingKind::LocalPkt),
                desc_addr + 4,
                &desc.paddr_hi_and_cookie.to_le_bytes(),
            );
            slot += 1;
        }
        let hp_dw = (SIM_RXDMA_RING_ENTRIES - 1) * 2;
        self.rx_local_hp[idx] = hp_dw;
        rxdma.write_ring_hp(&mut self.bus, RxdmaRingKind::LocalPkt, hp_dw);

        Ok(())
    }

    /// Submit a real 40-byte `HwschSchedulerCmd` + `0x5a4`-byte `cmd_type = 2` TX TLV Beacon
    /// on `mac`, execute the simulated `HWSCH -> PDG -> TXDMA -> PHY` hardware engine,
    /// drain the `HWSCH` Status Ring, and capture the transmitted Beacon on `air_captures`.
    pub fn submit_and_transmit_beacon(
        &mut self,
        mac: WmacId,
        vdev_id: u8,
        bssid: [u8; 6],
        beacon_no_fcs: &[u8],
    ) -> SimResult<(HwschStatusSummary, DecodedBeacon)> {
        let idx = Self::mac_idx(mac);
        let is_5ghz = mac != WmacId::Wmac2;
        let frame_paddr = SIM_BCN_FRAME_DDR_BASE + (idx as u32) * 0x0800;
        let tlv_paddr = SIM_TX_TLV_CHAIN_DDR_BASE + (idx as u32) * SIM_TX_TLV_STRIDE;

        self.bus
            .ddr_write_dma_checked(mac.phys_base(), frame_paddr, beacon_no_fcs);

        let params = HwschTxFrameParams {
            tlv_base_paddr: u64::from(tlv_paddr),
            frame_paddr: u64::from(frame_paddr),
            frame_len_no_fcs: beacon_no_fcs.len() as u16,
            ppdu_id: 1,
            ring_idx: HWSCH_RING_BEACON,
            mac_id: idx as u8,
            vdev_id,
            is_5ghz,
            is_beacon: true,
            no_ack: true,
            frame_ctl: 0x0080,
            seq_num: 1,
            ra_mac: [0xff; 6],
            ta_mac: bssid,
            tx_chain_mask: 0x0f,
            tx_power_half_dbm: 40,
        };

        let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
        let cmd = build_hwsch_cmd_type2_tx(&mut tlv_buf, &params)?;
        self.bus
            .ddr_write_dma_checked(mac.phys_base(), tlv_paddr, &tlv_buf);

        // Write the exact 40-byte `HwschSchedulerCmd` into the HWSCH CMD ring in DDR.
        let cmd_ring_base = SIM_HWSCH_CMD_RING_BASE + (idx as u32) * SIM_HWSCH_CMD_RING_STRIDE;
        let slot = self.hwsch_bcn_hp[idx] % SIM_HWSCH_CMD_RING_ENTRIES;
        let slot_paddr = cmd_ring_base + u32::from(slot) * 40;
        let cmd_words: [u32; 10] = [
            cmd.schedule_id,
            cmd.flags0,
            cmd.flags1,
            cmd.start_time_lo,
            cmd.start_time_hi,
            cmd.window_us,
            cmd.tlv_chain_paddr_lo,
            cmd.tlv_chain_paddr_hi_and_len,
            cmd.reserved0,
            cmd.reserved1,
        ];
        let mut cmd_bytes = [0u8; 40];
        for (i, w) in cmd_words.iter().enumerate() {
            cmd_bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        self.bus
            .ddr_write_dma_checked(mac.phys_base(), slot_paddr, &cmd_bytes);

        let next_hp = (slot + 1) % SIM_HWSCH_CMD_RING_ENTRIES;
        self.hwsch_bcn_hp[idx] = next_hp;

        let hwsch = HwschController::new(mac);
        hwsch.write_cmd_ring_hp(&mut self.bus, HWSCH_RING_BEACON, next_hp)?;

        // Execute simulated HWSCH -> PDG -> TXDMA -> PHY hardware fetch & OTA transmit.
        self.process_hwsch_kicks()?;

        // Drain the HWSCH Status Ring from DDR using `drain_hwsch_status_ring`.
        let status_ring_base =
            SIM_HWSCH_STATUS_RING_BASE + (idx as u32) * SIM_HWSCH_STATUS_RING_STRIDE;
        let status_hp = hwsch.read_status_ring_hp(&self.bus);
        let raw_status = self.bus.ddr_read_bytes(
            status_ring_base,
            (SIM_HWSCH_STATUS_RING_DWORDS as usize) * 4,
        );
        let mut dwords = Vec::with_capacity(SIM_HWSCH_STATUS_RING_DWORDS as usize);
        let mut i = 0usize;
        while i + 4 <= raw_status.len() {
            dwords.push(u32::from_le_bytes([
                raw_status[i],
                raw_status[i + 1],
                raw_status[i + 2],
                raw_status[i + 3],
            ]));
            i += 4;
        }
        let (new_tp, summary) =
            drain_hwsch_status_ring(&dwords, self.hwsch_status_tp[idx], status_hp);
        self.hwsch_status_tp[idx] = new_tp;
        hwsch.write_status_ring_tp(&mut self.bus, new_tp);

        let captured = match self.air_captures.last() {
            Some(c) => decode_captured_beacon(&c.frame_with_fcs)?,
            None => {
                return Err(SimError::Protocol {
                    context: "submit_and_transmit_beacon",
                    detail: "no frame captured on virtual air medium".to_string(),
                });
            }
        };

        Ok((summary, captured))
    }

    fn process_hwsch_kicks(&mut self) -> SimResult<()> {
        let kicks = self.bus.drain_hwsch_kicks();
        for kick in kicks {
            let idx = Self::mac_idx(kick.mac);
            let hwsch = HwschController::new(kick.mac);
            let ring_off = u32::from(kick.ring_idx) * 4;
            let ring_base = RegIo::read32(
                &self.bus,
                hwsch.reg(HwschController::CMD_RING_BASE_LSB_BASE + ring_off),
            );
            let ring_entries = RegIo::read32(
                &self.bus,
                hwsch.reg(HwschController::CMD_RING_SIZE_BASE + ring_off),
            ) as u16;
            if ring_base == 0 || ring_entries == 0 {
                return Err(SimError::Protocol {
                    context: "process_hwsch_kicks",
                    detail: "HWSCH CMD ring not configured".to_string(),
                });
            }

            let mut tp = hwsch.read_cmd_ring_tp(&self.bus, kick.ring_idx)?;
            while tp != kick.new_hp {
                let slot_paddr = ring_base + u32::from(tp) * 40;
                let schedule_id = self.bus.ddr_read_u32(slot_paddr);
                let flags0 = self.bus.ddr_read_u32(slot_paddr + 4);
                let tlv_paddr = self.bus.ddr_read_u32(slot_paddr + 24);
                if (flags0 & (1 << 22)) == 0 {
                    return Err(SimError::Protocol {
                        context: "process_hwsch_kicks",
                        detail: "HwschSchedulerCmd missing tlv_valid bit[22]".to_string(),
                    });
                }

                // Verify leading WIFISCH_CMD_BUFFER_START_E (0x07b) and trailing WIFISCH_CMD_END_E (0x183).
                let (start_tag, _, _) = decode_hw_tlv_header(self.bus.ddr_read_u32(tlv_paddr));
                let (end_tag, _, _) =
                    decode_hw_tlv_header(self.bus.ddr_read_u32(tlv_paddr + 0x47c));
                if start_tag != 0x07b || end_tag != 0x183 {
                    return Err(SimError::Protocol {
                        context: "process_hwsch_kicks",
                        detail: format!(
                            "unexpected TX TLV delimiters: start=0x{start_tag:03x}, end=0x{end_tag:03x}"
                        ),
                    });
                }

                // Follow TX_MSDU_LINK entry 0 at `tlv_paddr + 0x4fc + 0x08`.
                let entry0 = tlv_paddr + (HWSCH_CMD_TYPE2_MSDU_LINK_OFF as u32) + 0x08;
                let frame_paddr = self.bus.ddr_read_u32(entry0);
                let len_word = self.bus.ddr_read_u32(entry0 + 0x0c);
                let frame_len = ((len_word >> 3) & 0x3fff) as usize;

                let mut frame = self.bus.ddr_read_bytes(frame_paddr, frame_len);
                let fcs = ieee80211_crc32(&frame);
                frame.extend_from_slice(&fcs.to_le_bytes());

                self.air_captures.push(AirTxCapture {
                    mac: kick.mac,
                    freq_mhz: self.active_freq_mhz[idx],
                    bw_mhz: self.active_bw_mhz[idx],
                    schedule_id,
                    frame_with_fcs: frame,
                });

                // Emit FES end and scheduler command status
                // into the HWSCH Status Ring in DDR and advance hardware Status Ring HP.
                let status_base =
                    RegIo::read32(&self.bus, hwsch.reg(HwschController::STATUS_RING_BASE_LSB));
                let status_cap = RegIo::read32(
                    &self.bus,
                    hwsch.reg(HwschController::STATUS_RING_SIZE_DWORDS),
                ) as usize;
                let mut st_hp = self.hwsch_status_hw_hp[idx] as usize;

                // HAL_TX_FES_STATUS_END
                self.write_status_ring_dw(
                    status_base,
                    status_cap,
                    &mut st_hp,
                    hw_tlv_header(0x0c6, 40, 0),
                );
                let mut z = 0usize;
                while z < 10 {
                    self.write_status_ring_dw(status_base, status_cap, &mut st_hp, 0);
                    z += 1;
                }

                // HAL_SCHEDULER_COMMAND_STATUS, 12 dwords including the header
                self.write_status_ring_dw(
                    status_base,
                    status_cap,
                    &mut st_hp,
                    hw_tlv_header(0x0f9, 44, 0),
                );
                self.write_status_ring_dw(status_base, status_cap, &mut st_hp, schedule_id);
                self.write_status_ring_dw(
                    status_base,
                    status_cap,
                    &mut st_hp,
                    u32::from(kick.ring_idx) << 16,
                );
                for _ in 3..12 {
                    self.write_status_ring_dw(status_base, status_cap, &mut st_hp, 0);
                }

                self.hwsch_status_hw_hp[idx] = st_hp as u16;
                self.bus
                    .seed_reg(hwsch.reg(HwschController::R2_STATUS_RING_HP), st_hp as u32);

                tp = (tp + 1) % ring_entries;
                self.bus.seed_reg(
                    hwsch.reg(HwschController::R2_CMD_RING_TP_BASE + ring_off),
                    u32::from(tp),
                );
            }
        }
        Ok(())
    }

    fn write_status_ring_dw(&mut self, base: u32, cap_dw: usize, hp: &mut usize, word: u32) {
        let addr = base + ((*hp % cap_dw) as u32) * 4;
        self.bus.ddr_write_u32(addr, word);
        *hp = (*hp + 1) % cap_dw;
    }

    /// Inject a raw over-the-air 802.11 Management frame (with trailing 4-byte FCS) from a virtual
    /// Wi-Fi 6 client into `RXDMA0` `LOCAL_PKT` -> `FW_DEST`, then run the firmware RX parser
    /// (`parse_rxdma_local_pkt_buffer`) and emit + validate `WMI_MGMT_RX_EVENTID (0x0000_7001)`.
    pub fn inject_ota_rx_and_emit_wmi(
        &mut self,
        mac: WmacId,
        frame_with_fcs: &[u8],
        rssi_dbm: i8,
        tsf_l32: u32,
    ) -> SimResult<(ParsedRxMgmtFrame, ValidatedWmiMgmtRxEvent)> {
        if !verify_ieee80211_fcs(frame_with_fcs) {
            return Err(SimError::Protocol {
                context: "inject_ota_rx_and_emit_wmi",
                detail: "injected OTA frame failed IEEE 802.11 CRC-32 FCS verification".to_string(),
            });
        }

        let idx = Self::mac_idx(mac);
        let rxdma = RxdmaController::new(mac);
        let (local_ring_base, local_size_dw, _) =
            read_rxdma_ring_config(&self.bus, mac, RxdmaRingKind::LocalPkt);
        let (fw_dest_base, fw_dest_size_dw, _) =
            read_rxdma_ring_config(&self.bus, mac, RxdmaRingKind::FwDest);

        if local_ring_base == 0 || fw_dest_base == 0 || local_size_dw == 0 || fw_dest_size_dw == 0 {
            return Err(SimError::Protocol {
                context: "inject_ota_rx_and_emit_wmi",
                detail: "RXDMA0 LOCAL_PKT / FW_DEST ring not initialized".to_string(),
            });
        }

        // Smoking Gun #2: `RXPCU` requires non-zero `SFM_R0_AVAILABLE_BUFFERS` (`WMAC + 0x330c0`)
        // before it can buffer incoming MPDUs into Shared Frame Memory.
        let sfm_avail = SfmController::new(mac).read_avail_bufs(&self.bus);
        if sfm_avail == 0 {
            return Err(SimError::Protocol {
                context: "inject_ota_rx_and_emit_wmi",
                detail: "SFM_R0_AVAIL (WMAC+0x330c0) == 0; RXPCU dropped MPDU (run SfmController::init_sfm)".to_string(),
            });
        }

        // 1. Hardware pops one buffer from `LOCAL_PKT` source ring at `rx_local_hw_tp`
        //    (requires `HP != TP`, Smoking Gun #4).
        let local_hp_dw = rxdma.read_ring_hp(&self.bus, RxdmaRingKind::LocalPkt);
        let local_tp_dw = self.rx_local_hw_tp[idx];
        if local_hp_dw == local_tp_dw {
            return Err(SimError::Protocol {
                context: "inject_ota_rx_and_emit_wmi",
                detail: format!("LOCAL_PKT ring empty (HP == TP == {local_tp_dw})"),
            });
        }
        let src_desc_paddr = local_ring_base + u32::from(local_tp_dw) * 4;
        let buf_paddr_lo = self.bus.ddr_read_u32(src_desc_paddr);
        let buf_paddr_hi_cookie = self.bus.ddr_read_u32(src_desc_paddr + 4);
        let next_local_tp_dw = (local_tp_dw + 2) % local_size_dw;
        self.rx_local_hw_tp[idx] = next_local_tp_dw;
        let (_, local_tp_reg) = rxdma.ring_r2_hp_tp(RxdmaRingKind::LocalPkt);
        self.bus.seed_reg(local_tp_reg, u32::from(next_local_tp_dw));

        // 2. Hardware populates exact Hawkeye `RXDMA0` `LOCAL_PKT` metadata + raw frame + FCS.
        let mut pkt_buf = vec![0u8; SIM_RXDMA_BUF_SIZE as usize];
        let total_frame_len = frame_with_fcs.len();
        if rx_local_pkt_off::RX_PKT_HDR_ALT + total_frame_len > pkt_buf.len() {
            return Err(SimError::Protocol {
                context: "inject_ota_rx_and_emit_wmi",
                detail: "frame exceeds LOCAL_PKT 2048 B buffer".to_string(),
            });
        }
        // RX_ATTENTION_INFO1 (+0x0c): fcs_err (BIT(31)) = 0
        pkt_buf[rx_local_pkt_off::RX_ATTENTION_INFO1..rx_local_pkt_off::RX_ATTENTION_INFO1 + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        // RX_MSDU_START_INFO1 (+0x1c): raw length including 4B FCS
        pkt_buf[rx_local_pkt_off::RX_MSDU_START_INFO1..rx_local_pkt_off::RX_MSDU_START_INFO1 + 4]
            .copy_from_slice(&(total_frame_len as u32).to_le_bytes());
        // RX_MSDU_END_TSF (+0xd0): lower 32-bit TSF
        pkt_buf[rx_local_pkt_off::RX_MSDU_END_TSF..rx_local_pkt_off::RX_MSDU_END_TSF + 4]
            .copy_from_slice(&tsf_l32.to_le_bytes());
        // RX_MSDU_END_PHY_META (+0xd4): signed RSSI in byte 0
        pkt_buf[rx_local_pkt_off::RX_MSDU_END_PHY_META..rx_local_pkt_off::RX_MSDU_END_PHY_META + 4]
            .copy_from_slice(&u32::from(rssi_dbm as u8).to_le_bytes());
        // RX_MPDU_END_INFO1 (+0xec): 0
        pkt_buf[rx_local_pkt_off::RX_MPDU_END_INFO1..rx_local_pkt_off::RX_MPDU_END_INFO1 + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        // Raw 802.11 Management frame + 4B FCS at `+0x0114` (`RXDMA0 + 0x00d0 hi16 = rx_packet_offset`)
        pkt_buf
            [rx_local_pkt_off::RX_PKT_HDR_ALT..rx_local_pkt_off::RX_PKT_HDR_ALT + total_frame_len]
            .copy_from_slice(frame_with_fcs);

        self.bus
            .ddr_write_dma_checked(rxdma.rxdma0_base(), buf_paddr_lo, &pkt_buf);

        // 3. Hardware pushes 32-byte `RxFwDestDesc` into `FW_DEST` ring & advances R2 HP.
        let fw_hp_dw = self.rx_fw_dest_hw_hp[idx];
        let dst_desc_paddr = fw_dest_base + u32::from(fw_hp_dw) * 4;
        let dst_desc = RxFwDestDesc {
            buf_paddr_lo,
            buf_paddr_hi_and_cookie: buf_paddr_hi_cookie,
            rx_mpdu_info: [0; 2],
            rx_msdu_info: [total_frame_len as u32, 0],
            reserved: [0; 2],
        };
        let dst_words: [u32; 8] = [
            dst_desc.buf_paddr_lo,
            dst_desc.buf_paddr_hi_and_cookie,
            dst_desc.rx_mpdu_info[0],
            dst_desc.rx_mpdu_info[1],
            dst_desc.rx_msdu_info[0],
            dst_desc.rx_msdu_info[1],
            dst_desc.reserved[0],
            dst_desc.reserved[1],
        ];
        let mut dst_bytes = [0u8; 32];
        for (i, w) in dst_words.iter().enumerate() {
            dst_bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        self.bus
            .ddr_write_dma_checked(rxdma.rxdma0_base(), dst_desc_paddr, &dst_bytes);

        let next_fw_hp_dw = (fw_hp_dw + 8) % fw_dest_size_dw;
        self.rx_fw_dest_hw_hp[idx] = next_fw_hp_dw;
        let (fw_hp_reg, _) = rxdma.ring_r2_hp_tp(RxdmaRingKind::FwDest);
        self.bus.seed_reg(fw_hp_reg, u32::from(next_fw_hp_dw));

        // 4. Firmware pops `FW_DEST` entry, parses via `parse_rxdma_local_pkt_buffer` (strips 4B FCS).
        let read_hp = rxdma.read_ring_hp(&self.bus, RxdmaRingKind::FwDest);
        let cur_tp = self.rx_fw_dest_tp[idx];
        if read_hp == cur_tp {
            return Err(SimError::Protocol {
                context: "inject_ota_rx_and_emit_wmi",
                detail: "FW_DEST HP did not advance".to_string(),
            });
        }
        let popped_paddr = fw_dest_base + u32::from(cur_tp) * 4;
        let popped_buf_lo = self.bus.ddr_read_u32(popped_paddr);
        let popped_msdu_len = (self.bus.ddr_read_u32(popped_paddr + 16) & 0x3fff) as u16;
        let read_buf = self
            .bus
            .ddr_read_bytes(popped_buf_lo, SIM_RXDMA_BUF_SIZE as usize);

        let parsed = match parse_rxdma_local_pkt_buffer(&read_buf, popped_msdu_len) {
            Some(p) => p,
            None => {
                return Err(SimError::Protocol {
                    context: "parse_rxdma_local_pkt_buffer",
                    detail: "firmware RX parser rejected valid injected management frame"
                        .to_string(),
                });
            }
        };

        let next_tp = (cur_tp + 8) % fw_dest_size_dw;
        self.rx_fw_dest_tp[idx] = next_tp;
        rxdma.write_ring_tp(&mut self.bus, RxdmaRingKind::FwDest, next_tp);

        // 5. Build and validate exact Linux `ath11k` `WMI_MGMT_RX_EVENTID (0x0000_7001)`.
        let stripped_frame =
            &read_buf[parsed.payload_offset..parsed.payload_offset + parsed.frame_len_no_fcs];
        let freq_mhz = u32::from(self.active_freq_mhz[idx]);
        let channel = if freq_mhz >= 5000 {
            (freq_mhz - 5000) / 5
        } else {
            (freq_mhz - 2407) / 5
        };
        let meta = WmiMgmtRxMeta {
            pdev_id: if mac == WmacId::Wmac2 { 2 } else { 1 },
            channel,
            freq_mhz,
            rssi_dbm: parsed.rssi_dbm,
            snr_db: parsed.snr_db,
            rate_kbps: if mac == WmacId::Wmac2 { 1000 } else { 6000 },
            phy_mode: if mac == WmacId::Wmac2 { 1 } else { 0 },
            tsf_l32: parsed.tsf_l32,
            tsf_u32: 0,
        };
        let wire = encode_wmi_mgmt_rx_event(&meta, stripped_frame)?;
        let validated = validate_wmi_mgmt_rx_event(&wire)?;

        Ok((parsed, validated))
    }

    /// Install a 128-byte `HwPeerEntry` key (e.g. `Ccmp128` or `Gcmp256`) into the DDR peer
    /// table (`SIM_PEER_TABLE_DDR_BASE + slot * 128`), configure `CryptoController`, and execute
    /// a hardware key-cache flush.
    pub fn install_peer_key_and_flush(
        &mut self,
        mac: WmacId,
        req: &PeerKeyInstallReq<'_>,
    ) -> SimResult<HwPeerEntry> {
        let mut entry = HwPeerEntry::new_open(
            req.peer_mac,
            req.vdev_id,
            req.slot,
            req.slot & 0x0fff,
            req.slot & 0x0fff,
        );
        entry.install_key(req.cipher, req.key_id, req.pairwise, req.key_bytes)?;

        // Serialize the 128-byte `HwPeerEntry` into simulated DDR.
        let mut raw = [0u8; 128];
        raw[0..6].copy_from_slice(&entry.peer_mac);
        raw[6..8].copy_from_slice(&entry.ast_idx.to_le_bytes());
        raw[8] = entry.vdev_id;
        raw[9] = entry.key_type;
        raw[10] = entry.key_id;
        raw[11] = entry.flags;
        raw[12..14].copy_from_slice(&entry.sw_peer_id.to_le_bytes());
        raw[14..16].copy_from_slice(&entry.ast_hash.to_le_bytes());
        raw[32..64].copy_from_slice(&entry.key);
        raw[64..72].copy_from_slice(&entry.tx_pn);
        raw[72..80].copy_from_slice(&entry.rx_pn);

        let paddr = SIM_PEER_TABLE_DDR_BASE + u32::from(req.slot) * 128;
        self.bus
            .ddr_write_dma_checked(CryptoController::new(mac).phys_base(), paddr, &raw);

        let crypto = CryptoController::new(mac);
        crypto.configure_global(&mut self.bus, false, 0x0001_0000);
        let flushed = crypto.flush_key_cache(&mut self.bus, 16);
        if !flushed {
            return Err(SimError::Protocol {
                context: "install_peer_key_and_flush",
                detail: "CRYPTO key-cache flush did not complete".to_string(),
            });
        }

        Ok(entry)
    }

    /// Run the complete 7-stage end-to-end local IPQ8074 OTA simulation using a real BDF file
    /// from `unpacked/IPQ8074/hw2.0/board/` and optional real `m3_fw.b02`.
    pub fn run_full_e2e_simulation(
        &mut self,
        bdf_path: &Path,
        m3_b02_path: Option<&Path>,
    ) -> SimResult<FullOtaSimReport> {
        // Stage 1: Load real IPQ8074 BDF, verify XOR16 == 0xFFFF, stage to DDR, extract TPC/AGC.
        let bdf_raw = std::fs::read(bdf_path)?;
        if bdf_raw.len() != IPQ8074_BDF_SIZE {
            return Err(SimError::Protocol {
                context: "stage1_bdf",
                detail: format!("expected 128 KiB BDF, got {} bytes", bdf_raw.len()),
            });
        }
        let bdf = BdfImage::parse(&bdf_raw)?;
        self.bus.ddr_write_bytes(SIM_BDF_DDR_BASE, &bdf_raw);
        let bdf_5g_tpc_agc = BdfTpcAgcParams::from_bdf(&bdf, PhyId::PhyA0_5gHi)?;
        let bdf_2g_tpc_agc = BdfTpcAgcParams::from_bdf(&bdf, PhyId::PhyB_2g)?;

        // Stage 2: Q6 -> M3 PCSS_DMAC0 boot & Ring 0/1 0x0000_A6A6 IPC handshake on PHYA0 & PHYB.
        let m3_bytes = match m3_b02_path {
            Some(p) => Some(std::fs::read(p)?),
            None => None,
        };
        let m3_phya0 = self.boot_and_ping_m3(PhyId::PhyA0_5gHi, m3_bytes.as_deref())?;
        let m3_phyb = self.boot_and_ping_m3(PhyId::PhyB_2g, m3_bytes.as_deref())?;

        // Stage 3: UMAC + LMAC (WMAC0 5G + WMAC1 2.4G) hardware init with zero safety violations.
        let ap_mac_5g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
        let ap_mac_2g = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];
        let umac_status = self.init_umac_and_lmacs(ap_mac_5g, ap_mac_2g)?;

        // Stage 4: ZINC PLL_A/PLL_B lock + minimal RF bring-up + 5G 160 MHz ch 36 (center1=5250)
        //          & 2.4G ch 6 (2437 MHz) channel tuning + calibrated TXTD enable.
        let _ = ZincRfaClocks::init_dac_biases_and_lock_pll_a(
            &mut self.bus,
            rfa_clk_regs::DEFAULT_PLL_LOCK_POLLS,
        )?;
        let _ = ZincRfaClocks::switch_phyb_pll_b(
            &mut self.bus,
            true,
            rfa_clk_regs::DEFAULT_PLL_LOCK_POLLS,
        )?;

        let phya0_bringup = rf_cal::bring_up_phy_rf_minimal(
            &mut self.bus,
            PhyId::PhyA0_5gHi,
            5180,
            20,
            0x0f,
            Some(&bdf),
        )?;
        let phyb_bringup = rf_cal::bring_up_phy_rf_minimal(
            &mut self.bus,
            PhyId::PhyB_2g,
            2462,
            20,
            0x0f,
            Some(&bdf),
        )?;

        // Tune 5 GHz 160 MHz ch 36 (primary 5180 MHz, 160 MHz center1 = 5250 MHz).
        let pll_5g_160m = set_synth_channel(&mut self.bus, PhyId::PhyA0_5gHi, 5250, 160, 0x0f)?;
        self.active_freq_mhz[0] = 5180;
        self.active_bw_mhz[0] = 160;
        if pll_5g_160m.bw != ChannelBandwidth::Bw160 {
            return Err(SimError::Protocol {
                context: "stage4_pll_5g_160m",
                detail: "expected Bw160".to_string(),
            });
        }

        // Verify exact 2-step 160 MHz mode sequence `0x1400_0000 -> 0xb400_0000` in write history!
        let mode_hist = &self
            .bus
            .phy_state(PhyId::PhyA0_5gHi)
            .synth_mode_ctrl_history;
        let saw_160m_seq = mode_hist
            .windows(2)
            .any(|w| w[0] == 0x1400_0000 && w[1] == 0xb400_0000);
        if !saw_160m_seq {
            return Err(SimError::Protocol {
                context: "stage4_pll_5g_160m",
                detail: format!(
                    "missing 0x1400_0000 -> 0xb400_0000 160 MHz synth sequence (hist={mode_hist:x?})"
                ),
            });
        }

        // Tune 2.4 GHz ch 6 (2437 MHz, 20 MHz).
        let pll_2g_ch6 = set_synth_channel(&mut self.bus, PhyId::PhyB_2g, 2437, 20, 0x0f)?;
        self.active_freq_mhz[1] = 2437;
        self.active_bw_mhz[1] = 20;

        // Now that OLPC/BDF TPC & RXDCO cal are complete, calibrated TXTD enable passes with 0 violations!
        enable_txtd_and_phyrf_tx(&mut self.bus, PhyId::PhyA0_5gHi, 0x0f);
        enable_txtd_and_phyrf_tx(&mut self.bus, PhyId::PhyB_2g, 0x0f);

        // Stage 5: Real 40B `HwschSchedulerCmd` + TX TLV Beacon submission -> virtual air capture.
        let beacon_frame =
            build_80211ax_beacon_frame(ap_mac_5g, "ATH11K-RUST-AX160", 36, Some(50), 0x15, 1);
        let (tx_status, captured_beacon) =
            self.submit_and_transmit_beacon(WmacId::Wmac0, 0, ap_mac_5g, &beacon_frame)?;

        // Stage 6: Virtual Wi-Fi 6 phone Probe Req -> Auth -> Assoc Req -> RXDMA0 -> WMI_MGMT_RX_EVENTID.
        let mut phone = VirtualWifi6Client::new([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]);
        let probe_req = phone.build_probe_req(ap_mac_5g, "ATH11K-RUST-AX160");
        let auth_req = phone.build_auth_req(ap_mac_5g);
        let assoc_req = phone.build_assoc_req(ap_mac_5g, "ATH11K-RUST-AX160");

        let mut rx_mgmt_events = Vec::with_capacity(3);
        let (_, ev_probe) =
            self.inject_ota_rx_and_emit_wmi(WmacId::Wmac0, &probe_req, -48, 0x0010_0001)?;
        rx_mgmt_events.push(ev_probe);
        let (_, ev_auth) =
            self.inject_ota_rx_and_emit_wmi(WmacId::Wmac0, &auth_req, -47, 0x0010_0200)?;
        rx_mgmt_events.push(ev_auth);
        let (_, ev_assoc) =
            self.inject_ota_rx_and_emit_wmi(WmacId::Wmac0, &assoc_req, -46, 0x0010_0400)?;
        rx_mgmt_events.push(ev_assoc);

        // Stage 7: `CryptoController` 128B `HwPeerEntry` CCMP-128 & GCMP-256 key install + cache flush.
        let ccmp_key = [0x11u8; 16];
        let gcmp256_key = [0x5au8; 32];
        let _ccmp_entry = self.install_peer_key_and_flush(
            WmacId::Wmac0,
            &PeerKeyInstallReq {
                slot: 1,
                peer_mac: phone.sta_mac,
                vdev_id: 0,
                cipher: HwCipherType::Ccmp128,
                key_id: 0,
                pairwise: true,
                key_bytes: &ccmp_key,
            },
        )?;
        let _gcmp_entry = self.install_peer_key_and_flush(
            WmacId::Wmac0,
            &PeerKeyInstallReq {
                slot: 2,
                peer_mac: [0xaa, 0xbb, 0xcc, 0x44, 0x55, 0x66],
                vdev_id: 0,
                cipher: HwCipherType::Gcmp256,
                key_id: 0,
                pairwise: true,
                key_bytes: &gcmp256_key,
            },
        )?;

        // Verify steady-state hardware safety: ZERO violations across all 7 stages!
        self.bus
            .verify_steady_state_safety()
            .map_err(SimError::Safety)?;

        // Also confirm RFIC chip ID readback remains intact (not `0xdead_c0de`!).
        let chip_b_after =
            RegIo::read32(&self.bus, PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        if chip_b_after == rf_cal::RFA_CHIP_ID_FAULT_SENTINEL {
            return Err(SimError::Protocol {
                context: "post_sim_chip_id",
                detail: "PHYB chip ID regressed to 0xdeadc0de".to_string(),
            });
        }

        Ok(FullOtaSimReport {
            bdf_sections_count: bdf.sections().len(),
            bdf_5g_tpc_agc,
            bdf_2g_tpc_agc,
            m3_phya0,
            m3_phyb,
            umac_status,
            phya0_bringup,
            phyb_bringup,
            pll_5g_160m,
            pll_2g_ch6,
            tx_status,
            captured_beacon,
            rx_mgmt_events,
            crypto_flushes_wmac0: self.bus.crypto_flush_count(WmacId::Wmac0),
        })
    }
}
