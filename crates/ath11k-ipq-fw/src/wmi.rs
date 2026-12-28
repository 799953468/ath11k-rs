//! WMI-TLV packet codec and IPQ8074 / IPQ6018 firmware WMI command/event engine.
//!
//! Matches Linux `drivers/net/wireless/ath/ath11k/wmi.h` and `wmi.c`:
//! - `WmiCmdHeader` (4 bytes) + 4-byte aligned TLV elements (`tag: u16`, `len: u16`, `value`)
//! - Startup events: `WMI_SERVICE_READY_EVENTID`, `WMI_SERVICE_READY_EXT_EVENTID`, `WMI_READY_EVENTID`
//! - Full pdev, vdev, peer, regulatory, scan, and management TX/RX command handlers & state tables.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{FwError, Result};
use crate::hw::{HardwareProfile, HeCapabilities, RadioBand};

/// WMI header size (`cmd_id: u32`).
pub const WMI_CMD_HDR_LEN: usize = 4;

/// WMI TLV header size (`len: u16` + `tag: u16` packed into `u32`).
pub const WMI_TLV_HDR_LEN: usize = 4;

// ---------------------------------------------------------------------------
// WMI Command IDs (matching Linux drivers/net/wireless/ath/ath11k/wmi.h)
// ---------------------------------------------------------------------------

pub const WMI_INIT_CMDID: u32 = 0x0001;
pub const WMI_START_SCAN_CMDID: u32 = 0x1000;
pub const WMI_PDEV_SET_REGDOMAIN_CMDID: u32 = 0x2000;
pub const WMI_PDEV_SET_PARAM_CMDID: u32 = 0x2002;
pub const WMI_VDEV_CREATE_CMDID: u32 = 0x3000;
pub const WMI_VDEV_DELETE_CMDID: u32 = 0x3001;
pub const WMI_VDEV_START_REQUEST_CMDID: u32 = 0x3002;
pub const WMI_VDEV_UP_CMDID: u32 = 0x3004;
pub const WMI_VDEV_DOWN_CMDID: u32 = 0x3006;
pub const WMI_PEER_CREATE_CMDID: u32 = 0x4000;
pub const WMI_PEER_DELETE_CMDID: u32 = 0x4001;
pub const WMI_PEER_ASSOC_CMDID: u32 = 0x4006;
pub const WMI_MGMT_TX_SEND_CMDID: u32 = 0x5001;

// ---------------------------------------------------------------------------
// WMI Event IDs (matching Linux drivers/net/wireless/ath/ath11k/wmi.h)
// ---------------------------------------------------------------------------

pub const WMI_SERVICE_READY_EVENTID: u32 = 0x0001;
pub const WMI_READY_EVENTID: u32 = 0x0002;
pub const WMI_SERVICE_READY_EXT_EVENTID: u32 = 0x0003;
pub const WMI_SCAN_EVENTID: u32 = 0x1000;
pub const WMI_VDEV_START_RESP_EVENTID: u32 = 0x3000;
pub const WMI_PEER_DELETE_RESP_EVENTID: u32 = 0x4002;
pub const WMI_MGMT_RX_EVENTID: u32 = 0x5000;
pub const WMI_MGMT_TX_COMPLETION_EVENTID: u32 = 0x5001;

// ---------------------------------------------------------------------------
// WMI TLV Tags
// ---------------------------------------------------------------------------

pub const WMI_TAG_STRUCT_FIXED_PARAM: u16 = 0x0001;
pub const WMI_TAG_ARRAY_UINT32: u16 = 0x0002;
pub const WMI_TAG_ARRAY_BYTE: u16 = 0x0003;
pub const WMI_TAG_ARRAY_STRUCT: u16 = 0x0004;
pub const WMI_TAG_SERVICE_READY_EVENT: u16 = 0x0010;
pub const WMI_TAG_SERVICE_READY_EXT_EVENT: u16 = 0x0011;
pub const WMI_TAG_READY_EVENT: u16 = 0x0012;
pub const WMI_TAG_PDEV_CAP: u16 = 0x0013;
pub const WMI_TAG_VDEV_START_RESP: u16 = 0x0020;
pub const WMI_TAG_SCAN_EVENT: u16 = 0x0030;
pub const WMI_TAG_MGMT_RX_HDR: u16 = 0x0040;
pub const WMI_TAG_MGMT_TX_COMPL_EVENT: u16 = 0x0041;
pub const WMI_TAG_PEER_DELETE_RESP: u16 = 0x0050;

/// Scan event types matching `enum wmi_scan_event_type`.
pub const WMI_SCAN_EVENT_STARTED: u32 = 0x0001;
pub const WMI_SCAN_EVENT_COMPLETED: u32 = 0x0002;

/// WMI 4-byte command/event header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WmiCmdHeader {
    pub cmd_id: u32,
}

impl WmiCmdHeader {
    pub fn encode(&self) -> [u8; WMI_CMD_HDR_LEN] {
        self.cmd_id.to_le_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < WMI_CMD_HDR_LEN {
            return Err(FwError::BufferTooShort {
                expected: WMI_CMD_HDR_LEN,
                actual: bytes.len(),
            });
        }
        Ok(Self {
            cmd_id: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        })
    }
}

/// Single WMI-TLV element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiTlv {
    pub tag: u16,
    pub value: Vec<u8>,
}

impl WmiTlv {
    pub fn new(tag: u16, value: Vec<u8>) -> Self {
        Self { tag, value }
    }
}

/// Complete WMI-TLV packet (used for both Host->Target commands and Target->Host events).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WmiPacket {
    pub header: WmiCmdHeader,
    pub tlvs: Vec<WmiTlv>,
}

impl WmiPacket {
    pub fn new(cmd_id: u32, tlvs: Vec<WmiTlv>) -> Self {
        Self {
            header: WmiCmdHeader { cmd_id },
            tlvs,
        }
    }

    /// Encode this WMI packet into 4-byte aligned WMI-TLV wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(WMI_CMD_HDR_LEN + self.tlvs.len() * 16);
        out.extend_from_slice(&self.header.encode());

        for tlv in &self.tlvs {
            if tlv.value.len() > u16::MAX as usize {
                return Err(FwError::BufferOverflow {
                    capacity: u16::MAX as usize,
                    required: tlv.value.len(),
                });
            }
            let len_u16 = tlv.value.len() as u16;
            let tlv_hdr: u32 = (u32::from(tlv.tag) << 16) | u32::from(len_u16);
            out.extend_from_slice(&tlv_hdr.to_le_bytes());
            out.extend_from_slice(&tlv.value);

            let pad = (4 - (tlv.value.len() % 4)) % 4;
            out.resize(out.len() + pad, 0);
        }
        Ok(out)
    }

    /// Decode a WMI-TLV wire byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let header = WmiCmdHeader::decode(bytes)?;
        let mut offset = WMI_CMD_HDR_LEN;
        let mut tlvs = Vec::new();

        while offset < bytes.len() {
            if offset + WMI_TLV_HDR_LEN > bytes.len() {
                return Err(FwError::WmiProtocolError {
                    cmd_id: header.cmd_id,
                    reason: "truncated WMI TLV header",
                });
            }
            let hdr_word = u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]);
            offset += WMI_TLV_HDR_LEN;

            let len = (hdr_word & 0xFFFF) as usize;
            let tag = ((hdr_word >> 16) & 0xFFFF) as u16;
            let padded_len = (len + 3) & !3;

            if offset + len > bytes.len() {
                return Err(FwError::WmiProtocolError {
                    cmd_id: header.cmd_id,
                    reason: "truncated WMI TLV payload",
                });
            }

            let value = bytes[offset..offset + len].to_vec();
            if offset + padded_len <= bytes.len() {
                offset += padded_len;
            } else {
                offset += len;
            }
            tlvs.push(WmiTlv { tag, value });
        }

        Ok(Self { header, tlvs })
    }

    /// Find the first TLV matching `tag`.
    pub fn find_tlv(&self, tag: u16) -> Option<&WmiTlv> {
        self.tlvs.iter().find(|tlv| tlv.tag == tag)
    }
}

/// VDEV role matching Linux `enum wmi_vdev_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum WmiVdevType {
    Ap = 1,
    Sta = 2,
    Ibss = 3,
    Monitor = 4,
}

impl WmiVdevType {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(WmiVdevType::Ap),
            2 => Some(WmiVdevType::Sta),
            3 => Some(WmiVdevType::Ibss),
            4 => Some(WmiVdevType::Monitor),
            _ => None,
        }
    }
}

/// Operational lifecycle state of a VDEV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VdevLifecycle {
    Created,
    Started,
    Up,
    Down,
}

/// Per-radio (PDEV) runtime state inside firmware.
#[derive(Debug, Clone)]
pub struct PdevState {
    pub pdev_id: u32,
    pub mac_id: u32,
    pub label: &'static str,
    pub band: RadioBand,
    pub mac_addr: [u8; 6],
    pub low_freq_mhz: u32,
    pub high_freq_mhz: u32,
    pub current_freq_mhz: u32,
    pub he_caps: HeCapabilities,
    pub regdomain_2g: u32,
    pub regdomain_5g: u32,
    pub country_alpha2: [u8; 2],
    pub params: BTreeMap<u32, u32>,
}

/// Virtual interface (VDEV) runtime state inside firmware.
#[derive(Debug, Clone)]
pub struct VdevState {
    pub vdev_id: u32,
    pub pdev_id: u32,
    pub vdev_type: WmiVdevType,
    pub mac_addr: [u8; 6],
    pub bssid: [u8; 6],
    pub channel_freq_mhz: u32,
    pub bandwidth_mhz: u16,
    pub aid: u16,
    pub lifecycle: VdevLifecycle,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Associated station/BSS peer state inside firmware.
#[derive(Debug, Clone)]
pub struct PeerState {
    pub peer_id: u16,
    pub vdev_id: u32,
    pub pdev_id: u32,
    pub mac_addr: [u8; 6],
    pub associated: bool,
    pub aid: u16,
    pub he_enabled: bool,
    pub max_nss: u8,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Record of an executed active/passive scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanRecord {
    pub scan_id: u32,
    pub vdev_id: u32,
    pub pdev_id: u32,
    pub freq_mhz: u32,
}

/// IPQ8074 / IPQ6018 firmware-side WMI command handler and radio state database.
#[derive(Debug, Clone)]
pub struct WmiEngine {
    pub fw_version: u32,
    pub hw_rev: u32,
    pub base_mac: [u8; 6],
    pub max_vdevs_total: usize,
    pub max_peers_total: usize,
    pub service_ready_sent: bool,
    pub initialized: bool,
    pub pdevs: Vec<PdevState>,
    pub vdevs: BTreeMap<u32, VdevState>,
    pub peers: Vec<PeerState>,
    pub scan_history: Vec<ScanRecord>,
    pub mgmt_tx_count: u64,
    next_peer_id: u16,
}

impl WmiEngine {
    /// Create a new WMI engine populated with all pdevs from `profile`.
    pub fn new(profile: &HardwareProfile, base_mac: [u8; 6]) -> Self {
        let mut pdevs = Vec::with_capacity(profile.pdevs.len());
        for p in &profile.pdevs {
            pdevs.push(PdevState {
                pdev_id: p.pdev_id,
                mac_id: p.mac_id,
                label: p.label,
                band: p.band,
                mac_addr: HardwareProfile::pdev_mac_addr(base_mac, p.pdev_id),
                low_freq_mhz: p.low_freq_mhz,
                high_freq_mhz: p.high_freq_mhz,
                current_freq_mhz: p.default_freq_mhz,
                he_caps: p.he_caps,
                regdomain_2g: 0x0000_003A,
                regdomain_5g: 0x0000_003A,
                country_alpha2: *b"00",
                params: BTreeMap::new(),
            });
        }

        Self {
            fw_version: profile.target_version,
            hw_rev: profile.hw_rev,
            base_mac,
            max_vdevs_total: profile.max_vdevs_per_pdev * profile.pdevs.len(),
            max_peers_total: profile.max_peers_total,
            service_ready_sent: false,
            initialized: false,
            pdevs,
            vdevs: BTreeMap::new(),
            peers: Vec::new(),
            scan_history: Vec::new(),
            mgmt_tx_count: 0,
            next_peer_id: 1,
        }
    }

    /// Generate `WMI_SERVICE_READY_EVENTID` and `WMI_SERVICE_READY_EXT_EVENTID` once HTC setup completes.
    pub fn generate_service_ready_events(&mut self) -> Result<Vec<Vec<u8>>> {
        self.service_ready_sent = true;

        // 1. WMI_SERVICE_READY_EVENTID
        let mut sr_fixed = Vec::with_capacity(20);
        sr_fixed.extend_from_slice(&self.fw_version.to_le_bytes());
        sr_fixed.extend_from_slice(&self.hw_rev.to_le_bytes());
        sr_fixed.extend_from_slice(&(self.pdevs.len() as u32).to_le_bytes());
        sr_fixed.extend_from_slice(&(self.max_vdevs_total as u32).to_le_bytes());
        sr_fixed.extend_from_slice(&(self.max_peers_total as u32).to_le_bytes());

        // Service bitmap: HE / 11AX, OFDMA, MU-MIMO, TWT, BSS coloring, HW crypto, DFS
        let svc_bitmap: [u32; 4] = [0xFFFF_00FF, 0x00FF_0F0F, 0x0000_FFFF, 0x0000_003F];
        let mut bitmap_bytes = Vec::with_capacity(16);
        for word in svc_bitmap {
            bitmap_bytes.extend_from_slice(&word.to_le_bytes());
        }

        let sr_pkt = WmiPacket::new(
            WMI_SERVICE_READY_EVENTID,
            vec![
                WmiTlv::new(WMI_TAG_SERVICE_READY_EVENT, sr_fixed),
                WmiTlv::new(WMI_TAG_ARRAY_UINT32, bitmap_bytes),
            ],
        );

        // 2. WMI_SERVICE_READY_EXT_EVENTID reporting real pdev/MAC/HE capabilities
        let mut ext_tlvs = Vec::new();
        let mut ext_fixed = Vec::with_capacity(12);
        ext_fixed.extend_from_slice(&(self.pdevs.len() as u32).to_le_bytes());
        ext_fixed.extend_from_slice(&1u32.to_le_bytes()); // hw_mode_id: DBS/tri-band active
        ext_fixed.extend_from_slice(&1u32.to_le_bytes()); // he_supported = true
        ext_tlvs.push(WmiTlv::new(WMI_TAG_SERVICE_READY_EXT_EVENT, ext_fixed));

        for pdev in &self.pdevs {
            let mut cap = Vec::with_capacity(28);
            cap.extend_from_slice(&pdev.pdev_id.to_le_bytes());
            cap.extend_from_slice(&pdev.mac_id.to_le_bytes());
            cap.extend_from_slice(&pdev.low_freq_mhz.to_le_bytes());
            cap.extend_from_slice(&pdev.high_freq_mhz.to_le_bytes());
            cap.extend_from_slice(&pdev.mac_addr);
            cap.push(pdev.he_caps.max_nss);
            cap.push(if pdev.he_caps.qam_1024 { 1 } else { 0 });
            cap.extend_from_slice(&pdev.he_caps.max_bandwidth_mhz.to_le_bytes());
            let mut he_flags = 0u16;
            if pdev.he_caps.dl_ofdma {
                he_flags |= 1 << 0;
            }
            if pdev.he_caps.ul_ofdma {
                he_flags |= 1 << 1;
            }
            if pdev.he_caps.dl_mu_mimo {
                he_flags |= 1 << 2;
            }
            if pdev.he_caps.ul_mu_mimo {
                he_flags |= 1 << 3;
            }
            if pdev.he_caps.twt_responder {
                he_flags |= 1 << 4;
            }
            if pdev.he_caps.bss_coloring {
                he_flags |= 1 << 5;
            }
            cap.extend_from_slice(&he_flags.to_le_bytes());
            ext_tlvs.push(WmiTlv::new(WMI_TAG_PDEV_CAP, cap));
        }

        let ext_pkt = WmiPacket::new(WMI_SERVICE_READY_EXT_EVENTID, ext_tlvs);

        Ok(vec![sr_pkt.encode()?, ext_pkt.encode()?])
    }

    /// Handle an encoded Host->Target WMI-TLV command and return zero or more encoded WMI events.
    pub fn handle_command(&mut self, raw_cmd: &[u8]) -> Result<Vec<Vec<u8>>> {
        let pkt = WmiPacket::decode(raw_cmd)?;
        match pkt.header.cmd_id {
            WMI_INIT_CMDID => self.handle_init(&pkt),
            WMI_PDEV_SET_PARAM_CMDID => self.handle_pdev_set_param(&pkt),
            WMI_PDEV_SET_REGDOMAIN_CMDID => self.handle_pdev_set_regdomain(&pkt),
            WMI_VDEV_CREATE_CMDID => self.handle_vdev_create(&pkt),
            WMI_VDEV_START_REQUEST_CMDID => self.handle_vdev_start(&pkt),
            WMI_VDEV_UP_CMDID => self.handle_vdev_up(&pkt),
            WMI_VDEV_DOWN_CMDID => self.handle_vdev_down(&pkt),
            WMI_VDEV_DELETE_CMDID => self.handle_vdev_delete(&pkt),
            WMI_PEER_CREATE_CMDID => self.handle_peer_create(&pkt),
            WMI_PEER_ASSOC_CMDID => self.handle_peer_assoc(&pkt),
            WMI_PEER_DELETE_CMDID => self.handle_peer_delete(&pkt),
            WMI_START_SCAN_CMDID => self.handle_start_scan(&pkt),
            WMI_MGMT_TX_SEND_CMDID => self.handle_mgmt_tx_send(&pkt),
            other => Err(FwError::WmiProtocolError {
                cmd_id: other,
                reason: "unsupported WMI command ID",
            }),
        }
    }

    /// Record data-path TX statistics for a vdev and optional peer MAC.
    pub fn record_tx_frame(
        &mut self,
        vdev_id: u32,
        dst_mac: [u8; 6],
        byte_len: usize,
    ) -> Result<(u32, u16, u32)> {
        let (pdev_id, channel_freq) = {
            let vdev = self
                .vdevs
                .get_mut(&vdev_id)
                .ok_or(FwError::VdevNotFound(vdev_id))?;
            if vdev.lifecycle != VdevLifecycle::Up {
                return Err(FwError::InvalidState {
                    current: "VdevNotUp",
                    expected: "VdevUp",
                });
            }
            vdev.tx_frames += 1;
            vdev.tx_bytes += byte_len as u64;
            (vdev.pdev_id, vdev.channel_freq_mhz)
        };

        let mut peer_id = 0u16;
        for peer in &mut self.peers {
            if peer.vdev_id == vdev_id && peer.mac_addr == dst_mac {
                peer.tx_frames += 1;
                peer.tx_bytes += byte_len as u64;
                peer_id = peer.peer_id;
                break;
            }
        }
        Ok((pdev_id, peer_id, channel_freq))
    }

    /// Record data-path RX statistics for a vdev and optional peer MAC.
    pub fn record_rx_frame(&mut self, vdev_id: u32, peer_id: u16, byte_len: usize) {
        if let Some(vdev) = self.vdevs.get_mut(&vdev_id) {
            vdev.rx_frames += 1;
            vdev.rx_bytes += byte_len as u64;
        }
        if peer_id != 0 {
            for peer in &mut self.peers {
                if peer.peer_id == peer_id {
                    peer.rx_frames += 1;
                    peer.rx_bytes += byte_len as u64;
                    break;
                }
            }
        }
    }

    /// Look up a peer by vdev ID and MAC address.
    pub fn find_peer(&self, vdev_id: u32, mac_addr: [u8; 6]) -> Option<&PeerState> {
        self.peers
            .iter()
            .find(|peer| peer.vdev_id == vdev_id && peer.mac_addr == mac_addr)
    }

    fn handle_init(&mut self, _pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        self.initialized = true;

        let mut ready_body = Vec::with_capacity(20);
        ready_body.extend_from_slice(&self.fw_version.to_le_bytes());
        ready_body.extend_from_slice(&0u32.to_le_bytes()); // status = 0 (OK)
        ready_body.extend_from_slice(&(self.pdevs.len() as u32).to_le_bytes());
        ready_body.extend_from_slice(&self.base_mac);
        ready_body.extend_from_slice(&[0u8; 2]);

        let ready_evt = WmiPacket::new(
            WMI_READY_EVENTID,
            vec![WmiTlv::new(WMI_TAG_READY_EVENT, ready_body)],
        );
        Ok(vec![ready_evt.encode()?])
    }

    fn handle_pdev_set_param(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 12 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "PDEV_SET_PARAM requires 12-byte fixed param",
            });
        }
        let pdev_id = read_u32(fixed, 0);
        let param_id = read_u32(fixed, 4);
        let param_val = read_u32(fixed, 8);

        let pdev = self
            .pdev_mut(pdev_id)
            .ok_or(FwError::PdevNotFound(pdev_id))?;
        pdev.params.insert(param_id, param_val);
        Ok(Vec::new())
    }

    fn handle_pdev_set_regdomain(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 16 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "PDEV_SET_REGDOMAIN requires 16-byte fixed param",
            });
        }
        let pdev_id = read_u32(fixed, 0);
        let rd_2g = read_u32(fixed, 4);
        let rd_5g = read_u32(fixed, 8);
        let alpha2 = [fixed[12], fixed[13]];

        let pdev = self
            .pdev_mut(pdev_id)
            .ok_or(FwError::PdevNotFound(pdev_id))?;
        pdev.regdomain_2g = rd_2g;
        pdev.regdomain_5g = rd_5g;
        pdev.country_alpha2 = alpha2;
        Ok(Vec::new())
    }

    fn handle_vdev_create(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 18 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "VDEV_CREATE requires at least 18-byte fixed param",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        let vdev_type_raw = read_u32(fixed, 4);
        let pdev_id = read_u32(fixed, 8);
        let mut mac_addr = [0u8; 6];
        mac_addr.copy_from_slice(&fixed[12..18]);

        let vdev_type = WmiVdevType::from_u32(vdev_type_raw).ok_or(FwError::WmiProtocolError {
            cmd_id: pkt.header.cmd_id,
            reason: "unsupported WMI VDEV type",
        })?;

        let default_freq = {
            let pdev = self
                .pdev_mut(pdev_id)
                .ok_or(FwError::PdevNotFound(pdev_id))?;
            pdev.current_freq_mhz
        };

        if !self.vdevs.contains_key(&vdev_id) && self.vdevs.len() >= self.max_vdevs_total {
            return Err(FwError::VdevLimitReached(self.max_vdevs_total));
        }

        self.vdevs.insert(
            vdev_id,
            VdevState {
                vdev_id,
                pdev_id,
                vdev_type,
                mac_addr,
                bssid: mac_addr,
                channel_freq_mhz: default_freq,
                bandwidth_mhz: 80,
                aid: 0,
                lifecycle: VdevLifecycle::Created,
                tx_frames: 0,
                rx_frames: 0,
                tx_bytes: 0,
                rx_bytes: 0,
            },
        );
        Ok(Vec::new())
    }

    fn handle_vdev_start(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 12 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "VDEV_START_REQUEST requires at least 12-byte fixed param",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        let freq_mhz = read_u32(fixed, 4);
        let bw_mhz = read_u32(fixed, 8) as u16;

        let pdev_id = {
            let vdev = self
                .vdevs
                .get_mut(&vdev_id)
                .ok_or(FwError::VdevNotFound(vdev_id))?;
            vdev.channel_freq_mhz = freq_mhz;
            vdev.bandwidth_mhz = bw_mhz;
            vdev.lifecycle = VdevLifecycle::Started;
            vdev.pdev_id
        };

        if let Some(pdev) = self.pdev_mut(pdev_id) {
            pdev.current_freq_mhz = freq_mhz;
        }

        let mut resp_body = Vec::with_capacity(12);
        resp_body.extend_from_slice(&vdev_id.to_le_bytes());
        resp_body.extend_from_slice(&0u32.to_le_bytes()); // resp_type = START
        resp_body.extend_from_slice(&0u32.to_le_bytes()); // status = 0 (OK)

        let evt = WmiPacket::new(
            WMI_VDEV_START_RESP_EVENTID,
            vec![WmiTlv::new(WMI_TAG_VDEV_START_RESP, resp_body)],
        );
        Ok(vec![evt.encode()?])
    }

    fn handle_vdev_up(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 14 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "VDEV_UP requires at least 14-byte fixed param",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        let aid = read_u32(fixed, 4) as u16;
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&fixed[8..14]);

        let vdev = self
            .vdevs
            .get_mut(&vdev_id)
            .ok_or(FwError::VdevNotFound(vdev_id))?;
        vdev.aid = aid;
        vdev.bssid = bssid;
        vdev.lifecycle = VdevLifecycle::Up;
        Ok(Vec::new())
    }

    fn handle_vdev_down(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 4 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "VDEV_DOWN requires 4-byte vdev_id",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        let vdev = self
            .vdevs
            .get_mut(&vdev_id)
            .ok_or(FwError::VdevNotFound(vdev_id))?;
        vdev.lifecycle = VdevLifecycle::Down;
        Ok(Vec::new())
    }

    fn handle_vdev_delete(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 4 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "VDEV_DELETE requires 4-byte vdev_id",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        if self.vdevs.remove(&vdev_id).is_none() {
            return Err(FwError::VdevNotFound(vdev_id));
        }
        self.peers.retain(|p| p.vdev_id != vdev_id);
        Ok(Vec::new())
    }

    fn handle_peer_create(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 10 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "PEER_CREATE requires at least 10-byte fixed param",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        let mut mac_addr = [0u8; 6];
        mac_addr.copy_from_slice(&fixed[4..10]);

        let pdev_id = self
            .vdevs
            .get(&vdev_id)
            .ok_or(FwError::VdevNotFound(vdev_id))?
            .pdev_id;

        if self.find_peer(vdev_id, mac_addr).is_some() {
            return Ok(Vec::new());
        }
        if self.peers.len() >= self.max_peers_total {
            return Err(FwError::PeerLimitReached(self.max_peers_total));
        }

        let peer_id = self.next_peer_id;
        self.next_peer_id = self.next_peer_id.wrapping_add(1);
        if self.next_peer_id == 0 {
            self.next_peer_id = 1;
        }

        self.peers.push(PeerState {
            peer_id,
            vdev_id,
            pdev_id,
            mac_addr,
            associated: false,
            aid: 0,
            he_enabled: false,
            max_nss: 1,
            tx_frames: 0,
            rx_frames: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        });
        Ok(Vec::new())
    }

    fn handle_peer_assoc(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 14 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "PEER_ASSOC requires at least 14-byte fixed param",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        let mut mac_addr = [0u8; 6];
        mac_addr.copy_from_slice(&fixed[4..10]);
        let aid = u16::from_le_bytes([fixed[10], fixed[11]]);
        let he_enabled = fixed[12] != 0;
        let max_nss = fixed[13];

        for peer in &mut self.peers {
            if peer.vdev_id == vdev_id && peer.mac_addr == mac_addr {
                peer.associated = true;
                peer.aid = aid;
                peer.he_enabled = he_enabled;
                peer.max_nss = max_nss;
                return Ok(Vec::new());
            }
        }
        Err(FwError::PeerNotFound(mac_addr))
    }

    fn handle_peer_delete(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 10 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "PEER_DELETE requires at least 10-byte fixed param",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        let mut mac_addr = [0u8; 6];
        mac_addr.copy_from_slice(&fixed[4..10]);

        let before = self.peers.len();
        self.peers
            .retain(|p| !(p.vdev_id == vdev_id && p.mac_addr == mac_addr));
        if self.peers.len() == before {
            return Err(FwError::PeerNotFound(mac_addr));
        }

        let mut resp_body = Vec::with_capacity(12);
        resp_body.extend_from_slice(&vdev_id.to_le_bytes());
        resp_body.extend_from_slice(&mac_addr);
        resp_body.extend_from_slice(&[0u8; 2]);

        let evt = WmiPacket::new(
            WMI_PEER_DELETE_RESP_EVENTID,
            vec![WmiTlv::new(WMI_TAG_PEER_DELETE_RESP, resp_body)],
        );
        Ok(vec![evt.encode()?])
    }

    fn handle_start_scan(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 12 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "START_SCAN requires at least 12-byte fixed param",
            });
        }
        let scan_id = read_u32(fixed, 0);
        let vdev_id = read_u32(fixed, 4);
        let freq_mhz = read_u32(fixed, 8);

        let pdev_id = self.vdevs.get(&vdev_id).map(|v| v.pdev_id).unwrap_or(0);

        self.scan_history.push(ScanRecord {
            scan_id,
            vdev_id,
            pdev_id,
            freq_mhz,
        });

        // 1. Scan Started Event
        let started_evt = build_scan_event(scan_id, vdev_id, WMI_SCAN_EVENT_STARTED, freq_mhz)?;

        // 2. Synthetic IEEE 802.11ax Beacon / Probe Response MGMT_RX Event
        let beacon_frame = build_synthetic_80211_beacon(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            "ath11k-IPQ-WiFi6-Sim",
            freq_mhz,
        );
        let mut rx_hdr = Vec::with_capacity(20);
        rx_hdr.extend_from_slice(&pdev_id.to_le_bytes());
        rx_hdr.extend_from_slice(&freq_mhz.to_le_bytes());
        rx_hdr.extend_from_slice(&(-42i32).to_le_bytes()); // SNR/RSSI dBm
        rx_hdr.extend_from_slice(&(beacon_frame.len() as u32).to_le_bytes());
        rx_hdr.extend_from_slice(&0x0000_0008u32.to_le_bytes()); // PHY mode: HE

        let mgmt_rx_evt = WmiPacket::new(
            WMI_MGMT_RX_EVENTID,
            vec![
                WmiTlv::new(WMI_TAG_MGMT_RX_HDR, rx_hdr),
                WmiTlv::new(WMI_TAG_ARRAY_BYTE, beacon_frame),
            ],
        )
        .encode()?;

        // 3. Scan Completed Event
        let completed_evt = build_scan_event(scan_id, vdev_id, WMI_SCAN_EVENT_COMPLETED, freq_mhz)?;

        Ok(vec![started_evt, mgmt_rx_evt, completed_evt])
    }

    fn handle_mgmt_tx_send(&mut self, pkt: &WmiPacket) -> Result<Vec<Vec<u8>>> {
        let fixed = fixed_param_bytes(pkt)?;
        if fixed.len() < 12 {
            return Err(FwError::WmiProtocolError {
                cmd_id: pkt.header.cmd_id,
                reason: "MGMT_TX_SEND requires at least 12-byte fixed param",
            });
        }
        let vdev_id = read_u32(fixed, 0);
        let desc_id = read_u32(fixed, 4);
        let _frame_len = read_u32(fixed, 8);

        if !self.vdevs.contains_key(&vdev_id) {
            return Err(FwError::VdevNotFound(vdev_id));
        }

        self.mgmt_tx_count += 1;

        let mut compl_body = Vec::with_capacity(12);
        compl_body.extend_from_slice(&desc_id.to_le_bytes());
        compl_body.extend_from_slice(&0u32.to_le_bytes()); // status = 0 (TX ACKed)
        compl_body.extend_from_slice(&vdev_id.to_le_bytes());

        let evt = WmiPacket::new(
            WMI_MGMT_TX_COMPLETION_EVENTID,
            vec![WmiTlv::new(WMI_TAG_MGMT_TX_COMPL_EVENT, compl_body)],
        );
        Ok(vec![evt.encode()?])
    }

    fn pdev_mut(&mut self, pdev_id: u32) -> Option<&mut PdevState> {
        self.pdevs.iter_mut().find(|pdev| pdev.pdev_id == pdev_id)
    }
}

// ---------------------------------------------------------------------------
// Host-side WMI Command Builders
// ---------------------------------------------------------------------------

pub fn build_wmi_init_cmd(num_vdevs: u32, num_peers: u32) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(8);
    fixed.extend_from_slice(&num_vdevs.to_le_bytes());
    fixed.extend_from_slice(&num_peers.to_le_bytes());
    WmiPacket::new(
        WMI_INIT_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_pdev_set_param_cmd(
    pdev_id: u32,
    param_id: u32,
    param_val: u32,
) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(12);
    fixed.extend_from_slice(&pdev_id.to_le_bytes());
    fixed.extend_from_slice(&param_id.to_le_bytes());
    fixed.extend_from_slice(&param_val.to_le_bytes());
    WmiPacket::new(
        WMI_PDEV_SET_PARAM_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_pdev_set_regdomain_cmd(
    pdev_id: u32,
    rd_2g: u32,
    rd_5g: u32,
    alpha2: [u8; 2],
) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(16);
    fixed.extend_from_slice(&pdev_id.to_le_bytes());
    fixed.extend_from_slice(&rd_2g.to_le_bytes());
    fixed.extend_from_slice(&rd_5g.to_le_bytes());
    fixed.extend_from_slice(&alpha2);
    fixed.extend_from_slice(&[0u8; 2]);
    WmiPacket::new(
        WMI_PDEV_SET_REGDOMAIN_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_vdev_create_cmd(
    vdev_id: u32,
    vdev_type: WmiVdevType,
    pdev_id: u32,
    mac_addr: [u8; 6],
) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(20);
    fixed.extend_from_slice(&vdev_id.to_le_bytes());
    fixed.extend_from_slice(&(vdev_type as u32).to_le_bytes());
    fixed.extend_from_slice(&pdev_id.to_le_bytes());
    fixed.extend_from_slice(&mac_addr);
    fixed.extend_from_slice(&[0u8; 2]);
    WmiPacket::new(
        WMI_VDEV_CREATE_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_vdev_start_cmd(
    vdev_id: u32,
    freq_mhz: u32,
    bandwidth_mhz: u16,
) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(12);
    fixed.extend_from_slice(&vdev_id.to_le_bytes());
    fixed.extend_from_slice(&freq_mhz.to_le_bytes());
    fixed.extend_from_slice(&u32::from(bandwidth_mhz).to_le_bytes());
    WmiPacket::new(
        WMI_VDEV_START_REQUEST_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_vdev_up_cmd(vdev_id: u32, aid: u16, bssid: [u8; 6]) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(16);
    fixed.extend_from_slice(&vdev_id.to_le_bytes());
    fixed.extend_from_slice(&u32::from(aid).to_le_bytes());
    fixed.extend_from_slice(&bssid);
    fixed.extend_from_slice(&[0u8; 2]);
    WmiPacket::new(
        WMI_VDEV_UP_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_vdev_down_cmd(vdev_id: u32) -> Result<Vec<u8>> {
    WmiPacket::new(
        WMI_VDEV_DOWN_CMDID,
        vec![WmiTlv::new(
            WMI_TAG_STRUCT_FIXED_PARAM,
            vdev_id.to_le_bytes().to_vec(),
        )],
    )
    .encode()
}

pub fn build_wmi_vdev_delete_cmd(vdev_id: u32) -> Result<Vec<u8>> {
    WmiPacket::new(
        WMI_VDEV_DELETE_CMDID,
        vec![WmiTlv::new(
            WMI_TAG_STRUCT_FIXED_PARAM,
            vdev_id.to_le_bytes().to_vec(),
        )],
    )
    .encode()
}

pub fn build_wmi_peer_create_cmd(vdev_id: u32, mac_addr: [u8; 6]) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(12);
    fixed.extend_from_slice(&vdev_id.to_le_bytes());
    fixed.extend_from_slice(&mac_addr);
    fixed.extend_from_slice(&[0u8; 2]);
    WmiPacket::new(
        WMI_PEER_CREATE_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_peer_assoc_cmd(
    vdev_id: u32,
    mac_addr: [u8; 6],
    aid: u16,
    he_enabled: bool,
    max_nss: u8,
) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(16);
    fixed.extend_from_slice(&vdev_id.to_le_bytes());
    fixed.extend_from_slice(&mac_addr);
    fixed.extend_from_slice(&aid.to_le_bytes());
    fixed.push(if he_enabled { 1 } else { 0 });
    fixed.push(max_nss);
    fixed.extend_from_slice(&[0u8; 2]);
    WmiPacket::new(
        WMI_PEER_ASSOC_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_peer_delete_cmd(vdev_id: u32, mac_addr: [u8; 6]) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(12);
    fixed.extend_from_slice(&vdev_id.to_le_bytes());
    fixed.extend_from_slice(&mac_addr);
    fixed.extend_from_slice(&[0u8; 2]);
    WmiPacket::new(
        WMI_PEER_DELETE_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_start_scan_cmd(scan_id: u32, vdev_id: u32, freq_mhz: u32) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(12);
    fixed.extend_from_slice(&scan_id.to_le_bytes());
    fixed.extend_from_slice(&vdev_id.to_le_bytes());
    fixed.extend_from_slice(&freq_mhz.to_le_bytes());
    WmiPacket::new(
        WMI_START_SCAN_CMDID,
        vec![WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed)],
    )
    .encode()
}

pub fn build_wmi_mgmt_tx_send_cmd(
    vdev_id: u32,
    desc_id: u32,
    frame_bytes: &[u8],
) -> Result<Vec<u8>> {
    let mut fixed = Vec::with_capacity(12);
    fixed.extend_from_slice(&vdev_id.to_le_bytes());
    fixed.extend_from_slice(&desc_id.to_le_bytes());
    fixed.extend_from_slice(&(frame_bytes.len() as u32).to_le_bytes());
    WmiPacket::new(
        WMI_MGMT_TX_SEND_CMDID,
        vec![
            WmiTlv::new(WMI_TAG_STRUCT_FIXED_PARAM, fixed),
            WmiTlv::new(WMI_TAG_ARRAY_BYTE, frame_bytes.to_vec()),
        ],
    )
    .encode()
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn fixed_param_bytes(pkt: &WmiPacket) -> Result<&[u8]> {
    let tlv = pkt
        .find_tlv(WMI_TAG_STRUCT_FIXED_PARAM)
        .ok_or(FwError::WmiProtocolError {
            cmd_id: pkt.header.cmd_id,
            reason: "missing fixed parameter TLV",
        })?;
    Ok(&tlv.value)
}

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

impl WmiMgmtRxMeta {
    /// Size of the Linux mgmt RX header TLV and the byte-array TLV header.
    pub const TLV_OVERHEAD: usize = 4 + 68 + 4;

    /// Encode a complete FCS-stripped frame. Linux reads the unpadded length
    /// from wmi_mgmt_rx_hdr and uses the rounded array length to find the next TLV.
    pub fn encode_linux_rx_tlvs(&self, frame: &[u8], out: &mut [u8]) -> Option<usize> {
        if !(24..=0xfffc).contains(&frame.len()) {
            return None;
        }
        let padded_len = (frame.len() + 3) & !3;
        let total = Self::TLV_OVERHEAD + padded_len;
        let packet = out.get_mut(..total)?;
        let words = [
            (0x002c << 16) | 68,
            self.channel,
            self.snr_db as u32,
            self.rate_kbps,
            self.phy_mode,
            frame.len() as u32,
            0,                  // status
            self.snr_db as u32, // rssi_ctl[0..4] precedes flags
            self.snr_db as u32,
            self.snr_db as u32,
            self.snr_db as u32,
            0, // flags
            self.rssi_dbm as u32,
            0, // tsf_delta
            self.tsf_l32,
            self.tsf_u32,
            self.pdev_id,
            self.freq_mhz,
            (LINUX_ARRAY_BYTE << 16) | padded_len as u32,
        ];
        let (header, payload) = packet.split_at_mut(Self::TLV_OVERHEAD);
        for (dst, word) in header.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        payload[..frame.len()].copy_from_slice(frame);
        payload[frame.len()..].fill(0);
        Some(total)
    }
}

/// Fixed fields used by the Linux peer association and rate update paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxPeerAssoc {
    pub vdev_id: u8,
    pub mac: [u8; 6],
    pub new_assoc: bool,
    pub aid: u16,
    pub authorized: bool,
    pub needs_ptk: bool,
    pub pmf: bool,
}

/// The 8-byte MAC field precedes vdev_id, unlike PEER_CREATE and SET_PARAM.
pub fn parse_linux_peer_assoc_command(tlvs: &[u8]) -> Option<LinuxPeerAssoc> {
    const PEER_AUTH: u32 = 1;
    const PEER_NEED_PTK_4_WAY: u32 = 1 << 2;
    const PEER_PMF: u32 = 1 << 27;
    const PEER_ASSOC_COMPLETE: u32 = 0x0065;
    let header = u32::from_le_bytes(tlvs.get(..4)?.try_into().ok()?);
    let fixed_len = (header & 0xffff) as usize;
    // Require the fixed prefix through peer_flags, regardless of any rate TLVs.
    if header >> 16 != PEER_ASSOC_COMPLETE || fixed_len < 24 {
        return None;
    }
    let fixed = tlvs.get(4..4 + fixed_len)?;
    let vdev_id = u8::try_from(read_u32(fixed, 8)).ok()?;
    let mac: [u8; 6] = fixed[..6].try_into().ok()?;
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return None;
    }
    let new_assoc = match read_u32(fixed, 12) {
        0 => false,
        1 => true,
        _ => return None,
    };
    let flags = read_u32(fixed, 20);
    Some(LinuxPeerAssoc {
        vdev_id,
        mac,
        new_assoc,
        aid: u16::try_from(read_u32(fixed, 16)).ok()?,
        authorized: flags & PEER_AUTH != 0,
        needs_ptk: flags & PEER_NEED_PTK_4_WAY != 0,
        pmf: flags & PEER_PMF != 0,
    })
}

/// Extract just the station identity for callers that do not manage the port.
pub fn parse_linux_peer_assoc(tlvs: &[u8]) -> Option<(u8, [u8; 6])> {
    let assoc = parse_linux_peer_assoc_command(tlvs)?;
    Some((assoc.vdev_id, assoc.mac))
}

/// Controlled port for one mapped peer. EAPOL can use the association's
/// queues while protected data waits for a successfully committed PTK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxPeerPort {
    aid: Option<u16>,
    needs_ptk: bool,
    allow_data: bool,
    ptk_index: Option<u8>,
    pmf: bool,
}

impl LinuxPeerPort {
    pub const fn closed() -> Self {
        Self {
            aid: None,
            needs_ptk: false,
            allow_data: false,
            ptk_index: None,
            pmf: false,
        }
    }

    pub fn associated(&self) -> bool {
        self.aid.is_some()
    }

    pub fn authorized(&self) -> bool {
        self.associated() && self.allow_data && (!self.needs_ptk || self.ptk_index.is_some())
    }

    pub fn has_ptk(&self) -> bool {
        self.ptk_index.is_some()
    }

    pub fn pmf_active(&self) -> bool {
        self.pmf && self.has_ptk() && self.associated()
    }

    pub fn associate(&mut self, assoc: &LinuxPeerAssoc, is_ap: bool) {
        // ath11k sends PEER_ASSOC with AUTH set for rate-only changes.
        // Such a refresh must preserve both a working PTK and a host denial.
        if self.aid == Some(assoc.aid)
            && !assoc.new_assoc
            && assoc.authorized
            && self.needs_ptk == assoc.needs_ptk
        {
            return;
        }
        if self.associated() {
            self.ptk_index = None;
        }
        self.aid = Some(assoc.aid);
        self.needs_ptk = assoc.needs_ptk;
        self.pmf = assoc.pmf;
        // In AP mode Linux clears AUTH for the four-way handshake and
        // expects key installation to release the data port.
        self.allow_data = assoc.authorized || (is_ap && assoc.needs_ptk);
    }

    pub fn set_authorized(&mut self, allow: bool) {
        self.allow_data = allow;
    }

    /// Stage a PTK transition. Commit this copy only after hardware accepts
    /// the key and the authorization bit together.
    pub fn update_key(&mut self, request: &LinuxKeyInstall<'_>, same_material: bool) {
        if !request.pairwise {
            return;
        }
        if request.cipher == 0 {
            if self.ptk_index == Some(request.key_idx) {
                self.ptk_index = None;
                self.needs_ptk = true;
            }
        } else if !same_material || self.ptk_index.is_some() {
            self.ptk_index = Some(request.key_idx);
            self.needs_ptk = true;
        }
    }
}

/// Linux wmi_peer_reorder_queue_setup_cmd with a 40-bit REO queue address.
#[derive(Debug, PartialEq, Eq)]
pub struct LinuxReorderQueue {
    pub vdev_id: u8,
    pub mac: [u8; 6],
    pub tid: u8,
    pub queue_number: u16,
    pub queue_paddr: u64,
    pub ba_window: u16,
}

pub fn parse_linux_reorder_queue(tlvs: &[u8]) -> Option<LinuxReorderQueue> {
    const SETUP: u16 = 0x0225;
    let header = tlvs.get(..4)?;
    let fixed_len = u16::from_le_bytes([header[0], header[1]]) as usize;
    let fixed = tlvs.get(4..4 + fixed_len)?;
    if u16::from_le_bytes([header[2], header[3]]) != SETUP || fixed.len() < 36 {
        return None;
    }
    let tid = read_u32(fixed, 12);
    let queue_paddr = u64::from(read_u32(fixed, 16)) | (u64::from(read_u32(fixed, 20)) << 32);
    if tid > 16 || queue_paddr == 0 || queue_paddr >> 40 != 0 {
        return None;
    }
    // queue_no precedes the valid flag and the actual BA window.
    let ba_window = if read_u32(fixed, 28) != 0 {
        u16::try_from(read_u32(fixed, 32)).ok()?
    } else {
        64
    };
    Some(LinuxReorderQueue {
        vdev_id: u8::try_from(read_u32(fixed, 0)).ok()?,
        mac: fixed[4..10].try_into().ok()?,
        tid: tid as u8,
        queue_number: u16::try_from(read_u32(fixed, 24)).ok()?,
        queue_paddr,
        ba_window,
    })
}

/// WMI_PEER_REORDER_QUEUE_REMOVE carries a bitmap covering QoS and non-QoS.
pub fn parse_linux_reorder_remove(tlvs: &[u8]) -> Option<(u8, [u8; 6], u32)> {
    const REMOVE: u32 = 0x0226;
    let header = read_u32(tlvs.get(..4)?, 0);
    let fixed = tlvs.get(4..4 + (header & 0xffff) as usize)?;
    if header >> 16 != REMOVE || fixed.len() < 16 {
        return None;
    }
    let tid_mask = read_u32(fixed, 12);
    if tid_mask == 0 || tid_mask & !0x1ffff != 0 {
        return None;
    }
    Some((
        u8::try_from(read_u32(fixed, 0)).ok()?,
        fixed[4..10].try_into().ok()?,
        tid_mask,
    ))
}

const LINUX_ARRAY_BYTE: u32 = 0x0011;

/// Borrow the exact bytes from the Linux key command. Linux can retain the
/// original key length on DISABLE_KEY, even though it supplies no key data.
pub struct LinuxKeyInstall<'a> {
    pub vdev_id: u8,
    pub mac: [u8; 6],
    pub key_idx: u8,
    pub pairwise: bool,
    pub cipher: u32,
    pub key: &'a [u8],
    pub rx_pn: [u8; 8],
}

pub fn parse_linux_key_install(tlvs: &[u8]) -> Option<LinuxKeyInstall<'_>> {
    const VDEV_INSTALL_KEY: u32 = 0x0060;
    let header = read_u32(tlvs.get(..4)?, 0);
    let fixed_len = (header & 0xffff) as usize;
    if header >> 16 != VDEV_INSTALL_KEY || fixed_len < 84 || fixed_len % 4 != 0 {
        return None;
    }
    let fixed = tlvs.get(4..4 + fixed_len)?;
    let key_idx = u8::try_from(read_u32(fixed, 12)).ok()?;
    let pairwise = match read_u32(fixed, 16) {
        0 => true,
        1 => false,
        _ => return None,
    };
    let cipher = read_u32(fixed, 20);
    // Data keys (PTK/GTK) use key_idx 0..=3; PMF IGTK (BIP-CMAC=7, BIP-GMAC=10,
    // or delete cipher=0) uses group key_idx 4..=5.
    let valid_slot = if key_idx <= 3 {
        true
    } else if matches!(key_idx, 4 | 5) {
        !pairwise && matches!(cipher, 0 | 7 | 10)
    } else {
        false
    };
    if !valid_slot {
        return None;
    }
    let len = read_u32(fixed, 80) as usize;
    let key = if cipher == 0 {
        &[][..]
    } else {
        let array = tlvs.get(4 + fixed_len..)?;
        // Linux TKIP includes the temporal key and both 8-byte MIC keys.
        if cipher == 2
            && (fixed_len < 92 || len != 32 || read_u32(fixed, 84) != 8 || read_u32(fixed, 88) != 8)
        {
            return None;
        }
        if array.len() < 4 || !(1..=32).contains(&len) {
            return None;
        }
        let array_header = read_u32(array, 0);
        if array_header >> 16 != LINUX_ARRAY_BYTE
            || (array_header & 0xffff) as usize != (len + 3) & !3
        {
            return None;
        }
        let bytes = array.get(4..4 + (array_header & 0xffff) as usize)?;
        bytes.get(..len)?
    };
    Some(LinuxKeyInstall {
        vdev_id: u8::try_from(read_u32(fixed, 0)).ok()?,
        mac: fixed[4..10].try_into().ok()?,
        key_idx,
        pairwise,
        cipher,
        key,
        rx_pn: fixed[24..32].try_into().ok()?,
    })
}

/// Decode the Linux ath11k WMI_BCN_TMPL_CMDID payload after the command header.
/// The byte array can include alignment padding. Only buf_len belongs in the MPDU.
pub fn parse_linux_beacon_template(tlvs: &[u8]) -> Option<(u32, &[u8])> {
    const MIN_BEACON_LEN: usize = 24 + 12;

    if tlvs.len() < 16 {
        return None;
    }
    let fixed_len = (read_u32(tlvs, 0) & 0xffff) as usize;
    if fixed_len < 12 {
        return None;
    }
    let vdev_id = read_u32(tlvs, 4);
    let frame_len = read_u32(tlvs, 12) as usize;
    if frame_len < MIN_BEACON_LEN {
        return None;
    }

    let mut rest = tlvs.get(4 + ((fixed_len + 3) & !3)..)?;
    while rest.len() >= 4 {
        let header = read_u32(rest, 0);
        let len = (header & 0xffff) as usize;
        let body = rest.get(4..4 + len)?;
        if header >> 16 == LINUX_ARRAY_BYTE {
            let frame = body.get(..frame_len)?;
            return (frame[0] == 0x80).then_some((vdev_id, frame));
        }
        rest = rest.get(4 + ((len + 3) & !3)..)?;
    }
    None
}

// ---------------------------------------------------------------------------
// Linux ath11k WMI-TLV Parameter Constants, Control Parsers & 2.4G Rate Control
// ---------------------------------------------------------------------------

/// Linux `ath11k` `enum wmi_tlv_vdev_param` IDs (`drivers/net/wireless/ath/ath11k/wmi.h`).
pub mod linux_vdev_param {
    pub const RTS_THRESHOLD: u32 = 0x01;
    pub const FRAGMENTATION_THRESHOLD: u32 = 0x02;
    pub const BEACON_INTERVAL: u32 = 0x03;
    pub const LISTEN_INTERVAL: u32 = 0x04;
    pub const MGMT_TX_RATE: u32 = 0x06;
    pub const SLOT_TIME: u32 = 0x07;
    pub const PREAMBLE: u32 = 0x08;
    pub const DTIM_PERIOD: u32 = 0x0d;
    pub const CHWIDTH: u32 = 0x15;
    pub const PROTECTION_MODE: u32 = 0x1a;
    pub const FIXED_RATE: u32 = 0x1b;
    pub const SGI: u32 = 0x1c;
    pub const LDPC: u32 = 0x1d;
    pub const NSS: u32 = 0x22;
    pub const TX_ENCAP_TYPE: u32 = 0x30;
    pub const TXPOWER_SCALE: u32 = 0x50;
    pub const TXPOWER_SCALE_DECR_DB: u32 = 0x51;
    pub const RX_DECAP_TYPE: u32 = 0x5b;

    pub const SLOT_TIME_LONG: u32 = 0x01;
    pub const SLOT_TIME_SHORT: u32 = 0x02;
    pub const PREAMBLE_LONG: u32 = 0x01;
    pub const PREAMBLE_SHORT: u32 = 0x02;
    pub const FIXED_RATE_NONE: u32 = 0xffff;
}

/// Linux `ath11k` `enum wmi_tlv_pdev_param` IDs (`drivers/net/wireless/ath/ath11k/wmi.h`).
pub mod linux_pdev_param {
    pub const TX_CHAIN_MASK: u32 = 0x01;
    pub const RX_CHAIN_MASK: u32 = 0x02;
    pub const TXPOWER_LIMIT2G: u32 = 0x03;
    pub const TXPOWER_LIMIT5G: u32 = 0x04;
    pub const BEACON_TX_MODE: u32 = 0x07;
    pub const PROTECTION_MODE: u32 = 0x09;
    pub const DYNAMIC_BW: u32 = 0x0a;
    pub const TXPOWER_DECR_DB: u32 = 0x4f;
}

/// Linux `ath11k` `WMI_PEER_SET_PARAM_CMDID` parameter IDs (`wmi.h`).
pub mod linux_peer_param {
    pub const MIMO_PS_STATE: u32 = 0x01;
    pub const AMPDU: u32 = 0x02;
    pub const AUTHORIZE: u32 = 0x03;
    pub const CHWIDTH: u32 = 0x04;
    pub const NSS: u32 = 0x05;
    pub const USE_4ADDR: u32 = 0x06;
    pub const CRIT_PROTO_HINT_ENABLED: u32 = 0x09;
    pub const PHYMODE: u32 = 0x0d;
    pub const USE_FIXED_PWR: u32 = 0x0e;
    pub const FIXED_RATE: u32 = 0x0f;
    pub const SET_MAX_TX_RATE: u32 = 0x11;
    pub const SET_MIN_TX_RATE: u32 = 0x12;

    pub const SMPS_NONE: u32 = 0x0;
    pub const SMPS_STATIC: u32 = 0x1;
    pub const SMPS_DYNAMIC: u32 = 0x2;

    pub const CHWIDTH_20MHZ: u32 = 0x0;
    pub const CHWIDTH_40MHZ: u32 = 0x1;
    pub const CHWIDTH_80MHZ: u32 = 0x2;
    pub const CHWIDTH_160MHZ: u32 = 0x3;
}

/// Linux `enum wmi_tlv_peer_flags` bitmasks.
pub mod linux_peer_flags {
    pub const AUTH: u32 = 0x0000_0001;
    pub const QOS: u32 = 0x0000_0002;
    pub const NEED_PTK_4_WAY: u32 = 0x0000_0004;
    pub const NEED_GTK_2_WAY: u32 = 0x0000_0010;
    pub const HE: u32 = 0x0000_0400;
    pub const APSD: u32 = 0x0000_0800;
    pub const HT: u32 = 0x0000_1000;
    pub const BW_40MHZ: u32 = 0x0000_2000;
    pub const STBC: u32 = 0x0000_8000;
    pub const LDPC: u32 = 0x0001_0000;
    pub const DYN_MIMOPS: u32 = 0x0002_0000;
    pub const STATIC_MIMOPS: u32 = 0x0004_0000;
    pub const VHT: u32 = 0x0200_0000;
    pub const BW_80MHZ: u32 = 0x0400_0000;
    pub const PMF: u32 = 0x0800_0000;
    pub const BW_160MHZ: u32 = 0x4000_0000;
}

/// Canonical 2.4 GHz legacy rate bitmask indices (`bit i` in `legacy_rates_mask`).
pub const LEGACY_2G_RATE_CCK_MASK: u16 = 0x000f;
pub const LEGACY_2G_RATE_OFDM_MASK: u16 = 0x0ff0;
pub const LEGACY_2G_RATE_ALL_MASK: u16 = 0x0fff;

/// Single 2.4 GHz legacy (11b CCK or 11g OFDM) PHY rate descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Legacy2gRate {
    /// Canonical index `0..12` (0..3 CCK 1/2/5.5/11M, 4..11 OFDM 6/9/12/18/24/36/48/54M).
    pub idx: u8,
    /// `0` = 11a/g OFDM, `1` = 11b CCK.
    pub pkt_type: u8,
    /// Hardware `PDG_FES_SETUP` rate nibble (`0..=7`).
    pub hw_rate_code: u8,
    /// Data rate in kbps (`1_000..=54_000`).
    pub rate_kbps: u32,
    /// IEEE 802.11 rate byte in 500 kbps units (`2..=108`).
    pub rate_500kbps: u8,
}

/// All 12 standard 2.4 GHz legacy rates (long-preamble CCK codes `3,2,1,0`, OFDM codes `3,7,2,6,1,5,0,4`).
pub const LEGACY_2G_RATES: [Legacy2gRate; 12] = [
    Legacy2gRate {
        idx: 0,
        pkt_type: 1,
        hw_rate_code: 3,
        rate_kbps: 1_000,
        rate_500kbps: 2,
    },
    Legacy2gRate {
        idx: 1,
        pkt_type: 1,
        hw_rate_code: 2,
        rate_kbps: 2_000,
        rate_500kbps: 4,
    },
    Legacy2gRate {
        idx: 2,
        pkt_type: 1,
        hw_rate_code: 1,
        rate_kbps: 5_500,
        rate_500kbps: 11,
    },
    Legacy2gRate {
        idx: 3,
        pkt_type: 1,
        hw_rate_code: 0,
        rate_kbps: 11_000,
        rate_500kbps: 22,
    },
    Legacy2gRate {
        idx: 4,
        pkt_type: 0,
        hw_rate_code: 3,
        rate_kbps: 6_000,
        rate_500kbps: 12,
    },
    Legacy2gRate {
        idx: 5,
        pkt_type: 0,
        hw_rate_code: 7,
        rate_kbps: 9_000,
        rate_500kbps: 18,
    },
    Legacy2gRate {
        idx: 6,
        pkt_type: 0,
        hw_rate_code: 2,
        rate_kbps: 12_000,
        rate_500kbps: 24,
    },
    Legacy2gRate {
        idx: 7,
        pkt_type: 0,
        hw_rate_code: 6,
        rate_kbps: 18_000,
        rate_500kbps: 36,
    },
    Legacy2gRate {
        idx: 8,
        pkt_type: 0,
        hw_rate_code: 1,
        rate_kbps: 24_000,
        rate_500kbps: 48,
    },
    Legacy2gRate {
        idx: 9,
        pkt_type: 0,
        hw_rate_code: 5,
        rate_kbps: 36_000,
        rate_500kbps: 72,
    },
    Legacy2gRate {
        idx: 10,
        pkt_type: 0,
        hw_rate_code: 0,
        rate_kbps: 48_000,
        rate_500kbps: 96,
    },
    Legacy2gRate {
        idx: 11,
        pkt_type: 0,
        hw_rate_code: 4,
        rate_kbps: 54_000,
        rate_500kbps: 108,
    },
];

impl Legacy2gRate {
    /// Map a Linux `ath11k` legacy rate byte (in 500 kbps units, basic-rate bit `0x80` ignored)
    /// to its canonical index `0..12`.
    pub const fn index_from_500kbps(rate_byte: u8) -> Option<u8> {
        match rate_byte & 0x7f {
            2 => Some(0),    // 1 Mbps CCK
            4 => Some(1),    // 2 Mbps CCK
            11 => Some(2),   // 5.5 Mbps CCK
            22 => Some(3),   // 11 Mbps CCK
            12 => Some(4),   // 6 Mbps OFDM
            18 => Some(5),   // 9 Mbps OFDM
            24 => Some(6),   // 12 Mbps OFDM
            36 => Some(7),   // 18 Mbps OFDM
            48 => Some(8),   // 24 Mbps OFDM
            72 => Some(9),   // 36 Mbps OFDM
            96 => Some(10),  // 48 Mbps OFDM
            108 => Some(11), // 54 Mbps OFDM
            _ => None,
        }
    }

    /// Return the short-preamble variant for 2/5.5/11 Mbps CCK when enabled.
    pub const fn with_short_preamble(self, short_preamble: bool) -> Self {
        if short_preamble && self.pkt_type == 1 && self.hw_rate_code <= 2 {
            Self {
                hw_rate_code: self.hw_rate_code + 4,
                ..self
            }
        } else {
            self
        }
    }
}

/// Zero-allocation per-peer 2.4 GHz adaptive 11b/11g rate controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Legacy2gRateControl {
    /// Supported 12-bit legacy rate mask (`LEGACY_2G_RATES` indices `0..12`).
    pub supported_mask: u16,
    /// Current selected canonical index (`0..12`).
    pub current_idx: u8,
    /// Peer/BSS supports short CCK preamble (`2/5.5/11 Mbps`).
    pub short_preamble: bool,
    /// Optional fixed-rate override (`None` = adaptive).
    pub fixed_idx: Option<u8>,
    /// Consecutive ACKed frames at `current_idx`.
    success_streak: u8,
    /// Consecutive un-ACKed frames at `current_idx`.
    fail_streak: u8,
    /// Exponential probe-up hysteresis shift (`0..=2` -> `8, 16, 32` ACKs) after step-downs
    /// to prevent rate-probe sawtooth on borderline SNR links.
    probe_backoff: u8,
}

impl Legacy2gRateControl {
    /// Descending preferred step order for 2.4 GHz throughput (OFDM 54 -> 6, then CCK 11 -> 1).
    /// Note that 11 Mbps CCK is placed below 12 Mbps OFDM and above 6 Mbps OFDM when falling back,
    /// while 6 Mbps OFDM is preferred over 5.5/2/1 Mbps CCK for robustness & airtime efficiency.
    const ORDER: [u8; 12] = [0, 1, 2, 4, 5, 3, 6, 7, 8, 9, 10, 11];
    const STEP_UP_ACKS: u8 = 8;
    const STEP_DOWN_FAILS: u8 = 2;
    const MAX_PROBE_BACKOFF: u8 = 2;

    /// Construct an adaptive controller from a peer's advertised capabilities.
    pub const fn from_capabilities(caps: &LinuxPeerCapabilities) -> Self {
        let mut mask = caps.legacy_rates_mask & LEGACY_2G_RATE_ALL_MASK;
        if mask == 0 {
            // Default to full 11b+11g if peer advertised OFDM/HT/HE or omitted legacy list.
            if (caps.flags & (linux_peer_flags::HT | linux_peer_flags::VHT | linux_peer_flags::HE))
                != 0
                || caps.phymode != 2
            {
                mask = LEGACY_2G_RATE_ALL_MASK;
            } else {
                mask = LEGACY_2G_RATE_CCK_MASK;
            }
        }
        // Start conservatively at highest supported rate <= 24 Mbps OFDM (index 8) for instant
        // reliability, then ramp up to 36/48/54 Mbps on clean ACKs.
        let start = Self::highest_supported_at_or_below(mask, 8);
        let short_preamble = (caps.caps & 0x0020) != 0;
        Self {
            supported_mask: mask,
            current_idx: start,
            short_preamble,
            fixed_idx: None,
            success_streak: 0,
            fail_streak: 0,
            probe_backoff: 0,
        }
    }

    pub const fn default_2g() -> Self {
        Self {
            supported_mask: LEGACY_2G_RATE_ALL_MASK,
            current_idx: 8, // 24 Mbps OFDM
            short_preamble: false,
            fixed_idx: None,
            success_streak: 0,
            fail_streak: 0,
            probe_backoff: 0,
        }
    }

    const fn order_pos(idx: u8) -> usize {
        let mut i = 0usize;
        while i < Self::ORDER.len() {
            if Self::ORDER[i] == idx {
                return i;
            }
            i += 1;
        }
        0
    }

    const fn highest_supported_at_or_below(mask: u16, max_idx: u8) -> u8 {
        let max_pos = Self::order_pos(max_idx);
        let mut pos = max_pos + 1;
        while pos > 0 {
            pos -= 1;
            let idx = Self::ORDER[pos];
            if (mask & (1u16 << idx)) != 0 {
                return idx;
            }
        }
        // Fallback: lowest supported bit in mask, else 1 Mbps CCK (idx 0).
        let mut i = 0usize;
        while i < Self::ORDER.len() {
            let idx = Self::ORDER[i];
            if (mask & (1u16 << idx)) != 0 {
                return idx;
            }
            i += 1;
        }
        0
    }

    /// Select the primary TX rate for one data frame (EAPOL uses robust 6M OFDM / 2M CCK).
    pub const fn select_rate(&self, is_eapol: bool, is_group: bool) -> Legacy2gRate {
        let idx = if is_group {
            // Multicast/broadcast uses lowest supported OFDM (6M) if 11g-only, else 1/2M CCK.
            if (self.supported_mask & (1u16 << 1)) != 0 {
                1
            } else if (self.supported_mask & (1u16 << 0)) != 0 {
                0
            } else {
                Self::highest_supported_at_or_below(self.supported_mask, 4)
            }
        } else if is_eapol {
            // Start mixed 11b/11g WPA handshakes at the common 2 Mbps CCK basic rate.
            // OFDM-only BSSes have CCK masked by the caller and use the lowest supported OFDM rate.
            let cck_mask = self.supported_mask & LEGACY_2G_RATE_CCK_MASK;
            if cck_mask != 0 {
                Self::highest_supported_at_or_below(cck_mask, 1)
            } else {
                Self::highest_supported_at_or_below(self.supported_mask, 4)
            }
        } else if let Some(fixed) = self.fixed_idx {
            if (fixed as usize) < LEGACY_2G_RATES.len() {
                fixed
            } else {
                self.current_idx
            }
        } else {
            self.current_idx
        };
        let base = LEGACY_2G_RATES[(idx as usize) % LEGACY_2G_RATES.len()];
        base.with_short_preamble(self.short_preamble && !is_group)
    }

    /// Return a 4-stage descending rate series (primary + 3 fallbacks) honoring `supported_mask`.
    pub fn select_series(&self, is_eapol: bool, is_group: bool) -> [Legacy2gRate; 4] {
        let primary = self.select_rate(is_eapol, is_group);
        let mut out = [primary; 4];
        if is_group || self.fixed_idx.is_some() {
            return out;
        }
        let mut pos = Self::order_pos(primary.idx);
        let mut stage = 1usize;
        while stage < 4 && pos > 0 {
            let step = if pos >= 2 { 2 } else { 1 };
            pos = pos.saturating_sub(step);
            let mut found = None;
            let mut scan = pos + 1;
            while scan > 0 {
                scan -= 1;
                let cand = Self::ORDER[scan];
                if (self.supported_mask & (1u16 << cand)) != 0 {
                    found = Some((scan, cand));
                    break;
                }
            }
            if let Some((new_pos, cand)) = found {
                pos = new_pos;
                out[stage] =
                    LEGACY_2G_RATES[cand as usize].with_short_preamble(self.short_preamble);
                stage += 1;
            } else {
                break;
            }
        }
        while stage < 4 {
            out[stage] = out[stage - 1];
            stage += 1;
        }
        out
    }

    /// Update adaptive rate state from a hardware unicast TX delivery outcome.
    pub fn on_tx_result(&mut self, delivered: bool) {
        if self.fixed_idx.is_some() {
            return;
        }
        if delivered {
            self.fail_streak = 0;
            self.success_streak = self.success_streak.saturating_add(1);
            let step_up_thresh =
                Self::STEP_UP_ACKS << self.probe_backoff.min(Self::MAX_PROBE_BACKOFF);
            if self.success_streak >= step_up_thresh {
                self.success_streak = 0;
                self.probe_backoff = 0;
                let mut pos = Self::order_pos(self.current_idx) + 1;
                while pos < Self::ORDER.len() {
                    let cand = Self::ORDER[pos];
                    if (self.supported_mask & (1u16 << cand)) != 0 {
                        self.current_idx = cand;
                        break;
                    }
                    pos += 1;
                }
            }
        } else {
            self.success_streak = 0;
            self.fail_streak = self.fail_streak.saturating_add(1);
            if self.fail_streak >= Self::STEP_DOWN_FAILS {
                self.fail_streak = 0;
                self.probe_backoff = self
                    .probe_backoff
                    .saturating_add(1)
                    .min(Self::MAX_PROBE_BACKOFF);
                let mut pos = Self::order_pos(self.current_idx);
                while pos > 0 {
                    pos -= 1;
                    let cand = Self::ORDER[pos];
                    if (self.supported_mask & (1u16 << cand)) != 0 {
                        self.current_idx = cand;
                        break;
                    }
                }
            }
        }
    }

    /// Apply a Linux WMI fixed rate value (`WMI_FIXED_RATE_NONE = 0xffff` re-enables adaptive RC).
    pub fn set_fixed_wmi_rate(&mut self, wmi_rate: u32) {
        if wmi_rate == linux_vdev_param::FIXED_RATE_NONE {
            self.fixed_idx = None;
            return;
        }
        let preamble = (wmi_rate >> 8) & 0x3;
        let hw_code = (wmi_rate & 0x1f) as u8;
        let want_pkt_type = match preamble {
            0 => 0u8, // WMI_RATE_PREAMBLE_OFDM
            1 => 1u8, // WMI_RATE_PREAMBLE_CCK
            _ => return,
        };
        let norm_code = if want_pkt_type == 1 && (4..=6).contains(&hw_code) {
            hw_code - 4
        } else {
            hw_code
        };
        let mut i = 0usize;
        while i < LEGACY_2G_RATES.len() {
            if LEGACY_2G_RATES[i].pkt_type == want_pkt_type
                && LEGACY_2G_RATES[i].hw_rate_code == norm_code
            {
                self.fixed_idx = Some(LEGACY_2G_RATES[i].idx);
                return;
            }
            i += 1;
        }
    }
}

/// Parsed peer PHY/MAC capabilities from full Linux `WMI_PEER_ASSOC_CMDID (0x6005)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxPeerCapabilities {
    pub flags: u32,
    pub caps: u32,
    pub listen_intval: u16,
    pub ht_caps: u32,
    pub max_mpdu: u32,
    pub mpdu_density: u8,
    pub rate_caps: u32,
    pub nss: u8,
    pub vht_caps: u32,
    pub phymode: u32,
    pub bw_mhz: u16,
    pub legacy_rates_mask: u16,
    pub ht_mcs_mask: u32,
    pub vht_rx_mcs_set: u32,
    pub vht_tx_mcs_set: u32,
    pub he_cap_info: u32,
    pub he_cap_info_ext: u32,
    pub he_ops: u32,
    pub he_cap_phy: [u32; 3],
    pub he_rx_mcs_80: u16,
    pub he_tx_mcs_80: u16,
    pub he_rx_mcs_160: u16,
    pub he_tx_mcs_160: u16,
    pub min_data_rate: u32,
}

impl LinuxPeerCapabilities {
    pub const fn empty() -> Self {
        Self {
            flags: 0,
            caps: 0,
            listen_intval: 0,
            ht_caps: 0,
            max_mpdu: 0,
            mpdu_density: 0,
            rate_caps: 0,
            nss: 1,
            vht_caps: 0,
            phymode: 0,
            bw_mhz: 20,
            legacy_rates_mask: 0,
            ht_mcs_mask: 0,
            vht_rx_mcs_set: 0,
            vht_tx_mcs_set: 0,
            he_cap_info: 0,
            he_cap_info_ext: 0,
            he_ops: 0,
            he_cap_phy: [0; 3],
            he_rx_mcs_80: 0,
            he_tx_mcs_80: 0,
            he_rx_mcs_160: 0,
            he_tx_mcs_160: 0,
            min_data_rate: 0,
        }
    }

    pub const fn supports_ofdm_2g(&self) -> bool {
        (self.legacy_rates_mask & LEGACY_2G_RATE_OFDM_MASK) != 0
            || (self.flags & (linux_peer_flags::HT | linux_peer_flags::VHT | linux_peer_flags::HE))
                != 0
    }

    pub const fn supports_ht(&self) -> bool {
        (self.flags & linux_peer_flags::HT) != 0 || self.ht_mcs_mask != 0
    }

    pub const fn supports_he(&self) -> bool {
        (self.flags & linux_peer_flags::HE) != 0
    }

    /// Derive bandwidth in MHz from Linux `WMI_PEER_*MHZ` flags or `enum wmi_phy_mode`.
    pub const fn resolve_bw_mhz(flags: u32, phymode: u32) -> u16 {
        if (flags & linux_peer_flags::BW_160MHZ) != 0 || matches!(phymode, 15 | 20) {
            160
        } else if (flags & linux_peer_flags::BW_80MHZ) != 0
            || matches!(phymode, 10 | 13 | 14 | 18 | 19 | 23)
        {
            80
        } else if (flags & linux_peer_flags::BW_40MHZ) != 0
            || matches!(phymode, 6 | 7 | 9 | 12 | 17 | 22)
        {
            40
        } else {
            20
        }
    }
}

/// Complete parsed Linux `WMI_PEER_ASSOC_CMDID (0x6005)` (port state + full PHY/MAC caps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxPeerAssocFull {
    pub assoc: LinuxPeerAssoc,
    pub caps: LinuxPeerCapabilities,
}

/// Parse the complete Linux `WMI_PEER_ASSOC_CMDID` TLV stream (`0x0065` fixed struct plus
/// optional legacy rates, HT rates, VHT rate set `0x0066`, and HE rate set array `0x0012`/`0x0285`).
/// Gracefully accepts minimal 24-byte fixed payloads as well as full 160-byte Linux payloads.
pub fn parse_linux_peer_assoc_full(tlvs: &[u8]) -> Option<LinuxPeerAssocFull> {
    const TAG_ARRAY_STRUCT: u32 = 0x0012;
    const TAG_VHT_RATE_SET: u32 = 0x0066;
    const TAG_HE_RATE_SET: u32 = 0x0285;

    let assoc = parse_linux_peer_assoc_command(tlvs)?;
    let header = read_u32(tlvs, 0);
    let fixed_len = (header & 0xffff) as usize;
    let fixed = tlvs.get(4..4 + fixed_len)?;

    let mut caps = LinuxPeerCapabilities::empty();
    caps.flags = read_u32(fixed, 20);
    if fixed_len >= 28 {
        caps.caps = read_u32(fixed, 24);
    }
    if fixed_len >= 32 {
        caps.listen_intval = (read_u32(fixed, 28) & 0xffff) as u16;
    }
    if fixed_len >= 36 {
        caps.ht_caps = read_u32(fixed, 32);
    }
    if fixed_len >= 40 {
        caps.max_mpdu = read_u32(fixed, 36);
    }
    if fixed_len >= 44 {
        caps.mpdu_density = (read_u32(fixed, 40) & 0xff) as u8;
    }
    if fixed_len >= 48 {
        caps.rate_caps = read_u32(fixed, 44);
    }
    if fixed_len >= 52 {
        let raw_nss = read_u32(fixed, 48);
        caps.nss = if raw_nss == 0 {
            1
        } else {
            raw_nss.min(8) as u8
        };
    }
    if fixed_len >= 56 {
        caps.vht_caps = read_u32(fixed, 52);
    }
    if fixed_len >= 60 {
        caps.phymode = read_u32(fixed, 56);
    }
    let num_legacy = if fixed_len >= 72 {
        read_u32(fixed, 68) as usize
    } else {
        0
    };
    let num_ht = if fixed_len >= 76 {
        read_u32(fixed, 72) as usize
    } else {
        0
    };
    // Full Linux `wmi_peer_assoc_complete_cmd` layout after `wmi_ppe_threshold` (40 B at +0x50..+0x77):
    // +0x78 peer_he_cap_info, +0x7c peer_he_ops, +0x80..+0x8b peer_he_cap_phy[3],
    // +0x8c peer_he_mcs, +0x90 peer_he_cap_info_ext, +0x98 min_data_rate.
    if fixed_len >= 124 {
        caps.he_cap_info = read_u32(fixed, 120);
    }
    if fixed_len >= 128 {
        caps.he_ops = read_u32(fixed, 124);
    }
    if fixed_len >= 140 {
        caps.he_cap_phy = [
            read_u32(fixed, 128),
            read_u32(fixed, 132),
            read_u32(fixed, 136),
        ];
    }
    if fixed_len >= 148 {
        caps.he_cap_info_ext = read_u32(fixed, 144);
    }
    if fixed_len >= 156 {
        caps.min_data_rate = read_u32(fixed, 152);
    }
    caps.bw_mhz = LinuxPeerCapabilities::resolve_bw_mhz(caps.flags, caps.phymode);

    // Walk trailing TLVs: [ARRAY_BYTE legacy_rates], [ARRAY_BYTE ht_rates],
    // [VHT_RATE_SET 0x0066], [ARRAY_STRUCT 0x0012 -> HE_RATE_SET 0x0285*].
    let mut rest = tlvs.get(4 + ((fixed_len + 3) & !3)..).unwrap_or(&[]);
    let mut byte_array_idx = 0usize;
    while rest.len() >= 4 {
        let th = read_u32(rest, 0);
        let tag = th >> 16;
        let len = (th & 0xffff) as usize;
        let padded = (len + 3) & !3;
        let Some(body) = rest.get(4..4 + len) else {
            break;
        };
        match tag {
            LINUX_ARRAY_BYTE => {
                if byte_array_idx == 0 {
                    let count = if num_legacy > 0 {
                        num_legacy.min(len)
                    } else {
                        len
                    };
                    for &rate_byte in &body[..count] {
                        if let Some(idx) = Legacy2gRate::index_from_500kbps(rate_byte) {
                            caps.legacy_rates_mask |= 1u16 << idx;
                        }
                    }
                } else if byte_array_idx == 1 {
                    let count = if num_ht > 0 { num_ht.min(len) } else { len };
                    for &mcs in &body[..count] {
                        if mcs < 32 {
                            caps.ht_mcs_mask |= 1u32 << mcs;
                        }
                    }
                }
                byte_array_idx += 1;
            }
            TAG_VHT_RATE_SET if len >= 16 => {
                caps.vht_rx_mcs_set = read_u32(body, 4);
                caps.vht_tx_mcs_set = read_u32(body, 12);
            }
            TAG_ARRAY_STRUCT => {
                let mut sub = body;
                let mut he_idx = 0usize;
                while sub.len() >= 4 {
                    let sh = read_u32(sub, 0);
                    let stag = sh >> 16;
                    let slen = (sh & 0xffff) as usize;
                    let spadded = (slen + 3) & !3;
                    let Some(sbody) = sub.get(4..4 + slen) else {
                        break;
                    };
                    if stag == TAG_HE_RATE_SET && slen >= 8 {
                        let rx = (read_u32(sbody, 0) & 0xffff) as u16;
                        let tx = (read_u32(sbody, 4) & 0xffff) as u16;
                        if he_idx == 0 {
                            caps.he_rx_mcs_80 = rx;
                            caps.he_tx_mcs_80 = tx;
                        } else if he_idx == 1 {
                            caps.he_rx_mcs_160 = rx;
                            caps.he_tx_mcs_160 = tx;
                        }
                        he_idx += 1;
                    }
                    let Some(next_sub) = sub.get(4 + spadded..) else {
                        break;
                    };
                    sub = next_sub;
                }
            }
            _ => {}
        }
        let Some(next) = rest.get(4 + padded..) else {
            break;
        };
        rest = next;
    }

    Some(LinuxPeerAssocFull { assoc, caps })
}

/// Parse Linux `WMI_VDEV_DOWN_CMDID (0x5007)` TLV (`WMI_TAG_VDEV_DOWN_CMD = 0x005e`).
pub fn parse_linux_vdev_down(tlvs: &[u8]) -> Option<u8> {
    const TAG_VDEV_DOWN: u32 = 0x005e;
    let header = read_u32(tlvs.get(..4)?, 0);
    let len = (header & 0xffff) as usize;
    if header >> 16 != TAG_VDEV_DOWN || len < 4 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    u8::try_from(read_u32(body, 0)).ok()
}

/// Parsed Linux `WMI_VDEV_SET_PARAM_CMDID (0x5008)` (`WMI_TAG_VDEV_SET_PARAM_CMD = 0x005f`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxVdevSetParam {
    pub vdev_id: u8,
    pub param_id: u32,
    pub param_value: u32,
}

pub fn parse_linux_vdev_set_param(tlvs: &[u8]) -> Option<LinuxVdevSetParam> {
    const TAG_VDEV_SET_PARAM: u32 = 0x005f;
    let header = read_u32(tlvs.get(..4)?, 0);
    let len = (header & 0xffff) as usize;
    if header >> 16 != TAG_VDEV_SET_PARAM || len < 12 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    Some(LinuxVdevSetParam {
        vdev_id: u8::try_from(read_u32(body, 0)).ok()?,
        param_id: read_u32(body, 4),
        param_value: read_u32(body, 8),
    })
}

/// Parsed Linux `WMI_PDEV_SET_PARAM_CMDID (0x4003)` (`WMI_TAG_PDEV_SET_PARAM_CMD = 0x0052`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxPdevSetParam {
    pub pdev_id: u32,
    pub param_id: u32,
    pub param_value: u32,
}

pub fn parse_linux_pdev_set_param(tlvs: &[u8]) -> Option<LinuxPdevSetParam> {
    const TAG_PDEV_SET_PARAM: u32 = 0x0052;
    let header = read_u32(tlvs.get(..4)?, 0);
    let len = (header & 0xffff) as usize;
    if header >> 16 != TAG_PDEV_SET_PARAM || len < 12 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    Some(LinuxPdevSetParam {
        pdev_id: read_u32(body, 0),
        param_id: read_u32(body, 4),
        param_value: read_u32(body, 8),
    })
}

/// Parsed Linux `WMI_PEER_SET_PARAM_CMDID (0x6004)` (`WMI_TAG_PEER_SET_PARAM_CMD = 0x0064`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxPeerSetParam {
    pub vdev_id: u8,
    pub mac: [u8; 6],
    pub param_id: u32,
    pub param_value: u32,
}

pub fn parse_linux_peer_set_param(tlvs: &[u8]) -> Option<LinuxPeerSetParam> {
    const TAG_PEER_SET_PARAM: u32 = 0x0064;
    let header = read_u32(tlvs.get(..4)?, 0);
    let len = (header & 0xffff) as usize;
    if header >> 16 != TAG_PEER_SET_PARAM || len < 20 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    Some(LinuxPeerSetParam {
        vdev_id: u8::try_from(read_u32(body, 0)).ok()?,
        mac: body[4..10].try_into().ok()?,
        param_id: read_u32(body, 12),
        param_value: read_u32(body, 16),
    })
}

/// One WMM/EDCA Access Category (`BE=0, BK=1, VI=2, VO=3`) from `struct wmi_wmm_params`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxWmmAcParams {
    pub cwmin: u16,
    pub cwmax: u16,
    pub aifs: u8,
    pub txoplimit: u16,
    pub acm: bool,
    pub no_ack: bool,
}

fn parse_wmm_ac_struct(
    bytes: &[u8],
    allowed_tag_a: u32,
    allowed_tag_b: u32,
) -> Option<LinuxWmmAcParams> {
    if bytes.len() < 28 {
        return None;
    }
    let hdr = read_u32(bytes, 0);
    let tag = hdr >> 16;
    let len = (hdr & 0xffff) as usize;
    if (tag != allowed_tag_a && tag != allowed_tag_b) || len < 24 {
        return None;
    }
    Some(LinuxWmmAcParams {
        cwmin: (read_u32(bytes, 4) & 0xffff) as u16,
        cwmax: (read_u32(bytes, 8) & 0xffff) as u16,
        aifs: (read_u32(bytes, 12) & 0xff) as u8,
        txoplimit: (read_u32(bytes, 16) & 0xffff) as u16,
        acm: read_u32(bytes, 20) != 0,
        no_ack: read_u32(bytes, 24) != 0,
    })
}

/// Parsed Linux `WMI_VDEV_SET_WMM_PARAMS_CMDID (0x500d)` (`WMI_TAG_VDEV_SET_WMM_PARAMS_CMD = 0x00c7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxVdevWmmParams {
    pub vdev_id: u8,
    pub ac: [LinuxWmmAcParams; 4],
    pub wmm_param_type: u32,
}

/// Parse Linux `ath11k_wmi_send_wmm_update_cmd_tlv` (`struct wmi_vdev_set_wmm_params_cmd`).
/// Layout: `tlv_header (0x00c7, 120B)` + `vdev_id (4B)` + `4 * wmi_wmm_params (112B)` + `wmm_param_type (4B)`.
/// Note: upstream Linux tags inner `wmm_params[ac]` with `0x00c7`; also accept `WMI_TAG_WMM_PARAMS (0x0054)`.
pub fn parse_linux_vdev_wmm_params(tlvs: &[u8]) -> Option<LinuxVdevWmmParams> {
    const TAG_VDEV_WMM: u32 = 0x00c7;
    const TAG_WMM_PARAMS: u32 = 0x0054;
    let header = read_u32(tlvs.get(..4)?, 0);
    let len = (header & 0xffff) as usize;
    if header >> 16 != TAG_VDEV_WMM || len < 120 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    let vdev_id = u8::try_from(read_u32(body, 0)).ok()?;
    let mut ac = [LinuxWmmAcParams::default(); 4];
    for (idx, dst) in ac.iter_mut().enumerate() {
        let off = 4 + idx * 28;
        *dst = parse_wmm_ac_struct(&body[off..off + 28], TAG_VDEV_WMM, TAG_WMM_PARAMS)?;
    }
    let wmm_param_type = read_u32(body, 116);
    Some(LinuxVdevWmmParams {
        vdev_id,
        ac,
        wmm_param_type,
    })
}

/// Parsed Linux `WMI_PDEV_SET_WMM_PARAMS_CMDID (0x4006)` (`WMI_TAG_PDEV_SET_WMM_PARAMS_CMD = 0x0053`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxPdevWmmParams {
    pub pdev_id: u32,
    pub ac: [LinuxWmmAcParams; 4],
}

pub fn parse_linux_pdev_wmm_params(tlvs: &[u8]) -> Option<LinuxPdevWmmParams> {
    const TAG_PDEV_WMM: u32 = 0x0053;
    const TAG_WMM_PARAMS: u32 = 0x0054;
    let header = read_u32(tlvs.get(..4)?, 0);
    let len = (header & 0xffff) as usize;
    if header >> 16 != TAG_PDEV_WMM || len < 4 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    let pdev_id = read_u32(body, 0);
    let rest = tlvs.get(4 + ((len + 3) & !3)..)?;
    if rest.len() < 4 * 28 {
        return None;
    }
    let mut ac = [LinuxWmmAcParams::default(); 4];
    for (idx, dst) in ac.iter_mut().enumerate() {
        let off = idx * 28;
        *dst = parse_wmm_ac_struct(&rest[off..off + 28], TAG_WMM_PARAMS, TAG_PDEV_WMM)?;
    }
    Some(LinuxPdevWmmParams { pdev_id, ac })
}

/// Extract the 12-bit legacy rate mask (`LEGACY_2G_RATES` bits `0..11`) from an 802.11 Beacon's
/// Supported Rates (IE 1) and Extended Supported Rates (IE 50) elements.
pub fn beacon_legacy_rates_mask(bcn_bytes: &[u8]) -> u16 {
    let mut mask = 0u16;
    let mut pos = 36usize;
    while pos + 2 <= bcn_bytes.len() {
        let id = bcn_bytes[pos];
        let len = usize::from(bcn_bytes[pos + 1]);
        let end = pos + 2 + len;
        if end > bcn_bytes.len() {
            break;
        }
        if id == 1 || id == 50 {
            for &rate_byte in &bcn_bytes[pos + 2..end] {
                if let Some(idx) = Legacy2gRate::index_from_500kbps(rate_byte) {
                    mask |= 1u16 << idx;
                }
            }
        }
        pos = end;
    }
    mask
}

/// Extract `(dtim_count, dtim_period)` from an 802.11 Beacon frame's TIM IE (ID 5).
pub fn beacon_tim_dtim_info(bcn_bytes: &[u8]) -> Option<(u8, u8)> {
    let mut pos = 36usize;
    while pos + 2 <= bcn_bytes.len() {
        let id = bcn_bytes[pos];
        let len = usize::from(bcn_bytes[pos + 1]);
        let end = pos + 2 + len;
        if end > bcn_bytes.len() {
            break;
        }
        if id == 5 && len >= 4 {
            return Some((bcn_bytes[pos + 2], bcn_bytes[pos + 3]));
        }
        pos = end;
    }
    None
}

/// Set bit 0 (Multicast/Broadcast Delivery Indication) in an assembled Beacon frame's TIM IE
/// when `dtim_count == 0`. Returns `true` if the TIM IE was found and marked for DTIM delivery.
pub fn mark_beacon_tim_group_buffered(bcn_bytes: &mut [u8]) -> bool {
    let mut pos = 36usize;
    while pos + 2 <= bcn_bytes.len() {
        let id = bcn_bytes[pos];
        let len = usize::from(bcn_bytes[pos + 1]);
        let end = pos + 2 + len;
        if end > bcn_bytes.len() {
            break;
        }
        if id == 5 && len >= 4 {
            if bcn_bytes[pos + 2] == 0 {
                bcn_bytes[pos + 4] |= 0x01;
                return true;
            }
            return false;
        }
        pos = end;
    }
    false
}

// ---------------------------------------------------------------------------
// Wave 2: 2.4 GHz Adaptive 802.11n HT20 1SS -> 11g OFDM -> 11b CCK Rate Control
// ---------------------------------------------------------------------------

/// 802.11n HT20 1SS PHY bitrates in kbps (LGI 0.8 us vs SGI 0.4 us) for MCS 0..=7.
pub const HT20_1SS_LGI_KBPS: [u32; 8] = [
    6_500, 13_000, 19_500, 26_000, 39_000, 52_000, 58_500, 65_000,
];
pub const HT20_1SS_SGI_KBPS: [u32; 8] = [
    7_200, 14_400, 21_700, 28_900, 43_300, 57_800, 65_000, 72_200,
];

/// Selected 2.4 GHz TX rate: either 802.11n HT20 1SS or legacy 11b CCK / 11g OFDM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rate2gChoice {
    Legacy(Legacy2gRate),
    Ht20 { mcs: u8, short_gi: bool, ldpc: bool },
}

impl Rate2gChoice {
    /// `WMI_RATE_PREAMBLE_*` code (`0=OFDM, 1=CCK, 2=HT`).
    pub const fn preamble(self) -> u8 {
        match self {
            Self::Legacy(r) => r.pkt_type,
            Self::Ht20 { .. } => 2,
        }
    }

    /// Hardware rate code (`0..=7`) for OFDM/CCK or HT20 MCS (`0..=15`).
    pub const fn mcs_or_rate_code(self) -> u8 {
        match self {
            Self::Legacy(r) => r.hw_rate_code,
            Self::Ht20 { mcs, .. } => mcs & 0x0f,
        }
    }

    /// Spatial stream count (`1` for legacy/1SS HT20 `MCS 0..=7`, `2` for 2SS HT20 `MCS 8..=15`).
    pub const fn nss(self) -> u8 {
        match self {
            Self::Legacy(_) => 1,
            Self::Ht20 { mcs, .. } => {
                if (mcs & 0x0f) >= 8 {
                    2
                } else {
                    1
                }
            }
        }
    }

    /// Guard interval flag (`0` = 0.8 us LGI, `1` = 0.4 us SGI).
    pub const fn short_gi(self) -> bool {
        match self {
            Self::Legacy(_) => false,
            Self::Ht20 { short_gi, .. } => short_gi,
        }
    }

    /// Nominal PHY bitrate in kbps (1SS `6.5..72.2 Mbps`, 2SS `13.0..144.4 Mbps`).
    pub const fn rate_kbps(self) -> u32 {
        match self {
            Self::Legacy(r) => r.rate_kbps,
            Self::Ht20 { mcs, short_gi, .. } => {
                let idx = (mcs & 0x07) as usize;
                let base = if short_gi {
                    HT20_1SS_SGI_KBPS[idx]
                } else {
                    HT20_1SS_LGI_KBPS[idx]
                };
                if (mcs & 0x0f) >= 8 {
                    base * 2
                } else {
                    base
                }
            }
        }
    }
}

/// 802.11ax HE20 1SS SU PHY bitrates in kbps indexed by `[gi][mcs]` where:
/// - `gi = 0`: `0.8 us` GI (8.6 .. 143.4 Mbps)
/// - `gi = 1`: `1.6 us` GI (8.1 .. 135.4 Mbps)
/// - `gi = 2`: `3.2 us` GI (7.3 .. 121.9 Mbps)
///
/// 2SS bitrates are exact `2x` the 1SS table values (17.2 .. 286.8 Mbps).
pub const HE20_1SS_KBPS: [[u32; 12]; 3] = [
    // 0.8 us GI
    [
        8_600, 17_200, 25_800, 34_400, 51_600, 68_800, 77_400, 86_000, 103_200, 114_700, 129_000,
        143_400,
    ],
    // 1.6 us GI
    [
        8_100, 16_300, 24_400, 32_500, 48_800, 65_000, 73_100, 81_300, 97_500, 108_300, 121_900,
        135_400,
    ],
    // 3.2 us GI
    [
        7_300, 14_600, 21_900, 29_200, 43_800, 58_500, 65_800, 73_100, 87_700, 97_500, 109_700,
        121_900,
    ],
];

/// 802.11ax HE Guard Interval (`HTT_PPDU_STATS_SGI_*` / `WMI_HE_GI`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HeGi {
    Gi0_8Us = 0,
    Gi1_6Us = 1,
    Gi3_2Us = 2,
}

impl HeGi {
    /// Linux `enum htt_ppdu_stats_gi` encoding (`0 = 0.8us`, `2 = 1.6us`, `3 = 3.2us`).
    pub const fn to_htt_gi(self) -> u8 {
        match self {
            Self::Gi0_8Us => 0,
            Self::Gi1_6Us => 2,
            Self::Gi3_2Us => 3,
        }
    }

    pub const fn table_idx(self) -> usize {
        self as usize
    }
}

/// 802.11ax HE-LTF symbol duration (`1x` = 3.2 us, `2x` = 6.4 us, `4x` = 12.8 us).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HeLtf {
    Ltf1x = 0,
    Ltf2x = 1,
    Ltf4x = 2,
}

/// Selected 802.11ax HE20 Single-User (SU) rate (`MCS 0..=11`, `1SS` or `2SS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct He20Rate {
    pub mcs: u8,
    pub nss: u8,
    pub gi: HeGi,
    pub ltf: HeLtf,
    pub ldpc: bool,
}

impl He20Rate {
    pub const fn new(mcs: u8, nss: u8, gi: HeGi, ltf: HeLtf, ldpc: bool) -> Self {
        let clamped_mcs = if mcs > 11 { 11 } else { mcs };
        let clamped_nss = if nss < 1 {
            1
        } else if nss > 2 {
            2
        } else {
            nss
        };
        Self {
            mcs: clamped_mcs,
            nss: clamped_nss,
            gi,
            ltf,
            ldpc,
        }
    }

    /// Nominal HE20 SU PHY bitrate in kbps.
    pub const fn rate_kbps(self) -> u32 {
        let mcs_idx = if self.mcs > 11 { 11 } else { self.mcs as usize };
        let nss = if self.nss < 1 {
            1
        } else if self.nss > 2 {
            2
        } else {
            self.nss as u32
        };
        HE20_1SS_KBPS[self.gi.table_idx()][mcs_idx] * nss
    }
}

/// Decode IEEE 802.11ax §9.4.2.248.4 2-bit per-stream HE MCS support map (`<= 80 MHz`)
/// for 0-based spatial stream index `ss_idx` (`0` = 1SS, `1` = 2SS):
/// - `0b00` => `Some(7)` (MCS 0..=7)
/// - `0b01` => `Some(9)` (MCS 0..=9)
/// - `0b10` => `Some(11)` (MCS 0..=11)
/// - `0b11` => `None` (not supported)
pub const fn decode_he_mcs_map_ss(mcs_map: u16, ss_idx: u8) -> Option<u8> {
    if ss_idx >= 8 {
        return None;
    }
    match (mcs_map >> ((ss_idx as u32) * 2)) & 0x03 {
        0 => Some(7),
        1 => Some(9),
        2 => Some(11),
        _ => None,
    }
}

/// Extended 2.4 GHz TX rate choice including 802.11ax HE20 SU alongside HT20 and legacy rates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rate2gHeChoice {
    Legacy(Legacy2gRate),
    Ht20 { mcs: u8, short_gi: bool, ldpc: bool },
    He20(He20Rate),
}

impl Rate2gHeChoice {
    /// `WMI_RATE_PREAMBLE_*` code (`0=OFDM, 1=CCK, 2=HT, 4=HE`).
    pub const fn preamble(self) -> u8 {
        match self {
            Self::Legacy(r) => r.pkt_type,
            Self::Ht20 { .. } => 2,
            Self::He20(_) => 4,
        }
    }

    /// Spatial stream count (`1` or `2`).
    pub const fn nss(self) -> u8 {
        match self {
            Self::Legacy(_) | Self::Ht20 { .. } => 1,
            Self::He20(r) => r.nss,
        }
    }

    /// Hardware rate code (`0..=7`) for legacy, `0..=7` for HT20, or `0..=11` for HE20.
    pub const fn mcs_or_rate_code(self) -> u8 {
        match self {
            Self::Legacy(r) => r.hw_rate_code,
            Self::Ht20 { mcs, .. } => mcs & 0x07,
            Self::He20(r) => r.mcs,
        }
    }

    /// Linux `enum htt_ppdu_stats_gi` encoding.
    pub const fn htt_gi(self) -> u8 {
        match self {
            Self::Legacy(_) => 0,
            Self::Ht20 { short_gi, .. } => {
                if short_gi {
                    1
                } else {
                    0
                }
            }
            Self::He20(r) => r.gi.to_htt_gi(),
        }
    }

    /// Nominal PHY bitrate in kbps.
    pub const fn rate_kbps(self) -> u32 {
        match self {
            Self::Legacy(r) => r.rate_kbps,
            Self::Ht20 { mcs, short_gi, .. } => {
                let idx = (mcs & 0x07) as usize;
                if short_gi {
                    HT20_1SS_SGI_KBPS[idx]
                } else {
                    HT20_1SS_LGI_KBPS[idx]
                }
            }
            Self::He20(r) => r.rate_kbps(),
        }
    }
}

/// Zero-allocation per-peer 2.4 GHz adaptive rate controller supporting 802.11ax HE20 SU
/// (`MCS 0..=11`, 1SS/2SS, GI 0.8/1.6/3.2 us, LTF 1x/2x/4x, LDPC) -> 802.11n HT20 1SS
/// (`MCS 0..=7`, LGI/SGI, BCC/LDPC) -> 11g OFDM -> 11b CCK.
///
/// Backward-compatible by default: [`Adaptive2gRateControl::from_capabilities`] leaves
/// `he_enabled = false`, preserving identical HT20 -> OFDM -> CCK behavior until opted in via
/// [`Adaptive2gRateControl::from_capabilities_with_he`] or [`Adaptive2gRateControl::set_he_enabled`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adaptive2gRateControl {
    /// Underlying Wave 1 legacy 11b/11g controller (used for non-HT peers, EAPOL, and fallback).
    pub legacy: Legacy2gRateControl,
    /// Peer advertised 802.11n HT support with at least one 1SS MCS (`0..=7`).
    pub ht_supported: bool,
    /// Peer supported 1SS HT MCS bitmask (`bit 0..7` = MCS `0..7`).
    pub ht_mcs_mask: u8,
    /// Peer supported 2SS HT MCS bitmask (`bit 0..7` = MCS `8..15`), gated by `max_tx_nss >= 2`.
    pub ht_mcs_mask_2ss: u8,
    /// Effective max HT20 spatial streams (`1` or `2`).
    pub ht_max_nss: u8,
    /// Peer advertised HT20 Short GI (`ht_caps & BIT(5)`).
    pub ht_sgi_20: bool,
    /// Peer advertised HT LDPC (`(flags & LDPC) != 0 && (ht_caps & BIT(0)) != 0`).
    pub ht_ldpc: bool,
    /// VDEV-level SGI override (`false` disables SGI even if peer supports it).
    pub allow_sgi: bool,
    /// VDEV-level LDPC override (`false` disables LDPC even if peer supports it).
    pub allow_ldpc: bool,
    /// Currently transmitting in HT20 mode (`false` = fallen back to legacy OFDM/CCK).
    pub in_ht: bool,
    /// Current HT20 1SS MCS (`0..=7`).
    pub current_mcs: u8,
    /// Whether top-gear SGI is currently active on `current_mcs`.
    pub active_sgi: bool,
    /// Whether LDPC is currently active on HT20 transmissions.
    pub active_ldpc: bool,
    /// Optional fixed HT override from `WMI_PEER_SET_PARAM` / `WMI_VDEV_SET_PARAM`.
    pub fixed_ht: Option<(u8, bool, bool)>,
    /// Opt-in gate enabling the 802.11ax HE20 SU tier (default `false` for HT20/legacy compat).
    pub he_enabled: bool,
    /// Peer advertised 802.11ax HE support with at least 1SS MCS 0..=7.
    pub he_supported: bool,
    /// Max peer-supported HE20 1SS MCS (`7`, `9`, or `11`).
    pub he_max_mcs_1ss: u8,
    /// Max peer-supported HE20 2SS MCS (`7`, `9`, or `11`; `0` if 2SS unsupported).
    pub he_max_mcs_2ss: u8,
    /// Effective max HE20 spatial streams (`1` or `2`, clamped by peer and radio `max_tx_nss`).
    pub he_nss: u8,
    /// Peer advertised HE LDPC coding in payload.
    pub he_ldpc: bool,
    /// Currently transmitting in 802.11ax HE20 SU mode.
    pub in_he: bool,
    /// Current HE20 SU MCS (`0..=11`).
    pub current_he_mcs: u8,
    /// Current HE20 SU spatial stream count (`1` or `2`).
    pub current_he_nss: u8,
    /// Current HE20 SU Guard Interval.
    pub current_he_gi: HeGi,
    /// Current HE20 SU LTF duration.
    pub current_he_ltf: HeLtf,
    /// Optional fixed HE20 SU rate override.
    pub fixed_he: Option<He20Rate>,
    success_streak: u8,
    fail_streak: u8,
    eapol_fail_streak: u8,
    probe_backoff: u8,
}

impl Adaptive2gRateControl {
    const STEP_UP_ACKS: u8 = 8;
    const STEP_DOWN_FAILS: u8 = 2;
    const MAX_PROBE_BACKOFF: u8 = 2;
    const HT_CAP_LDPC_BIT: u32 = 1 << 0;
    const HT_CAP_SGI20_BIT: u32 = 1 << 5;
    /// Linux `WMI_HOST_RC_SGI_FLAG (0x04)` set in `peer_rate_caps` under default GI (`mac.c:2026-2033`).
    const RATE_CAP_SGI_BIT: u32 = 1 << 2;
    /// IEEE 802.11ax HE PHY Capabilities byte 1 bit 5 (`he_cap_phy[0]` bit 13): LDPC coding in payload.
    const HE_PHY_CAP0_LDPC_BIT: u32 = 1 << 13;

    /// Construct an adaptive 2.4 GHz controller from full peer association capabilities
    /// with `he_enabled = false` and `max_tx_nss = 1` (100% backward-compatible 1SS HT20 -> OFDM -> CCK).
    pub const fn from_capabilities(caps: &LinuxPeerCapabilities) -> Self {
        Self::build_from_capabilities(caps, false, 1)
    }

    /// Construct an adaptive 2.4 GHz HT20 controller honoring `max_tx_nss` (`1` for 1x1 Stage C,
    /// `2` for Wave 3B-1 2x2 MIMO enabling 2SS `MCS 8..=15` up to `144.4 Mbps`).
    pub const fn from_capabilities_with_nss(caps: &LinuxPeerCapabilities, max_tx_nss: u8) -> Self {
        Self::build_from_capabilities(caps, false, max_tx_nss)
    }

    /// Construct an adaptive 5 GHz controller (11a OFDM `6..54 Mbps` + HT20 `MCS 0..=7/15`,
    /// strictly disallowing 11b CCK rates on 5 GHz).
    pub const fn from_capabilities_5g(caps: &LinuxPeerCapabilities, max_tx_nss: u8) -> Self {
        let mut rc = Self::build_from_capabilities(caps, false, max_tx_nss);
        rc.legacy.supported_mask &= LEGACY_2G_RATE_OFDM_MASK;
        if rc.legacy.supported_mask == 0 {
            rc.legacy.supported_mask = LEGACY_2G_RATE_OFDM_MASK;
        }
        if rc.legacy.current_idx < 4 {
            rc.legacy.current_idx =
                Legacy2gRateControl::highest_supported_at_or_below(rc.legacy.supported_mask, 4);
        }
        rc
    }

    /// Construct an adaptive 2.4 GHz controller with the 802.11ax HE20 SU tier opted in
    /// (`max_tx_nss` = `1` for 1-chain Stage C or `2` for 2x2 MIMO).
    pub const fn from_capabilities_with_he(caps: &LinuxPeerCapabilities, max_tx_nss: u8) -> Self {
        Self::build_from_capabilities(caps, true, max_tx_nss)
    }

    const fn build_from_capabilities(
        caps: &LinuxPeerCapabilities,
        enable_he: bool,
        max_tx_nss: u8,
    ) -> Self {
        let legacy = Legacy2gRateControl::from_capabilities(caps);
        let ht_flag = (caps.flags & linux_peer_flags::HT) != 0;
        let mut ht_mcs_mask = (caps.ht_mcs_mask & 0xff) as u8;
        if ht_flag && ht_mcs_mask == 0 && caps.ht_caps != 0 {
            ht_mcs_mask = 0xff;
        }
        let ht_supported = ht_flag && ht_mcs_mask != 0;
        let ht_sgi_20 = ht_supported
            && ((caps.ht_caps & Self::HT_CAP_SGI20_BIT) != 0
                || (caps.rate_caps & Self::RATE_CAP_SGI_BIT) != 0);
        let ht_ldpc = ht_supported
            && (caps.flags & linux_peer_flags::LDPC) != 0
            && (caps.ht_caps & Self::HT_CAP_LDPC_BIT) != 0;
        // Start conservatively at highest supported MCS <= 4 (39 Mbps LGI) for instant reliability,
        // then ramp smoothly up to MCS 7 LGI (65 Mbps) -> MCS 7 SGI (72.2 Mbps) on clean ACKs.
        let start_mcs = Self::highest_mcs_at_or_below(ht_mcs_mask, 4);

        // Parse 802.11ax HE20 SU 1SS/2SS MCS support from `LinuxPeerCapabilities`.
        let he_flag = (caps.flags & linux_peer_flags::HE) != 0;
        let mcs_map = if caps.he_rx_mcs_80 != 0 {
            caps.he_rx_mcs_80
        } else if caps.he_tx_mcs_80 != 0 {
            caps.he_tx_mcs_80
        } else {
            // Minimal HE peer without explicit rate set TLV: assume 1SS MCS 0..=7 (`0xfffc`).
            0xfffc
        };
        let he_1ss = if he_flag {
            decode_he_mcs_map_ss(mcs_map, 0)
        } else {
            None
        };
        let he_2ss = if he_flag {
            decode_he_mcs_map_ss(mcs_map, 1)
        } else {
            None
        };
        let (he_supported, he_max_mcs_1ss) = match he_1ss {
            Some(m) => (true, m),
            None => (false, 0),
        };
        let tx_nss_cap = if max_tx_nss < 1 {
            1
        } else if max_tx_nss > 2 {
            2
        } else {
            max_tx_nss
        };
        let peer_nss_cap = if caps.nss < 1 { 1 } else { caps.nss };
        let ht_mcs_mask_2ss = if ht_supported && peer_nss_cap >= 2 && tx_nss_cap >= 2 {
            let raw = ((caps.ht_mcs_mask >> 8) & 0xff) as u8;
            if raw == 0 && caps.ht_caps != 0 {
                0xff
            } else {
                raw
            }
        } else {
            0
        };
        let ht_max_nss = if ht_mcs_mask_2ss != 0 { 2 } else { 1 };
        let (he_max_mcs_2ss, he_nss) = match he_2ss {
            Some(m2) if he_supported && peer_nss_cap >= 2 && tx_nss_cap >= 2 => (m2, 2),
            _ if he_supported => (0, 1),
            _ => (0, 1),
        };
        let he_ldpc = he_supported
            && ((caps.flags & linux_peer_flags::LDPC) != 0
                || (caps.he_cap_phy[0] & Self::HE_PHY_CAP0_LDPC_BIT) != 0);
        let in_he = enable_he && he_supported;
        let start_he_mcs = if he_max_mcs_1ss > 5 {
            5
        } else {
            he_max_mcs_1ss
        };

        Self {
            legacy,
            ht_supported,
            ht_mcs_mask,
            ht_mcs_mask_2ss,
            ht_max_nss,
            ht_sgi_20,
            ht_ldpc,
            allow_sgi: true,
            allow_ldpc: true,
            in_ht: ht_supported && !in_he,
            current_mcs: start_mcs,
            active_sgi: false,
            active_ldpc: ht_ldpc,
            fixed_ht: None,
            he_enabled: enable_he,
            he_supported,
            he_max_mcs_1ss,
            he_max_mcs_2ss,
            he_nss,
            he_ldpc,
            in_he,
            current_he_mcs: start_he_mcs,
            current_he_nss: 1,
            current_he_gi: HeGi::Gi1_6Us,
            current_he_ltf: HeLtf::Ltf2x,
            fixed_he: None,
            success_streak: 0,
            fail_streak: 0,
            eapol_fail_streak: 0,
            probe_backoff: 0,
        }
    }

    pub const fn default_2g() -> Self {
        Self {
            legacy: Legacy2gRateControl::default_2g(),
            ht_supported: false,
            ht_mcs_mask: 0,
            ht_mcs_mask_2ss: 0,
            ht_max_nss: 1,
            ht_sgi_20: false,
            ht_ldpc: false,
            allow_sgi: true,
            allow_ldpc: true,
            in_ht: false,
            current_mcs: 0,
            active_sgi: false,
            active_ldpc: false,
            fixed_ht: None,
            he_enabled: false,
            he_supported: false,
            he_max_mcs_1ss: 0,
            he_max_mcs_2ss: 0,
            he_nss: 1,
            he_ldpc: false,
            in_he: false,
            current_he_mcs: 0,
            current_he_nss: 1,
            current_he_gi: HeGi::Gi1_6Us,
            current_he_ltf: HeLtf::Ltf2x,
            fixed_he: None,
            success_streak: 0,
            fail_streak: 0,
            eapol_fail_streak: 0,
            probe_backoff: 0,
        }
    }

    /// Enable or disable the 802.11ax HE20 SU tier dynamically (e.g. when radio enables HE TX).
    pub fn set_he_enabled(&mut self, enabled: bool, max_tx_nss: u8) {
        self.he_enabled = enabled;
        let cap = max_tx_nss.clamp(1, 2);
        if self.he_max_mcs_2ss > 0 && cap >= 2 {
            self.he_nss = 2;
        } else {
            self.he_nss = 1;
            if self.current_he_nss > 1 {
                self.current_he_nss = 1;
                self.current_he_mcs = self.current_he_mcs.min(self.he_max_mcs_1ss);
            }
        }
        if enabled && self.he_supported {
            self.in_he = true;
            self.in_ht = false;
            self.current_he_nss = 1;
            self.current_he_mcs = self.he_max_mcs_1ss.min(5);
            self.current_he_gi = HeGi::Gi1_6Us;
            self.current_he_ltf = HeLtf::Ltf2x;
            self.success_streak = 0;
            self.fail_streak = 0;
        } else {
            self.in_he = false;
            self.fixed_he = None;
            if self.ht_supported {
                self.in_ht = true;
            }
        }
    }

    /// Install or clear an explicit fixed 802.11ax HE20 SU rate override.
    pub fn set_fixed_he_rate(&mut self, rate: Option<He20Rate>) {
        self.fixed_he = rate;
        if rate.is_some() {
            self.fixed_ht = None;
            self.legacy.fixed_idx = None;
        }
    }

    const fn highest_mcs_at_or_below(mask: u8, cap: u8) -> u8 {
        if mask == 0 {
            return 0;
        }
        let mut m = if cap > 7 { 7 } else { cap };
        loop {
            if (mask & (1u8 << m)) != 0 {
                return m;
            }
            if m == 0 {
                break;
            }
            m -= 1;
        }
        let mut m2 = 0u8;
        while m2 < 8 {
            if (mask & (1u8 << m2)) != 0 {
                return m2;
            }
            m2 += 1;
        }
        0
    }

    const fn highest_mcs(mask: u8) -> u8 {
        Self::highest_mcs_at_or_below(mask, 7)
    }

    /// Apply a Linux WMI fixed-rate value (`FIXED_RATE_NONE` restores adaptive control).
    /// Supports legacy (preamble 0/1) and HT20 1SS (preamble 2, `mcs = code & 0x7`).
    pub fn set_fixed_wmi_rate(&mut self, wmi_rate: u32) {
        if wmi_rate == linux_vdev_param::FIXED_RATE_NONE || wmi_rate == u32::MAX {
            self.fixed_he = None;
            self.fixed_ht = None;
            self.legacy.set_fixed_wmi_rate(wmi_rate);
            return;
        }
        let code = (wmi_rate & 0xff) as u8;
        let preamble = (code >> 6) & 0x03;
        if preamble == 2 {
            let mcs = code & 0x07;
            let sgi = self.ht_sgi_20 && self.allow_sgi;
            let ldpc = self.ht_ldpc && self.allow_ldpc;
            self.fixed_he = None;
            self.fixed_ht = Some((mcs, sgi, ldpc));
            self.legacy.fixed_idx = None;
        } else {
            self.fixed_he = None;
            self.fixed_ht = None;
            self.legacy.set_fixed_wmi_rate(wmi_rate);
        }
    }

    /// Select the next TX rate including the 802.11ax HE20 SU tier when `he_enabled && he_supported`.
    /// Group/broadcast frames and EAPOL handshake frames strictly remain on robust legacy rates.
    pub fn select_rate_he(
        &self,
        is_eapol: bool,
        is_group: bool,
        ofdm_only: bool,
    ) -> Rate2gHeChoice {
        if is_eapol || is_group {
            return match self.select_rate(is_eapol, is_group, ofdm_only) {
                Rate2gChoice::Legacy(r) => Rate2gHeChoice::Legacy(r),
                Rate2gChoice::Ht20 {
                    mcs,
                    short_gi,
                    ldpc,
                } => Rate2gHeChoice::Ht20 {
                    mcs,
                    short_gi,
                    ldpc,
                },
            };
        }
        if let Some(mut he) = self.fixed_he {
            he.ldpc = he.ldpc && self.allow_ldpc;
            return Rate2gHeChoice::He20(he);
        }
        if self.fixed_ht.is_none()
            && self.legacy.fixed_idx.is_none()
            && self.he_enabled
            && self.he_supported
            && self.in_he
        {
            let ldpc = (self.he_ldpc && self.allow_ldpc) || self.current_he_mcs >= 10;
            return Rate2gHeChoice::He20(He20Rate::new(
                self.current_he_mcs,
                self.current_he_nss,
                self.current_he_gi,
                self.current_he_ltf,
                ldpc,
            ));
        }
        match self.select_rate(false, false, ofdm_only) {
            Rate2gChoice::Legacy(r) => Rate2gHeChoice::Legacy(r),
            Rate2gChoice::Ht20 {
                mcs,
                short_gi,
                ldpc,
            } => Rate2gHeChoice::Ht20 {
                mcs,
                short_gi,
                ldpc,
            },
        }
    }

    /// Select the next TX rate (backward-compatible HT20 / 11g OFDM / 11b CCK choice).
    /// Group/broadcast frames and EAPOL handshake frames strictly remain on robust legacy rates.
    pub fn select_rate(&self, is_eapol: bool, is_group: bool, ofdm_only: bool) -> Rate2gChoice {
        if is_eapol && !is_group {
            let ofdm_mask = self.legacy.supported_mask & LEGACY_2G_RATE_OFDM_MASK;
            let cck_mask = self.legacy.supported_mask & LEGACY_2G_RATE_CCK_MASK;
            if ofdm_only {
                let mask = if ofdm_mask != 0 {
                    ofdm_mask
                } else {
                    LEGACY_2G_RATE_OFDM_MASK
                };
                let idx = Legacy2gRateControl::highest_supported_at_or_below(mask, 4);
                return Rate2gChoice::Legacy(LEGACY_2G_RATES[usize::from(idx)]);
            }
            if cck_mask != 0 {
                let cap = if self.eapol_fail_streak >= Self::STEP_DOWN_FAILS {
                    0 // 1 Mbps CCK fallback after repeated EAPOL failures
                } else {
                    1 // 2 Mbps CCK common basic rate for mixed 11b/11g/11n BSS
                };
                let idx = Legacy2gRateControl::highest_supported_at_or_below(cck_mask, cap);
                let cck = LEGACY_2G_RATES[usize::from(idx)];
                return Rate2gChoice::Legacy(cck.with_short_preamble(self.legacy.short_preamble));
            }
            let idx =
                Legacy2gRateControl::highest_supported_at_or_below(self.legacy.supported_mask, 4);
            return Rate2gChoice::Legacy(LEGACY_2G_RATES[usize::from(idx)]);
        }
        if is_group {
            let mut leg = self.legacy;
            if ofdm_only {
                leg.supported_mask &= LEGACY_2G_RATE_OFDM_MASK;
                if leg.supported_mask == 0 {
                    leg.supported_mask = LEGACY_2G_RATE_OFDM_MASK;
                }
            }
            return Rate2gChoice::Legacy(leg.select_rate(false, true));
        }
        if let Some((mcs, sgi, ldpc)) = self.fixed_ht {
            return Rate2gChoice::Ht20 {
                mcs,
                short_gi: sgi && self.allow_sgi,
                ldpc: ldpc && self.allow_ldpc,
            };
        }
        if self.legacy.fixed_idx.is_some() {
            return Rate2gChoice::Legacy(self.legacy.select_rate(false, false));
        }
        if self.ht_supported && self.in_ht {
            return Rate2gChoice::Ht20 {
                mcs: self.current_mcs & 0x0f,
                short_gi: self.active_sgi && self.ht_sgi_20 && self.allow_sgi,
                ldpc: self.active_ldpc && self.ht_ldpc && self.allow_ldpc,
            };
        }
        let mut leg = self.legacy;
        if ofdm_only {
            leg.supported_mask &= LEGACY_2G_RATE_OFDM_MASK;
            if leg.supported_mask == 0 {
                leg.supported_mask = LEGACY_2G_RATE_OFDM_MASK;
            }
        }
        Rate2gChoice::Legacy(leg.select_rate(false, false))
    }

    /// Feed an EAPOL handshake TX outcome without perturbing the unicast data rate ladder.
    pub fn on_eapol_tx_result(&mut self, acked: bool) {
        if acked {
            self.eapol_fail_streak = 0;
        } else {
            self.eapol_fail_streak = self.eapol_fail_streak.saturating_add(1);
        }
    }

    #[inline]
    fn he_max_mcs_for_nss(&self, nss: u8) -> u8 {
        let raw = if nss >= 2 && self.he_nss >= 2 && self.he_max_mcs_2ss > 0 {
            self.he_max_mcs_2ss
        } else {
            self.he_max_mcs_1ss
        };
        // IEEE 802.11ax requires LDPC for MCS 10 & 11 (1024-QAM).
        if !(self.he_ldpc && self.allow_ldpc) && raw > 9 {
            9
        } else {
            raw
        }
    }

    fn enter_ht_or_legacy_fallback(&mut self) {
        self.in_he = false;
        self.success_streak = 0;
        self.fail_streak = 0;
        if self.ht_supported {
            self.in_ht = true;
            self.current_mcs = Self::highest_mcs_at_or_below(self.ht_mcs_mask, 4);
            self.active_sgi = false;
            self.active_ldpc = self.ht_ldpc && self.allow_ldpc;
        } else {
            self.in_ht = false;
            self.legacy.current_idx =
                if (self.legacy.supported_mask & LEGACY_2G_RATE_OFDM_MASK) != 0 {
                    4 // 6 Mbps OFDM
                } else {
                    0 // 1 Mbps CCK
                };
        }
    }

    fn step_he(&mut self, acked: bool) {
        let max_mcs = self.he_max_mcs_for_nss(self.current_he_nss);
        if acked {
            self.fail_streak = 0;
            self.success_streak = self.success_streak.saturating_add(1);
            if self.success_streak < Self::STEP_UP_ACKS {
                return;
            }
            self.success_streak = 0;
            // Step 1: Climb MCS on current spatial stream count.
            if self.current_he_mcs < max_mcs {
                self.current_he_mcs += 1;
                return;
            }
            // Step 2: Tighten GI (3.2 -> 1.6 -> 0.8 us) and matching LTF (4x -> 2x -> 1x).
            match self.current_he_gi {
                HeGi::Gi3_2Us => {
                    self.current_he_gi = HeGi::Gi1_6Us;
                    self.current_he_ltf = HeLtf::Ltf2x;
                    return;
                }
                HeGi::Gi1_6Us if self.allow_sgi => {
                    self.current_he_gi = HeGi::Gi0_8Us;
                    self.current_he_ltf = HeLtf::Ltf1x;
                    return;
                }
                _ => {}
            }
            // Step 3: Promote 1SS -> 2SS if peer and radio support 2SS HE20.
            if self.current_he_nss == 1 && self.he_nss >= 2 && self.he_max_mcs_2ss > 0 {
                let max_2ss = self.he_max_mcs_for_nss(2);
                self.current_he_nss = 2;
                // Step down 2 MCS grades on 1SS->2SS promotion for smooth throughput ramp.
                self.current_he_mcs = self.current_he_mcs.saturating_sub(2).min(max_2ss);
                self.current_he_gi = HeGi::Gi1_6Us;
                self.current_he_ltf = HeLtf::Ltf2x;
            }
        } else {
            self.success_streak = 0;
            self.fail_streak = self.fail_streak.saturating_add(1);
            if self.fail_streak < Self::STEP_DOWN_FAILS {
                return;
            }
            self.fail_streak = 0;
            // Step 1: Relax GI (0.8 -> 1.6 -> 3.2 us) before sacrificing MCS.
            match self.current_he_gi {
                HeGi::Gi0_8Us => {
                    self.current_he_gi = HeGi::Gi1_6Us;
                    self.current_he_ltf = HeLtf::Ltf2x;
                    return;
                }
                HeGi::Gi1_6Us if self.current_he_mcs <= 2 => {
                    self.current_he_gi = HeGi::Gi3_2Us;
                    self.current_he_ltf = HeLtf::Ltf4x;
                    return;
                }
                _ => {}
            }
            // Step 2: Drop down one HE MCS.
            if self.current_he_mcs > 0 {
                self.current_he_mcs -= 1;
                return;
            }
            // Step 3: Drop 2SS -> 1SS before leaving HE20.
            if self.current_he_nss > 1 {
                self.current_he_nss = 1;
                self.current_he_mcs = self.he_max_mcs_for_nss(1).min(5);
                self.current_he_gi = HeGi::Gi1_6Us;
                self.current_he_ltf = HeLtf::Ltf2x;
                return;
            }
            // Step 4: Clean fallback HE20 -> HT20 -> 11g OFDM -> 11b CCK.
            self.enter_ht_or_legacy_fallback();
        }
    }

    /// Feed a unicast data TX delivery outcome (`acked == true` on `HWSCH` status `0`).
    pub fn on_tx_result(&mut self, acked: bool) {
        if self.fixed_he.is_some() || self.fixed_ht.is_some() || self.legacy.fixed_idx.is_some() {
            return;
        }
        if self.he_enabled && self.he_supported && self.in_he {
            self.step_he(acked);
            return;
        }
        if !self.ht_supported {
            self.legacy.on_tx_result(acked);
            if self.he_enabled && self.he_supported && acked && self.legacy.current_idx >= 8 {
                self.success_streak = self.success_streak.saturating_add(1);
                if self.success_streak >= Self::STEP_UP_ACKS {
                    self.success_streak = 0;
                    self.fail_streak = 0;
                    self.in_he = true;
                    self.current_he_nss = 1;
                    self.current_he_mcs = self.he_max_mcs_for_nss(1).min(4);
                    self.current_he_gi = HeGi::Gi1_6Us;
                    self.current_he_ltf = HeLtf::Ltf2x;
                }
            } else if !acked {
                self.success_streak = 0;
            }
            return;
        }
        if !self.in_ht {
            self.legacy.on_tx_result(acked);
            // If legacy link recovered cleanly to >= 24 Mbps OFDM (`idx >= 8`), probe back into HT20!
            if acked && self.legacy.current_idx >= 8 {
                self.success_streak = self.success_streak.saturating_add(1);
                if self.success_streak >= Self::STEP_UP_ACKS {
                    self.success_streak = 0;
                    self.fail_streak = 0;
                    self.in_ht = true;
                    self.current_mcs = Self::highest_mcs_at_or_below(self.ht_mcs_mask, 3);
                    self.active_sgi = false;
                }
            } else if !acked {
                self.success_streak = 0;
            }
            return;
        }

        if acked {
            self.fail_streak = 0;
            self.success_streak = self.success_streak.saturating_add(1);
            let step_up_thresh =
                Self::STEP_UP_ACKS << self.probe_backoff.min(Self::MAX_PROBE_BACKOFF);
            if self.success_streak >= step_up_thresh {
                self.success_streak = 0;
                self.probe_backoff = 0;
                // If HE20 is enabled and HT20 is thriving (>= MCS 5), probe back into HE20 SU.
                if self.he_enabled && self.he_supported && self.current_mcs >= 5 {
                    self.in_he = true;
                    self.in_ht = false;
                    self.current_he_nss = 1;
                    self.current_he_mcs = self.he_max_mcs_for_nss(1).min(5);
                    self.current_he_gi = HeGi::Gi1_6Us;
                    self.current_he_ltf = HeLtf::Ltf2x;
                    return;
                }
                // Find next supported higher MCS (1SS `0..=7` or 2SS `8..=15`).
                if self.current_mcs < 8 {
                    let mut next = self.current_mcs + 1;
                    while next < 8 {
                        if (self.ht_mcs_mask & (1u8 << next)) != 0 {
                            self.current_mcs = next;
                            return;
                        }
                        next += 1;
                    }
                    // At highest 1SS MCS: enable SGI first (e.g. MCS 7 -> 72.2 Mbps), then
                    // promote cleanly into 2SS HT20 (e.g. MCS 12 = 78 Mbps) when 2x2 is enabled.
                    if self.current_mcs == Self::highest_mcs(self.ht_mcs_mask)
                        && self.ht_sgi_20
                        && self.allow_sgi
                        && !self.active_sgi
                    {
                        self.active_sgi = true;
                        return;
                    }
                    if self.ht_max_nss >= 2 && self.ht_mcs_mask_2ss != 0 {
                        // Promote to lowest 2SS MCS >= 12 (78 Mbps LGI) if supported, else lowest 2SS MCS.
                        let mut cand = 4u8; // MCS 12
                        while cand < 8 {
                            if (self.ht_mcs_mask_2ss & (1u8 << cand)) != 0 {
                                self.current_mcs = 8 + cand;
                                self.active_sgi = false;
                                return;
                            }
                            cand += 1;
                        }
                        let mut lo = 0u8;
                        while lo < 8 {
                            if (self.ht_mcs_mask_2ss & (1u8 << lo)) != 0 {
                                self.current_mcs = 8 + lo;
                                self.active_sgi = false;
                                return;
                            }
                            lo += 1;
                        }
                    }
                } else {
                    let sub = self.current_mcs - 8;
                    let mut next = sub + 1;
                    while next < 8 {
                        if (self.ht_mcs_mask_2ss & (1u8 << next)) != 0 {
                            self.current_mcs = 8 + next;
                            return;
                        }
                        next += 1;
                    }
                    if sub == Self::highest_mcs(self.ht_mcs_mask_2ss)
                        && self.ht_sgi_20
                        && self.allow_sgi
                        && !self.active_sgi
                    {
                        self.active_sgi = true;
                    }
                }
            }
        } else {
            self.success_streak = 0;
            self.fail_streak = self.fail_streak.saturating_add(1);
            if self.fail_streak >= Self::STEP_DOWN_FAILS {
                self.fail_streak = 0;
                self.probe_backoff = self
                    .probe_backoff
                    .saturating_add(1)
                    .min(Self::MAX_PROBE_BACKOFF);
                // Step 1: Drop SGI -> LGI before sacrificing MCS.
                if self.active_sgi {
                    self.active_sgi = false;
                    return;
                }
                // Step 2: Drop down one supported MCS (2SS -> 1SS cleanly on underflow).
                if self.current_mcs >= 8 {
                    let sub = self.current_mcs - 8;
                    if sub > 0 {
                        let mut prev = sub - 1;
                        loop {
                            if (self.ht_mcs_mask_2ss & (1u8 << prev)) != 0 {
                                self.current_mcs = 8 + prev;
                                return;
                            }
                            if prev == 0 {
                                break;
                            }
                            prev -= 1;
                        }
                    }
                    // Step down from 2SS to 1SS cleanly (`MCS 5` or highest supported <= 5).
                    self.current_mcs = Self::highest_mcs_at_or_below(self.ht_mcs_mask, 5);
                    return;
                }
                if self.current_mcs > 0 {
                    let mut prev = self.current_mcs - 1;
                    loop {
                        if (self.ht_mcs_mask & (1u8 << prev)) != 0 {
                            self.current_mcs = prev;
                            return;
                        }
                        if prev == 0 {
                            break;
                        }
                        prev -= 1;
                    }
                }
                // Step 3: If LDPC was active at lowest MCS, try BCC before leaving HT.
                if self.active_ldpc {
                    self.active_ldpc = false;
                    return;
                }
                // Step 4: Clean fallback to legacy 11g OFDM (12M/6M) -> 11b CCK.
                self.in_ht = false;
                self.probe_backoff = 0;
                self.legacy.probe_backoff = 0;
                self.legacy.current_idx =
                    if (self.legacy.supported_mask & LEGACY_2G_RATE_OFDM_MASK) != 0 {
                        4 // 6 Mbps OFDM
                    } else {
                        0 // 1 Mbps CCK
                    };
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Linux `ath11k` `WMI_UPDATE_STATS_EVENTID` Zero-Alloc Encoders
// ---------------------------------------------------------------------------

/// Linux `enum wmi_stats_id` bitmasks (`drivers/net/wireless/ath/ath11k/wmi.h`).
pub mod linux_stats_id {
    pub const PEER_STAT: u32 = 1 << 0;
    pub const AP_STAT: u32 = 1 << 1;
    pub const PDEV_STAT: u32 = 1 << 2;
    pub const VDEV_STAT: u32 = 1 << 3;
    pub const BCNFLT_STAT: u32 = 1 << 4;
    pub const VDEV_RATE_STAT: u32 = 1 << 5;
    pub const INST_STAT: u32 = 1 << 6;
    pub const MIB_STAT: u32 = 1 << 7;
    pub const RSSI_PER_CHAIN_STAT: u32 = 1 << 8;
    pub const CONGESTION_STAT: u32 = 1 << 9;
    pub const PEER_EXTD_STAT: u32 = 1 << 10;
    pub const BCN_STAT: u32 = 1 << 11;
    pub const BCN_STAT_RESET: u32 = 1 << 12;
    pub const PEER_EXTD2_STAT: u32 = 1 << 13;
}

/// Exact packed byte size of `struct wmi_vdev_stats` (`41 * 4 = 164` B).
pub const LINUX_WMI_VDEV_STATS_SIZE: usize = 164;
/// Exact packed byte size of `struct wmi_bcn_stats` (`3 * 4 = 12` B).
pub const LINUX_WMI_BCN_STATS_SIZE: usize = 12;
/// Exact packed byte size of `struct wmi_peer_stats` (`8 + 3 * 4 = 20` B).
pub const LINUX_WMI_PEER_STATS_SIZE: usize = 20;

/// Zero-allocation representation of Linux `struct wmi_vdev_stats` (`164` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxWmiVdevStats {
    pub vdev_id: u32,
    pub beacon_snr: u32,
    pub data_snr: u32,
    pub num_tx_frames: [u32; 4],
    pub num_rx_frames: u32,
    pub num_tx_frames_retries: [u32; 4],
    pub num_tx_frames_failures: [u32; 4],
    pub num_rts_fail: u32,
    pub num_rts_success: u32,
    pub num_rx_err: u32,
    pub num_rx_discard: u32,
    pub num_tx_not_acked: u32,
    pub tx_rate_history: [u32; 10],
    pub beacon_rssi_history: [u32; 10],
}

impl LinuxWmiVdevStats {
    pub const fn empty(vdev_id: u32) -> Self {
        Self {
            vdev_id,
            beacon_snr: 0,
            data_snr: 0,
            num_tx_frames: [0; 4],
            num_rx_frames: 0,
            num_tx_frames_retries: [0; 4],
            num_tx_frames_failures: [0; 4],
            num_rts_fail: 0,
            num_rts_success: 0,
            num_rx_err: 0,
            num_rx_discard: 0,
            num_tx_not_acked: 0,
            tx_rate_history: [0; 10],
            beacon_rssi_history: [0; 10],
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < LINUX_WMI_VDEV_STATS_SIZE {
            return None;
        }
        write_u32(out, 0x00, self.vdev_id);
        write_u32(out, 0x04, self.beacon_snr);
        write_u32(out, 0x08, self.data_snr);
        let mut i = 0usize;
        while i < 4 {
            write_u32(out, 0x0c + i * 4, self.num_tx_frames[i]);
            write_u32(out, 0x20 + i * 4, self.num_tx_frames_retries[i]);
            write_u32(out, 0x30 + i * 4, self.num_tx_frames_failures[i]);
            i += 1;
        }
        write_u32(out, 0x1c, self.num_rx_frames);
        write_u32(out, 0x40, self.num_rts_fail);
        write_u32(out, 0x44, self.num_rts_success);
        write_u32(out, 0x48, self.num_rx_err);
        write_u32(out, 0x4c, self.num_rx_discard);
        write_u32(out, 0x50, self.num_tx_not_acked);
        let mut h = 0usize;
        while h < 10 {
            write_u32(out, 0x54 + h * 4, self.tx_rate_history[h]);
            write_u32(out, 0x7c + h * 4, self.beacon_rssi_history[h]);
            h += 1;
        }
        Some(LINUX_WMI_VDEV_STATS_SIZE)
    }
}

/// Zero-allocation representation of Linux `struct wmi_bcn_stats` (`12` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxWmiBcnStats {
    pub vdev_id: u32,
    pub tx_bcn_succ_cnt: u32,
    pub tx_bcn_outage_cnt: u32,
}

impl LinuxWmiBcnStats {
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < LINUX_WMI_BCN_STATS_SIZE {
            return None;
        }
        write_u32(out, 0x00, self.vdev_id);
        write_u32(out, 0x04, self.tx_bcn_succ_cnt);
        write_u32(out, 0x08, self.tx_bcn_outage_cnt);
        Some(LINUX_WMI_BCN_STATS_SIZE)
    }
}

/// Zero-allocation representation of Linux `struct wmi_peer_stats` (`20` bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxWmiPeerStats {
    pub peer_macaddr: [u8; 6],
    /// Peer RSSI in dB above noise floor (`0` if unknown).
    pub peer_rssi: u32,
    /// Last TX rate to peer in kbps.
    pub peer_tx_rate_kbps: u32,
    /// Last RX rate from peer in kbps.
    pub peer_rx_rate_kbps: u32,
}

impl LinuxWmiPeerStats {
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < LINUX_WMI_PEER_STATS_SIZE {
            return None;
        }
        out[0..6].copy_from_slice(&self.peer_macaddr);
        out[6] = 0;
        out[7] = 0;
        write_u32(out, 0x08, self.peer_rssi);
        write_u32(out, 0x0c, self.peer_tx_rate_kbps);
        write_u32(out, 0x10, self.peer_rx_rate_kbps);
        Some(LINUX_WMI_PEER_STATS_SIZE)
    }
}

#[inline]
fn write_u32(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn build_scan_event(scan_id: u32, vdev_id: u32, event_type: u32, freq_mhz: u32) -> Result<Vec<u8>> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&event_type.to_le_bytes());
    body.extend_from_slice(&scan_id.to_le_bytes());
    body.extend_from_slice(&vdev_id.to_le_bytes());
    body.extend_from_slice(&freq_mhz.to_le_bytes());

    WmiPacket::new(
        WMI_SCAN_EVENTID,
        vec![WmiTlv::new(WMI_TAG_SCAN_EVENT, body)],
    )
    .encode()
}

/// Build a valid synthetic IEEE 802.11 Beacon frame advertising an 802.11ax BSS.
fn build_synthetic_80211_beacon(bssid: [u8; 6], ssid: &str, freq_mhz: u32) -> Vec<u8> {
    let mut frame = Vec::with_capacity(64 + ssid.len());
    // Frame Control: Type=Management (0), Subtype=Beacon (8) -> 0x0080
    frame.extend_from_slice(&0x0080u16.to_le_bytes());
    // Duration
    frame.extend_from_slice(&0u16.to_le_bytes());
    // Destination: broadcast
    frame.extend_from_slice(&[0xFF; 6]);
    // Source: BSSID
    frame.extend_from_slice(&bssid);
    // BSSID
    frame.extend_from_slice(&bssid);
    // Sequence Control
    frame.extend_from_slice(&0u16.to_le_bytes());
    // Fixed Beacon fields: Timestamp (8), Beacon Interval (2 = 100 TU), Capability Info (2 = ESS)
    frame.extend_from_slice(&[0u8; 8]);
    frame.extend_from_slice(&100u16.to_le_bytes());
    frame.extend_from_slice(&0x0411u16.to_le_bytes());
    // SSID IE (ID = 0)
    let ssid_bytes = ssid.as_bytes();
    let ssid_len = ssid_bytes.len().min(32);
    frame.push(0x00);
    frame.push(ssid_len as u8);
    frame.extend_from_slice(&ssid_bytes[..ssid_len]);
    // DS Parameter Set IE (ID = 3, len = 1, channel)
    let channel: u8 = if freq_mhz >= 5180 {
        ((freq_mhz - 5000) / 5) as u8
    } else if freq_mhz >= 2412 {
        ((freq_mhz - 2407) / 5) as u8
    } else {
        1
    };
    frame.push(0x03);
    frame.push(0x01);
    frame.push(channel);
    frame
}
