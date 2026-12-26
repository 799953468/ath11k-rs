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
        for (dst, word) in header.chunks_exact_mut(4).zip(words) {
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
    if key_idx > 3 {
        return None;
    }
    let pairwise = match read_u32(fixed, 16) {
        0 => true,
        1 => false,
        _ => return None,
    };
    let cipher = read_u32(fixed, 20);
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
