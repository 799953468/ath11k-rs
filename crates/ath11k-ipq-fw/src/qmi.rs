//! Qualcomm QMI WLANFW v01 wire codec and firmware-side QMI server state machine.
//!
//! Matches the Linux kernel `drivers/net/wireless/ath/ath11k/qmi.h` and `qmi.c` host-firmware
//! bring-up protocol over QRTR/QMI for IPQ8074 and IPQ6018 AHB targets.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::boot::{crc32, BoardDataBlob, RegdbBlob};
use crate::error::{FwError, Result};
use crate::hw::{CeDirection, HardwareProfile, QmiMemRegionSpec};

/// QMI wire header size in bytes (1-byte cntl_flag + 2-byte txn_id + 2-byte msg_id + 2-byte msg_len).
pub const QMI_HEADER_LEN: usize = 7;

/// QMI TLV header size in bytes (1-byte type + 2-byte length).
pub const QMI_TLV_HEADER_LEN: usize = 3;

/// Maximum BDF chunk size per QMI `BDF_DOWNLOAD` request (`QMI_WLANFW_MAX_DATA_SIZE_V01`).
pub const QMI_WLANFW_MAX_DATA_SIZE_V01: usize = 6144;

/// QMI control flags (`cntl_flag` field).
pub const QMI_REQUEST_CONTROL_FLAG: u8 = 0x00;
pub const QMI_RESPONSE_CONTROL_FLAG: u8 = 0x02;
pub const QMI_INDICATION_CONTROL_FLAG: u8 = 0x04;

/// QMI WLANFW v01 Message IDs matching Linux `ath11k/qmi.h`.
pub const QMI_WLANFW_SERVER_ARRIVE_IND_V01: u16 = 0x0001;
pub const QMI_WLANFW_INDICATION_REGISTER_REQ_V01: u16 = 0x0020;
pub const QMI_WLANFW_INDICATION_REGISTER_RESP_V01: u16 = 0x0020;
pub const QMI_WLANFW_FW_READY_IND_V01: u16 = 0x0021;
pub const QMI_WLANFW_WLAN_MODE_REQ_V01: u16 = 0x0022;
pub const QMI_WLANFW_WLAN_MODE_RESP_V01: u16 = 0x0022;
pub const QMI_WLANFW_WLAN_CFG_REQ_V01: u16 = 0x0023;
pub const QMI_WLANFW_WLAN_CFG_RESP_V01: u16 = 0x0023;
pub const QMI_WLANFW_CAP_REQ_V01: u16 = 0x0024;
pub const QMI_WLANFW_CAP_RESP_V01: u16 = 0x0024;
pub const QMI_WLANFW_BDF_DOWNLOAD_REQ_V01: u16 = 0x0025;
pub const QMI_WLANFW_BDF_DOWNLOAD_RESP_V01: u16 = 0x0025;
pub const QMI_WLANFW_HOST_CAP_REQ_V01: u16 = 0x0034;
pub const QMI_WLANFW_HOST_CAP_RESP_V01: u16 = 0x0034;
pub const QMI_WLANFW_REQUEST_MEM_IND_V01: u16 = 0x0035;
pub const QMI_WLANFW_RESPOND_MEM_REQ_V01: u16 = 0x0036;
pub const QMI_WLANFW_RESPOND_MEM_RESP_V01: u16 = 0x0036;
pub const QMI_WLANFW_MEM_READY_IND_V01: u16 = 0x0037;
pub const QMI_WLANFW_M3_INFO_REQ_V01: u16 = 0x003C;
pub const QMI_WLANFW_M3_INFO_RESP_V01: u16 = 0x003C;
pub const QMI_WLANFW_COLD_BOOT_CAL_DONE_IND_V01: u16 = 0x0041;

/// Standard QMI result TLV type (`QMI_RESULT_TYPE`).
pub const QMI_TLV_RESULT: u8 = 0x02;

/// QMI result status codes.
pub const QMI_RESULT_SUCCESS_V01: u16 = 0x0000;
pub const QMI_RESULT_FAILURE_V01: u16 = 0x0001;
pub const QMI_ERR_NONE_V01: u16 = 0x0000;
pub const QMI_ERR_MALFORMED_MSG_V01: u16 = 0x0001;
pub const QMI_ERR_INVALID_ARG_V01: u16 = 0x0030;
pub const QMI_ERR_INTERNAL_V01: u16 = 0x0003;

/// QMI wire packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiHeader {
    pub cntl_flag: u8,
    pub txn_id: u16,
    pub msg_id: u16,
    pub msg_len: u16,
}

impl QmiHeader {
    /// Encode header into 7 little-endian bytes.
    pub fn encode(&self) -> [u8; QMI_HEADER_LEN] {
        let mut out = [0u8; QMI_HEADER_LEN];
        out[0] = self.cntl_flag;
        out[1..3].copy_from_slice(&self.txn_id.to_le_bytes());
        out[3..5].copy_from_slice(&self.msg_id.to_le_bytes());
        out[5..7].copy_from_slice(&self.msg_len.to_le_bytes());
        out
    }

    /// Decode header from a byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < QMI_HEADER_LEN {
            return Err(FwError::BufferTooShort {
                expected: QMI_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let cntl_flag = bytes[0];
        let txn_id = u16::from_le_bytes([bytes[1], bytes[2]]);
        let msg_id = u16::from_le_bytes([bytes[3], bytes[4]]);
        let msg_len = u16::from_le_bytes([bytes[5], bytes[6]]);
        Ok(Self {
            cntl_flag,
            txn_id,
            msg_id,
            msg_len,
        })
    }
}

/// Single QMI TLV element (`type: u8`, `len: u16 LE`, `value: Vec<u8>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmiTlv {
    pub tlv_type: u8,
    pub value: Vec<u8>,
}

impl QmiTlv {
    /// Construct a new TLV from raw value bytes.
    pub fn new(tlv_type: u8, value: Vec<u8>) -> Self {
        Self { tlv_type, value }
    }

    /// Construct a TLV containing a single `u8`.
    pub fn from_u8(tlv_type: u8, val: u8) -> Self {
        Self {
            tlv_type,
            value: vec![val],
        }
    }

    /// Construct a TLV containing a little-endian `u16`.
    pub fn from_u16(tlv_type: u8, val: u16) -> Self {
        Self {
            tlv_type,
            value: val.to_le_bytes().to_vec(),
        }
    }

    /// Construct a TLV containing a little-endian `u32`.
    pub fn from_u32(tlv_type: u8, val: u32) -> Self {
        Self {
            tlv_type,
            value: val.to_le_bytes().to_vec(),
        }
    }

    /// Construct a TLV containing a little-endian `u64`.
    pub fn from_u64(tlv_type: u8, val: u64) -> Self {
        Self {
            tlv_type,
            value: val.to_le_bytes().to_vec(),
        }
    }

    /// Construct the standard 4-byte QMI result TLV (`type = 0x02`).
    pub fn result_tlv(result: u16, error: u16) -> Self {
        let mut buf = Vec::with_capacity(4);
        buf.extend_from_slice(&result.to_le_bytes());
        buf.extend_from_slice(&error.to_le_bytes());
        Self {
            tlv_type: QMI_TLV_RESULT,
            value: buf,
        }
    }

    /// Decode a `u8` from this TLV's value.
    pub fn as_u8(&self) -> Result<u8> {
        if self.value.is_empty() {
            return Err(FwError::QmiTlvError("expected 1 byte for u8 TLV"));
        }
        Ok(self.value[0])
    }

    /// Decode a little-endian `u16` from this TLV's value.
    pub fn as_u16(&self) -> Result<u16> {
        if self.value.len() < 2 {
            return Err(FwError::QmiTlvError("expected 2 bytes for u16 TLV"));
        }
        Ok(u16::from_le_bytes([self.value[0], self.value[1]]))
    }

    /// Decode a little-endian `u32` from this TLV's value.
    pub fn as_u32(&self) -> Result<u32> {
        if self.value.len() < 4 {
            return Err(FwError::QmiTlvError("expected 4 bytes for u32 TLV"));
        }
        Ok(u32::from_le_bytes([
            self.value[0],
            self.value[1],
            self.value[2],
            self.value[3],
        ]))
    }

    /// Decode a little-endian `u64` from this TLV's value.
    pub fn as_u64(&self) -> Result<u64> {
        if self.value.len() < 8 {
            return Err(FwError::QmiTlvError("expected 8 bytes for u64 TLV"));
        }
        Ok(u64::from_le_bytes([
            self.value[0],
            self.value[1],
            self.value[2],
            self.value[3],
            self.value[4],
            self.value[5],
            self.value[6],
            self.value[7],
        ]))
    }
}

/// Complete QMI WLANFW v01 wire packet containing a header and list of TLVs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmiPacket {
    pub header: QmiHeader,
    pub tlvs: Vec<QmiTlv>,
}

impl QmiPacket {
    /// Construct a QMI request packet.
    pub fn request(txn_id: u16, msg_id: u16, tlvs: Vec<QmiTlv>) -> Self {
        Self::with_flag(QMI_REQUEST_CONTROL_FLAG, txn_id, msg_id, tlvs)
    }

    /// Construct a QMI response packet.
    pub fn response(txn_id: u16, msg_id: u16, tlvs: Vec<QmiTlv>) -> Self {
        Self::with_flag(QMI_RESPONSE_CONTROL_FLAG, txn_id, msg_id, tlvs)
    }

    /// Construct a QMI indication packet.
    pub fn indication(txn_id: u16, msg_id: u16, tlvs: Vec<QmiTlv>) -> Self {
        Self::with_flag(QMI_INDICATION_CONTROL_FLAG, txn_id, msg_id, tlvs)
    }

    fn with_flag(cntl_flag: u8, txn_id: u16, msg_id: u16, tlvs: Vec<QmiTlv>) -> Self {
        let mut msg_len = 0usize;
        for tlv in &tlvs {
            msg_len += QMI_TLV_HEADER_LEN + tlv.value.len();
        }
        Self {
            header: QmiHeader {
                cntl_flag,
                txn_id,
                msg_id,
                msg_len: msg_len as u16,
            },
            tlvs,
        }
    }

    /// Serialize this packet into QMI wire format.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut body_len = 0usize;
        for tlv in &self.tlvs {
            if tlv.value.len() > u16::MAX as usize {
                return Err(FwError::BufferOverflow {
                    capacity: u16::MAX as usize,
                    required: tlv.value.len(),
                });
            }
            body_len += QMI_TLV_HEADER_LEN + tlv.value.len();
        }
        if body_len > u16::MAX as usize {
            return Err(FwError::BufferOverflow {
                capacity: u16::MAX as usize,
                required: body_len,
            });
        }

        let header = QmiHeader {
            cntl_flag: self.header.cntl_flag,
            txn_id: self.header.txn_id,
            msg_id: self.header.msg_id,
            msg_len: body_len as u16,
        };

        let mut out = Vec::with_capacity(QMI_HEADER_LEN + body_len);
        out.extend_from_slice(&header.encode());
        for tlv in &self.tlvs {
            out.push(tlv.tlv_type);
            let len_u16 = tlv.value.len() as u16;
            out.extend_from_slice(&len_u16.to_le_bytes());
            out.extend_from_slice(&tlv.value);
        }
        Ok(out)
    }

    /// Parse a QMI wire byte buffer into a `QmiPacket`.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let header = QmiHeader::decode(bytes)?;
        let expected_total = QMI_HEADER_LEN + header.msg_len as usize;
        if bytes.len() < expected_total {
            return Err(FwError::BufferTooShort {
                expected: expected_total,
                actual: bytes.len(),
            });
        }

        let mut offset = QMI_HEADER_LEN;
        let mut tlvs = Vec::new();
        while offset < expected_total {
            if offset + QMI_TLV_HEADER_LEN > expected_total {
                return Err(FwError::QmiTlvError("truncated QMI TLV header"));
            }
            let tlv_type = bytes[offset];
            let tlv_len = u16::from_le_bytes([bytes[offset + 1], bytes[offset + 2]]) as usize;
            offset += QMI_TLV_HEADER_LEN;
            if offset + tlv_len > expected_total {
                return Err(FwError::QmiTlvError("truncated QMI TLV value"));
            }
            let value = bytes[offset..offset + tlv_len].to_vec();
            offset += tlv_len;
            tlvs.push(QmiTlv { tlv_type, value });
        }

        Ok(Self { header, tlvs })
    }

    /// Find the first TLV matching `tlv_type`.
    pub fn find_tlv(&self, tlv_type: u8) -> Option<&QmiTlv> {
        self.tlvs.iter().find(|tlv| tlv.tlv_type == tlv_type)
    }

    /// Check the standard QMI result TLV (`0x02`) and return `(result, error)`.
    pub fn result_status(&self) -> Result<(u16, u16)> {
        let tlv = self
            .find_tlv(QMI_TLV_RESULT)
            .ok_or(FwError::QmiTlvError("missing QMI result TLV 0x02"))?;
        if tlv.value.len() < 4 {
            return Err(FwError::QmiTlvError("QMI result TLV shorter than 4 bytes"));
        }
        let result = u16::from_le_bytes([tlv.value[0], tlv.value[1]]);
        let error = u16::from_le_bytes([tlv.value[2], tlv.value[3]]);
        Ok((result, error))
    }
}

/// QMI memory segment types matching `enum ath11k_qmi_mem_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QmiMemSegmentType {
    Msa = 1,
    Bdf = 2,
    Caldb = 3,
    M3Dump = 4,
}

impl QmiMemSegmentType {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(QmiMemSegmentType::Msa),
            2 => Some(QmiMemSegmentType::Bdf),
            3 => Some(QmiMemSegmentType::Caldb),
            4 => Some(QmiMemSegmentType::M3Dump),
            _ => None,
        }
    }
}

/// Allocated DMA memory segment provided by host in `RESPOND_MEM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiMemSegment {
    pub addr: u64,
    pub size: u32,
    pub mem_type: u32,
}

/// BDF download file type (`bdf_type` in `QMI_WLANFW_BDF_DOWNLOAD_REQ_V01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QmiBdfFileType {
    BoardData = 0,
    Regdb = 4,
}

impl QmiBdfFileType {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(QmiBdfFileType::BoardData),
            4 => Some(QmiBdfFileType::Regdb),
            _ => None,
        }
    }
}

/// WLAN firmware operating mode (`QMI_WLANFW_WLAN_MODE_REQ_V01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QmiWlanMode {
    Mission = 0,
    Ftm = 1,
    Off = 4,
    ColdBootCalibration = 7,
}

impl QmiWlanMode {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(QmiWlanMode::Mission),
            1 => Some(QmiWlanMode::Ftm),
            4 => Some(QmiWlanMode::Off),
            7 => Some(QmiWlanMode::ColdBootCalibration),
            _ => None,
        }
    }
}

/// Host CE pipe configuration entry passed in `QMI_WLANFW_WLAN_CFG_REQ_V01`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiCePipeConfig {
    pub pipe_num: u32,
    pub pipe_dir: u32,
    pub nentries: u32,
    pub nbytes_max: u32,
    pub flags: u32,
}

/// Service-to-CE mapping entry passed in `QMI_WLANFW_WLAN_CFG_REQ_V01`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiSvcToPipeMapping {
    pub service_id: u32,
    pub pipe_dir: u32,
    pub pipe_num: u32,
}

/// Parsed target capability response (`QMI_WLANFW_CAP_RESP_V01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QmiTargetCapInfo {
    pub chip_id: u32,
    pub chip_family: u32,
    pub board_id: u32,
    pub soc_id: u32,
    pub fw_version: u32,
    pub fw_build_timestamp: String,
    pub fw_build_id: String,
    pub mac_addresses: Vec<[u8; 6]>,
}

/// Chunked transfer tracker for BDF or regdb download.
#[derive(Debug, Clone)]
struct ChunkTransferState {
    expected_total_size: u32,
    next_seg_id: u32,
    chunks_received: usize,
    buffer: Vec<u8>,
    complete: bool,
    crc32_checksum: u32,
}

impl ChunkTransferState {
    fn new() -> Self {
        Self {
            expected_total_size: 0,
            next_seg_id: 0,
            chunks_received: 0,
            buffer: Vec::new(),
            complete: false,
            crc32_checksum: 0,
        }
    }

    fn reset(&mut self) {
        self.expected_total_size = 0;
        self.next_seg_id = 0;
        self.chunks_received = 0;
        self.buffer.clear();
        self.complete = false;
        self.crc32_checksum = 0;
    }
}

/// Side effect produced by `QmiServer::handle_packet` for the outer `IpqFirmware` runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QmiRuntimeEvent {
    None,
    EnteredMissionMode,
    EnteredFtmMode,
    ExitedWlanMode,
    ColdBootCalCompleted,
    BdfDownloadCompleted { size: usize, crc32: u32 },
    RegdbDownloadCompleted { size: usize, crc32: u32 },
}

/// Result of handling a single QMI request wire packet.
#[derive(Debug, Clone)]
pub struct QmiServerReply {
    /// Encoded QMI response packet bytes.
    pub response_bytes: Vec<u8>,
    /// Zero or more encoded QMI indication packets triggered by the request.
    pub indications: Vec<Vec<u8>>,
    /// High-level state change notification for `IpqFirmware`.
    pub runtime_event: QmiRuntimeEvent,
}

/// Firmware-side QMI WLANFW v01 server state machine.
#[derive(Debug, Clone)]
pub struct QmiServer {
    pub chip_id: u32,
    pub chip_family: u32,
    pub board_id: u32,
    pub soc_id: u32,
    pub fw_version: u32,
    pub fw_build_timestamp: String,
    pub fw_build_id: String,
    pub mac_addresses: Vec<[u8; 6]>,
    pub requested_mem_regions: Vec<QmiMemRegionSpec>,
    pub allocated_mem_segments: Vec<QmiMemSegment>,
    pub host_cap_received: bool,
    pub indications_registered: bool,
    pub mem_ready: bool,
    pub m3_info_addr: Option<u64>,
    pub m3_info_size: Option<u32>,
    pub cold_boot_cal_done: bool,
    pub wlan_cfg_applied: bool,
    pub configured_pipes: Vec<QmiCePipeConfig>,
    pub configured_svc_map: Vec<QmiSvcToPipeMapping>,
    pub shadow_reg_v2: Vec<u32>,
    pub current_mode: Option<QmiWlanMode>,
    next_ind_txn_id: u16,
    bdf_transfer: ChunkTransferState,
    regdb_transfer: ChunkTransferState,
}

impl QmiServer {
    /// Create a QMI server initialized from a `HardwareProfile` and optional overrides.
    pub fn new(
        profile: &HardwareProfile,
        chip_id: u32,
        board_id: u32,
        base_mac: [u8; 6],
        fw_build_id: String,
    ) -> Self {
        let mut macs = Vec::with_capacity(profile.pdevs.len());
        for pdev in &profile.pdevs {
            macs.push(HardwareProfile::pdev_mac_addr(base_mac, pdev.pdev_id));
        }

        Self {
            chip_id,
            chip_family: profile.chip_family,
            board_id,
            soc_id: profile.soc_id,
            fw_version: profile.target_version,
            fw_build_timestamp: String::from("2026-01-15-00:00"),
            fw_build_id,
            mac_addresses: macs,
            requested_mem_regions: profile.qmi_mem_regions.clone(),
            allocated_mem_segments: Vec::new(),
            host_cap_received: false,
            indications_registered: false,
            mem_ready: false,
            m3_info_addr: None,
            m3_info_size: None,
            cold_boot_cal_done: false,
            wlan_cfg_applied: false,
            configured_pipes: Vec::new(),
            configured_svc_map: Vec::new(),
            shadow_reg_v2: Vec::new(),
            current_mode: None,
            next_ind_txn_id: 1,
            bdf_transfer: ChunkTransferState::new(),
            regdb_transfer: ChunkTransferState::new(),
        }
    }

    /// Update the firmware build ID reported in `TARGET_CAP` (e.g. from loaded `q6_fw.mdt`).
    pub fn set_fw_build_id(&mut self, build_id: String) {
        self.fw_build_id = build_id;
    }

    /// Generate the initial `SERVER_ARRIVE` indication announcing QMI service availability.
    pub fn build_server_arrive_indication(&mut self) -> Result<Vec<u8>> {
        let txn = self.alloc_ind_txn();
        let pkt = QmiPacket::indication(
            txn,
            QMI_WLANFW_SERVER_ARRIVE_IND_V01,
            vec![
                QmiTlv::from_u32(0x10, self.chip_id),
                QmiTlv::from_u32(0x11, self.board_id),
                QmiTlv::from_u32(0x12, self.soc_id),
            ],
        );
        pkt.encode()
    }

    /// Return the completed BDF blob once all chunks have arrived and been verified.
    pub fn completed_bdf_blob(&self) -> Option<BoardDataBlob> {
        if !self.bdf_transfer.complete {
            return None;
        }
        let name = alloc::format!(
            "bus=ahb,qmi-chip-id={},qmi-board-id=0x{:x}",
            self.chip_id,
            self.board_id
        );
        Some(BoardDataBlob {
            board_name: name,
            qmi_chip_id: self.chip_id,
            qmi_board_id: self.board_id,
            data: self.bdf_transfer.buffer.clone(),
            crc32: self.bdf_transfer.crc32_checksum,
        })
    }

    /// Return the completed regdb blob once all chunks have arrived.
    pub fn completed_regdb_blob(&self) -> Option<RegdbBlob> {
        if !self.regdb_transfer.complete {
            return None;
        }
        Some(RegdbBlob {
            name: String::from("regdb.bin"),
            data: self.regdb_transfer.buffer.clone(),
            crc32: self.regdb_transfer.crc32_checksum,
        })
    }

    /// Number of BDF chunks received so far.
    pub fn bdf_chunks_received(&self) -> usize {
        self.bdf_transfer.chunks_received
    }

    /// Number of regdb chunks received so far.
    pub fn regdb_chunks_received(&self) -> usize {
        self.regdb_transfer.chunks_received
    }

    /// Handle a serialized QMI request packet and return the serialized response + any indications.
    pub fn handle_packet(&mut self, raw_req: &[u8]) -> Result<QmiServerReply> {
        let req = QmiPacket::decode(raw_req)?;
        if req.header.cntl_flag != QMI_REQUEST_CONTROL_FLAG {
            return Err(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "expected QMI request control flag (0x00)",
            });
        }

        match req.header.msg_id {
            QMI_WLANFW_INDICATION_REGISTER_REQ_V01 => self.handle_indication_register(&req),
            QMI_WLANFW_HOST_CAP_REQ_V01 => self.handle_host_cap(&req),
            QMI_WLANFW_RESPOND_MEM_REQ_V01 => self.handle_respond_mem(&req),
            QMI_WLANFW_CAP_REQ_V01 => self.handle_target_cap(&req),
            QMI_WLANFW_BDF_DOWNLOAD_REQ_V01 => self.handle_bdf_download(&req),
            QMI_WLANFW_M3_INFO_REQ_V01 => self.handle_m3_info(&req),
            QMI_WLANFW_WLAN_CFG_REQ_V01 => self.handle_wlan_cfg(&req),
            QMI_WLANFW_WLAN_MODE_REQ_V01 => self.handle_wlan_mode(&req),
            other => Err(FwError::QmiProtocolError {
                msg_id: other,
                reason: "unsupported QMI WLANFW message ID",
            }),
        }
    }

    fn handle_indication_register(&mut self, req: &QmiPacket) -> Result<QmiServerReply> {
        self.indications_registered = true;
        let resp = QmiPacket::response(
            req.header.txn_id,
            QMI_WLANFW_INDICATION_REGISTER_RESP_V01,
            vec![QmiTlv::result_tlv(QMI_RESULT_SUCCESS_V01, QMI_ERR_NONE_V01)],
        );
        Ok(QmiServerReply {
            response_bytes: resp.encode()?,
            indications: Vec::new(),
            runtime_event: QmiRuntimeEvent::None,
        })
    }

    fn handle_host_cap(&mut self, req: &QmiPacket) -> Result<QmiServerReply> {
        self.host_cap_received = true;
        let resp = QmiPacket::response(
            req.header.txn_id,
            QMI_WLANFW_HOST_CAP_RESP_V01,
            vec![QmiTlv::result_tlv(QMI_RESULT_SUCCESS_V01, QMI_ERR_NONE_V01)],
        );

        // Following Linux ath11k bring-up, firmware emits REQUEST_MEM_IND right after HOST_CAP.
        let mut indications = Vec::new();
        if self.indications_registered {
            indications.push(self.build_request_mem_indication()?);
        }

        Ok(QmiServerReply {
            response_bytes: resp.encode()?,
            indications,
            runtime_event: QmiRuntimeEvent::None,
        })
    }

    fn handle_respond_mem(&mut self, req: &QmiPacket) -> Result<QmiServerReply> {
        let seg_tlv = req.find_tlv(0x01).ok_or(FwError::QmiProtocolError {
            msg_id: req.header.msg_id,
            reason: "RESPOND_MEM missing memory segment list TLV (0x01)",
        })?;
        let segments = decode_mem_segments(&seg_tlv.value)?;
        if segments.len() < self.requested_mem_regions.len() {
            return Err(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "host supplied fewer memory segments than requested",
            });
        }

        for expected in &self.requested_mem_regions {
            let mut matched = false;
            for seg in &segments {
                if seg.mem_type == expected.mem_type && seg.size >= expected.size && seg.addr != 0 {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err(FwError::QmiProtocolError {
                    msg_id: req.header.msg_id,
                    reason: "host memory segment failed size/address validation",
                });
            }
        }

        self.allocated_mem_segments = segments;
        self.mem_ready = true;

        let resp = QmiPacket::response(
            req.header.txn_id,
            QMI_WLANFW_RESPOND_MEM_RESP_V01,
            vec![QmiTlv::result_tlv(QMI_RESULT_SUCCESS_V01, QMI_ERR_NONE_V01)],
        );

        let mut indications = Vec::new();
        if self.indications_registered {
            let txn = self.alloc_ind_txn();
            let ind = QmiPacket::indication(txn, QMI_WLANFW_MEM_READY_IND_V01, Vec::new());
            indications.push(ind.encode()?);
        }

        Ok(QmiServerReply {
            response_bytes: resp.encode()?,
            indications,
            runtime_event: QmiRuntimeEvent::None,
        })
    }

    fn handle_target_cap(&mut self, req: &QmiPacket) -> Result<QmiServerReply> {
        let mut chip_info = Vec::with_capacity(8);
        chip_info.extend_from_slice(&self.chip_id.to_le_bytes());
        chip_info.extend_from_slice(&self.chip_family.to_le_bytes());

        let mut mac_buf = Vec::with_capacity(1 + self.mac_addresses.len() * 6);
        mac_buf.push(self.mac_addresses.len() as u8);
        for mac in &self.mac_addresses {
            mac_buf.extend_from_slice(mac);
        }

        let tlvs = vec![
            QmiTlv::result_tlv(QMI_RESULT_SUCCESS_V01, QMI_ERR_NONE_V01),
            QmiTlv::new(0x10, chip_info),
            QmiTlv::from_u32(0x11, self.board_id),
            QmiTlv::from_u32(0x12, self.soc_id),
            QmiTlv::from_u32(0x13, self.fw_version),
            QmiTlv::new(0x14, self.fw_build_timestamp.as_bytes().to_vec()),
            QmiTlv::new(0x15, self.fw_build_id.as_bytes().to_vec()),
            QmiTlv::new(0x16, mac_buf),
        ];

        let resp = QmiPacket::response(req.header.txn_id, QMI_WLANFW_CAP_RESP_V01, tlvs);
        Ok(QmiServerReply {
            response_bytes: resp.encode()?,
            indications: Vec::new(),
            runtime_event: QmiRuntimeEvent::None,
        })
    }

    fn handle_bdf_download(&mut self, req: &QmiPacket) -> Result<QmiServerReply> {
        let bdf_type_raw = req
            .find_tlv(0x10)
            .map(|t| t.as_u8())
            .transpose()?
            .unwrap_or(QmiBdfFileType::BoardData as u8);
        let bdf_type = QmiBdfFileType::from_u8(bdf_type_raw).ok_or(FwError::QmiProtocolError {
            msg_id: req.header.msg_id,
            reason: "unsupported BDF file type",
        })?;

        let total_size = req
            .find_tlv(0x11)
            .ok_or(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "BDF_DOWNLOAD missing total_size TLV (0x11)",
            })?
            .as_u32()?;
        let seg_id = req
            .find_tlv(0x12)
            .ok_or(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "BDF_DOWNLOAD missing seg_id TLV (0x12)",
            })?
            .as_u32()?;
        let end_flag = req
            .find_tlv(0x13)
            .ok_or(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "BDF_DOWNLOAD missing end flag TLV (0x13)",
            })?
            .as_u8()?
            != 0;
        let chunk_data = &req
            .find_tlv(0x14)
            .ok_or(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "BDF_DOWNLOAD missing data TLV (0x14)",
            })?
            .value;

        if chunk_data.len() > QMI_WLANFW_MAX_DATA_SIZE_V01 {
            return Err(FwError::BufferOverflow {
                capacity: QMI_WLANFW_MAX_DATA_SIZE_V01,
                required: chunk_data.len(),
            });
        }

        let transfer = match bdf_type {
            QmiBdfFileType::BoardData => &mut self.bdf_transfer,
            QmiBdfFileType::Regdb => &mut self.regdb_transfer,
        };

        if seg_id == 0 {
            transfer.reset();
            transfer.expected_total_size = total_size;
        } else if seg_id != transfer.next_seg_id {
            return Err(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "out-of-order BDF segment ID",
            });
        }

        transfer.buffer.extend_from_slice(chunk_data);
        transfer.next_seg_id += 1;
        transfer.chunks_received += 1;

        let mut runtime_event = QmiRuntimeEvent::None;
        if end_flag {
            if transfer.buffer.len() != transfer.expected_total_size as usize {
                return Err(FwError::QmiProtocolError {
                    msg_id: req.header.msg_id,
                    reason: "reassembled BDF/regdb size does not match total_size",
                });
            }
            let checksum = crc32(&transfer.buffer);
            transfer.crc32_checksum = checksum;
            transfer.complete = true;
            runtime_event = match bdf_type {
                QmiBdfFileType::BoardData => QmiRuntimeEvent::BdfDownloadCompleted {
                    size: transfer.buffer.len(),
                    crc32: checksum,
                },
                QmiBdfFileType::Regdb => QmiRuntimeEvent::RegdbDownloadCompleted {
                    size: transfer.buffer.len(),
                    crc32: checksum,
                },
            };
        }

        let resp = QmiPacket::response(
            req.header.txn_id,
            QMI_WLANFW_BDF_DOWNLOAD_RESP_V01,
            vec![QmiTlv::result_tlv(QMI_RESULT_SUCCESS_V01, QMI_ERR_NONE_V01)],
        );
        Ok(QmiServerReply {
            response_bytes: resp.encode()?,
            indications: Vec::new(),
            runtime_event,
        })
    }

    fn handle_m3_info(&mut self, req: &QmiPacket) -> Result<QmiServerReply> {
        let addr = req
            .find_tlv(0x01)
            .ok_or(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "M3_INFO missing addr TLV (0x01)",
            })?
            .as_u64()?;
        let size = req
            .find_tlv(0x02)
            .ok_or(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "M3_INFO missing size TLV (0x02)",
            })?
            .as_u32()?;

        if addr == 0 || size == 0 {
            return Err(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "M3_INFO addr and size must be non-zero",
            });
        }

        self.m3_info_addr = Some(addr);
        self.m3_info_size = Some(size);

        let resp = QmiPacket::response(
            req.header.txn_id,
            QMI_WLANFW_M3_INFO_RESP_V01,
            vec![QmiTlv::result_tlv(QMI_RESULT_SUCCESS_V01, QMI_ERR_NONE_V01)],
        );
        Ok(QmiServerReply {
            response_bytes: resp.encode()?,
            indications: Vec::new(),
            runtime_event: QmiRuntimeEvent::None,
        })
    }

    fn handle_wlan_cfg(&mut self, req: &QmiPacket) -> Result<QmiServerReply> {
        let pipes_tlv = req.find_tlv(0x10).ok_or(FwError::QmiProtocolError {
            msg_id: req.header.msg_id,
            reason: "WLAN_CFG missing CE pipe config TLV (0x10)",
        })?;
        let pipes = decode_ce_pipe_configs(&pipes_tlv.value)?;
        if pipes.is_empty() {
            return Err(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "WLAN_CFG supplied zero CE pipes",
            });
        }

        let svc_map = if let Some(tlv) = req.find_tlv(0x11) {
            decode_svc_to_pipe_mappings(&tlv.value)?
        } else {
            Vec::new()
        };

        let shadow_regs = if let Some(tlv) = req.find_tlv(0x12) {
            decode_u32_list(&tlv.value)?
        } else {
            Vec::new()
        };

        self.configured_pipes = pipes;
        self.configured_svc_map = svc_map;
        self.shadow_reg_v2 = shadow_regs;
        self.wlan_cfg_applied = true;

        let resp = QmiPacket::response(
            req.header.txn_id,
            QMI_WLANFW_WLAN_CFG_RESP_V01,
            vec![QmiTlv::result_tlv(QMI_RESULT_SUCCESS_V01, QMI_ERR_NONE_V01)],
        );
        Ok(QmiServerReply {
            response_bytes: resp.encode()?,
            indications: Vec::new(),
            runtime_event: QmiRuntimeEvent::None,
        })
    }

    fn handle_wlan_mode(&mut self, req: &QmiPacket) -> Result<QmiServerReply> {
        let mode_raw = req
            .find_tlv(0x01)
            .ok_or(FwError::QmiProtocolError {
                msg_id: req.header.msg_id,
                reason: "WLAN_MODE missing mode TLV (0x01)",
            })?
            .as_u32()?;
        let mode = QmiWlanMode::from_u32(mode_raw).ok_or(FwError::QmiProtocolError {
            msg_id: req.header.msg_id,
            reason: "unsupported WLAN mode value",
        })?;

        self.current_mode = Some(mode);

        let mut indications = Vec::new();
        let runtime_event = match mode {
            QmiWlanMode::ColdBootCalibration => {
                self.cold_boot_cal_done = true;
                if self.indications_registered {
                    let txn = self.alloc_ind_txn();
                    let ind = QmiPacket::indication(
                        txn,
                        QMI_WLANFW_COLD_BOOT_CAL_DONE_IND_V01,
                        vec![QmiTlv::from_u32(0x10, 0)],
                    );
                    indications.push(ind.encode()?);
                }
                QmiRuntimeEvent::ColdBootCalCompleted
            }
            QmiWlanMode::Mission => {
                if self.indications_registered {
                    let txn = self.alloc_ind_txn();
                    let ind = QmiPacket::indication(txn, QMI_WLANFW_FW_READY_IND_V01, Vec::new());
                    indications.push(ind.encode()?);
                }
                QmiRuntimeEvent::EnteredMissionMode
            }
            QmiWlanMode::Ftm => {
                if self.indications_registered {
                    let txn = self.alloc_ind_txn();
                    let ind = QmiPacket::indication(txn, QMI_WLANFW_FW_READY_IND_V01, Vec::new());
                    indications.push(ind.encode()?);
                }
                QmiRuntimeEvent::EnteredFtmMode
            }
            QmiWlanMode::Off => QmiRuntimeEvent::ExitedWlanMode,
        };

        let resp = QmiPacket::response(
            req.header.txn_id,
            QMI_WLANFW_WLAN_MODE_RESP_V01,
            vec![QmiTlv::result_tlv(QMI_RESULT_SUCCESS_V01, QMI_ERR_NONE_V01)],
        );

        Ok(QmiServerReply {
            response_bytes: resp.encode()?,
            indications,
            runtime_event,
        })
    }

    fn build_request_mem_indication(&mut self) -> Result<Vec<u8>> {
        let mut payload = Vec::with_capacity(1 + self.requested_mem_regions.len() * 8);
        payload.push(self.requested_mem_regions.len() as u8);
        for region in &self.requested_mem_regions {
            payload.extend_from_slice(&region.size.to_le_bytes());
            payload.extend_from_slice(&region.mem_type.to_le_bytes());
        }

        let txn = self.alloc_ind_txn();
        let pkt = QmiPacket::indication(
            txn,
            QMI_WLANFW_REQUEST_MEM_IND_V01,
            vec![QmiTlv::new(0x01, payload)],
        );
        pkt.encode()
    }

    fn alloc_ind_txn(&mut self) -> u16 {
        let txn = self.next_ind_txn_id;
        self.next_ind_txn_id = self.next_ind_txn_id.wrapping_add(1);
        if self.next_ind_txn_id == 0 {
            self.next_ind_txn_id = 1;
        }
        txn
    }
}

// ---------------------------------------------------------------------------
// Host-side QMI request builder & response parser helpers
// ---------------------------------------------------------------------------

/// Build a `QMI_WLANFW_INDICATION_REGISTER_REQ_V01` wire packet.
pub fn build_indication_register_req(txn_id: u16) -> Result<Vec<u8>> {
    let pkt = QmiPacket::request(
        txn_id,
        QMI_WLANFW_INDICATION_REGISTER_REQ_V01,
        vec![
            QmiTlv::from_u8(0x10, 1), // fw_ready
            QmiTlv::from_u8(0x11, 1), // request_mem
            QmiTlv::from_u8(0x12, 1), // mem_ready
            QmiTlv::from_u8(0x13, 1), // cold_boot_cal_done
        ],
    );
    pkt.encode()
}

/// Build a `QMI_WLANFW_HOST_CAP_REQ_V01` wire packet.
pub fn build_host_cap_req(txn_id: u16, num_clients: u32, ddr_range_bytes: u64) -> Result<Vec<u8>> {
    let pkt = QmiPacket::request(
        txn_id,
        QMI_WLANFW_HOST_CAP_REQ_V01,
        vec![
            QmiTlv::from_u32(0x10, num_clients),
            QmiTlv::from_u64(0x11, ddr_range_bytes),
        ],
    );
    pkt.encode()
}

/// Parse `QMI_WLANFW_REQUEST_MEM_IND_V01` into requested `(size, mem_type)` pairs.
pub fn parse_request_mem_indication(pkt: &QmiPacket) -> Result<Vec<(u32, u32)>> {
    let tlv = pkt
        .find_tlv(0x01)
        .ok_or(FwError::QmiTlvError("REQUEST_MEM missing TLV 0x01"))?;
    if tlv.value.is_empty() {
        return Err(FwError::QmiTlvError("empty REQUEST_MEM TLV"));
    }
    let count = tlv.value[0] as usize;
    if tlv.value.len() < 1 + count * 8 {
        return Err(FwError::QmiTlvError(
            "truncated REQUEST_MEM segment entries",
        ));
    }
    let mut regions = Vec::with_capacity(count);
    for i in 0..count {
        let base = 1 + i * 8;
        let size = u32::from_le_bytes([
            tlv.value[base],
            tlv.value[base + 1],
            tlv.value[base + 2],
            tlv.value[base + 3],
        ]);
        let mem_type = u32::from_le_bytes([
            tlv.value[base + 4],
            tlv.value[base + 5],
            tlv.value[base + 6],
            tlv.value[base + 7],
        ]);
        regions.push((size, mem_type));
    }
    Ok(regions)
}

/// Build a `QMI_WLANFW_RESPOND_MEM_REQ_V01` wire packet.
pub fn build_respond_mem_req(txn_id: u16, segments: &[QmiMemSegment]) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1 + segments.len() * 16);
    buf.push(segments.len() as u8);
    for seg in segments {
        buf.extend_from_slice(&seg.addr.to_le_bytes());
        buf.extend_from_slice(&seg.size.to_le_bytes());
        buf.extend_from_slice(&seg.mem_type.to_le_bytes());
    }
    let pkt = QmiPacket::request(
        txn_id,
        QMI_WLANFW_RESPOND_MEM_REQ_V01,
        vec![QmiTlv::new(0x01, buf)],
    );
    pkt.encode()
}

/// Build a `QMI_WLANFW_CAP_REQ_V01` (`TARGET_CAP`) wire packet.
pub fn build_target_cap_req(txn_id: u16) -> Result<Vec<u8>> {
    let pkt = QmiPacket::request(txn_id, QMI_WLANFW_CAP_REQ_V01, Vec::new());
    pkt.encode()
}

/// Parse a `QMI_WLANFW_CAP_RESP_V01` packet into `QmiTargetCapInfo`.
pub fn parse_target_cap_resp(pkt: &QmiPacket) -> Result<QmiTargetCapInfo> {
    let chip_tlv = pkt.find_tlv(0x10).ok_or(FwError::QmiTlvError(
        "TARGET_CAP missing chip info TLV 0x10",
    ))?;
    if chip_tlv.value.len() < 8 {
        return Err(FwError::QmiTlvError(
            "TARGET_CAP chip info shorter than 8 bytes",
        ));
    }
    let chip_id = u32::from_le_bytes([
        chip_tlv.value[0],
        chip_tlv.value[1],
        chip_tlv.value[2],
        chip_tlv.value[3],
    ]);
    let chip_family = u32::from_le_bytes([
        chip_tlv.value[4],
        chip_tlv.value[5],
        chip_tlv.value[6],
        chip_tlv.value[7],
    ]);
    let board_id = pkt
        .find_tlv(0x11)
        .ok_or(FwError::QmiTlvError("TARGET_CAP missing board_id TLV 0x11"))?
        .as_u32()?;
    let soc_id = pkt
        .find_tlv(0x12)
        .ok_or(FwError::QmiTlvError("TARGET_CAP missing soc_id TLV 0x12"))?
        .as_u32()?;
    let fw_version = pkt
        .find_tlv(0x13)
        .ok_or(FwError::QmiTlvError(
            "TARGET_CAP missing fw_version TLV 0x13",
        ))?
        .as_u32()?;
    let fw_build_timestamp = pkt
        .find_tlv(0x14)
        .map(|t| String::from_utf8_lossy(&t.value).into_owned())
        .unwrap_or_default();
    let fw_build_id = pkt
        .find_tlv(0x15)
        .map(|t| String::from_utf8_lossy(&t.value).into_owned())
        .unwrap_or_default();

    let mut mac_addresses = Vec::new();
    if let Some(mac_tlv) = pkt.find_tlv(0x16) {
        if !mac_tlv.value.is_empty() {
            let count = mac_tlv.value[0] as usize;
            if mac_tlv.value.len() > count * 6 {
                for idx in 0..count {
                    let base = 1 + idx * 6;
                    let mut mac = [0u8; 6];
                    mac.copy_from_slice(&mac_tlv.value[base..base + 6]);
                    mac_addresses.push(mac);
                }
            }
        }
    }

    Ok(QmiTargetCapInfo {
        chip_id,
        chip_family,
        board_id,
        soc_id,
        fw_version,
        fw_build_timestamp,
        fw_build_id,
        mac_addresses,
    })
}

/// Build a single `QMI_WLANFW_BDF_DOWNLOAD_REQ_V01` chunk packet.
pub fn build_bdf_download_req(
    txn_id: u16,
    file_type: QmiBdfFileType,
    total_size: u32,
    seg_id: u32,
    end: bool,
    chunk: &[u8],
) -> Result<Vec<u8>> {
    let pkt = QmiPacket::request(
        txn_id,
        QMI_WLANFW_BDF_DOWNLOAD_REQ_V01,
        vec![
            QmiTlv::from_u8(0x10, file_type as u8),
            QmiTlv::from_u32(0x11, total_size),
            QmiTlv::from_u32(0x12, seg_id),
            QmiTlv::from_u8(0x13, if end { 1 } else { 0 }),
            QmiTlv::new(0x14, chunk.to_vec()),
        ],
    );
    pkt.encode()
}

/// Build a `QMI_WLANFW_M3_INFO_REQ_V01` wire packet.
pub fn build_m3_info_req(txn_id: u16, addr: u64, size: u32) -> Result<Vec<u8>> {
    let pkt = QmiPacket::request(
        txn_id,
        QMI_WLANFW_M3_INFO_REQ_V01,
        vec![QmiTlv::from_u64(0x01, addr), QmiTlv::from_u32(0x02, size)],
    );
    pkt.encode()
}

/// Build a `QMI_WLANFW_WLAN_CFG_REQ_V01` wire packet from a hardware profile.
pub fn build_wlan_cfg_req(
    txn_id: u16,
    profile: &HardwareProfile,
    shadow_regs: &[u32],
) -> Result<Vec<u8>> {
    let mut pipes = Vec::new();
    for ce in &profile.ce_configs {
        if ce.direction == CeDirection::Reserved {
            continue;
        }
        let (dir_code, nentries) = match ce.direction {
            CeDirection::HostToTarget => (1u32, ce.src_nentries),
            CeDirection::TargetToHost => (2u32, ce.dest_nentries),
            CeDirection::Bidirectional => (3u32, ce.src_nentries.max(ce.dest_nentries)),
            CeDirection::Reserved => (0u32, 0u32),
        };
        pipes.push(QmiCePipeConfig {
            pipe_num: u32::from(ce.ce_id),
            pipe_dir: dir_code,
            nentries,
            nbytes_max: ce.max_buf_size,
            flags: ce.flags.to_bits(),
        });
    }

    let mut pipe_buf = Vec::with_capacity(1 + pipes.len() * 20);
    pipe_buf.push(pipes.len() as u8);
    for p in &pipes {
        pipe_buf.extend_from_slice(&p.pipe_num.to_le_bytes());
        pipe_buf.extend_from_slice(&p.pipe_dir.to_le_bytes());
        pipe_buf.extend_from_slice(&p.nentries.to_le_bytes());
        pipe_buf.extend_from_slice(&p.nbytes_max.to_le_bytes());
        pipe_buf.extend_from_slice(&p.flags.to_le_bytes());
    }

    let mut svc_buf = Vec::with_capacity(1 + profile.service_to_ce_map.len() * 12);
    svc_buf.push(profile.service_to_ce_map.len() as u8);
    for entry in &profile.service_to_ce_map {
        let dir_code = match entry.direction {
            CeDirection::HostToTarget => 1u32,
            CeDirection::TargetToHost => 2u32,
            CeDirection::Bidirectional => 3u32,
            CeDirection::Reserved => 0u32,
        };
        svc_buf.extend_from_slice(&u32::from(entry.service.as_u16()).to_le_bytes());
        svc_buf.extend_from_slice(&dir_code.to_le_bytes());
        svc_buf.extend_from_slice(&u32::from(entry.ce_id).to_le_bytes());
    }

    let mut shadow_buf = Vec::with_capacity(1 + shadow_regs.len() * 4);
    shadow_buf.push(shadow_regs.len() as u8);
    for &reg in shadow_regs {
        shadow_buf.extend_from_slice(&reg.to_le_bytes());
    }

    let pkt = QmiPacket::request(
        txn_id,
        QMI_WLANFW_WLAN_CFG_REQ_V01,
        vec![
            QmiTlv::new(0x10, pipe_buf),
            QmiTlv::new(0x11, svc_buf),
            QmiTlv::new(0x12, shadow_buf),
        ],
    );
    pkt.encode()
}

/// Build a `QMI_WLANFW_WLAN_MODE_REQ_V01` wire packet.
pub fn build_wlan_mode_req(txn_id: u16, mode: QmiWlanMode) -> Result<Vec<u8>> {
    let pkt = QmiPacket::request(
        txn_id,
        QMI_WLANFW_WLAN_MODE_REQ_V01,
        vec![QmiTlv::from_u32(0x01, mode as u32)],
    );
    pkt.encode()
}

// ---------------------------------------------------------------------------
// Internal TLV list decoders
// ---------------------------------------------------------------------------

fn decode_mem_segments(bytes: &[u8]) -> Result<Vec<QmiMemSegment>> {
    if bytes.is_empty() {
        return Err(FwError::QmiTlvError("empty memory segments TLV"));
    }
    let count = bytes[0] as usize;
    if bytes.len() < 1 + count * 16 {
        return Err(FwError::QmiTlvError("truncated memory segments list"));
    }
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let base = 1 + idx * 16;
        let addr = u64::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
            bytes[base + 4],
            bytes[base + 5],
            bytes[base + 6],
            bytes[base + 7],
        ]);
        let size = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]);
        let mem_type = u32::from_le_bytes([
            bytes[base + 12],
            bytes[base + 13],
            bytes[base + 14],
            bytes[base + 15],
        ]);
        out.push(QmiMemSegment {
            addr,
            size,
            mem_type,
        });
    }
    Ok(out)
}

fn decode_ce_pipe_configs(bytes: &[u8]) -> Result<Vec<QmiCePipeConfig>> {
    if bytes.is_empty() {
        return Err(FwError::QmiTlvError("empty CE pipe config TLV"));
    }
    let count = bytes[0] as usize;
    if bytes.len() < 1 + count * 20 {
        return Err(FwError::QmiTlvError("truncated CE pipe config list"));
    }
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let base = 1 + idx * 20;
        let pipe_num = u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        let pipe_dir = u32::from_le_bytes([
            bytes[base + 4],
            bytes[base + 5],
            bytes[base + 6],
            bytes[base + 7],
        ]);
        let nentries = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]);
        let nbytes_max = u32::from_le_bytes([
            bytes[base + 12],
            bytes[base + 13],
            bytes[base + 14],
            bytes[base + 15],
        ]);
        let flags = u32::from_le_bytes([
            bytes[base + 16],
            bytes[base + 17],
            bytes[base + 18],
            bytes[base + 19],
        ]);
        out.push(QmiCePipeConfig {
            pipe_num,
            pipe_dir,
            nentries,
            nbytes_max,
            flags,
        });
    }
    Ok(out)
}

fn decode_svc_to_pipe_mappings(bytes: &[u8]) -> Result<Vec<QmiSvcToPipeMapping>> {
    if bytes.is_empty() {
        return Err(FwError::QmiTlvError("empty service-to-pipe TLV"));
    }
    let count = bytes[0] as usize;
    if bytes.len() < 1 + count * 12 {
        return Err(FwError::QmiTlvError("truncated service-to-pipe list"));
    }
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let base = 1 + idx * 12;
        let service_id = u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        let pipe_dir = u32::from_le_bytes([
            bytes[base + 4],
            bytes[base + 5],
            bytes[base + 6],
            bytes[base + 7],
        ]);
        let pipe_num = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]);
        out.push(QmiSvcToPipeMapping {
            service_id,
            pipe_dir,
            pipe_num,
        });
    }
    Ok(out)
}

fn decode_u32_list(bytes: &[u8]) -> Result<Vec<u32>> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let count = bytes[0] as usize;
    if bytes.len() < 1 + count * 4 {
        return Err(FwError::QmiTlvError("truncated u32 list TLV"));
    }
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let base = 1 + idx * 4;
        out.push(u32::from_le_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]));
    }
    Ok(out)
}
