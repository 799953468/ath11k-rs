//! Zero-allocation `#![no_std]` 2.4 GHz active/passive scan scheduler state machine and
//! Linux `WMI_START_SCAN` / `WMI_STOP_SCAN` wire parsers.
//!
//! Designed for static bare-metal Q6 `.bss` storage with zero heap allocations:
//! - Parses Linux `WMI_TAG_START_SCAN_CMD (0x0051)` + channel frequency array + SSID array
//! - Respects [`Regdomain2g`] channel permissions and passive-only rules
//! - Drives deterministic dwell timers, active Probe Request triggers, home-channel return,
//!   and Linux `WMI_SCAN_EVENT_*` lifecycle transitions (`STARTED -> FOREIGN_CHAN ->
//!   FOREIGN_CHAN_EXIT -> BSS_CHANNEL -> COMPLETED`).

use crate::regdomain::{freq_2g_to_channel, Regdomain2g};

/// Linux `WMI_TAG_START_SCAN_CMD` (`drivers/net/wireless/ath/ath11k/wmi.h`).
pub const WMI_TAG_START_SCAN_CMD: u16 = 0x0051;
/// Linux `WMI_TAG_STOP_SCAN_CMD`.
pub const WMI_TAG_STOP_SCAN_CMD: u16 = 0x0052;
/// Linux `WMI_TAG_ARRAY_UINT32`.
const WMI_TAG_ARRAY_UINT32: u16 = 0x0010;
/// Linux `WMI_TAG_ARRAY_FIXED_STRUCT` (used by `wmi_ssid[]` in `WMI_START_SCAN_CMD`).
const WMI_TAG_ARRAY_FIXED_STRUCT: u16 = 0x0013;

/// Linux `WMI_SCAN_FLAG_*` control bits.
pub const WMI_SCAN_FLAG_PASSIVE: u32 = 0x0001;
pub const WMI_SCAN_ADD_BCAST_PROBE_REQ: u32 = 0x0002;

/// Linux `enum wmi_scan_event_type` bit flags.
pub const WMI_SCAN_EV_STARTED: u32 = 1 << 0;
pub const WMI_SCAN_EV_COMPLETED: u32 = 1 << 1;
pub const WMI_SCAN_EV_BSS_CHANNEL: u32 = 1 << 2;
pub const WMI_SCAN_EV_FOREIGN_CHAN: u32 = 1 << 3;
pub const WMI_SCAN_EV_START_FAILED: u32 = 1 << 6;
pub const WMI_SCAN_EV_FOREIGN_CHAN_EXIT: u32 = 1 << 8;

/// Linux `enum wmi_scan_completion_reason`.
pub const WMI_SCAN_REASON_COMPLETED: u32 = 0;
pub const WMI_SCAN_REASON_CANCELLED: u32 = 1;
pub const WMI_SCAN_REASON_PREEMPTED: u32 = 2;
pub const WMI_SCAN_REASON_TIMEDOUT: u32 = 3;

/// Maximum 2.4 GHz channels scheduled in a single scan pass (`ch 1..=14`).
pub const SCAN_MAX_2G_CHANS: usize = 14;
/// Maximum directed SSIDs stored per scan request (0 = wildcard broadcast Probe Request).
pub const SCAN_MAX_SSIDS: usize = 4;
/// IEEE 802.11 maximum SSID byte length.
pub const SCAN_MAX_SSID_LEN: usize = 32;

/// Default active dwell time per 2.4 GHz channel in ms when host passes `0`.
pub const SCAN_DEFAULT_DWELL_ACTIVE_MS: u32 = 40;
/// Default passive dwell time per 2.4 GHz channel in ms when host passes `0`.
pub const SCAN_DEFAULT_DWELL_PASSIVE_MS: u32 = 110;
/// Default interval between repeated Probe Requests within an active dwell (ms).
pub const SCAN_DEFAULT_REPEAT_PROBE_MS: u32 = 20;

/// IEEE 802.11 Management Probe Request Frame Control (`type = 0`, `subtype = 4`).
pub const FC_MGMT_PROBE_REQ: u16 = 0x0040;
/// Broadcast destination/BSSID address for active Probe Requests.
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Fixed-capacity SSID entry (zero heap allocation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanSsid {
    pub len: u8,
    pub bytes: [u8; SCAN_MAX_SSID_LEN],
}

impl ScanSsid {
    pub const fn wildcard() -> Self {
        Self {
            len: 0,
            bytes: [0u8; SCAN_MAX_SSID_LEN],
        }
    }

    pub fn from_slice(s: &[u8]) -> Self {
        let len = s.len().min(SCAN_MAX_SSID_LEN);
        let mut bytes = [0u8; SCAN_MAX_SSID_LEN];
        bytes[..len].copy_from_slice(&s[..len]);
        Self {
            len: len as u8,
            bytes,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len).min(SCAN_MAX_SSID_LEN)]
    }
}

/// Parsed Linux `WMI_START_SCAN_CMDID` parameters filtered for 2.4 GHz scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxStartScan2gCmd {
    pub scan_id: u32,
    pub scan_req_id: u32,
    pub vdev_id: u32,
    pub dwell_active_ms: u32,
    pub dwell_passive_ms: u32,
    pub repeat_probe_ms: u32,
    pub max_scan_time_ms: u32,
    pub passive_scan: bool,
    pub add_bcast_probe_req: bool,
    pub n_probes: u8,
    pub num_chans: u8,
    pub chan_freqs: [u16; SCAN_MAX_2G_CHANS],
    pub num_ssids: u8,
    pub ssids: [ScanSsid; SCAN_MAX_SSIDS],
}

impl LinuxStartScan2gCmd {
    pub const fn empty() -> Self {
        Self {
            scan_id: 0,
            scan_req_id: 0,
            vdev_id: 0,
            dwell_active_ms: SCAN_DEFAULT_DWELL_ACTIVE_MS,
            dwell_passive_ms: SCAN_DEFAULT_DWELL_PASSIVE_MS,
            repeat_probe_ms: SCAN_DEFAULT_REPEAT_PROBE_MS,
            max_scan_time_ms: 0,
            passive_scan: false,
            add_bcast_probe_req: true,
            n_probes: 1,
            num_chans: 0,
            chan_freqs: [0; SCAN_MAX_2G_CHANS],
            num_ssids: 0,
            ssids: [ScanSsid::wildcard(); SCAN_MAX_SSIDS],
        }
    }
}

/// Zero-allocation parser for Linux `WMI_START_SCAN_CMDID` TLV stream (`tag 0x0051`).
///
/// Accepts both minimal (`>= 12` B fixed body) and full Linux `wmi_start_scan_cmd` (`144`+ B),
/// plus optional trailing `WMI_TAG_ARRAY_UINT32` channel list and `WMI_TAG_ARRAY_FIXED_STRUCT`
/// `wmi_ssid[]` list.
pub fn parse_linux_start_scan_cmd(tlvs: &[u8]) -> Option<LinuxStartScan2gCmd> {
    if tlvs.len() < 4 {
        return None;
    }
    let hdr = read_u32_le(tlvs, 0);
    let tag = (hdr >> 16) as u16;
    let fixed_len = (hdr & 0xffff) as usize;
    if tag != WMI_TAG_START_SCAN_CMD || fixed_len < 12 {
        return None;
    }
    let fixed = tlvs.get(4..4 + fixed_len)?;

    let mut cmd = LinuxStartScan2gCmd::empty();
    cmd.scan_id = read_u32_le(fixed, 0x00);
    cmd.scan_req_id = read_u32_le(fixed, 0x04);
    cmd.vdev_id = read_u32_le(fixed, 0x08);

    let mut dwell_active = if fixed_len >= 0x18 {
        read_u32_le(fixed, 0x14)
    } else {
        0
    };
    let dwell_passive = if fixed_len >= 0x1c {
        read_u32_le(fixed, 0x18)
    } else {
        0
    };
    if fixed_len >= 0x90 {
        let dwell_2g = read_u32_le(fixed, 0x8c);
        if dwell_2g != 0 {
            dwell_active = dwell_2g;
        }
    }
    cmd.dwell_active_ms = if dwell_active != 0 {
        dwell_active
    } else {
        SCAN_DEFAULT_DWELL_ACTIVE_MS
    };
    cmd.dwell_passive_ms = if dwell_passive != 0 {
        dwell_passive
    } else {
        SCAN_DEFAULT_DWELL_PASSIVE_MS
    };
    if fixed_len >= 0x28 {
        let rep = read_u32_le(fixed, 0x24);
        if rep != 0 {
            cmd.repeat_probe_ms = rep;
        }
    }
    if fixed_len >= 0x34 {
        cmd.max_scan_time_ms = read_u32_le(fixed, 0x30);
    }
    if fixed_len >= 0x3c {
        let flags = read_u32_le(fixed, 0x38);
        cmd.passive_scan = (flags & WMI_SCAN_FLAG_PASSIVE) != 0;
        cmd.add_bcast_probe_req = (flags & WMI_SCAN_ADD_BCAST_PROBE_REQ) != 0;
    }
    let declared_chans = if fixed_len >= 0x44 {
        read_u32_le(fixed, 0x40) as usize
    } else {
        0
    };
    let declared_ssids = if fixed_len >= 0x4c {
        read_u32_le(fixed, 0x48) as usize
    } else {
        0
    };
    if fixed_len >= 0x54 {
        let n_probes = read_u32_le(fixed, 0x50);
        cmd.n_probes = if n_probes == 0 {
            1
        } else {
            n_probes.min(4) as u8
        };
    }

    // Walk trailing TLVs: channel list (`ARRAY_UINT32`) and SSID list (`ARRAY_FIXED_STRUCT`).
    let mut rest = tlvs.get(4 + ((fixed_len + 3) & !3)..).unwrap_or(&[]);
    let mut seen_chan_array = false;
    let mut seen_ssid_array = false;
    while rest.len() >= 4 {
        let th = read_u32_le(rest, 0);
        let t = (th >> 16) as u16;
        let len = (th & 0xffff) as usize;
        let padded = (len + 3) & !3;
        let Some(body) = rest.get(4..4 + len) else {
            break;
        };
        if t == WMI_TAG_ARRAY_UINT32 && !seen_chan_array {
            seen_chan_array = true;
            let count = (len / 4).min(if declared_chans > 0 {
                declared_chans
            } else {
                len / 4
            });
            let mut i = 0usize;
            while i < count && usize::from(cmd.num_chans) < SCAN_MAX_2G_CHANS {
                // Low 20 bits carry channel frequency in MHz (`WMI_SCAN_CONFIG_PER_CHANNEL_MASK`).
                let freq = (read_u32_le(body, i * 4) & 0x000f_ffff) as u16;
                if freq_2g_to_channel(freq).is_some() {
                    cmd.chan_freqs[usize::from(cmd.num_chans)] = freq;
                    cmd.num_chans += 1;
                }
                i += 1;
            }
        } else if t == WMI_TAG_ARRAY_FIXED_STRUCT && !seen_ssid_array {
            seen_ssid_array = true;
            // Each `struct wmi_ssid` is 36 bytes: `u32 ssid_len`, `u8 ssid[32]`.
            let count = (len / 36).min(if declared_ssids > 0 {
                declared_ssids
            } else {
                len / 36
            });
            let mut i = 0usize;
            while i < count && usize::from(cmd.num_ssids) < SCAN_MAX_SSIDS {
                let slen = (read_u32_le(body, i * 36) as usize).min(SCAN_MAX_SSID_LEN);
                let sbytes = &body[i * 36 + 4..i * 36 + 4 + slen];
                cmd.ssids[usize::from(cmd.num_ssids)] = ScanSsid::from_slice(sbytes);
                cmd.num_ssids += 1;
                i += 1;
            }
        }
        let Some(next) = rest.get(4 + padded..) else {
            break;
        };
        rest = next;
    }

    Some(cmd)
}

/// Parsed Linux `struct wmi_stop_scan_cmd` (`20`-byte body after 4-byte TLV header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxStopScanCmd {
    pub requestor: u32,
    pub scan_id: u32,
    pub req_type: u32,
    pub vdev_id: u32,
    pub pdev_id: u32,
}

/// Zero-allocation parser for Linux `WMI_STOP_SCAN_CMDID` TLV stream (`tag 0x0052`).
pub fn parse_linux_stop_scan_cmd(tlvs: &[u8]) -> Option<LinuxStopScanCmd> {
    if tlvs.len() < 4 {
        return None;
    }
    let hdr = read_u32_le(tlvs, 0);
    let tag = (hdr >> 16) as u16;
    let len = (hdr & 0xffff) as usize;
    if tag != WMI_TAG_STOP_SCAN_CMD || len < 20 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    Some(LinuxStopScanCmd {
        requestor: read_u32_le(body, 0),
        scan_id: read_u32_le(body, 4),
        req_type: read_u32_le(body, 8),
        vdev_id: read_u32_le(body, 12),
        pdev_id: read_u32_le(body, 16),
    })
}

/// Build a wire-exact 802.11 2.4 GHz Probe Request Management frame (no FCS) into `out`:
/// - 24-byte MAC header (`FC = 0x0040`, DA = broadcast, SA = `src_mac`, BSSID = broadcast)
/// - IE 0: SSID (length `0..=32`)
/// - IE 1: Supported Rates (`1, 2, 5.5, 11, 6, 9, 12, 18` Mbps — or OFDM-only `6..54` Mbps)
/// - IE 50: Extended Supported Rates (`24, 36, 48, 54` Mbps when CCK included)
/// - IE 3: DS Parameter Set (current 2.4 GHz channel `1..=14`)
pub fn build_probe_req_2g(
    src_mac: [u8; 6],
    seq_num: u16,
    freq_mhz: u16,
    ssid: &[u8],
    ofdm_only: bool,
    out: &mut [u8],
) -> Option<usize> {
    let ch = freq_2g_to_channel(freq_mhz)?;
    let ssid_len = ssid.len().min(SCAN_MAX_SSID_LEN);
    let rates_len = if ofdm_only { 2 + 8 } else { 2 + 8 + 2 + 4 };
    let total = 24 + (2 + ssid_len) + rates_len + 3;
    if out.len() < total {
        return None;
    }

    out[0..2].copy_from_slice(&FC_MGMT_PROBE_REQ.to_le_bytes());
    out[2..4].copy_from_slice(&0u16.to_le_bytes());
    out[4..10].copy_from_slice(&BROADCAST_MAC);
    out[10..16].copy_from_slice(&src_mac);
    out[16..22].copy_from_slice(&BROADCAST_MAC);
    let seq_ctrl = (seq_num & 0x0fff) << 4;
    out[22..24].copy_from_slice(&seq_ctrl.to_le_bytes());

    let mut pos = 24usize;
    // SSID IE (ID = 0)
    out[pos] = 0;
    out[pos + 1] = ssid_len as u8;
    out[pos + 2..pos + 2 + ssid_len].copy_from_slice(&ssid[..ssid_len]);
    pos += 2 + ssid_len;

    if ofdm_only {
        // Supported Rates IE (ID = 1): 6, 9, 12, 18, 24, 36, 48, 54 Mbps
        const OFDM_RATES: [u8; 8] = [0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c];
        out[pos] = 1;
        out[pos + 1] = 8;
        out[pos + 2..pos + 10].copy_from_slice(&OFDM_RATES);
        pos += 10;
    } else {
        // Supported Rates IE (ID = 1): 1, 2, 5.5, 11, 6, 9, 12, 18 Mbps
        const MIXED_SUPP: [u8; 8] = [0x02, 0x04, 0x0b, 0x16, 0x0c, 0x12, 0x18, 0x24];
        const MIXED_EXT: [u8; 4] = [0x30, 0x48, 0x60, 0x6c];
        out[pos] = 1;
        out[pos + 1] = 8;
        out[pos + 2..pos + 10].copy_from_slice(&MIXED_SUPP);
        pos += 10;
        // Extended Supported Rates IE (ID = 50): 24, 36, 48, 54 Mbps
        out[pos] = 50;
        out[pos + 1] = 4;
        out[pos + 2..pos + 6].copy_from_slice(&MIXED_EXT);
        pos += 6;
    }

    // DS Parameter Set IE (ID = 3)
    out[pos] = 3;
    out[pos + 1] = 1;
    out[pos + 2] = ch;
    pos += 3;

    Some(pos)
}

/// WMI scan event descriptor emitted by [`ScanScheduler2g`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanEventReport {
    pub event_type: u32,
    pub reason: u32,
    pub channel_freq: u16,
    pub scan_req_id: u32,
    pub scan_id: u32,
    pub vdev_id: u32,
}

/// Single deterministic action returned by [`ScanScheduler2g::advance`] for Q6 to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanAction {
    /// Stay on the current channel; nothing to emit or tune on this tick.
    None,
    /// Emit a `WMI_SCAN_EVENTID` to the Linux host driver.
    EmitEvent(ScanEventReport),
    /// Tune the 2.4 GHz radio to `freq_mhz` for scanning (`passive == true` disables Probe TX).
    TuneChannel { freq_mhz: u16, passive: bool },
    /// Transmit an active Probe Request on `freq_mhz` for `ssid` (`len == 0` = wildcard).
    SendProbeReq { freq_mhz: u16, ssid: ScanSsid },
    /// Return the 2.4 GHz radio to its operating home channel after scan finish/cancel.
    ReturnHomeChannel { home_freq_mhz: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanPhase {
    Idle,
    EmitStarted,
    TuneNextChan,
    EmitForeignChan,
    Dwell {
        elapsed_ms: u32,
        probe_timer_ms: u32,
        probes_sent: u8,
        ssid_cursor: u8,
    },
    EmitForeignExit,
    ReturnHome,
    EmitBssChannel,
    EmitCompleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PlannedChan {
    freq_mhz: u16,
    passive: bool,
    dwell_ms: u32,
}

impl PlannedChan {
    const fn empty() -> Self {
        Self {
            freq_mhz: 0,
            passive: true,
            dwell_ms: 0,
        }
    }
}

/// Zero-allocation 2.4 GHz active/passive scan scheduler state machine for Q6 `.bss`.
pub struct ScanScheduler2g {
    phase: ScanPhase,
    scan_id: u32,
    scan_req_id: u32,
    vdev_id: u32,
    home_freq_mhz: u16,
    repeat_probe_ms: u32,
    max_scan_time_ms: u32,
    total_elapsed_ms: u32,
    n_probes: u8,
    add_bcast_probe_req: bool,
    num_chans: u8,
    chan_idx: u8,
    chans: [PlannedChan; SCAN_MAX_2G_CHANS],
    num_ssids: u8,
    ssids: [ScanSsid; SCAN_MAX_SSIDS],
    completion_reason: u32,
    tuned_off_channel: bool,
}

impl Default for ScanScheduler2g {
    fn default() -> Self {
        Self::new()
    }
}

impl ScanScheduler2g {
    /// Const-constructible idle scan scheduler suitable for static Q6 `.bss`.
    pub const fn new() -> Self {
        Self {
            phase: ScanPhase::Idle,
            scan_id: 0,
            scan_req_id: 0,
            vdev_id: 0,
            home_freq_mhz: 2412,
            repeat_probe_ms: SCAN_DEFAULT_REPEAT_PROBE_MS,
            max_scan_time_ms: 0,
            total_elapsed_ms: 0,
            n_probes: 1,
            add_bcast_probe_req: true,
            num_chans: 0,
            chan_idx: 0,
            chans: [PlannedChan::empty(); SCAN_MAX_2G_CHANS],
            num_ssids: 0,
            ssids: [ScanSsid::wildcard(); SCAN_MAX_SSIDS],
            completion_reason: WMI_SCAN_REASON_COMPLETED,
            tuned_off_channel: false,
        }
    }

    pub const fn is_active(&self) -> bool {
        !matches!(self.phase, ScanPhase::Idle)
    }

    pub const fn active_scan_id(&self) -> Option<u32> {
        if self.is_active() {
            Some(self.scan_id)
        } else {
            None
        }
    }

    pub const fn planned_channel_count(&self) -> usize {
        self.num_chans as usize
    }

    pub const fn current_freq_mhz(&self) -> u16 {
        if self.tuned_off_channel && (self.chan_idx as usize) < (self.num_chans as usize) {
            self.chans[self.chan_idx as usize].freq_mhz
        } else {
            self.home_freq_mhz
        }
    }

    /// Start a new 2.4 GHz scan filtered by `regdomain`.
    ///
    /// Returns `Err(ScanEventReport)` (`WMI_SCAN_EV_START_FAILED`) if a scan is already active
    /// or no requested 2.4 GHz channels are permitted by `regdomain`.
    pub fn start(
        &mut self,
        cmd: &LinuxStartScan2gCmd,
        home_freq_mhz: u16,
        regdomain: &Regdomain2g,
    ) -> core::result::Result<(), ScanEventReport> {
        if self.is_active() {
            return Err(ScanEventReport {
                event_type: WMI_SCAN_EV_START_FAILED,
                reason: WMI_SCAN_REASON_PREEMPTED,
                channel_freq: home_freq_mhz,
                scan_req_id: cmd.scan_req_id,
                scan_id: cmd.scan_id,
                vdev_id: cmd.vdev_id,
            });
        }

        let mut planned = [PlannedChan::empty(); SCAN_MAX_2G_CHANS];
        let mut count = 0usize;

        if cmd.num_chans > 0 {
            let mut i = 0usize;
            while i < usize::from(cmd.num_chans) && count < SCAN_MAX_2G_CHANS {
                let freq = cmd.chan_freqs[i];
                if let Some(info) = regdomain.channel_info(freq) {
                    let passive = cmd.passive_scan || info.passive_only;
                    let dwell_ms = if passive {
                        cmd.dwell_passive_ms.max(1)
                    } else {
                        cmd.dwell_active_ms.max(1)
                    };
                    planned[count] = PlannedChan {
                        freq_mhz: freq,
                        passive,
                        dwell_ms,
                    };
                    count += 1;
                }
                i += 1;
            }
        } else {
            let mut all_freqs = [0u16; 14];
            let n = regdomain.allowed_freqs(&mut all_freqs);
            let mut i = 0usize;
            while i < n && count < SCAN_MAX_2G_CHANS {
                let freq = all_freqs[i];
                if let Some(info) = regdomain.channel_info(freq) {
                    let passive = cmd.passive_scan || info.passive_only;
                    let dwell_ms = if passive {
                        cmd.dwell_passive_ms.max(1)
                    } else {
                        cmd.dwell_active_ms.max(1)
                    };
                    planned[count] = PlannedChan {
                        freq_mhz: freq,
                        passive,
                        dwell_ms,
                    };
                    count += 1;
                }
                i += 1;
            }
        }

        if count == 0 {
            return Err(ScanEventReport {
                event_type: WMI_SCAN_EV_START_FAILED,
                reason: WMI_SCAN_REASON_CANCELLED,
                channel_freq: home_freq_mhz,
                scan_req_id: cmd.scan_req_id,
                scan_id: cmd.scan_id,
                vdev_id: cmd.vdev_id,
            });
        }

        self.phase = ScanPhase::EmitStarted;
        self.scan_id = cmd.scan_id;
        self.scan_req_id = cmd.scan_req_id;
        self.vdev_id = cmd.vdev_id;
        self.home_freq_mhz = home_freq_mhz;
        self.repeat_probe_ms = cmd.repeat_probe_ms.max(1);
        self.max_scan_time_ms = cmd.max_scan_time_ms;
        self.total_elapsed_ms = 0;
        self.n_probes = cmd.n_probes.clamp(1, 4);
        self.add_bcast_probe_req = cmd.add_bcast_probe_req;
        self.num_chans = count as u8;
        self.chan_idx = 0;
        self.chans = planned;
        self.num_ssids = cmd.num_ssids.min(SCAN_MAX_SSIDS as u8);
        self.ssids = cmd.ssids;
        self.completion_reason = WMI_SCAN_REASON_COMPLETED;
        self.tuned_off_channel = false;
        Ok(())
    }

    /// Cancel an active scan (matching `scan_id` if `Some`, or unconditionally if `None`),
    /// cleanly driving off-channel exit -> home-channel restore -> `WMI_SCAN_EV_COMPLETED`.
    pub fn cancel(&mut self, scan_id: Option<u32>) -> bool {
        if !self.is_active() {
            return false;
        }
        if let Some(id) = scan_id {
            if id != 0 && id != self.scan_id {
                return false;
            }
        }
        self.completion_reason = WMI_SCAN_REASON_CANCELLED;
        match self.phase {
            ScanPhase::Idle | ScanPhase::EmitCompleted => false,
            ScanPhase::EmitStarted | ScanPhase::TuneNextChan => {
                self.phase = ScanPhase::EmitCompleted;
                true
            }
            ScanPhase::EmitForeignChan | ScanPhase::Dwell { .. } | ScanPhase::EmitForeignExit => {
                self.chan_idx = self.num_chans; // skip remaining channels after exit
                self.phase = ScanPhase::EmitForeignExit;
                true
            }
            ScanPhase::ReturnHome | ScanPhase::EmitBssChannel => true,
        }
    }

    #[inline]
    fn make_event(&self, event_type: u32, reason: u32, freq_mhz: u16) -> ScanEventReport {
        ScanEventReport {
            event_type,
            reason,
            channel_freq: freq_mhz,
            scan_req_id: self.scan_req_id,
            scan_id: self.scan_id,
            vdev_id: self.vdev_id,
        }
    }

    #[inline]
    fn probes_per_burst(&self) -> u8 {
        if self.num_ssids == 0 {
            1
        } else if self.add_bcast_probe_req {
            self.num_ssids.saturating_add(1)
        } else {
            self.num_ssids
        }
    }

    #[inline]
    fn ssid_for_cursor(&self, cursor: u8) -> ScanSsid {
        if usize::from(cursor) < usize::from(self.num_ssids) {
            self.ssids[usize::from(cursor)]
        } else {
            ScanSsid::wildcard()
        }
    }

    /// Advance the scan state machine by `delta_ms` milliseconds and return the next single
    /// [`ScanAction`] for Q6 to perform. Call repeatedly with `delta_ms = 0` to drain immediate
    /// transitions on the same tick.
    pub fn advance(&mut self, delta_ms: u32) -> ScanAction {
        if !self.is_active() {
            return ScanAction::None;
        }
        self.total_elapsed_ms = self.total_elapsed_ms.saturating_add(delta_ms);

        // Enforce overall `max_scan_time_ms` deadline cleanly without stranding off-channel.
        if self.max_scan_time_ms > 0
            && self.total_elapsed_ms >= self.max_scan_time_ms
            && matches!(
                self.phase,
                ScanPhase::TuneNextChan | ScanPhase::EmitForeignChan | ScanPhase::Dwell { .. }
            )
        {
            self.completion_reason = WMI_SCAN_REASON_TIMEDOUT;
            self.chan_idx = self.num_chans;
            if self.tuned_off_channel {
                self.phase = ScanPhase::EmitForeignExit;
            } else {
                self.phase = ScanPhase::EmitCompleted;
            }
        }

        match self.phase {
            ScanPhase::Idle => ScanAction::None,
            ScanPhase::EmitStarted => {
                self.phase = ScanPhase::TuneNextChan;
                ScanAction::EmitEvent(self.make_event(
                    WMI_SCAN_EV_STARTED,
                    WMI_SCAN_REASON_COMPLETED,
                    self.home_freq_mhz,
                ))
            }
            ScanPhase::TuneNextChan => {
                if self.chan_idx >= self.num_chans {
                    self.phase = if self.tuned_off_channel {
                        ScanPhase::ReturnHome
                    } else {
                        ScanPhase::EmitCompleted
                    };
                    return self.advance(0);
                }
                let ch = self.chans[usize::from(self.chan_idx)];
                self.tuned_off_channel = true;
                self.phase = ScanPhase::EmitForeignChan;
                ScanAction::TuneChannel {
                    freq_mhz: ch.freq_mhz,
                    passive: ch.passive,
                }
            }
            ScanPhase::EmitForeignChan => {
                let ch = self.chans[usize::from(self.chan_idx)];
                self.phase = ScanPhase::Dwell {
                    elapsed_ms: 0,
                    probe_timer_ms: 0,
                    probes_sent: 0,
                    ssid_cursor: 0,
                };
                ScanAction::EmitEvent(self.make_event(
                    WMI_SCAN_EV_FOREIGN_CHAN,
                    WMI_SCAN_REASON_COMPLETED,
                    ch.freq_mhz,
                ))
            }
            ScanPhase::Dwell {
                mut elapsed_ms,
                mut probe_timer_ms,
                mut probes_sent,
                mut ssid_cursor,
            } => {
                let ch = self.chans[usize::from(self.chan_idx)];
                elapsed_ms = elapsed_ms.saturating_add(delta_ms);
                probe_timer_ms = probe_timer_ms.saturating_add(delta_ms);

                // Active channel: transmit initial + repeat Probe Requests (directed + wildcard).
                if !ch.passive && probes_sent < self.n_probes {
                    let burst_due = probes_sent == 0
                        || ssid_cursor > 0
                        || probe_timer_ms >= self.repeat_probe_ms;
                    if burst_due {
                        let ssid = self.ssid_for_cursor(ssid_cursor);
                        ssid_cursor += 1;
                        if ssid_cursor >= self.probes_per_burst() {
                            ssid_cursor = 0;
                            probes_sent += 1;
                            probe_timer_ms = 0;
                        }
                        self.phase = ScanPhase::Dwell {
                            elapsed_ms,
                            probe_timer_ms,
                            probes_sent,
                            ssid_cursor,
                        };
                        return ScanAction::SendProbeReq {
                            freq_mhz: ch.freq_mhz,
                            ssid,
                        };
                    }
                }

                if elapsed_ms >= ch.dwell_ms {
                    self.phase = ScanPhase::EmitForeignExit;
                    let freq = ch.freq_mhz;
                    return ScanAction::EmitEvent(self.make_event(
                        WMI_SCAN_EV_FOREIGN_CHAN_EXIT,
                        WMI_SCAN_REASON_COMPLETED,
                        freq,
                    ));
                }

                self.phase = ScanPhase::Dwell {
                    elapsed_ms,
                    probe_timer_ms,
                    probes_sent,
                    ssid_cursor,
                };
                ScanAction::None
            }
            ScanPhase::EmitForeignExit => {
                let freq = if usize::from(self.chan_idx) < usize::from(self.num_chans) {
                    self.chans[usize::from(self.chan_idx)].freq_mhz
                } else {
                    self.home_freq_mhz
                };
                if self.chan_idx < self.num_chans {
                    self.chan_idx += 1;
                }
                if self.chan_idx >= self.num_chans {
                    self.phase = ScanPhase::ReturnHome;
                    if self.completion_reason != WMI_SCAN_REASON_COMPLETED {
                        return ScanAction::EmitEvent(self.make_event(
                            WMI_SCAN_EV_FOREIGN_CHAN_EXIT,
                            self.completion_reason,
                            freq,
                        ));
                    }
                    return self.advance(0);
                }
                self.phase = ScanPhase::TuneNextChan;
                self.advance(0)
            }
            ScanPhase::ReturnHome => {
                self.tuned_off_channel = false;
                self.phase = ScanPhase::EmitBssChannel;
                ScanAction::ReturnHomeChannel {
                    home_freq_mhz: self.home_freq_mhz,
                }
            }
            ScanPhase::EmitBssChannel => {
                self.phase = ScanPhase::EmitCompleted;
                ScanAction::EmitEvent(self.make_event(
                    WMI_SCAN_EV_BSS_CHANNEL,
                    WMI_SCAN_REASON_COMPLETED,
                    self.home_freq_mhz,
                ))
            }
            ScanPhase::EmitCompleted => {
                let ev = self.make_event(
                    WMI_SCAN_EV_COMPLETED,
                    self.completion_reason,
                    self.home_freq_mhz,
                );
                self.phase = ScanPhase::Idle;
                ScanAction::EmitEvent(ev)
            }
        }
    }
}
