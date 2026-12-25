//! Q6 Shared-Memory Host/IPC Control Block (`Q6ShmControl`).
//!
//! Placed at the start of `.bss.q6_shm` (page-aligned in the Q6 DDR BSS segment) so the
//! host SoC / remoteproc monitor or external debugger can inspect Q6 firmware telemetry
//! and exchange QMI WLANFW v01 / Copy Engine frames using volatile memory semantics.

use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

use ath11k_ipq_fw::{BootStage, FirmwareSnapshot, FirmwareTelemetry, HardwareProfile};

/// 4-byte shared-memory control block magic (`"Q6RS"`).
pub const Q6_SHM_MAGIC: [u8; 4] = *b"Q6RS";

/// Shared-memory ABI version.
pub const Q6_SHM_VERSION: u32 = 1;

/// Maximum single mailbox frame size in bytes (4 KiB).
pub const Q6_MAILBOX_BUF_SIZE: usize = 4096;

/// Numeric boot phase encoding written to `Q6ShmControl::boot_phase`.
pub const BOOT_PHASE_COLD: u32 = 0;
pub const BOOT_PHASE_MDT_LOADED: u32 = 1;
pub const BOOT_PHASE_M3_BOOTED: u32 = 2;
pub const BOOT_PHASE_Q6_BOOTED: u32 = 3;
pub const BOOT_PHASE_QMI_READY: u32 = 4;
pub const BOOT_PHASE_MISSION_MODE: u32 = 5;
pub const BOOT_PHASE_FTM_MODE: u32 = 6;
pub const BOOT_PHASE_STOP_ACKED: u32 = 7;
pub const BOOT_PHASE_FAULT: u32 = 0xFF;

/// Host -> Q6 doorbell commands (`h2q_doorbell`).
pub const DOORBELL_IDLE: u32 = 0;
pub const DOORBELL_QMI_REQ: u32 = 1;
pub const DOORBELL_CE_H2T: u32 = 2;
pub const DOORBELL_DP_TICK: u32 = 3;

/// Q6 -> Host response channel status codes (`q2h_status`).
pub const Q2H_EMPTY: u32 = 0;
pub const Q2H_QMI_RESPONSE: u32 = 1;
pub const Q2H_QMI_INDICATION: u32 = 2;
pub const Q2H_CE_T2H_FRAME: u32 = 3;
pub const Q2H_ERR_FLAG: u32 = 0x8000_0000;

/// Fault codes recorded on initialization failure or panic.
pub const FAULT_NONE: u32 = 0;
pub const FAULT_FW_INIT_FAILED: u32 = 0xDEAD_0001;
pub const FAULT_BOOT_STAGE_FAILED: u32 = 0xDEAD_0002;
pub const FAULT_PANIC: u32 = 0xDEAD_00FF;

/// `#[repr(C)]` Q6 Shared-Memory Host/IPC Control Block residing in Q6 DDR.
#[repr(C, align(64))]
pub struct Q6ShmControl {
    pub magic: [u8; 4],
    pub shm_version: u32,
    pub target_id: u32,
    pub hw_rev: u32,
    pub boot_phase: u32,
    pub fault_code: u32,
    pub fw_version_str: [u8; 64],

    // Hardware profile telemetry populated from `HardwareProfile`
    pub pdev_count: u32,
    pub ce_pipe_count: u32,
    pub active_ce_pipe_count: u32,
    pub srng_count: u32,
    pub vdev_count: u32,
    pub peer_count: u32,
    pub htt_version_major: u16,
    pub htt_version_minor: u16,

    // Protocol & runtime counters
    pub heartbeat_ticks: u64,
    pub qmi_rx_count: u64,
    pub qmi_tx_count: u64,
    pub qmi_ind_count: u64,
    pub ce_h2t_count: u64,
    pub ce_t2h_count: u64,
    pub htc_ready_flag: u32,
    pub wmi_ready_flag: u32,
    pub htt_srings_configured: u32,
    pub reserved_pad: u32,
    pub dp_tx_packets: u64,
    pub dp_rx_packets: u64,
    pub heap_used_bytes: u32,
    pub heap_total_bytes: u32,

    // Host -> Q6 request mailbox (QMI or CE frame)
    pub h2q_doorbell: u32,
    pub h2q_ce_id: u32,
    pub h2q_len: u32,
    pub h2q_seq: u32,
    pub h2q_buf: [u8; Q6_MAILBOX_BUF_SIZE],

    // Q6 -> Host response / indication mailbox
    pub q2h_status: u32,
    pub q2h_ce_id: u32,
    pub q2h_len: u32,
    pub q2h_seq: u32,
    pub q2h_buf: [u8; Q6_MAILBOX_BUF_SIZE],
}

impl Q6ShmControl {
    pub const fn zeroed() -> Self {
        Self {
            magic: [0; 4],
            shm_version: 0,
            target_id: 0,
            hw_rev: 0,
            boot_phase: BOOT_PHASE_COLD,
            fault_code: FAULT_NONE,
            fw_version_str: [0; 64],
            pdev_count: 0,
            ce_pipe_count: 0,
            active_ce_pipe_count: 0,
            srng_count: 0,
            vdev_count: 0,
            peer_count: 0,
            htt_version_major: 0,
            htt_version_minor: 0,
            heartbeat_ticks: 0,
            qmi_rx_count: 0,
            qmi_tx_count: 0,
            qmi_ind_count: 0,
            ce_h2t_count: 0,
            ce_t2h_count: 0,
            htc_ready_flag: 0,
            wmi_ready_flag: 0,
            htt_srings_configured: 0,
            reserved_pad: 0,
            dp_tx_packets: 0,
            dp_rx_packets: 0,
            heap_used_bytes: 0,
            heap_total_bytes: 0,
            h2q_doorbell: DOORBELL_IDLE,
            h2q_ce_id: 0,
            h2q_len: 0,
            h2q_seq: 0,
            h2q_buf: [0; Q6_MAILBOX_BUF_SIZE],
            q2h_status: Q2H_EMPTY,
            q2h_ce_id: 0,
            q2h_len: 0,
            q2h_seq: 0,
            q2h_buf: [0; Q6_MAILBOX_BUF_SIZE],
        }
    }
}

/// Global Q6 shared-memory control block placed at the start of `.bss.q6_shm`.
#[used]
#[no_mangle]
#[link_section = ".bss.q6_shm"]
pub static mut Q6_SHM_CONTROL: Q6ShmControl = Q6ShmControl::zeroed();

/// Convert `BootStage` to the shared-memory numeric phase constant.
pub fn boot_stage_code(stage: BootStage) -> u32 {
    match stage {
        BootStage::Cold => BOOT_PHASE_COLD,
        BootStage::MdtLoaded => BOOT_PHASE_MDT_LOADED,
        BootStage::M3Booted => BOOT_PHASE_M3_BOOTED,
        BootStage::Q6Booted => BOOT_PHASE_Q6_BOOTED,
        BootStage::QmiReady => BOOT_PHASE_QMI_READY,
        BootStage::MissionMode => BOOT_PHASE_MISSION_MODE,
        BootStage::FtmMode => BOOT_PHASE_FTM_MODE,
    }
}

/// Initialize the shared-memory control block header with magic, target ID, and version string.
pub fn init_shm(target_id: u32, hw_rev: u32, version_bytes: &[u8]) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Single-owner bare-metal Q6 boot initialization using volatile writes.
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*base).shm_version), Q6_SHM_VERSION);
        ptr::write_volatile(ptr::addr_of_mut!((*base).target_id), target_id);
        ptr::write_volatile(ptr::addr_of_mut!((*base).hw_rev), hw_rev);
        ptr::write_volatile(ptr::addr_of_mut!((*base).boot_phase), BOOT_PHASE_COLD);
        ptr::write_volatile(ptr::addr_of_mut!((*base).fault_code), FAULT_NONE);
        ptr::write_volatile(ptr::addr_of_mut!((*base).h2q_doorbell), DOORBELL_IDLE);
        ptr::write_volatile(ptr::addr_of_mut!((*base).q2h_status), Q2H_EMPTY);

        let dst_ver = ptr::addr_of_mut!((*base).fw_version_str) as *mut u8;
        let copy_len = version_bytes.len().min(63);
        let mut idx = 0usize;
        while idx < copy_len {
            ptr::write_volatile(dst_ver.add(idx), version_bytes[idx]);
            idx += 1;
        }
        while idx < 64 {
            ptr::write_volatile(dst_ver.add(idx), 0);
            idx += 1;
        }

        compiler_fence(Ordering::SeqCst);
        // Publish magic last so a host observer sees consistent fields.
        ptr::write_volatile(ptr::addr_of_mut!((*base).magic), Q6_SHM_MAGIC);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Record combined SMP2P + GLINK + QRTR + QMI + WCSS_PWR + CE_DMA live diagnostic bitflags
/// into `Q6ShmControl::reserved_pad` without altering any `#[repr(C)]` field offsets:
/// - bits  0..=5:  SMP2P diagnostic flags (backward-compatible)
/// - bits  8..=11: GLINK-SMEM diagnostic flags
/// - bits 12..=13: QRTR diagnostic flags
/// - bits 14..=22: QMI WLANFW v01 live diagnostic flags
/// - bits 23..=27: WCSS UMAC/CE power & clock bring-up diagnostic flags
/// - bit  28:      Q6 hardware CE DMA armed flag
pub fn set_diag_status(
    smp2p_bits: u32,
    glink_bits: u32,
    qrtr_bits: u32,
    qmi_bits: u32,
    pwr_bits: u32,
    ce_bits: u32,
) {
    let packed = (smp2p_bits & 0x0000_00ff)
        | ((glink_bits & 0x0f) << 8)
        | ((qrtr_bits & 0x03) << 12)
        | ((qmi_bits & 0x01ff) << 14)
        | ((pwr_bits & 0x1f) << 23)
        | ((ce_bits & 0x01) << 28);
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile write to static shared-memory diagnostic field.
    unsafe {
        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).reserved_pad), packed);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Update `active_ce_pipe_count` when host `WLAN_CFG_REQ` provides live CE pipe configs.
pub fn set_active_ce_pipe_count(count: u32) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile write to static shared-memory telemetry field.
    unsafe {
        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).active_ce_pipe_count), count);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Record live HTC setup completion status in `Q6ShmControl::htc_ready_flag`.
pub fn set_htc_ready(ready: u32) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile write to static shared-memory telemetry field.
    unsafe {
        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).htc_ready_flag), ready);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Record live WMI readiness status in `Q6ShmControl::wmi_ready_flag`.
pub fn set_wmi_ready(ready: u32) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile write to static shared-memory telemetry field.
    unsafe {
        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).wmi_ready_flag), ready);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Record live HTT SRING setup count in `Q6ShmControl::htt_srings_configured`.
pub fn set_htt_srings_configured(count: u32) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile write to static shared-memory telemetry field.
    unsafe {
        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).htt_srings_configured), count);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Update the boot phase field in shared memory.
pub fn set_boot_phase(phase: u32) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile write to static shared-memory field.
    unsafe {
        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).boot_phase), phase);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Record a fatal firmware fault code and transition shared-memory phase to `BOOT_PHASE_FAULT`.
pub fn record_fault(fault_code: u32) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile writes during error/panic path.
    unsafe {
        ptr::write_volatile(ptr::addr_of_mut!((*base).fault_code), fault_code);
        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).boot_phase), BOOT_PHASE_FAULT);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Record hardware profile telemetry from `ath11k_ipq_fw::HardwareProfile`.
pub fn record_hardware_profile(profile: &HardwareProfile, active_ce_pipes: usize) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile writes to telemetry fields.
    unsafe {
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).pdev_count),
            profile.pdevs.len() as u32,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).ce_pipe_count),
            profile.ce_configs.len() as u32,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).active_ce_pipe_count),
            active_ce_pipes as u32,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).srng_count),
            profile.srng_specs.len() as u32,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).htt_version_major),
            u16::from(profile.htt_version_major),
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).htt_version_minor),
            u16::from(profile.htt_version_minor),
        );
        compiler_fence(Ordering::SeqCst);
    }
}

/// Sync live protocol telemetry from a `FirmwareSnapshot` and heap stats.
#[allow(dead_code)]
pub fn update_runtime_telemetry(
    snapshot: &FirmwareSnapshot,
    heap_used: usize,
    heap_total: usize,
) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile updates to shared-memory telemetry fields.
    unsafe {
        let cur_phase = ptr::read_volatile(ptr::addr_of!((*base).boot_phase));
        if cur_phase != BOOT_PHASE_STOP_ACKED
            && cur_phase != BOOT_PHASE_MISSION_MODE
            && cur_phase != BOOT_PHASE_FTM_MODE
        {
            ptr::write_volatile(
                ptr::addr_of_mut!((*base).boot_phase),
                boot_stage_code(snapshot.boot_stage),
            );
        }
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).pdev_count),
            snapshot.pdev_count as u32,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).vdev_count),
            snapshot.vdev_count as u32,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).peer_count),
            snapshot.peer_count as u32,
        );
        let cur_htc = ptr::read_volatile(ptr::addr_of!((*base).htc_ready_flag));
        if cur_htc == 0 && snapshot.htc_setup_complete {
            ptr::write_volatile(ptr::addr_of_mut!((*base).htc_ready_flag), 1);
        }
        let cur_wmi = ptr::read_volatile(ptr::addr_of!((*base).wmi_ready_flag));
        if cur_wmi == 0 && snapshot.wmi_initialized {
            ptr::write_volatile(ptr::addr_of_mut!((*base).wmi_ready_flag), 1);
        }
        let cur_htt = ptr::read_volatile(ptr::addr_of!((*base).htt_srings_configured));
        let snap_htt = snapshot.htt_srings_configured as u32;
        if snap_htt > cur_htt {
            ptr::write_volatile(ptr::addr_of_mut!((*base).htt_srings_configured), snap_htt);
        }
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).dp_tx_packets),
            snapshot.total_tx_packets,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).dp_rx_packets),
            snapshot.total_rx_packets,
        );
        ptr::write_volatile(ptr::addr_of_mut!((*base).heap_used_bytes), heap_used as u32);
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).heap_total_bytes),
            heap_total as u32,
        );
        compiler_fence(Ordering::SeqCst);
    }
}

/// Sync live protocol telemetry from a zero-allocation `FirmwareTelemetry` struct and heap stats.
pub fn update_runtime_telemetry_zero_alloc(
    telemetry: &FirmwareTelemetry,
    heap_used: usize,
    heap_total: usize,
) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile updates to shared-memory telemetry fields.
    unsafe {
        let cur_phase = ptr::read_volatile(ptr::addr_of!((*base).boot_phase));
        if cur_phase != BOOT_PHASE_STOP_ACKED
            && cur_phase != BOOT_PHASE_MISSION_MODE
            && cur_phase != BOOT_PHASE_FTM_MODE
        {
            ptr::write_volatile(
                ptr::addr_of_mut!((*base).boot_phase),
                boot_stage_code(telemetry.boot_stage),
            );
        }
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).pdev_count),
            telemetry.pdev_count as u32,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).vdev_count),
            telemetry.vdev_count as u32,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).peer_count),
            telemetry.peer_count as u32,
        );
        let cur_htc = ptr::read_volatile(ptr::addr_of!((*base).htc_ready_flag));
        if cur_htc == 0 && telemetry.htc_setup_complete {
            ptr::write_volatile(ptr::addr_of_mut!((*base).htc_ready_flag), 1);
        }
        let cur_wmi = ptr::read_volatile(ptr::addr_of!((*base).wmi_ready_flag));
        if cur_wmi == 0 && telemetry.wmi_initialized {
            ptr::write_volatile(ptr::addr_of_mut!((*base).wmi_ready_flag), 1);
        }
        let cur_htt = ptr::read_volatile(ptr::addr_of!((*base).htt_srings_configured));
        let snap_htt = telemetry.htt_srings_configured as u32;
        if snap_htt > cur_htt {
            ptr::write_volatile(ptr::addr_of_mut!((*base).htt_srings_configured), snap_htt);
        }
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).dp_tx_packets),
            telemetry.total_tx_packets,
        );
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).dp_rx_packets),
            telemetry.total_rx_packets,
        );
        ptr::write_volatile(ptr::addr_of_mut!((*base).heap_used_bytes), heap_used as u32);
        ptr::write_volatile(
            ptr::addr_of_mut!((*base).heap_total_bytes),
            heap_total as u32,
        );
        compiler_fence(Ordering::SeqCst);
    }
}

/// Increment and publish the Q6 firmware heartbeat tick counter.
pub fn bump_heartbeat() -> u64 {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile read-modify-write of heartbeat counter owned by Q6.
    unsafe {
        let next = ptr::read_volatile(ptr::addr_of!((*base).heartbeat_ticks)).wrapping_add(1);
        ptr::write_volatile(ptr::addr_of_mut!((*base).heartbeat_ticks), next);
        next
    }
}

/// Increment protocol counters cleanly via volatile access.
pub fn inc_qmi_counters(rx_delta: u64, tx_delta: u64, ind_delta: u64) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile counter updates owned by Q6.
    unsafe {
        if rx_delta > 0 {
            let v = ptr::read_volatile(ptr::addr_of!((*base).qmi_rx_count)).wrapping_add(rx_delta);
            ptr::write_volatile(ptr::addr_of_mut!((*base).qmi_rx_count), v);
        }
        if tx_delta > 0 {
            let v = ptr::read_volatile(ptr::addr_of!((*base).qmi_tx_count)).wrapping_add(tx_delta);
            ptr::write_volatile(ptr::addr_of_mut!((*base).qmi_tx_count), v);
        }
        if ind_delta > 0 {
            let v =
                ptr::read_volatile(ptr::addr_of!((*base).qmi_ind_count)).wrapping_add(ind_delta);
            ptr::write_volatile(ptr::addr_of_mut!((*base).qmi_ind_count), v);
        }
    }
}

/// Increment Copy Engine frame counters.
pub fn inc_ce_counters(h2t_delta: u64, t2h_delta: u64) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile counter updates owned by Q6.
    unsafe {
        if h2t_delta > 0 {
            let v =
                ptr::read_volatile(ptr::addr_of!((*base).ce_h2t_count)).wrapping_add(h2t_delta);
            ptr::write_volatile(ptr::addr_of_mut!((*base).ce_h2t_count), v);
        }
        if t2h_delta > 0 {
            let v =
                ptr::read_volatile(ptr::addr_of!((*base).ce_t2h_count)).wrapping_add(t2h_delta);
            ptr::write_volatile(ptr::addr_of_mut!((*base).ce_t2h_count), v);
        }
    }
}

/// Pending host request polled from `Q6ShmControl`.
pub struct HostRequest {
    pub doorbell: u32,
    pub ce_id: u8,
    pub len: usize,
}

/// Poll the Host -> Q6 doorbell. If a request is pending, copy its payload into `scratch`
/// and acknowledge the doorbell back to `DOORBELL_IDLE`.
pub fn poll_host_request(scratch: &mut [u8; Q6_MAILBOX_BUF_SIZE]) -> Option<HostRequest> {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    // SAFETY: Volatile polling of shared-memory mailbox fields.
    unsafe {
        let doorbell = ptr::read_volatile(ptr::addr_of!((*base).h2q_doorbell));
        if doorbell == DOORBELL_IDLE {
            return None;
        }
        compiler_fence(Ordering::SeqCst);

        let ce_id = (ptr::read_volatile(ptr::addr_of!((*base).h2q_ce_id)) & 0xFF) as u8;
        let raw_len = ptr::read_volatile(ptr::addr_of!((*base).h2q_len)) as usize;
        let len = raw_len.min(Q6_MAILBOX_BUF_SIZE);

        let src = ptr::addr_of!((*base).h2q_buf) as *const u8;
        let mut idx = 0usize;
        while idx < len {
            scratch[idx] = ptr::read_volatile(src.add(idx));
            idx += 1;
        }

        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).h2q_doorbell), DOORBELL_IDLE);
        compiler_fence(Ordering::SeqCst);

        Some(HostRequest {
            doorbell,
            ce_id,
            len,
        })
    }
}

/// Publish a Q6 -> Host response, indication, or CE T2H frame into `Q6ShmControl`.
pub fn write_q2h_message(status: u32, ce_id: u8, payload: &[u8]) {
    let base = ptr::addr_of_mut!(Q6_SHM_CONTROL);
    let copy_len = payload.len().min(Q6_MAILBOX_BUF_SIZE);
    // SAFETY: Volatile writes to Q6->Host channel; status is written last after memory fence.
    unsafe {
        let dst = ptr::addr_of_mut!((*base).q2h_buf) as *mut u8;
        let mut idx = 0usize;
        while idx < copy_len {
            ptr::write_volatile(dst.add(idx), payload[idx]);
            idx += 1;
        }
        ptr::write_volatile(ptr::addr_of_mut!((*base).q2h_ce_id), u32::from(ce_id));
        ptr::write_volatile(ptr::addr_of_mut!((*base).q2h_len), copy_len as u32);
        let next_seq = ptr::read_volatile(ptr::addr_of!((*base).q2h_seq)).wrapping_add(1);
        ptr::write_volatile(ptr::addr_of_mut!((*base).q2h_seq), next_seq);
        compiler_fence(Ordering::SeqCst);
        ptr::write_volatile(ptr::addr_of_mut!((*base).q2h_status), status);
        compiler_fence(Ordering::SeqCst);
    }
}
