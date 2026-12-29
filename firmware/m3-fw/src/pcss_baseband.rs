//! Local PHY Baseband Hardware Registers & State Machines for Qualcomm IPQ8074/IPQ6018 PCSS.
//!
//! All local addresses in `0x0008_0000..0x001F_FFFF` map 1:1 to `phyBase + local_addr`
//! on Q6/WCSS (`PHYA0 = 0x0C40_0000`, `PHYA1 = 0x0C60_0000`, `PHYB = 0x0C80_0000`).
//! In coupled 160/80+80 MHz mode, `PHYA0` accesses `PHYA1` registers at `local + 0x0020_0000`.

use core::cell::UnsafeCell;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};

use crate::systick::{self, read_mmio, write_mmio, Nvic};

// ============================================================================
// Local PHY PCSS & Baseband Hardware MMIO Base Addresses
// ============================================================================

/// PCSS global control, doorbells, and trace registers (`0x0008_0000`).
pub const PCSS_BASE: u32 = 0x0008_0000;
/// Coupled secondary PHY (`PHYA1`) address stride from `PHYA0` local bus.
pub const COUPLED_PHY_STRIDE: u32 = 0x0020_0000;

/// `PCSS + 0x00`: `WFAX_PCSS_GLOBAL_CONFIG_L` (`bit 10` = `CF_ACTIVE`).
pub const PCSS_GLOBAL_CONFIG_L: u32 = PCSS_BASE;
/// `PCSS + 0x10`: `WFAX_PCSS_M3_CTRL` (reset/clock/PDMEM control).
#[allow(dead_code)]
pub const PCSS_M3_CTRL: u32 = PCSS_BASE + 0x0010;
/// `PCSS + 0x20`: `M3_TO_Q6_IPC` doorbell (`bit0`=Assert, `bit1`=Gen, `bit2`=Ring).
pub const PCSS_M3_TO_Q6_IPC: u32 = PCSS_BASE + 0x0020;
/// `PCSS + 0x24`: `Q6_TO_M3_IPC` doorbell (`bit0`=IRQ201, `bit2`=IRQ203, `bit4`=IRQ205).
#[allow(dead_code)]
pub const PCSS_Q6_TO_M3_IPC: u32 = PCSS_BASE + 0x0024;
/// `PCSS + 0x30`: `PCSS_TRACE_IPSR` (`(seq << 24) | IPSR`).
pub const PCSS_TRACE_IPSR: u32 = PCSS_BASE + 0x0030;
/// `PCSS + 0x34`: `PCSS_TRACE_EVENT` (tagged firmware state/fault trace word).
pub const PCSS_TRACE_EVENT: u32 = PCSS_BASE + 0x0034;
/// `PCSS + 0x38`: `PCSS_TRACE_AUX`.
#[allow(dead_code)]
pub const PCSS_TRACE_AUX: u32 = PCSS_BASE + 0x0038;
/// `PCSS + 0x68`: `PCSS_PHY_STATE_SYNC` (`0xEA` on PHYON, `0x100` on PerformPhyOff).
pub const PCSS_PHY_STATE_SYNC: u32 = PCSS_BASE + 0x0068;
/// `PCSS + 0x70`: `PCSS_PHY_HW_VER` (`(val >> 16) in {0, 3}`).
pub const PCSS_PHY_HW_VER: u32 = PCSS_BASE + 0x0070;

/// `M3_TO_Q6_IPC` bit 0: Assert / Fatal Crash / Warm Reset Request IRQ (`0x25/0x29/0x2D`).
pub const IPC_M3_TO_Q6_ASSERT_BIT: u32 = 1 << 0;
/// `M3_TO_Q6_IPC` bit 1: General IPC IRQ (`0x26/0x2A/0x2E`).
#[allow(dead_code)]
pub const IPC_M3_TO_Q6_GEN_BIT: u32 = 1 << 1;
/// `M3_TO_Q6_IPC` bit 2: IPC Ring Doorbell IRQ (`0x27/0x2B/0x2F`).
pub const IPC_M3_TO_Q6_RING_BIT: u32 = 1 << 2;

/// `PCSS_DMAC0` base (`0x0008_0400`).
#[allow(dead_code)]
pub const PCSS_DMAC0_BASE: u32 = 0x0008_0400;
/// `PCSS_DMAC0 + 0x00`: Transfer Start / Busy status.
#[allow(dead_code)]
pub const DMAC0_START: u32 = PCSS_DMAC0_BASE;
/// `PCSS_DMAC0 + 0x40`: Channel Enable.
#[allow(dead_code)]
pub const DMAC0_ENABLE: u32 = PCSS_DMAC0_BASE + 0x0040;
/// `PCSS_DMAC0 + 0x80`: Descriptor Control (`(qwords << 20) | 0x0A01`).
#[allow(dead_code)]
pub const DMAC0_DESC_CTRL: u32 = PCSS_DMAC0_BASE + 0x0080;

/// `PCSS_DMAC1` base (`0x0008_0800`, `rxtd_sw` CCK TLV/payload engine, `m3_fw.elf 0x4cbf4`).
#[allow(dead_code)]
pub const PCSS_DMAC1_BASE: u32 = 0x0008_0800;
/// `PCSS_DMAC1 + 0x40`: DMAC1 engine enable (`1` = enabled, `m3_fw.elf 0x3592c` / `0x29e3e`).
#[allow(dead_code)]
pub const DMAC1_ENABLE: u32 = PCSS_DMAC1_BASE + 0x0040;
/// `PCSS_DMAC1 + 0x44`: DMAC1 config word (`0`).
#[allow(dead_code)]
pub const DMAC1_CFG_44: u32 = PCSS_DMAC1_BASE + 0x0044;
/// `PCSS_DMAC1 + 0x48..+0x54`: DMAC1 busy/active-channel status words (`m3_fw.elf 0x35968`).
#[allow(dead_code)]
pub const DMAC1_STATUS0: u32 = PCSS_DMAC1_BASE + 0x0048;
#[allow(dead_code)]
pub const DMAC1_STATUS1: u32 = PCSS_DMAC1_BASE + 0x004C;
#[allow(dead_code)]
pub const DMAC1_STATUS2: u32 = PCSS_DMAC1_BASE + 0x0050;
#[allow(dead_code)]
pub const DMAC1_STATUS3: u32 = PCSS_DMAC1_BASE + 0x0054;
/// `PCSS_DMAC1 + 0x58/+0x5C`: DMAC1 IRQ mask & status clear (`0` before channel load, `m3_fw.elf 0x22c76`).
#[allow(dead_code)]
pub const DMAC1_IRQ_MASK: u32 = PCSS_DMAC1_BASE + 0x0058;
#[allow(dead_code)]
pub const DMAC1_IRQ_CLR: u32 = PCSS_DMAC1_BASE + 0x005C;
/// `PCSS_DMAC1 + 0x68`: DMAC1 soft-reset / pause control (`1 -> 0`, `m3_fw.elf 0x35794`).
#[allow(dead_code)]
pub const DMAC1_SOFT_RESET: u32 = PCSS_DMAC1_BASE + 0x0068;
/// `PCSS_DMAC1 + 0x80`: Channel descriptor base (`+ ch * 0x18`, 6 × `u32` words).
#[allow(dead_code)]
pub const DMAC1_DESC_BASE: u32 = PCSS_DMAC1_BASE + 0x0080;

/// `PCSS_DMAC2` base (`0x0008_0C00`, `demf_sw` per-symbol DEMFRONT engine, `m3_fw.elf 0x4cc44`).
#[allow(dead_code)]
pub const PCSS_DMAC2_BASE: u32 = 0x0008_0C00;
/// `PCSS_DMAC3` base (`0x0008_1000`, `robe_sw` OFDM L-SIG readback & AMPI TLV push, `m3_fw.elf 0x4cc70`).
#[allow(dead_code)]
pub const PCSS_DMAC3_BASE: u32 = 0x0008_1000;

/// `ROBE + 0x4020`: ROBE4 Viterbi/SIG start control (`= 1` at OFDM sym 2, `m3_fw.elf 0x3E600`).
#[allow(dead_code)]
pub const ROBE4_SIG_CTRL_4020: u32 = ROBE_BASE + 0x4020;
/// `ROBE + 0x4050` / `+0x4054`: ROBE4 OFDM symbol/packet-start command words (`m3_fw.elf 0x3FC44..0x3FC5A`, `0x2AC4C..0x2AC64`).
#[allow(dead_code)]
pub const ROBE4_CFG_4050: u32 = ROBE_BASE + 0x4050;
#[allow(dead_code)]
pub const ROBE4_CFG_4054: u32 = ROBE_BASE + 0x4054;
/// `ROBE + 0x4068`: ROBE4 per-symbol control (`PCSS_DMAC3 ch 0`, `m3_fw.elf 0x2DD08`, `[0x5C20..0x5C28]`
/// initialized from `0x1A20C..0x1A214` = `[0x0000_0030, 0x1001_010B, 0x0001_0003]`).
#[allow(dead_code)]
pub const ROBE4_SYM_CTRL_4068: u32 = ROBE_BASE + 0x4068;
/// `ROBE + 0x4090..+0x409C`: ROBE4 Viterbi / L-SIG decoder config (`robe_sw::phyOn 0x2D488..0x2DAF4`:
/// `[0x011F_3412, 0x0000_0101, 0x0000_0000, 0x0000_0000]`).
#[allow(dead_code)]
pub const ROBE4_VITERBI_CFG_4090: u32 = ROBE_BASE + 0x4090;
#[allow(dead_code)]
pub const ROBE4_VITERBI_CFG_4094: u32 = ROBE_BASE + 0x4094;
#[allow(dead_code)]
pub const ROBE4_VITERBI_CFG_4098: u32 = ROBE_BASE + 0x4098;
#[allow(dead_code)]
pub const ROBE4_VITERBI_CFG_409C: u32 = ROBE_BASE + 0x409C;
/// `DEMFRONT + 0x0028`: DEMFRONT hardware error code register (`1..64`, read in stock `IRQ 56`
/// `m3_fw.elf 0x27BD0..0x27C04` whenever `DEMF_130018 bit[0]` fires!).
#[allow(dead_code)]
pub const DEMFRONT_ERR_CODE_28: u32 = DEMFRONT_BASE + 0x0028;
/// `DEMFRONT + 0x0038` / `+0x003C`: DEMFRONT pktStart config words (`0x0200_0023` / `0x0000_0060`,
/// `m3_fw.elf 0x28A38..0x28A4C` & `0x2A184..0x2A18A`, RODATA `0x1A6E8..0x1A6EC`).
#[allow(dead_code)]
pub const DEMFRONT_CFG_38: u32 = DEMFRONT_BASE + 0x0038;
#[allow(dead_code)]
pub const DEMFRONT_CFG_3C: u32 = DEMFRONT_BASE + 0x003C;
/// `DEMFRONT + 0x0040`: DEMFRONT per-symbol tone/pilot config table (`PCSS_DMAC2 ch 2`
/// `0x295FA..0x298BA`: 24 words from stock RODATA `0x19FDC` L-LTF / `0x19F7C` L-SIG).
#[allow(dead_code)]
pub const DEMFRONT_SYM_CFG_40: u32 = DEMFRONT_BASE + 0x0040;
/// `DEMFRONT + 0x0178`: DEMFRONT 27-word per-symbol control bank (`PCSS_DMAC2 ch 0` `0x2957A..0x295E0`,
/// `[r4 + 0x1010..0x107B]` initialized from `[r4 + 0x4368]`, `m3_fw.elf 0x289B4..0x28A18`, `0x2A1B6`, `0x42D44`).
#[allow(dead_code)]
pub const DEMFRONT_SYM_CTRL_178: u32 = DEMFRONT_BASE + 0x0178;
/// `DEMFRONT + 0x0218`: DEMFRONT 4-word L-SIG/ROBE output control bank (`PCSS_DMAC2 ch 0` link 1
/// `0x295B6..0x295DE`, `[r4 + 0x10B0..0x10BF]`, `m3_fw.elf 0x28A14`, `0x42DBA..0x42E3A`).
#[allow(dead_code)]
pub const DEMFRONT_ROBE_OUT_218: u32 = DEMFRONT_BASE + 0x0218;
/// `DEMFRONT + 0x0250` / `+0x0288`: DEMFRONT packet-start static bank (`PCSS_DMAC2 ch 6` `0x29BBA..0x29C30`,
/// `[r4 + 0x1368]` = `[0x22FF_0258, 0x0100_0000, 0]` and `[r4 + 0x13A0]` = `0`, `m3_fw.elf 0x29F54..0x2A076`).
#[allow(dead_code)]
pub const DEMFRONT_PKT_CFG_250: u32 = DEMFRONT_BASE + 0x0250;
#[allow(dead_code)]
pub const DEMFRONT_PKT_CFG_288: u32 = DEMFRONT_BASE + 0x0288;
/// `DEMFRONT + 0x0388`: DEMFRONT packet-start enable (`[7:0] = 1` in `demf_sw::pktStart 0x2A0A0..0x2A0B0`).
#[allow(dead_code)]
pub const DEMFRONT_PKT_START_388: u32 = DEMFRONT_BASE + 0x0388;
/// `DEMFRONT + 0x0390`: DEMFRONT decoded SIG feedback port (`PCSS_DMAC3 ch 1` chain, `m3_fw.elf 0x2DD90`).
#[allow(dead_code)]
pub const DEMFRONT_SIG_FEEDBACK_390: u32 = DEMFRONT_BASE + 0x0390;
/// `DEMFRONT + 0x04B0/+0x04B4/+0x04B8` & `+0x0560..+0x0568`: Stock `demf_sw::phyOn` (`0x28A1A..0x28B0C`)
/// and `demf_sw::pktStart` (`0x2A2FC..0x2A33E`) static/per-packet DEMFRONT control registers.
#[allow(dead_code)]
pub const DEMFRONT_PHYON_4B0: u32 = DEMFRONT_BASE + 0x04B0;
#[allow(dead_code)]
pub const DEMFRONT_PHYON_4B4: u32 = DEMFRONT_BASE + 0x04B4;
#[allow(dead_code)]
pub const DEMFRONT_PKT_4B8: u32 = DEMFRONT_BASE + 0x04B8;
#[allow(dead_code)]
pub const DEMFRONT_PHYON_560: u32 = DEMFRONT_BASE + 0x0560;
#[allow(dead_code)]
pub const DEMFRONT_PHYON_564: u32 = DEMFRONT_BASE + 0x0564;
#[allow(dead_code)]
pub const DEMFRONT_PHYON_568: u32 = DEMFRONT_BASE + 0x0568;

/// NVIC IRQs for stock 802.11a/g/n/ac/ax OFDM RX (`docs/ipq8074-m3-demf-rx-re.md` Sec 4–5
/// & stock `m3_fw.elf` `rxtd_sw::phyOn 0x1da84`, `demf_sw::phyOn 0x28056`, `robe_sw::phyOn 0x2d9da`):
#[allow(dead_code)]
pub const NVIC_IRQ_RXTD_OFDM_DET: u32 = 27;
#[allow(dead_code)]
pub const NVIC_IRQ_DEMF_ERR: u32 = 56;
#[allow(dead_code)]
pub const NVIC_IRQ_DEMF_SYM_BIT2: u32 = 58;
#[allow(dead_code)]
pub const NVIC_IRQ_DEMF_SYM_BIT3: u32 = 59;
#[allow(dead_code)]
pub const NVIC_IRQ_DEMF_SYM4: u32 = 60;
#[allow(dead_code)]
pub const NVIC_IRQ_DEMF_SYM5: u32 = 61;
#[allow(dead_code)]
pub const NVIC_IRQ_DEMF_AUX: u32 = 64;
#[allow(dead_code)]
pub const NVIC_IRQ_ROBE_SIG_BIT3: u32 = 107;
#[allow(dead_code)]
pub const NVIC_IRQ_ROBE_SIG_BIT4: u32 = 108;
#[allow(dead_code)]
pub const NVIC_IRQ_ROBE_AUX: u32 = 109;
#[allow(dead_code)]
pub const NVIC_IRQ_ROBE_PPDU_END: u32 = 110;
#[allow(dead_code)]
pub const NVIC_IRQ_RXTD_OFDM_SYM: u32 = 161;
#[allow(dead_code)]
pub const NVIC_IRQ_DEMF_FFT_SYM: u32 = 170;
#[allow(dead_code)]
pub const NVIC_IRQ_DEMF_SIG: u32 = 173;
#[allow(dead_code)]
pub const NVIC_IRQ_ROBE_SIG0: u32 = 178;
#[allow(dead_code)]
pub const NVIC_IRQ_ROBE_SIG1: u32 = 182;

/// `PCSS_DUALTIMER` base (`0x0008_1800`, ARM SP804-style DualTimer).
pub const PCSS_DUALTIMER_BASE: u32 = 0x0008_1800;
#[cfg(feature = "ota_tx_1chain")]
const PCSS_TIMER_CLK_EN: u32 = PCSS_BASE + 0x88;
/// DualTimer0 Load (`+0x00`), Control (`+0x08`), IntClr (`+0x0C`).
#[allow(dead_code)]
pub const DUALTIMER0_LOAD: u32 = PCSS_DUALTIMER_BASE;
#[allow(dead_code)]
pub const DUALTIMER0_CTRL: u32 = PCSS_DUALTIMER_BASE + 0x0008;
pub const DUALTIMER0_INTCLR: u32 = PCSS_DUALTIMER_BASE + 0x000C;
/// DualTimer1 Load (`+0x20`), Control (`+0x28`), IntClr (`+0x2C`).
#[allow(dead_code)]
pub const DUALTIMER1_LOAD: u32 = PCSS_DUALTIMER_BASE + 0x0020;
#[allow(dead_code)]
pub const DUALTIMER1_CTRL: u32 = PCSS_DUALTIMER_BASE + 0x0028;
pub const DUALTIMER1_INTCLR: u32 = PCSS_DUALTIMER_BASE + 0x002C;

/// `PCSS_IRQ_SCRATCH` base (`0x0008_3000`).
pub const PCSS_IRQ_SCRATCH_BASE: u32 = 0x0008_3000;
/// Active IRQ debug scratch (`0x0008_3004`; `0xFFFF` when idle).
pub const PCSS_ACTIVE_IRQ_DBG: u32 = PCSS_IRQ_SCRATCH_BASE + 0x0004;
/// Boot synchronization status gate (`0x0008_3038`, non-zero on real silicon).
pub const PCSS_BOOT_SYNC_GATE: u32 = PCSS_IRQ_SCRATCH_BASE + 0x0038;

/// `WCSS_PHY_NOC` error logger registers (`0x0008_5000`).
pub const WCSS_PHY_NOC_BASE: u32 = 0x0008_5000;
pub const NOC_ERR_BANK0_REG0: u32 = WCSS_PHY_NOC_BASE + 0x018C;
pub const NOC_ERR_BANK0_REG1: u32 = WCSS_PHY_NOC_BASE + 0x0194;
pub const NOC_ERR_BANK0_REG2: u32 = WCSS_PHY_NOC_BASE + 0x0198;
pub const NOC_ERR_BANK1_REG0: u32 = WCSS_PHY_NOC_BASE + 0x058C;
pub const NOC_ERR_BANK1_REG1: u32 = WCSS_PHY_NOC_BASE + 0x0594;
pub const NOC_ERR_BANK1_REG2: u32 = WCSS_PHY_NOC_BASE + 0x0598;

/// `TXTD` (Transmit Time-Domain) baseband block (`0x0008_8000`).
pub const TXTD_BASE: u32 = 0x0008_8000;
/// `TXTD + 0x028`: TXTD IRQ status / acknowledge (`0x1` / `0x400`).
pub const TXTD_IRQ_ACK: u32 = TXTD_BASE + 0x0028;
/// `TXTD + 0x038`: TXTD IRQ 40 status readback (`m3_fw.elf 0x25868`).
#[allow(dead_code)]
pub const TXTD_IRQ40_STAT: u32 = TXTD_BASE + 0x0038;
/// `TXTD + 0x040`: TXTD IRQ 40 detail word readback (`m3_fw.elf 0x25890`).
#[allow(dead_code)]
pub const TXTD_IRQ40_DETAIL: u32 = TXTD_BASE + 0x0040;
/// `TXTD + 0x540`: TXTD status dump base.
#[allow(dead_code)]
pub const TXTD_STATUS_BASE: u32 = TXTD_BASE + 0x0540;
/// `TXTD + 0x828` / `+0x830`: TXTD underrun status & W1C clear (`m3_fw.elf 0x25868`).
#[allow(dead_code)]
pub const TXTD_UNDERRUN_STAT: u32 = TXTD_BASE + 0x0828;
#[allow(dead_code)]
pub const TXTD_UNDERRUN_CLR: u32 = TXTD_BASE + 0x0830;

/// `TXFD_MAC` / PDG interface block (`0x000E_8000`).
pub const TXFD_MAC_BASE: u32 = 0x000E_8000;
/// `TXFD_MAC + 0x090`: Ring 0 command control (`bit 2` = op 1, `bit 3` = op 2).
pub const TXFD_MAC_CMD_CTRL: u32 = TXFD_MAC_BASE + 0x0090;
/// `TXFD_MAC + 0x1128` (`0x000E_9128`): TX_DONE completion strobe (`= 1`, `m3_fw.elf 0x37BF0`).
#[allow(dead_code)]
pub const TXFD_MAC_TX_DONE_ACK: u32 = TXFD_MAC_BASE + 0x1128;

/// `TXFD` (Transmit Frequency-Domain: HE-SIG-B / OFDMA / TXBF / MAC-to-PHY TLV FIFO) block (`0x0011_8000`).
pub const TXFD_BASE: u32 = 0x0011_8000;
/// `TXFD + 0x018`: TXFD IRQ status register (`bit 8` cleared on `MACTX_PHY_OFF`, `0x22A72`).
pub const TXFD_IRQ_STATUS: u32 = TXFD_BASE + 0x0018;
/// `TXFD + 0x020`: TXFD IRQ mask register (`0x39C2_D2AE`).
pub const TXFD_IRQ_MASK: u32 = TXFD_BASE + 0x0020;
/// `TXFD + 0x030`: TXFD MAC-to-PHY TLV FIFO IRQ mask (`0xFFFF_0000` unmasks NVIC IRQ 152, `0x2301E`).
pub const TXFD_MAC_TLV_IRQ_MASK: u32 = TXFD_BASE + 0x0030;
/// `TXFD + 0x040` / `+0x1098`: TXFD status words sampled in `TXTD` IRQ 40 (`m3_fw.elf 0x25868`).
#[allow(dead_code)]
pub const TXFD_STATUS_40: u32 = TXFD_BASE + 0x0040;
#[allow(dead_code)]
pub const TXFD_STATUS_1098: u32 = TXFD_BASE + 0x1098;
/// `TXFD + 0xDD0..+0xEAC`: Stock `BB_INIT_0` (`0x4b4f4228`) `TXFD`/AMPI MAC-IF control registers
/// (strictly zero TX PA / zero TXTD; `0x0011_8E08` lo16 = `0x0190`, `0x0011_8E14` = `0x0100_0001`).
#[allow(dead_code)]
pub const TXFD_MAC_IF_DD0: u32 = TXFD_BASE + 0x0DD0;
#[allow(dead_code)]
pub const TXFD_MAC_IF_DDC: u32 = TXFD_BASE + 0x0DDC;
#[allow(dead_code)]
pub const TXFD_MAC_IF_DF8: u32 = TXFD_BASE + 0x0DF8;
#[allow(dead_code)]
pub const TXFD_MAC_IF_E14: u32 = TXFD_BASE + 0x0E14;
#[allow(dead_code)]
pub const TXFD_MAC_IF_E30: u32 = TXFD_BASE + 0x0E30;
#[allow(dead_code)]
pub const TXFD_MAC_IF_E40: u32 = TXFD_BASE + 0x0E40;
#[allow(dead_code)]
pub const TXFD_MAC_IF_E44: u32 = TXFD_BASE + 0x0E44;
#[allow(dead_code)]
pub const TXFD_MAC_IF_EAC: u32 = TXFD_BASE + 0x0EAC;
/// `TXFD + 0xDEC`: TXFD runtime control 0 (`bit[16]=1` `0x4b3f08b8`, `[7:0]=1` on `MACTX_PHY_ON`, `0x22852`).
pub const TXFD_RUNTIME_CTRL_EC: u32 = TXFD_BASE + 0x0DEC;
/// `TXFD + 0xDF0`: HE-SIG-B / OFDMA symbol configuration register.
#[allow(dead_code)]
pub const TXFD_HE_SIGB_CFG: u32 = TXFD_BASE + 0x0DF0;
/// `TXFD + 0xE08`: TXFD runtime timer 0 (`[31:16] = 0x1F40` on `MACTX_PHY_ON`, `0x2284A`).
pub const TXFD_RUNTIME_CTRL_08: u32 = TXFD_BASE + 0x0E08;
/// `TXFD + 0xE0C`: TXFD runtime timer 1 (`[15:0] = 0x0096` on `MACTX_PHY_ON`, `0x22840`).
pub const TXFD_RUNTIME_CTRL_0C: u32 = TXFD_BASE + 0x0E0C;
/// `TXFD + 0xEA8`: TXFD runtime enable (`bit 0 = 1` on `MACTX_PHY_ON`, `0x22824`).
pub const TXFD_RUNTIME_CTRL_A8: u32 = TXFD_BASE + 0x0EA8;
/// `TXFD + 0x10B8`: PHY->MAC `PHY_STATE_ACK` response register (`0x3C31E`/`0x3C4DE`):
/// - `0x0003_003A`: `PHYRX_PHY_ON_ACK` (`MACTX_PHY_ON` `0x2C` -> latches `WMAC + 0x0FD1C bit[3] = 1`)
/// - `0x0003_0038`: `PHYRX_PHY_OFF_ACK` (`MACTX_PHY_OFF` `0x2B` -> latches `WMAC + 0x0FD1C bit[1] = 1`)
/// - `0x0003_003C`: `PHYRX_PHY_RST_ACK` (`MACTX_PHY_RESET` `0x2D`)
/// - `0x0003_043A`: `PHYRX_PHY_OFF_REQ_ACK` (`MACTX_PHY_OFF_REQUEST` `0x19B`)
pub const TXFD_PHY_STATE_ACK: u32 = TXFD_BASE + 0x10B8;
/// `TXFD + 0x12C0`: MAC->PHY incoming TLV FIFO data port (`0xDEAD_C0DE` when empty, `0x21DEE`).
pub const TXFD_MAC_TLV_FIFO: u32 = TXFD_BASE + 0x12C0;

/// Empty-FIFO sentinel returned by `TXFD_MAC_TLV_FIFO` (`0x0011_92C0`, `m3_fw.elf 0x21DE6`).
pub const TXFD_TLV_EMPTY_SENTINEL: u32 = 0xDEAD_C0DE;
/// NVIC IRQ number wired to `TXFD_MAC_TLV_FIFO` (`120 + 32 = 152`, `m3_fw.elf 0x22FD2`).
pub const NVIC_IRQ_TXFD_MAC_TLV: u32 = 152;
/// Incoming MAC-to-PHY TLV tags (`(hdr >> 1) & 0x1FF`, `m3_fw.elf 0x21E5E` / `0x3C248`).
pub const TXFD_TLV_TAG_PHY_OFF: u32 = 0x02B;
pub const TXFD_TLV_TAG_PHY_ON: u32 = 0x02C;
pub const TXFD_TLV_TAG_PHY_RST: u32 = 0x02D;
pub const TXFD_TLV_TAG_PHY_OFF_REQ: u32 = 0x19B;

/// `TXFD_PHY_STATE_ACK` (`0x0011_90B8`) response words (`bits[17:16] = 0b11` trigger).
pub const PHY_STATE_ACK_PHY_OFF: u32 = 0x0003_0038;
pub const PHY_STATE_ACK_PHY_ON: u32 = 0x0003_003A;
pub const PHY_STATE_ACK_PHY_RST: u32 = 0x0003_003C;
pub const PHY_STATE_ACK_PHY_OFF_REQ: u32 = 0x0003_043A;

/// `ROBE` (Receive-Only Baseband Engine / CFR) block (`0x0012_0000`).
pub const ROBE_BASE: u32 = 0x0012_0000;
/// `ROBE + 0x000`: ROBE hardware start/reset strobe (`2 -> 0` before every CCK PPDU `RSSI_LEGACY`, `m3_fw.elf 0x1F434..0x1F43C`).
#[allow(dead_code)]
pub const ROBE_CMD_STROBE: u32 = ROBE_BASE;
/// `ROBE + 0x020`: ROBE IRQ status W1C clear (`0xFFFF_FFFF` in `mu_rx::phyOn`, `m3_fw.elf 0x20064`).
pub const ROBE_IRQ_STATUS_CLR: u32 = ROBE_BASE + 0x0020;
/// `ROBE + 0x028`: ROBE / MU-RX IRQ mask / clear (`~0x2D` on PHYON, `0x1FF48`).
pub const ROBE_IRQ_MASK: u32 = ROBE_BASE + 0x0028;
/// `ROBE + 0x038`: ROBE / MU-RX enable mask (`~0x01` on PHYON, `0x1FF50`).
pub const ROBE_MU_RX_EN_MASK: u32 = ROBE_BASE + 0x0038;
/// `ROBE + 0x040`: ROBE hardware error code (`1..10`, verified stock `m3_fw.elf 0x2020c`).
#[cfg(feature = "cck_rx")]
const ROBE_ERR_CODE: u32 = ROBE_BASE + 0x0040;
/// `ROBE + 0x058`: ROBE / MU-RX AMPI config (`0x0000_0400` in `mu_rx::phyOn`, `m3_fw.elf 0x2001C`).
pub const ROBE_MU_CFG_58: u32 = ROBE_BASE + 0x0058;
/// `ROBE + 0x0B8`: ROBE global active configuration 0 (`0x0003_0101` reset assert in `robe_sw::phyOn` `0x2DACE`,
/// then `bits[15:8]` cleared to `0x0003_0001` in `mu_rx::phyOn` `0x2007A` to release ROBE from soft-reset!).
pub const ROBE_CFG_0: u32 = ROBE_BASE + 0x00B8;
/// `ROBE + 0x0BC`: ROBE global active configuration 1 (`0x0000_0000` on PHYON, `0x2DAD6`).
pub const ROBE_CFG_1: u32 = ROBE_BASE + 0x00BC;
/// CRC monitor. The upper half counts MPDUs passing FCS, bit 0 indicates an active MPDU.
#[allow(dead_code)]
pub const ROBE_PPDU_CNT_STAT: u32 = ROBE_BASE + 0x00C0;
/// The upper half counts all completed MPDU checks, including FCS failures.
#[cfg(feature = "cck_rx")]
const ROBE_MPDU_CHK_STAT: u32 = ROBE_BASE + 0x00C4;
/// `ROBE + 0x0F8`: PHY -> MAC AMPI RX TLV FIFO port (`m3_fw.elf 0x1DEC0`, `0x2DE2C`).
#[allow(dead_code)]
pub const ROBE_AMPI_TLV_FIFO: u32 = ROBE_BASE + 0x00F8;
/// `ROBE + 0x118`: PHY -> MAC AMPI CCK 32-bit payload data FIFO port (`0x1E462`: `0x1200F8 + 0x20`).
#[allow(dead_code)]
pub const ROBE_AMPI_CCK_DATA_FIFO: u32 = ROBE_BASE + 0x0118;
/// `ROBE + 0x138`: ROBE AMPI outbound enable (`1` in stock `BB_INIT_0` `0x3f6d88`).
#[allow(dead_code)]
pub const ROBE_AMPI_ENABLE_138: u32 = ROBE_BASE + 0x0138;
/// `ROBE + 0x140`: CCK payload word strobe register (`[7:0]=1, [15:8]=0`, `m3_fw.elf 0x1F002`).
#[allow(dead_code)]
pub const ROBE_CCK_DATA_STROBE: u32 = ROBE_BASE + 0x0140;
/// `ROBE + 0x180`: PSDU byte length for the legacy CRC checker.
#[allow(dead_code)]
pub const ROBE_CCK_PSDU_LEN: u32 = ROBE_BASE + 0x0180;
/// `ROBE + 0x184`: PSDU length latch shared by CCK and OFDM.
#[allow(dead_code)]
pub const ROBE_CCK_PSDU_LEN_CTRL: u32 = ROBE_BASE + 0x0184;
/// `ROBE + 0x2018`: ROBE2 IRQ status.
pub const ROBE2_IRQ_STATUS: u32 = ROBE_BASE + 0x2018;
/// `ROBE + 0x2020`: ROBE2 IRQ clear / enable mask (`~0x79` -> `~0x78` on PHYON, `0x2DAE4`/`0x2EB52`).
pub const ROBE2_IRQ_CLEAR: u32 = ROBE_BASE + 0x2020;
/// `ROBE + 0x2040`: ROBE2 RX FIFO / DMA configuration (`0x5008_000F` on PHYON, `0x2DAF0`).
pub const ROBE2_RX_FIFO_CFG: u32 = ROBE_BASE + 0x2040;
/// `ROBE + 0x2100`: ROBE2 bandwidth mode (`[7:0] = 0` for 20 MHz, `m3_fw.elf 0x27710`).
#[allow(dead_code)]
pub const ROBE2_BW_CFG: u32 = ROBE_BASE + 0x2100;
/// `ROBE + 0x2104`: ROBE2 global enable (`1` in stock `BB_INIT_0` `0x3f6d10`).
#[allow(dead_code)]
pub const ROBE2_ENABLE_2104: u32 = ROBE_BASE + 0x2104;
/// `ROBE + 0x211C`: ROBE2 status control (`bits[23:16]` cleared on PHYON, `0x2DB64`).
pub const ROBE2_STATUS_CTRL: u32 = ROBE_BASE + 0x211C;
/// `ROBE + 0x2198`: ROBE2 RX enable mask (`bits[31:16] = 0xFFFF` on PHYON, `0x2DB14`).
pub const ROBE2_RX_EN_MASK: u32 = ROBE_BASE + 0x2198;
/// `ROBE + 0x2298`: ROBE2 RX path enable bits (`|= 0x7F`, `m3_fw.elf 0x469B0`).
#[allow(dead_code)]
pub const ROBE2_CFG_2298: u32 = ROBE_BASE + 0x2298;
/// `ROBE + 0x4030`: ROBE RX descriptor / status reset 0 (`0` on PHYON, `0x2DB4E`).
pub const ROBE_DESC_RST0: u32 = ROBE_BASE + 0x4030;
/// `ROBE + 0x4034`: ROBE RX descriptor / status reset 1 (`0` on PHYON, `0x2DB52`).
pub const ROBE_DESC_RST1: u32 = ROBE_BASE + 0x4034;

/// `RXTD` (Receive Time-Domain / AGC / CCA / DFS) block (`0x0012_8000`).
pub const RXTD_BASE: u32 = 0x0012_8000;
/// `RXTD + 0x018`: RXTD IRQ status (W1C clear; `bit[8]` cleared on IRQ 32, `m3_fw.elf 0x31614`).
pub const RXTD_IRQ_STATUS: u32 = RXTD_BASE + 0x0018;
/// `RXTD + 0x020`: RXTD IRQ mask (`0xFFFF_8404`).
pub const RXTD_IRQ_MASK: u32 = RXTD_BASE + 0x0020;
/// `RXTD + 0x038`: RXTD FFT-to-DEMFRONT commit/trigger register (`= 0` in `rxtd_sw::phyOn 0x1e17c`,
/// `IRQ 27 DMAC1 ch 1 0x1ddd0`, and `0x4ac76`).
#[allow(dead_code)]
pub const RXTD_FFT_COMMIT_38: u32 = RXTD_BASE + 0x0038;
/// `RXTD + 0x040`: RXTD global control register.
pub const RXTD_GLOBAL_CTRL: u32 = RXTD_BASE + 0x0040;
/// `RXTD + 0x048`: RXTD AGC/CCA FSM soft-reset / OFDM RX-start strobe (`1 -> 0` in `rxtd_sw::startRx 0x4a5b2..0x4a5c2`).
pub const RXTD_SW_RST_CTRL: u32 = RXTD_BASE + 0x0048;
/// `RXTD + 0x178`: RXTD RX-disable / ungate control (`0x00FF_0000` active RX, `0x00FF_0101` disabled;
/// `m3_fw.elf 0x22958..0x22960` & `0x229BE..0x229C2`).
pub const RXTD_RX_DISABLE_CTRL: u32 = RXTD_BASE + 0x0178;
/// `RXTD + 0x0D8..0x0E4`: RXTD AGC/detector control registers restored by stock `rxtd_sw::startRx`
/// (`m3_fw.elf 0x4a428..0x4a440`) on every RX/TX completion.
#[allow(dead_code)]
pub const RXTD_AGC_CTRL_D8: u32 = RXTD_BASE + 0x00D8;
/// `RXTD + 0x3A0`: 802.11b CCK PLCP header capture (`psdu_len = bits[20:4]`, `rate = bits[23:22]`,
/// `short_preamble = bit[24]`, `m3_fw.elf 0x1EEFC`: `0x0012_80D8 + 0x2C8`).
#[allow(dead_code)]
pub const RXTD_CCK_PLCP_HDR: u32 = RXTD_BASE + 0x03A0;
/// `RXTD + 0x3C0`: `rxtd_sw::phyOn` (`0x1e284..0x1e290`) OFDM FFT control (`bits[23:16] = 3`).
#[allow(dead_code)]
pub const RXTD_OFDM_CTRL_3C0: u32 = RXTD_BASE + 0x03C0;
/// `RXTD + 0x3D0` / `+0x3D8` / `+0x3DC..+0x3E8` / `+0x40C` / `+0x420` / `+0x424`:
/// `IRQ 27` (`m3_fw.elf 0x48f08..0x49234`) live OFDM FFT start timestamp (`r10 + 0x1c80`),
/// stage schedule (`0x0000_F211` 20M / `0x000F_2111` 160M), coarse CFO, residual SFO, and
/// FFT-to-DEMFRONT arm window (`0x0001_0000 | (r10 + 0x2280)`, `r10 + 0x2490`).
#[allow(dead_code)]
pub const RXTD_OFDM_START_3D0: u32 = RXTD_BASE + 0x03D0;
#[allow(dead_code)]
pub const RXTD_OFDM_3D4: u32 = RXTD_BASE + 0x03D4;
#[allow(dead_code)]
pub const RXTD_OFDM_SCHED_3D8: u32 = RXTD_BASE + 0x03D8;
#[allow(dead_code)]
pub const RXTD_OFDM_CFO_3DC: u32 = RXTD_BASE + 0x03DC;
#[allow(dead_code)]
pub const RXTD_OFDM_CFO_3E0: u32 = RXTD_BASE + 0x03E0;
#[allow(dead_code)]
pub const RXTD_OFDM_CFO_3E4: u32 = RXTD_BASE + 0x03E4;
#[allow(dead_code)]
pub const RXTD_OFDM_CFO_3E8: u32 = RXTD_BASE + 0x03E8;
#[allow(dead_code)]
pub const RXTD_OFDM_3EC: u32 = RXTD_BASE + 0x03EC;
#[allow(dead_code)]
pub const RXTD_OFDM_3F0: u32 = RXTD_BASE + 0x03F0;
#[allow(dead_code)]
pub const RXTD_OFDM_3F4: u32 = RXTD_BASE + 0x03F4;
#[allow(dead_code)]
pub const RXTD_OFDM_3F8: u32 = RXTD_BASE + 0x03F8;
#[allow(dead_code)]
pub const RXTD_OFDM_3FC: u32 = RXTD_BASE + 0x03FC;
#[allow(dead_code)]
pub const RXTD_OFDM_400: u32 = RXTD_BASE + 0x0400;
#[allow(dead_code)]
pub const RXTD_OFDM_404: u32 = RXTD_BASE + 0x0404;
#[allow(dead_code)]
pub const RXTD_OFDM_SFO_40C: u32 = RXTD_BASE + 0x040C;
#[allow(dead_code)]
pub const RXTD_OFDM_410: u32 = RXTD_BASE + 0x0410;
#[allow(dead_code)]
pub const RXTD_OFDM_FSM_RST_414: u32 = RXTD_BASE + 0x0414;
#[allow(dead_code)]
pub const RXTD_OFDM_41C: u32 = RXTD_BASE + 0x041C;
#[allow(dead_code)]
pub const RXTD_OFDM_CTRL_420: u32 = RXTD_BASE + 0x0420;
#[allow(dead_code)]
pub const RXTD_OFDM_WIN_424: u32 = RXTD_BASE + 0x0424;
/// `RXTD + 0x450` / `+0x458`: Live hardware OFDM coarse CFO (`bits[31:16]` signed) and detected
/// preamble sample timestamp (`r10`) read by `IRQ 27` (`m3_fw.elf 0x48fc8..0x4910e`).
#[allow(dead_code)]
pub const RXTD_OFDM_DET_CFO_450: u32 = RXTD_BASE + 0x0450;
#[allow(dead_code)]
pub const RXTD_OFDM_DET_TS_458: u32 = RXTD_BASE + 0x0458;
/// `RXTD + 0x4058` (`0x0012_C058`, stride `0x1000`): Per-chain RXTD gain/RSSI copied into
/// `DEMFRONT + 0x0268` (stride `8`) on `IRQ 27` (`m3_fw.elf 0x4b368..0x4b406`).
#[allow(dead_code)]
pub const RXTD_CH0_GAIN_META_C058: u32 = 0x0012_C058;
#[allow(dead_code)]
pub const DEMFRONT_CH0_GAIN_META_268: u32 = DEMFRONT_BASE + 0x0268;
/// `DEMFRONT + 0x0F0`: 14-word (`0x00F0..0x0124`, 7 QWords) symbol result / clear bank (`0x2eb54`, `0x354a2`).
#[allow(dead_code)]
pub const DEMFRONT_CLEAR_BASE: u32 = DEMFRONT_BASE + 0x00F0;
/// `DEMFRONT + 0x128`: 20-word (`0x0128..0x0174`, 10 QWords) upper symbol result bank (`m3_fw.elf 0x352b6`/`0x354dc`).
#[allow(dead_code)]
pub const DEMFRONT_SYM_HI_128: u32 = DEMFRONT_BASE + 0x0128;
/// `RXTD + 0x408`: RXTD CCA/AGC window config (`0x0F00` 2.4 GHz / `0x1E00` 5 GHz, `m3_fw.elf 0x4b620/0x4b62e/0x4b64e`).
pub const RXTD_CCA_WINDOW_CFG: u32 = RXTD_BASE + 0x0408;
/// `RXTD + 0x418`: RXTD CCK timing word (`[15:0] = 0x0280` on CCK start, `m3_fw.elf 0x1F23E`).
#[allow(dead_code)]
pub const RXTD_CCK_TIMING_418: u32 = RXTD_BASE + 0x0418;
/// `RXTD + 0x428` / `0x430` / `0x4A8`: RXTD AGC/CCA state clear registers (`0` on `MACTX_PHY_ON`, `m3_fw.elf 0x4a388/4a4a8/4a4ae`).
pub const RXTD_AGC_STATE_CLR0: u32 = RXTD_BASE + 0x0428;
pub const RXTD_AGC_STATE_CLR1: u32 = RXTD_BASE + 0x0430;
/// `RXTD + 0x470`: Live CCA status (`0x8080_8000` indicates a wedged CCA-busy RXTD FSM).
#[allow(dead_code)]
pub const RXTD_LIVE_CCA_STAT: u32 = RXTD_BASE + 0x0470;
/// `RXTD + 0x478` / `0x47C`: RXTD IRQ 32 capture registers (`m3_fw.elf 0x315fa..0x3160c`).
#[allow(dead_code)]
pub const RXTD_IRQ32_STAT0: u32 = RXTD_BASE + 0x0478;
#[allow(dead_code)]
pub const RXTD_IRQ32_STAT1: u32 = RXTD_BASE + 0x047C;

/// NVIC IRQ 25: `RXTD` abort/event/end (`RXTD_IRQ_STATUS bit[1] = 0x0002`, `0x0012_84A0`).
#[allow(dead_code)]
pub const NVIC_IRQ_RXTD_ABORT: u32 = 25;
/// NVIC IRQ 32: `RXTD` 802.11b CCK PLCP/data word ready (`RXTD_IRQ_STATUS bit[8] = 0x0100`).
#[allow(dead_code)]
pub const NVIC_IRQ_RXTD_CCK: u32 = 32;
/// NVIC IRQ 35: `RXTD` packet/CCK preamble start (`RXTD_IRQ_STATUS bit[11] = 0x0800`).
#[allow(dead_code)]
pub const NVIC_IRQ_RXTD_PKT_START: u32 = 35;
/// `RXTD + 0x498`: RXTD calibration / AGC snapshot register 0 (`0x0101_140C` 2G / `0x0101_1410` 5G, `m3_fw.elf 0x4a464`).
pub const RXTD_AGC_SNAP0: u32 = RXTD_BASE + 0x0498;
/// `RXTD + 0x49C`: RXTD calibration / AGC snapshot register 1.
pub const RXTD_AGC_SNAP1: u32 = RXTD_BASE + 0x049C;
/// `RXTD + 0x4A0`: RXTD event/AGC/CCA IRQ status (W1C clear `0xFFFF_FFFF` on IRQ 25, `m3_fw.elf 0x1f58e..0x1f5b6`).
pub const RXTD_IRQ_EV_STAT: u32 = RXTD_BASE + 0x04A0;
pub const RXTD_AGC_STATE_CLR2: u32 = RXTD_BASE + 0x04A8;
/// `RXTD + 0x4B0`: RXTD IRQ 25 bit[3] abort/error detail register (`m3_fw.elf 0x1f684`).
pub const RXTD_IRQ_EV_ABORT: u32 = RXTD_BASE + 0x04B0;

/// `DEMFRONT` (Demodulator Frontend / MIMO / CBF) block (`0x0013_0000`).
pub const DEMFRONT_BASE: u32 = 0x0013_0000;
/// `DEMFRONT + 0x018`: DEMFRONT IRQ status (W1C clear).
pub const DEMFRONT_IRQ_STATUS: u32 = DEMFRONT_BASE + 0x0018;
/// `DEMFRONT + 0x020`: DEMFRONT IRQ mask register (active-high mask bits, `m3_fw.elf 0x3052a`).
pub const DEMFRONT_IRQ_CLEAR: u32 = DEMFRONT_BASE + 0x0020;

/// `PHYRF` (RF Interface / Synth / Gain) block (`0x001A_0000`).
pub const PHYRF_BASE: u32 = 0x001A_0000;
/// `PHYRF + 0x018`: PHYRF IRQ status / TPC DMA target port (`m3_fw.elf 0x2B080`).
#[allow(dead_code)]
pub const PHYRF_IRQ_STATUS: u32 = PHYRF_BASE + 0x0018;
/// `PHYRF + 0x020`: PHYRF IRQ mask (`0xFFFE_DFDE` unmasks TX/TPC interrupts, `m3_fw.elf 0x2B080`).
#[allow(dead_code)]
pub const PHYRF_IRQ_MASK: u32 = PHYRF_BASE + 0x0020;
/// `PHYRF + 0x090`: `PHYRF_SW_PHY_ON_STAT` (`bit 2` set on `0x19B`, `bit 3` on `0x2D`, `bit 10` = live `PHY_ON`).
pub const PHYRF_SW_PHY_ON_STAT: u32 = PHYRF_BASE + 0x0090;
/// `PHYRF + 0x0C4`: `rxtd_sw::startRx` RX control (`bits[11:8] = 0`, `m3_fw.elf 0x4A356`).
#[allow(dead_code)]
pub const PHYRF_RX_CTRL_C4: u32 = PHYRF_BASE + 0x00C4;
/// `PHYRF + 0x1B4C` (`0x001A_1B4C`): `PHYRF_PA_ABORT_CTRL` (`bit[14]` = PA mute hold).
#[allow(dead_code)]
pub const PHYRF_PA_ABORT_CTRL: u32 = PHYRF_BASE + 0x1B4C;
/// `PHYRF + 0x1B60` (`0x001A_1B60`): `PHYRF_TX_MUTE_STAT` (`= 0` cleared on TX arm, `m3_fw.elf 0x2B080`).
#[allow(dead_code)]
pub const PHYRF_TX_MUTE_STAT: u32 = PHYRF_BASE + 0x1B60;
/// `PHYRF + 0x5BD0`: PHYRF error-recovery control register.
pub const PHYRF_ERR_CTRL: u32 = PHYRF_BASE + 0x5BD0;
/// `PHYRF + 0x5C10`: PHYRF live 16-bit baseband sample timestamp (`rxtd_sw::reset_on_abort 0x496E0`).
#[allow(dead_code)]
pub const PHYRF_TS_5C10: u32 = PHYRF_BASE + 0x5C10;
/// PHYRF first TX sample timestamp, in two 16-bit halves.
#[cfg(feature = "ota_tx_1chain")]
const PHYRF_TX_TIMESTAMPS: u32 = PHYRF_BASE + 0x5c18;

/// `PHYRF_PA_ABORT_CTRL` (`0x001A_1B4C`) PA mute bit (`bit[14]` = `0x0000_4000`).
#[allow(dead_code)]
pub const PHYRF_PA_MUTE_BIT: u32 = 1 << 14;

/// Opt-in Stage C (`ota_tx_1chain`) NVIC IRQ numbers (`docs/ipq8074-m3-tx-and-5g-cca-re.md` Sec 4.2).
#[allow(dead_code)]
pub const NVIC_IRQ_TXTD_0: u32 = 40;
#[allow(dead_code)]
pub const NVIC_IRQ_TXTD_DONE: u32 = 50;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TXTD_START: u32 = 45;
// TXFD event bit n is routed to external IRQ 120 + n.
const NVIC_IRQ_TXFD_ERROR: u32 = 120;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TXFD_PKT_START: u32 = 124;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TXFD_MAC_ABORT: u32 = 128;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TXFD_USER_ACK: u32 = 130;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TXFD_PHY_ABORT_ACK: u32 = 135;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TXFD_PKT_DONE: u32 = 133;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TXFD_TLV4: u32 = 146;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TXFD_TLV9: u32 = 151;
#[allow(dead_code)]
pub const NVIC_IRQ_DUALTIMER0: u32 = 214;

/// Timer 0 follows the 640 MHz M3 clock selected by the IPQ8074 loader.
/// Watchdog bounds cover one full 802.11b/g/a PPDU plus RF ramp while
/// guaranteeing the PA can never remain keyed on indefinitely.
#[cfg(feature = "ota_tx_1chain")]
const TX_WDOG_TICKS_PER_US: u32 = 640;
/// Minimum TX PA-mute watchdog floor (`6 ms` @ 640 MHz PHYB, `4 ms` @ 960 MHz PHYA0 — cleanly
/// covers full `1,500..2,304 B` `6 Mbps` OFDM frames `2.1..3.1 ms` from `PHY_DESC` start).
#[cfg(feature = "ota_tx_1chain")]
const TX_WDOG_MIN_US: u32 = 6_000;
/// Maximum TX PA-mute watchdog ceiling for OFDM/HT PPDUs (`9 ms` @ 640 MHz, `6 ms` @ 960 MHz —
/// safely covers full `5.484 ms` IEEE 802.11n/ac A-MPDUs on `PHYA0` while preserving PA safety).
#[cfg(feature = "ota_tx_1chain")]
const TX_WDOG_MAX_US: u32 = 9_000;
/// Maximum TX PA-mute watchdog ceiling for 802.11b CCK PPDUs (20 ms: a 1500 B
/// 1 Mbps CCK TCP frame spans 12.5 ms on air, and 2 Mbps spans 6.34 ms).
#[cfg(feature = "ota_tx_1chain")]
const TX_WDOG_CCK_MAX_US: u32 = 20_000;
#[cfg(feature = "ota_tx_1chain")]
const TX_WDOG_MARGIN_US: u32 = 2_000;
#[cfg(feature = "ota_tx_1chain")]
const TX_WDOG_CCK_MARGIN_US: u32 = 2_000;
/// Consecutive TX watchdog timeouts without a clean `PHYRF_PKT_END` before
/// locking PA mute permanently until Q6 explicitly re-arms TX.
#[cfg(feature = "ota_tx_1chain")]
const TX_WDOG_LOCKOUT_STREAK: u32 = 3;
/// SP804 DualTimer0 control word: TimerEn (`bit 7`) | IntEnable (`bit 5`) | 32-bit (`bit 1`) | OneShot (`bit 0`).
#[cfg(feature = "ota_tx_1chain")]
const DUALTIMER0_CTRL_ONESHOT_EN: u32 = 0x0000_00A3;
// The PHY-to-MAC mailbox uses 16-bit TLVs. Bits 16 and 17 mark the first and last words.
#[cfg(feature = "ota_tx_1chain")]
const PHYTX_ABORT_ACK: u32 = 0x0003_0026;
#[cfg(feature = "ota_tx_1chain")]
const PHYTX_ABORT_REQUEST: u32 = 0x0001_0068;
#[cfg(feature = "ota_tx_1chain")]
const PHYTX_RF_ONLY_ABORT: u32 = 0x0002_000c;
/// Hard-clamped maximum Stage C 1-chain TX power (`20` half-dBm = `10.0 dBm`).
#[cfg(feature = "ota_tx_1chain")]
const MAX_SAFE_1CHAIN_TX_PWR_HALF_DBM: u32 = 20;
/// Hard-clamped maximum 2-chain (`0x03` / `0x30`) TX power (`28` half-dBm = `14.0 dBm`).
#[cfg(feature = "ota_tx_1chain")]
const MAX_SAFE_2CHAIN_TX_PWR_HALF_DBM: u32 = 28;
/// Hard-clamped maximum 4-chain (`0x0F` / `0xF0`) TX power (`35` half-dBm = `17.5 dBm`).
#[cfg(feature = "ota_tx_1chain")]
const MAX_SAFE_4CHAIN_TX_PWR_HALF_DBM: u32 = 35;

/// `IRON2G` (2.4 GHz Radio / Baseband on PHYB) block (`0x001C_0000`).
#[allow(dead_code)]
pub const IRON2G_BASE: u32 = 0x001C_0000;

/// Local PCSS + PHY baseband MMIO window bounds (`0x0008_0000..0x0020_0000`).
pub const LOCAL_PHY_MMIO_START: u32 = 0x0008_0000;
pub const LOCAL_PHY_MMIO_END: u32 = 0x0020_0000;

/// Bounded iteration limit for checking `PCSS_BOOT_SYNC_GATE` (`0x0008_3038`).
/// Keeps boot safe on emulators where unmapped MMIO returns 0 while waiting
/// for clock-ready propagation on real IPQ8074/IPQ6018 silicon.
const BOOT_SYNC_POLL_LIMIT: u32 = 64;

/// Maximum consecutive RXTD/DEMFRONT/ROBE ISR invocations without a single main-loop
/// iteration before the storm-breaker disables that NVIC line so Ring 0 IPC
/// can never be starved on busy 2.4 GHz `PHYB`.
const IRQ_STORM_STREAK_LIMIT: u32 = 256;

#[cfg(feature = "cck_rx")]
/// Bounded consecutive IRQ 32 (`RXTD` 802.11b CCK) storm-breaker limit (`0.4rx9n`: raised to
/// `2048` and reset on every completed CCK PPDU so live 11 Mbps traffic never false-trips).
const CCK_IRQ32_STORM_STREAK_LIMIT: u32 = 2048;
#[cfg(feature = "cck_rx")]
/// Bounded consecutive IRQ 25 / IRQ 35 storm-breaker limit (`0.4rx9n`) so CCK sync lines
/// can never starve Ring 0 IPC.
const CCK_SYNC_IRQ_STORM_LIMIT: u32 = 1024;
#[cfg(feature = "cck_rx")]
const CCK_RX_IDLE_TICKS: u32 = 2;
#[cfg(feature = "cck_rx")]
/// SysTick cooldown before auto-rearming OFDM RX IRQs after a storm trip.
const OFDM_STORM_COOLDOWN_TICKS: u32 = 2;
#[cfg(any(feature = "cck_rx", feature = "ota_tx_1chain"))]
/// Bounded poll limit for `PCSS_DMAC0`/`DMAC1`/`DMAC2`/`DMAC3` busy checks (emulator-safe, never hangs).
const DMAC1_POLL_LIMIT: u32 = 256;
#[cfg(feature = "cck_rx")]
/// Sanity bounds for 802.11b CCK PSDU length in bytes (`m3_fw.elf 0x1EF28` > 13, IEEE 802.11 max 2346).
const CCK_MIN_PSDU_BYTES: u32 = 14;
#[cfg(feature = "cck_rx")]
const CCK_MAX_PSDU_BYTES: u32 = 2346;

/// Exact 24-byte `PCSS_DMAC` channel descriptor (`m3_fw.elf 0x3575c..0x357ee`).
#[cfg(any(feature = "cck_rx", feature = "ota_tx_1chain"))]
#[repr(C, align(8))]
#[derive(Copy, Clone)]
struct PcssDmacDesc {
    ctrl: u32,
    src_lo: u32,
    dst_lo: u32,
    next_desc: u32,
    src_hi: u32,
    dst_hi: u32,
}

#[cfg(any(feature = "cck_rx", feature = "ota_tx_1chain"))]
impl PcssDmacDesc {
    const fn zeroed() -> Self {
        Self {
            ctrl: 0,
            src_lo: 0,
            dst_lo: 0,
            next_desc: 0,
            src_hi: 0,
            dst_hi: 0,
        }
    }
}

/// 8-byte-aligned static PDMEM buffers & state for 100% clean-room 802.11b CCK RX
/// (`RXTD` IRQ 32 -> `PCSS_DMAC1` ch 4/5/6/7 -> `ROBE + 0x00F8`/`+0x0118` -> `AMPI -> WMAC RXPCU`).
#[cfg(feature = "cck_rx")]
#[repr(C, align(8))]
struct CckRxEngine {
    /// `ch 4` single-shot descriptor: `rssi_tlv` (`0x4C`, 37 words = 148 B) -> `ROBE + 0x00F8`.
    desc_ch4: PcssDmacDesc,
    /// `ch 5` 3-link chain: `lsig_b` (`0x54`, 2 w) -> `pkt_end1` (`0x66`, 2 w) -> `common_usr` (`0x4E`, 4 w) -> `ROBE + 0x00F8`.
    desc_ch5: [PcssDmacDesc; 3],
    /// `ch 6` single-shot descriptor: `data_word_buf` (1 word = 4 B) -> `ROBE + 0x0118`.
    desc_ch6: PcssDmacDesc,
    /// `ch 7` 2-link chain: `data_done` (`0x67`, 1 w) -> `pkt_end` (`0x4F`, 34 w = 136 B) -> `ROBE + 0x00F8`.
    desc_ch7: [PcssDmacDesc; 2],
    /// `HAL_PHYRX_RSSI_LEGACY` (`tag=0x4C, len=0x90`, 37 × `u32`).
    rssi_tlv: [u32; 37],
    /// `HAL_PHYRX_L_SIG_B` (`tag=0x54, len=0x04`, 2 × `u32`).
    lsig_b_tlv: [u32; 2],
    /// `HAL_PHYRX_PKT_END_PART1` (`tag=0x66, len=0x04`, 2 × `u32`).
    pkt_end1_tlv: [u32; 2],
    /// `HAL_PHYRX_COMMON_USER_INFO` (`tag=0x4E, len=0x0C`, 4 × `u32`).
    common_usr_tlv: [u32; 4],
    /// Single 32-bit staging word for `PCSS_DMAC1 ch 6` -> `ROBE + 0x0118`.
    data_word_buf: u32,
    /// `HAL_PHYRX_DATA_DONE` (`tag=0x67, len=0x00`, 1 × `u32`).
    data_done_tlv: u32,
    /// `HAL_PHYRX_PKT_END` (`tag=0x4F, len=0x84`, 34 × `u32`).
    pkt_end_tlv: [u32; 34],
    /// Non-zero when Q6 `WMI_VDEV_UP` (`opcode 4`) has authorized 2.4 GHz CCK RX so
    /// subsequent `MACTX_PHY_ON` edges automatically preserve/re-arm `IRQ 32` + `PCSS_DMAC1`.
    vdev_up_enabled: u32,
    /// Active 2.4 GHz channel number (`1..=14`) requested by Q6 `opcode 4`.
    chan_num: u32,
    /// Non-zero when NVIC IRQ 25/32/35 & `PCSS_DMAC1` CCK channels are armed (strictly after `VDEV_UP`).
    armed: u32,
    /// Stock `m3_fw.elf` `[0x8028]` CCK frame-boundary sync state:
    /// `0` = idle/aborted (`IRQ 25`), `1` = preamble armed by `IRQ 35` (ONLY state allowed to
    /// begin `word_idx == 0`!), `8` = in-packet streaming, `0x0A` = post-`PHYRX_PKT_END`.
    cck_sync_armed: u32,
    /// Current 32-bit word index within active CCK PPDU (`0` = idle / awaiting PLCP).
    word_idx: u32,
    /// Total expected 32-bit payload words (`(psdu_len + 3) >> 2`) for active CCK PPDU.
    num_dwords: u32,
    /// Monotonic 16-bit PPDU ID stamped into `RSSI_LEGACY` & `COMMON_USER_INFO`.
    ppdu_id: u32,
    /// Total completed CCK PPDUs pushed through `PHYRX_PKT_END`.
    pkts_done: u32,
    /// Total `IRQ 32` invocations serviced.
    irq32_cnt: u32,
    /// Sticky: Q6 Ring 0 `opcode 4` (CCK arm) has been received at least once.
    op4_seen: u32,
    /// Sticky: Q6 Ring 0 `opcode 5` (CCK disarm) has been received at least once.
    op5_seen: u32,
    /// Last reason CCK RX is not armed (`0` = none, `1` = invalid `chan_num` rejected,
    /// `2` = suspended by `apply_phy_off`, `3` = `IRQ 32` storm-breaker tripped).
    reason: u32,
    /// Consecutive `IRQ 32` invocations without main-loop progress or PPDU completion.
    storm_streak: u32,
    /// Consecutive `IRQ 35` invocations without main-loop progress (storm-breaker).
    irq35_storm_streak: u32,
    /// Consecutive `IRQ 25` invocations without main-loop progress (storm-breaker).
    irq25_storm_streak: u32,
    /// Invalid/out-of-range PLCP rejections (diagnostics).
    bad_plcp_cnt: u32,
    /// Latest captured first 32-bit MAC header word `w0` (`0x0012_8478` on `word_idx == 0`).
    last_w0: u32,
    /// Latest valid CCK PSDU length in bytes (`14..=2346`).
    last_psdu_len: u32,
    /// Latest `ROBE + 0x00C0[31:16]` hardware PPDU counter snapshot (`m3_fw.elf 0x1EE50`).
    last_robe_c0_hi16: u32,
    /// SysTick of the most recent CCK payload word.
    last_word_tick: u32,
}

#[cfg(feature = "cck_rx")]
impl CckRxEngine {
    const fn zeroed() -> Self {
        Self {
            desc_ch4: PcssDmacDesc::zeroed(),
            desc_ch5: [PcssDmacDesc::zeroed(); 3],
            desc_ch6: PcssDmacDesc::zeroed(),
            desc_ch7: [PcssDmacDesc::zeroed(); 2],
            rssi_tlv: [0; 37],
            lsig_b_tlv: [0; 2],
            pkt_end1_tlv: [0; 2],
            common_usr_tlv: [0; 4],
            data_word_buf: 0,
            data_done_tlv: 0,
            pkt_end_tlv: [0; 34],
            vdev_up_enabled: 0,
            chan_num: 1,
            armed: 0,
            cck_sync_armed: 0,
            word_idx: 0,
            num_dwords: 0,
            ppdu_id: 0,
            pkts_done: 0,
            irq32_cnt: 0,
            op4_seen: 0,
            op5_seen: 0,
            reason: 0,
            storm_streak: 0,
            irq35_storm_streak: 0,
            irq25_storm_streak: 0,
            bad_plcp_cnt: 0,
            last_w0: 0,
            last_psdu_len: 0,
            last_robe_c0_hi16: 0,
            last_word_tick: 0,
        }
    }
}

#[cfg(feature = "cck_rx")]
#[repr(transparent)]
struct CckRxCell(UnsafeCell<CckRxEngine>);

#[cfg(feature = "cck_rx")]
impl CckRxCell {
    const fn new() -> Self {
        Self(UnsafeCell::new(CckRxEngine::zeroed()))
    }

    #[inline(always)]
    fn as_ptr(&self) -> *mut CckRxEngine {
        self.0.get()
    }
}

// SAFETY: Single-core Cortex-M3 access through volatile raw pointer operations.
#[cfg(feature = "cck_rx")]
unsafe impl Sync for CckRxCell {}

#[cfg(feature = "cck_rx")]
static CCK_RX_ENGINE: CckRxCell = CckRxCell::new();

/// PDMEM descriptors and buffers for the legacy OFDM preamble and payload.
/// DMAC1 channels 0 and 1 handle RXTD timing. DMAC2 feeds DEMFRONT and
/// DMAC3 handles ROBE, independently of CCK's AMPI metadata buffers.
#[cfg(feature = "cck_rx")]
#[repr(C, align(8))]
struct OfdmRxEngine {
    // RXTD DMA channels 0/1 are independent of the CCK channels 4..7.
    d1_capture: [PcssDmacDesc; 4],
    d1_schedule: [PcssDmacDesc; 3],
    last_data_symbol: u32,
    crc_checked_at_signal: u32,
    rxtd_measurement: [u32; 16],
    rxtd_schedule: [u32; 22],
    /// DEMFRONT preamble capture, selected by the descriptor index at +0x4614.
    /// Coupled mode drains PHYA1 before PHYA0 and raises one completion per pair.
    d2_desc_ch1: [PcssDmacDesc; 2],
    /// Each channel 2 burst delivers one bank and its W1C writes. The next
    /// software trigger selects the next bank, then repeats the third bank for data.
    d2_banks: [[PcssDmacDesc; 4]; 3],
    demf_tones: [[u32; 46]; 3],
    d2_ctrl: [[PcssDmacDesc; 3]; 5],
    demf_ctrl: [[u32; 54]; 5],
    demf_secondary_ctrl: [u32; 2],
    /// DMAC3 ch 0 loads the L-SIG decoder, then acknowledges ROBE2 bit 5.
    d3_desc_ch0: [PcssDmacDesc; 2],
    /// `DMAC3 ch 1`: 2-link HW-triggered chain (`m3_fw.elf 0x2DDA0..0x2DE12`):
    /// Link 0 (`0x0014_C21B`) copies `ROBE4 + 0x4030` -> `lsig_capture[0]`,
    /// Link 1 (`0x0020_0609`) feeds 2 words `ROBE4 + 0x4030` -> `DEMFRONT + 0x0390`.
    d3_desc_ch1: [PcssDmacDesc; 2],
    /// `DMAC3 ch 3`: 4-link chain `0x4C RSSI_LEGACY` -> `0x53 L_SIG_A` -> `0x66 PKT_END_PART1`
    /// -> `0x4E COMMON_USER_INFO` -> `ROBE + 0x00F8`.
    d3_desc_ch3: [PcssDmacDesc; 4],
    /// `DMAC3 ch 3` HT20 chain: 5-link `0x4C` -> `0x53` -> `0x55 PHYRX_HT_SIG` -> `0x66` -> `0x4E`.
    d3_desc_ch3_ht: [PcssDmacDesc; 5],
    /// `DMAC3 ch 4`: single-shot `0x4F PHYRX_PKT_END` (34 words = 136 B) -> `ROBE + 0x00F8`.
    d3_desc_ch4: PcssDmacDesc,
    /// Hardware-DMA target for `PCSS_DMAC2 ch 1` (`0x0070_820B` = 7 QWORDS = 56 B = 14 `u32` words
    /// from `DEMFRONT + 0x00F0..+0x0124`). MUST be 8-byte aligned (matching stock `0x29a0`).
    demf_sym_capture: [u32; 14],
    /// Secondary PHY capture at DEMFRONT + 0xf0, also seven quadwords.
    demf_sym_capture_sec: [u32; 14],
    /// Hardware-DMA target for `PCSS_DMAC3 ch 1` (`ROBE4 + 0x4030` decoded L-SIG/SIG words,
    /// 8-byte aligned for 64-bit QWORD `PCSS_DMAC3` bursts).
    lsig_capture: [u32; 4],
    /// 6-word `ROBE4 + 0x4068..+0x407C` L-SIG Viterbi cfg (`m3_fw.elf 0x1A20C..0x1A220`).
    robe4_cfg_words: [u32; 6],
    /// SysTick epoch at the last accepted OFDM preamble.
    ppdu_start_tick: u32,
    training_ready: u32,
    // IRQ 109 (ready) and 178 (decoded) may arrive in either order.
    robe_ready: u32,
    payload_queued: u32,
    // Stock `[0x480b]` (`0x3e616` / `0x417cc` / `0x48176..0x481fe`): pause DEMFRONT at `sym == 2`
    // (`L-SIG` complete) until `IRQ 178` parses `L-SIG`, configures `demf_ctrl[3]`/`demf_tones[2]`
    // for the real rate, and arms `ROBE4` payload decode before Data Symbol 1 begins.
    waiting_for_lsig: u32,
    demf_paused_at_lsig: u32,
    /// FFT window in 480 MHz ticks. Each data symbol advances by 0x780 ticks.
    fft_start_ts: u32,
    fft_win_ts: u32,
    /// Idle RXTD and AGC values saved before the first OFDM packet.
    saved_rxtd_3d0: u32,
    saved_rxtd_3d8: u32,
    saved_rxtd_3fc: u32,
    saved_rxtd_404: u32,
    saved_rxtd_408: u32,
    saved_rxtd_410: u32,
    saved_rxtd_428: u32,
    saved_rxtd_430: u32,
    saved_rxtd_agc0: u32,
    saved_rxtd_agc1: u32,
    /// Dedicated OFDM `HAL_PHYRX_RSSI_LEGACY` (`tag=0x4C, len=0x90`, 37 × `u32`).
    rssi_tlv: [u32; 37],
    /// `HAL_PHYRX_L_SIG_A` (`tag=0x53, len=0x04`, 2 × `u32`).
    lsig_a_tlv: [u32; 2],
    /// `HAL_PHYRX_HT_SIG` (`tag=0x55, len=0x08`, 3 active `u32` words + 1 pad word for 8-byte alignment).
    ht_sig_tlv: [u32; 4],
    /// `HAL_PHYRX_PKT_END_PART1` (`tag=0x66, len=0x04`, 2 × `u32`).
    pkt_end1_tlv: [u32; 2],
    /// `HAL_PHYRX_COMMON_USER_INFO` (`tag=0x4E, len=0x0C`, 4 × `u32`).
    common_usr_tlv: [u32; 4],
    /// `HAL_PHYRX_DATA_DONE` (`tag=0x67, len=0x00`, 1 × `u32`), contiguous with `pkt_end_tlv`
    /// so `DMAC3 ch 4` can emit `0x67 -> 0x4F` (35 words, `0x0230_2E49`) in a single hardware
    /// DREQ-paced transfer with zero CPU MMIO writes inside `finish_ofdm_ppdu()`.
    data_done_tlv: u32,
    /// `HAL_PHYRX_PKT_END` (`tag=0x4F, len=0x84`, 34 × `u32`).
    pkt_end_tlv: [u32; 34],
    /// Non-zero when OFDM RX (`DMAC2`/`DMAC3` + NVIC IRQs `60/110/161/170/178/182`) is armed.
    armed: u32,
    /// Non-zero when armed on 5 GHz (`chan_num >= 36`); `0` on 2.4 GHz (`chan_num <= 14`).
    is_5g: u32,
    /// Active PPDU state (`0` = idle, `1` = preamble detected, `2` = OFDM sym2+ active).
    ofdm_active: u32,
    /// FFT symbol counter within current OFDM PPDU (`IRQ 170`).
    sym_cnt: u32,
    /// Per-PPDU `IRQ 161` (`RXTD_OFDM_SYM`) and `IRQ 109` (`ROBE_AUX`) counts for `14 B` MRI.
    rxtd_sym_cnt: u32,
    robe_aux_cnt: u32,
    /// Non-zero once `L-SIG` has been parsed and `DMAC3 ch 3` header TLVs pushed.
    sig_parsed: u32,
    /// Non-zero once `PHYRX_PKT_END (0x4F)` has been emitted for current PPDU.
    pkt_end_sent: u32,
    /// Monotonic 16-bit OFDM PPDU ID stamped into `rssi_tlv` and `common_usr_tlv`.
    ppdu_id: u32,
    /// Total completed OFDM PPDUs pushed through `PHYRX_PKT_END`.
    ofdm_pkts_done: u32,
    /// Total OFDM IRQ invocations (`35[5G]/60/110/161/170/178/182`).
    ofdm_irq_cnt: u32,
    /// Bounded consecutive OFDM ISR storm streak (reset on main loop & PPDU completion).
    ofdm_storm_streak: u32,
    /// Non-zero when OFDM IRQs are temporarily muted awaiting cooldown auto-rearm.
    storm_tripped: u32,
    /// SysTick epoch when the OFDM storm-breaker last tripped.
    storm_trip_tick: u32,
    /// Total automatic OFDM storm-breaker recoveries performed.
    storm_recoveries: u32,
    /// Latest decoded 24-bit L-SIG word & byte length (published to `PDMEM + 0x09E4/+0x09E8` on 5 GHz).
    last_lsig: u32,
    last_psdu_len: u32,
    /// 802.11n HT20 mixed-mode RX stage:
    /// `0` = legacy OFDM, `1` = 6 Mbps mixed-mode candidate awaiting sym-3 Q-BPSK check,
    /// `2` = Q-BPSK detected / decoding 48-bit HT-SIG1+2, `3` = HT20 52-tone payload active.
    ht_stage: u32,
    /// Non-zero when active HT20 PPDU uses 400 ns Short GI (`0x6C0` ticks @ 480 MHz).
    ht_short_gi: u32,
    /// Active HT20 1SS MCS (`0..=7`) and FEC coding (`0` = BCC, `1` = LDPC).
    ht_mcs: u32,
    ht_ldpc: u32,
    /// Total completed 802.11n HT20 RX PPDUs.
    ht_pkts_done: u32,
    /// Deferred legacy 6 Mbps metadata held across the sym-3 Q-BPSK check.
    deferred_dur_us: u32,
    #[allow(dead_code)]
    deferred_lut_idx: u32,
    /// Active priority-0x80 RX ISR nesting depth (prevents priority-0x00 TX ISR preemption
    /// from mutating `OfdmRxEngine` mid-flight).
    in_rx_isr: u32,
    /// Set when TX preempted an active RX ISR (`in_rx_isr != 0`).
    rx_needs_recovery: u32,
    /// Consecutive idle `check_detector_progress` windows with zero CCK/OFDM progress.
    rx_stall_windows: u32,
    /// Per-stage OFDM IRQ diagnostics mirrored into `PDMEM + 0x09DC`:
    /// `irq_seen_mask` (`b0=35, b1=170, b2=60, b3=178, b4=182, b5=161, b6=110, b7=25`),
    /// `max_sym_seen`, `demf_stage_irqs`, `robe_sig_irqs`.
    irq_seen_mask: u32,
    max_sym_seen: u32,
    demf_stage_irqs: u32,
    robe_sig_irqs: u32,
    /// `0.5tx163` OFDM RX X-ray counters mirrored to `PDMEM + 0x09AC` (`rx_xray_ofdm_counts`)
    /// and `PDMEM + 0x09B0` (`rx_xray_ofdm_detail`).
    ofdm_irq27_cnt: u32,
    ofdm_lsig_ok_cnt: u32,
    ofdm_len14_cnt: u32,
    ofdm_done_cnt: u32,
    ofdm_len30_cnt: u32,
    ofdm_bad_lsig_cnt: u32,
    ofdm_post_tx_sig_cnt: u32,
    /// Last `sym_cnt.min(15)` observed when a post-`lsig_ok` PPDU aborted (prioritizing
    /// `psdu_len == 14 || psdu_len == 30` so short ACK/Auth Req abort stage is never overwritten).
    ofdm_abort_sym: u32,
    ofdm_abort_sym_short_latched: u32,
    /// Upper-nibble bitmask of callers that aborted an OFDM PPDU AFTER `sig_parsed == 1`:
    /// `b4 (0x10) = IRQ 25 RXTD_ABORT`, `b5 (0x20) = IRQ 56 DEMF_ERR`,
    /// `b6 (0x40) = close_pending_ofdm (preempt)`, `b7 (0x80) = main-loop 30ms timeout`.
    ofdm_abort_src_mask: u32,
    /// 480 MHz `PHYRF_TS_5C10` captured on `PHYRF_PKT_END` (for 250 us post-TX ACK window check).
    last_tx_end_phyrf_ts: u32,
    has_tx_end_ts: u32,
    /// `0.5tx170` post-TX `IRQ 178` -> `finish_ofdm_ppdu` exact silicon X-ray (`0x09B8`/`0x09BC`).
    fcs_passed_at_signal: u32,
    sym_at_sig: u32,
    cur_ppdu_is_post_tx: u32,
    post_tx_sig_xray: u32,
    post_tx_end_xray: u32,
    /// Non-zero when TX launch preempted an active OFDM RX (`quiesce_interrupted_rx_after_tx_launch`),
    /// so `ungate_rxtd_after_tx()` pulses `PCSS_PHY_STATE_SYNC = 0x60` post-TX before ungating RXTD.
    tx_preempted_ofdm: u32,
    /// Live `0.5tx188` 2x2 `post-TX` vs `idle 14B@6M` truth matrix mirrored to
    /// `PDMEM + 0x099C..0x09A8` (`Extra frags on rings 0..3`).
    c0_at_sig: u32,
    tt_post_tx_pass: u32,
    tt_post_tx_fail: u32,
    tt_idle_14b6m_pass: u32,
    tt_idle_14b6m_fail: u32,
    tt_post_tx_non14_pass: u32,
    tt_post_tx_non14_fail: u32,
    tt_pass_robe_aux: u32,
    tt_fail_14b6m_c0_at_sig: u32,
    tt_ring2: u32,
    tt_has_post_tx_pass: u32,
    tt_len14_6m_pass: u32,
    tt_len14_6m_fail: u32,
    tt_post_tx_14b6m_pass: u32,
    tt_post_tx_14b6m_fail: u32,
    /// Boot/arm-time snapshots of stock `rxtd_sw::startRx` (`0x4a428..0x4a5ac`) registers:
    /// `RXTD + 0x00D8..0x00E4` and the 8 remaining `RXTD + 0x03D4..0x041C` regs.
    saved_rxtd_d8_e4: [u32; 4],
    saved_rxtd_extra: [u32; 8],
    /// Non-zero after 5 GHz `PCSS_PHY_STATE_SYNC = 0x42 / 0x22 / 0x62` (bit 1 = RXTD reset)
    /// until paired with `RXTD_SW_RST_CTRL = 1 -> 0` in `finish_ofdm_ppdu` or `ungate_rxtd_after_tx`.
    rxtd_needs_sw_rst: u32,
    /// Latest raw `RXTD_OFDM_DET_CFO_450` captured on `IRQ 27` (and on latest 5G `lsig_ok`).
    last_cfo_raw: u32,
    last_ok_cfo_raw: u32,
    /// Always-on 5 GHz `bad_lsig` X-ray (mirrored to `PDMEM + 0x099C..0x09A8` even after `lsig_ok > 0`).
    last_bad_lsig0: u32,
    last_bad_lsig1: u32,
    last_bad_meta: u32,
    rxtd_sw_rst_cnt: u32,
    tx_preempt_cnt: u32,
    #[cfg(feature = "ota_tx_1chain")]
    detector_sample: Option<DetectorSample>,
}

#[cfg(feature = "cck_rx")]
impl OfdmRxEngine {
    const fn zeroed() -> Self {
        Self {
            d1_capture: [PcssDmacDesc::zeroed(); 4],
            d1_schedule: [PcssDmacDesc::zeroed(); 3],
            last_data_symbol: 0,
            crc_checked_at_signal: 0,
            rxtd_measurement: [0; 16],
            rxtd_schedule: [0; 22],
            d2_desc_ch1: [PcssDmacDesc::zeroed(); 2],
            d2_banks: [[PcssDmacDesc::zeroed(); 4]; 3],
            demf_tones: [[0; 46]; 3],
            d2_ctrl: [[PcssDmacDesc::zeroed(); 3]; 5],
            demf_ctrl: [[0; 54]; 5],
            demf_secondary_ctrl: [0; 2],
            d3_desc_ch0: [PcssDmacDesc::zeroed(); 2],
            d3_desc_ch1: [PcssDmacDesc::zeroed(); 2],
            d3_desc_ch3: [PcssDmacDesc::zeroed(); 4],
            d3_desc_ch3_ht: [PcssDmacDesc::zeroed(); 5],
            d3_desc_ch4: PcssDmacDesc::zeroed(),
            demf_sym_capture: [0; 14],
            demf_sym_capture_sec: [0; 14],
            lsig_capture: [0; 4],
            robe4_cfg_words: [0x0000_0030, 0x1001_010B, 0x0001_0003, 0, 0, 0x0018_0000],
            ppdu_start_tick: 0,
            training_ready: 0,
            robe_ready: 0,
            payload_queued: 0,
            waiting_for_lsig: 0,
            demf_paused_at_lsig: 0,
            fft_start_ts: 0,
            fft_win_ts: 0,
            saved_rxtd_3d0: 0,
            saved_rxtd_3d8: 0,
            saved_rxtd_3fc: 0,
            saved_rxtd_404: 0,
            saved_rxtd_408: 0,
            saved_rxtd_410: 0,
            saved_rxtd_428: 0,
            saved_rxtd_430: 0,
            saved_rxtd_agc0: 0,
            saved_rxtd_agc1: 0,
            rssi_tlv: [0; 37],
            lsig_a_tlv: [0; 2],
            ht_sig_tlv: [0; 4],
            pkt_end1_tlv: [0; 2],
            common_usr_tlv: [0; 4],
            data_done_tlv: encode_ampi_tlv_hdr(0x67, 0x00),
            pkt_end_tlv: [0; 34],
            armed: 0,
            is_5g: 0,
            ofdm_active: 0,
            sym_cnt: 0,
            rxtd_sym_cnt: 0,
            robe_aux_cnt: 0,
            sig_parsed: 0,
            pkt_end_sent: 0,
            ppdu_id: 0,
            ofdm_pkts_done: 0,
            ofdm_irq_cnt: 0,
            ofdm_storm_streak: 0,
            storm_tripped: 0,
            storm_trip_tick: 0,
            storm_recoveries: 0,
            last_lsig: 0,
            last_psdu_len: 0,
            ht_stage: 0,
            ht_short_gi: 0,
            ht_mcs: 0,
            ht_ldpc: 0,
            ht_pkts_done: 0,
            deferred_dur_us: 0,
            deferred_lut_idx: 0,
            in_rx_isr: 0,
            rx_needs_recovery: 0,
            rx_stall_windows: 0,
            irq_seen_mask: 0,
            max_sym_seen: 0,
            demf_stage_irqs: 0,
            robe_sig_irqs: 0,
            ofdm_irq27_cnt: 0,
            ofdm_lsig_ok_cnt: 0,
            ofdm_len14_cnt: 0,
            ofdm_done_cnt: 0,
            ofdm_len30_cnt: 0,
            ofdm_bad_lsig_cnt: 0,
            ofdm_post_tx_sig_cnt: 0,
            ofdm_abort_sym: 0,
            ofdm_abort_sym_short_latched: 0,
            ofdm_abort_src_mask: 0,
            last_tx_end_phyrf_ts: 0,
            has_tx_end_ts: 0,
            fcs_passed_at_signal: 0,
            sym_at_sig: 0,
            cur_ppdu_is_post_tx: 0,
            post_tx_sig_xray: 0,
            post_tx_end_xray: 0,
            tx_preempted_ofdm: 0,
            c0_at_sig: 0,
            tt_post_tx_pass: 0,
            tt_post_tx_fail: 0,
            tt_idle_14b6m_pass: 0,
            tt_idle_14b6m_fail: 0,
            tt_post_tx_non14_pass: 0,
            tt_post_tx_non14_fail: 0,
            tt_pass_robe_aux: 0,
            tt_fail_14b6m_c0_at_sig: 0,
            tt_ring2: 0,
            tt_has_post_tx_pass: 0,
            tt_len14_6m_pass: 0,
            tt_len14_6m_fail: 0,
            tt_post_tx_14b6m_pass: 0,
            tt_post_tx_14b6m_fail: 0,
            saved_rxtd_d8_e4: [0; 4],
            saved_rxtd_extra: [0; 8],
            rxtd_needs_sw_rst: 0,
            last_cfo_raw: 0,
            last_ok_cfo_raw: 0,
            last_bad_lsig0: 0,
            last_bad_lsig1: 0,
            last_bad_meta: 0,
            rxtd_sw_rst_cnt: 0,
            tx_preempt_cnt: 0,
            #[cfg(feature = "ota_tx_1chain")]
            detector_sample: None,
        }
    }
}

#[cfg(feature = "cck_rx")]
const _: () = {
    assert!(core::mem::offset_of!(OfdmRxEngine, rxtd_measurement) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, rxtd_schedule) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, d2_desc_ch1) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, d2_banks) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, demf_tones) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, d3_desc_ch0) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, robe4_cfg_words) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, d3_desc_ch1) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, d3_desc_ch3_ht) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, demf_sym_capture) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, demf_sym_capture_sec) % 8 == 0);
    assert!(core::mem::offset_of!(OfdmRxEngine, lsig_capture) % 8 == 0);
    assert!(
        core::mem::offset_of!(OfdmRxEngine, pkt_end_tlv)
            == core::mem::offset_of!(OfdmRxEngine, data_done_tlv) + 4
    );
};

#[cfg(feature = "cck_rx")]
#[repr(transparent)]
struct OfdmRxCell(UnsafeCell<OfdmRxEngine>);

#[cfg(feature = "cck_rx")]
impl OfdmRxCell {
    const fn new() -> Self {
        Self(UnsafeCell::new(OfdmRxEngine::zeroed()))
    }

    #[inline(always)]
    fn as_ptr(&self) -> *mut OfdmRxEngine {
        self.0.get()
    }
}

// SAFETY: Single-core Cortex-M3 access through volatile raw pointer operations.
#[cfg(feature = "cck_rx")]
unsafe impl Sync for OfdmRxCell {}

#[cfg(feature = "cck_rx")]
static OFDM_RX_ENGINE: OfdmRxCell = OfdmRxCell::new();

// TXFD uses a single, destructive MAC TLV FIFO. DMAC4 channel 2 consumes
// PRE_PHY_DESC and PHY_DESC on event 34. Link the TXFD setup and PRE
// acknowledgement in the same DMA chain to meet the PHY_DESC deadline.
#[cfg(feature = "ota_tx_1chain")]
const PCSS_DMAC4_BASE: u32 = 0x0008_1400;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_PHYRF_PKT_END: u32 = 153;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TX_PHY_DESC: u32 = 187;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TX_SYM_DMA: u32 = 189;
#[cfg(feature = "ota_tx_1chain")]
const NVIC_IRQ_TX_LSIG_B: u32 = 192;

// IPQ8074 TXFD MAC-TLV routing RAM. Each row selects a disjoint group
// of hardware TLV classes, split across the low and high halves.
// Keep the two halves together when publishing the table to TXFD.
#[cfg(feature = "ota_tx_1chain")]
const TXFD_TLV_ROUTES: [[u32; 2]; 17] = [
    [0xfc01_400b, 0xfffe_4083],
    [0, 0x40],
    [0x03f2_8dc0, 0x3d00],
    [0x1200, 0x10],
    [0x80000, 0],
    [4, 0],
    [0x10, 4],
    [0x40000, 0],
    [0x20, 0],
    [0, 0x18000],
    [0x2000, 0],
    [0, 0],
    [0, 0],
    [0, 0],
    [0, 0],
    [0, 0],
    [0, 0],
];

#[cfg(feature = "ota_tx_1chain")]
#[repr(C, align(8))]
struct TxPhyDma {
    capture: [PcssDmacDesc; 12],
    config: [PcssDmacDesc; 3],
    routes: [[u32; 2]; 17],
    lsig_capture: PcssDmacDesc,
    lsig_b: [u32; 2],
    user_capture: PcssDmacDesc,
    common: [u32; 8],
    user: [u32; 6],
    pre: [u32; 10],
    phy: [u32; 6],
    status: [u32; 2],
    txfd_setup: [u32; 20],
    packet_end: [PcssDmacDesc; 4],
    end_tlv: [u32; 16],
    active: u32,
    lsig_a_capture: PcssDmacDesc,
    txtd_start: [PcssDmacDesc; 5],
    /// OFDM/HT20 `TXTD` delay-zeroing links chaining into `fd_chain[0]` so `TXTD + 0x660`,
    /// `TXTD + 0x808..0x1408`, and `TXFD + 0xfb0` all commit before the two `1 << 4` start strobes.
    ofdm_txtd_start: [PcssDmacDesc; 4],
    ofdm_config: PcssDmacDesc,
    ofdm_start: [u32; 26],
    ofdm_fd: [u32; 32],
    /// `TXFD + 0x1080` per-symbol parameter block (`[0, 0, 0x1121, 0]` for sym 0 and sym 2..N,
    /// `[0, 0, 0x0021, 0]` for sym 1, updated in `NVIC_IRQ_TX_SYM_DMA`, `m3_fw.elf 0x37ea2`/`0x39c14`).
    sym_params: [u32; 4],
    /// `DMAC0 ch 4` tail: `ofdm_fd -> TXFD + 0xfb0`, then back-to-back `TXTD_IRQ_ACK = 1 << 4`
    /// and `TXFD_IRQ_STATUS = 1 << 4` so `TXTD` and `TXFD` start 1 beat apart (zero 37-write stall).
    fd_chain: [PcssDmacDesc; 3],
    /// Stock `DMAC4 ch 4` per-symbol descriptor for sym 0 (`[0x5988]`, `m3_fw.elf 0x24294..0x242d0`):
    /// `ctrl = 0x0021_821a` (`IRQ_EN = 1`, `bit 0 = 0` so HW auto-pauses after sym 0 until
    /// `NVIC_IRQ_TX_SYM_DMA` clears `TXFD_IRQ_STATUS = 1 << 6`, switches ch 4 to `sym_desc_next`,
    /// sets `TXFD_HE_SIGB_CFG[15:8] = 1`, updates `sym_params`, and re-enables ch 4).
    sym_desc: PcssDmacDesc,
    /// Stock `DMAC4 ch 4` sym 1..N head descriptor (`[0x59a0]`, `m3_fw.elf 0x242d2..0x24306`):
    /// `ctrl = 0x0021_820a` (`HW_TRIG`, `CHAIN=1`, `IRQ_EN=0`, `EN=0`) writes `sym_params` to
    /// `TXFD + 0x1080` then chains unconditionally into `sym_1bf0_desc`.
    sym_desc_next: PcssDmacDesc,
    /// Stock `DMAC4 ch 4` sym 1..N spatial/chain table descriptor (`[0x56d0]`, `m3_fw.elf 0x23e42..0x23e9a`):
    /// `ctrl = 0x0bc0_0219` (`0xbc` qwords = 1504 B, `CHAIN=1`, `IRQ_EN=1`, `EN=1`) writes
    /// `txfd_sym_1bf0` to `TXFD + 0x1bf0` then chains back to `sym_desc_next` (auto-pausing ch 4).
    sym_1bf0_desc: PcssDmacDesc,
    /// Stock `TXFD + 0x1bf0` per-symbol spatial/chain table (`[0x6fd8..0x75b7]`, 1504 B = 376 u32s).
    txfd_sym_1bf0: [u32; 376],
    /// Per-packet OFDM/HT symbol index advanced by `NVIC_IRQ_TX_SYM_DMA` (`m3_fw.elf 0x39b96`).
    sym_idx: u32,
    /// Cached `PCSS_GLOBAL_CONFIG_L`-derived TXTD scale (`0..=3`, `m3_fw.elf 0x3ce94`).
    txtd_scale: u32,
    /// `mode == 2` (11n HT) DMAC4 ch 2 chain: `L_SIG_A` -> `USER_DESC_COMMON` (IRQ 187) -> `MACTX_HT_SIG`.
    ht_capture: [PcssDmacDesc; 3],
    /// Captured `MACTX_HT_SIG` TLV buffer (5 active words + 1 pad for 8-byte alignment).
    ht_sig: [u32; 6],
    /// DMAC0 ch 5 descriptors & symbol-timing tables for `TXTD + 0x540` (+ `+0x580` for HT20).
    txtd_sym_chain: [PcssDmacDesc; 2],
    txtd_sym_p0: [u32; 16],
    txtd_sym_p1: [u32; 12],
}

#[cfg(feature = "ota_tx_1chain")]
impl TxPhyDma {
    const fn new() -> Self {
        Self {
            capture: [PcssDmacDesc::zeroed(); 12],
            config: [PcssDmacDesc::zeroed(); 3],
            routes: TXFD_TLV_ROUTES,
            lsig_capture: PcssDmacDesc::zeroed(),
            lsig_b: [0; 2],
            user_capture: PcssDmacDesc::zeroed(),
            common: [0; 8],
            user: [0; 6],
            pre: [0; 10],
            phy: [0; 6],
            status: [0; 2],
            // 20 MHz, one stream on chain 0. No per-packet power override (`m3_fw.elf 0x3a264..0x3a28c`:
            // `0x14f2_14f2` at `+0x20/+0x24` `[8..=9]`, `0x1d9f_1d9f` at `+0x38/+0x3c` `[14..=15]`).
            txfd_setup: [
                0x100,
                0x21,
                0x0101_0100,
                1,
                0,
                0,
                0,
                0,
                0x14f2_14f2,
                0x14f2_14f2,
                0,
                0,
                0,
                0,
                0x1d9f_1d9f,
                0x1d9f_1d9f,
                0,
                0,
                0,
                0,
            ],
            packet_end: [PcssDmacDesc::zeroed(); 4],
            end_tlv: [0; 16],
            active: 0,
            lsig_a_capture: PcssDmacDesc::zeroed(),
            txtd_start: [PcssDmacDesc::zeroed(); 5],
            ofdm_txtd_start: [PcssDmacDesc::zeroed(); 4],
            ofdm_config: PcssDmacDesc::zeroed(),
            ofdm_start: [0; 26],
            ofdm_fd: [
                0,
                0,
                0,
                0,
                0x0504_0302,
                0x16,
                0,
                0,
                0x20,
                0x320,
                0x11,
                0x348,
                0xb,
                0x370,
                0x3f,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            sym_params: [0, 0, 0x1121, 0],
            fd_chain: [PcssDmacDesc::zeroed(); 3],
            sym_desc: PcssDmacDesc::zeroed(),
            sym_desc_next: PcssDmacDesc::zeroed(),
            sym_1bf0_desc: PcssDmacDesc::zeroed(),
            txfd_sym_1bf0: [0; 376],
            sym_idx: 0,
            txtd_scale: 3,
            ht_capture: [PcssDmacDesc::zeroed(); 3],
            ht_sig: [0; 6],
            txtd_sym_chain: [PcssDmacDesc::zeroed(); 2],
            txtd_sym_p0: [0; 16],
            txtd_sym_p1: [0; 12],
        }
    }
}

#[cfg(feature = "ota_tx_1chain")]
const _: () = {
    assert!(core::mem::offset_of!(TxPhyDma, ofdm_txtd_start) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, sym_params) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, fd_chain) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, sym_desc) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, sym_desc_next) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, sym_1bf0_desc) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, txfd_sym_1bf0) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, ht_capture) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, ht_sig) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, txtd_sym_chain) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, txtd_sym_p0) % 8 == 0);
    assert!(core::mem::offset_of!(TxPhyDma, txtd_sym_p1) % 8 == 0);
};

#[cfg(feature = "ota_tx_1chain")]
fn set_rx_irq_priority(priority: u8) {
    // RXTD, DEMFRONT, ROBe and their DMA completions can spend a full
    // packet in the RX abort path. TX setup has a preamble deadline.
    for group in [24..40, 56..72, 88..120, 161..185] {
        for irq in group {
            Nvic::set_priority(irq, priority);
        }
    }
    systick::dsb();
}

#[cfg(feature = "ota_tx_1chain")]
unsafe fn stop_tx_phy_dma(dma: *mut TxPhyDma) {
    Nvic::disable_irq(NVIC_IRQ_TXTD_START);
    Nvic::disable_irq(NVIC_IRQ_TXFD_USER_ACK);
    Nvic::disable_irq(NVIC_IRQ_TX_PHY_DESC);
    Nvic::disable_irq(NVIC_IRQ_TX_SYM_DMA);
    Nvic::disable_irq(NVIC_IRQ_TX_LSIG_B);
    Nvic::disable_irq(NVIC_IRQ_PHYRF_PKT_END);
    if read_volatile(addr_of_mut!((*dma).active)) != 0 {
        dmac_quiesce_and_reset(PCSS_DMAC4_BASE);
        dmac_quiesce_and_reset(PCSS_DMAC0_BASE);
        write_volatile(addr_of_mut!((*dma).active), 0);
        set_rx_irq_priority(0);
    }
    Nvic::clear_pending_irq(NVIC_IRQ_TXFD_USER_ACK);
    Nvic::clear_pending_irq(NVIC_IRQ_TX_PHY_DESC);
    Nvic::clear_pending_irq(NVIC_IRQ_TX_SYM_DMA);
    Nvic::clear_pending_irq(NVIC_IRQ_TX_LSIG_B);
    Nvic::clear_pending_irq(NVIC_IRQ_PHYRF_PKT_END);
}

#[cfg(feature = "ota_tx_1chain")]
unsafe fn arm_tx_phy_dma(dma: *mut TxPhyDma, coupled_secondary: bool, tx_chain_mask: u32) {
    dmac_quiesce_and_reset(PCSS_DMAC4_BASE);
    set_rx_irq_priority(0x80);
    dmac_quiesce_and_reset(PCSS_DMAC0_BASE);
    let chain_byte = tx_chain_mask & 0xFF;
    write_volatile(
        addr_of_mut!((*dma).txfd_setup[2]),
        0x0101_0000 | (chain_byte << 8),
    );
    // Exact stock `m3_fw.elf 0x3d7e4` (`mov.w r0, #0x1a0000; bx lr`), `0x244e2..0x24694`,
    // `0x2b080..0x2b138`, `0x31038`: ALL digital PHYRF TX/IRQ/timestamp registers live on
    // local `PHYA0` (`0x001A_xxxx`) even in HK09 5 GHz coupled mode (only analog PA mute
    // `PHYRF_PA_ABORT_CTRL` routes to `+COUPLED_PHY_STRIDE` `PHYA1`).
    let pre = addr_of_mut!((*dma).pre) as u32;
    let phy = addr_of_mut!((*dma).phy) as u32;
    let status = addr_of_mut!((*dma).status) as u32;
    let capture = addr_of_mut!((*dma).capture[0]);
    let config = addr_of_mut!((*dma).config[0]);
    let setup = addr_of_mut!((*dma).txfd_setup) as u32;
    let link = |ctrl, src_lo, dst_lo, next_desc| PcssDmacDesc {
        ctrl,
        src_lo,
        dst_lo,
        next_desc,
        src_hi: 0,
        dst_hi: 0,
    };
    // Lengths are in 64-bit beats except for immediate 32-bit writes.
    // Match stock `m3_fw.elf 0x24472..0x245e2` -> `0x3a150` -> `0x3a30c` ordering:
    // on `MACTX_PRE_PHY_DESC`, channel 2 pops `pre`, forwards `pre` to PHYRF and TXTD first,
    // then writes `txfd_setup -> TXFD+0xf38`, W1C-acks `TXFD_IRQ_STATUS` `1 << 2` and `1 << 16`,
    // and waits on `MACTX_PHY_DESC`.
    write_volatile(
        addr_of_mut!((*dma).capture),
        [
            link(0x0058_822b, TXFD_MAC_TLV_FIFO, pre, capture.add(1) as u32),
            link(0x0050_0209, pre, PHYRF_BASE + 0x1b90, capture.add(2) as u32),
            link(
                0x0010_060d,
                1 << 18,
                PHYRF_IRQ_STATUS,
                capture.add(3) as u32,
            ),
            link(0x0050_0209, pre, TXTD_BASE + 0x4f0, capture.add(4) as u32),
            link(0x0010_060d, 1 << 2, TXTD_IRQ_ACK, config as u32),
            // Fire `IRQ 187` ONLY on `capture[10]` (`0x0010_0615`, `IRQ_EN = 1`, `CHAIN = 0`)
            // after `PHYRF + 0x1b70`, `TXFD + 0xfa0`, `TXTD + 0x520`, and `TXTD_IRQ_ACK = 1 << 3`
            // have all committed and `DMAC4 ch 2` is stopped, preventing `handle_tx_phy_desc`
            // from aborting `capture[6..10]` mid-chain when reloading `DMAC4 ch 2` with `lsig_a_capture`.
            link(0x0038_822b, TXFD_MAC_TLV_FIFO, phy, capture.add(6) as u32),
            link(0x0030_0209, phy, PHYRF_BASE + 0x1b70, capture.add(7) as u32),
            link(
                0x0010_060d,
                1 << 10,
                PHYRF_IRQ_STATUS,
                capture.add(8) as u32,
            ),
            link(
                0x0010_0209,
                TXFD_BASE + 0xfa0,
                status,
                capture.add(9) as u32,
            ),
            link(0x0030_0209, phy, TXTD_BASE + 0x520, capture.add(10) as u32),
            link(0x0010_0615, 1 << 3, TXTD_IRQ_ACK, 0),
            link(
                0x0048_8233,
                TXFD_MAC_TLV_FIFO,
                addr_of_mut!((*dma).common) as u32,
                0,
            ),
        ],
    );
    write_volatile(
        addr_of_mut!((*dma).config),
        [
            link(0x00a0_0209, setup, TXFD_BASE + 0xf38, config.add(1) as u32),
            link(0x0010_060d, 1 << 2, TXFD_IRQ_STATUS, config.add(2) as u32),
            link(0x0010_060d, 1 << 16, TXFD_IRQ_STATUS, capture.add(5) as u32),
        ],
    );

    write_volatile(
        addr_of_mut!((*dma).lsig_capture),
        link(
            0x0018_c233,
            TXFD_MAC_TLV_FIFO,
            addr_of_mut!((*dma).lsig_b) as u32,
            0,
        ),
    );
    // L-SIG-A follows PHY_DESC on the same FIFO as USER_DESC_COMMON (stock `m3_fw.elf 0x23b08`
    // uses `0x0018_823b` with `IRQ_EN` so M3 mirrors `PHYRF + 0x5c38` + `PHYRF_IRQ_STATUS = 1<<13`
    // in `0x36500`). L-SIG-B uses the separate DMA4 event 35 on channel 7.
    write_volatile(
        addr_of_mut!((*dma).lsig_a_capture),
        link(
            0x0018_823b,
            TXFD_MAC_TLV_FIFO,
            addr_of_mut!((*dma).lsig_b) as u32,
            capture.add(11) as u32,
        ),
    );
    // 802.11n HT (mode == 2): L_SIG_A (`0x0018_823b`, `0x23ba4`) -> USER_DESC_COMMON (IRQ 187)
    // -> MACTX_HT_SIG (`m3_fw.elf 0x23b54..0x23c34`). Draining MACTX_HT_SIG keeps the FIFO aligned.
    let ht_cap = addr_of_mut!((*dma).ht_capture[0]);
    write_volatile(
        addr_of_mut!((*dma).ht_capture),
        [
            link(
                0x0018_823b,
                TXFD_MAC_TLV_FIFO,
                addr_of_mut!((*dma).lsig_b) as u32,
                ht_cap.add(1) as u32,
            ),
            link(
                0x0048_823b,
                TXFD_MAC_TLV_FIFO,
                addr_of_mut!((*dma).common) as u32,
                ht_cap.add(2) as u32,
            ),
            link(
                0x0028_8223,
                TXFD_MAC_TLV_FIFO,
                addr_of_mut!((*dma).ht_sig) as u32,
                0,
            ),
        ],
    );
    // TXTD per-symbol timing descriptors (`m3_fw.elf 0x25a90..0x25c30`, `0x3c578..0x3c644`):
    // Link 0 targets `TXTD + 0x540`; Link 1 (chained for HT20) targets `TXTD + 0x580` on `DMAC0 ch 5`
    // (proven `TXTD_0828 == 0` across 229+ OFDM beacons in `0.5tx154`).
    write_volatile(
        addr_of_mut!((*dma).txtd_sym_chain),
        [
            link(
                0x0040_0201,
                addr_of_mut!((*dma).txtd_sym_p0) as u32,
                TXTD_BASE + 0x540,
                0,
            ),
            link(
                0x0040_0201,
                addr_of_mut!((*dma).txtd_sym_p1) as u32,
                TXTD_BASE + 0x580,
                0,
            ),
        ],
    );
    write_volatile(
        addr_of_mut!((*dma).user_capture),
        link(
            0x0030_0221,
            TXFD_BASE + 0x1340,
            addr_of_mut!((*dma).user) as u32,
            0,
        ),
    );
    let routes = link(
        0x0110_0201,
        addr_of_mut!((*dma).routes) as u32,
        TXFD_BASE + 0xeb0,
        0,
    );

    // The TXTD start event latches the CCK delay on each chain. DMA0
    // channel 4 writes all four slots after acknowledging packet start.
    let start = addr_of_mut!((*dma).txtd_start[0]);
    write_volatile(
        addr_of_mut!((*dma).txtd_start),
        [
            link(0x0010_060d, 1 << 4, TXTD_IRQ_ACK, start.add(1) as u32),
            link(0x0010_060d, 0, TXTD_BASE + 0x0808, start.add(2) as u32),
            link(0x0010_060d, 0, TXTD_BASE + 0x0c08, start.add(3) as u32),
            link(0x0010_060d, 0, TXTD_BASE + 0x1008, start.add(4) as u32),
            link(0x0010_0605, 0, TXTD_BASE + 0x1408, 0),
        ],
    );
    // PHYTX_PKT_END is a 16-bit TLV. Event 4 is asserted by PHYRF at
    // the last TX sample. DMA copies both sample timestamps before
    // writing the complete TLV through the non-incrementing AMPI port.
    let end = addr_of_mut!((*dma).packet_end[0]);
    let tlv = addr_of_mut!((*dma).end_tlv[0]);
    write_volatile(tlv, (1 << 16) | (15 << 6) | (0x15 << 1));
    write_volatile(tlv.add(15), 1 << 17);
    write_volatile(
        addr_of_mut!((*dma).packet_end),
        [
            link(0x0011_060f, 1 << 13, TXFD_IRQ_STATUS, end.add(1) as u32),
            link(
                0x0080_2619,
                PHYRF_TX_TIMESTAMPS,
                tlv.add(1) as u32,
                end.add(2) as u32,
            ),
            link(
                0x0100_2649,
                tlv as u32,
                TXFD_PHY_STATE_ACK,
                end.add(3) as u32,
            ),
            // Exact stock `m3_fw.elf 0x2b120`: clear `PHYRF_IRQ_STATUS` event 4 (`1 << 4`)
            // as Link 3 of `DMAC0 ch 0` AFTER timestamps & `PHYTX_PKT_END` have committed.
            link(0x0010_0605, 1 << 4, PHYRF_IRQ_STATUS, 0),
        ],
    );

    // Restore stock `MACTX_PHY_ON` `TXFD` runtime controls (`m3_fw.elf 0x2281c..0x2285a`)
    // AFTER Q6's `apply_txfd_tx_ini` (`TXFD_BB_INIT_CTRL_9` overwrites `TXFD + 0x0e08` from
    // `0x1F40_0190` back down to `0x0780_0190`).
    let a8 = read_mmio(TXFD_RUNTIME_CTRL_A8);
    write_mmio(TXFD_RUNTIME_CTRL_A8, a8 | 0x01u32);
    let c8 = read_mmio(TXFD_RUNTIME_CTRL_08);
    write_mmio(TXFD_RUNTIME_CTRL_08, (c8 & 0x0000_FFFF) | 0x1F40_0000u32);
    let ec = read_mmio(TXFD_RUNTIME_CTRL_EC);
    write_mmio(TXFD_RUNTIME_CTRL_EC, (ec & !0xFFu32) | 0x01u32);
    write_mmio(TXFD_MAC_BASE + 0x28, 0x8100_0000);
    write_mmio(TXFD_MAC_BASE + 0x2c, 2);
    let ctrl = read_mmio(TXFD_BASE + 0xdf4);
    write_mmio(TXFD_BASE + 0xdf4, (ctrl & 0xff) | 0x100);
    write_mmio(PCSS_DMAC0_BASE + 0x44, 0);
    write_mmio(PCSS_DMAC4_BASE + 0x44, 0);
    write_mmio(DMAC0_ENABLE, 1);
    write_mmio(PCSS_DMAC4_BASE + 0x40, 1);
    // Initialize the six legacy TXTD descriptor slots before accepting packet events.
    for slot in 0..6 {
        let addr = TXTD_BASE + 0x414 + slot * 16;
        write_mmio(addr, (read_mmio(addr) & !0xff) | 2);
    }
    let mask = read_mmio(TXTD_BASE + 0x838);
    write_mmio(TXTD_BASE + 0x838, (mask & !0xfffff) | 0xffffe);
    // Pulse TX_ABORT to drop stale symbols before enabling the TX events.
    write_mmio(TXTD_BASE + 8, 1);
    write_mmio(TXTD_BASE + 8, 0);

    // The OFDM path programs TXFD first, then the TXTD symbol shape.
    // Channel 4 advances the per-symbol block independently of the FIFO.
    let global = read_mmio(PCSS_GLOBAL_CONFIG_L);
    let scale = if global & 3 == 0 {
        (global >> 6) & 3
    } else {
        3
    };
    write_volatile(addr_of_mut!((*dma).txtd_scale), scale);
    let gain = if scale == 2 { 0x01bd_01bd } else { 0x00f3_00f3 };
    let program = addr_of_mut!((*dma).ofdm_start);
    write_volatile(
        program,
        [
            0,
            0,
            scale,
            0,
            0,
            0,
            0xaaaa_aaab,
            0,
            0,
            0,
            gain,
            gain,
            0x0080_0080,
            0x0080_0080,
            0x0080_0080,
            0x0080_0080,
            0x0080_0080,
            0x0080_0080,
            0,
            0,
            1,
            0,
            0x148,
            0,
            0x84,
            0,
        ],
    );
    // Program ALL `TXTD` (`TXTD + 0x660`, `0x808..0x1408 = 0`) and `TXFD` (`TXFD + 0xfb0`)
    // configuration words FIRST, then fire `TXTD_IRQ_ACK = 1 << 4` and `TXFD_IRQ_STATUS = 1 << 4`
    // back-to-back (1 beat apart) so `TXTD` starts immediately ahead of `TXFD` without starving
    // for 37 AHB writes while `TXFD + 0xfb0` is still being copied.
    let fd_chain = addr_of_mut!((*dma).fd_chain[0]);
    let ofdm_start_chain = addr_of_mut!((*dma).ofdm_txtd_start[0]);
    write_volatile(
        addr_of_mut!((*dma).ofdm_config),
        link(
            0x00d0_0209,
            program as u32,
            TXTD_BASE + 0x660,
            ofdm_start_chain as u32,
        ),
    );
    write_volatile(
        addr_of_mut!((*dma).ofdm_txtd_start),
        [
            link(
                0x0010_060d,
                0,
                TXTD_BASE + 0x0808,
                ofdm_start_chain.add(1) as u32,
            ),
            link(
                0x0010_060d,
                0,
                TXTD_BASE + 0x0c08,
                ofdm_start_chain.add(2) as u32,
            ),
            link(
                0x0010_060d,
                0,
                TXTD_BASE + 0x1008,
                ofdm_start_chain.add(3) as u32,
            ),
            link(0x0010_060d, 0, TXTD_BASE + 0x1408, fd_chain as u32),
        ],
    );
    write_volatile(
        addr_of_mut!((*dma).fd_chain),
        [
            link(
                0x0100_0209,
                addr_of_mut!((*dma).ofdm_fd) as u32,
                TXFD_BASE + 0xfb0,
                fd_chain.add(1) as u32,
            ),
            link(0x0010_060d, 1 << 4, TXTD_IRQ_ACK, fd_chain.add(2) as u32),
            link(0x0010_0605, 1 << 4, TXFD_IRQ_STATUS, 0),
        ],
    );
    // Stock `TXFD + 0x1bf0` spatial/chain table initialization (`m3_fw.elf 0x2221e..0x222da` +
    // `0x230a2..0x230f8`): zeroed 1504-byte buffer with rotated chain IDs at byte
    // `0x48 + chain * 0x178 + user * 8 + 1` for `chain in 0..4`, `user in 0..37`.
    let sym_1bf0_ptr = addr_of_mut!((*dma).txfd_sym_1bf0) as *mut u8;
    let mut zi: usize = 0;
    while zi < 376 * 4 {
        write_volatile(sym_1bf0_ptr.add(zi), 0);
        zi += 1;
    }
    const CHAIN_ROT: [u8; 8] = [0, 2, 4, 6, 1, 3, 5, 7];
    let mut u: usize = 0;
    while u < 37 {
        let mut c: usize = 0;
        while c < 4 {
            write_volatile(
                sym_1bf0_ptr.add(0x48 + c * 0x178 + u * 8 + 1),
                CHAIN_ROT[(u + c) & 7],
            );
            c += 1;
        }
        u += 1;
    }
    // Stock `DMAC4 ch 4` per-symbol descriptor chains (`[0x5988]` for sym 0, `[0x59a0] -> [0x56d0]`
    // for sym 1..N, `m3_fw.elf 0x23e42..0x23e9a`, `0x24294..0x24306`, `0x39b78..0x39bc0`):
    // - `sym_desc` (`0x0021_821a`) auto-pauses ch 4 after sym 0 and raises `IRQ 189`.
    // - On `sym_idx == 0`, `handle_tx_sym_dma` switches ch 4 to `sym_desc_next` (`0x0021_820a`)
    //   -> `sym_1bf0_desc` (`0x0bc0_0219`, `TXFD + 0x1bf0`, 1504 B) -> `sym_desc_next` (auto-pause)
    //   and sets `TXFD_HE_SIGB_CFG[15:8] = 1` so `TXFD` receives per-symbol `0x1bf0` on sym 1..N.
    let sym = addr_of_mut!((*dma).sym_desc);
    let sym_next = addr_of_mut!((*dma).sym_desc_next);
    let sym_1bf0 = addr_of_mut!((*dma).sym_1bf0_desc);
    write_volatile(
        sym,
        link(
            0x0021_821a,
            addr_of_mut!((*dma).sym_params) as u32,
            TXFD_BASE + 0x1080,
            sym as u32,
        ),
    );
    write_volatile(
        sym_next,
        link(
            0x0021_820a,
            addr_of_mut!((*dma).sym_params) as u32,
            TXFD_BASE + 0x1080,
            sym_1bf0 as u32,
        ),
    );
    write_volatile(
        sym_1bf0,
        link(
            0x0bc0_0219,
            sym_1bf0_ptr as u32,
            TXFD_BASE + 0x1bf0,
            sym_next as u32,
        ),
    );
    write_mmio(TXTD_BASE + 0x30, 0xffff_fbce);
    write_mmio(TXTD_BASE + 0x48, 0xffdf_fff8);
    write_mmio(TXTD_IRQ_ACK, u32::MAX);
    write_mmio(PHYRF_BASE + 0x38, 0x1c0);
    write_mmio(PHYRF_IRQ_STATUS, 0x11);
    prepare_legacy_tx(coupled_secondary);
    dmac_load_channel(PCSS_DMAC0_BASE, 0, end);
    // Keep `DMAC4 ch 1` (unused in stock) and `DMAC4 ch 4` paused until non-CCK starts (`0x24320`/`0x387aa`).
    write_mmio(PCSS_DMAC4_BASE + 0x98, 0);
    write_mmio(PCSS_DMAC4_BASE + 0xe0, 0);
    dmac_load_channel(PCSS_DMAC4_BASE, 2, capture);
    dmac_load_channel(PCSS_DMAC0_BASE, 5, &routes);
    dmac_wait_channel_idle(PCSS_DMAC0_BASE, 5);

    // FIFO reads during PHY_ON can leave a level-triggered RD_HANG pending.
    // Route the FIFO to DMA before enabling error delivery. Keep the two
    // CPU polling timeouts out of the DMA path's interrupt mask.
    write_mmio(TXFD_BASE + 0x48, 0x004c_c004);
    write_mmio(TXFD_BASE + 0x4c, 0);
    write_mmio(TXFD_IRQ_STATUS, 1);
    systick::dsb();
    write_volatile(addr_of_mut!((*dma).active), 1);
}

#[cfg(feature = "ota_tx_1chain")]
unsafe fn prepare_legacy_tx(coupled_secondary: bool) {
    let dma = addr_of_mut!((*OTA_TX_ENGINE.as_ptr()).dma);
    let mode = read_mmio(TXFD_BASE + 0xe10);
    write_mmio(TXFD_BASE + 0xe10, mode & !0xff00_ff00);
    let df0 = read_mmio(TXFD_HE_SIGB_CFG) & !0xff00;
    write_mmio(TXFD_HE_SIGB_CFG, df0);
    write_volatile(addr_of_mut!((*dma).sym_idx), 0);
    write_volatile(addr_of_mut!((*dma).sym_params), [0, 0, 0x1121, 0]);
    write_mmio(TXTD_UNDERRUN_CLR, 1);
    let mask = read_mmio(TXTD_BASE + 0x838);
    write_mmio(TXTD_BASE + 0x838, mask & !1);
    // Stock `m3_fw.elf 0x366f2`: 2.4 GHz (`PHYB`) writes `(13 << 8) | 1` (`0x0d01`) to
    // `TXTD + 0x6ec` for ALL 2.4 GHz modes (CCK, OFDM, HT20); 5 GHz (`0x3672c`) leaves it untouched.
    if !coupled_secondary {
        write_mmio(TXTD_BASE + 0x6ec, (13 << 8) | 1);
    }
    write_mmio(TXTD_BASE + 0x6e4, 0);
    write_mmio(TXTD_BASE + 0x6e0, 0);
    let ctrl = read_mmio(TXFD_RUNTIME_CTRL_0C);
    write_mmio(TXFD_RUNTIME_CTRL_0C, (ctrl & 0xffff_0000) | 0x96);
    write_mmio(TXFD_BASE + 0x1080, 0);
    write_mmio(TXFD_BASE + 0x1088, 0x1121);
    if !coupled_secondary {
        write_mmio(PHYRF_BASE + 0x140, 0x0161_0000);
    }
}

/// Returns true while TX has gated `RXTD` (`RXTD_RX_DISABLE_CTRL = 0x00FF_0101`), so a
/// preempted priority-0x80 RX ISR (`IRQ 35`/`27`/`161`) never unmasks `RXTD_IRQ_MASK` mid-TX.
#[cfg(feature = "cck_rx")]
#[inline]
unsafe fn is_rxtd_gated_for_tx() -> bool {
    #[cfg(feature = "ota_tx_1chain")]
    {
        read_volatile(addr_of_mut!((*OTA_TX_ENGINE.as_ptr()).rxtd_gated_for_tx)) != 0
    }
    #[cfg(not(feature = "ota_tx_1chain"))]
    {
        false
    }
}

/// Stock `m3_fw.elf 0x3593c` DMAC abort/soft-reset (`+0x68 = 1`, wait `+0x48[7:0] == 0`,
/// `+0x68 = 0`, clear IRQ latches, re-enable): guarantees `DMAC4` / `DMAC0` can never stay
/// wedged mid-FIFO-read after `MAC_ABORT` (`0x2100`), CCK ACK, or `TXTD` underrun.
#[cfg(feature = "ota_tx_1chain")]
#[inline(never)]
unsafe fn dmac_abort_reset(dmac_base: u32) {
    write_mmio(dmac_base + 0x0068, 1);
    systick::dsb();
    let mut polls: u32 = 0;
    while polls < DMAC1_POLL_LIMIT {
        let s0 = read_mmio(dmac_base + 0x0048);
        let _s1 = read_mmio(dmac_base + 0x004C);
        let _s2 = read_mmio(dmac_base + 0x0050);
        let _s3 = read_mmio(dmac_base + 0x0054);
        if (s0 & 0xFF) == 0 {
            break;
        }
        polls += 1;
    }
    write_mmio(dmac_base + 0x0068, 0);
    write_mmio(dmac_base + 0x0058, 0);
    write_mmio(dmac_base + 0x005C, 0);
    write_mmio(dmac_base + 0x0044, 0);
    write_mmio(dmac_base + 0x0040, 1);
    systick::dsb();
}

#[cfg(feature = "ota_tx_1chain")]
#[inline(never)]
unsafe fn gate_rxtd_for_tx(coupled_secondary: bool) {
    // Exact stock `m3_fw.elf 0x362f8(1)` + `RODATA 0x1aec0 = [0xfe, 0xfc, 0xf0, 0x00]`:
    // write `RXTD_RX_DISABLE_CTRL` ONLY on master `PHYA0` (NEVER slave `PHYA1` `0x0032_8178`!)
    // using `((0xFF << (1 << bw)) & 0xFF) << 16 | 0x0101` (`0x00FE_0101` on 20 MHz, `0x0000_0101`
    // on 160 MHz), and only mask `PHYA1 RXTD_IRQ_MASK` on 160 MHz (`bw == 3`).
    let tx = OTA_TX_ENGINE.as_ptr();
    if read_volatile(addr_of_mut!((*tx).rxtd_gated_for_tx)) == 0 {
        let bw = (read_mmio(PCSS_GLOBAL_CONFIG_L) >> 2) & 3;
        let dis_mask = ((0xFFu32 << (1u32 << bw)) & 0xFF) << 16;
        write_volatile(addr_of_mut!((*tx).rxtd_gated_for_tx), 1);
        write_mmio(RXTD_RX_DISABLE_CTRL, dis_mask | 0x0101);
        write_mmio(RXTD_IRQ_MASK, 0xFFFF_FFFF);
        if coupled_secondary && bw == 3 {
            write_mmio(RXTD_IRQ_MASK + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
        }
        #[cfg(feature = "cck_rx")]
        {
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            let active = read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0
                || read_volatile(addr_of_mut!((*ofdm).in_rx_isr)) != 0;
            if active || coupled_secondary {
                // Halt `DMAC1 ch 1` & clear active FFT gate immediately BEFORE `TXTD` launches.
                write_mmio(DMAC1_DESC_BASE + 0x18, 0);
                write_mmio(RXTD_OFDM_CTRL_420, 0);
                // Exact stock `m3_fw.elf 0x37c0c..0x37c36` on 5 GHz (`PHYA0` ONLY, `+PHYA1`
                // only on 160 MHz; NEVER 2.4 GHz!): always pulse `RXTD` reset (`bit[1]`) before
                // `ofdm_config` launches `TXTD` (`0.5tx271` vs `0.5tx272` proved `bit[1]` drops
                // 5G `txtd_err` from 79% to <2%). When idle (`!active`), pulse ONLY `0x02`
                // (`RXTD` only — leaving `DEMF`/`ROBE`/`DMAC3` completely intact so
                // `ungate_rxtd_after_tx` skips heavy `restore_ofdm_rx_idle_state` & `DMAC3`
                // wait!); pulse `0x22`/`0x62` only when preempting an active RX.
                if coupled_secondary {
                    let sync_val = if !active {
                        0x02
                    } else if read_volatile(addr_of_mut!((*ofdm).sig_parsed)) != 0
                        && read_volatile(addr_of_mut!((*ofdm).pkt_end_sent)) == 0
                    {
                        0x22
                    } else {
                        0x62
                    };
                    write_volatile(addr_of_mut!((*ofdm).rxtd_needs_sw_rst), 1);
                    write_mmio(PCSS_PHY_STATE_SYNC, sync_val);
                    if bw == 3 {
                        write_mmio(PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE, sync_val);
                    }
                }
            }
        }
        systick::dsb();
    }
}

/// Exact stock `m3_fw.elf` `rxtd_sw::startRx(rxtd, do_sw_rst = 0)` (`0x4a330..0x4a5b0`)
/// register restore without pulsing `RXTD_SW_RST_CTRL` (`0x0012_8048`) or `PCSS_PHY_STATE_SYNC`:
/// restores `PHYRF_RX_CTRL_C4`, `RXTD + 0x00D8..0x00E4`, `RXTD_AGC_SNAP0/1`,
/// `RXTD_AGC_STATE_CLR0/1/2`, and all 22 `RXTD + 0x03D0..0x0424` search/AGC registers.
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn restore_rxtd_start_rx_regs(ofdm: *mut OfdmRxEngine) {
    let c4 = read_mmio(PHYRF_RX_CTRL_C4);
    write_mmio(PHYRF_RX_CTRL_C4, c4 & !0x0000_0F00u32);
    write_mmio(RXTD_AGC_STATE_CLR2, 0);
    let mut i = 0usize;
    while i < 4 {
        let val = read_volatile(addr_of_mut!((*ofdm).saved_rxtd_d8_e4[i]));
        write_mmio(RXTD_AGC_CTRL_D8 + (i as u32) * 4, val);
        i += 1;
    }
    write_mmio(
        RXTD_AGC_SNAP0,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_agc0)),
    );
    write_mmio(
        RXTD_AGC_SNAP1,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_agc1)),
    );
    write_mmio(
        RXTD_AGC_STATE_CLR0,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_428)) & 0xFFFF_0000u32,
    );
    write_mmio(
        RXTD_AGC_STATE_CLR1,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_430)) & 0xFF00_FFFFu32,
    );
    write_mmio(
        RXTD_OFDM_START_3D0,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_3d0)),
    );
    write_mmio(
        RXTD_OFDM_3D4,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_extra[0])),
    );
    write_mmio(
        RXTD_OFDM_SCHED_3D8,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_3d8)),
    );
    write_mmio(RXTD_OFDM_CFO_3DC, 0);
    write_mmio(RXTD_OFDM_CFO_3E0, 0);
    write_mmio(RXTD_OFDM_CFO_3E4, 0);
    write_mmio(RXTD_OFDM_CFO_3E8, 0);
    write_mmio(
        RXTD_OFDM_3EC,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_extra[1])),
    );
    write_mmio(
        RXTD_OFDM_3F0,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_extra[2])),
    );
    write_mmio(
        RXTD_OFDM_3F4,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_extra[3])),
    );
    write_mmio(
        RXTD_OFDM_3F8,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_extra[4])),
    );
    write_mmio(
        RXTD_OFDM_3FC,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_3fc)),
    );
    write_mmio(
        RXTD_OFDM_400,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_extra[5])),
    );
    write_mmio(
        RXTD_OFDM_404,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_404)),
    );
    write_mmio(
        RXTD_CCA_WINDOW_CFG,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_408)),
    );
    write_mmio(RXTD_OFDM_SFO_40C, 0);
    write_mmio(
        RXTD_OFDM_410,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_410)),
    );
    write_mmio(
        RXTD_OFDM_FSM_RST_414,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_extra[6])),
    );
    let cur_418 = read_mmio(RXTD_CCK_TIMING_418);
    write_mmio(RXTD_CCK_TIMING_418, (cur_418 & 0xFFFF_0000) | 0x0000_0028);
    write_mmio(
        RXTD_OFDM_41C,
        read_volatile(addr_of_mut!((*ofdm).saved_rxtd_extra[7])),
    );
    write_mmio(RXTD_OFDM_CTRL_420, 0);
    write_mmio(RXTD_OFDM_WIN_424, 0);
    write_mmio(RXTD_AGC_STATE_CLR2, 0);
}

/// Reset `ROBE4` defaults, reload `DMAC3 ch 0/1/3/4`, and clear `DEMFRONT` start latches.
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn reload_ofdm_dmac3_and_robe4(ofdm: *mut OfdmRxEngine, coupled: bool) {
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[0]), 0x0000_0030);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[1]), 0x1001_010B);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[2]), 0x0001_0003);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[3]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[4]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[5]), 0x0018_0000);
    dmac_load_channel(PCSS_DMAC3_BASE, 0, addr_of_mut!((*ofdm).d3_desc_ch0[0]));
    dmac_load_channel(PCSS_DMAC3_BASE, 1, addr_of_mut!((*ofdm).d3_desc_ch1[0]));
    dmac_load_channel(PCSS_DMAC3_BASE, 3, addr_of_mut!((*ofdm).d3_desc_ch3[0]));
    dmac_wait_channel_idle(PCSS_DMAC3_BASE, 4);
    dmac_load_channel(PCSS_DMAC3_BASE, 4, addr_of_mut!((*ofdm).d3_desc_ch4));
    let d388 = read_mmio(DEMFRONT_PKT_START_388);
    write_mmio(DEMFRONT_PKT_START_388, d388 & !0xFFu32);
    let d4b8 = read_mmio(DEMFRONT_PKT_4B8);
    write_mmio(DEMFRONT_PKT_4B8, d4b8 & !0xFFu32);
    if coupled {
        let s388 = read_mmio(DEMFRONT_PKT_START_388 + COUPLED_PHY_STRIDE);
        write_mmio(DEMFRONT_PKT_START_388 + COUPLED_PHY_STRIDE, s388 & !0xFFu32);
        let s4b8 = read_mmio(DEMFRONT_PKT_4B8 + COUPLED_PHY_STRIDE);
        write_mmio(DEMFRONT_PKT_4B8 + COUPLED_PHY_STRIDE, s4b8 & !0xFFu32);
    }
}

/// Restore idle `RXTD` search/AGC registers (`rxtd_sw::startRx`), `DMAC3 ch 0/1/3`,
/// `DEMFRONT` start latches, and `ROBE4` defaults WITHOUT pulsing `PCSS_PHY_STATE_SYNC`
/// or `RXTD_SW_RST_CTRL`. Safe to call while `RXTD` is gated during active TX (post-launch)
/// so `RXTD` never stays locked in mid-packet AGC state (`delta(RX_clear) == delta(Cycle)`)
/// and is immediately spotless for the 16 us SIFS ACK window upon `ungate_rxtd_after_tx`.
#[cfg(all(feature = "cck_rx", feature = "ota_tx_1chain"))]
unsafe fn restore_ofdm_rx_idle_state(ofdm: *mut OfdmRxEngine, coupled: bool) {
    write_mmio(DMAC1_DESC_BASE + 0x18, 0);
    write_mmio(ROBE4_SIG_CTRL_4020, 0);
    write_mmio(ROBE4_CFG_4050, 0);
    write_mmio(ROBE4_CFG_4054, 0);
    reload_ofdm_dmac3_and_robe4(ofdm, coupled);
    restore_rxtd_start_rx_regs(ofdm);
    write_mmio(RXTD_FFT_COMMIT_38, 0);
    write_mmio(RXTD_SW_RST_CTRL, 0);
    write_mmio(ROBE_DESC_RST0, 0);
    write_mmio(ROBE_DESC_RST1, 0);
    let r2_st = read_mmio(ROBE2_STATUS_CTRL);
    write_mmio(ROBE2_STATUS_CTRL, r2_st & !0x00FF_0000u32);
    write_mmio(ROBE2_IRQ_STATUS, 0x0000_0078u32);
    write_mmio(DEMFRONT_IRQ_STATUS, 0x0000_0005u32);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_OFDM_SYM);
    Nvic::clear_pending_irq(NVIC_IRQ_DEMF_FFT_SYM);
    Nvic::clear_pending_irq(NVIC_IRQ_ROBE_SIG0);
    write_volatile(addr_of_mut!((*ofdm).training_ready), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_active), 0);
    write_volatile(addr_of_mut!((*ofdm).sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).rxtd_sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_aux_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).sig_parsed), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_stage), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_short_gi), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_mcs), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_ldpc), 0);
    write_volatile(addr_of_mut!((*ofdm).lsig_capture[0]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_ready), 0);
    write_volatile(addr_of_mut!((*ofdm).payload_queued), 0);
    write_volatile(addr_of_mut!((*ofdm).waiting_for_lsig), 0);
    write_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig), 0);
    write_volatile(addr_of_mut!((*ofdm).cur_ppdu_is_post_tx), 0);
    systick::dsb();
}

/// Ultra-fast post-TX-launch marker (`< 0.02 us`, zero MMIO / zero DMAC wait inside `IRQ 187`
/// so `MACTX_L_SIG_A` and 4 us `IRQ 189` `TX_SYM_DMA` are never starved): flags
/// `tx_preempted_ofdm = 1` + `rx_needs_recovery = 1` so full `0x4F` close + `0x60` +
/// `restore_ofdm_rx_idle_state()` runs cleanly in `ungate_rxtd_after_tx()` post-`0x715`.
#[cfg(feature = "ota_tx_1chain")]
#[inline(never)]
unsafe fn quiesce_interrupted_rx_after_tx_launch() {
    #[cfg(feature = "cck_rx")]
    {
        let ofdm = OFDM_RX_ENGINE.as_ptr();
        if read_volatile(addr_of_mut!((*ofdm).in_rx_isr)) != 0
            || read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0
        {
            write_volatile(addr_of_mut!((*ofdm).tx_preempted_ofdm), 1);
            write_volatile(addr_of_mut!((*ofdm).rx_needs_recovery), 1);
        }
        let cck = CCK_RX_ENGINE.as_ptr();
        if read_volatile(addr_of_mut!((*cck).cck_sync_armed)) != 0
            && read_volatile(addr_of_mut!((*cck).cck_sync_armed)) != 8
        {
            write_volatile(addr_of_mut!((*cck).cck_sync_armed), 0);
        }
    }
}

#[cfg(feature = "ota_tx_1chain")]
#[inline(never)]
unsafe fn ungate_rxtd_after_tx(coupled_secondary: bool) {
    // Match stock `m3_fw.elf 0x4ae18`, `0x4e75e`, & `0x362f8(0)`: close any TX-preempted OFDM RX
    // (`0x4F` + `0x60` + `restore_ofdm_rx_idle_state` when `in_rx_isr == 0`), clear stale RXTD/
    // DEMFRONT/ROBE2 latches, restore canonical `RXTD_IRQ_MASK`, and ungate `PHYA0` `RXTD`.
    let tx = OTA_TX_ENGINE.as_ptr();
    if read_volatile(addr_of_mut!((*tx).rxtd_gated_for_tx)) != 0 {
        let bw = (read_mmio(PCSS_GLOBAL_CONFIG_L) >> 2) & 3;
        let is_bw160 = coupled_secondary && bw == 3;
        let mask = if read_volatile(addr_of_mut!((*tx).has_canonical_rxtd_mask)) != 0 {
            read_volatile(addr_of_mut!((*tx).canonical_rxtd_irq_mask))
        } else if coupled_secondary {
            0xFFFF_F7E5
        } else {
            0xFFFF_F6E5
        };
        write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
        write_mmio(RXTD_IRQ_STATUS, 0xFFFF_FFFF);
        #[cfg(feature = "cck_rx")]
        {
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            let mut restored_rxtd = false;
            let mut did_preempt = false;
            let open_ampi_rx = read_volatile(addr_of_mut!((*ofdm).sig_parsed)) != 0
                && read_volatile(addr_of_mut!((*ofdm).pkt_end_sent)) == 0;
            if read_volatile(addr_of_mut!((*ofdm).tx_preempted_ofdm)) != 0 || open_ampi_rx {
                did_preempt = true;
                write_volatile(addr_of_mut!((*ofdm).tx_preempted_ofdm), 0);
                let pc = read_volatile(addr_of_mut!((*ofdm).tx_preempt_cnt)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).tx_preempt_cnt), pc);
                if open_ampi_rx {
                    dmac_wait_channel_idle(PCSS_DMAC3_BASE, 3);
                    write_volatile(addr_of_mut!((*ofdm).pkt_end_tlv[1]), 0x0000_0008);
                    dmac_trigger_channel(PCSS_DMAC3_BASE, 4);
                    dmac_wait_channel_idle(PCSS_DMAC3_BASE, 4);
                    write_volatile(addr_of_mut!((*ofdm).pkt_end_sent), 1);
                    write_volatile(addr_of_mut!((*ofdm).sig_parsed), 0);
                    write_volatile(addr_of_mut!((*ofdm).ofdm_active), 0);
                    // Let all 34 words of `0x4F PHYRX_PKT_END` drain out of `ROBE_AMPI_TLV_FIFO`
                    // over AMPI to `WMAC` BEFORE `PCSS_PHY_STATE_SYNC = 0x60` resets `ROBE`
                    // (`#856`/`#858` `flush=0x09` / `txfd=0x0104` fix!).
                    busy_delay_ticks(160);
                }
                write_mmio(PCSS_PHY_STATE_SYNC, 0x60);
                if is_bw160 {
                    write_mmio(PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE, 0x60);
                }
                write_mmio(ROBE2_IRQ_STATUS, u32::MAX);
                systick::dsb();
                restore_ofdm_rx_idle_state(ofdm, is_bw160);
                if read_volatile(addr_of_mut!((*ofdm).in_rx_isr)) == 0 {
                    write_volatile(addr_of_mut!((*ofdm).rx_needs_recovery), 0);
                }
                restored_rxtd = true;
            }
            let needs_sw_rst = read_volatile(addr_of_mut!((*ofdm).rxtd_needs_sw_rst)) != 0;
            if !restored_rxtd && read_volatile(addr_of_mut!((*ofdm).armed)) != 0 {
                // Idle 5 GHz TX only pulsed `0x02` (`RXTD` only), leaving `DEMF`/`ROBE`/`DMAC3`
                // untouched, so fast `restore_rxtd_start_rx_regs()` (~1.5 us, zero `DMAC3` wait)
                // suffices before releasing `RXTD_SW_RST`!
                restore_rxtd_start_rx_regs(ofdm);
            }
            // Pair `gate_rxtd_for_tx()`'s 5 GHz `PCSS_PHY_STATE_SYNC = 0x22 / 0x62` (bit 1 = RXTD
            // reset) with stock `rxtd_sw::startRx(do_sw_rst = 1)` (`0x4a5b2..0x4a5c2`: strictly
            // AFTER `restore_rxtd_start_rx_regs()` on `PHYA0` ONLY — NEVER 2.4 GHz!) while
            // `RXTD_RX_DISABLE_CTRL` & `RXTD_IRQ_MASK` are still gated, then W1C reset-edge
            // latches + clear NVIC pending BEFORE ungating so `RXTD_SW_RST` never triggers a
            // phantom `IRQ 35`/`IRQ 27`.
            if coupled_secondary && (did_preempt || needs_sw_rst) {
                write_mmio(RXTD_SW_RST_CTRL, 1);
                systick::dsb();
                write_mmio(RXTD_SW_RST_CTRL, 0);
                systick::dsb();
                write_volatile(addr_of_mut!((*ofdm).rxtd_needs_sw_rst), 0);
                let rc = read_volatile(addr_of_mut!((*ofdm).rxtd_sw_rst_cnt)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).rxtd_sw_rst_cnt), rc);
                write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
                write_mmio(RXTD_IRQ_STATUS, 0xFFFF_FFFF);
            }
            // Clear stale RX latches (stock `0x35`, omitting `bit[3]=0x08` next-symbol commit
            // strobe while idle!) and NVIC pending bits BEFORE ungating `RXTD`.
            write_mmio(DEMFRONT_IRQ_STATUS, 0x0000_0035u32);
            write_mmio(ROBE2_IRQ_STATUS, 0x0000_0078u32);
            for irq in [
                24,
                NVIC_IRQ_RXTD_ABORT,
                NVIC_IRQ_RXTD_OFDM_DET,
                NVIC_IRQ_RXTD_CCK,
                NVIC_IRQ_RXTD_PKT_START,
                NVIC_IRQ_RXTD_OFDM_SYM,
                NVIC_IRQ_DEMF_FFT_SYM,
                NVIC_IRQ_ROBE_SIG0,
            ] {
                Nvic::clear_pending_irq(irq);
            }
        }
        write_mmio(RXTD_IRQ_MASK, mask);
        let gctrl = read_mmio(RXTD_GLOBAL_CTRL);
        if (gctrl & 0xFF) == 0 {
            write_mmio(RXTD_GLOBAL_CTRL, (gctrl & !0xFFu32) | 1);
        }
        write_volatile(addr_of_mut!((*tx).rxtd_gated_for_tx), 0);
        write_mmio(RXTD_RX_DISABLE_CTRL, 0x00FF_0000);
        if is_bw160 {
            write_mmio(RXTD_IRQ_EV_STAT + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
            write_mmio(RXTD_IRQ_STATUS + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
            write_mmio(RXTD_IRQ_MASK + COUPLED_PHY_STRIDE, mask);
        }
        systick::dsb();
    }
}

#[cfg(feature = "ota_tx_1chain")]
unsafe fn reset_legacy_tx(coupled_secondary: bool, is_abort: bool) {
    let tx = OTA_TX_ENGINE.as_ptr();
    write_mmio(PCSS_DMAC0_BASE + 0x80, 0);
    write_mmio(PCSS_DMAC0_BASE + 0xe0, 0);
    write_mmio(PCSS_DMAC0_BASE + 0xf8, 0);
    write_mmio(PCSS_DMAC4_BASE + 0x98, 0);
    write_mmio(PCSS_DMAC4_BASE + 0xb0, 0);
    write_mmio(PCSS_DMAC4_BASE + 0xe0, 0);
    write_mmio(PCSS_DMAC4_BASE + 0x110, 0);
    write_mmio(PCSS_DMAC4_BASE + 0x128, 0);
    // Match stock `m3_fw.elf 0x4daa0 -> 0x3593c`: soft-reset `DMAC4` on abort or busy (and
    // `DMAC0` only if stuck busy) before `PCSS_PHY_STATE_SYNC = 0x715` resets `TXFD` out from
    // underneath an armed `TXFD_MAC_TLV_FIFO` channel (prevents the permanent `DMAC4` lockup
    // seen on `phy55`/`phy57`/`phy59`).
    if is_abort || (read_mmio(PCSS_DMAC4_BASE + 0x0048) & 0xFF) != 0 {
        dmac_abort_reset(PCSS_DMAC4_BASE);
    }
    if (read_mmio(PCSS_DMAC0_BASE + 0x0048) & 0xFF) != 0 {
        dmac_abort_reset(PCSS_DMAC0_BASE);
    }
    Nvic::clear_pending_irq(NVIC_IRQ_TXFD_USER_ACK);
    Nvic::clear_pending_irq(NVIC_IRQ_TX_PHY_DESC);
    Nvic::clear_pending_irq(NVIC_IRQ_TX_SYM_DMA);
    Nvic::clear_pending_irq(NVIC_IRQ_TX_LSIG_B);
    Nvic::clear_pending_irq(NVIC_IRQ_PHYRF_PKT_END);
    write_mmio(TXTD_BASE + 8, 1);
    write_mmio(TXTD_BASE + 8, 0);
    // Gate the MAC interface while flushing the completed PPDU.
    let mask = if read_volatile(addr_of_mut!((*tx).has_canonical_txfd_mask)) != 0 {
        read_volatile(addr_of_mut!((*tx).canonical_txfd_irq_mask))
    } else {
        read_mmio(TXFD_IRQ_MASK)
    };
    let mpi = read_mmio(TXFD_MAC_CMD_CTRL);
    let fifo = read_mmio(TXFD_MAC_BASE + 0xf8);
    write_mmio(TXFD_IRQ_MASK, !(1 << 8));
    write_mmio(TXFD_MAC_CMD_CTRL, mpi & !0xff);
    write_mmio(TXFD_MAC_BASE + 0xf8, fifo & !0xff00);
    write_mmio(TXFD_MAC_TX_DONE_ACK, 0x0101_0101);
    // PCSS core resets for PHYRF TX digital FSM, TXTD, TXFD, MPI, TXBFER, and CBF (`0x715`).
    // Always include bit 0 (`PHYRF`) on normal completion as well as abort: `#87` proved
    // `0x714` left PHYRF/TXTD desynchronized on every even OFDM packet (`26/26` fail after
    // `0x714` vs `26/26` clean completion after `0x715`).
    write_mmio(PCSS_PHY_STATE_SYNC, 0x715);
    if coupled_secondary {
        let is_bw160 = ((read_mmio(PCSS_GLOBAL_CONFIG_L) >> 2) & 3) == 3;
        write_mmio(
            PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE,
            if is_bw160 { 0x715 } else { 0x600 },
        );
    }
    systick::dsb();
    write_mmio(TXFD_IRQ_STATUS, !(1 << 8));

    write_mmio(TXTD_IRQ_ACK, u32::MAX);
    write_mmio(PHYRF_IRQ_STATUS, (1 << 18) | (1 << 13) | (1 << 10) | 0x11);
    prepare_legacy_tx(coupled_secondary);
    let dma = addr_of_mut!((*tx).dma);
    write_volatile(addr_of_mut!((*dma).phy[0]), 0);
    write_volatile(addr_of_mut!((*dma).common[0]), 0);
    write_volatile(addr_of_mut!((*dma).lsig_b[0]), 0);
    write_volatile(addr_of_mut!((*dma).ht_sig[0]), 0);
    // Keep `DMAC4 ch 4` paused until `handle_tx_phy_desc` sees `mode != 1` (`m3_fw.elf 0x3640a`).
    write_mmio(PCSS_DMAC4_BASE + 0xe0, 0);
    dmac_load_channel(PCSS_DMAC4_BASE, 2, addr_of_mut!((*dma).capture[0]));
    write_mmio(TXFD_IRQ_MASK, mask);
    write_mmio(TXFD_MAC_CMD_CTRL, (mpi & !0xff) | 1);
    write_mmio(TXFD_MAC_BASE + 0xf8, (fifo & !0xff00) | 0x100);
    systick::dsb();
    // Ungate `RXTD` at the END of `reset_legacy_tx()` (strictly AFTER `PCSS_PHY_STATE_SYNC = 0x715`
    // and `TXFD_MAC_CMD_CTRL` restore, with ZERO 5 us busy-wait): keeps the `TXFD` blind window
    // minimal (eliminating `0.5tx170`'s `TXPCU = 0x0400_028b` regression) while keeping `RXTD`
    // gated through `0x715` + `prepare_legacy_tx()` so zero TX-tail self-echo leaks into SIFS!
    ungate_rxtd_after_tx(coupled_secondary);
    Nvic::clear_pending_irq(NVIC_IRQ_TXFD_ERROR);
    Nvic::enable_irq(NVIC_IRQ_TXFD_ERROR);
}

/// Clean-room M3-initiated TX abort helper (used by `DUALTIMER0` Tier 1 watchdog):
/// 1. If `MAC_ABORT` (`BIT(8)`) is already latched, reset TX cores (`DMAC4` abort reset + `0x715`
///    + ungate `RXTD`), W1C `0x2100`, and deliver `PHYTX_ABORT_ACK` (`0x0003_0026`).
/// 2. Otherwise, send live `PHYTX_ABORT_REQUEST` + `PHYTX_RF_ONLY_ABORT` FIRST while `TXFD`/MPI is
///    still in-packet (resetting `TXFD` before sending caused `TXFD` to drop the TLV and wedge
///    `WMAC TXPCU` in `0x0400_028b` in `#119`!), poll up to 7.0 us (`0x1180` SysTick cycles) for
///    `WMAC`'s `BIT(8)` `MAC_ABORT`, then run `reset_legacy_tx(coupled, true)` and deliver
///    `PHYTX_ABORT_ACK` if `BIT(8)` arrived.
#[cfg(feature = "ota_tx_1chain")]
unsafe fn abort_tx_live_then_reset(coupled: bool, pre_rst_status: u32) {
    let mut mac_aborted = (pre_rst_status & (1 << 8)) != 0;
    if !mac_aborted {
        send_phy_state_ack(PHYTX_ABORT_REQUEST);
        send_phy_state_ack(PHYTX_RF_ONLY_ABORT);
        // Wait up to 7.0 us (4,480 M3 cycles @ 640 MHz, bounded for emulator safety) for `WMAC`
        // to receive `PHYTX_ABORT_REQUEST` over AMPI and assert `MAC_ABORT` (`BIT(8)`).
        let start = read_mmio(systick::SYST_CVR_ADDR);
        let mut iters: u32 = 0;
        while iters < 0x2300 {
            if (read_mmio(TXFD_IRQ_STATUS) & (1 << 8)) != 0 {
                mac_aborted = true;
                break;
            }
            let now = read_mmio(systick::SYST_CVR_ADDR);
            if (start.wrapping_sub(now) & 0x00FF_FFFF) >= 0x1180 {
                break;
            }
            core::hint::spin_loop();
            iters += 1;
        }
    }
    reset_legacy_tx(coupled, true);
    if mac_aborted || (read_mmio(TXFD_IRQ_STATUS) & (1 << 8)) != 0 {
        write_mmio(TXFD_IRQ_STATUS, 0x2100);
        systick::dsb();
        send_phy_state_ack(PHYTX_ABORT_ACK);
    }
}

#[cfg(feature = "ota_tx_1chain")]
unsafe fn finish_aborted_tx(status: u32) {
    let tx = OTA_TX_ENGINE.as_ptr();
    let st = BASEBAND_STATE.as_ptr();
    write_mmio(TXFD_IRQ_STATUS, 0x2100);
    disarm_tx_wdog();
    let dma_active = read_volatile(addr_of_mut!((*tx).dma.active)) != 0;
    let coupled_secondary = read_volatile(addr_of_mut!((*tx).coupled)) != 0;
    if dma_active {
        reset_legacy_tx(coupled_secondary, true);
    } else {
        ungate_rxtd_after_tx(coupled_secondary);
    }
    if status & (1 << 8) != 0 {
        // Match stock `m3_fw.elf 0x4d874`: W1C `0x2100` (`PKT_DONE | MAC_ABORT`) again after
        // reset and immediately before `PHYTX_ABORT_ACK` so no stale status bit survives.
        write_mmio(TXFD_IRQ_STATUS, 0x2100);
        systick::dsb();
        Nvic::clear_pending_irq(NVIC_IRQ_TXFD_MAC_ABORT);
        send_phy_state_ack(PHYTX_ABORT_ACK);
    }
    let aborts = read_volatile(addr_of_mut!((*tx).tx_abort_cnt));
    write_volatile(addr_of_mut!((*tx).tx_abort_cnt), aborts.wrapping_add(1));
    write_volatile(addr_of_mut!((*tx).last_txfd_abort_status), status);
    write_volatile(addr_of_mut!((*tx).tx_in_flight), 0);
    write_volatile(addr_of_mut!((*tx).tx_abort_sent), 0);
    write_volatile(addr_of_mut!((*tx).tx_storm_streak), 0);
    write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
}

#[cfg(feature = "ota_tx_1chain")]
unsafe fn program_tx_ofdm_or_ht20(dma: *mut TxPhyDma, is_ht: bool, short_gi: bool, num_ltf: u32) {
    // Stock `m3_fw.elf` `0x1b020` / `0x1c2a8` (mode 0) vs `0x1c370` (mode 2 HT20 1SS/2SS):
    // program `TXFD + 0xfb0` symbol sequence + `TXTD + 0x540/+0x580` CP/IFFT timing (`0x18290` vs
    // `0x182f0..0x183c0`, `0x3c5f4` 1SS 24-word vs `0x3c780` 2SS 28-word with `entry[4]` HT-LTF)
    // on `DMAC0 ch 5` (proven `TXTD_0828 == 0` across 229+ OFDM beacons).
    let fd = addr_of_mut!((*dma).ofdm_fd);
    if is_ht {
        write_volatile(
            addr_of_mut!((*dma).txtd_sym_p0),
            [
                0x00a0_0060,
                0x0101_0102,
                0x0000_0101,
                0,
                0x00a0_0060,
                0x0101_0102,
                0x0000_0101,
                0,
                0x00a0_0060,
                0x0101_0102,
                0x0100_0101,
                0,
                0x00a0_0000,
                0x0201_0100,
                0x0101_0101,
                0,
            ],
        );
        let data_cp = if short_gi { 0x0090_0070 } else { 0x00a0_0060 };
        let next = addr_of_mut!((*dma).txtd_sym_chain[1]) as u32;
        write_volatile(addr_of_mut!((*dma).txtd_sym_chain[0].ctrl), 0x0080_0209);
        write_volatile(addr_of_mut!((*dma).txtd_sym_chain[0].next_desc), next);
        if num_ltf >= 2 {
            // Exact stock `m3_fw.elf 0x3c780..0x3c7ca` + `0x4b0182f0`/`0x4b018360` `entry[4..=6]`:
            // insert extra HT-LTF entry (`0x0201_0002 | ((num_ltf - 1) << 8)`) for 2SS `MCS 8..15`.
            let ltf_rep = if num_ltf == 3 {
                3
            } else {
                (num_ltf - 1) & 0xff
            };
            write_volatile(
                addr_of_mut!((*dma).txtd_sym_p1),
                [
                    0x00a0_0060,
                    0x0201_0002 | (ltf_rep << 8),
                    0x0101_0101,
                    0,
                    0x00a0_0060,
                    0x0201_0102,
                    0x0001_0101,
                    0,
                    data_cp,
                    0x0201_0002,
                    0x0000_0101,
                    0,
                ],
            );
            write_volatile(addr_of_mut!((*dma).txtd_sym_chain[1].ctrl), 0x0060_0201);
        } else {
            write_volatile(
                addr_of_mut!((*dma).txtd_sym_p1),
                [
                    0x00a0_0060,
                    0x0201_0102,
                    0x0001_0101,
                    0,
                    data_cp,
                    0x0201_0002,
                    0x0000_0101,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
            );
            write_volatile(addr_of_mut!((*dma).txtd_sym_chain[1].ctrl), 0x0040_0201);
        }
        write_volatile(addr_of_mut!((*dma).txtd_sym_chain[1].next_desc), 0);
        // Launch `DMAC0 ch 5` BEFORE writing `ofdm_fd` so TXTD symbol timing DMA overlaps CPU writes.
        dmac_wait_channel_idle(PCSS_DMAC0_BASE, 5);
        dmac_load_channel(PCSS_DMAC0_BASE, 5, addr_of_mut!((*dma).txtd_sym_chain[0]));
        write_volatile(addr_of_mut!((*fd)[4]), 0x0604_0302);
        write_volatile(addr_of_mut!((*fd)[5]), 0x1609_0807);
        let ht_seq: [u32; 9] = [0x20, 0x320, 0x11, 0x348, 0x22, 0x4b0, 0x0b, 0x730, 0x3f];
        let mut idx = 0usize;
        while idx < ht_seq.len() {
            write_volatile(addr_of_mut!((*fd)[8 + idx]), ht_seq[idx]);
            idx += 1;
        }
    } else {
        write_volatile(
            addr_of_mut!((*dma).txtd_sym_p0),
            [
                0x00a0_0060,
                0x0001_0102,
                0x0000_0101,
                0,
                0x00a0_0060,
                0x0001_0002,
                0x0000_0101,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
        );
        write_volatile(addr_of_mut!((*dma).txtd_sym_chain[0].ctrl), 0x0040_0201);
        write_volatile(addr_of_mut!((*dma).txtd_sym_chain[0].next_desc), 0);
        // Launch `DMAC0 ch 5` BEFORE writing `ofdm_fd` so TXTD symbol timing DMA overlaps CPU writes.
        dmac_wait_channel_idle(PCSS_DMAC0_BASE, 5);
        dmac_load_channel(PCSS_DMAC0_BASE, 5, addr_of_mut!((*dma).txtd_sym_chain[0]));
        write_volatile(addr_of_mut!((*fd)[4]), 0x0504_0302);
        write_volatile(addr_of_mut!((*fd)[5]), 0x16);
        let ofdm_seq: [u32; 9] = [0x20, 0x320, 0x11, 0x348, 0x0b, 0x370, 0x3f, 0, 0];
        let mut idx = 0usize;
        while idx < ofdm_seq.len() {
            write_volatile(addr_of_mut!((*fd)[8 + idx]), ofdm_seq[idx]);
            idx += 1;
        }
    }
    let mut ch5_polls: u32 = 0;
    while ch5_polls < DMAC1_POLL_LIMIT {
        if (read_mmio(PCSS_DMAC0_BASE + 0x0080 + 5 * 0x18) & 1) == 0 {
            break;
        }
        ch5_polls += 1;
    }
    dmac_wait_channel_idle(PCSS_DMAC0_BASE, 5);
}

#[cfg(feature = "ota_tx_1chain")]
unsafe fn handle_tx_phy_desc(dma: *mut TxPhyDma, start: bool, coupled_secondary: bool) {
    let tx = OTA_TX_ENGINE.as_ptr();
    let phy1 = read_volatile(addr_of_mut!((*dma).phy[1]));
    let phy2 = read_volatile(addr_of_mut!((*dma).phy[2]));
    let phy3 = read_volatile(addr_of_mut!((*dma).phy[3]));
    let mode = ((phy1 >> 21) | (phy2 << 11)) & 0xf;
    let short_gi = ((phy3 >> 11) & 3) != 0;

    if start {
        gate_rxtd_for_tx(coupled_secondary);
        write_volatile(addr_of_mut!((*tx).last_tx_mode), mode);
        write_volatile(addr_of_mut!((*tx).last_phy_w1), phy1);
        write_volatile(addr_of_mut!((*tx).last_phy_w2), phy2);
        write_volatile(addr_of_mut!((*tx).last_sym_idx), 0);
        #[cfg(not(feature = "cck_rx"))]
        crate::pcss_ipc::update_ota_tx_phy_desc_xray_pdmem(phy1, phy2);
        // `capture[10]` raises `IRQ 187` only after `capture[6..10]` finish; confirm idle defensively.
        dmac_wait_channel_idle(PCSS_DMAC4_BASE, 2);
        // Arm END before a short response reaches the last sample.
        dmac_load_channel(PCSS_DMAC0_BASE, 0, addr_of_mut!((*dma).packet_end[0]));
        let mask = read_mmio(PHYRF_IRQ_MASK);
        write_mmio(PHYRF_IRQ_MASK, mask & !(1 << 4));
        if mode == 1 {
            let cck = read_volatile(addr_of_mut!((*tx).tx_cck_starts)).wrapping_add(1);
            write_volatile(addr_of_mut!((*tx).tx_cck_starts), cck);
            if !coupled_secondary {
                write_mmio(TXTD_BASE + 0x6ec, (13 << 8) | 1);
            }
            write_mmio(TXFD_IRQ_STATUS, 1 << 3);
            dmac_load_channel(PCSS_DMAC4_BASE, 7, addr_of_mut!((*dma).lsig_capture));
            dmac_load_channel(PCSS_DMAC0_BASE, 4, addr_of_mut!((*dma).txtd_start[0]));
            dmac_load_channel(PCSS_DMAC4_BASE, 2, addr_of_mut!((*dma).capture[11]));
            // Match stock `m3_fw.elf 0x3877c..0x38784` (`[0x56b8]`): immediate single W1C of
            // `TXFD_IRQ_STATUS` `BIT(4)` with zero polling latency.
            write_mmio(TXFD_IRQ_STATUS, 1 << 4);
            quiesce_interrupted_rx_after_tx_launch();
        } else {
            let is_ht = mode == 2;
            if is_ht {
                let ht = read_volatile(addr_of_mut!((*tx).tx_ht_starts)).wrapping_add(1);
                write_volatile(addr_of_mut!((*tx).tx_ht_starts), ht);
            } else {
                let ofdm = read_volatile(addr_of_mut!((*tx).tx_ofdm_starts)).wrapping_add(1);
                write_volatile(addr_of_mut!((*tx).tx_ofdm_starts), ofdm);
            }
            // Arm `DMAC4 ch 2` (`L_SIG_A` -> `USER_DESC_COMMON` [+ `HT_SIG`]) STRICTLY BEFORE
            // W1C-acking `TXFD_IRQ_STATUS = 1 << 3` (`PHY_DESC`), so `TXFD` can never release
            // `MACTX_L_SIG_A` while `DMAC4 ch 2` is still stopped during `program_tx_ofdm_or_ht20()`
            // (`0.5tx273` `#772`: `ofdm=222` vs `lsig_a=198`).
            let ch2_desc = if is_ht {
                addr_of_mut!((*dma).ht_capture[0])
            } else {
                addr_of_mut!((*dma).lsig_a_capture)
            };
            dmac_load_channel(PCSS_DMAC4_BASE, 2, ch2_desc);
            systick::dsb();
            // Stock `m3_fw.elf 0x37d28..0x37e88` / `0x3cb54..0x3cc56` / `0x3d000..0x3d11a`:
            // clear `PHY_DESC` IRQ (`1<<3`) and `TXFD + 0xdb0[15:8] = 0`, apply `TXFD + 0xfa0`
            // status byte (`ofdm_start[18]` & gain table), and keep `TXTD + 0x6ec = 0x0d01` on 2G.
            write_mmio(TXFD_IRQ_STATUS, 1 << 3);
            let db0 = read_mmio(TXFD_BASE + 0xdb0);
            write_mmio(TXFD_BASE + 0xdb0, db0 & !0xff00);
            let fa0_b0 = read_mmio(TXFD_BASE + 0xfa0) & 0xff;
            write_volatile(addr_of_mut!((*tx).last_txfd_fa0), fa0_b0);
            let scale = read_volatile(addr_of_mut!((*dma).txtd_scale));
            let gain16 = if fa0_b0 == 1 {
                if is_ht {
                    match scale {
                        1 => 0x01ba,
                        2 => 0x019c,
                        _ => 0x01a0,
                    }
                } else {
                    match scale {
                        1 => 0x019c,
                        2 => 0x018d,
                        _ => 0x01a0,
                    }
                }
            } else if scale == 2 {
                0x01bd
            } else {
                0x00f3
            };
            let gain32 = gain16 | (gain16 << 16);
            write_volatile(addr_of_mut!((*dma).ofdm_start[10]), gain32);
            write_volatile(addr_of_mut!((*dma).ofdm_start[11]), gain32);
            write_volatile(
                addr_of_mut!((*dma).ofdm_start[18]),
                if fa0_b0 == 1 { 1 } else { 0 },
            );
            if !coupled_secondary {
                write_mmio(TXTD_BASE + 0x6ec, (13 << 8) | 1);
            }
            // Exact stock `m3_fw.elf 0x3cb66..0x3cb9a`: extract HT-LTF count from `MACTX_PHY_DESC`
            // (`stbc = phy2 bit[6]` -> `2`, else `((phy2 >> 28) & 7) + 1`: `1` for 1SS, `2` for 2SS).
            let num_ltf = if (phy2 & 0x40) != 0 {
                2
            } else {
                ((phy2 >> 28) & 7) + 1
            };
            program_tx_ofdm_or_ht20(dma, is_ht, short_gi, num_ltf);
            write_mmio(TXTD_BASE + 0x6e4, 0);
            write_mmio(TXTD_BASE + 0x6e0, 0);
            // Arm `DMAC4 ch 4` (`[0x5988]`, `m3_fw.elf 0x38796..0x387aa`) BEFORE starting `TXTD` -> `TXFD`.
            write_volatile(addr_of_mut!((*dma).sym_idx), 0);
            write_volatile(addr_of_mut!((*dma).sym_params), [0, 0, 0x1121, 0]);
            Nvic::clear_pending_irq(NVIC_IRQ_TX_SYM_DMA);
            dmac_load_channel(PCSS_DMAC4_BASE, 4, addr_of_mut!((*dma).sym_desc));
            dmac_set_channel_enable(PCSS_DMAC4_BASE, 4, true);
            // `ofdm_config` programs `TXTD + 0x660`, `TXTD + 0x808..0x1408 = 0`, and `TXFD + 0xfb0`,
            // then fires `TXTD_IRQ_ACK = 1 << 4` and `TXFD_IRQ_STATUS = 1 << 4` back-to-back.
            dmac_load_channel(PCSS_DMAC0_BASE, 4, addr_of_mut!((*dma).ofdm_config));
            quiesce_interrupted_rx_after_tx_launch();
            // Non-blocking fast path: if `DMAC4 ch 2` already captured `MACTX_L_SIG_A` (`0x31`)
            // and/or `USER_DESC_COMMON` (`0x27`) while `program_tx_ofdm_or_ht20()` ran, commit
            // `PHYRF + 0x5c38`, `TXTD + 0x6e4/0x6e0`, and `DMAC4 ch 6` immediately with zero
            // NVIC exit/re-entry latency (critical on 2-symbol `24 Mbps` 5 GHz SIFS ACKs).
            process_tx_lsig_and_common(dma, mode, short_gi);
        }
    } else {
        process_tx_lsig_and_common(dma, mode, short_gi);
    }
}

#[cfg(feature = "ota_tx_1chain")]
#[inline]
unsafe fn process_tx_lsig_and_common(dma: *mut TxPhyDma, mode: u32, short_gi: bool) {
    let tx = OTA_TX_ENGINE.as_ptr();
    // 1. Check `MACTX_L_SIG_A` (`0x31`, `m3_fw.elf 0x36500..0x3659e`): notify `PHYRF + 0x5c38`
    //    and `PHYRF_IRQ_STATUS = 1 << 13` for both `mode == 0` (OFDM) and `mode == 2` (HT20).
    let lsig_hdr = read_volatile(addr_of_mut!((*dma).lsig_b[0]));
    if (lsig_hdr >> 1) & 0x1ff == 0x31 {
        write_volatile(addr_of_mut!((*dma).lsig_b[0]), 0);
        let lsig_cnt = read_volatile(addr_of_mut!((*tx).tx_lsig_a_seen)).wrapping_add(1);
        write_volatile(addr_of_mut!((*tx).tx_lsig_a_seen), lsig_cnt);
        let lsig_word = read_volatile(addr_of_mut!((*dma).lsig_b[1]));
        let rate_idx = (lsig_word & 0xf) as usize;
        const LSIG_A_RATE_DIV: [u32; 8] = [6, 3, 2, 1, 7, 4, 2, 1];
        let div = if rate_idx >= 8 {
            LSIG_A_RATE_DIV[rate_idx - 8]
        } else {
            1
        };
        let bits = (lsig_word >> 2) & 0x7ff8;
        let dur_us = bits / div;
        let thresh = (read_mmio(PHYRF_BASE + 0x150) >> 2) & 0x3fff;
        let phyrf_flag = if dur_us <= thresh { 0x02u32 } else { 0x00u32 };
        write_mmio(PHYRF_BASE + 0x5c38, phyrf_flag);
        write_mmio(PHYRF_IRQ_STATUS, 1 << 13);
    }

    // 2. Check `USER_DESC_COMMON` (`0x27`, `m3_fw.elf 0x3b618` / `0x3d44c`): program `TXTD`
    //    symbol count and capture `USER_DESC_PER_USER` on `DMAC4 ch 6`.
    let header = read_volatile(addr_of_mut!((*dma).common[0]));
    let users = read_volatile(addr_of_mut!((*dma).common[1])) & 0x3f;
    if (header >> 1) & 0x1ff == 0x27 && users == 1 {
        write_volatile(addr_of_mut!((*dma).common[0]), 0);
        let common_cnt = read_volatile(addr_of_mut!((*tx).tx_common_seen)).wrapping_add(1);
        write_volatile(addr_of_mut!((*tx).tx_common_seen), common_cnt);
        if mode == 0 || mode == 2 {
            let symbols = read_volatile(addr_of_mut!((*dma).common[7])) & 0xffff;
            write_volatile(addr_of_mut!((*tx).last_tx_symbols), symbols);
            if (1..=1600).contains(&symbols) {
                write_mmio(TXTD_BASE + 0x6e4, symbols);
                write_mmio(TXTD_BASE + 0x6e0, symbols);
                let wdog_us = if mode == 2 {
                    tx_wdog_us_for_ht(symbols, short_gi)
                } else {
                    tx_wdog_us_for_ofdm(symbols)
                };
                if wdog_us > TX_WDOG_MIN_US {
                    arm_tx_wdog_us(wdog_us);
                }
            }
        }
        dmac_load_channel(PCSS_DMAC4_BASE, 6, addr_of_mut!((*dma).user_capture));
    }
}

#[cfg(feature = "ota_tx_1chain")]
unsafe fn handle_tx_sym_dma(dma: *mut TxPhyDma) -> u32 {
    // Stock `m3_fw.elf 0x39b78..0x39fe8` (`DMAC4 ch 4` completion, `NVIC_IRQ_TX_SYM_DMA = 189`):
    // pause ch 4 (`0x35824`), W1C-ack `TXFD_IRQ_STATUS = 1 << 6`, on sym 0 load `[0x59a0] -> [0x56d0]`
    // (`sym_desc_next -> sym_1bf0_desc`) and set `TXFD_HE_SIGB_CFG[15:8] = 1`, schedule `0x0021`
    // for sym 1 and `0x1121` for sym 2..N, then re-enable ch 4.
    dmac_set_channel_enable(PCSS_DMAC4_BASE, 4, false);
    write_mmio(TXFD_IRQ_STATUS, 1 << 6);
    systick::dsb();

    let idx = read_volatile(addr_of_mut!((*dma).sym_idx));
    if idx == 0 {
        dmac_load_channel(PCSS_DMAC4_BASE, 4, addr_of_mut!((*dma).sym_desc_next));
        let df0 = read_mmio(TXFD_HE_SIGB_CFG);
        write_mmio(TXFD_HE_SIGB_CFG, (df0 & !0xff00) | 0x0100);
        write_volatile(addr_of_mut!((*dma).sym_params[2]), 0x0021);
    } else {
        write_volatile(addr_of_mut!((*dma).sym_params[2]), 0x1121);
    }
    let next_idx = idx.wrapping_add(1);
    write_volatile(addr_of_mut!((*dma).sym_idx), next_idx);
    let tx = OTA_TX_ENGINE.as_ptr();
    write_volatile(addr_of_mut!((*tx).last_sym_idx), next_idx);
    systick::dsb();

    if read_volatile(addr_of_mut!((*tx).tx_in_flight)) != 0 {
        dmac_set_channel_enable(PCSS_DMAC4_BASE, 4, true);
    }
    next_idx
}

#[cfg(feature = "ota_tx_1chain")]
#[inline(never)]
unsafe fn handle_tx_lsig_b(dma: *mut TxPhyDma, _coupled_secondary: bool) {
    let header = read_volatile(addr_of_mut!((*dma).lsig_b[0]));
    let signal = read_volatile(addr_of_mut!((*dma).lsig_b[1]));
    if (header >> 1) & 0x1ff != 0x32 {
        return;
    }
    let (rate, rate_kbps) = match signal & 0xf {
        1 => (1, 1_000),
        2 | 5 => (2, 2_000),
        3 | 6 => (6, 5_500),
        4 | 7 => (11, 11_000),
        _ => return,
    };
    let length = (signal >> 4) & 0xfff;
    let wdog_us = tx_wdog_us_for_cck(length, rate_kbps);
    if wdog_us > TX_WDOG_MIN_US {
        arm_tx_wdog_cck_us(wdog_us);
    }
    let threshold = (read_mmio(PHYRF_BASE + 0x150) >> 2) & 0x3fff;
    let short = u32::from(length / rate <= threshold);
    let params = read_mmio(PHYRF_BASE + 0x5c38);
    write_mmio(PHYRF_BASE + 0x5c38, (params & !2) | (short << 1));
    write_mmio(PHYRF_IRQ_STATUS, 1 << 13);
}

/// Single-chain TX state shared by the TXFD IRQs and the 2 ms PA-mute watchdog.
#[cfg(feature = "ota_tx_1chain")]
#[repr(C, align(8))]
struct OtaTx1ChainEngine {
    /// Non-zero when armed strictly post-`WMI_VDEV_UP` / `PHY_ON_ACK` via Ring 0 `opcode 6`.
    armed: u32,
    /// Non-zero when HK09 5 GHz coupled secondary (`coupled_mode == 2`) routes TPC/PA to `PHYA1`.
    coupled: u32,
    /// Set on the first descriptor and cleared on RF completion, abort or watchdog.
    tx_in_flight: u32,
    /// Non-zero when `PHYRF + 0x1A1B4C` PA mute is asserted (`1` at cold boot and after stop/wdog).
    pa_muted: u32,
    /// Clamped TX power ceiling in half-dBm (`2..=20` 1-chain / `2..=28` 2-chain).
    tx_pwr_half_dbm: u32,
    /// Armed TX chain mask (`0x01` 1-chain / `0x03` Wave 3B-1 2-chain).
    tx_chain_mask: u32,
    /// Active IEEE channel number (`1..=14` 2.4G / `36..=177` 5G).
    chan_num: u32,
    /// Live telemetry counters published to `PDMEM + 0x09CC` / `+0x09D0`.
    tx_start_cnt: u32,
    tx_done_cnt: u32,
    tx_abort_cnt: u32,
    wdog_trips: u32,
    /// Consecutive TX watchdog timeouts without a clean completion.
    consecutive_wdog_trips: u32,
    /// Bounded consecutive TXFD ISR storm counter (reset on main loop & TX completion).
    tx_storm_streak: u32,
    /// Compact per-mode TX & abort diagnostics mirrored into `PDMEM + 0x09C4/+0x09C8`.
    last_tx_mode: u32,
    last_tx_symbols: u32,
    tx_cck_starts: u32,
    tx_ofdm_starts: u32,
    tx_ht_starts: u32,
    txtd_err_cnt: u32,
    last_txfd_abort_status: u32,
    /// Latched `TXTD + 0x0038` (`TXTD_IRQ40_STAT`), `TXTD + 0x0040` (`TXTD_IRQ40_DETAIL`),
    /// `TXTD + 0x0828` (`TXTD_UNDERRUN_STAT`), `TXFD + 0x0fa0`, `TXFD + 0x1098`,
    /// plus `L_SIG_A` / `USER_DESC_COMMON` counts mirrored into `PDMEM + 0x09B4/+0x09C0`.
    last_txtd_irq40_stat: u32,
    last_txtd_irq40_detail: u32,
    last_txtd_underrun: u32,
    last_txfd_fa0: u32,
    last_txfd_1098: u32,
    tx_lsig_a_seen: u32,
    tx_common_seen: u32,
    /// One-shot guard ensuring `IRQ 40` underrun sends `PHYTX_ABORT_REQUEST` at most once per PPDU.
    tx_abort_sent: u32,
    /// Latched `DMAC4 ch 4` symbol count from the most recent completed (`PHYRF_PKT_END`) PPDU.
    last_done_sym_idx: u32,
    /// Latched per-packet `DMAC4 ch 4` symbol count (survives `prepare_legacy_tx` reset so
    /// `publish_ota_tx_xray` reports the true symbol count reached by the latest PPDU).
    last_sym_idx: u32,
    /// Canonical `RXTD_IRQ_MASK` & `TXFD_IRQ_MASK` captured at arm time (never dynamically
    /// snapshotted from a preempted transient mask like `IRQ 35`'s `0xffff_8f1f`), plus TX gating flag.
    canonical_rxtd_irq_mask: u32,
    has_canonical_rxtd_mask: u32,
    canonical_txfd_irq_mask: u32,
    has_canonical_txfd_mask: u32,
    rxtd_gated_for_tx: u32,
    /// Cached `PHY_DESC` words 1..2 so `publish_ota_tx_xray` preserves hi16 while packing live
    /// `(last_done_sym_idx << 8) | last_sym_idx` into the unused lo16 of `PDMEM + 0x09B8`.
    last_phy_w1: u32,
    last_phy_w2: u32,
    dma: TxPhyDma,
}

#[cfg(feature = "ota_tx_1chain")]
impl OtaTx1ChainEngine {
    const fn zeroed() -> Self {
        Self {
            armed: 0,
            coupled: 0,
            tx_in_flight: 0,
            pa_muted: 1,
            tx_pwr_half_dbm: MAX_SAFE_1CHAIN_TX_PWR_HALF_DBM,
            tx_chain_mask: 0x01,
            chan_num: 0,
            tx_start_cnt: 0,
            tx_done_cnt: 0,
            tx_abort_cnt: 0,
            wdog_trips: 0,
            consecutive_wdog_trips: 0,
            tx_storm_streak: 0,
            last_tx_mode: 0,
            last_tx_symbols: 0,
            tx_cck_starts: 0,
            tx_ofdm_starts: 0,
            tx_ht_starts: 0,
            txtd_err_cnt: 0,
            last_txfd_abort_status: 0,
            last_txtd_irq40_stat: 0,
            last_txtd_irq40_detail: 0,
            last_txtd_underrun: 0,
            last_txfd_fa0: 0,
            last_txfd_1098: 0,
            tx_lsig_a_seen: 0,
            tx_common_seen: 0,
            tx_abort_sent: 0,
            last_done_sym_idx: 0,
            last_sym_idx: 0,
            canonical_rxtd_irq_mask: 0xFFFF_F6E5,
            has_canonical_rxtd_mask: 0,
            canonical_txfd_irq_mask: 0x39C2_D2AE,
            has_canonical_txfd_mask: 0,
            rxtd_gated_for_tx: 0,
            last_phy_w1: 0,
            last_phy_w2: 0,
            dma: TxPhyDma::new(),
        }
    }
}

#[cfg(feature = "ota_tx_1chain")]
#[repr(transparent)]
struct OtaTx1ChainCell(UnsafeCell<OtaTx1ChainEngine>);

#[cfg(feature = "ota_tx_1chain")]
impl OtaTx1ChainCell {
    const fn new() -> Self {
        Self(UnsafeCell::new(OtaTx1ChainEngine::zeroed()))
    }

    #[inline(always)]
    fn as_ptr(&self) -> *mut OtaTx1ChainEngine {
        self.0.get()
    }
}

// SAFETY: Single-core Cortex-M3 access through volatile raw pointer operations.
#[cfg(feature = "ota_tx_1chain")]
unsafe impl Sync for OtaTx1ChainCell {}

#[cfg(feature = "ota_tx_1chain")]
static OTA_TX_ENGINE: OtaTx1ChainCell = OtaTx1ChainCell::new();

/// Generic `PCSS_DMAC` channel loader (`dmac_load_ch_safe`, `m3_fw.elf 0x357b4`) for `DMAC0/1/2/3`.
#[cfg(any(feature = "cck_rx", feature = "ota_tx_1chain"))]
#[inline(never)]
unsafe fn dmac_load_channel(dmac_base: u32, ch: u32, desc: *const PcssDmacDesc) {
    let base = dmac_base
        .wrapping_add(0x0080)
        .wrapping_add(ch.wrapping_mul(0x18));
    write_mmio(base, 0);
    write_mmio(
        base + 0x14,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).dst_hi)),
    );
    write_mmio(
        base + 0x10,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).src_hi)),
    );
    write_mmio(
        base + 0x0C,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).next_desc)),
    );
    write_mmio(
        base + 0x08,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).dst_lo)),
    );
    write_mmio(
        base + 0x04,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).src_lo)),
    );
    systick::dsb();
    write_mmio(
        base,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).ctrl)),
    );
}

/// Enable or pause a `PCSS_DMAC` channel (`m3_fw.elf 0x35824`), preserving `src_lo`.
#[cfg(feature = "ota_tx_1chain")]
#[inline]
unsafe fn dmac_set_channel_enable(dmac_base: u32, ch: u32, enable: bool) {
    let base = dmac_base
        .wrapping_add(0x0080)
        .wrapping_add(ch.wrapping_mul(0x18));
    let ctrl = read_mmio(base);
    let src = read_mmio(base + 4);
    write_mmio(base, if enable { ctrl | 1 } else { ctrl & !1 });
    write_mmio(base + 4, src);
    systick::dsb();
}

/// Software-trigger a `PCSS_DMAC` channel (`strb #1, [dmac_base + ch * 8]`).
#[cfg(any(feature = "cck_rx", feature = "ota_tx_1chain"))]
#[inline]
unsafe fn dmac_trigger_channel(dmac_base: u32, ch: u32) {
    systick::dsb();
    let trigger_addr = dmac_base.wrapping_add(ch.wrapping_mul(8)) as *mut u8;
    write_volatile(trigger_addr, 1u8);
    systick::dsb();
}

/// Bounded wait until `dmac_base` channel `ch` is idle (`m3_fw.elf 0x35968`).
#[cfg(any(feature = "cck_rx", feature = "ota_tx_1chain"))]
#[inline(never)]
unsafe fn dmac_wait_channel_idle(dmac_base: u32, ch: u32) {
    let mut polls: u32 = 0;
    while polls < DMAC1_POLL_LIMIT {
        let s0 = read_mmio(dmac_base + 0x0048);
        let _s1 = read_mmio(dmac_base + 0x004C);
        let _s2 = read_mmio(dmac_base + 0x0050);
        let _s3 = read_mmio(dmac_base + 0x0054);
        let busy = s0 & 0xFF;
        let active_ch = (s0 >> 8) & 0xFF;
        if busy == 0 || active_ch != ch {
            break;
        }
        polls += 1;
    }
}

/// Soft-reset and quiesce a `PCSS_DMAC` instance before loading channels (`m3_fw.elf 0x35794`).
#[cfg(any(feature = "cck_rx", feature = "ota_tx_1chain"))]
#[inline(never)]
unsafe fn dmac_quiesce_and_reset(dmac_base: u32) {
    write_mmio(dmac_base + 0x0058, 0);
    write_mmio(dmac_base + 0x005C, 0);
    write_mmio(dmac_base + 0x0040, 0);
    write_mmio(dmac_base + 0x0068, 1);
    systick::dsb();
    write_mmio(dmac_base + 0x0068, 0);
    systick::dsb();
    let mut polls: u32 = 0;
    while polls < DMAC1_POLL_LIMIT {
        if (read_mmio(dmac_base + 0x0048) & 0xFF) == 0 {
            break;
        }
        polls += 1;
    }
}

/// Convert IEEE 2.4/5 GHz channel number (`1..=14` or `36..=177`) into center frequency in MHz.
#[cfg(feature = "cck_rx")]
#[inline]
const fn chan_num_to_freq_mhz(chan_num: u32) -> u32 {
    if chan_num >= 1 && chan_num <= 13 {
        2407u32.wrapping_add(chan_num.wrapping_mul(5))
    } else if chan_num == 14 {
        2484
    } else if chan_num >= 36 && chan_num <= 177 {
        5000u32.wrapping_add(chan_num.wrapping_mul(5))
    } else {
        2412
    }
}

/// Channel 0 spans 27 quadwords at DEMFRONT +0x178..+0x24f.
/// Build the three preamble images outside the FFT deadline.
#[cfg(feature = "cck_rx")]
fn prepare_demf_control(words: &mut [u32; 54], is_5g: bool, sym_stage: usize, chains: u32) {
    let mut patch = |offset: usize, clear_mask: u32, set_val: u32| {
        let word = &mut words[(offset - 0x178) / 4];
        *word = (*word & !clear_mask) | set_val;
    };
    // The primary and secondary masks come from the same RXTD profile
    // (0x278bc, 0x40862, 0x4094e). Clear the stale per-packet flag at +0x1d1.
    patch(0x1d0, 0x0000_ffff, chains & 0xff);
    let bw_byte: u32 = if is_5g && sym_stage == 2 { 0x09 } else { 0x07 };
    patch(0x178, 0x0000_FF00, bw_byte << 8);
    if is_5g {
        patch(0x184, 0xFF00_0000, 0x0100_0000);
    }
    let w188 = match sym_stage {
        0 => 0x0000_0001u32,
        1 => 0x0001_0100u32,
        _ => 0x0000_0100u32,
    };
    patch(0x188, 0x00FF_FFFF, w188);
    // Clear stock non-6M coding-rate bytes (`+0x185/+0x18F/+0x192`) on L-LTF1/L-LTF2/L-SIG so
    // re-arming `arm_ofdm_rx_dmac2_dmac3()` after a non-6M packet or `tx_wdog` never inherits
    // stale non-6M MMIO state into L-SIG (`#598` `lsig_ok = 0` fix!).
    patch(0x184, 0x0000_FF00, 0);
    patch(0x18c, 0xFF00_0000, 0);
    patch(
        0x190,
        0xFFFF_0000,
        if sym_stage == 1 { 0x0100_0000 } else { 0 },
    );
    patch(
        0x1b0,
        0xFFFF_0000,
        if sym_stage == 1 {
            0x0201_0000
        } else {
            0x0200_0000
        },
    );
    patch(
        0x220,
        0xFF00_00FF,
        if sym_stage == 2 {
            0x0300_0001
        } else {
            0x0300_0000
        },
    );
    patch(0x224, 0xFF00_0000, 0x0100_0000);
    patch(0x22c, 0x0000_00FF, if sym_stage == 2 { 0 } else { 1 });
    patch(
        0x230,
        0x00FF_0000,
        if sym_stage == 1 { 0x0001_0000 } else { 0 },
    );
    patch(
        0x234,
        0x00FF_FF00,
        if sym_stage == 2 {
            0x0001_0000
        } else if sym_stage == 1 {
            0x0000_0100
        } else {
            0
        },
    );
    if sym_stage == 2 {
        // The L-SIG bank uses byte 2 = 1 at +0x23c. Both training banks clear it.
        patch(0x238, 0xFFFF_FFFF, 0x0304_0101);
        patch(0x23c, 0x00FF_00FF, 0x0001_0007);
        patch(0x240, 0xFF00_0000, 0x0100_0000);
        patch(0x244, 0x00FF_FF00, 0x0030_0100);
        patch(0x248, 0xFFFF_00FF, 0x0003_0030);
    } else if sym_stage == 1 {
        patch(0x238, 0xFFFF_FFFF, 0x0204_0001);
        patch(0x23c, 0x00FF_00FF, 0x0000_0002);
        patch(0x240, 0xFF00_0000, 0);
        patch(0x244, 0x00FF_FF00, 0);
        patch(0x248, 0xFFFF_0000, 0x0003_0000);
    } else {
        patch(0x238, 0xFFFF_FFFF, 0x0104_0001);
        patch(0x23c, 0x00FF_00FF, 0x0000_0001);
        patch(0x240, 0xFF00_0000, 0);
        patch(0x244, 0x00FF_FF00, 0);
        patch(0x248, 0xFFFF_0000, 0x0003_0000);
    }
}
/// Exact stock `0x1AAD4` legacy OFDM coding-rate index (`0 = 1/2`, `1 = 2/3`, `2 = 3/4`)
/// from the 4-bit L-SIG rate nibble (`0x08..=0x0F`).
#[cfg(feature = "cck_rx")]
#[inline(always)]
const fn legacy_ofdm_code_rate(rate_nibble: u32) -> u32 {
    if (rate_nibble & 4) != 0 {
        2
    } else if (rate_nibble & 3) == 0 {
        1
    } else {
        0
    }
}

/// Select the first payload tone map and control bank for legacy 802.11a/g OFDM
/// (`m3_fw.elf 0x3e79c..0x3e840`, `0x43570..0x43684`, `0x3e068..0x3e0d6`).
#[cfg(feature = "cck_rx")]
unsafe fn prepare_legacy_data(ofdm: *mut OfdmRxEngine) {
    let rate = read_volatile(addr_of_mut!((*ofdm).lsig_capture[0])) & 0xf;
    let modulation = 3 - (rate & 3);
    let is_6m = rate == 0x0b;
    let code_rate = legacy_ofdm_code_rate(rate);
    let tones = addr_of_mut!((*ofdm).demf_tones[2]);
    write_volatile(addr_of_mut!((*tones)[1]), 1);
    write_volatile(addr_of_mut!((*tones)[10]), 0x0302);
    write_volatile(addr_of_mut!((*tones)[16]), modulation << 8);
    // Exact stock `0x43670..0x43684` (`DEMF + 0x185 = 0`, `+0x18F = !is_6m`, `+0x192 = code_rate`)
    // across BOTH Data Sym 1 (`demf_ctrl[3]`) and Data Sym 2..N (`demf_ctrl[4]`); 6M stays
    // bit-identical to proven `0.5tx244` (`+0x18F = 0`, `+0x192 = 0`, `+0x1B2 = 1`).
    let non_6m_b3 = if is_6m { 0u32 } else { 0x0100_0000u32 };
    let code_b2 = if is_6m { 0u32 } else { code_rate << 16 };
    let mut stage = 3usize;
    while stage <= 4 {
        let c = addr_of_mut!((*ofdm).demf_ctrl[stage]);
        let w18c = read_volatile(addr_of_mut!((*c)[(0x18c - 0x178) / 4]));
        write_volatile(
            addr_of_mut!((*c)[(0x18c - 0x178) / 4]),
            (w18c & !0xFF00_0000) | non_6m_b3,
        );
        let w190 = read_volatile(addr_of_mut!((*c)[(0x190 - 0x178) / 4]));
        write_volatile(
            addr_of_mut!((*c)[(0x190 - 0x178) / 4]),
            (w190 & !0x00FF_0000) | code_b2,
        );
        stage += 1;
    }
    let ctrl = addr_of_mut!((*ofdm).demf_ctrl[3]);
    write_volatile(addr_of_mut!((*ctrl)[(0x188 - 0x178) / 4]), 0x100);
    write_volatile(addr_of_mut!((*ctrl)[(0x23c - 0x178) / 4]), 6);
    write_volatile(addr_of_mut!((*ctrl)[(0x240 - 0x178) / 4]), 0x100);
    write_volatile(addr_of_mut!((*ctrl)[(0x244 - 0x178) / 4]), 0x0030_0000);
}

/// Returns `true` only when `DEMFRONT` runs in dual-PHY 160 MHz coupled mode (`is_5g == 3`).
/// On 5 GHz 20/40/80 MHz (`is_5g == 1`), `DEMFRONT` runs strictly on `PHYA0` (`m3_fw.elf [0x0b5f] == 0`).
#[cfg(feature = "cck_rx")]
#[inline(always)]
unsafe fn is_coupled_demf(ofdm: *mut OfdmRxEngine) -> bool {
    read_volatile(addr_of_mut!((*ofdm).is_5g)) == 3 && crate::pcss_ipc::is_coupled_secondary()
}

/// Coupled PHYs mirror the payload controls directly. The 20/40/80 MHz DMA
/// chain includes distinct images for the first and subsequent data symbols.
#[cfg(feature = "cck_rx")]
unsafe fn write_demf_sym_cfg_mmio(ofdm: *mut OfdmRxEngine, coupled: bool, sym_stage: u32) {
    let mode_5g = read_volatile(addr_of_mut!((*ofdm).is_5g));
    if sym_stage == 3 && mode_5g == 3 {
        let write_data = |offset: u32, clear_mask: u32, set_val: u32| {
            let idx = ((offset - 0x178) / 4) as usize;
            let word = read_volatile(addr_of_mut!((*ofdm).demf_ctrl[2][idx]));
            let value = (word & !clear_mask) | set_val;
            write_mmio(DEMFRONT_BASE + offset, value);
            if coupled {
                write_mmio(DEMFRONT_BASE + offset + COUPLED_PHY_STRIDE, value);
            }
        };
        write_data(0x220, 0xFF00_00FF, 0x0300_0000);
        write_data(0x238, 0xFFFF_FFFF, 0x0604_0000);
        write_data(0x23c, 0x00FF_00FF, 0x0000_0006);
        write_data(0x244, 0x00FF_FF00, 0x0030_0000);
        // The linked channel 2 transfer acknowledges the completed FFT (0x3c)
        // after it has supplied the tone table. Keep the staged control words.
        dmac_trigger_channel(PCSS_DMAC2_BASE, 2);
        return;
    }
    dmac_trigger_channel(PCSS_DMAC2_BASE, 0);
    dmac_trigger_channel(PCSS_DMAC2_BASE, 2);
    if sym_stage < 2 {
        // Both channels must complete before the next trigger (0x35990).
        for _ in 0..DMAC1_POLL_LIMIT {
            let status = read_mmio(PCSS_DMAC2_BASE + 0x48);
            let _ = read_mmio(PCSS_DMAC2_BASE + 0x4c);
            let _ = read_mmio(PCSS_DMAC2_BASE + 0x50);
            let _ = read_mmio(PCSS_DMAC2_BASE + 0x54);
            if status & 0xff == 0 {
                break;
            }
        }
    }
}

/// Arm the RXTD hardware trigger (stock 0x1dbf6..0x1dd36, 0x49c78).
/// On 20/40/80 MHz (`!is_5g_160`), only channel 1 can acknowledge SYM_EVENT;
/// clearing it on capture lets RXTD request a new FFT before the schedule is ready
/// (causing the `sym = 3` `0xC3`/`0xD3` stall proven in `0.5tx261`/`0.5tx263`/`0.5tx267`).
#[cfg(feature = "cck_rx")]
unsafe fn arm_ofdm_timing(ofdm: *mut OfdmRxEngine, is_5g: bool, is_5g_160: bool) {
    let capture = addr_of_mut!((*ofdm).d1_capture);
    let samples = addr_of_mut!((*ofdm).rxtd_measurement) as u32;
    let script = [
        (0x0041_020b, RXTD_OFDM_DET_CFO_450, samples),
        (0x0030_0209, RXTD_BASE + 0x438, samples + 32),
        (0x0010_0209, PHYRF_TS_5C10, samples + 56),
        (
            0x0010_061d,
            if is_5g_160 { 0x10 } else { 0 },
            RXTD_IRQ_STATUS,
        ),
    ];
    for (index, (ctrl, src_lo, dst_lo)) in script.into_iter().enumerate() {
        write_volatile(
            addr_of_mut!((*capture)[index]),
            PcssDmacDesc {
                ctrl,
                src_lo,
                dst_lo,
                next_desc: addr_of_mut!((*capture)[(index + 1) % 4]) as u32,
                ..PcssDmacDesc::zeroed()
            },
        );
    }
    let timing = addr_of_mut!((*ofdm).rxtd_schedule);
    for index in 0..22 {
        let value = read_mmio(RXTD_OFDM_START_3D0 + index as u32 * 4);
        write_volatile(addr_of_mut!((*timing)[index]), value);
    }
    for index in 3..=6 {
        write_volatile(addr_of_mut!((*timing)[index]), 0);
    }
    let links = addr_of_mut!((*ofdm).d1_schedule);
    let script = [
        (0x0090_0a09, timing as u32, RXTD_OFDM_START_3D0),
        (0x0020_0209, timing as u32 + 72, RXTD_CCK_TIMING_418),
        (0x0010_060d, 0x10, RXTD_IRQ_STATUS),
    ];
    for (index, (ctrl, src_lo, dst_lo)) in script.into_iter().enumerate() {
        write_volatile(
            addr_of_mut!((*links)[index]),
            PcssDmacDesc {
                ctrl,
                src_lo,
                dst_lo,
                next_desc: addr_of_mut!((*links)[(index + 1) % 3]) as u32,
                ..PcssDmacDesc::zeroed()
            },
        );
    }
    if is_5g {
        dmac_quiesce_and_reset(PCSS_DMAC1_BASE);
        write_mmio(DMAC1_CFG_44, 0);
    }
    dmac1_load_channel(0, addr_of_mut!((*capture)[0]));
    dmac1_load_channel(1, addr_of_mut!((*links)[0]));
    write_mmio(DMAC1_ENABLE, 1);
}

/// Arm the OFDM timing, demodulation and decoder engines after VDEV_UP.
#[cfg(feature = "cck_rx")]
unsafe fn arm_ofdm_rx_dmac2_dmac3(chan_num: u32, is_5g: bool) {
    let ofdm = OFDM_RX_ENGINE.as_ptr();
    // Exact stock `m3_fw.elf 0x42ce2..0x42d1e` RODATA `0x1A20C..0x1A220` -> `[0x5C20..0x5C34]`
    // -> `ROBE4 + 0x4068..+0x407C` (`48` tones / rate-1/2 BPSK / 1-stream / `w[5]=0x0018_0000`
    // = `24` L-SIG bits for Viterbi decode!).
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[0]), 0x0000_0030);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[1]), 0x1001_010B);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[2]), 0x0001_0003);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[3]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[4]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[5]), 0x0018_0000);
    // L-SIG tone table at 0x19f7c. DMAC2 ch 2 sends 23 quadwords per PHY.
    // The final eight words are zero.
    const DEMF_SYM_CFG_INIT: [u32; 38] = [
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0104_0030, // +0x58 (`0x19F7C + 0x00`): 48 data tones, 4 pilots, 1 stream
        0x0001_0100, // +0x5C
        0x0101_0000, // +0x60
        0x0000_0001, // +0x64
        0x000B_0302, // +0x68 (`0x42CCE`: `+0x1552 = 0x0B`)
        0x0000_0000, // +0x6C
        0x0000_0302, // +0x70
        0x0000_0000, // +0x74
        0x0000_0100, // +0x78
        0x0000_0000, // +0x7C
        0x0000_0000, // +0x80
        0x0000_0000, // +0x84
        0x0000_0101, // +0x88
        0x0000_0100, // +0x8C
        0x001C_FFE6, // +0x90 (`0x42CC4`: start_subcarrier = -26 = 0xFFE6!)
        0x0010_0028, // +0x94
        0xFFF9_FFEB, // +0x98 (pilots -21, -7)
        0x0015_0007, // +0x9C (pilots +7, +21)
        0xFF00_FF00, // +0xA0
        0xFF00_FF00, // +0xA4
        0xFF00_FF00, // +0xA8
        0xFF00_FF00, // +0xAC
        0xFF00_FF00, // +0xB0
        0xFF00_FF00, // +0xB4
        0x0000_0008, // +0xB8 (`w[30]`)
        0x0000_0000, // +0xBC
        0x0000_0000, // +0xC0
        0x0000_0000, // +0xC4
        0x0000_0000, // +0xC8
        0x0000_0000, // +0xCC
        0x1003_0000, // +0xD0 (`w[36]`)
        0x0000_0030, // +0xD4 (`w[37]`)
    ];
    // L-LTF1 table from 0x2addc..0x2afce and 0x19ebc.
    const DEMF_LTF_CFG_INIT: [u32; 38] = [
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0000_0000,
        0x0100_0034, // +0x58 (`0x19EBC + 0x00` + `0x2AF50..0x2AF58`: 52 LTF tones, byte[3]=0x01)
        0x0001_0100, // +0x5C (`0x19EBC + 0x04`)
        0x0000_0100, // +0x60 (`0x19EBC + 0x08` + `0x2AF44/0x2AF6C/0x2AF84`)
        0x0001_0100, // +0x64 (`0x19EBC + 0x0C` + `0x2AF72`)
        0x0000_0001, // +0x68 (`0x19EBC + 0x10` + `0x2AF4A`)
        0x0000_0000, // +0x6C (`0x19EBC + 0x14`)
        0x0000_0001, // +0x70 (`0x19EBC + 0x18`)
        0x0000_0000, // +0x74 (`0x19EBC + 0x1C`)
        0x0100_0100, // +0x78 (`0x19EBC + 0x20` + `0x2AF22/0x2AF5A`)
        0x0100_0100, // +0x7C (`0x19EBC + 0x24` + `0x2AF32/0x2AF3E`)
        0x0000_0000, // +0x80 (`0x19EBC + 0x28` + `0x2AF1C/0x2AF60/0x2AF66`)
        0x0000_0000, // +0x84 (`0x19EBC + 0x2C` + `0x2AF2C/0x2AF38`)
        0x0000_0101, // +0x88 (`0x19EBC + 0x30`)
        0x0000_0100, // +0x8C (`0x19EBC + 0x34` + `0x2AFCA`)
        0x0000_FFE6, // +0x90 (`0x19EBC + 0x38`: start_subcarrier = -26 = 0xFFE6, hi16 = 0!)
        0x0000_0000, // +0x94 (`0x19EBC + 0x3C`)
        0xFFF9_FFEB, // +0x98 (`0x19EBC + 0x40`: pilots -21, -7)
        0x0015_0007, // +0x9C (`0x19EBC + 0x44`: pilots +7, +21)
        0xFF00_FF00, // +0xA0 (`0x19EBC + 0x48`)
        0xFF00_FF00, // +0xA4 (`0x19EBC + 0x4C`)
        0xFF00_FF00, // +0xA8 (`0x19EBC + 0x50`)
        0xFF00_FF00, // +0xAC (`0x19EBC + 0x54`)
        0xFF00_FF00, // +0xB0 (`0x19EBC + 0x58`)
        0xFF00_FF00, // +0xB4 (`0x19EBC + 0x5C`)
        0x0000_0000, // +0xB8
        0x0000_0000, // +0xBC
        0x0000_0000, // +0xC0
        0x0000_0000, // +0xC4
        0x0000_0000, // +0xC8
        0x0000_0000, // +0xCC
        0x3401_0000, // +0xD0 (`w[36]`, `0x2AF96..0x2AFC2`)
        0x0000_0000, // +0xD4
    ];
    let bw_code = (read_mmio(PCSS_GLOBAL_CONFIG_L) >> 2) & 3;
    let is_5g_160 = is_5g && bw_code == 3;
    let coupled = is_5g_160 && crate::pcss_ipc::is_coupled_secondary();
    let sc_shift: i16 = if coupled { -96 } else { 0 };
    let mut c_idx: usize = 0;
    while c_idx < DEMF_SYM_CFG_INIT.len() {
        let mut sw = DEMF_SYM_CFG_INIT[c_idx];
        let mut lw = DEMF_LTF_CFG_INIT[c_idx];
        if sc_shift != 0 {
            if c_idx == 20 {
                let sc0 = (-26i16).wrapping_add(sc_shift) as u16;
                sw = (sw & 0xFFFF_0000) | (sc0 as u32);
                lw = (lw & 0xFFFF_0000) | (sc0 as u32);
            } else if c_idx == 22 {
                let p0 = (-21i16).wrapping_add(sc_shift) as u16;
                let p1 = (-7i16).wrapping_add(sc_shift) as u16;
                let pw = ((p1 as u32) << 16) | (p0 as u32);
                sw = pw;
                lw = pw;
            } else if c_idx == 23 {
                let p2 = 7i16.wrapping_add(sc_shift) as u16;
                let p3 = 21i16.wrapping_add(sc_shift) as u16;
                let pw = ((p3 as u32) << 16) | (p2 as u32);
                sw = pw;
                lw = pw;
            }
        }
        let lw2 = match c_idx {
            0 => 0x0100_0000u32,
            1 => 0x0000_0001u32,
            6 => 0x0104_0030u32,
            8 => {
                if is_5g {
                    0x0000_0100u32
                } else {
                    0x0000_0000u32
                }
            }
            10 => 0x0000_010Cu32,
            14 => 0x0000_0100u32,
            15 => 0x0000_0000u32,
            _ => lw,
        };
        write_volatile(addr_of_mut!((*ofdm).demf_tones[0][c_idx]), lw);
        write_volatile(addr_of_mut!((*ofdm).demf_tones[1][c_idx]), lw2);
        write_volatile(addr_of_mut!((*ofdm).demf_tones[2][c_idx]), sw);
        c_idx += 1;
    }
    let mut k: usize = 0;
    while k < 4 {
        write_volatile(addr_of_mut!((*ofdm).lsig_capture[k]), 0);
        k += 1;
    }

    // Pre-populate self-contained OFDM `0x4C RSSI_LEGACY` TLV (zero `PCSS_DMAC1` dependency).
    write_volatile(
        addr_of_mut!((*ofdm).rssi_tlv[0]),
        encode_ampi_tlv_hdr(0x4C, 0x90),
    );
    write_volatile(addr_of_mut!((*ofdm).rssi_tlv[1]), 0x0000_0F00);
    let freq_mhz: u32 = chan_num_to_freq_mhz(chan_num);
    write_volatile(
        addr_of_mut!((*ofdm).rssi_tlv[2]),
        (freq_mhz << 16) | (chan_num & 0xFF),
    );
    write_volatile(addr_of_mut!((*ofdm).rssi_tlv[3]), 0);
    let mut r_idx: usize = 4;
    while r_idx < 36 {
        write_volatile(addr_of_mut!((*ofdm).rssi_tlv[r_idx]), 0x8080_8080);
        r_idx += 1;
    }
    write_volatile(addr_of_mut!((*ofdm).rssi_tlv[36]), 0x0000_2020);

    write_volatile(
        addr_of_mut!((*ofdm).lsig_a_tlv[0]),
        encode_ampi_tlv_hdr(0x53, 0x04),
    );
    write_volatile(addr_of_mut!((*ofdm).lsig_a_tlv[1]), 0);
    write_volatile(
        addr_of_mut!((*ofdm).ht_sig_tlv[0]),
        encode_ampi_tlv_hdr(0x55, 0x08),
    );
    write_volatile(addr_of_mut!((*ofdm).ht_sig_tlv[1]), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_sig_tlv[2]), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_sig_tlv[3]), 0);
    write_volatile(
        addr_of_mut!((*ofdm).pkt_end1_tlv[0]),
        encode_ampi_tlv_hdr(0x66, 0x04),
    );
    write_volatile(addr_of_mut!((*ofdm).pkt_end1_tlv[1]), 0);
    write_volatile(
        addr_of_mut!((*ofdm).common_usr_tlv[0]),
        encode_ampi_tlv_hdr(0x4E, 0x0C),
    );
    write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[1]), 0x0100_0000);
    write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[2]), 0);
    write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[3]), 0);
    write_volatile(
        addr_of_mut!((*ofdm).pkt_end_tlv[0]),
        encode_ampi_tlv_hdr(0x4F, 0x84),
    );
    write_volatile(addr_of_mut!((*ofdm).pkt_end_tlv[1]), 0x0000_0008);
    let mut j: usize = 2;
    while j < 34 {
        write_volatile(addr_of_mut!((*ofdm).pkt_end_tlv[j]), 0);
        j += 1;
    }

    // 0x29618..0x298ba uses 23 quadwords per PHY, with the secondary
    // acknowledgement preceding the primary. Only the first link waits for
    // the software trigger (bit 11). Bit 2 selects an immediate source.
    for stage in 0..3 {
        let links = addr_of_mut!((*ofdm).d2_banks[stage]);
        let tones = addr_of_mut!((*ofdm).demf_tones[stage]) as u32;
        let next = addr_of_mut!((*ofdm).d2_banks[(stage + 1).min(2)][0]);
        let copy = PcssDmacDesc {
            ctrl: 0x0170_0A09,
            src_lo: tones,
            dst_lo: DEMFRONT_SYM_CFG_40,
            next_desc: addr_of_mut!((*links)[1]) as u32,
            ..PcssDmacDesc::zeroed()
        };
        let ack = PcssDmacDesc {
            ctrl: 0x0010_060D,
            src_lo: 0x3C,
            dst_lo: DEMFRONT_IRQ_STATUS,
            next_desc: next as u32,
            ..PcssDmacDesc::zeroed()
        };
        write_volatile(addr_of_mut!((*links)[0]), copy);
        if coupled {
            write_volatile(
                addr_of_mut!((*links)[1]),
                PcssDmacDesc {
                    ctrl: 0x0170_0209,
                    dst_lo: DEMFRONT_SYM_CFG_40 + COUPLED_PHY_STRIDE,
                    next_desc: addr_of_mut!((*links)[2]) as u32,
                    ..copy
                },
            );
            write_volatile(
                addr_of_mut!((*links)[2]),
                PcssDmacDesc {
                    dst_lo: DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE,
                    next_desc: addr_of_mut!((*links)[3]) as u32,
                    ..ack
                },
            );
            write_volatile(addr_of_mut!((*links)[3]), ack);
        } else {
            write_volatile(addr_of_mut!((*links)[1]), ack);
        }
    }

    // 0x281a0 and 0x42fd6 load the preamble descriptors built at 0x298be..0x29990.
    // The single PHY uses an unlinked trigger. Coupled mode chains both result
    // banks and returns to the hardware trigger after the primary completes.
    let first = addr_of_mut!((*ofdm).d2_desc_ch1[0]);
    let primary = addr_of_mut!((*ofdm).d2_desc_ch1[coupled as usize]);
    if coupled {
        write_volatile(
            first,
            PcssDmacDesc {
                ctrl: 0x0070_820B,
                src_lo: DEMFRONT_CLEAR_BASE + COUPLED_PHY_STRIDE,
                dst_lo: addr_of_mut!((*ofdm).demf_sym_capture_sec) as u32,
                next_desc: primary as u32,
                ..PcssDmacDesc::zeroed()
            },
        );
    }
    write_volatile(
        primary,
        PcssDmacDesc {
            ctrl: if coupled { 0x0070_0219 } else { 0x0070_821B },
            src_lo: DEMFRONT_CLEAR_BASE,
            dst_lo: addr_of_mut!((*ofdm).demf_sym_capture) as u32,
            next_desc: first as u32,
            ..PcssDmacDesc::zeroed()
        },
    );

    // Stock M3 0x2dd08..0x2dd9c. Three quadwords followed by an immediate
    // W1C. The second link returns to the head for the next L-SIG.
    let cfg = addr_of_mut!((*ofdm).d3_desc_ch0[0]);
    let ack = addr_of_mut!((*ofdm).d3_desc_ch0[1]);
    write_volatile(
        cfg,
        PcssDmacDesc {
            ctrl: 0x0030_0A09,
            src_lo: addr_of_mut!((*ofdm).robe4_cfg_words) as u32,
            dst_lo: ROBE4_SYM_CTRL_4068,
            next_desc: ack as u32,
            ..PcssDmacDesc::zeroed()
        },
    );
    write_volatile(
        ack,
        PcssDmacDesc {
            ctrl: 0x0010_060D,
            src_lo: 0x20,
            dst_lo: ROBE2_IRQ_STATUS,
            next_desc: cfg as u32,
            ..PcssDmacDesc::zeroed()
        },
    );
    let d3_1_0 = addr_of_mut!((*ofdm).d3_desc_ch1[0]) as u32;
    let d3_1_1 = addr_of_mut!((*ofdm).d3_desc_ch1[1]) as u32;
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch1[0]),
        PcssDmacDesc {
            ctrl: 0x0014_C21B,
            src_lo: ROBE_DESC_RST0,
            dst_lo: addr_of_mut!((*ofdm).lsig_capture) as u32,
            next_desc: d3_1_1,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch1[1]),
        PcssDmacDesc {
            ctrl: 0x0020_0609,
            src_lo: ROBE_DESC_RST0,
            dst_lo: DEMFRONT_SIG_FEEDBACK_390,
            next_desc: d3_1_0,
            src_hi: 0,
            dst_hi: 0,
        },
    );

    // 4-link legacy OFDM AMPI header chain (`0x4C RSSI_LEGACY` -> `0x53 L_SIG_A` ->
    // `0x66 PKT_END_PART1` -> `0x4E COMMON_USER_INFO`) exclusively on `DMAC3 ch 3`.
    let d3_3_0 = addr_of_mut!((*ofdm).d3_desc_ch3[0]) as u32;
    let d3_3_1 = addr_of_mut!((*ofdm).d3_desc_ch3[1]) as u32;
    let d3_3_2 = addr_of_mut!((*ofdm).d3_desc_ch3[2]) as u32;
    let d3_3_3 = addr_of_mut!((*ofdm).d3_desc_ch3[3]) as u32;
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3[0]),
        PcssDmacDesc {
            ctrl: 0x0250_2E49, // 37 words = 148 B (`0x4C` RSSI_LEGACY, head of 4-link chain)
            src_lo: addr_of_mut!((*ofdm).rssi_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3_1,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3[1]),
        PcssDmacDesc {
            ctrl: 0x0020_2649, // 2 words (`0x53` L_SIG_A)
            src_lo: addr_of_mut!((*ofdm).lsig_a_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3_2,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3[2]),
        PcssDmacDesc {
            ctrl: 0x0020_2649, // 2 words (`0x66` PKT_END_PART1)
            src_lo: addr_of_mut!((*ofdm).pkt_end1_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3_3,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3[3]),
        PcssDmacDesc {
            ctrl: 0x0040_2649, // 4 words (`0x4E` COMMON_USER_INFO)
            src_lo: addr_of_mut!((*ofdm).common_usr_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3_0,
            src_hi: 0,
            dst_hi: 0,
        },
    );

    // 5-link 802.11n HT20 AMPI header chain: `0x4C` -> `0x53` -> `0x55 HT_SIG` -> `0x66` -> `0x4E`.
    let d3_3h_0 = addr_of_mut!((*ofdm).d3_desc_ch3_ht[0]) as u32;
    let d3_3h_1 = addr_of_mut!((*ofdm).d3_desc_ch3_ht[1]) as u32;
    let d3_3h_2 = addr_of_mut!((*ofdm).d3_desc_ch3_ht[2]) as u32;
    let d3_3h_3 = addr_of_mut!((*ofdm).d3_desc_ch3_ht[3]) as u32;
    let d3_3h_4 = addr_of_mut!((*ofdm).d3_desc_ch3_ht[4]) as u32;
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3_ht[0]),
        PcssDmacDesc {
            ctrl: 0x0250_2E49, // 37 words (`0x4C` RSSI_LEGACY, head of 5-link chain)
            src_lo: addr_of_mut!((*ofdm).rssi_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3h_1,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3_ht[1]),
        PcssDmacDesc {
            ctrl: 0x0020_2649, // 2 words (`0x53` L_SIG_A with pkt_type=2)
            src_lo: addr_of_mut!((*ofdm).lsig_a_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3h_2,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3_ht[2]),
        PcssDmacDesc {
            ctrl: 0x0030_2649, // 3 words (`0x55` PHYRX_HT_SIG, len=8)
            src_lo: addr_of_mut!((*ofdm).ht_sig_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3h_3,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3_ht[3]),
        PcssDmacDesc {
            ctrl: 0x0020_2649, // 2 words (`0x66` PKT_END_PART1)
            src_lo: addr_of_mut!((*ofdm).pkt_end1_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3h_4,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch3_ht[4]),
        PcssDmacDesc {
            ctrl: 0x0040_2649, // 4 words (`0x4E` COMMON_USER_INFO)
            src_lo: addr_of_mut!((*ofdm).common_usr_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_3h_0,
            src_hi: 0,
            dst_hi: 0,
        },
    );

    let d3_4 = addr_of_mut!((*ofdm).d3_desc_ch4) as u32;
    write_volatile(
        addr_of_mut!((*ofdm).d3_desc_ch4),
        PcssDmacDesc {
            ctrl: 0x0220_2E49, // 34 words = 136 B (`0x4F` PKT_END)
            src_lo: addr_of_mut!((*ofdm).pkt_end_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d3_4,
            src_hi: 0,
            dst_hi: 0,
        },
    );

    // Exact stock `GlobalSw::phyOn` (`0x2eb54..0x2ec2c`) + `rxtd_sw::phyOn` (`0x1e17c`,
    // `0x1e242`, `0x1e284`) static init ONLY:
    // - Zero `DEMFRONT + 0x00F0..0x0124` (14 words, primary + coupled secondary per `0x2ebbe..0x2ec2c`).
    // - Clear `PHYRF + 0x1A00C4[11:8]`, program `RXTD + 0x0408` (`0x1E00`/`0x0F00`),
    //   `RXTD + 0x03C0[23:16] = 3`, `RXTD + 0x04A8 = 0`, and `RXTD + 0x0038 = 0`.
    // - CRITICAL (`0.4rx16` A/B proof): NEVER pulse `RXTD_SW_RST_CTRL` (`0x0012_8048 = 1 -> 0`) or
    //   write static `0x03D0/0x0420` at `opcode 4` — pulsing `0x0012_8048` without full `startRx(1)`
    //   AGC/CCA reload froze 5 GHz `PHYA0` `RX_CLEAR` at `7,770` (`+0x48 = 0xC0CE_CF00`)!
    //   Live `0x03D0..0x0424` FFT timestamps + CFO + `0x0038 = 0` are written per-packet on `IRQ 27`.
    let mut clr_i: u32 = 0;
    while clr_i < 14 {
        let off = clr_i.wrapping_mul(4);
        write_mmio(DEMFRONT_CLEAR_BASE + off, 0);
        if coupled {
            write_mmio(DEMFRONT_CLEAR_BASE + COUPLED_PHY_STRIDE + off, 0);
        }
        clr_i += 1;
    }
    // Pre-zero trailing `DEMFRONT + 0x00D8..+0x0124` (`words 38..58`) ONCE at boot.
    let mut z_i: u32 = 38;
    while z_i < 58 {
        let off = z_i.wrapping_mul(4);
        write_mmio(DEMFRONT_SYM_CFG_40 + off, 0);
        if coupled {
            write_mmio(DEMFRONT_SYM_CFG_40 + COUPLED_PHY_STRIDE + off, 0);
        }
        z_i += 1;
    }

    let c4 = read_mmio(PHYRF_RX_CTRL_C4);
    write_mmio(PHYRF_RX_CTRL_C4, c4 & !0x0000_0F00u32);
    // Snapshot ALL live `BB_INIT_0` idle `RXTD` & AGC registers before any OFDM packet runs so
    // `finish_ofdm_ppdu` restores the exact `rxtd_sw::startRx` (`0x4A460..0x4A5C2`) idle state!
    let live_3d0 = read_mmio(RXTD_OFDM_START_3D0);
    let live_3d8 = read_mmio(RXTD_OFDM_SCHED_3D8);
    let live_3fc = read_mmio(RXTD_OFDM_3FC);
    let live_404 = read_mmio(RXTD_OFDM_404);
    let live_408 = read_mmio(RXTD_CCA_WINDOW_CFG);
    let live_410 = read_mmio(RXTD_OFDM_410);
    let live_428 = read_mmio(RXTD_AGC_STATE_CLR0);
    let live_430 = read_mmio(RXTD_AGC_STATE_CLR1);
    let live_agc0 = read_mmio(RXTD_AGC_SNAP0);
    let live_agc1 = read_mmio(RXTD_AGC_SNAP1);
    let default_agc0 = if is_5g { 0x0101_1410 } else { 0x0101_140C };
    write_volatile(
        addr_of_mut!((*ofdm).saved_rxtd_3d0),
        if live_3d0 != 0 && (is_5g_160 || (live_3d0 >> 24) != 0x04) {
            live_3d0
        } else if is_5g_160 {
            0x0402_0D80
        } else {
            0x0200_0D80
        },
    );
    write_volatile(
        addr_of_mut!((*ofdm).saved_rxtd_3d8),
        if live_3d8 != 0 && (is_5g_160 || live_3d8 != 0x000F_2111) {
            live_3d8
        } else if is_5g_160 {
            0x000F_2111
        } else {
            0x0000_F211
        },
    );
    write_volatile(addr_of_mut!((*ofdm).saved_rxtd_3fc), live_3fc);
    write_volatile(addr_of_mut!((*ofdm).saved_rxtd_404), live_404);
    write_volatile(
        addr_of_mut!((*ofdm).saved_rxtd_408),
        if live_408 != 0 {
            live_408
        } else if is_5g {
            0x0000_1E00
        } else {
            0x0000_0F00
        },
    );
    write_volatile(addr_of_mut!((*ofdm).saved_rxtd_410), live_410);
    write_volatile(addr_of_mut!((*ofdm).saved_rxtd_428), live_428);
    write_volatile(addr_of_mut!((*ofdm).saved_rxtd_430), live_430);
    write_volatile(
        addr_of_mut!((*ofdm).saved_rxtd_agc0),
        if live_agc0 == 0 || live_agc0 == 0x0101_1F1F {
            default_agc0
        } else {
            live_agc0
        },
    );
    write_volatile(addr_of_mut!((*ofdm).saved_rxtd_agc1), live_agc1);
    let mut d_i = 0usize;
    while d_i < 4 {
        write_volatile(
            addr_of_mut!((*ofdm).saved_rxtd_d8_e4[d_i]),
            read_mmio(RXTD_AGC_CTRL_D8 + (d_i as u32) * 4),
        );
        d_i += 1;
    }
    let extra_addrs: [u32; 8] = [
        RXTD_OFDM_3D4,
        RXTD_OFDM_3EC,
        RXTD_OFDM_3F0,
        RXTD_OFDM_3F4,
        RXTD_OFDM_3F8,
        RXTD_OFDM_400,
        RXTD_OFDM_FSM_RST_414,
        RXTD_OFDM_41C,
    ];
    let mut e_i = 0usize;
    while e_i < extra_addrs.len() {
        write_volatile(
            addr_of_mut!((*ofdm).saved_rxtd_extra[e_i]),
            read_mmio(extra_addrs[e_i]),
        );
        e_i += 1;
    }
    write_mmio(
        RXTD_CCA_WINDOW_CFG,
        if is_5g { 0x0000_1E00 } else { 0x0000_0F00 },
    );
    let c3c0 = read_mmio(RXTD_OFDM_CTRL_3C0);
    write_mmio(
        RXTD_OFDM_CTRL_3C0,
        (c3c0 & !0x00FF_0000u32) | 0x0003_0000u32,
    );
    write_mmio(RXTD_AGC_STATE_CLR2, 0);
    write_mmio(RXTD_FFT_COMMIT_38, 0);
    systick::dsb();

    // Exact stock `robe_sw::phyOn` (`m3_fw.elf 0x2D488..0x2D4B0`, `0x2DAF4..0x2DB0A`): program
    // `ROBE4 + 0x4090..+0x409C` Viterbi/L-SIG decoder defaults on BOTH 5 GHz and 2.4 GHz (never
    // touches 2.4 GHz CCK AMPI FIFOs `0x00F8`/`0x0118` or `ROBE_CFG_0`!).
    write_mmio(ROBE4_VITERBI_CFG_4090, 0x011F_3412);
    write_mmio(ROBE4_VITERBI_CFG_4094, 0x0000_0101);
    write_mmio(ROBE4_VITERBI_CFG_4098, 0x0000_0000);
    write_mmio(ROBE4_VITERBI_CFG_409C, 0x0000_0000);
    write_mmio(ROBE4_SIG_CTRL_4020, 0);
    write_mmio(ROBE4_CFG_4050, 0);
    write_mmio(ROBE4_CFG_4054, 0);
    let d388_init = read_mmio(DEMFRONT_PKT_START_388);
    write_mmio(DEMFRONT_PKT_START_388, d388_init & !0xFFu32);
    let d4b8_init = read_mmio(DEMFRONT_PKT_4B8);
    write_mmio(DEMFRONT_PKT_4B8, d4b8_init & !0xFFu32);
    if coupled {
        let s388_init = read_mmio(DEMFRONT_PKT_START_388 + COUPLED_PHY_STRIDE);
        write_mmio(
            DEMFRONT_PKT_START_388 + COUPLED_PHY_STRIDE,
            s388_init & !0xFFu32,
        );
        let s4b8_init = read_mmio(DEMFRONT_PKT_4B8 + COUPLED_PHY_STRIDE);
        write_mmio(DEMFRONT_PKT_4B8 + COUPLED_PHY_STRIDE, s4b8_init & !0xFFu32);
    }
    // Exact stock `demf_sw::init` (`m3_fw.elf 0x28A1A..0x28B0C`, RODATA `0x1A6E8..0x1A6EC`):
    // program `DEMFRONT + 0x0038/+0x003C`, `+0x04B4[15:0] = 0x015E`, and `+0x0560..+0x0568`
    // on primary PHY (plus `+0x04B4[15:0] = 0x015E` on coupled `PHYA1`), strictly preserving
    // coupled `0x0033_04B0` untouched (`0.4rx25` vs `0.4rx26`/`0.4rx30` Silicon A/B proved
    // `+0x04B4/+0x0560..568` is required for `mac1` `IRQ 170` to fire, while `0x0033_04B0[31:24]=2`
    // without stock `+0x04D0/+0x04D8` pinned `mac0` CCA busy at boot!).
    write_mmio(DEMFRONT_CFG_38, 0x0200_0023);
    write_mmio(DEMFRONT_CFG_3C, 0x0000_0060);
    let d4b4 = read_mmio(DEMFRONT_PHYON_4B4);
    write_mmio(DEMFRONT_PHYON_4B4, (d4b4 & 0xFFFF_0000) | 0x0000_015E);
    write_mmio(DEMFRONT_PHYON_560, 0x4060_0000);
    write_mmio(DEMFRONT_PHYON_564, 0x4040_6020);
    write_mmio(DEMFRONT_PHYON_568, 0x4040_6060);
    if coupled {
        write_mmio(DEMFRONT_CFG_38 + COUPLED_PHY_STRIDE, 0x0200_0023);
        write_mmio(DEMFRONT_CFG_3C + COUPLED_PHY_STRIDE, 0x0000_0060);
        let s4b4 = read_mmio(DEMFRONT_PHYON_4B4 + COUPLED_PHY_STRIDE);
        write_mmio(
            DEMFRONT_PHYON_4B4 + COUPLED_PHY_STRIDE,
            (s4b4 & 0xFFFF_0000) | 0x0000_015E,
        );
    }
    // demf_sw::prePhyOn builds a 27-quadword burst. The coupled PHY
    // receives a copy followed by its own +0x1d0 pair (0x293e6..0x294a4).
    let profile = read_mmio(RXTD_BASE + if coupled { 0x2d8 } else { 0x2e0 });
    let mask = read_mmio(DEMFRONT_BASE + 0x498);
    let mask = (mask & !0xff_0000) | ((profile & 0xff) << 16);
    write_mmio(DEMFRONT_BASE + 0x498, mask);
    if is_5g && !is_5g_160 && crate::pcss_ipc::is_coupled_secondary() {
        let s498 = read_mmio(DEMFRONT_BASE + 0x498 + COUPLED_PHY_STRIDE);
        write_mmio(
            DEMFRONT_BASE + 0x498 + COUPLED_PHY_STRIDE,
            s498 & !0x00ff_0000,
        );
    }
    if coupled {
        let secondary = (mask & !0xff_00ff) | ((profile >> 12) & 0x0f) | 0x10000;
        write_volatile(addr_of_mut!((*ofdm).demf_secondary_ctrl[0]), secondary);
        write_volatile(
            addr_of_mut!((*ofdm).demf_secondary_ctrl[1]),
            read_mmio(DEMFRONT_BASE + 0x49c),
        );
    }
    let mut initial = [0u32; 54];
    for (index, word) in initial.iter_mut().enumerate() {
        *word = read_mmio(DEMFRONT_SYM_CTRL_178 + (index as u32) * 4);
    }
    // 20/40/80 MHz (both 2.4 GHz and 5 GHz) advances LTF1 -> LTF2 -> SIGNAL -> first data -> data.
    let last = if is_5g_160 { 2 } else { 4 };
    for stage in 0..=last {
        let mut words = initial;
        prepare_demf_control(&mut words, is_5g, stage.min(2), profile);
        if stage >= 3 {
            // Exact stock `0x4b043546..4e`: data symbols use `bw_byte = 0x07` (`0x09` is
            // exclusively for `stage == 2` L-SIG `0x4b03fca4`).
            words[0] = (words[0] & !0x0000_FF00) | 0x0000_0700;
            words[(0x188 - 0x178) / 4] = 0x100;
            words[(0x1b0 - 0x178) / 4] |= 0x0001_0000;
            words[(0x220 - 0x178) / 4] &= !0x00FF_00FF;
            words[(0x238 - 0x178) / 4] = 0x0604_0000;
            words[(0x23c - 0x178) / 4] = 6;
            words[(0x240 - 0x178) / 4] = 0;
            words[(0x244 - 0x178) / 4] = 0x0030_0000;
            words[(0x248 - 0x178) / 4] &= !0xff00;
        }
        write_volatile(addr_of_mut!((*ofdm).demf_ctrl[stage]), words);
        let links = addr_of_mut!((*ofdm).d2_ctrl[stage]);
        let next = addr_of_mut!((*ofdm).d2_ctrl[(stage + 1).min(last)][0]) as u32;
        let copy = PcssDmacDesc {
            ctrl: 0x01B0_0A09,
            src_lo: addr_of_mut!((*ofdm).demf_ctrl[stage]) as u32,
            dst_lo: DEMFRONT_SYM_CTRL_178,
            next_desc: if coupled {
                addr_of_mut!((*links)[1]) as u32
            } else {
                next
            },
            ..PcssDmacDesc::zeroed()
        };
        write_volatile(addr_of_mut!((*links)[0]), copy);
        if coupled {
            write_volatile(
                addr_of_mut!((*links)[1]),
                PcssDmacDesc {
                    ctrl: 0x01B0_0209,
                    dst_lo: DEMFRONT_SYM_CTRL_178 + COUPLED_PHY_STRIDE,
                    next_desc: addr_of_mut!((*links)[2]) as u32,
                    ..copy
                },
            );
            write_volatile(
                addr_of_mut!((*links)[2]),
                PcssDmacDesc {
                    ctrl: 0x0010_0209,
                    src_lo: addr_of_mut!((*ofdm).demf_secondary_ctrl) as u32,
                    dst_lo: DEMFRONT_BASE + 0x1d0 + COUPLED_PHY_STRIDE,
                    next_desc: next,
                    ..PcssDmacDesc::zeroed()
                },
            );
        }
    }

    // Apply TXFD AMPI MAC-IF and ROBE2 enables for 5 GHz separately from CCK setup.
    if is_5g {
        write_mmio(TXFD_MAC_IF_DF8, 0x0004_3F14);
        write_mmio(TXFD_MAC_IF_DD0, 0x0001_0A00);
        write_mmio(TXFD_MAC_IF_E40, 0x0000_0008);
        write_mmio(TXFD_MAC_IF_E44, 0x0000_0100);
        write_mmio(TXFD_MAC_IF_E14, 0x0100_0001);
        write_mmio(TXFD_MAC_IF_E30, 0x0000_0AA0);
        write_mmio(TXFD_RUNTIME_CTRL_08, 0x1F40_0190);
        write_mmio(TXFD_MAC_IF_DDC, 0x0000_0BB8);
        write_mmio(TXFD_MAC_IF_EAC, 0x0000_0500);
        let txfd_ec = read_mmio(TXFD_RUNTIME_CTRL_EC);
        write_mmio(TXFD_RUNTIME_CTRL_EC, txfd_ec | 0x0001_0001u32);
        write_mmio(ROBE_IRQ_MASK, !0x2Du32);
        write_mmio(ROBE_MU_RX_EN_MASK, !0x01u32);
        write_mmio(ROBE_MU_CFG_58, 0x0000_0400);
        write_mmio(ROBE_AMPI_ENABLE_138, 0x0000_0001);
        write_mmio(ROBE_IRQ_STATUS_CLR, 0xFFFF_FFFF);
        write_mmio(ROBE_CFG_0, 0x0003_0101);
        write_mmio(ROBE_CFG_1, 0x0000_0000);
        write_mmio(ROBE2_IRQ_STATUS, 0xFFFF_FFFF);
        write_mmio(ROBE2_RX_FIFO_CFG, 0x5008_000F);
        write_mmio(ROBE2_ENABLE_2104, 0x0000_0001);
        let r2_bw = read_mmio(ROBE2_BW_CFG);
        write_mmio(ROBE2_BW_CFG, (r2_bw & !0xFFu32) | bw_code);
        let r2_en = read_mmio(ROBE2_RX_EN_MASK);
        write_mmio(ROBE2_RX_EN_MASK, r2_en | 0xFFFF_0000u32);
        let r2_298 = read_mmio(ROBE2_CFG_2298);
        write_mmio(ROBE2_CFG_2298, r2_298 | 0x0000_007Fu32);
        write_mmio(ROBE_DESC_RST0, 0);
        write_mmio(ROBE_DESC_RST1, 0);
        let r2_st = read_mmio(ROBE2_STATUS_CTRL);
        write_mmio(ROBE2_STATUS_CTRL, r2_st & !0x00FF_0000u32);
        systick::dsb();
        write_mmio(ROBE_CFG_0, 0x0003_0001);
        systick::dsb();
        let robe_c0_hi16 = (read_mmio(ROBE_PPDU_CNT_STAT) >> 16) & 0xFFFF;
        crate::pcss_ipc::update_cck_detail_xray_pdmem(
            read_volatile(addr_of_mut!((*ofdm).last_lsig)),
            robe_c0_hi16,
            read_volatile(addr_of_mut!((*ofdm).last_psdu_len)),
        );
    }

    arm_ofdm_timing(ofdm, is_5g, is_5g_160);
    dmac_quiesce_and_reset(PCSS_DMAC2_BASE);
    // Capture is also enabled while waiting for a preamble (0x281ba).
    dmac_load_channel(PCSS_DMAC2_BASE, 1, addr_of_mut!((*ofdm).d2_desc_ch1[0]));
    write_mmio(PCSS_DMAC2_BASE + 0x0044, 0);
    write_mmio(PCSS_DMAC2_BASE + 0x0040, 1);

    dmac_quiesce_and_reset(PCSS_DMAC3_BASE);
    dmac_load_channel(PCSS_DMAC3_BASE, 0, addr_of_mut!((*ofdm).d3_desc_ch0[0]));
    dmac_load_channel(PCSS_DMAC3_BASE, 1, addr_of_mut!((*ofdm).d3_desc_ch1[0]));
    dmac_load_channel(PCSS_DMAC3_BASE, 3, addr_of_mut!((*ofdm).d3_desc_ch3[0]));
    dmac_wait_channel_idle(PCSS_DMAC3_BASE, 4);
    dmac_load_channel(PCSS_DMAC3_BASE, 4, addr_of_mut!((*ofdm).d3_desc_ch4));
    write_mmio(PCSS_DMAC3_BASE + 0x0044, 0);
    write_mmio(PCSS_DMAC3_BASE + 0x0040, 1);

    write_volatile(
        addr_of_mut!((*ofdm).is_5g),
        if !is_5g {
            0
        } else if is_5g_160 {
            3
        } else {
            1
        },
    );
    write_volatile(addr_of_mut!((*ofdm).training_ready), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_active), 0);
    write_volatile(addr_of_mut!((*ofdm).sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).rxtd_sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_aux_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).sig_parsed), 0);
    write_volatile(addr_of_mut!((*ofdm).pkt_end_sent), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_storm_streak), 0);
    write_volatile(addr_of_mut!((*ofdm).storm_tripped), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_irq27_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_lsig_ok_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_len14_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_done_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_len30_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_bad_lsig_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_post_tx_sig_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_abort_sym), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_abort_sym_short_latched), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_abort_src_mask), 0);
    write_volatile(addr_of_mut!((*ofdm).last_tx_end_phyrf_ts), 0);
    write_volatile(addr_of_mut!((*ofdm).has_tx_end_ts), 0);
    write_volatile(addr_of_mut!((*ofdm).cur_ppdu_is_post_tx), 0);
    write_volatile(addr_of_mut!((*ofdm).post_tx_sig_xray), 0);
    write_volatile(addr_of_mut!((*ofdm).post_tx_end_xray), 0);
    write_volatile(addr_of_mut!((*ofdm).tx_preempted_ofdm), 0);
    write_volatile(addr_of_mut!((*ofdm).c0_at_sig), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_post_tx_pass), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_post_tx_fail), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_idle_14b6m_pass), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_idle_14b6m_fail), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_post_tx_non14_pass), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_post_tx_non14_fail), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_pass_robe_aux), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_fail_14b6m_c0_at_sig), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_ring2), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_has_post_tx_pass), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_len14_6m_pass), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_len14_6m_fail), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_post_tx_14b6m_pass), 0);
    write_volatile(addr_of_mut!((*ofdm).tt_post_tx_14b6m_fail), 0);
    write_volatile(addr_of_mut!((*ofdm).waiting_for_lsig), 0);
    write_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig), 0);
    write_volatile(addr_of_mut!((*ofdm).rxtd_needs_sw_rst), 0);
    write_volatile(addr_of_mut!((*ofdm).last_cfo_raw), 0);
    write_volatile(addr_of_mut!((*ofdm).last_ok_cfo_raw), 0);
    write_volatile(addr_of_mut!((*ofdm).last_bad_lsig0), 0);
    write_volatile(addr_of_mut!((*ofdm).last_bad_lsig1), 0);
    write_volatile(addr_of_mut!((*ofdm).last_bad_meta), 0);
    write_volatile(addr_of_mut!((*ofdm).rxtd_sw_rst_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).tx_preempt_cnt), 0);
    publish_ofdm_rx_xray(ofdm);
    publish_ofdm_truth_table(ofdm);
    crate::pcss_ipc::update_ofdm_post_tx_xray_pdmem(0, 0);
    #[cfg(feature = "ota_tx_1chain")]
    write_volatile(addr_of_mut!((*ofdm).detector_sample), None);
    write_volatile(addr_of_mut!((*ofdm).armed), 1);
}

#[cfg(feature = "cck_rx")]
const OFDM_ALL_IRQS: [u32; 15] = [
    NVIC_IRQ_RXTD_OFDM_DET,
    NVIC_IRQ_DEMF_SYM_BIT2,
    NVIC_IRQ_DEMF_SYM_BIT3,
    NVIC_IRQ_DEMF_SYM4,
    NVIC_IRQ_DEMF_SYM5,
    NVIC_IRQ_DEMF_AUX,
    NVIC_IRQ_ROBE_SIG_BIT3,
    NVIC_IRQ_ROBE_SIG_BIT4,
    NVIC_IRQ_ROBE_AUX,
    NVIC_IRQ_ROBE_PPDU_END,
    NVIC_IRQ_RXTD_OFDM_SYM,
    NVIC_IRQ_DEMF_FFT_SYM,
    NVIC_IRQ_DEMF_SIG,
    NVIC_IRQ_ROBE_SIG0,
    NVIC_IRQ_ROBE_SIG1,
];

#[cfg(feature = "cck_rx")]
fn enable_ofdm_rx_irqs(is_2g: bool) {
    // Exact stock `demf_sw::phyOn` (`0x28060..0x280F8`) & `robe_sw::phyOn` (`0x2DA18/0x2DA22`):
    // - Keep `IRQ 58/59` and `IRQ 107/108` DISABLED (`DEMF bit[2]` & `ROBE2 bit[3]` are HW-DMA
    //   triggers for `PCSS_DMAC2 ch 1` `IRQ 170` & `PCSS_DMAC3 ch 1` `IRQ 178`).
    // - Keep `IRQ 64` (`DEMF_AUX` = MU-MIMO/TXBF/CSI `0x30AA4`) DISABLED so it never fires
    //   spurious `DemFront` IRQs or hijacks OFDM symbol advance!
    let ofdm_irqs: [u32; 10] = [
        NVIC_IRQ_RXTD_OFDM_DET,
        NVIC_IRQ_DEMF_SYM4,
        NVIC_IRQ_DEMF_SYM5,
        NVIC_IRQ_ROBE_AUX,
        NVIC_IRQ_ROBE_PPDU_END,
        NVIC_IRQ_RXTD_OFDM_SYM,
        NVIC_IRQ_DEMF_FFT_SYM,
        NVIC_IRQ_DEMF_SIG,
        NVIC_IRQ_ROBE_SIG0,
        NVIC_IRQ_ROBE_SIG1,
    ];
    let mut idx: usize = 0;
    while idx < ofdm_irqs.len() {
        let irq = ofdm_irqs[idx];
        // Only the coupled path uses DEMFRONT's manual window advance.
        if !is_2g || !matches!(irq, NVIC_IRQ_DEMF_SYM4 | NVIC_IRQ_DEMF_SYM5) {
            Nvic::clear_pending_irq(irq);
            Nvic::enable_irq(irq);
        }
        idx += 1;
    }
}

/// Disarm OFDM RX NVIC lines (`27, 58, 59, 60, 61, 64, 107, 108, 109, 110, 161, 170, 173, 178, 182`)
/// and reset per-PPDU OFDM state.
#[cfg(feature = "cck_rx")]
fn disarm_ofdm_rx_irqs() {
    let mut i: usize = 0;
    while i < OFDM_ALL_IRQS.len() {
        Nvic::disable_irq(OFDM_ALL_IRQS[i]);
        Nvic::clear_pending_irq(OFDM_ALL_IRQS[i]);
        i += 1;
    }
    let ofdm = OFDM_RX_ENGINE.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*ofdm).armed), 0);
        write_volatile(addr_of_mut!((*ofdm).ofdm_active), 0);
        write_volatile(addr_of_mut!((*ofdm).sym_cnt), 0);
        write_volatile(addr_of_mut!((*ofdm).sig_parsed), 0);
        write_volatile(addr_of_mut!((*ofdm).pkt_end_sent), 0);
        write_volatile(addr_of_mut!((*ofdm).ofdm_storm_streak), 0);
        write_volatile(addr_of_mut!((*ofdm).storm_tripped), 0);
    }
}

/// Temporarily mute OFDM RX IRQs after a storm burst without revoking `armed`,
/// so `note_main_loop_progress()` automatically re-arms OFDM RX after cooldown.
#[cfg(feature = "cck_rx")]
unsafe fn suspend_ofdm_rx_irqs_for_storm(ofdm: *mut OfdmRxEngine) {
    let mut i: usize = 0;
    while i < OFDM_ALL_IRQS.len() {
        Nvic::disable_irq(OFDM_ALL_IRQS[i]);
        Nvic::clear_pending_irq(OFDM_ALL_IRQS[i]);
        i += 1;
    }
    if read_volatile(addr_of_mut!((*ofdm).sig_parsed)) != 0
        && read_volatile(addr_of_mut!((*ofdm).pkt_end_sent)) == 0
    {
        dmac_wait_channel_idle(PCSS_DMAC3_BASE, 3);
        write_volatile(addr_of_mut!((*ofdm).pkt_end_tlv[1]), 0x0000_0008);
        dmac_trigger_channel(PCSS_DMAC3_BASE, 4);
        dmac_wait_channel_idle(PCSS_DMAC3_BASE, 4);
    }
    write_volatile(addr_of_mut!((*ofdm).training_ready), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_active), 0);
    write_volatile(addr_of_mut!((*ofdm).sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).rxtd_sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_aux_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).sig_parsed), 0);
    write_volatile(addr_of_mut!((*ofdm).pkt_end_sent), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_ready), 0);
    write_volatile(addr_of_mut!((*ofdm).payload_queued), 0);
    write_volatile(addr_of_mut!((*ofdm).waiting_for_lsig), 0);
    write_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig), 0);
    let mailbox = crate::ipc::M3_MAILBOX.as_ptr();
    let now = read_volatile(addr_of_mut!((*mailbox).systick_ticks));
    write_volatile(addr_of_mut!((*ofdm).storm_trip_tick), now);
    write_volatile(addr_of_mut!((*ofdm).storm_tripped), 1);
}

/// Re-arm OFDM RX IRQs and DMA descriptors after the storm cooldown expires.
#[cfg(feature = "cck_rx")]
unsafe fn rearm_ofdm_after_storm(ofdm: *mut OfdmRxEngine, is_5g: bool) {
    let coupled = is_coupled_demf(ofdm);
    write_mmio(RXTD_IRQ_STATUS, 0x0000_0008);
    write_mmio(DEMFRONT_IRQ_CLEAR, !0x0000_013Du32);
    write_mmio(DEMFRONT_IRQ_STATUS, 0x0000_0035u32);
    if coupled {
        write_mmio(DEMFRONT_IRQ_CLEAR + COUPLED_PHY_STRIDE, !0x0000_013Du32);
        write_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE, 0x0000_0035u32);
    }
    write_mmio(ROBE2_IRQ_CLEAR, !0x0000_0078u32);
    write_mmio(ROBE2_IRQ_STATUS, 0x0000_0078u32);
    write_mmio(PCSS_DMAC2_BASE + 0x0058, 0);
    write_mmio(PCSS_DMAC3_BASE + 0x0058, 0);
    dmac_load_channel(PCSS_DMAC2_BASE, 1, addr_of_mut!((*ofdm).d2_desc_ch1[0]));
    dmac_load_channel(PCSS_DMAC3_BASE, 0, addr_of_mut!((*ofdm).d3_desc_ch0[0]));
    dmac_load_channel(PCSS_DMAC3_BASE, 1, addr_of_mut!((*ofdm).d3_desc_ch1[0]));
    dmac_load_channel(PCSS_DMAC3_BASE, 3, addr_of_mut!((*ofdm).d3_desc_ch3[0]));
    dmac_wait_channel_idle(PCSS_DMAC3_BASE, 4);
    dmac_load_channel(PCSS_DMAC3_BASE, 4, addr_of_mut!((*ofdm).d3_desc_ch4));
    systick::dsb();

    write_volatile(addr_of_mut!((*ofdm).storm_tripped), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_storm_streak), 0);
    let rec = read_volatile(addr_of_mut!((*ofdm).storm_recoveries)).wrapping_add(1);
    write_volatile(addr_of_mut!((*ofdm).storm_recoveries), rec);
    let eng = CCK_RX_ENGINE.as_ptr();
    if read_volatile(addr_of_mut!((*eng).reason)) == 3 {
        write_volatile(addr_of_mut!((*eng).reason), 0);
    }
    enable_ofdm_rx_irqs(!is_5g);
    publish_cck_xray(true);
    trace_event(0x4E00_0000 | (rec & 0xFFFF));
}

/// Check & bump OFDM ISR storm streak; trips and temporarily mutes OFDM IRQs if `>= 2048`
/// consecutive ISRs fire without main-loop progress or PPDU completion. Main loop auto-rearms
/// after [`OFDM_STORM_COOLDOWN_TICKS`].
#[cfg(feature = "cck_rx")]
unsafe fn bump_ofdm_irq_and_check_storm(ofdm: *mut OfdmRxEngine) -> bool {
    let cnt = read_volatile(addr_of_mut!((*ofdm).ofdm_irq_cnt)).wrapping_add(1);
    write_volatile(addr_of_mut!((*ofdm).ofdm_irq_cnt), cnt);
    let streak = read_volatile(addr_of_mut!((*ofdm).ofdm_storm_streak)).saturating_add(1);
    write_volatile(addr_of_mut!((*ofdm).ofdm_storm_streak), streak);
    if streak >= CCK_IRQ32_STORM_STREAK_LIMIT {
        suspend_ofdm_rx_irqs_for_storm(ofdm);
        let eng = CCK_RX_ENGINE.as_ptr();
        write_volatile(addr_of_mut!((*eng).reason), 3);
        publish_cck_xray(false);
        return true;
    }
    false
}

/// Adjust `ROBE4 + 0x4078` BCC bit count away from the 64-bit flush-boundary stall residues
/// (`raw_bits & 0x3F in {0, 56}`) while strictly preserving `robe4_bits + 6 <= air_bits` so
/// Viterbi never overflows `num_syms`.
#[cfg(feature = "cck_rx")]
#[inline(never)]
const fn adjust_robe4_bcc_bits(raw_bits: u32, air_bits: u32) -> u32 {
    match raw_bits & 0x3F {
        0 => {
            if raw_bits.wrapping_add(14) <= air_bits {
                raw_bits.wrapping_add(8)
            } else if raw_bits.wrapping_add(8) <= air_bits {
                raw_bits.wrapping_add(2)
            } else {
                raw_bits
            }
        }
        56 => {
            if raw_bits.wrapping_add(22) <= air_bits {
                raw_bits.wrapping_add(16)
            } else if raw_bits.wrapping_add(16) <= air_bits {
                raw_bits.wrapping_add(10)
            } else if raw_bits.wrapping_add(8) <= air_bits {
                raw_bits.wrapping_add(2)
            } else {
                raw_bits
            }
        }
        _ => raw_bits,
    }
}

/// Latch the length before ROBE accepts payload bytes (0x1f1aa, 0x3e7d0).
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn latch_legacy_psdu_length(length: u32) {
    let ctrl = read_mmio(ROBE_CCK_PSDU_LEN_CTRL);
    write_mmio(ROBE_CCK_PSDU_LEN_CTRL, ctrl & !0x00ff_00ff);
    write_mmio(ROBE_CCK_PSDU_LEN, length);
    let ctrl = read_mmio(ROBE_CCK_PSDU_LEN_CTRL);
    write_mmio(ROBE_CCK_PSDU_LEN_CTRL, (ctrl & !0x00ff_0000) | 0x0001_0000);
}

/// Hand off the decoder when both IRQs have arrived (`0x30258`, `0x481d8`, `0x41904`).
/// Returns `true` when `DMAC3 ch 0` ran (Link 1 already W1C-cleared `ROBE2_IRQ_STATUS = 0x20`).
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn start_robe_payload(ofdm: *mut OfdmRxEngine) -> bool {
    if read_volatile(addr_of_mut!((*ofdm).robe_ready)) != 0
        && read_volatile(addr_of_mut!((*ofdm).payload_queued)) != 0
        && !is_rxtd_gated_for_tx()
        && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
    {
        write_volatile(addr_of_mut!((*ofdm).payload_queued), 0);
        write_volatile(addr_of_mut!((*ofdm).robe_ready), 0);
        dmac_trigger_channel(PCSS_DMAC3_BASE, 0);
        dmac_wait_channel_idle(PCSS_DMAC3_BASE, 0);
        true
    } else {
        false
    }
}

/// Decoded 48-bit 802.11n HT-SIG1+HT-SIG2 fields for 20 MHz 1SS (`MCS 0..=7`) RX.
#[cfg(feature = "cck_rx")]
#[derive(Clone, Copy)]
struct HtSig20Decoded {
    mcs: u32,
    psdu_len: u32,
    ldpc: u32,
    short_gi: u32,
    mod_idx: u32,
    code_idx: u32,
    nbpscs: u32,
    ndbps: u32,
    num_syms: u32,
    dur_us: u32,
}

/// Validate and decode a 48-bit 802.11n HT-SIG (`w0 = bits[31:0]`, `w1 = bits[47:32] + CRC8 status`)
/// matching stock `m3_fw.elf 0x450a4..0x453b4` & `0x4716c..0x471ea` for 20 MHz 1SS (`MCS 0..=7`).
#[cfg(feature = "cck_rx")]
const fn parse_ht_sig_20mhz_1ss(w0: u32, w1: u32) -> Option<HtSig20Decoded> {
    // Hardware ROBE4 CRC8 failure sets sign bit (`w1 as i32 <= -1`, `0x47176`).
    if (w1 & 0x8000_0000) != 0 {
        return None;
    }
    // Wave 2 accepts 1SS MCS 0..=7 (`w0[6:3] == 0`), 20 MHz (`w0[7] == 0`), non-STBC (`w0[29:28] == 0`).
    if (w0 & 0x0000_00f8) != 0 || ((w0 >> 28) & 0x3) != 0 {
        return None;
    }
    let psdu_len = (w0 >> 8) & 0xffff;
    if psdu_len < CCK_MIN_PSDU_BYTES {
        return None;
    }
    let mcs = w0 & 0x7;
    let ldpc = (w0 >> 30) & 1;
    let short_gi = (w0 >> 31) & 1;
    // Exact stock `0x1aab4` HT MCS LUT -> `(mod_idx, code_idx, nbpscs, ndbps_20mhz_1ss)`.
    let (mod_idx, code_idx, nbpscs, ndbps): (u32, u32, u32, u32) = match mcs {
        0 => (0, 0, 1, 26),
        1 => (1, 0, 2, 52),
        2 => (1, 2, 2, 78),
        3 => (2, 0, 4, 104),
        4 => (2, 2, 4, 156),
        5 => (3, 1, 6, 208),
        6 => (3, 2, 6, 234),
        _ => (3, 3, 6, 260),
    };
    let overhead = if ldpc != 0 { 16 } else { 22 };
    let bits = (psdu_len << 3).wrapping_add(overhead);
    let num_syms = bits.div_ceil(ndbps);
    let data_us = if short_gi != 0 {
        num_syms.saturating_mul(36).div_ceil(10)
    } else {
        num_syms.saturating_mul(4)
    };
    let raw_dur = 36u32.saturating_add(data_us);
    let dur_us = if raw_dur > 0xffff { 0xffff } else { raw_dur };
    Some(HtSig20Decoded {
        mcs,
        psdu_len,
        ldpc,
        short_gi,
        mod_idx,
        code_idx,
        nbpscs,
        ndbps,
        num_syms,
        dur_us,
    })
}

#[cfg(feature = "cck_rx")]
const _: () = {
    // Valid HT20 MCS 7 SGI LDPC, 1500 B PSDU.
    let w0_mcs7 = 7u32 | (1500u32 << 8) | (1u32 << 30) | (1u32 << 31);
    let parsed = match parse_ht_sig_20mhz_1ss(w0_mcs7, 0x0000_0055) {
        Some(v) => v,
        None => panic!("expected valid HT20 MCS7"),
    };
    assert!(parsed.mcs == 7 && parsed.psdu_len == 1500 && parsed.ldpc == 1 && parsed.short_gi == 1);
    assert!(parsed.mod_idx == 3 && parsed.code_idx == 3 && parsed.nbpscs == 6);
    assert!(parsed.num_syms == 47);
    assert!(parsed.dur_us == 36 + 170);

    // Reject CRC8 fail, HT40, 2SS (MCS 8), and too-short PSDU.
    assert!(parse_ht_sig_20mhz_1ss(w0_mcs7, 0x8000_0000).is_none());
    assert!(parse_ht_sig_20mhz_1ss(w0_mcs7 | (1 << 7), 0).is_none());
    assert!(parse_ht_sig_20mhz_1ss(8 | (100 << 8), 0).is_none());
    assert!(parse_ht_sig_20mhz_1ss(13 << 8, 0).is_none());
};

/// Push `count` 32-bit AMPI TLV words directly to `ROBE_AMPI_TLV_FIFO` (`0x0012_00F8`) via CPU
/// MMIO writes (zero `PCSS_DMAC3 ch 3` contention with `DMAC3 ch 0` `start_robe_payload`).
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn push_ampi_tlv_mmio(words: *const u32, count: usize) {
    let mut i: usize = 0;
    while i < count {
        write_mmio(ROBE_AMPI_TLV_FIFO, read_volatile(words.add(i)));
        i += 1;
    }
    systick::dsb();
}

/// Emit legacy OFDM AMPI header TLVs (`0x4C` -> `latch` -> optional `0x53`/`0x66`/`0x4E`) strictly
/// via pre-payload CPU MMIO and IMMEDIATELY launch `start_robe_payload(ofdm)` (`DMAC3 ch 0`).
/// When `defer_tail` is true (`maybe_ht` 6 Mbps `len % 3 == 0`), `0x4C` + `latch` + `DMAC3 ch 0`
/// still run at `sym == 2` (exact stock `0x481ee` so `ROBE4` NEVER drops Symbol 3 = Data Sym 1 or
/// `HT-SIG1`), while `0x53`/`0x66`/`0x4E` (or `0x53`/`0x55`/`0x66`/`0x4E` for HT20) follow at
/// `sym == 3` / `HT-SIG` decode (`ZERO PCSS_DMAC3 ch 3` on 2.4 GHz).
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn emit_legacy_ofdm_ampi_headers(
    ofdm: *mut OfdmRxEngine,
    ppdu_id: u32,
    lsig: u32,
    dur_us: u32,
    psdu_len: u32,
    defer_tail: bool,
) -> bool {
    write_volatile(
        addr_of_mut!((*ofdm).rssi_tlv[1]),
        ((ppdu_id & 0xFFFF) << 16) | 0x0000_0F02,
    );
    write_volatile(addr_of_mut!((*ofdm).lsig_a_tlv[1]), lsig & 0x00FF_FFFF);
    write_volatile(addr_of_mut!((*ofdm).pkt_end1_tlv[1]), dur_us);
    write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[1]), ppdu_id & 0xFFFF);
    write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[2]), 0x0000_0100);
    write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[3]), 0);
    // Atomically emit `0x4C`..`0x4E` + set `sig_parsed = 1` (~0.35 us) so priority-0x00 TX
    // (`IRQ 187`) can never tear `0x4C` mid-TLV or leave an orphaned `0x4C` without `0x4F`
    // (`#856`/`#858` `flush=0x09` / `txfd=0x0104` fix!).
    systick::disable_irqs();
    if is_rxtd_gated_for_tx()
        || read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0
        || read_volatile(addr_of_mut!((*ofdm).ofdm_active)) == 0
    {
        systick::enable_irqs();
        return false;
    }
    write_mmio(ROBE_CMD_STROBE, 2);
    systick::dsb();
    write_mmio(ROBE_CMD_STROBE, 0);
    systick::dsb();
    write_volatile(
        addr_of_mut!((*ofdm).crc_checked_at_signal),
        read_mmio(ROBE_MPDU_CHK_STAT) >> 16,
    );
    let robe_c0_sig = read_mmio(ROBE_PPDU_CNT_STAT);
    write_volatile(addr_of_mut!((*ofdm).c0_at_sig), robe_c0_sig & 0xFF);
    write_volatile(
        addr_of_mut!((*ofdm).fcs_passed_at_signal),
        robe_c0_sig >> 16,
    );
    push_ampi_tlv_mmio(addr_of_mut!((*ofdm).rssi_tlv[0]) as *const u32, 37);
    latch_legacy_psdu_length(psdu_len);
    write_mmio(ROBE2_IRQ_STATUS, 8);
    if !defer_tail {
        push_ampi_tlv_mmio(addr_of_mut!((*ofdm).lsig_a_tlv[0]) as *const u32, 2);
        push_ampi_tlv_mmio(addr_of_mut!((*ofdm).pkt_end1_tlv[0]) as *const u32, 2);
        push_ampi_tlv_mmio(addr_of_mut!((*ofdm).common_usr_tlv[0]) as *const u32, 4);
    }
    write_volatile(addr_of_mut!((*ofdm).sig_parsed), 1);
    write_volatile(addr_of_mut!((*ofdm).payload_queued), 1);
    systick::enable_irqs();
    start_robe_payload(ofdm);
    true
}

/// Publish the 2-word `0.5tx168` OFDM RX X-ray (`PDMEM + 0x09AC` / `+0x09B0`):
/// - `+0x09AC`: `(irq27<<24) | (lsig_ok<<16) | (len14<<8) | done`
/// - `+0x09B0`: `(len30<<24) | (bad_lsig<<16) | (post_tx_sig<<8) | ((abort_src_mask & 0xF0) | (abort_sym & 0x0F))`
///   where `abort_src_mask`: `b4=IRQ25_RXTD_ABORT`, `b5=IRQ56_DEMF_ERR`,
///   `b6=close_pending_ofdm (preempt)`, `b7=main-loop 30ms timeout`, and
///   `abort_sym`: `sym_cnt.min(15)` at post-`lsig_ok` abort (prioritizing `len14`/`len30`).
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn publish_ofdm_rx_xray(ofdm: *mut OfdmRxEngine) {
    let counts = ((read_volatile(addr_of_mut!((*ofdm).ofdm_irq27_cnt)) & 0xFF) << 24)
        | ((read_volatile(addr_of_mut!((*ofdm).ofdm_lsig_ok_cnt)) & 0xFF) << 16)
        | ((read_volatile(addr_of_mut!((*ofdm).ofdm_len14_cnt)) & 0xFF) << 8)
        | (read_volatile(addr_of_mut!((*ofdm).ofdm_done_cnt)) & 0xFF);
    let abort_lo8 = (read_volatile(addr_of_mut!((*ofdm).ofdm_abort_src_mask)) & 0xF0)
        | (read_volatile(addr_of_mut!((*ofdm).ofdm_abort_sym)) & 0x0F);
    let detail = ((read_volatile(addr_of_mut!((*ofdm).ofdm_len30_cnt)) & 0xFF) << 24)
        | ((read_volatile(addr_of_mut!((*ofdm).ofdm_bad_lsig_cnt)) & 0xFF) << 16)
        | ((read_volatile(addr_of_mut!((*ofdm).ofdm_post_tx_sig_cnt)) & 0xFF) << 8)
        | abort_lo8;
    crate::pcss_ipc::update_ofdm_rx_xray_pdmem(counts, detail);
}

#[cfg(feature = "cck_rx")]
#[inline]
unsafe fn publish_ofdm_truth_table(_ofdm: *mut OfdmRxEngine) {
    crate::pcss_ipc::update_ofdm_truth_table_pdmem(0, 0, 0, 0);
}

#[cfg(feature = "cck_rx")]
unsafe fn record_ofdm_truth_table(
    _ofdm: *mut OfdmRxEngine,
    _chk_delta: u32,
    _pass_delta: u32,
    _end_sym: u32,
    _was_post_tx: bool,
) {
    // Retired `0.5tx188` debug truth-table counters to preserve `.text` headroom (`<= 0xAF00`);
    // `OfdmRxEngine` fields stay in place to keep `.data` layout invariant.
}

/// Parse 24-bit 802.11a/g `L-SIG` (`m3_fw.elf 0x485AC..0x48694` + LUT `0x1AAD4`) or 48-bit
/// 802.11n `HT-SIG1+HT-SIG2` (`0x450a4..0x453b4`), then push AMPI header TLVs via `PCSS_DMAC3 ch 3`.
#[cfg(feature = "cck_rx")]
unsafe fn handle_ofdm_sig_decoded() {
    let ofdm = OFDM_RX_ENGINE.as_ptr();
    let eng = CCK_RX_ENGINE.as_ptr();
    let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
    let active = read_volatile(addr_of_mut!((*ofdm).ofdm_active));
    let ht_stage = read_volatile(addr_of_mut!((*ofdm).ht_stage));
    let expecting_ht_sig = !is_5g && active == 2 && ht_stage == 2;
    if read_volatile(addr_of_mut!((*ofdm).armed)) == 0
        || (active != 1 && !expecting_ht_sig)
        || is_rxtd_gated_for_tx()
        || read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0
    {
        return;
    }
    // Never disturb an active 2.4 GHz 802.11b CCK packet mid-stream!
    if !is_5g && read_volatile(addr_of_mut!((*eng).cck_sync_armed)) == 8 {
        return;
    }
    if bump_ofdm_irq_and_check_storm(ofdm) {
        return;
    }

    // 802.11n HT20 mixed-mode HT-SIG1+HT-SIG2 decode (second ROBE4 decode after sym-3 Q-BPSK).
    if expecting_ht_sig {
        let w0 = read_volatile(addr_of_mut!((*ofdm).lsig_capture[0]));
        let w1 = read_volatile(addr_of_mut!((*ofdm).lsig_capture[1]));
        let Some(ht) = parse_ht_sig_20mhz_1ss(w0, w1) else {
            finish_ofdm_ppdu(true, 0);
            return;
        };
        let lsig = read_volatile(addr_of_mut!((*ofdm).last_lsig));
        write_volatile(addr_of_mut!((*ofdm).ht_stage), 3);
        write_volatile(addr_of_mut!((*ofdm).ht_short_gi), ht.short_gi);
        write_volatile(addr_of_mut!((*ofdm).ht_mcs), ht.mcs);
        write_volatile(addr_of_mut!((*ofdm).ht_ldpc), ht.ldpc);
        write_volatile(addr_of_mut!((*ofdm).sig_parsed), 1);
        write_volatile(addr_of_mut!((*ofdm).last_psdu_len), ht.psdu_len);
        write_volatile(addr_of_mut!((*ofdm).last_data_symbol), ht.num_syms + 6);
        write_volatile(
            addr_of_mut!((*ofdm).crc_checked_at_signal),
            read_mmio(ROBE_MPDU_CHK_STAT) >> 16,
        );
        let robe_c0_sig = read_mmio(ROBE_PPDU_CNT_STAT);
        write_volatile(addr_of_mut!((*ofdm).c0_at_sig), robe_c0_sig & 0xFF);
        write_volatile(
            addr_of_mut!((*ofdm).fcs_passed_at_signal),
            robe_c0_sig >> 16,
        );

        // `demf_tones[2]` is programmed for 52-tone HT-DATA at `sym == 6` (strictly AFTER
        // `sym == 5` finishes 56-tone `HT-LTF1` channel estimation so `HT-LTF1` is never clobbered).

        // Program ROBE4 + 0x4068..+0x407C for 52-tone HT20 payload (`0x41420..0x4146c`, `0x2e590`).
        write_volatile(
            addr_of_mut!((*ofdm).robe4_cfg_words[0]),
            (ht.mcs << 24) | 0x0034,
        );
        write_volatile(
            addr_of_mut!((*ofdm).robe4_cfg_words[1]),
            0x1101_0100 | (ht.mcs & 0x0f),
        );
        write_volatile(
            addr_of_mut!((*ofdm).robe4_cfg_words[2]),
            (ht.nbpscs << 16) | (ht.code_idx << 8) | if ht.ldpc != 0 { 1 } else { 3 },
        );
        write_volatile(
            addr_of_mut!((*ofdm).robe4_cfg_words[3]),
            if ht.ldpc != 0 { 0 } else { 1 },
        );
        let ht_raw_bits = (ht.psdu_len << 3).wrapping_add(16);
        let ht_air_bits = ht.num_syms.saturating_mul(ht.ndbps);
        let ht_robe4_bits = if ht.ldpc == 0 {
            adjust_robe4_bcc_bits(ht_raw_bits, ht_air_bits)
        } else {
            ht_raw_bits
        };
        write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[4]), ht_robe4_bits);
        // Exact stock `0x3f054` (`[r4, #0x486e] = 0x34`): 52-tone HT20 data uses `0x0034_0000`.
        write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[5]), 0x0034_0000);
        let ppdu_id = read_volatile(addr_of_mut!((*ofdm).ppdu_id)) & 0xFFFF;
        write_volatile(
            addr_of_mut!((*ofdm).rssi_tlv[1]),
            (ppdu_id << 16) | 0x0000_0F02,
        );
        write_volatile(
            addr_of_mut!((*ofdm).lsig_a_tlv[1]),
            (lsig & 0x00FF_FFFF) | (2u32 << 24),
        );
        write_volatile(addr_of_mut!((*ofdm).ht_sig_tlv[1]), w0 & 0x00FF_FFFF);
        write_volatile(
            addr_of_mut!((*ofdm).ht_sig_tlv[2]),
            (w0 >> 24) | ((w1 & 0xFFFF) << 8),
        );
        write_volatile(addr_of_mut!((*ofdm).pkt_end1_tlv[1]), ht.dur_us);
        write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[1]), ppdu_id & 0xFFFF);
        write_volatile(
            addr_of_mut!((*ofdm).common_usr_tlv[2]),
            (ht.short_gi << 12) | 0x0000_0100,
        );
        write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[3]), ht.ldpc);
        // `0x4C RSSI_LEGACY` & `ROBE_CMD_STROBE` were already emitted pre-payload at `sym == 2`;
        // latch decoded HT20 PSDU length, launch 52-tone HT-DATA (`DMAC3 ch 0`), and then push
        // deferred `0x53`/`0x55`/`0x66`/`0x4E` strictly via hardware-DREQ `PCSS_DMAC3 ch 3`
        // (`d3_desc_ch3_ht[1]`) AFTER `ch 0` (ZERO CPU MMIO to `0x0012_00F8` post-`ch 0`!).
        latch_legacy_psdu_length(ht.psdu_len);
        write_mmio(ROBE2_IRQ_STATUS, 8);
        write_volatile(addr_of_mut!((*ofdm).payload_queued), 1);
        start_robe_payload(ofdm);
        dmac_wait_channel_idle(PCSS_DMAC3_BASE, 3);
        dmac_load_channel(PCSS_DMAC3_BASE, 3, addr_of_mut!((*ofdm).d3_desc_ch3_ht[1]));
        dmac_trigger_channel(PCSS_DMAC3_BASE, 3);
        return;
    }

    // IRQ 178 is raised by the completed DMAC3 writeback. A stale MMIO
    // value from the previous decoder run is not a valid capture.
    let lsig = read_volatile(addr_of_mut!((*ofdm).lsig_capture[0]));
    let lsig_w1 = read_volatile(addr_of_mut!((*ofdm).lsig_capture[1]));

    // A legacy SIGNAL field has an OFDM rate, a clear reserved bit,
    // even parity across bits 0..17 and a zero six-bit convolutional tail.
    // Reject malformed captures before publishing any AMPI metadata.
    let psdu_len = (lsig >> 5) & 0x0fff;
    let bad_mask = u32::from((lsig & 0x00fc_0018) != 0x08)
        | (u32::from(((lsig & 0x0003_ffff).count_ones() & 1) != 0) << 1)
        | (u32::from(psdu_len < CCK_MIN_PSDU_BYTES) << 2)
        | (u32::from(lsig_w1 >= 0x4000_0000) << 3);
    if bad_mask != 0 {
        let bad = read_volatile(addr_of_mut!((*ofdm).ofdm_bad_lsig_cnt)).wrapping_add(1);
        write_volatile(addr_of_mut!((*ofdm).ofdm_bad_lsig_cnt), bad);
        if is_5g {
            let sym = read_volatile(addr_of_mut!((*ofdm).sym_cnt)) & 0xFF;
            let cfo_hi16 = read_volatile(addr_of_mut!((*ofdm).last_cfo_raw)) & 0xFFFF_0000;
            let flags = bad_mask
                | (u32::from(read_volatile(addr_of_mut!((*ofdm).rxtd_needs_sw_rst)) != 0) << 4)
                | (u32::from(read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0) << 5);
            let meta = cfo_hi16 | (sym << 8) | (flags & 0xFF);
            write_volatile(addr_of_mut!((*ofdm).last_bad_lsig0), lsig);
            write_volatile(addr_of_mut!((*ofdm).last_bad_lsig1), lsig_w1);
            write_volatile(addr_of_mut!((*ofdm).last_bad_meta), meta);
            let ok_cfo_hi16 = read_volatile(addr_of_mut!((*ofdm).last_ok_cfo_raw)) & 0xFFFF_0000;
            let sw_cnt = read_volatile(addr_of_mut!((*ofdm).rxtd_sw_rst_cnt)) & 0xFF;
            let tp_cnt = read_volatile(addr_of_mut!((*ofdm).tx_preempt_cnt)) & 0xFF;
            crate::pcss_ipc::update_ofdm_truth_table_pdmem(
                lsig,
                meta,
                lsig_w1,
                ok_cfo_hi16 | (sw_cnt << 8) | tp_cnt,
            );
            if read_volatile(addr_of_mut!((*ofdm).ofdm_lsig_ok_cnt)) == 0 {
                crate::pcss_ipc::update_cck_detail_xray_pdmem(
                    lsig,
                    lsig_w1 >> 16,
                    (lsig_w1 & 0xFF00) | sym,
                );
            }
        }
        publish_ofdm_rx_xray(ofdm);
        finish_ofdm_ppdu(true, 0);
        return;
    }
    const LSIG_NDBPS_LUT: [u8; 8] = [192, 96, 48, 24, 216, 144, 72, 36];
    let lut_idx = (lsig & 7) as usize;
    let ndbps = LSIG_NDBPS_LUT[lut_idx] as u32;
    let num_syms = ((psdu_len << 3).wrapping_add(21).wrapping_add(ndbps)) / ndbps;
    // Exact stock `m3_fw.elf 0x46606..0x46630` & `CckRxEngine`: `0x66 PKT_END_PART1` carries
    // payload data duration ONLY (`num_syms * 4 us`).
    let dur_us = num_syms.saturating_mul(4).min(0xFFFF);

    let ppdu_id = read_volatile(addr_of_mut!((*ofdm).ppdu_id)).wrapping_add(1) & 0xFFFF;
    crate::pcss_ipc::count_ofdm_irq(crate::pcss_ipc::OfdmIrq::ValidLsig);
    write_volatile(addr_of_mut!((*ofdm).ppdu_id), ppdu_id);
    write_volatile(addr_of_mut!((*ofdm).ofdm_active), 2);
    write_volatile(addr_of_mut!((*ofdm).last_lsig), lsig);
    write_volatile(addr_of_mut!((*ofdm).last_psdu_len), psdu_len);

    // Proven `0.5tx236` rule (4-for-4 confirmed in `#579` `0.5tx243`): NEVER touch
    // `PCSS_DMAC3 ch 3` or defer `0x53`/`0x66`/`0x4E` past `start_robe_payload()` (`DMAC3 ch 0`)
    // on 2.4 GHz! Keep `maybe_ht = false` so ALL 2.4 GHz legacy OFDM frames (including `30 B`
    // 6 Mbps Auth/Assoc) emit `0x4C -> latch -> 0x53 -> 0x66 -> 0x4E` via pre-payload CPU MMIO
    // before `DMAC3 ch 0` with zero dropped Symbol 3 bits and zero `DMAC3 ch 3` wedge.
    let maybe_ht = false;
    write_volatile(addr_of_mut!((*ofdm).ht_stage), if maybe_ht { 1 } else { 0 });
    if maybe_ht {
        write_volatile(addr_of_mut!((*ofdm).deferred_dur_us), dur_us);
    }

    // `0.5tx197`/`0.5tx228`/`0.5tx283` `ROBE4` 64-bit flush-boundary fix: whenever
    // `raw_bits = (psdu_len << 3) + 16` lands on `0 mod 64` (`14, 30, 94, 102, 110, 118 [TCP SYN],
    // 126, 134, 142, 150, 158, 166, ...`) or `56 mod 64` (`93, 101, 109, 117, 141, 165, 189, ...`),
    // pad `robe4_bits` past the 64-bit flush stall while preserving `robe4_bits + 6 <= air_bits`.
    let raw_bits = (psdu_len << 3).wrapping_add(16);
    let air_bits = num_syms.wrapping_mul(ndbps);
    let robe4_bits = adjust_robe4_bcc_bits(raw_bits, air_bits);
    let bits = [6u8, 4, 2, 1][lut_idx & 3] as u32;
    let code = legacy_ofdm_code_rate(lsig);
    write_volatile(
        addr_of_mut!((*ofdm).robe4_cfg_words[1]),
        0x1001_0100 | (lsig & 15),
    );
    write_volatile(
        addr_of_mut!((*ofdm).robe4_cfg_words[2]),
        (bits << 16) | (code << 8) | 3,
    );
    let is_5g_160 = read_volatile(addr_of_mut!((*ofdm).is_5g)) == 3;
    if !is_5g_160 {
        // Exact stock `0x48176`: clear `[0x480b]` (`waiting_for_lsig`) before committing
        // `demf_ctrl[3]` / `demf_tones[2]` + `DMAC3 ch 0` + `DMAC2 ch 0/2`.
        write_volatile(addr_of_mut!((*ofdm).waiting_for_lsig), 0);
        write_volatile(addr_of_mut!((*ofdm).last_data_symbol), num_syms + 2);
        // Stock `m3_fw.elf 0x48182 -> 0x42eb8 -> 0x3e644/0x3e79c`: program `demf_tones[2]` &
        // `demf_ctrl[3..=4]` from the REAL validated `lsig` strictly BEFORE `DMAC2 ch 0/2` fires!
        prepare_legacy_data(ofdm);
        if maybe_ht {
            // Exact stock `0x3e6ce`/`0x3e6ee`: tag sym 3 as `0x07` (`HT-SIG1`/legacy 6M sym 1)
            // with `0x240 = 0x0101` so Q-BPSK hardware detection (`DEMF bit[4]`) arms cleanly.
            let ctrl3 = addr_of_mut!((*ofdm).demf_ctrl[3]);
            write_volatile(addr_of_mut!((*ctrl3)[(0x23c - 0x178) / 4]), 7);
            write_volatile(addr_of_mut!((*ctrl3)[(0x240 - 0x178) / 4]), 0x101);
        }
    } else {
        // Wave 4A 5 GHz 160 MHz multi-rate legacy OFDM (`6..54 Mbps`): program modulation & rate-tag
        // in `demf_tones[2]` before `DMAC2 ch 2` fires.
        let modulation = 3 - (lsig & 3);
        let is_6m = (lsig & 0xf) == 0x0b;
        write_volatile(
            addr_of_mut!((*ofdm).demf_tones[2][10]),
            if is_6m { 0x000b_0302 } else { 0x0302 },
        );
        write_volatile(addr_of_mut!((*ofdm).demf_tones[2][16]), modulation << 8);
    }
    // Stock `0x48528..0x48534` writes `robe4_bits` to `w[4]` and clears `w[5][15:0]`,
    // preserving `w[5][23:16] = 0x18`.
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[4]), robe4_bits);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[5]), 0x0018_0000);
    if !is_5g_160 {
        // Always emit `0x4C` + `latch` + `start_robe_payload` (`DMAC3 ch 0`) at `sym == 2` so
        // `ROBE4` NEVER drops Symbol 3 on 20 MHz legacy OFDM (both 2.4 GHz and 5 GHz)!
        if !emit_legacy_ofdm_ampi_headers(ofdm, ppdu_id, lsig, dur_us, psdu_len, maybe_ht) {
            return;
        }
        if read_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig)) != 0
            && !is_rxtd_gated_for_tx()
            && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
        {
            write_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig), 0);
            write_demf_sym_cfg_mmio(ofdm, false, 3);
            write_mmio(ROBE4_CFG_4050, 1);
            write_mmio(ROBE4_CFG_4054, 0);
            systick::dsb();
        }
    } else {
        write_volatile(addr_of_mut!((*ofdm).sig_parsed), 1);
        write_volatile(addr_of_mut!((*ofdm).last_data_symbol), num_syms + 2);
        write_volatile(
            addr_of_mut!((*ofdm).rssi_tlv[1]),
            (ppdu_id << 16) | 0x0000_0F02,
        );
        write_volatile(addr_of_mut!((*ofdm).lsig_a_tlv[1]), lsig & 0x00FF_FFFF);
        write_volatile(addr_of_mut!((*ofdm).pkt_end1_tlv[1]), dur_us);
        write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[1]), ppdu_id & 0xFFFF);
        write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[2]), 0x0000_0100);
        write_volatile(addr_of_mut!((*ofdm).common_usr_tlv[3]), 0);
        write_mmio(ROBE_CMD_STROBE, 2);
        systick::dsb();
        write_mmio(ROBE_CMD_STROBE, 0);
        systick::dsb();
        write_volatile(
            addr_of_mut!((*ofdm).crc_checked_at_signal),
            read_mmio(ROBE_MPDU_CHK_STAT) >> 16,
        );
        let robe_c0_sig = read_mmio(ROBE_PPDU_CNT_STAT);
        write_volatile(addr_of_mut!((*ofdm).c0_at_sig), robe_c0_sig & 0xFF);
        write_volatile(
            addr_of_mut!((*ofdm).fcs_passed_at_signal),
            robe_c0_sig >> 16,
        );
        latch_legacy_psdu_length(psdu_len);
        let coupled = is_coupled_demf(ofdm);
        let agc0 = read_volatile(addr_of_mut!((*ofdm).saved_rxtd_agc0));
        let agc1 = read_volatile(addr_of_mut!((*ofdm).saved_rxtd_agc1));
        write_mmio(RXTD_FFT_COMMIT_38, 0);
        write_mmio(RXTD_AGC_SNAP0, agc0);
        write_mmio(RXTD_AGC_SNAP1, agc1);
        if coupled {
            write_mmio(RXTD_AGC_SNAP0 + COUPLED_PHY_STRIDE, agc0);
            write_mmio(RXTD_AGC_SNAP1 + COUPLED_PHY_STRIDE, agc1);
        }
        // Release the initial RXTD window once SIGNAL has completed. Channel 1
        // would otherwise reassert it on every following symbol (0x486ea).
        let fft_gate = addr_of_mut!((*ofdm).rxtd_schedule[20]);
        write_volatile(fft_gate, read_volatile(fft_gate) & !0x0001_0000);
        write_mmio(ROBE2_IRQ_STATUS, 8);
        write_demf_sym_cfg_mmio(ofdm, coupled, 3);
        write_volatile(addr_of_mut!((*ofdm).payload_queued), 1);
        start_robe_payload(ofdm);
        dmac_trigger_channel(PCSS_DMAC3_BASE, 3);
    }

    // Update `0.5tx163` OFDM RX X-ray AFTER `DMAC3 ch 3` & `ROBE4` launch so we add zero
    // latency to the 10 us SIFS / Data Symbol 1 critical path.
    let ok = read_volatile(addr_of_mut!((*ofdm).ofdm_lsig_ok_cnt)).wrapping_add(1);
    write_volatile(addr_of_mut!((*ofdm).ofdm_lsig_ok_cnt), ok);
    if psdu_len == 14 {
        let c14 = read_volatile(addr_of_mut!((*ofdm).ofdm_len14_cnt)).wrapping_add(1);
        write_volatile(addr_of_mut!((*ofdm).ofdm_len14_cnt), c14);
    } else if psdu_len == 30 {
        let c30 = read_volatile(addr_of_mut!((*ofdm).ofdm_len30_cnt)).wrapping_add(1);
        write_volatile(addr_of_mut!((*ofdm).ofdm_len30_cnt), c30);
    }
    if read_volatile(addr_of_mut!((*ofdm).has_tx_end_ts)) != 0 {
        let last_tx = read_volatile(addr_of_mut!((*ofdm).last_tx_end_phyrf_ts));
        let dt_ticks = read_mmio(PHYRF_TS_5C10).wrapping_sub(last_tx);
        // 250 us window @ 480 MHz (`120_000` ticks) post-`PHYRF_PKT_END`.
        if dt_ticks <= 120_000 {
            let post = read_volatile(addr_of_mut!((*ofdm).ofdm_post_tx_sig_cnt)).wrapping_add(1);
            write_volatile(addr_of_mut!((*ofdm).ofdm_post_tx_sig_cnt), post);
            let dt_us = (dt_ticks / 480).min(255);
            let sig_word = (dt_us << 24) | (lsig & 0x00FF_FFFF);
            let cur_sym = read_volatile(addr_of_mut!((*ofdm).sym_cnt)) & 0xFF;
            write_volatile(addr_of_mut!((*ofdm).sym_at_sig), cur_sym);
            let robe_c0 = read_mmio(ROBE_PPDU_CNT_STAT);
            let pending_end = ((robe_c0 & 0x0F) << 16) | (0xFFu32 << 8) | cur_sym;
            write_volatile(addr_of_mut!((*ofdm).cur_ppdu_is_post_tx), 1);
            write_volatile(addr_of_mut!((*ofdm).post_tx_sig_xray), sig_word);
            write_volatile(addr_of_mut!((*ofdm).post_tx_end_xray), pending_end);
            crate::pcss_ipc::update_ofdm_post_tx_xray_pdmem(sig_word, pending_end);
        }
    }
    publish_ofdm_rx_xray(ofdm);

    if is_5g {
        let ok_cfo = read_volatile(addr_of_mut!((*ofdm).last_cfo_raw));
        write_volatile(addr_of_mut!((*ofdm).last_ok_cfo_raw), ok_cfo);
        let sw_cnt = read_volatile(addr_of_mut!((*ofdm).rxtd_sw_rst_cnt)) & 0xFF;
        let tp_cnt = read_volatile(addr_of_mut!((*ofdm).tx_preempt_cnt)) & 0xFF;
        crate::pcss_ipc::update_ofdm_truth_table_pdmem(
            read_volatile(addr_of_mut!((*ofdm).last_bad_lsig0)),
            read_volatile(addr_of_mut!((*ofdm).last_bad_meta)),
            read_volatile(addr_of_mut!((*ofdm).last_bad_lsig1)),
            (ok_cfo & 0xFFFF_0000) | (sw_cnt << 8) | tp_cnt,
        );
        let robe_c0_hi16 = (read_mmio(ROBE_PPDU_CNT_STAT) >> 16) & 0xFFFF;
        crate::pcss_ipc::update_cck_detail_xray_pdmem(lsig, robe_c0_hi16, psdu_len);
        publish_cck_xray(true);
    }
    // `#833` silicon mod-8 alignment invariant: keep `Robe_IrqHandler` byte length identical to
    // proven `0.5tx282` (`3,573` 5G bcn + `3,571` 2.4G bcn, `wd=0` on both bands) so `TXFD`
    // (`0x35a5`, mod8=5), `PHYRF` (`0x34f9`, mod8=1), and `TXTD` (`0x3fef`, mod8=7) keep their
    // exact 64-bit TCM fetch alignment (shifting by 4 mod 8 caused `wd`/`terr` on both bands).
    core::arch::asm!(
        "nop",
        "nop",
        "nop",
        "nop",
        "nop",
        "nop",
        "nop",
        options(nomem, nostack, preserves_flags)
    );
}

/// Instant, zero-spin check whether `ROBE` has completed CRC32 for the active MPDU(s).
#[cfg(feature = "cck_rx")]
#[inline]
unsafe fn legacy_data_done_now(ofdm: *mut OfdmRxEngine) -> bool {
    let before = read_volatile(addr_of_mut!((*ofdm).crc_checked_at_signal));
    let checked = read_mmio(ROBE_MPDU_CHK_STAT) >> 16;
    (checked.wrapping_sub(before) & 0xffff) != 0 && (read_mmio(ROBE_PPDU_CNT_STAT) & 1) == 0
}

/// RXTD can stop at the last FFT without generating a separate ROBE EOP.
/// Accept only a single completed CRC check for the active legacy payload.
#[cfg(feature = "cck_rx")]
unsafe fn legacy_data_done(ofdm: *mut OfdmRxEngine) -> bool {
    let start = read_mmio(PHYRF_TS_5C10);
    // Bounded drain used strictly at `sym >= last_sym` (`2.4 us` @ 480 MHz, proven `TXPCU = 0`
    // in `0.5tx236`); bail immediately if a priority-0x00 TX ISR preempted us and gated `RXTD`.
    const CRC_DRAIN_TICKS: u32 = 0x480;
    for _ in 0..100 {
        if is_rxtd_gated_for_tx() {
            return false;
        }
        if legacy_data_done_now(ofdm) {
            return true;
        }
        if read_mmio(PHYRF_TS_5C10).wrapping_sub(start) >= CRC_DRAIN_TICKS {
            break;
        }
    }
    false
}

/// A fresh RXTD detection can preempt the previous ROBE end interrupt.
/// Match the outstanding PHYRX_RSSI_LEGACY with PHYRX_PKT_END before
/// overwriting the PPDU state or handing the PHY interface to CCK.
#[cfg(feature = "cck_rx")]
#[inline]
unsafe fn close_pending_ofdm(ofdm: *mut OfdmRxEngine) {
    if read_volatile(addr_of_mut!((*ofdm).sig_parsed)) != 0 {
        finish_ofdm_ppdu(true, 0x40);
    }
}

/// Complete an active OFDM PPDU on `ROBE IRQ 110` (`m3_fw.elf 0x32034 -> 0x457F8 + 0x46AB0`)
/// or cleanly recover `RXTD`/`DEMFRONT`/`ROBE` on `RXTD IRQ 25` abort.
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn finish_ofdm_ppdu(is_abort: bool, mut abort_src: u32) {
    let ofdm = OFDM_RX_ENGINE.as_ptr();
    let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
    // Atomically check & emit `0x4F PHYRX_PKT_END` via `DMAC3 ch 4` (~0.4 us) so priority-0x00
    // TX (`IRQ 187`) can never preempt mid-`0x4F` DMA or race `ungate_rxtd_after_tx()` into a
    // duplicate/clipped `0x4F` (`#856`/`#858` `flush=0x09` / `txfd=0x0104` fix!).
    systick::disable_irqs();
    if read_volatile(addr_of_mut!((*ofdm).armed)) == 0
        || is_rxtd_gated_for_tx()
        || read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0
    {
        systick::enable_irqs();
        return;
    }
    let robe2_pre = read_mmio(ROBE2_IRQ_STATUS);
    let sig_parsed = read_volatile(addr_of_mut!((*ofdm).sig_parsed));
    let pkt_end_sent = read_volatile(addr_of_mut!((*ofdm).pkt_end_sent));
    let was_active = read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0;
    let mut emitted_pkt_end = false;
    if sig_parsed != 0 && pkt_end_sent == 0 {
        dmac_wait_channel_idle(PCSS_DMAC3_BASE, 3);
        write_volatile(addr_of_mut!((*ofdm).pkt_end_tlv[1]), 0x0000_0008);
        // `0.5tx227`: NEVER write CPU MMIO to `ROBE_AMPI_TLV_FIFO` (`0x0012_00F8`) inside
        // `finish_ofdm_ppdu()` (`0.5tx224`+`0.5tx226` proved it bypasses `DMAC3` DREQ flow
        // control and wedges `TXPCU = 0x0400_028B`). Emit `0x67 -> 0x4F` (35 words = `0x0230_2E49`)
        // strictly via `PCSS_DMAC3 ch 4`; `next_desc` (`&d3_desc_ch4`) auto-restores 34-word `0x4F`.
        if !is_abort && (robe2_pre & 0x40) == 0 && (read_mmio(ROBE_PPDU_CNT_STAT) & 1) == 0 {
            const DMAC3_CH4: u32 = PCSS_DMAC3_BASE + 0x00E0;
            write_mmio(DMAC3_CH4, 0);
            write_mmio(DMAC3_CH4 + 4, addr_of_mut!((*ofdm).data_done_tlv) as u32);
            systick::dsb();
            write_mmio(DMAC3_CH4, 0x0230_2E49);
            abort_src |= 0x10;
        }
        dmac_trigger_channel(PCSS_DMAC3_BASE, 4);
        dmac_wait_channel_idle(PCSS_DMAC3_BASE, 4);
        write_volatile(addr_of_mut!((*ofdm).pkt_end_sent), 1);
        write_volatile(addr_of_mut!((*ofdm).sig_parsed), 0);
        write_volatile(addr_of_mut!((*ofdm).ofdm_active), 0);
        emitted_pkt_end = true;
    }
    systick::enable_irqs();
    if emitted_pkt_end {
        if !is_abort {
            let pkts = read_volatile(addr_of_mut!((*ofdm).ofdm_pkts_done)).wrapping_add(1);
            write_volatile(addr_of_mut!((*ofdm).ofdm_pkts_done), pkts);
            let done_cnt = read_volatile(addr_of_mut!((*ofdm).ofdm_done_cnt)).wrapping_add(1);
            write_volatile(addr_of_mut!((*ofdm).ofdm_done_cnt), done_cnt);
            if read_volatile(addr_of_mut!((*ofdm).ht_stage)) == 3 {
                let ht_pkts = read_volatile(addr_of_mut!((*ofdm).ht_pkts_done)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).ht_pkts_done), ht_pkts);
            }
        }
        write_volatile(addr_of_mut!((*ofdm).ofdm_storm_streak), 0);
        if is_5g {
            let robe_c0_hi16 = (read_mmio(ROBE_PPDU_CNT_STAT) >> 16) & 0xFFFF;
            crate::pcss_ipc::update_cck_detail_xray_pdmem(
                read_volatile(addr_of_mut!((*ofdm).last_lsig)),
                robe_c0_hi16,
                read_volatile(addr_of_mut!((*ofdm).last_psdu_len)),
            );
        }
    }
    let abort_sym = read_volatile(addr_of_mut!((*ofdm).sym_cnt));
    let had_fft = abort_sym != 0;
    let last_len = read_volatile(addr_of_mut!((*ofdm).last_psdu_len));
    let was_post_tx = read_volatile(addr_of_mut!((*ofdm).cur_ppdu_is_post_tx)) != 0;
    if was_post_tx || sig_parsed != 0 {
        let chk_before = read_volatile(addr_of_mut!((*ofdm).crc_checked_at_signal));
        let pass_before = read_volatile(addr_of_mut!((*ofdm).fcs_passed_at_signal));
        let chk_raw = read_mmio(ROBE_MPDU_CHK_STAT);
        let chk_delta = ((chk_raw >> 16).wrapping_sub(chk_before)) & 0x0F;
        let robe_c0 = read_mmio(ROBE_PPDU_CNT_STAT);
        let robe_err_raw = read_mmio(ROBE_ERR_CODE);
        let robe_err = robe_err_raw & 0x0F;
        let pass_delta = ((robe_c0 >> 16).wrapping_sub(pass_before)) & 0x0F;
        if sig_parsed != 0 {
            record_ofdm_truth_table(ofdm, chk_delta, pass_delta, abort_sym, was_post_tx);
        }
        if was_post_tx {
            let robe_flags = (robe_c0 & 0x01)
                | (u32::from(read_volatile(addr_of_mut!((*ofdm).payload_queued)) != 0) << 1)
                | (u32::from(read_volatile(addr_of_mut!((*ofdm).robe_ready)) != 0) << 2)
                | (u32::from(read_volatile(addr_of_mut!((*ofdm).sym_at_sig)) > 2) << 3);
            let last_tx = read_volatile(addr_of_mut!((*ofdm).last_tx_end_phyrf_ts));
            let dt_4f_us = (read_mmio(PHYRF_TS_5C10).wrapping_sub(last_tx) / 480).min(255);
            let sym_meta = (u32::from(is_abort) << 7)
                | ((abort_src | if !is_abort { robe2_pre & 0x40 } else { 0 }) & 0x70)
                | (abort_sym.min(15) & 0x0F);
            let end_word = (robe_err << 28)
                | (chk_delta << 24)
                | (pass_delta << 20)
                | (robe_flags << 16)
                | (dt_4f_us << 8)
                | sym_meta;
            write_volatile(addr_of_mut!((*ofdm).post_tx_end_xray), end_word);
            crate::pcss_ipc::update_ofdm_post_tx_xray_pdmem(
                read_volatile(addr_of_mut!((*ofdm).post_tx_sig_xray)),
                end_word,
            );
            write_volatile(addr_of_mut!((*ofdm).cur_ppdu_is_post_tx), 0);
        }
    }
    let coupled = is_coupled_demf(ofdm);
    let cck_streaming =
        !is_5g && read_volatile(addr_of_mut!((*CCK_RX_ENGINE.as_ptr()).cck_sync_armed)) == 8;
    write_volatile(addr_of_mut!((*ofdm).training_ready), 0);
    write_volatile(addr_of_mut!((*ofdm).ofdm_active), 0);
    write_volatile(addr_of_mut!((*ofdm).sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).rxtd_sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_aux_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).sig_parsed), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_stage), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_short_gi), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_mcs), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_ldpc), 0);
    write_volatile(addr_of_mut!((*ofdm).lsig_capture[0]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_ready), 0);
    write_volatile(addr_of_mut!((*ofdm).payload_queued), 0);
    write_volatile(addr_of_mut!((*ofdm).waiting_for_lsig), 0);
    write_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig), 0);
    if is_rxtd_gated_for_tx() || read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0 {
        return;
    }
    if was_active && !cck_streaming {
        write_mmio(DMAC1_DESC_BASE + 0x18, 0);
        Nvic::clear_pending_irq(NVIC_IRQ_RXTD_OFDM_SYM);
        if is_abort {
            if sig_parsed != 0 || read_volatile(addr_of_mut!((*ofdm).ofdm_lsig_ok_cnt)) == 0 {
                let is_short = sig_parsed != 0 && (last_len == 14 || last_len == 30);
                if is_short
                    || read_volatile(addr_of_mut!((*ofdm).ofdm_abort_sym_short_latched)) == 0
                {
                    write_volatile(addr_of_mut!((*ofdm).ofdm_abort_sym), abort_sym.min(15));
                    if is_short {
                        write_volatile(addr_of_mut!((*ofdm).ofdm_abort_sym_short_latched), 1);
                    }
                }
                let src_mask =
                    read_volatile(addr_of_mut!((*ofdm).ofdm_abort_src_mask)) | (abort_src & 0xF0);
                write_volatile(addr_of_mut!((*ofdm).ofdm_abort_src_mask), src_mask);
            }
            // Stock abort recovery (0x1f7fa..0x1f81a), before restoring RXTD.
            write_mmio(PCSS_DMAC2_BASE + 0x58, 0);
            write_mmio(PCSS_DMAC3_BASE + 0x58, 0);
            Nvic::clear_pending_irq(NVIC_IRQ_DEMF_FFT_SYM);
            Nvic::clear_pending_irq(NVIC_IRQ_ROBE_SIG0);
            // `0.5tx232` & `#754` proved `PCSS_PHY_STATE_SYNC = 0x42` (bit 1 = RXTD reset) +
            // `RXTD_SW_RST_CTRL = 1 -> 0` latches `RXTD_LIVE_CCA = 0x80` and triggers a 39 Hz
            // phantom-detect blind loop on both 2.4 GHz and 5 GHz 20/40/80 MHz. Restrict `0x42`
            // and `RXTD_SW_RST_CTRL` strictly to coupled 160 MHz (`is_5g_160`); on 2.4 GHz and
            // 5 GHz 20/40/80 MHz, reset ONLY DEMFRONT + ROBE (`0x60` below) without touching RXTD!
            let is_5g_160 = read_volatile(addr_of_mut!((*ofdm).is_5g)) == 3;
            if is_5g_160 {
                if is_rxtd_gated_for_tx()
                    || read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0
                {
                    return;
                }
                write_volatile(addr_of_mut!((*ofdm).rxtd_needs_sw_rst), 1);
                write_mmio(PCSS_PHY_STATE_SYNC, 0x42);
                if coupled {
                    write_mmio(PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE, 0x42);
                }
                busy_delay_ticks(10);
            }
        }
        if is_rxtd_gated_for_tx() || read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0 {
            return;
        }
        let is_5g_160 = read_volatile(addr_of_mut!((*ofdm).is_5g)) == 3;
        if had_fft || (!is_5g_160 && is_abort) {
            // Re-arm the ROBE/DEMFRONT path after a decoder run or 20/40/80 MHz abort (`0x4eab6`).
            write_mmio(PCSS_PHY_STATE_SYNC, 0x60);
            if coupled {
                write_mmio(PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE, 0x60);
            }
            write_mmio(ROBE2_IRQ_STATUS, u32::MAX);
        }
        reload_ofdm_dmac3_and_robe4(ofdm, coupled);
        write_mmio(ROBE4_SIG_CTRL_4020, 0);
        write_mmio(ROBE4_CFG_4050, 0);
        write_mmio(ROBE4_CFG_4054, 0);
        // Keep the idle PHY masked until the next detection opens its training window.
        if coupled {
            write_mmio(DEMFRONT_IRQ_CLEAR, u32::MAX);
            write_mmio(DEMFRONT_IRQ_CLEAR + COUPLED_PHY_STRIDE, u32::MAX);
            Nvic::clear_pending_irq(NVIC_IRQ_DEMF_FFT_SYM);
        } else {
            write_mmio(DEMFRONT_IRQ_STATUS, 0x5);
        }
        write_mmio(ROBE2_IRQ_STATUS, 0x0000_0078u32);
        // Restore the full stock `rxtd_sw::startRx(rxtd, 0)` search/AGC configuration after the final FFT.
        {
            restore_rxtd_start_rx_regs(ofdm);
            systick::dsb();
            if is_rxtd_gated_for_tx() || read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0
            {
                return;
            }
            write_mmio(RXTD_IRQ_MASK, read_mmio(RXTD_IRQ_MASK) & !0x10);
            if coupled {
                write_mmio(RXTD_IRQ_EV_STAT + COUPLED_PHY_STRIDE, u32::MAX);
                write_mmio(RXTD_IRQ_STATUS + COUPLED_PHY_STRIDE, 0x1a);
            }
            if is_5g_160 && read_volatile(addr_of_mut!((*ofdm).rxtd_needs_sw_rst)) != 0 {
                write_mmio(RXTD_SW_RST_CTRL, 1);
                systick::dsb();
                if coupled {
                    // Re-synchronize both halves of the 160 MHz receiver after an abort.
                    write_mmio(PCSS_PHY_STATE_SYNC, 0xea);
                    write_mmio(PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE, 0xea);
                    busy_delay_ticks(12);
                    write_mmio(PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE, 0);
                    write_mmio(PCSS_PHY_STATE_SYNC, 0);
                }
                trace_event(0x8500_0001);
                write_mmio(RXTD_SW_RST_CTRL, 0);
                systick::dsb();
                write_volatile(addr_of_mut!((*ofdm).rxtd_needs_sw_rst), 0);
                let rc = read_volatile(addr_of_mut!((*ofdm).rxtd_sw_rst_cnt)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).rxtd_sw_rst_cnt), rc);
            }
            write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
            write_mmio(RXTD_IRQ_STATUS, 0x0000_001Au32);
            systick::dsb();
        }
    }
    write_mmio(ROBE_DESC_RST0, 0);
    write_mmio(ROBE_DESC_RST1, 0);
    let r2_st = read_mmio(ROBE2_STATUS_CTRL);
    write_mmio(ROBE2_STATUS_CTRL, r2_st & !0x00FF_0000u32);
    publish_ofdm_rx_xray(ofdm);
    publish_cck_xray(true);
}

/// Encode a Qualcomm Hawkeye AMPI TLV header word (`bit[0]=0, bits[9:1]=tag, bits[25:10]=len_bytes`).
#[cfg(feature = "cck_rx")]
#[inline]
const fn encode_ampi_tlv_hdr(tag: u32, len_bytes: u32) -> u32 {
    ((len_bytes & 0xFFFF) << 10) | ((tag & 0x01FF) << 1)
}

/// Load a 6-word descriptor into `PCSS_DMAC1` (`0x0008_0800`) channel `ch` (`0..=7`),
/// matching stock `m3_fw.elf` `dmac_load_ch_safe` (`0x357b4`: zeroes `+0x80` first, writes `+0x94..+0x80`).
#[cfg(feature = "cck_rx")]
unsafe fn dmac1_load_channel(ch: u32, desc: *const PcssDmacDesc) {
    let base = DMAC1_DESC_BASE.wrapping_add(ch.wrapping_mul(0x18));
    write_mmio(base, 0);
    write_mmio(
        base + 0x14,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).dst_hi)),
    );
    write_mmio(
        base + 0x10,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).src_hi)),
    );
    write_mmio(
        base + 0x0C,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).next_desc)),
    );
    write_mmio(
        base + 0x08,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).dst_lo)),
    );
    write_mmio(
        base + 0x04,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).src_lo)),
    );
    systick::dsb();
    write_mmio(
        base,
        read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).ctrl)),
    );
}

/// Software-trigger `PCSS_DMAC1` channel `ch` (`strb #1, [0x0008_0800 + ch * 8]`, `m3_fw.elf 0x1EEF2`).
#[cfg(feature = "cck_rx")]
#[inline]
unsafe fn dmac1_trigger_channel(ch: u32) {
    systick::dsb();
    let trigger_addr = PCSS_DMAC1_BASE.wrapping_add(ch.wrapping_mul(8)) as *mut u8;
    write_volatile(trigger_addr, 1u8);
    systick::dsb();
}

/// Bounded wait until `PCSS_DMAC1` channel `ch` is no longer active (`m3_fw.elf 0x35968`).
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn dmac1_wait_channel_idle(ch: u32) {
    let mut polls: u32 = 0;
    while polls < DMAC1_POLL_LIMIT {
        let s0 = read_mmio(DMAC1_STATUS0);
        let _s1 = read_mmio(DMAC1_STATUS1);
        let _s2 = read_mmio(DMAC1_STATUS2);
        let _s3 = read_mmio(DMAC1_STATUS3);
        let busy = s0 & 0xFF;
        let active_ch = (s0 >> 8) & 0xFF;
        if busy == 0 || active_ch != ch {
            break;
        }
        polls += 1;
    }
}

/// Pulse `ROBE_CCK_DATA_STROBE` (`0x0012_0140`: `[7:0]=1`, `[15:8]=0`, `m3_fw.elf 0x1F002..0x1F01A`).
#[cfg(feature = "cck_rx")]
#[inline]
unsafe fn pulse_robe_cck_data_strobe() {
    let v0 = read_mmio(ROBE_CCK_DATA_STROBE);
    let v1 = (v0 & !0xFFu32) | 0x01u32;
    write_mmio(ROBE_CCK_DATA_STROBE, v1);
    let v2 = read_mmio(ROBE_CCK_DATA_STROBE);
    write_mmio(ROBE_CCK_DATA_STROBE, v2 & !0xFF00u32);
}

/// Initialize the 6 static CCK `PHYRX_*` TLV buffers and arm `PCSS_DMAC1` channels `4, 5, 6, 7`
/// (`m3_fw.elf 0x1DEAC..0x1DEDE`, `0x1E04E..0x1E11A`, `0x1E394..0x1E516`, `0x29E30..0x29E3E`).
#[cfg(feature = "cck_rx")]
unsafe fn arm_cck_rx_dmac1(chan_num: u32) {
    let eng = CCK_RX_ENGINE.as_ptr();

    // 1. Pre-populate static AMPI TLV headers (`0x4C`, `0x54`, `0x66`, `0x4E`, `0x67`, `0x4F`).
    write_volatile(
        addr_of_mut!((*eng).rssi_tlv[0]),
        encode_ampi_tlv_hdr(0x4C, 0x90),
    );
    // `m3_fw.elf 0x1F2CE..0x1F2EC`: `bits[15:8]` = `rx_chain_mask` (`0x0F`), `bits[3:0]` = `2` (CCK SU).
    write_volatile(addr_of_mut!((*eng).rssi_tlv[1]), 0x0000_0F02);
    let freq_mhz: u32 = chan_num_to_freq_mhz(chan_num);
    write_volatile(
        addr_of_mut!((*eng).rssi_tlv[2]),
        (freq_mhz << 16) | (chan_num & 0xFF),
    );
    write_volatile(addr_of_mut!((*eng).rssi_tlv[3]), 0);
    let mut i: usize = 4;
    while i < 36 {
        write_volatile(addr_of_mut!((*eng).rssi_tlv[i]), 0x8080_8080);
        i += 1;
    }
    // `m3_fw.elf 0x1F3FC..0x1F446`: `rssi_tlv[36]` (`+0x90`) holds `rssi_comb` / `rssi_db`
    // (use `+32 dB` nominal SNR = `0x0000_2020` rather than `-128 dBm` idle sentinel `0x8080_8080`).
    write_volatile(addr_of_mut!((*eng).rssi_tlv[36]), 0x0000_2020);

    write_volatile(
        addr_of_mut!((*eng).lsig_b_tlv[0]),
        encode_ampi_tlv_hdr(0x54, 0x04),
    );
    write_volatile(addr_of_mut!((*eng).lsig_b_tlv[1]), 0);

    write_volatile(
        addr_of_mut!((*eng).pkt_end1_tlv[0]),
        encode_ampi_tlv_hdr(0x66, 0x04),
    );
    write_volatile(addr_of_mut!((*eng).pkt_end1_tlv[1]), 0);

    write_volatile(
        addr_of_mut!((*eng).common_usr_tlv[0]),
        encode_ampi_tlv_hdr(0x4E, 0x0C),
    );
    write_volatile(addr_of_mut!((*eng).common_usr_tlv[1]), 0x0100_0000);
    write_volatile(addr_of_mut!((*eng).common_usr_tlv[2]), 0);
    write_volatile(addr_of_mut!((*eng).common_usr_tlv[3]), 0);

    write_volatile(addr_of_mut!((*eng).data_word_buf), 0);
    write_volatile(
        addr_of_mut!((*eng).data_done_tlv),
        encode_ampi_tlv_hdr(0x67, 0x00),
    );

    write_volatile(
        addr_of_mut!((*eng).pkt_end_tlv[0]),
        encode_ampi_tlv_hdr(0x4F, 0x84),
    );
    write_volatile(addr_of_mut!((*eng).pkt_end_tlv[1]), 0x0000_0008);
    let mut j: usize = 2;
    while j < 34 {
        write_volatile(addr_of_mut!((*eng).pkt_end_tlv[j]), 0);
        j += 1;
    }

    // 2. Build circular/self-looping 24-byte `PCSS_DMAC1` descriptor rings:
    //    `bit[11]=1` (`0x2E49`) marks the head descriptor (auto-stops when chain wraps back).
    let d4_ptr = addr_of_mut!((*eng).desc_ch4) as u32;
    write_volatile(
        addr_of_mut!((*eng).desc_ch4),
        PcssDmacDesc {
            ctrl: 0x0250_2E49, // 37 words = 148 B (`0x4C` RSSI_LEGACY)
            src_lo: addr_of_mut!((*eng).rssi_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d4_ptr,
            src_hi: 0,
            dst_hi: 0,
        },
    );

    let d5_0 = addr_of_mut!((*eng).desc_ch5[0]) as u32;
    let d5_1 = addr_of_mut!((*eng).desc_ch5[1]) as u32;
    let d5_2 = addr_of_mut!((*eng).desc_ch5[2]) as u32;
    write_volatile(
        addr_of_mut!((*eng).desc_ch5[0]),
        PcssDmacDesc {
            ctrl: 0x0020_2E49, // 2 words = 8 B (`0x54` L_SIG_B)
            src_lo: addr_of_mut!((*eng).lsig_b_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d5_1,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*eng).desc_ch5[1]),
        PcssDmacDesc {
            ctrl: 0x0020_2649, // 2 words = 8 B (`0x66` PKT_END_PART1)
            src_lo: addr_of_mut!((*eng).pkt_end1_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d5_2,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*eng).desc_ch5[2]),
        PcssDmacDesc {
            ctrl: 0x0040_2649, // 4 words = 16 B (`0x4E` COMMON_USER_INFO)
            src_lo: addr_of_mut!((*eng).common_usr_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d5_0,
            src_hi: 0,
            dst_hi: 0,
        },
    );

    let d6_ptr = addr_of_mut!((*eng).desc_ch6) as u32;
    write_volatile(
        addr_of_mut!((*eng).desc_ch6),
        PcssDmacDesc {
            ctrl: 0x0010_2E49, // 1 word = 4 B CCK payload word -> `ROBE + 0x0118`
            src_lo: addr_of_mut!((*eng).data_word_buf) as u32,
            dst_lo: ROBE_AMPI_CCK_DATA_FIFO,
            next_desc: d6_ptr,
            src_hi: 0,
            dst_hi: 0,
        },
    );

    let d7_0 = addr_of_mut!((*eng).desc_ch7[0]) as u32;
    let d7_1 = addr_of_mut!((*eng).desc_ch7[1]) as u32;
    write_volatile(
        addr_of_mut!((*eng).desc_ch7[0]),
        PcssDmacDesc {
            ctrl: 0x0010_2E49, // 1 word = 4 B (`0x67` DATA_DONE)
            src_lo: addr_of_mut!((*eng).data_done_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d7_1,
            src_hi: 0,
            dst_hi: 0,
        },
    );
    write_volatile(
        addr_of_mut!((*eng).desc_ch7[1]),
        PcssDmacDesc {
            ctrl: 0x0220_2649, // 34 words = 136 B (`0x4F` PKT_END)
            src_lo: addr_of_mut!((*eng).pkt_end_tlv) as u32,
            dst_lo: ROBE_AMPI_TLV_FIFO,
            next_desc: d7_0,
            src_hi: 0,
            dst_hi: 0,
        },
    );

    // 3. Ensure `TXFD`/AMPI MAC-IF (`BB_INIT_0 0x3f6a10..50` + `0x0011_8DEC bit[16]=1` from
    //    `q6_fw.elf 0x4b3f08b8`, strictly zero TX PA / zero TXTD!) and `ROBE`/`ROBE2` are
    //    initialized and out of soft-reset (`0x0003_0101 -> 0x0003_0001`, `0x0012_0028 = !0x2D`,
    //    `0x0012_0038 = !0x01`, `0x0012_0058 = 0x400`, `0x0012_0138 = 1`, `0x0012_2104 = 1`,
    //    `0x0012_2100[7:0] = 0`, `0x0012_2298 |= 0x7F`, matching `robe_sw::phyOn` + `mu_rx::phyOn`),
    //    quiesce & soft-reset `PCSS_DMAC1` (`+0x68: 1 -> 0`), load channels 4..7, then enable DMAC1.
    write_mmio(TXFD_MAC_IF_DF8, 0x0004_3F14);
    write_mmio(TXFD_MAC_IF_DD0, 0x0001_0A00);
    write_mmio(TXFD_MAC_IF_E40, 0x0000_0008);
    write_mmio(TXFD_MAC_IF_E44, 0x0000_0100);
    write_mmio(TXFD_MAC_IF_E14, 0x0100_0001);
    write_mmio(TXFD_MAC_IF_E30, 0x0000_0AA0);
    write_mmio(TXFD_RUNTIME_CTRL_08, 0x1F40_0190);
    write_mmio(TXFD_MAC_IF_DDC, 0x0000_0BB8);
    write_mmio(TXFD_MAC_IF_EAC, 0x0000_0500);
    let txfd_ec = read_mmio(TXFD_RUNTIME_CTRL_EC);
    write_mmio(TXFD_RUNTIME_CTRL_EC, (txfd_ec & 0x0100_0100) | 0x0001_0001);

    write_mmio(ROBE_IRQ_MASK, !0x2Du32);
    write_mmio(ROBE_MU_RX_EN_MASK, !0x01u32);
    write_mmio(ROBE_MU_CFG_58, 0x0000_0400);
    write_mmio(ROBE_AMPI_ENABLE_138, 0x0000_0001);
    write_mmio(ROBE_IRQ_STATUS_CLR, 0xFFFF_FFFF);
    write_mmio(ROBE_CFG_0, 0x0003_0101);
    write_mmio(ROBE_CFG_1, 0x0000_0000);
    write_mmio(ROBE2_IRQ_STATUS, 0xFFFF_FFFF);
    write_mmio(ROBE2_IRQ_CLEAR, !0x0000_0079u32);
    write_mmio(ROBE2_RX_FIFO_CFG, 0x5008_000F);
    let r2_bw = read_mmio(ROBE2_BW_CFG);
    write_mmio(ROBE2_BW_CFG, r2_bw & !0xFFu32);
    write_mmio(ROBE2_ENABLE_2104, 0x0000_0001);
    let r2_en = read_mmio(ROBE2_RX_EN_MASK);
    write_mmio(ROBE2_RX_EN_MASK, r2_en | 0xFFFF_0000u32);
    let r2_298 = read_mmio(ROBE2_CFG_2298);
    write_mmio(ROBE2_CFG_2298, r2_298 | 0x0000_007Fu32);
    write_mmio(ROBE_DESC_RST0, 0);
    write_mmio(ROBE_DESC_RST1, 0);
    let r2_st = read_mmio(ROBE2_STATUS_CTRL);
    write_mmio(ROBE2_STATUS_CTRL, r2_st & !0x00FF_0000u32);
    systick::dsb();
    write_mmio(ROBE_CFG_0, 0x0003_0001);
    systick::dsb();
    write_mmio(DMAC1_IRQ_MASK, 0);
    write_mmio(DMAC1_IRQ_CLR, 0);
    write_mmio(DMAC1_ENABLE, 0);
    write_mmio(DMAC1_SOFT_RESET, 1);
    systick::dsb();
    write_mmio(DMAC1_SOFT_RESET, 0);
    systick::dsb();
    let mut idle_polls: u32 = 0;
    while idle_polls < DMAC1_POLL_LIMIT {
        if (read_mmio(DMAC1_STATUS0) & 0xFF) == 0 {
            break;
        }
        idle_polls += 1;
    }
    dmac1_load_channel(4, addr_of_mut!((*eng).desc_ch4));
    dmac1_load_channel(5, addr_of_mut!((*eng).desc_ch5[0]));
    dmac1_load_channel(6, addr_of_mut!((*eng).desc_ch6));
    dmac1_load_channel(7, addr_of_mut!((*eng).desc_ch7[0]));
    write_mmio(DMAC1_CFG_44, 0);
    write_mmio(DMAC1_ENABLE, 1);

    // 4. Reset per-packet CCK RX state, snapshot baseline `ROBE + 0x00C0[31:16]`, and mark armed.
    let robe_c0_hi16 = (read_mmio(ROBE_PPDU_CNT_STAT) >> 16) & 0xFFFF;
    write_volatile(addr_of_mut!((*eng).last_robe_c0_hi16), robe_c0_hi16);
    crate::pcss_ipc::update_cck_detail_xray_pdmem(
        read_volatile(addr_of_mut!((*eng).last_w0)),
        robe_c0_hi16,
        read_volatile(addr_of_mut!((*eng).last_psdu_len)),
    );
    write_volatile(addr_of_mut!((*eng).cck_sync_armed), 0);
    write_volatile(addr_of_mut!((*eng).word_idx), 0);
    write_volatile(addr_of_mut!((*eng).num_dwords), 0);
    write_volatile(addr_of_mut!((*eng).storm_streak), 0);
    write_volatile(addr_of_mut!((*eng).irq35_storm_streak), 0);
    write_volatile(addr_of_mut!((*eng).irq25_storm_streak), 0);
    write_volatile(addr_of_mut!((*eng).armed), 1);
}

/// Publish the current CCK/OFDM RX engine state into `PDMEM + 0x09E0` and `PDMEM + 0x09D8`
/// with zero CCK/OFDM conflation:
/// - `PDMEM + 0x09E0`: pure OFDM `(ofdm_pkts, ofdm_irqs)` on 5 GHz (`PHYA0`), pure CCK
///   `(cck_pkts, cck_irqs)` on 2.4 GHz (`PHYB`).
/// - `PDMEM + 0x09D8`: dedicated OFDM `(ofdm_pkts << 16) | (ofdm_irqs & 0xFFFF)` on BOTH bands.
#[cfg(feature = "cck_rx")]
fn publish_cck_xray(armed: bool) {
    let eng = CCK_RX_ENGINE.as_ptr();
    let ofdm = OFDM_RX_ENGINE.as_ptr();
    let (
        op4,
        op5,
        reason,
        pkts,
        irq_cnt,
        ofdm_pkts,
        ofdm_irqs,
        seen_mask,
        max_sym,
        demf_cnt,
        robe_sig,
    ) = unsafe {
        let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
        let ofdm_p = read_volatile(addr_of_mut!((*ofdm).ofdm_pkts_done));
        let ofdm_i = read_volatile(addr_of_mut!((*ofdm).ofdm_irq_cnt));
        let cck_p = read_volatile(addr_of_mut!((*eng).pkts_done));
        let cck_i = read_volatile(addr_of_mut!((*eng).irq32_cnt));
        (
            read_volatile(addr_of_mut!((*eng).op4_seen)) != 0,
            read_volatile(addr_of_mut!((*eng).op5_seen)) != 0,
            read_volatile(addr_of_mut!((*eng).reason)),
            if is_5g { ofdm_p } else { cck_p },
            if is_5g { ofdm_i } else { cck_i },
            ofdm_p,
            ofdm_i,
            read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)),
            read_volatile(addr_of_mut!((*ofdm).max_sym_seen)),
            read_volatile(addr_of_mut!((*ofdm).demf_stage_irqs)),
            read_volatile(addr_of_mut!((*ofdm).robe_sig_irqs)),
        )
    };
    crate::pcss_ipc::update_cck_rx_xray_pdmem(armed, op4, op5, reason, pkts, irq_cnt);
    crate::pcss_ipc::update_ofdm_xray_pdmem(ofdm_pkts, ofdm_irqs);
    crate::pcss_ipc::update_ofdm_stage_xray_pdmem(seen_mask, max_sym, demf_cnt, robe_sig);
}

/// Ring 0 `opcode 4` entry point: latch the sticky `op4_seen` flag and publish it BEFORE any
/// band check so Q6 X-ray can always tell whether M3 received the command.
#[cfg(feature = "cck_rx")]
pub fn on_ring0_cck_arm(chan_num: u32) {
    let eng = CCK_RX_ENGINE.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*eng).op4_seen), 1);
    }
    publish_cck_xray(false);
    arm_cck_rx_after_vdev_up(chan_num);
}

/// Ring 0 `opcode 5` entry point: latch the sticky `op5_seen` flag and disarm CCK RX.
#[cfg(feature = "cck_rx")]
pub fn on_ring0_cck_disarm() {
    let eng = CCK_RX_ENGINE.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*eng).op5_seen), 1);
    }
    disarm_cck_rx();
}

/// Arm dual-band RX strictly AFTER `WMI_VDEV_UP` (`opcode 4`) has initialized `SFM`, armed `RXDMA0`,
/// unpaused `RXPCU`, and completed `MACTX_PHY_ON`:
/// - `1..=14` (2.4 GHz `PHYB`): arms BOTH 802.11b CCK (`PCSS_DMAC1` + `IRQ 32`) AND 802.11g/n/ax OFDM
///   (`PCSS_DMAC2/3` + IRQs `60/110/161/170/178/182`).
/// - `36..=177` (5 GHz `PHYA0` / coupled `PHYA0+PHYA1` 160 MHz): arms ONLY self-contained 802.11a/n/ac/ax
///   OFDM (`PCSS_DMAC2/3` + IRQs `25/35/60/110/161/170/178/182`), NEVER calling `arm_cck_rx_dmac1` or
///   touching `PCSS_DMAC1` / `ROBE_CFG_0` reset / `IRQ 32`.
#[cfg(feature = "cck_rx")]
pub fn arm_cck_rx_after_vdev_up(chan_num: u32) {
    let eng = CCK_RX_ENGINE.as_ptr();
    let is_2g = (1..=14).contains(&chan_num);
    let is_5g = (36..=177).contains(&chan_num);
    if !is_2g && !is_5g {
        disarm_cck_rx_irq32();
        disarm_ofdm_rx_irqs();
        unsafe {
            write_volatile(addr_of_mut!((*eng).reason), 1);
        }
        publish_cck_xray(false);
        return;
    }

    Nvic::disable_irq(NVIC_IRQ_RXTD_CCK);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_CCK);
    Nvic::disable_irq(NVIC_IRQ_RXTD_PKT_START);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_PKT_START);
    Nvic::disable_irq(NVIC_IRQ_RXTD_ABORT);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_ABORT);
    disarm_ofdm_rx_irqs();
    unsafe {
        write_volatile(addr_of_mut!((*eng).vdev_up_enabled), 1);
        write_volatile(addr_of_mut!((*eng).chan_num), chan_num);
        write_volatile(addr_of_mut!((*eng).reason), 0);
        // `0.4rx12`: NEVER call `arm_cck_rx_dmac1` on 5 GHz (`is_5g`) — it overwrites
        // `ROBE2_BW_CFG` to 20 MHz, soft-resets `ROBE_CFG_0`, and resets `PCSS_DMAC1` while
        // `PHYA0+PHYA1`/`WMAC0` 160 MHz is live (freezing `WMAC0 RX_CLEAR`!).
        if is_2g {
            arm_cck_rx_dmac1(chan_num);
        } else {
            write_volatile(addr_of_mut!((*eng).armed), 0);
            write_volatile(addr_of_mut!((*eng).irq35_storm_streak), 0);
            write_volatile(addr_of_mut!((*eng).irq25_storm_streak), 0);
        }
        // Prepare RXTD timing and the DEMFRONT/ROBE descriptor rings.
        arm_ofdm_rx_dmac2_dmac3(chan_num, is_5g);
        let is_5g_160 = is_5g && read_volatile(addr_of_mut!((*OFDM_RX_ENGINE.as_ptr()).is_5g)) == 3;
        let coupled = is_coupled_demf(OFDM_RX_ENGINE.as_ptr());
        // Unmask `RXTD_IRQ_MASK`: bits `1` (IRQ 25 abort), `3` (IRQ 27 OFDM detect), and `11`
        // (IRQ 35 pkt start) on both bands, plus bit `4` (`SYM_EVENT`, stock `0x4a380` `bic #0x10`)
        // on all 20/40/80 MHz modes (`!is_5g_160`), and bit `8` (IRQ 32 CCK) strictly on 2.4 GHz!
        let irq_m = read_mmio(RXTD_IRQ_MASK);
        let unmask_bits = if is_2g {
            0x0000_091Au32
        } else if is_5g_160 {
            0x0000_080Au32
        } else {
            0x0000_081Au32
        };
        let canonical_rxtd_mask = if !is_5g_160 {
            irq_m & !unmask_bits
        } else {
            (irq_m | 0x0000_0010u32) & !unmask_bits
        };
        #[cfg(feature = "ota_tx_1chain")]
        {
            let tx = OTA_TX_ENGINE.as_ptr();
            write_volatile(
                addr_of_mut!((*tx).canonical_rxtd_irq_mask),
                canonical_rxtd_mask,
            );
            write_volatile(addr_of_mut!((*tx).has_canonical_rxtd_mask), 1);
        }
        write_mmio(RXTD_IRQ_MASK, canonical_rxtd_mask);
        write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
        write_mmio(RXTD_IRQ_STATUS, unmask_bits | 0x0000_0010u32);
        write_mmio(DEMFRONT_IRQ_CLEAR, !0x0000_013Du32);
        write_mmio(DEMFRONT_IRQ_STATUS, 0x0000_0005u32);
        if coupled {
            write_mmio(DEMFRONT_IRQ_CLEAR + COUPLED_PHY_STRIDE, !0x0000_013Du32);
            write_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE, 0x0000_0005u32);
        }
        write_mmio(ROBE2_IRQ_CLEAR, !0x0000_0078u32);
        write_mmio(ROBE2_IRQ_STATUS, 0x0000_0078u32);
    }
    systick::dsb();
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_ABORT);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_PKT_START);
    Nvic::enable_irq(NVIC_IRQ_RXTD_ABORT);
    Nvic::enable_irq(NVIC_IRQ_RXTD_PKT_START);
    if is_2g {
        Nvic::clear_pending_irq(NVIC_IRQ_RXTD_CCK);
        Nvic::enable_irq(NVIC_IRQ_RXTD_CCK);
    }
    enable_ofdm_rx_irqs(is_2g);
    publish_cck_xray(true);
    trace_event(0x4C00_0000 | (chan_num & 0xFF));
}

/// Suspend CCK RX on a PHY-off event (`apply_phy_off` / `handle_mactx_phy_off`) WITHOUT
/// revoking Q6's `opcode 4` authorization, so the next `MACTX_PHY_ON` re-arms it automatically.
/// Only Ring 0 `opcode 5` (`WMI_VDEV_STOP`) clears `vdev_up_enabled`.
///
/// `0.4rx9k` (`#287`): NEVER touch `PCSS_DMAC1` (`0x0008_0840`) when `was_armed == 0`!
#[cfg(feature = "cck_rx")]
fn suspend_cck_rx_on_phy_off() {
    let eng = CCK_RX_ENGINE.as_ptr();
    let (was_enabled, was_armed) = unsafe {
        (
            read_volatile(addr_of_mut!((*eng).vdev_up_enabled)) != 0,
            read_volatile(addr_of_mut!((*eng).armed)) != 0,
        )
    };
    let ofdm_was_armed =
        unsafe { read_volatile(addr_of_mut!((*OFDM_RX_ENGINE.as_ptr()).armed)) != 0 };
    disarm_cck_rx_irq32();
    disarm_ofdm_rx_irqs();
    if was_enabled {
        unsafe {
            write_volatile(addr_of_mut!((*eng).reason), 2);
        }
        publish_cck_xray(false);
    }
    Nvic::disable_irq(24);
    Nvic::clear_pending_irq(24);
    Nvic::disable_irq(56);
    Nvic::clear_pending_irq(56);
    Nvic::disable_irq(104);
    Nvic::clear_pending_irq(104);
    if was_armed || ofdm_was_armed {
        unsafe {
            write_mmio(DMAC1_ENABLE, 0);
        }
    }
    if ofdm_was_armed {
        unsafe {
            write_mmio(PCSS_DMAC2_BASE + 0x0040, 0);
            write_mmio(PCSS_DMAC3_BASE + 0x0040, 0);
        }
    }
    systick::dsb();
}

/// Public quiesce/disarm helper invoked by Ring 0 `opcode 5` before `WMI_VDEV_START` / `WMI_VDEV_STOP`:
/// disables baseband RX IRQs (`24`, `32`, `56`, `104`) and `PCSS_DMAC1` (strictly if armed) so M3
/// performs ZERO baseband MMIO accesses while Q6 runs `BB`/`RFA`/`NFCal` or pauses `RXPCU`.
#[cfg(feature = "cck_rx")]
pub fn disarm_cck_rx() {
    let eng = CCK_RX_ENGINE.as_ptr();
    let was_armed = unsafe {
        write_volatile(addr_of_mut!((*eng).vdev_up_enabled), 0);
        read_volatile(addr_of_mut!((*eng).armed)) != 0
    };
    let ofdm_was_armed =
        unsafe { read_volatile(addr_of_mut!((*OFDM_RX_ENGINE.as_ptr()).armed)) != 0 };
    disarm_cck_rx_irq32();
    disarm_ofdm_rx_irqs();
    publish_cck_xray(false);
    Nvic::disable_irq(24);
    Nvic::clear_pending_irq(24);
    Nvic::disable_irq(56);
    Nvic::clear_pending_irq(56);
    Nvic::disable_irq(104);
    Nvic::clear_pending_irq(104);
    if was_armed || ofdm_was_armed {
        unsafe {
            write_mmio(DMAC1_ENABLE, 0);
        }
    }
    if ofdm_was_armed {
        unsafe {
            write_mmio(PCSS_DMAC2_BASE + 0x0040, 0);
            write_mmio(PCSS_DMAC3_BASE + 0x0040, 0);
        }
    }
    systick::dsb();
}

/// Disarm NVIC IRQs `25`, `32`, `35` and reset CCK RX state (called on `MACTX_PHY_OFF` / `apply_phy_off`).
#[cfg(feature = "cck_rx")]
fn disarm_cck_rx_irq32() {
    Nvic::disable_irq(NVIC_IRQ_RXTD_CCK);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_CCK);
    Nvic::disable_irq(NVIC_IRQ_RXTD_PKT_START);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_PKT_START);
    Nvic::disable_irq(NVIC_IRQ_RXTD_ABORT);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_ABORT);
    let eng = CCK_RX_ENGINE.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*eng).armed), 0);
        write_volatile(addr_of_mut!((*eng).cck_sync_armed), 0);
        write_volatile(addr_of_mut!((*eng).word_idx), 0);
        write_volatile(addr_of_mut!((*eng).num_dwords), 0);
        write_volatile(addr_of_mut!((*eng).storm_streak), 0);
        write_volatile(addr_of_mut!((*eng).irq35_storm_streak), 0);
        write_volatile(addr_of_mut!((*eng).irq25_storm_streak), 0);
    }
}

/// Service one `RXTD` 802.11b CCK `IRQ 32` (`m3_fw.elf 0x315EC -> 0x1ECA0`):
/// - Reads `0x0012_8478` (`w0`, 32-bit CCK payload word) & `0x0012_847C`, W1C-clears `0x0012_8018 = 0x100`.
/// - On packet start (`word_idx == 0`): parses PLCP (`0x0012_83A0`), pushes `0x4C` RSSI (`ch 4`),
///   programs `0x0012_0180 = psdu_len` via `0x0012_0184`, pushes `0x54`/`0x66`/`0x4E` (`ch 5`),
///   pushes delimiter `0` + first word `w0` (`ch 6` -> `0x0012_0118`), updates `0x0012_8418[15:0] = 0x0280`.
/// - Streams subsequent 32-bit payload words via `ch 6` until `num_dwords` complete, then pushes
///   `0x67 DATA_DONE` + `0x4F PHYRX_PKT_END` (`ch 7` -> `0x0012_00F8`)!
/// - Enforces bounded `>= 1024` consecutive-ISR storm-breaker and mirrors `(pkts_done << 16) | irq32_cnt`
///   into `PDMEM + 0x09E0`.
#[cfg(feature = "cck_rx")]
unsafe fn handle_cck_irq32() -> bool {
    let eng = CCK_RX_ENGINE.as_ptr();

    let w0 = read_mmio(RXTD_IRQ32_STAT0);
    let _w1 = read_mmio(RXTD_IRQ32_STAT1);
    write_mmio(RXTD_IRQ_STATUS, 0x0000_0100);
    if is_rxtd_gated_for_tx() {
        return false;
    }

    let irq_cnt = read_volatile(addr_of_mut!((*eng).irq32_cnt)).wrapping_add(1);
    write_volatile(addr_of_mut!((*eng).irq32_cnt), irq_cnt);
    let mailbox = crate::ipc::M3_MAILBOX.as_ptr();
    let now = read_volatile(addr_of_mut!((*mailbox).systick_ticks));
    write_volatile(addr_of_mut!((*eng).last_word_tick), now);

    let streak = read_volatile(addr_of_mut!((*eng).storm_streak)).saturating_add(1);
    write_volatile(addr_of_mut!((*eng).storm_streak), streak);
    if streak >= CCK_IRQ32_STORM_STREAK_LIMIT {
        // Quiesce the offending line until the main loop gets a timeslice.
        // Preserve a partial MPDU so the idle timeout can close it on RXPCU.
        Nvic::disable_irq(NVIC_IRQ_RXTD_CCK);
        Nvic::clear_pending_irq(NVIC_IRQ_RXTD_CCK);
        return true;
    }

    if read_volatile(addr_of_mut!((*eng).armed)) == 0 {
        publish_cck_xray(false);
        return false;
    }

    let mut word_idx = read_volatile(addr_of_mut!((*eng).word_idx));
    let mut num_dwords = read_volatile(addr_of_mut!((*eng).num_dwords));
    if word_idx > 0 && (num_dwords == 0 || word_idx >= num_dwords) {
        word_idx = 0;
        num_dwords = 0;
        write_volatile(addr_of_mut!((*eng).word_idx), 0);
        write_volatile(addr_of_mut!((*eng).num_dwords), 0);
    }

    if word_idx == 0 {
        // Exact stock `m3_fw.elf 0x1EEA0..0x1EEA8` frame-boundary sync: ONLY start a new CCK
        // PPDU when `NVIC IRQ 35` (`RXTD bit[11]`) has armed `cck_sync_armed == 1`, so `word_idx == 0`
        // ALWAYS aligns with byte 0 of the 802.11 MAC header (never mid-frame!).
        if read_volatile(addr_of_mut!((*eng).cck_sync_armed)) != 1 {
            publish_cck_xray(true);
            return false;
        }

        let plcp = read_mmio(RXTD_CCK_PLCP_HDR);
        let plcp_err = (plcp & 0x0000_0001) != 0 && (plcp & 0x0000_000E) != 0;
        let psdu_len = (plcp >> 4) & 0x0001_FFFF;

        if plcp_err || !(CCK_MIN_PSDU_BYTES..=CCK_MAX_PSDU_BYTES).contains(&psdu_len) {
            let bad = read_volatile(addr_of_mut!((*eng).bad_plcp_cnt)).wrapping_add(1);
            write_volatile(addr_of_mut!((*eng).bad_plcp_cnt), bad);
            write_volatile(addr_of_mut!((*eng).cck_sync_armed), 0);
            publish_cck_xray(true);
            return false;
        }

        // Transition `[0x8028]` -> `8` (in-packet streaming, `m3_fw.elf 0x1F210..0x1F214`).
        write_volatile(addr_of_mut!((*eng).cck_sync_armed), 8);
        // The CCK stream owns ROBE now. Only the pending MAC end is needed.
        close_pending_ofdm(OFDM_RX_ENGINE.as_ptr());

        let rate_code = (plcp >> 22) & 0x3;
        let short_preamble = (plcp >> 24) & 0x1;
        let rate_field = (rate_code + if short_preamble != 0 { 3 } else { 0 } + 1) & 0xF;
        let us_per_byte: u32 = match rate_code {
            0 => 8, // 1 Mbps
            1 => 4, // 2 Mbps
            2 => 2, // 5.5 Mbps
            _ => 1, // 11 Mbps
        };
        let dur_us = psdu_len.saturating_mul(us_per_byte).min(0xFFFF);
        let total_dw = (psdu_len + 3) >> 2;
        let ppdu_id = read_volatile(addr_of_mut!((*eng).ppdu_id)).wrapping_add(1) & 0xFFFF;
        write_volatile(addr_of_mut!((*eng).ppdu_id), ppdu_id);
        write_volatile(addr_of_mut!((*eng).num_dwords), total_dw);

        // Update dynamic TLV payload fields (`0x4C`, `0x54`, `0x66`, `0x4E`).
        // `m3_fw.elf 0x1F2CE..0x1F2EC`: `rssi_tlv[1] = (ppdu_id << 16) | (rx_chain_mask << 8) | 0x02`.
        write_volatile(
            addr_of_mut!((*eng).rssi_tlv[1]),
            (ppdu_id << 16) | 0x0000_0F02,
        );
        write_volatile(
            addr_of_mut!((*eng).lsig_b_tlv[1]),
            (psdu_len << 4) | rate_field,
        );
        write_volatile(addr_of_mut!((*eng).pkt_end1_tlv[1]), dur_us);
        write_volatile(
            addr_of_mut!((*eng).common_usr_tlv[1]),
            0x0100_0000 | ppdu_id,
        );
        write_volatile(addr_of_mut!((*eng).last_w0), w0);
        write_volatile(addr_of_mut!((*eng).last_psdu_len), psdu_len);
        crate::pcss_ipc::update_cck_detail_xray_pdmem(
            w0,
            read_volatile(addr_of_mut!((*eng).last_robe_c0_hi16)),
            psdu_len,
        );

        // 0. Pulse `ROBE_CMD_STROBE` (`0x0012_0000`: `2 -> 0`, `m3_fw.elf 0x1F434..0x1F43C`)
        //    to start a new AMPI RX PPDU frame inside `ROBE` immediately before `RSSI_LEGACY` (`ch 4`)!
        write_mmio(ROBE_CMD_STROBE, 2);
        systick::dsb();
        write_mmio(ROBE_CMD_STROBE, 0);
        systick::dsb();

        // 1. Push `HAL_PHYRX_RSSI_LEGACY` (`0x4C`) via `PCSS_DMAC1 ch 4` (`0x1EEF2`).
        dmac1_trigger_channel(4);
        dmac1_wait_channel_idle(4);

        latch_legacy_psdu_length(psdu_len);

        // 3. Push `0x54 L_SIG_B` + `0x66` + `0x4E COMMON_USER_INFO` via `PCSS_DMAC1 ch 5` (`0x1F20C`).
        dmac1_trigger_channel(5);
        dmac1_wait_channel_idle(5);

        // 4. Push 4-byte delimiter `0` via `ch 6`, update `RXTD + 0x418[15:0] = 0x0280` (`0x1F216..0x1F250`).
        write_volatile(addr_of_mut!((*eng).data_word_buf), 0);
        pulse_robe_cck_data_strobe();
        dmac1_trigger_channel(6);
        let t418 = read_mmio(RXTD_CCK_TIMING_418);
        write_mmio(RXTD_CCK_TIMING_418, (t418 & 0xFFFF_0000) | 0x0000_0280);
        dmac1_wait_channel_idle(6);

        // 5. Push first 32-bit CCK payload word `w0` via `ch 6` (`0x1F254..0x1F282`).
        write_volatile(addr_of_mut!((*eng).data_word_buf), w0);
        pulse_robe_cck_data_strobe();
        dmac1_trigger_channel(6);
        dmac1_wait_channel_idle(6);

        write_volatile(addr_of_mut!((*eng).word_idx), 1);
    } else if word_idx + 1 < num_dwords {
        // Stream middle 32-bit CCK payload word via `ch 6` (`0x1EFFA..0x1F02A`).
        write_volatile(addr_of_mut!((*eng).data_word_buf), w0);
        pulse_robe_cck_data_strobe();
        dmac1_trigger_channel(6);
        dmac1_wait_channel_idle(6);
        write_volatile(addr_of_mut!((*eng).word_idx), word_idx.wrapping_add(1));
    } else {
        // Final 32-bit CCK payload word (`ch 6`) + `0x67 DATA_DONE` + `0x4F PHYRX_PKT_END` (`ch 7`, `0x1ECEE..0x1EE4C`).
        write_volatile(addr_of_mut!((*eng).data_word_buf), w0);
        pulse_robe_cck_data_strobe();
        dmac1_trigger_channel(6);
        dmac1_wait_channel_idle(6);

        write_volatile(addr_of_mut!((*eng).pkt_end_tlv[1]), 0x0000_0008);
        dmac1_trigger_channel(7);
        dmac1_wait_channel_idle(7);

        // Exact stock `m3_fw.elf 0x1EE40..0x1EE4C` + `0x1F0F2..0x1F11A` post-packet cleanup:
        // mark `[0x8028] = 0x0A` (await next `IRQ 35`), clear `ROBE2` / `RXTD` / `PHYRF` latches,
        // and reset `storm_streak = 0` so legitimate high-rate 11 Mbps CCK RX never false-trips!
        write_volatile(addr_of_mut!((*eng).cck_sync_armed), 0x0A);
        write_volatile(addr_of_mut!((*eng).word_idx), 0);
        write_volatile(addr_of_mut!((*eng).num_dwords), 0);
        write_volatile(addr_of_mut!((*eng).storm_streak), 0);
        let pkts = read_volatile(addr_of_mut!((*eng).pkts_done)).wrapping_add(1);
        write_volatile(addr_of_mut!((*eng).pkts_done), pkts);

        // Sample `ROBE + 0x00C0[31:16]` hardware PPDU completion counter (`m3_fw.elf 0x1EE50`)
        // and publish `(last_w0, robe_c0_hi16, last_psdu_len)` into `PDMEM + 0x09E4/+0x09E8`.
        let robe_c0_hi16 = (read_mmio(ROBE_PPDU_CNT_STAT) >> 16) & 0xFFFF;
        write_volatile(addr_of_mut!((*eng).last_robe_c0_hi16), robe_c0_hi16);
        crate::pcss_ipc::update_cck_detail_xray_pdmem(
            read_volatile(addr_of_mut!((*eng).last_w0)),
            robe_c0_hi16,
            read_volatile(addr_of_mut!((*eng).last_psdu_len)),
        );

        // Post-PPDU `robe_sw::pktEnd` (`0x2DBDA`) + `rxtd_sw::startRx` (`0x4A388`) + `PHYRF` clear
        // (`0x3D970`). DO NOT write `PCSS_PHY_STATE_SYNC` (`0x0008_0068`) here (`0.4rx9v`): writing
        // `0x42`/`0x60` without full `rxtd_sw::startRx` (`0x4A330`) gates RXTD into `0x8080_8000`!
        write_mmio(ROBE2_IRQ_STATUS, 0xFFFF_FFFF);
        write_mmio(ROBE_DESC_RST0, 0);
        write_mmio(ROBE_DESC_RST1, 0);
        let r2_st = read_mmio(ROBE2_STATUS_CTRL);
        write_mmio(ROBE2_STATUS_CTRL, r2_st & !0x00FF_0000u32);
        let ofdm = OFDM_RX_ENGINE.as_ptr();
        if read_volatile(addr_of_mut!((*ofdm).armed)) != 0 && !is_rxtd_gated_for_tx() {
            restore_rxtd_start_rx_regs(ofdm);
        } else {
            let t418 = read_mmio(RXTD_CCK_TIMING_418);
            write_mmio(RXTD_CCK_TIMING_418, (t418 & 0xFFFF_0000) | 0x0000_0028);
            write_mmio(RXTD_AGC_STATE_CLR2, 0);
        }
        write_mmio(PHYRF_IRQ_STATUS, 0x0000_0020);
    }

    publish_cck_xray(true);
    false
}

/// Cleanly terminate an open in-flight CCK PPDU (`cck_sync_armed == 8 && word_idx > 0`) on
/// `IRQ 25` RXTD abort so `ROBE -> AMPI -> WMAC2 RXPCU` NEVER sees an unclosed PPDU or premature
/// `0x4F PHYRX_PKT_END` (`WMAC2 + 0x0D194 = 0x0000_009E`), and NEVER touches `PCSS_PHY_STATE_SYNC`
/// (`0x0008_0068 = 0x42`, which gates `RXTD_LIVE_CCA` into `0x8080_8000`!).
#[cfg(feature = "cck_rx")]
unsafe fn abort_open_cck_ppdu(eng: *mut CckRxEngine) {
    dmac1_wait_channel_idle(6);
    let cur_word = read_volatile(addr_of_mut!((*eng).word_idx));
    let total_dw = read_volatile(addr_of_mut!((*eng).num_dwords));
    // Pad ALL remaining `total_dw - cur_word` words (`CCK_MAX_PSDU_BYTES = 2500 -> 625 dwords <= 640`)
    // with `0xFFFF_FFFF` (guaranteed CRC32/FCS fail so RXPCU discards the aborted frame cleanly)
    // and close with valid `pkt_end_tlv[1] = 0x0000_0008` (`bit[3]=1`, exact stock `0x1ED66`)
    // so `WMAC2 + 0x0D194` NEVER latches `0x0000_009E` (`0x4F << 1`)!
    let pad_words = total_dw.saturating_sub(cur_word).min(640);
    if pad_words > 0 {
        write_volatile(addr_of_mut!((*eng).data_word_buf), 0xFFFF_FFFF);
        let mut p: u32 = 0;
        while p < pad_words {
            pulse_robe_cck_data_strobe();
            dmac1_trigger_channel(6);
            dmac1_wait_channel_idle(6);
            p += 1;
        }
    }
    write_volatile(addr_of_mut!((*eng).pkt_end_tlv[1]), 0x0000_0008);
    dmac1_trigger_channel(7);
    dmac1_wait_channel_idle(7);
    write_mmio(ROBE2_IRQ_STATUS, 0xFFFF_FFFF);
    write_mmio(ROBE_DESC_RST0, 0);
    write_mmio(ROBE_DESC_RST1, 0);
    let r2_st = read_mmio(ROBE2_STATUS_CTRL);
    write_mmio(ROBE2_STATUS_CTRL, r2_st & !0x00FF_0000u32);
    let ofdm = OFDM_RX_ENGINE.as_ptr();
    if read_volatile(addr_of_mut!((*ofdm).armed)) != 0 && !is_rxtd_gated_for_tx() {
        restore_rxtd_start_rx_regs(ofdm);
    } else {
        let t418 = read_mmio(RXTD_CCK_TIMING_418);
        write_mmio(RXTD_CCK_TIMING_418, (t418 & 0xffff_0000) | 0x28);
        write_mmio(RXTD_AGC_STATE_CLR2, 0);
    }
    write_mmio(PHYRF_IRQ_STATUS, 0x0000_0020);
}

// ============================================================================
// PHY Baseband State Machine & Telemetry
// ============================================================================

/// High-level PHY baseband state machine matching `m3_fw.elf` transitions.
#[allow(dead_code)]
#[repr(u32)]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum PhyBasebandState {
    Reset = 0,
    Booting = 1,
    Idle = 2,
    PhyOn = 3,
    TxActive = 4,
    RxActive = 5,
    DfsEvent = 6,
    PhyOff = 7,
    ErrorRecovery = 8,
    Fault = 9,
}

/// Live baseband state, hardware probe results, and per-subsystem IRQ counters.
#[repr(C)]
pub struct BasebandTelemetry {
    pub state: u32,
    pub phy_hw_ver: u32,
    pub global_config_snap: u32,
    pub boot_sync_seen: u32,
    pub channel_num: u32,
    pub rx_disabled: u32,
    pub trace_seq: u32,
    pub txtd_irqs: u32,
    pub txfd_irqs: u32,
    pub rxtd_irqs: u32,
    pub dfs_irqs: u32,
    pub demfront_irqs: u32,
    pub robe_irqs: u32,
    pub phyrf_irqs: u32,
    pub dualtimer_irqs: u32,
    pub noc_err_irqs: u32,
    pub last_txfd_status: u32,
    pub last_rxtd_status: u32,
    pub last_demf_status: u32,
    pub last_robe_status: u32,
    pub noc_err_words: [u32; 3],
    pub agc_snap: [u32; 2],
    /// Non-zero once `apply_phy_on` has unmasked `TXFD_MAC_TLV_IRQ_MASK` (`0x0011_8030`) & IRQ 152.
    pub tlv_fifo_armed: u32,
    /// Number of `MACTX_PHY_ON` (`0x2C`) TLVs acknowledged via `TXFD + 0x10B8`.
    pub mactx_phy_on_cnt: u32,
    /// Number of `MACTX_PHY_OFF` (`0x2B`) / `PHY_RST` (`0x2D`) TLVs acknowledged via `TXFD + 0x10B8`.
    pub mactx_phy_off_cnt: u32,
    /// Most recently popped MAC-to-PHY TLV tag from `TXFD + 0x12C0`.
    pub last_mactx_tlv_tag: u32,
    /// Consecutive RXTD ISR invocations without main-loop progress (reset by `note_main_loop_progress`).
    pub rxtd_storm_streak: u32,
    /// Consecutive DEMFRONT ISR invocations without main-loop progress.
    pub demf_storm_streak: u32,
    /// Consecutive ROBE ISR invocations without main-loop progress.
    pub robe_storm_streak: u32,
}

impl BasebandTelemetry {
    pub const fn zeroed() -> Self {
        Self {
            state: PhyBasebandState::Reset as u32,
            phy_hw_ver: 0,
            global_config_snap: 0,
            boot_sync_seen: 0,
            channel_num: 0,
            rx_disabled: 0,
            trace_seq: 0,
            txtd_irqs: 0,
            txfd_irqs: 0,
            rxtd_irqs: 0,
            dfs_irqs: 0,
            demfront_irqs: 0,
            robe_irqs: 0,
            phyrf_irqs: 0,
            dualtimer_irqs: 0,
            noc_err_irqs: 0,
            last_txfd_status: 0,
            last_rxtd_status: 0,
            last_demf_status: 0,
            last_robe_status: 0,
            noc_err_words: [0; 3],
            agc_snap: [0; 2],
            tlv_fifo_armed: 0,
            mactx_phy_on_cnt: 0,
            mactx_phy_off_cnt: 0,
            last_mactx_tlv_tag: 0,
            rxtd_storm_streak: 0,
            demf_storm_streak: 0,
            robe_storm_streak: 0,
        }
    }
}

#[repr(transparent)]
struct TelemetryCell(UnsafeCell<BasebandTelemetry>);

impl TelemetryCell {
    const fn new() -> Self {
        Self(UnsafeCell::new(BasebandTelemetry::zeroed()))
    }

    #[inline(always)]
    fn as_ptr(&self) -> *mut BasebandTelemetry {
        self.0.get()
    }
}

// SAFETY: Single-core Cortex-M3 access through volatile raw pointer operations.
unsafe impl Sync for TelemetryCell {}

static BASEBAND_STATE: TelemetryCell = TelemetryCell::new();

/// Snapshot of key baseband counters returned by `CMD_GET_PCSS_STATUS`.
#[derive(Copy, Clone)]
pub struct BasebandSummary {
    pub state: u32,
    pub phy_hw_ver: u32,
    pub txtd_irqs: u32,
    pub txfd_irqs: u32,
    pub rxtd_irqs: u32,
    pub demfront_irqs: u32,
    pub robe_irqs: u32,
    pub dfs_irqs: u32,
}

/// Safe, bounded early PHY baseband hardware probe and initialization.
///
/// Mirrors `m3_fw.elf` `0x26080..0x26374`:
/// - Polls `PCSS_BOOT_SYNC_GATE` (`0x0008_3038`) up to `BOOT_SYNC_POLL_LIMIT` iterations
///   so real silicon waits for hardware ready without hanging in emulators.
/// - Reads `PCSS_PHY_HW_VER` (`0x0008_0070`) and snapshots `PCSS_GLOBAL_CONFIG_L` (`0x0008_0000`).
/// - Snapshots `RXTD_AGC_SNAP0/1` (`0x0012_8498..+0x49C`).
pub fn init_baseband_hw() {
    let st = BASEBAND_STATE.as_ptr();

    unsafe {
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::Booting as u32);
    }

    let mut sync_seen: u32 = 0;
    let mut polls: u32 = 0;
    while polls < BOOT_SYNC_POLL_LIMIT {
        let gate = unsafe { read_mmio(PCSS_BOOT_SYNC_GATE) };
        if gate != 0 {
            sync_seen = gate;
            break;
        }
        polls += 1;
    }

    let phy_ver = unsafe { read_mmio(PCSS_PHY_HW_VER) };
    let global_cfg = unsafe { read_mmio(PCSS_GLOBAL_CONFIG_L) };
    let agc0 = unsafe { read_mmio(RXTD_AGC_SNAP0) };
    let agc1 = unsafe { read_mmio(RXTD_AGC_SNAP1) };

    unsafe {
        write_volatile(addr_of_mut!((*st).boot_sync_seen), sync_seen);
        write_volatile(addr_of_mut!((*st).phy_hw_ver), phy_ver);
        write_volatile(addr_of_mut!((*st).global_config_snap), global_cfg);
        write_volatile(addr_of_mut!((*st).agc_snap[0]), agc0);
        write_volatile(addr_of_mut!((*st).agc_snap[1]), agc1);
        write_mmio(PCSS_ACTIVE_IRQ_DBG, 0x0000_FFFF);
    }

    // Validate PHY HW major version `(ver >> 16) in {0, 3}` (non-fatal telemetry tag if other).
    let major = phy_ver >> 16;
    if major == 0 || major == 3 {
        trace_event(0x1100_0001);
    } else {
        trace_event(0x1100_00EE);
    }
}

/// Apply `PHYON` baseband configuration mirroring stock `m3_fw.elf` `GlobalSw::phyOn(1)`
/// (`0x2EA1C`), `robe_sw::phyOn` (`0x2D9DA`), `mu_rx::phyOn` (`0x1FF2A`), and runtime
/// RXTD AGC/CCA setup (`0x228B8..0x228CE`). Strictly passive RX / zero TX PA writes.
pub fn apply_phy_on(rx_disable: bool, channel_num: u32, coupled_secondary: bool) {
    let st = BASEBAND_STATE.as_ptr();

    unsafe {
        write_volatile(addr_of_mut!((*st).channel_num), channel_num);
        write_volatile(
            addr_of_mut!((*st).rx_disabled),
            if rx_disable { 1 } else { 0 },
        );
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::PhyOn as u32);
    }

    // 1. Sync pulse on PCSS + 0x68 (`0xEA`) and PCSS + 0x34 (`0x1100_00EA`), mirroring `0x2EAD4..0x2EAF2`.
    unsafe {
        write_mmio(PCSS_PHY_STATE_SYNC, 0x0000_00EA);
        write_mmio(PCSS_TRACE_EVENT, 0x1100_00EA);
        if coupled_secondary {
            write_mmio(PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE, 0x0000_00EA);
            write_mmio(PCSS_TRACE_EVENT, 0x1201_00EA);
        }
    }

    busy_delay_ticks(12);

    unsafe {
        write_mmio(PCSS_PHY_STATE_SYNC, 0);
        write_mmio(PCSS_TRACE_EVENT, 0x1100_0000);

        // 2. Program default TXFD/RXTD baseband IRQ masks observed in `m3_fw.elf` (`0x22EC6..0x2301E`).
        //    Unmask `TXFD + 0x0030 = 0xFFFF_0000` so WMAC `MACTX_PHY_ON`/`PHY_OFF` TLVs trigger NVIC IRQ 152!
        write_mmio(TXFD_IRQ_MASK, 0x39C2_D2AE);
        write_mmio(TXFD_MAC_TLV_IRQ_MASK, 0xFFFF_0000);
        if coupled_secondary {
            write_mmio(TXFD_IRQ_MASK + COUPLED_PHY_STRIDE, !0x0020_0000u32);
        }
        write_mmio(RXTD_IRQ_MASK, 0xFFFF_8404);

        // 3. `mu_rx::phyOn` (`0x1FF2A`, `0x2001C..0x2007E`) + `robe_sw::phyOn` (`0x2D9DA`):
        //    unmask ROBE/MU-RX (`0x0012_0028 = ~0x2D`, `0x0012_0038 = ~0x01`), program `0x0012_0058 = 0x400`,
        //    W1C clear `0x0012_0020 = 0xFFFF_FFFF`, assert `ROBE_CFG_0 = 0x0003_0101` then release soft-reset
        //    `bits[15:8]` -> `0x0003_0001` (pure writes, zero extra read!).
        write_mmio(ROBE_IRQ_MASK, !0x2Du32);
        write_mmio(ROBE_MU_RX_EN_MASK, !0x01u32);
        write_mmio(ROBE_MU_CFG_58, 0x0000_0400);
        write_mmio(ROBE_IRQ_STATUS_CLR, 0xFFFF_FFFF);
        write_mmio(ROBE_CFG_0, 0x0003_0101);
        write_mmio(ROBE_CFG_1, 0x0000_0000);
        systick::dsb();
        write_mmio(ROBE_CFG_0, 0x0003_0001);
        write_mmio(ROBE2_IRQ_CLEAR, !0x79u32);
        write_mmio(ROBE2_RX_FIFO_CFG, 0x5008_000F);
        let robe_rx_en = read_mmio(ROBE2_RX_EN_MASK);
        write_mmio(ROBE2_RX_EN_MASK, robe_rx_en | 0xFFFF_0000);
        write_mmio(ROBE_DESC_RST0, 0x0000_0000);
        write_mmio(ROBE_DESC_RST1, 0x0000_0000);
        let robe_stat = read_mmio(ROBE2_STATUS_CTRL);
        write_mmio(ROBE2_STATUS_CTRL, robe_stat & !0x00FF_0000);

        // 5. `GlobalSw::phyOn` finalize (`0x2EB1C..0x2EB52`): DEMFRONT + ROBE2 unmask
        //    (strictly matching silicon-proven `#218` — do NOT read/write `+0x130018` / `+0x122018`
        //    / `+0x128018` here before `CF_ACTIVE=1`!).
        write_mmio(DEMFRONT_IRQ_CLEAR, !0x13Cu32);
        write_mmio(ROBE2_IRQ_CLEAR, !0x78u32);

        // 6. Ungate or gate RXTD via `RXTD + 0x178` (`m3_fw.elf 0x22958..0x22960` / `0x229BE..0x229C2`),
        //    preserving Q6's `BB_INIT_0` RXTD packet-detect INI untouched.
        if rx_disable {
            write_mmio(RXTD_RX_DISABLE_CTRL, 0x00FF_0101);
            let ctrl = read_mmio(RXTD_GLOBAL_CTRL);
            write_mmio(RXTD_GLOBAL_CTRL, ctrl & !0xFFu32);
            if coupled_secondary {
                write_mmio(RXTD_RX_DISABLE_CTRL + COUPLED_PHY_STRIDE, 0x00FF_0101);
                let s_ctrl = read_mmio(RXTD_GLOBAL_CTRL + COUPLED_PHY_STRIDE);
                write_mmio(RXTD_GLOBAL_CTRL + COUPLED_PHY_STRIDE, s_ctrl & !0xFFu32);
            }
        } else {
            write_mmio(RXTD_RX_DISABLE_CTRL, 0x00FF_0000);
            if coupled_secondary {
                write_mmio(RXTD_RX_DISABLE_CTRL + COUPLED_PHY_STRIDE, 0x00FF_0000);
            }
        }
    }

    systick::dsb();

    // Reset per-line IRQ storm counters cleanly without touching NVIC 24/56/104 enables.
    unsafe {
        write_volatile(addr_of_mut!((*st).rxtd_storm_streak), 0);
        write_volatile(addr_of_mut!((*st).demf_storm_streak), 0);
        write_volatile(addr_of_mut!((*st).robe_storm_streak), 0);
    }

    // Enable NVIC IRQ 152 (`TXFD_MAC_TLV_FIFO`) once baseband clocks & TXFD masks are live.
    Nvic::clear_pending_irq(NVIC_IRQ_TXFD_MAC_TLV);
    Nvic::enable_irq(NVIC_IRQ_TXFD_MAC_TLV);

    unsafe {
        write_volatile(addr_of_mut!((*st).tlv_fifo_armed), 1);
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::Idle as u32);
    }
}

/// Write a PHY->MAC state ACK word (`0x0003_003A` = `PHY_ON`, `0x0003_0038` = `PHY_OFF`,
/// `0x0003_003C` = `PHY_RST`, `0x0003_043A` = `PHY_OFF_REQ`) to `TXFD + 0x10B8` (`0x0011_90B8`),
/// matching stock `m3_fw.elf` `0x3C312..0x3C31E` & `0x3C4C8..0x3C4DE`.
#[inline]
fn send_phy_state_ack(ack_word: u32) {
    unsafe {
        let prev = read_mmio(TXFD_PHY_STATE_ACK);
        write_mmio(
            TXFD_PHY_STATE_ACK,
            (prev & 0xFFFC_0000) | (ack_word & 0x0003_FFFF),
        );
    }
    systick::dsb();
}

/// Execute stock `m3_fw.elf` `MACTX_PHY_ON` (`0x2C`) sequence (`0x2270E..0x229C8`, `0x3C334..0x3C4DE`):
/// 1. Assert `PCSS_GLOBAL_CONFIG_L` (`0x0008_0000`) `bit[10] = 1` (`CF_ACTIVE` -> latches `PHY + 0x1A0090 bit[10] = 1`!)
///    and mirror onto coupled secondary `PHYA1` (`+0x20_0000`) when `coupled_secondary == true`.
/// 2. Enable `RXTD_GLOBAL_CTRL` (`0x0012_8040`) `[7:0] = 1` (live RXTD receive path, plus coupled `PHYA1`).
/// 3. Configure `TXFD` runtime timers (`0x0011_8EA8`, `0x0011_8E0C`, `0x0011_8E08`, `0x0011_8DEC`).
/// 4. Run `GlobalSw::phyOn` (`apply_phy_on`, including `RXTD + 0x178 = 0x00FF_0000` ungate; preserves Q6
///    `BB_INIT_0` RXTD AGC/packet-detect registers untouched) and write `PHY_ON_ACK` (`0x0003_003A`) to `TXFD + 0x10B8`!
fn handle_mactx_phy_on(coupled_secondary: bool) {
    let st = BASEBAND_STATE.as_ptr();
    let chan_num = unsafe { read_volatile(addr_of_mut!((*st).channel_num)) };

    unsafe {
        // 1. Assert `CF_ACTIVE` (`PCSS + 0x00 bit[10] = 1`, `m3_fw.elf 0x22802..0x2280A`).
        let pcss_cfg = read_mmio(PCSS_GLOBAL_CONFIG_L);
        write_mmio(PCSS_GLOBAL_CONFIG_L, pcss_cfg | (1u32 << 10));
        if coupled_secondary {
            let s_cfg = read_mmio(PCSS_GLOBAL_CONFIG_L + COUPLED_PHY_STRIDE);
            write_mmio(
                PCSS_GLOBAL_CONFIG_L + COUPLED_PHY_STRIDE,
                s_cfg | (1u32 << 10),
            );
        }

        // 2. Enable RXTD (`RXTD_GLOBAL_CTRL[7:0] = 1`, `m3_fw.elf 0x2280C..0x22814`).
        let rxtd_ctrl = read_mmio(RXTD_GLOBAL_CTRL);
        write_mmio(RXTD_GLOBAL_CTRL, (rxtd_ctrl & !0xFFu32) | 0x01u32);
        if coupled_secondary {
            let s_rxtd = read_mmio(RXTD_GLOBAL_CTRL + COUPLED_PHY_STRIDE);
            write_mmio(
                RXTD_GLOBAL_CTRL + COUPLED_PHY_STRIDE,
                (s_rxtd & !0xFFu32) | 0x01u32,
            );
        }

        // 3. Configure TXFD runtime control & timers (`m3_fw.elf 0x2281C..0x22858`).
        let a8 = read_mmio(TXFD_RUNTIME_CTRL_A8);
        write_mmio(TXFD_RUNTIME_CTRL_A8, a8 | 0x01u32);
        let c0 = read_mmio(TXFD_RUNTIME_CTRL_0C);
        write_mmio(TXFD_RUNTIME_CTRL_0C, (c0 & 0xFFFF_0000) | 0x0096u32);
        let c8 = read_mmio(TXFD_RUNTIME_CTRL_08);
        write_mmio(TXFD_RUNTIME_CTRL_08, (c8 & 0x0000_FFFF) | 0x1F40_0000u32);
        let ec = read_mmio(TXFD_RUNTIME_CTRL_EC);
        write_mmio(TXFD_RUNTIME_CTRL_EC, (ec & !0xFFu32) | 0x01u32);
    }

    // 4. Run `GlobalSw::phyOn` (`0x2EA1C`), keeping `RXTD_GLOBAL_CTRL[7:0] = 1` (`rx_disable = false`)
    //    and clearing `RXTD_RX_DISABLE_CTRL` (`0x0012_8178 = 0x00FF_0000`) on local + coupled PHYA1.
    apply_phy_on(false, chan_num, coupled_secondary);

    // 4b. Execute stock `m3_fw.elf` `rxtd_sw::init` (`0x4b5f4`) + `rxtd_sw::startRx` (`0x4a376..0x4a5c2`)
    //     active-RX RXTD start sequence (strictly preserving Q6 `BB_INIT_0` `0x0012_80F8`/`0x0012_8100`
    //     and `0x0012_83D0`/`0x0012_83D8` untouched — `#237` proved omitting the `0x0012_8048 = 1 -> 0`
    //     pulse or partially overwriting `0x1283D0/D8` froze `RXTD_LIVE_CCA` at `0x8080_8000` on BOTH bands!):
    //     - Program `RXTD + 0x408 = 0x0F00` (2.4 GHz) or `0x1E00` (5 GHz).
    //     - Clear `RXTD_IRQ_MASK bit[4]` (`0x0012_8020 &= ~0x10`) and state regs `+0x4A8/+0x428/+0x430 = 0`.
    //     - Pulse `RXTD_SW_RST_CTRL` (`0x0012_8048 = 1 -> 0`, `m3_fw.elf 0x4a5b2..0x4a5c2`) to arm
    //       the RXTD AGC/CCA packet-detect FSM on BOTH master and coupled secondary `PHYA1`.
    //     - Re-confirm `RXTD_RX_DISABLE_CTRL (+0x178) = 0x00FF_0000` and W1C-clear stale IRQ status.
    unsafe {
        let is_2g = (read_mmio(RXTD_GLOBAL_CTRL) & 0xFF00) != 0;
        let cca_win = if is_2g {
            0x0000_0F00u32
        } else {
            0x0000_1E00u32
        };
        let agc_snap_target = if is_2g {
            0x0101_140Cu32
        } else {
            0x0101_1410u32
        };

        write_mmio(RXTD_CCA_WINDOW_CFG, cca_win);
        let irq_m = read_mmio(RXTD_IRQ_MASK);
        // Stock `0x4a380` (`bic r2, r2, #0x10`): clear `RXTD bit[4]` (`0x40`) on 2.4 GHz so
        // `RXTD_SYM_EVENT` never latches masked (`0x41`); keep 5 GHz coupled mask untouched.
        if is_2g {
            write_mmio(RXTD_IRQ_MASK, irq_m & !0x0000_0010u32);
        } else {
            write_mmio(RXTD_IRQ_MASK, irq_m | 0x0000_0010u32);
        }
        write_mmio(RXTD_AGC_STATE_CLR2, 0);
        write_mmio(RXTD_AGC_STATE_CLR0, 0);
        write_mmio(RXTD_AGC_STATE_CLR1, 0);
        write_mmio(RXTD_OFDM_CTRL_420, 0);
        write_mmio(RXTD_OFDM_WIN_424, 0);
        let d388_on = read_mmio(DEMFRONT_PKT_START_388);
        write_mmio(DEMFRONT_PKT_START_388, d388_on & !0xFFu32);
        let d4b8_on = read_mmio(DEMFRONT_PKT_4B8);
        write_mmio(DEMFRONT_PKT_4B8, d4b8_on & !0xFFu32);
        let cur_agc0 = read_mmio(RXTD_AGC_SNAP0);
        if cur_agc0 == 0 || cur_agc0 == 0x0101_1F1F {
            write_mmio(RXTD_AGC_SNAP0, agc_snap_target);
        }
        write_mmio(RXTD_SW_RST_CTRL, 1);
        systick::dsb();
        write_mmio(RXTD_SW_RST_CTRL, 0);

        if coupled_secondary {
            write_mmio(RXTD_CCA_WINDOW_CFG + COUPLED_PHY_STRIDE, cca_win);
            let s_irq_m = read_mmio(RXTD_IRQ_MASK + COUPLED_PHY_STRIDE);
            write_mmio(RXTD_IRQ_MASK + COUPLED_PHY_STRIDE, s_irq_m | 0x0000_0010u32);
            write_mmio(RXTD_AGC_STATE_CLR2 + COUPLED_PHY_STRIDE, 0);
            write_mmio(RXTD_AGC_STATE_CLR0 + COUPLED_PHY_STRIDE, 0);
            write_mmio(RXTD_AGC_STATE_CLR1 + COUPLED_PHY_STRIDE, 0);
            let s388_on = read_mmio(DEMFRONT_PKT_START_388 + COUPLED_PHY_STRIDE);
            write_mmio(
                DEMFRONT_PKT_START_388 + COUPLED_PHY_STRIDE,
                s388_on & !0xFFu32,
            );
            let s4b8_on = read_mmio(DEMFRONT_PKT_4B8 + COUPLED_PHY_STRIDE);
            write_mmio(DEMFRONT_PKT_4B8 + COUPLED_PHY_STRIDE, s4b8_on & !0xFFu32);
            let s_agc0 = read_mmio(RXTD_AGC_SNAP0 + COUPLED_PHY_STRIDE);
            if s_agc0 == 0 || s_agc0 == 0x0101_1F1F {
                write_mmio(RXTD_AGC_SNAP0 + COUPLED_PHY_STRIDE, agc_snap_target);
            }
            // Stock `m3_fw.elf` `rxtd_sw::startRx` (`0x4a5b2..0x4a5c2`) pulses `0x0012_8048` ONLY
            // on master `PHYA0`, NEVER `0x0032_8048` on coupled slave `PHYA1`.
        }

        write_mmio(RXTD_RX_DISABLE_CTRL, 0x00FF_0000);
        write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
        write_mmio(RXTD_IRQ_STATUS, 0xFFFF_FFFF);
        write_mmio(DEMFRONT_IRQ_STATUS, 0x0000_0005u32);
        write_mmio(ROBE2_IRQ_STATUS, 0x0000_0078u32);
        if coupled_secondary {
            write_mmio(RXTD_RX_DISABLE_CTRL + COUPLED_PHY_STRIDE, 0x00FF_0000);
            write_mmio(RXTD_IRQ_EV_STAT + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
            write_mmio(RXTD_IRQ_STATUS + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
            write_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE, 0x0000_0005u32);
        }

        #[cfg(feature = "cck_rx")]
        {
            let eng = CCK_RX_ENGINE.as_ptr();
            let vdev_up = read_volatile(addr_of_mut!((*eng).vdev_up_enabled)) != 0;
            if !vdev_up {
                disarm_cck_rx_irq32();
                disarm_ofdm_rx_irqs();
            }
        }
    }
    systick::dsb();

    // 5. Send `PHYRX_PHY_ON_ACK` (`0x0003_003A`) back to WMAC over AMPI (`TXFD + 0x10B8`)!
    send_phy_state_ack(PHY_STATE_ACK_PHY_ON);

    #[cfg(feature = "cck_rx")]
    {
        Nvic::clear_pending_irq(24);
        Nvic::enable_irq(24);
        Nvic::clear_pending_irq(56);
        Nvic::enable_irq(56);
        Nvic::clear_pending_irq(104);
        Nvic::enable_irq(104);

        // `0.4rx9h` fix (`#272`/`#273`): If Q6 `WMI_VDEV_UP` (`opcode 4`) already authorized 2.4 GHz
        // CCK RX, re-arm `PCSS_DMAC1` + `RXTD_IRQ_MASK bit[8]=0` + `NVIC IRQ 32` strictly AFTER
        // `PHY_ON_ACK` (so `MACTX_PHY_ON` processed after `opcode 4` in `main.rs` never disarms CCK RX!).
        let eng = CCK_RX_ENGINE.as_ptr();
        let (vdev_up, cck_ch) = unsafe {
            (
                read_volatile(addr_of_mut!((*eng).vdev_up_enabled)) != 0,
                read_volatile(addr_of_mut!((*eng).chan_num)),
            )
        };
        if vdev_up {
            arm_cck_rx_after_vdev_up(cck_ch);
        }
    }

    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).mactx_phy_on_cnt)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).mactx_phy_on_cnt), cnt);
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
    }
    trace_event(0x2C00_003A);
}

/// Publish live M3 opt-in `ota_tx_1chain` TX telemetry into `PDMEM + 0x09C4..0x09D0`.
#[cfg(feature = "ota_tx_1chain")]
fn publish_ota_tx_xray() {
    let tx = OTA_TX_ENGINE.as_ptr();
    let (
        armed,
        pa_muted,
        wdog_trips,
        tx_abort,
        tx_done,
        tx_start,
        last_mode,
        last_syms,
        ofdm_starts,
        ht_starts,
        abort_status,
        txtd_errs,
        cck_starts,
        irq40_stat,
        underrun,
        lsig_a_seen,
        common_seen,
        irq40_detail,
        txfd_fa0,
        txfd_1098,
        phy_w1,
        phy_w2,
        done_sym_idx,
        sym_idx,
    ) = unsafe {
        (
            read_volatile(addr_of_mut!((*tx).armed)) != 0,
            read_volatile(addr_of_mut!((*tx).pa_muted)) != 0,
            read_volatile(addr_of_mut!((*tx).wdog_trips)),
            read_volatile(addr_of_mut!((*tx).tx_abort_cnt)),
            read_volatile(addr_of_mut!((*tx).tx_done_cnt)),
            read_volatile(addr_of_mut!((*tx).tx_start_cnt)),
            read_volatile(addr_of_mut!((*tx).last_tx_mode)),
            read_volatile(addr_of_mut!((*tx).last_tx_symbols)),
            read_volatile(addr_of_mut!((*tx).tx_ofdm_starts)),
            read_volatile(addr_of_mut!((*tx).tx_ht_starts)),
            read_volatile(addr_of_mut!((*tx).last_txfd_abort_status)),
            read_volatile(addr_of_mut!((*tx).txtd_err_cnt)),
            read_volatile(addr_of_mut!((*tx).tx_cck_starts)),
            read_volatile(addr_of_mut!((*tx).last_txtd_irq40_stat)),
            read_volatile(addr_of_mut!((*tx).last_txtd_underrun)),
            read_volatile(addr_of_mut!((*tx).tx_lsig_a_seen)),
            read_volatile(addr_of_mut!((*tx).tx_common_seen)),
            read_volatile(addr_of_mut!((*tx).last_txtd_irq40_detail)),
            read_volatile(addr_of_mut!((*tx).last_txfd_fa0)),
            read_volatile(addr_of_mut!((*tx).last_txfd_1098)),
            read_volatile(addr_of_mut!((*tx).last_phy_w1)),
            read_volatile(addr_of_mut!((*tx).last_phy_w2)),
            read_volatile(addr_of_mut!((*tx).last_done_sym_idx)),
            read_volatile(addr_of_mut!((*tx).last_sym_idx)),
        )
    };
    #[cfg(not(feature = "cck_rx"))]
    crate::pcss_ipc::update_ota_tx_phy_desc_xray_pdmem(
        (phy_w1 & 0xFFFF_0000) | ((done_sym_idx & 0xFF) << 8) | (sym_idx & 0xFF),
        phy_w2,
    );
    #[cfg(feature = "cck_rx")]
    let _ = (phy_w1, phy_w2, done_sym_idx, sym_idx);
    crate::pcss_ipc::update_ota_tx_xray_pdmem(
        armed, pa_muted, wdog_trips, tx_abort, tx_done, tx_start,
    );
    crate::pcss_ipc::update_ota_tx_diag_pdmem(
        last_mode,
        last_syms,
        ofdm_starts,
        ht_starts,
        abort_status,
        txtd_errs,
        cck_starts,
        irq40_stat,
        underrun,
        lsig_a_seen,
        common_seen,
        irq40_detail,
        txfd_fa0,
        txfd_1098,
    );
}

/// Compute bounded TX PA-mute watchdog duration in microseconds for an 802.11b CCK PPDU.
#[cfg(feature = "ota_tx_1chain")]
const fn tx_wdog_us_for_cck(psdu_bytes: u32, rate_kbps: u32) -> u32 {
    if rate_kbps == 0 {
        return TX_WDOG_MIN_US;
    }
    let data_us = psdu_bytes.saturating_mul(8_000) / rate_kbps;
    let total = 192u32
        .saturating_add(data_us)
        .saturating_add(TX_WDOG_CCK_MARGIN_US);
    if total < TX_WDOG_MIN_US {
        TX_WDOG_MIN_US
    } else if total > TX_WDOG_CCK_MAX_US {
        TX_WDOG_CCK_MAX_US
    } else {
        total
    }
}

/// Compute bounded TX PA-mute watchdog duration in microseconds for an 802.11a/g OFDM PPDU.
#[cfg(feature = "ota_tx_1chain")]
const fn tx_wdog_us_for_ofdm(symbols: u32) -> u32 {
    let total = 20u32
        .saturating_add(symbols.saturating_mul(4))
        .saturating_add(TX_WDOG_MARGIN_US);
    if total < TX_WDOG_MIN_US {
        TX_WDOG_MIN_US
    } else if total > TX_WDOG_MAX_US {
        TX_WDOG_MAX_US
    } else {
        total
    }
}

/// Compute bounded TX PA-mute watchdog duration in microseconds for a 1SS 802.11n HT20 PPDU
/// (36 µs mixed-mode preamble + 4.0 µs LGI or 3.6 µs SGI per symbol + 1 ms margin).
#[cfg(feature = "ota_tx_1chain")]
const fn tx_wdog_us_for_ht(symbols: u32, short_gi: bool) -> u32 {
    let data_us = if short_gi {
        symbols.saturating_mul(36).div_ceil(10)
    } else {
        symbols.saturating_mul(4)
    };
    let total = 36u32
        .saturating_add(data_us)
        .saturating_add(TX_WDOG_MARGIN_US);
    if total < TX_WDOG_MIN_US {
        TX_WDOG_MIN_US
    } else if total > TX_WDOG_MAX_US {
        TX_WDOG_MAX_US
    } else {
        total
    }
}

#[cfg(feature = "ota_tx_1chain")]
const _: () = {
    assert!(tx_wdog_us_for_cck(120, 2_000) == TX_WDOG_MIN_US);
    assert!(tx_wdog_us_for_cck(384, 2_000) == TX_WDOG_MIN_US);
    assert!(tx_wdog_us_for_cck(1500, 11_000) == TX_WDOG_MIN_US);
    assert!(tx_wdog_us_for_cck(1500, 2_000) == 8_192);
    assert!(tx_wdog_us_for_cck(1500, 1_000) == 14_192);
    assert!(tx_wdog_us_for_cck(3000, 1_000) == TX_WDOG_CCK_MAX_US);
    assert!(tx_wdog_us_for_ofdm(50) == TX_WDOG_MIN_US);
    assert!(tx_wdog_us_for_ofdm(519) == TX_WDOG_MIN_US);
    assert!(tx_wdog_us_for_ofdm(1100) == 6_420);
    assert!(tx_wdog_us_for_ofdm(2000) == TX_WDOG_MAX_US);
    assert!(tx_wdog_us_for_ht(50, false) == TX_WDOG_MIN_US);
    assert!(tx_wdog_us_for_ht(1100, false) == 6_436);
    assert!(tx_wdog_us_for_ht(1200, true) == 6_356);
    assert!(tx_wdog_us_for_ht(2000, false) == TX_WDOG_MAX_US);
};

/// Arm one-shot duration-aware `DUALTIMER0` (`IRQ 214`) TX PA-mute watchdog clamped strictly
/// to [`TX_WDOG_MIN_US`]..=`max_us` so a stalled PPDU can never leave the RF PA keyed on.
#[cfg(feature = "ota_tx_1chain")]
#[inline]
unsafe fn arm_tx_wdog_us_with_max(duration_us: u32, max_us: u32) {
    let clamped = duration_us.clamp(TX_WDOG_MIN_US, max_us);
    write_mmio(DUALTIMER0_CTRL, 0);
    write_mmio(DUALTIMER0_INTCLR, 0xFFFF_FFFF);
    write_mmio(
        DUALTIMER0_LOAD,
        clamped.saturating_mul(TX_WDOG_TICKS_PER_US),
    );
    systick::dsb();
    write_mmio(DUALTIMER0_CTRL, DUALTIMER0_CTRL_ONESHOT_EN);
}

/// Arm one-shot duration-aware `DUALTIMER0` (`IRQ 214`) TX PA-mute watchdog for OFDM/HT
/// clamped strictly to [`TX_WDOG_MIN_US`]..=[`TX_WDOG_MAX_US`] (6 ms).
#[cfg(feature = "ota_tx_1chain")]
#[inline]
unsafe fn arm_tx_wdog_us(duration_us: u32) {
    arm_tx_wdog_us_with_max(duration_us, TX_WDOG_MAX_US);
}

/// Arm one-shot duration-aware `DUALTIMER0` (`IRQ 214`) TX PA-mute watchdog for 802.11b CCK
/// clamped strictly to [`TX_WDOG_MIN_US`]..=[`TX_WDOG_CCK_MAX_US`] (20 ms, covering full 1500 B
/// 1 Mbps CCK frames at 12.5 ms + 2 ms margin without false 3-strike PA-mute lockout).
#[cfg(feature = "ota_tx_1chain")]
#[inline]
unsafe fn arm_tx_wdog_cck_us(duration_us: u32) {
    arm_tx_wdog_us_with_max(duration_us, TX_WDOG_CCK_MAX_US);
}

/// Arm initial one-shot 2 ms `DUALTIMER0` TX PA-mute watchdog at `PHY_DESC` start
/// (extended dynamically up to [`TX_WDOG_MAX_US`] once `L-SIG-B` or `USER_DESC_COMMON` arrives).
#[cfg(feature = "ota_tx_1chain")]
#[inline]
unsafe fn arm_tx_wdog_2ms() {
    arm_tx_wdog_us(TX_WDOG_MIN_US);
}

/// Disarm `DUALTIMER0` TX watchdog cleanly on TX completion, abort, or PHY off.
#[cfg(feature = "ota_tx_1chain")]
#[inline]
unsafe fn disarm_tx_wdog() {
    write_mmio(DUALTIMER0_CTRL, 0);
    write_mmio(DUALTIMER0_INTCLR, 0xFFFF_FFFF);
    systick::dsb();
}

/// Force `PHYRF + 0x1A1B4C` (`PHYRF_PA_ABORT_CTRL`) PA mute immediately on active PHY
/// (routing through `+0x20_0000` `PHYA1` as well as local `0x001A_1B4C` when `coupled == true`).
#[cfg(feature = "ota_tx_1chain")]
#[inline]
unsafe fn force_pa_mute_hw(coupled: bool) {
    if coupled {
        write_mmio(PHYRF_PA_ABORT_CTRL + COUPLED_PHY_STRIDE, PHYRF_PA_MUTE_BIT);
    }
    write_mmio(PHYRF_PA_ABORT_CTRL, PHYRF_PA_MUTE_BIT);
    systick::dsb();
}

/// Arm clean-room Stage C (`ota_tx_1chain`) 1-chain (`0x01`) `<= 10 dBm` M3 TX state machine
/// via Ring 0 `opcode 6`, strictly post-`WMI_VDEV_UP` / `PHY_ON_ACK`.
#[cfg(feature = "ota_tx_1chain")]
const fn ota_tx_channel_is_supported(chan_num: u32, coupled_secondary: bool) -> bool {
    match chan_num {
        1..=14 => !coupled_secondary,
        36..=177 => coupled_secondary,
        _ => false,
    }
}

#[cfg(feature = "ota_tx_1chain")]
const _: () = {
    assert!(ota_tx_channel_is_supported(1, false));
    assert!(ota_tx_channel_is_supported(36, true));
    assert!(!ota_tx_channel_is_supported(1, true));
    assert!(!ota_tx_channel_is_supported(36, false));
    assert!(!ota_tx_channel_is_supported(178, true));
};

#[cfg(feature = "ota_tx_1chain")]
pub fn on_ring0_ota_tx_arm(
    chan_num: u32,
    tx_pwr_half_dbm: u32,
    tx_chain_mask: u32,
    coupled_secondary: bool,
) {
    let st = BASEBAND_STATE.as_ptr();
    let tx = OTA_TX_ENGINE.as_ptr();

    // Refuse to arm TX before `apply_phy_on` / `MACTX_PHY_ON` has armed the PHY baseband.
    let phy_ready = unsafe { read_volatile(addr_of_mut!((*st).tlv_fifo_armed)) != 0 };
    if !phy_ready {
        unsafe {
            force_pa_mute_hw(coupled_secondary);
            write_volatile(addr_of_mut!((*tx).armed), 0);
            write_volatile(addr_of_mut!((*tx).pa_muted), 1);
        }
        publish_ota_tx_xray();
        return;
    }

    let (effective_mask, max_pwr) = match (tx_chain_mask, coupled_secondary) {
        (0x03, false) => (0x03, MAX_SAFE_2CHAIN_TX_PWR_HALF_DBM),
        (0x0F, false) => (0x0F, MAX_SAFE_4CHAIN_TX_PWR_HALF_DBM),
        (0x10, true) => (0x10, MAX_SAFE_1CHAIN_TX_PWR_HALF_DBM),
        (0x30, true) => (0x30, MAX_SAFE_2CHAIN_TX_PWR_HALF_DBM),
        (0xF0, true) => (0xF0, MAX_SAFE_4CHAIN_TX_PWR_HALF_DBM),
        (_, true) => (0x10, MAX_SAFE_1CHAIN_TX_PWR_HALF_DBM),
        (_, false) => (0x01, MAX_SAFE_1CHAIN_TX_PWR_HALF_DBM),
    };
    let clamped_pwr = tx_pwr_half_dbm.clamp(2, max_pwr);
    let phyrf_stride = if coupled_secondary {
        COUPLED_PHY_STRIDE
    } else {
        0
    };

    Nvic::disable_irq(NVIC_IRQ_TXFD_ERROR);
    unsafe {
        let clk = read_mmio(PCSS_TIMER_CLK_EN);
        write_mmio(PCSS_TIMER_CLK_EN, clk | 1);
        systick::dsb();
        disarm_tx_wdog();
        stop_tx_phy_dma(addr_of_mut!((*tx).dma));

        // 1. Clear local `PHYA0` `PHYRF + 0x1A1B60 = 0` and unmask local `PHYRF + 0x1A0020 =
        //    0xFFFE_DFDE` (exact stock `m3_fw.elf 0x2b080..0x2b0a4` — `IRQ 153` `PHYRF_PKT_END`
        //    always routes from local `0x001A_xxxx` even in coupled 5 GHz mode!); also clear
        //    `PHYA1 + 0x1A1B60 = 0` defensively when coupled.
        write_mmio(PHYRF_TX_MUTE_STAT, 0);
        if coupled_secondary {
            write_mmio(PHYRF_TX_MUTE_STAT + COUPLED_PHY_STRIDE, 0);
        }
        write_mmio(PHYRF_IRQ_MASK, 0xFFFE_DFDE);

        // TXFD generates packet-end TLVs with timestamps, raises bit 10 (`IRQ 130`, `m3_fw.elf 0x31354`)
        // for OFDM/HT/VHT user-info ACK, and triggers `DMAC4 ch 4` on bit 6 (`0x39b78`).
        // Keep bit 15 (`0x8000`) MASKED exactly like stock `m3_fw.elf` (`0x39C2_D2AE`): bit 15 is
        // an internal TXFD pre-abort/status bit whose ISR previously fired `0x715` reset mid-abort
        // without notifying `WMAC TXPCU`, wedging `TXPCU` permanently in `0x0400_028b` (`phy65`).
        let txfd_unmask =
            (1 << 4) | (1 << 6) | (1 << 8) | (1 << 10) | (1 << 13) | (1 << 26) | (1 << 31);
        let cur_mask = read_mmio(TXFD_IRQ_MASK);
        let canonical_txfd_mask = (cur_mask | (1 << 15)) & !txfd_unmask;
        write_volatile(
            addr_of_mut!((*tx).canonical_txfd_irq_mask),
            canonical_txfd_mask,
        );
        write_volatile(addr_of_mut!((*tx).has_canonical_txfd_mask), 1);
        write_mmio(TXFD_IRQ_MASK, canonical_txfd_mask);
        write_mmio(TXFD_IRQ_STATUS, txfd_unmask | (1 << 15));
        write_mmio(TXTD_IRQ_ACK, 0x0000_0401);

        let pa_is_muted = read_mmio(PHYRF_PA_ABORT_CTRL + phyrf_stride) != 0;
        write_volatile(
            addr_of_mut!((*tx).coupled),
            if coupled_secondary { 1 } else { 0 },
        );
        write_volatile(addr_of_mut!((*tx).chan_num), chan_num);
        write_volatile(addr_of_mut!((*tx).tx_pwr_half_dbm), clamped_pwr);
        write_volatile(addr_of_mut!((*tx).tx_chain_mask), effective_mask);
        write_volatile(addr_of_mut!((*tx).tx_in_flight), 0);
        write_volatile(addr_of_mut!((*tx).tx_abort_sent), 0);
        write_volatile(addr_of_mut!((*tx).tx_storm_streak), 0);
        write_volatile(addr_of_mut!((*tx).consecutive_wdog_trips), 0);
        write_volatile(
            addr_of_mut!((*tx).pa_muted),
            if pa_is_muted { 1 } else { 0 },
        );
        // Match `reset_legacy_tx()` (`#636`): bracket `PCSS_PHY_STATE_SYNC = 0x715` +
        // `arm_tx_phy_dma()` with `gate_rxtd_for_tx()` and MPI gate/restore so re-arming TX
        // (`resync_phy_and_tx` / `wifi down/up`) clears any wedged TX core without disturbing RXTD.
        gate_rxtd_for_tx(coupled_secondary);
        let mpi = read_mmio(TXFD_MAC_CMD_CTRL);
        let fifo = read_mmio(TXFD_MAC_BASE + 0xf8);
        write_mmio(TXFD_MAC_CMD_CTRL, mpi & !0xff);
        write_mmio(TXFD_MAC_BASE + 0xf8, fifo & !0xff00);
        write_mmio(TXFD_MAC_TX_DONE_ACK, 0x0101_0101);
        write_mmio(PCSS_PHY_STATE_SYNC, 0x715);
        if coupled_secondary {
            let is_bw160 = ((read_mmio(PCSS_GLOBAL_CONFIG_L) >> 2) & 3) == 3;
            write_mmio(
                PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE,
                if is_bw160 { 0x715 } else { 0x600 },
            );
        }
        systick::dsb();
        if ota_tx_channel_is_supported(chan_num, coupled_secondary) {
            arm_tx_phy_dma(addr_of_mut!((*tx).dma), coupled_secondary, effective_mask);
        }
        write_mmio(TXFD_IRQ_STATUS, txfd_unmask | (1 << 15));
        write_mmio(TXTD_IRQ_ACK, u32::MAX);
        write_mmio(PHYRF_IRQ_STATUS, (1 << 18) | (1 << 13) | (1 << 10) | 0x11);
        write_mmio(TXFD_MAC_CMD_CTRL, (mpi & !0xff) | 1);
        write_mmio(TXFD_MAC_BASE + 0xf8, (fifo & !0xff00) | 0x100);
        systick::dsb();
        ungate_rxtd_after_tx(coupled_secondary);
        write_volatile(addr_of_mut!((*tx).armed), 1);
    }

    systick::dsb();
    if ota_tx_channel_is_supported(chan_num, coupled_secondary) {
        Nvic::clear_pending_irq(NVIC_IRQ_TXTD_START);
        Nvic::enable_irq(NVIC_IRQ_TXTD_START);
        Nvic::clear_pending_irq(NVIC_IRQ_TXFD_USER_ACK);
        Nvic::enable_irq(NVIC_IRQ_TXFD_USER_ACK);
        Nvic::enable_irq(NVIC_IRQ_PHYRF_PKT_END);
        Nvic::enable_irq(NVIC_IRQ_TX_PHY_DESC);
        Nvic::clear_pending_irq(NVIC_IRQ_TX_SYM_DMA);
        Nvic::enable_irq(NVIC_IRQ_TX_SYM_DMA);
        Nvic::enable_irq(NVIC_IRQ_TX_LSIG_B);
    }
    Nvic::disable_irq(NVIC_IRQ_TXFD_PHY_ABORT_ACK);
    Nvic::clear_pending_irq(NVIC_IRQ_TXFD_PHY_ABORT_ACK);
    let tx_irqs = [
        NVIC_IRQ_TXFD_ERROR,
        NVIC_IRQ_TXTD_0,
        NVIC_IRQ_TXTD_DONE,
        NVIC_IRQ_TXFD_PKT_START,
        NVIC_IRQ_TXFD_MAC_ABORT,
        NVIC_IRQ_TXFD_PKT_DONE,
        NVIC_IRQ_TXFD_TLV4,
        NVIC_IRQ_TXFD_TLV9,
        NVIC_IRQ_DUALTIMER0,
    ];
    let mut idx: usize = 0;
    while idx < tx_irqs.len() {
        Nvic::clear_pending_irq(tx_irqs[idx]);
        Nvic::enable_irq(tx_irqs[idx]);
        idx += 1;
    }
    if ota_tx_channel_is_supported(chan_num, coupled_secondary) {
        // DMAC4 owns the packet-start event for this PHY.
        Nvic::disable_irq(NVIC_IRQ_TXFD_PKT_START);
    }

    publish_ota_tx_xray();
    trace_event(0x5A00_0000 | ((clamped_pwr & 0xFF) << 8) | (chan_num & 0xFF));
}

/// Disarm Stage C (`ota_tx_1chain`) TX, stop `DUALTIMER0`, disable TXFD TX IRQs, and
/// unconditionally re-assert `PHYRF + 0x1A1B4C` PA mute (mandatory on `PHY_OFF`, `opcode 5`,
/// and `opcode 7`).
#[cfg(feature = "ota_tx_1chain")]
pub fn on_ring0_ota_tx_disarm(coupled_secondary: bool) {
    let tx = OTA_TX_ENGINE.as_ptr();
    let was_coupled =
        unsafe { read_volatile(addr_of_mut!((*tx).coupled)) != 0 } || coupled_secondary;

    let txfd_irqs = [
        NVIC_IRQ_TXFD_ERROR,
        NVIC_IRQ_TXFD_PKT_START,
        NVIC_IRQ_TXFD_MAC_ABORT,
        NVIC_IRQ_TXFD_USER_ACK,
        NVIC_IRQ_TXFD_PHY_ABORT_ACK,
        NVIC_IRQ_TXFD_PKT_DONE,
        NVIC_IRQ_TXFD_TLV4,
        NVIC_IRQ_TXFD_TLV9,
    ];
    let mut idx: usize = 0;
    while idx < txfd_irqs.len() {
        Nvic::disable_irq(txfd_irqs[idx]);
        Nvic::clear_pending_irq(txfd_irqs[idx]);
        idx += 1;
    }

    unsafe {
        disarm_tx_wdog();
        force_pa_mute_hw(was_coupled);
        stop_tx_phy_dma(addr_of_mut!((*tx).dma));
        ungate_rxtd_after_tx(was_coupled);
        write_volatile(addr_of_mut!((*tx).armed), 0);
        write_volatile(addr_of_mut!((*tx).tx_in_flight), 0);
        write_volatile(addr_of_mut!((*tx).tx_abort_sent), 0);
        write_volatile(addr_of_mut!((*tx).pa_muted), 1);
        write_volatile(addr_of_mut!((*tx).tx_storm_streak), 0);
    }

    publish_ota_tx_xray();
    trace_event(0x5B00_4000);
}

/// Execute stock `m3_fw.elf` `MACTX_PHY_OFF` (`0x2B`) cleanup (`0x22A32..0x22BE2`):
/// clears `TXFD_IRQ_STATUS bit[8]`, `PCSS_GLOBAL_CONFIG_L bit[10]` (`CF_ACTIVE = 0`),
/// and `RXTD_GLOBAL_CTRL[7:0] = 0` (plus coupled `PHYA1` when active), then writes `ack_word` to `TXFD + 0x10B8`.
fn handle_mactx_phy_off(ack_word: u32, set_phyrf_rst_bit: bool, coupled_secondary: bool) {
    let st = BASEBAND_STATE.as_ptr();
    #[cfg(feature = "ota_tx_1chain")]
    on_ring0_ota_tx_disarm(coupled_secondary);
    // `0.4rx9j` (`#281`): suspend (NOT revoke) CCK RX so the next `MACTX_PHY_ON` re-arms it;
    // `0.4rx9i` called `disarm_cck_rx()` here, which cleared Q6's `opcode 4` authorization.
    #[cfg(feature = "cck_rx")]
    suspend_cck_rx_on_phy_off();

    unsafe {
        let txfd_stat = read_mmio(TXFD_IRQ_STATUS);
        if (txfd_stat & 0x0100) != 0 {
            write_mmio(TXFD_IRQ_STATUS, 0x0100);
        }

        let pcss_cfg = read_mmio(PCSS_GLOBAL_CONFIG_L);
        write_mmio(PCSS_GLOBAL_CONFIG_L, pcss_cfg & !(1u32 << 10));

        let rxtd_ctrl = read_mmio(RXTD_GLOBAL_CTRL);
        write_mmio(RXTD_GLOBAL_CTRL, rxtd_ctrl & !0xFFu32);

        if coupled_secondary {
            let s_cfg = read_mmio(PCSS_GLOBAL_CONFIG_L + COUPLED_PHY_STRIDE);
            write_mmio(
                PCSS_GLOBAL_CONFIG_L + COUPLED_PHY_STRIDE,
                s_cfg & !(1u32 << 10),
            );
            let s_rxtd = read_mmio(RXTD_GLOBAL_CTRL + COUPLED_PHY_STRIDE);
            write_mmio(RXTD_GLOBAL_CTRL + COUPLED_PHY_STRIDE, s_rxtd & !0xFFu32);
        }

        if set_phyrf_rst_bit {
            let rf_stat = read_mmio(PHYRF_SW_PHY_ON_STAT);
            write_mmio(PHYRF_SW_PHY_ON_STAT, rf_stat | (1u32 << 3));
        }
    }

    send_phy_state_ack(ack_word);

    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).mactx_phy_off_cnt)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).mactx_phy_off_cnt), cnt);
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::PhyOff as u32);
    }
    trace_event(0x2B00_0000 | (ack_word & 0xFFFF));
}

/// Summary returned by [`drain_mactx_tlv_fifo`] so `pcss_ipc` can mirror `PDMEM + 0x06C2/+0x06C3`.
#[derive(Copy, Clone)]
pub struct MacTlvDrainResult {
    pub processed: u32,
    pub last_phy_state: Option<bool>,
}

/// Drain incoming MAC-to-PHY TLVs from `TXFD + 0x12C0` (`0x0011_92C0`) until the hardware
/// empty sentinel (`0xDEAD_C0DE`, `m3_fw.elf 0x21DDA..0x21F08` & `0x3C248..0x3C556`).
///
/// Safe on emulators/unarmed `v0.2` boots: returns immediately with `0` if `tlv_fifo_armed == 0`
/// (unless called directly from NVIC IRQ 152) or if `TXFD + 0x12C0` reads `0x0000_0000`.
pub fn drain_mactx_tlv_fifo(coupled_secondary: bool, from_irq: bool) -> MacTlvDrainResult {
    let st = BASEBAND_STATE.as_ptr();
    let armed = unsafe { read_volatile(addr_of_mut!((*st).tlv_fifo_armed)) };
    #[cfg(feature = "ota_tx_1chain")]
    let dma_owns_fifo = unsafe {
        let tx = OTA_TX_ENGINE.as_ptr();
        read_volatile(addr_of_mut!((*tx).dma.active)) != 0
    };
    #[cfg(not(feature = "ota_tx_1chain"))]
    let dma_owns_fifo = false;
    if !from_irq && (armed == 0 || dma_owns_fifo) {
        return MacTlvDrainResult {
            processed: 0,
            last_phy_state: None,
        };
    }

    let mut processed: u32 = 0;
    let mut last_phy_state: Option<bool> = None;
    let mut tlv_iter: u32 = 0;

    while tlv_iter < 64 {
        let hdr = unsafe { read_mmio(TXFD_MAC_TLV_FIFO) };
        if hdr == TXFD_TLV_EMPTY_SENTINEL || hdr == 0 {
            break;
        }

        let tag = (hdr >> 1) & 0x01FF;
        // Drain any payload dwords so the FIFO stays aligned (`m3_fw.elf 0x21E02..0x21E5A`).
        if tag != 0x047 && tag != 0x0ED && (hdr & 0x03FF_F000) != 0 {
            let raw_dwords = (hdr >> 12) & 0x3FFF;
            let n_dwords = if raw_dwords > 256 { 256 } else { raw_dwords };
            let mut dw: u32 = 0;
            while dw < n_dwords {
                let _ = unsafe { read_mmio(TXFD_MAC_TLV_FIFO) };
                dw += 1;
            }
        }

        unsafe {
            write_volatile(addr_of_mut!((*st).last_mactx_tlv_tag), tag);
        }

        match tag {
            TXFD_TLV_TAG_PHY_ON => {
                handle_mactx_phy_on(coupled_secondary);
                last_phy_state = Some(true);
            }
            TXFD_TLV_TAG_PHY_OFF => {
                handle_mactx_phy_off(PHY_STATE_ACK_PHY_OFF, false, coupled_secondary);
                last_phy_state = Some(false);
            }
            TXFD_TLV_TAG_PHY_RST => {
                handle_mactx_phy_off(PHY_STATE_ACK_PHY_RST, true, coupled_secondary);
                last_phy_state = Some(false);
            }
            TXFD_TLV_TAG_PHY_OFF_REQ => {
                unsafe {
                    let rf_stat = read_mmio(PHYRF_SW_PHY_ON_STAT);
                    write_mmio(PHYRF_SW_PHY_ON_STAT, rf_stat | (1u32 << 2));
                }
                send_phy_state_ack(PHY_STATE_ACK_PHY_OFF_REQ);
                trace_event(0x19B0_043A);
            }
            _ => {}
        }

        processed = processed.wrapping_add(1);
        if dma_owns_fifo {
            break;
        }
        tlv_iter += 1;
    }

    MacTlvDrainResult {
        processed,
        last_phy_state,
    }
}

/// Handle NVIC IRQ 152 (`TXFD_MAC_TLV_FIFO`, `m3_fw.elf 0x3043C -> 0x21DDA -> 0x3C248`).
pub fn handle_txfd_mac_tlv_irq(irq_num: u32, coupled_secondary: bool) -> MacTlvDrainResult {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);
    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).txfd_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).txfd_irqs), cnt);
    }
    let res = drain_mactx_tlv_fifo(coupled_secondary, true);
    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
    res
}

/// Execute `PHYOFF` quiesce sequence (`IRQ 201` / `PerformPhyOff` at `0x2D3F0`).
pub fn apply_phy_off() {
    let st = BASEBAND_STATE.as_ptr();
    let armed = unsafe { read_volatile(addr_of_mut!((*st).tlv_fifo_armed)) };
    #[cfg(feature = "ota_tx_1chain")]
    on_ring0_ota_tx_disarm(crate::pcss_ipc::is_coupled_secondary());
    #[cfg(feature = "cck_rx")]
    suspend_cck_rx_on_phy_off();

    unsafe {
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::PhyOff as u32);
        let pcss_cfg = read_mmio(PCSS_GLOBAL_CONFIG_L);
        write_mmio(PCSS_GLOBAL_CONFIG_L, pcss_cfg & !(1u32 << 10));
        let rxtd_ctrl = read_mmio(RXTD_GLOBAL_CTRL);
        write_mmio(RXTD_GLOBAL_CTRL, rxtd_ctrl & !0xFFu32);
        // Clear pending baseband IRQ status and write 0x100 sync word to PCSS+0x68.
        write_mmio(ROBE_IRQ_MASK, 0xFFFF_FFFF);
        write_mmio(ROBE2_IRQ_CLEAR, 0xFFFF_FFFF);
        write_mmio(DEMFRONT_IRQ_CLEAR, 0xFFFF_FFFF);
        if armed != 0 {
            send_phy_state_ack(PHY_STATE_ACK_PHY_OFF);
        }
        write_mmio(PCSS_PHY_STATE_SYNC, 0x0000_0100);
        write_mmio(PCSS_TRACE_EVENT, 0x1100_0100);
    }

    systick::dsb();
}

/// Execute Qualcomm Ring 0 TXFD command opcode (`0x22696` / `0x22D30`).
///
/// - Opcode `1`: sets `TXFD_MAC + 0x090` (`0x000E_8090`) bit 2 (`0x4`).
/// - Opcode `2`: sets `TXFD_MAC + 0x090` (`0x000E_8090`) bit 3 (`0x8`).
pub fn exec_txfd_ring0_cmd(opcode: u8) -> bool {
    let st = BASEBAND_STATE.as_ptr();

    match opcode {
        1 => {
            unsafe {
                write_volatile(addr_of_mut!((*st).state), PhyBasebandState::TxActive as u32);
                let val = read_mmio(TXFD_MAC_CMD_CTRL);
                write_mmio(TXFD_MAC_CMD_CTRL, val | 0x0000_0004);
            }
            busy_delay_ticks(64);
            unsafe {
                write_volatile(addr_of_mut!((*st).state), PhyBasebandState::Idle as u32);
            }
            true
        }
        2 => {
            unsafe {
                write_volatile(addr_of_mut!((*st).state), PhyBasebandState::TxActive as u32);
                let val = read_mmio(TXFD_MAC_CMD_CTRL);
                write_mmio(TXFD_MAC_CMD_CTRL, val | 0x0000_0008);
            }
            busy_delay_ticks(8);
            unsafe {
                write_volatile(addr_of_mut!((*st).state), PhyBasebandState::Idle as u32);
            }
            true
        }
        _ => false,
    }
}

/// Ring `M3_TO_Q6_IPC` (`0x0008_0020`) with the specified doorbell bit mask.
#[inline]
pub fn kick_q6_doorbell(bit_mask: u32) {
    systick::dsb();
    unsafe {
        write_mmio(PCSS_M3_TO_Q6_IPC, bit_mask);
    }
    systick::dsb();
}

/// Write a tagged event word to `PCSS_TRACE_EVENT` (`0x0008_0034`).
#[inline]
pub fn trace_event(word: u32) {
    unsafe {
        write_mmio(PCSS_TRACE_EVENT, word);
    }
}

/// Log `(seq << 24) | IPSR` to `PCSS_TRACE_IPSR` (`0x0008_0030`).
#[inline]
pub fn trace_ipsr() {
    let st = BASEBAND_STATE.as_ptr();
    let ipsr = systick::read_ipsr() & 0x00FF_FFFF;
    unsafe {
        let seq = read_volatile(addr_of_mut!((*st).trace_seq));
        write_volatile(addr_of_mut!((*st).trace_seq), seq.wrapping_add(1));
        write_mmio(PCSS_TRACE_IPSR, (seq << 24) | ipsr);
    }
}

/// Record active external IRQ number in `PCSS_ACTIVE_IRQ_DBG` (`0x0008_3004`).
#[inline]
pub fn set_active_irq_dbg(irq_num: u32) {
    unsafe {
        write_mmio(PCSS_ACTIVE_IRQ_DBG, irq_num);
    }
}

/// Update high-level baseband state.
#[inline]
pub fn set_state(new_state: PhyBasebandState) {
    let st = BASEBAND_STATE.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*st).state), new_state as u32);
    }
}

/// Called once per main-loop iteration in `main.rs` so normal periodic IRQs never trip
/// the consecutive-without-main-loop storm-breaker.
#[inline]
pub fn note_main_loop_progress() {
    let st = BASEBAND_STATE.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*st).rxtd_storm_streak), 0);
        write_volatile(addr_of_mut!((*st).demf_storm_streak), 0);
        write_volatile(addr_of_mut!((*st).robe_storm_streak), 0);
        #[cfg(feature = "cck_rx")]
        {
            let eng = CCK_RX_ENGINE.as_ptr();
            // Use `BASEPRI = 0x80` under `ota_tx_1chain` instead of `cpsid i` (`PRIMASK = 1`) so
            // priority-0x00 TX IRQs (`IRQ 187` PHY_DESC, `IRQ 189` 4 us TX_SYM_DMA, `IRQ 153`
            // PHYRF_PKT_END, `IRQ 128` MAC_ABORT) are NEVER delayed by main-loop RX housekeeping!
            #[cfg(feature = "ota_tx_1chain")]
            systick::set_basepri(0x80);
            #[cfg(not(feature = "ota_tx_1chain"))]
            systick::disable_irqs();
            let cck_armed = read_volatile(addr_of_mut!((*eng).armed)) != 0;
            for (counter, limit, irq, mask) in [
                (
                    addr_of_mut!((*eng).storm_streak),
                    CCK_IRQ32_STORM_STREAK_LIMIT,
                    NVIC_IRQ_RXTD_CCK,
                    0x0100,
                ),
                (
                    addr_of_mut!((*eng).irq35_storm_streak),
                    CCK_SYNC_IRQ_STORM_LIMIT,
                    NVIC_IRQ_RXTD_PKT_START,
                    0x0800,
                ),
                (
                    addr_of_mut!((*eng).irq25_storm_streak),
                    CCK_SYNC_IRQ_STORM_LIMIT,
                    NVIC_IRQ_RXTD_ABORT,
                    0x0002,
                ),
            ] {
                let tripped = read_volatile(counter) >= limit;
                write_volatile(counter, 0);
                if cck_armed && tripped {
                    write_mmio(RXTD_IRQ_STATUS, mask);
                    systick::dsb();
                    Nvic::clear_pending_irq(irq);
                    Nvic::enable_irq(irq);
                }
            }
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            let mailbox = crate::ipc::M3_MAILBOX.as_ptr();
            let now = read_volatile(addr_of_mut!((*mailbox).systick_ticks));
            // Any IRQ can wake WFI. Only SysTick advances timeouts and storm cooldowns.
            let armed = read_volatile(addr_of_mut!((*ofdm).armed)) != 0;
            let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
            if armed && read_volatile(addr_of_mut!((*ofdm).storm_tripped)) != 0 {
                let tripped_at = read_volatile(addr_of_mut!((*ofdm).storm_trip_tick));
                if now.wrapping_sub(tripped_at) >= OFDM_STORM_COOLDOWN_TICKS {
                    rearm_ofdm_after_storm(ofdm, is_5g);
                }
            } else {
                write_volatile(addr_of_mut!((*ofdm).ofdm_storm_streak), 0);
            }
            let active = read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0;
            let tx_idle = {
                #[cfg(feature = "ota_tx_1chain")]
                {
                    let tx = OTA_TX_ENGINE.as_ptr();
                    read_volatile(addr_of_mut!((*tx).tx_in_flight)) == 0
                        && read_volatile(addr_of_mut!((*tx).rxtd_gated_for_tx)) == 0
                }
                #[cfg(not(feature = "ota_tx_1chain"))]
                {
                    true
                }
            };
            if armed && is_5g && !active && tx_idle {
                // Clear a latched RXTD event if the detector never opened a PPDU.
                let ev_idle = read_mmio(RXTD_IRQ_EV_STAT);
                if (ev_idle & 0x01EF) != 0 {
                    write_mmio(RXTD_OFDM_CTRL_420, 0);
                    write_mmio(RXTD_OFDM_WIN_424, 0);
                    write_mmio(RXTD_IRQ_EV_STAT, ev_idle);
                    write_mmio(RXTD_IRQ_STATUS, 0x0000_001Au32);
                    systick::dsb();
                }
            }
            let cck_streaming = !is_5g
                && read_volatile(addr_of_mut!((*eng).armed)) != 0
                && read_volatile(addr_of_mut!((*eng).cck_sync_armed)) == 8;
            if cck_streaming {
                // A missed error IRQ must not leave ROBe expecting data forever.
                // Schedule retirement on the normal RX abort path, so the TX
                // descriptor IRQ and its watchdog can still preempt it.
                let last = read_volatile(addr_of_mut!((*eng).last_word_tick));
                if now.wrapping_sub(last) >= CCK_RX_IDLE_TICKS {
                    Nvic::enable_irq(NVIC_IRQ_RXTD_ABORT);
                    Nvic::set_pending_irq(NVIC_IRQ_RXTD_ABORT);
                }
            } else if armed && active && tx_idle {
                let start = read_volatile(addr_of_mut!((*ofdm).ppdu_start_tick));
                let timeout = if is_5g && read_volatile(addr_of_mut!((*ofdm).training_ready)) != 0 {
                    1
                } else {
                    3
                };
                if now.wrapping_sub(start) >= timeout {
                    finish_ofdm_ppdu(true, 0x80);
                }
            }
            #[cfg(feature = "ota_tx_1chain")]
            if armed && is_5g && tx_idle {
                if read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0 {
                    write_volatile(addr_of_mut!((*ofdm).rx_needs_recovery), 0);
                    if read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0 {
                        finish_ofdm_ppdu(true, 0x40);
                    } else {
                        recover_2g_rxtd_idle_no_rst();
                    }
                }
                let health = ((now & 0xFF) << 24)
                    | ((read_mmio(RXTD_LIVE_CCA_STAT) >> 24) << 16)
                    | (((read_mmio(RXTD_IRQ_MASK) >> 4) & 0xFF) << 8)
                    | (read_mmio(RXTD_IRQ_STATUS) & 0x0F)
                    | ((read_mmio(RXTD_RX_DISABLE_CTRL) & 0x01) << 4)
                    | ((u32::from(active) & 1) << 5)
                    | (u32::from((read_mmio(PCSS_DMAC3_BASE + 0x0048) & 0xFF) != 0) << 6)
                    | (u32::from(read_volatile(addr_of_mut!((*ofdm).storm_tripped)) != 0) << 7);
                crate::pcss_ipc::update_rx_health_xray_pdmem(health);
            }
            #[cfg(feature = "ota_tx_1chain")]
            if cck_armed && armed && !is_5g && tx_idle {
                if read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) != 0 {
                    write_volatile(addr_of_mut!((*ofdm).rx_needs_recovery), 0);
                    if read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0 {
                        finish_ofdm_ppdu(true, 0x40);
                    } else if !cck_streaming {
                        recover_2g_rxtd_idle_no_rst();
                    }
                }
                // Safety net: while TX is idle, verify `RXTD`/`DEMFRONT`/`ROBE2` are never left
                // gated/masked. Use a ~0.1 us `disable_irqs` re-check so priority-0x00 `IRQ 187`
                // cannot preempt between checking `tx_idle` and ungating RX mid-TX!
                let tx = OTA_TX_ENGINE.as_ptr();
                systick::disable_irqs();
                let still_tx_idle = read_volatile(addr_of_mut!((*tx).tx_in_flight)) == 0
                    && read_volatile(addr_of_mut!((*tx).rxtd_gated_for_tx)) == 0;
                if still_tx_idle {
                    if read_mmio(RXTD_RX_DISABLE_CTRL) != 0x00FF_0000 {
                        write_mmio(RXTD_RX_DISABLE_CTRL, 0x00FF_0000);
                    }
                    let gctrl = read_mmio(RXTD_GLOBAL_CTRL);
                    if (gctrl & 0xFF) == 0 {
                        write_mmio(RXTD_GLOBAL_CTRL, (gctrl & !0xFFu32) | 1);
                    }
                    if read_volatile(addr_of_mut!((*tx).has_canonical_rxtd_mask)) != 0 {
                        let canon = read_volatile(addr_of_mut!((*tx).canonical_rxtd_irq_mask));
                        if (read_mmio(RXTD_IRQ_MASK) & 0x091A) != (canon & 0x091A) {
                            write_mmio(RXTD_IRQ_MASK, canon);
                        }
                    }
                    if read_mmio(DEMFRONT_IRQ_CLEAR) == 0xFFFF_FFFF {
                        write_mmio(DEMFRONT_IRQ_CLEAR, !0x0000_013Du32);
                    }
                    if read_mmio(ROBE2_IRQ_CLEAR) == 0xFFFF_FFFF {
                        write_mmio(ROBE2_IRQ_CLEAR, !0x0000_0078u32);
                    }
                }
                systick::enable_irqs();
                if still_tx_idle {
                    let health = ((now & 0xFF) << 24)
                        | ((read_mmio(RXTD_LIVE_CCA_STAT) >> 24) << 16)
                        | (((read_mmio(RXTD_IRQ_MASK) >> 4) & 0xFF) << 8)
                        | (read_mmio(RXTD_IRQ_STATUS) & 0x0F)
                        | ((read_mmio(RXTD_RX_DISABLE_CTRL) & 0x01) << 4)
                        | ((u32::from(active) & 1) << 5)
                        | (u32::from((read_mmio(PCSS_DMAC3_BASE + 0x0048) & 0xFF) != 0) << 6)
                        | (u32::from(read_volatile(addr_of_mut!((*ofdm).storm_tripped)) != 0) << 7);
                    crate::pcss_ipc::update_rx_health_xray_pdmem(health);
                    check_detector_progress(now, active || cck_streaming);
                }
            }
            #[cfg(feature = "ota_tx_1chain")]
            systick::set_basepri(0);
            #[cfg(not(feature = "ota_tx_1chain"))]
            systick::enable_irqs();
        }
        #[cfg(feature = "ota_tx_1chain")]
        {
            let tx = OTA_TX_ENGINE.as_ptr();
            write_volatile(addr_of_mut!((*tx).tx_storm_streak), 0);
        }
    }
}

#[cfg(all(feature = "cck_rx", feature = "ota_tx_1chain"))]
#[derive(Clone, Copy)]
struct DetectorSample {
    tick: u32,
    received: u32,
    starts: u32,
    cca_hi: u32,
}

/// Lightweight safe non-`RXTD_SW_RST_CTRL` idle recovery for 2.4 GHz under `BASEPRI = 0x80`.
/// Clears only stale `RXTD_OFDM_CTRL_420/424`, `RXTD_AGC_STATE_CLR2`, and W1C IRQ latches —
/// ZERO `RXTD_SW_RST_CTRL`, ZERO `PCSS_PHY_STATE_SYNC`, ZERO `PHYRF_RX_CTRL_C4` RMW, and ZERO
/// `RXTD_IRQ_MASK`/`DEMFRONT_IRQ_CLEAR`/`ROBE2_IRQ_CLEAR` writes outside the atomic
/// `disable_irqs()` block (preventing the `0.5tx183`/`191` TX-preemption race).
#[cfg(all(feature = "cck_rx", feature = "ota_tx_1chain"))]
#[inline(never)]
unsafe fn recover_2g_rxtd_idle_no_rst() {
    if is_rxtd_gated_for_tx() {
        return;
    }
    write_mmio(RXTD_OFDM_CTRL_420, 0);
    write_mmio(RXTD_OFDM_WIN_424, 0);
    write_mmio(RXTD_AGC_STATE_CLR2, 0);
    write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
    write_mmio(RXTD_IRQ_STATUS, 0xFFFF_FFFF);
    write_mmio(DEMFRONT_IRQ_STATUS, 0x0000_0185u32);
    write_mmio(ROBE2_IRQ_STATUS, 0x0000_0078u32);
    systick::dsb();
}

/// Recover 2.4 GHz `0x0E` frozen-CCA / latched-`DEMFRONT` / stale-`RXTD_OFDM_CTRL_420` RX stalls
/// strictly without `RXTD_SW_RST_CTRL`, `PCSS_PHY_STATE_SYNC = 0x42`, or `disable_irqs()`.
#[cfg(all(feature = "cck_rx", feature = "ota_tx_1chain"))]
unsafe fn check_detector_progress(now: u32, active: bool) {
    const SAMPLE_TICKS: u32 = 10;
    let ofdm = OFDM_RX_ENGINE.as_ptr();
    let tx = OTA_TX_ENGINE.as_ptr();
    let sample = addr_of_mut!((*ofdm).detector_sample);
    let previous = read_volatile(sample);
    if previous.is_some_and(|last| now.wrapping_sub(last.tick) < SAMPLE_TICKS) {
        return;
    }

    let cck_words = read_volatile(addr_of_mut!((*CCK_RX_ENGINE.as_ptr()).irq32_cnt));
    let symbols = read_volatile(addr_of_mut!((*ofdm).demf_stage_irqs));
    let received = cck_words.wrapping_add(symbols);
    let starts = read_volatile(addr_of_mut!((*tx).tx_start_cnt));
    let cca_hi = read_mmio(RXTD_LIVE_CCA_STAT) >> 24;
    write_volatile(
        sample,
        Some(DetectorSample {
            tick: now,
            received,
            starts,
            cca_hi,
        }),
    );
    let Some(last) = previous else {
        return;
    };
    if active || received != last.received || starts == last.starts {
        if received != last.received {
            write_volatile(addr_of_mut!((*ofdm).rx_stall_windows), 0);
        }
        return;
    }
    let stall_win = read_volatile(addr_of_mut!((*ofdm).rx_stall_windows)).saturating_add(1);
    write_volatile(addr_of_mut!((*ofdm).rx_stall_windows), stall_win);
    let demf_latched = read_mmio(DEMFRONT_IRQ_STATUS) & 0x180 == 0x180;
    let ctrl_stuck = read_mmio(RXTD_OFDM_CTRL_420) != 0;
    let ev_stuck = (read_mmio(RXTD_IRQ_EV_STAT) & 0x01EF) != 0;
    let cca_frozen = cca_hi == last.cca_hi;
    if read_volatile(addr_of_mut!((*tx).tx_in_flight)) == 0
        && read_volatile(addr_of_mut!((*tx).rxtd_gated_for_tx)) == 0
        && ((stall_win >= 3 && (demf_latched || ctrl_stuck || ev_stuck || cca_frozen))
            || stall_win >= 10)
    {
        write_volatile(addr_of_mut!((*ofdm).rx_stall_windows), 0);
        recover_2g_rxtd_idle_no_rst();
    }
}

/// Packet start runs before IRQ 27 on a normal preamble (0x4958e, 0x32958).
#[cfg(feature = "cck_rx")]
unsafe fn prepare_ofdm_training(ofdm: *mut OfdmRxEngine, coupled: bool) {
    // Training can complete before RXTD reports the precise detection timestamp.
    // Publish one new PPDU before unmasking any of its symbol interrupts.
    let mailbox = crate::ipc::M3_MAILBOX.as_ptr();
    let now = read_volatile(addr_of_mut!((*mailbox).systick_ticks));
    write_volatile(addr_of_mut!((*ofdm).ppdu_start_tick), now);
    write_volatile(addr_of_mut!((*ofdm).ofdm_active), 1);
    write_volatile(addr_of_mut!((*ofdm).sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).rxtd_sym_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_aux_cnt), 0);
    write_volatile(addr_of_mut!((*ofdm).sig_parsed), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_stage), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_short_gi), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_mcs), 0);
    write_volatile(addr_of_mut!((*ofdm).ht_ldpc), 0);
    // Restore 48-tone SIGNAL BPSK settings on BOTH 2.4 GHz and 5 GHz before either DMA engine runs.
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[0]), 0x0000_0030);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[1]), 0x1001_010b);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[2]), 0x0001_0003);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[3]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[4]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe4_cfg_words[5]), 0x0018_0000);
    write_volatile(addr_of_mut!((*ofdm).demf_tones[2][10]), 0x000b_0302);
    write_volatile(addr_of_mut!((*ofdm).demf_tones[2][16]), 0);
    if read_volatile(addr_of_mut!((*ofdm).is_5g)) != 3 {
        write_volatile(addr_of_mut!((*ofdm).demf_tones[2][1]), 0);
        write_volatile(addr_of_mut!((*ofdm).demf_tones[2][6]), 0x0104_0030);
        write_volatile(addr_of_mut!((*ofdm).demf_tones[2][20]), 0x001C_FFE6);
        write_volatile(addr_of_mut!((*ofdm).demf_tones[2][21]), 0x0010_0028);
        write_volatile(addr_of_mut!((*ofdm).demf_tones[2][37]), 0x0000_0030);
        let ctrl3 = addr_of_mut!((*ofdm).demf_ctrl[3]);
        write_volatile(addr_of_mut!((*ctrl3)[(0x188 - 0x178) / 4]), 0x100);
        write_volatile(addr_of_mut!((*ctrl3)[(0x23c - 0x178) / 4]), 6);
        write_volatile(addr_of_mut!((*ctrl3)[(0x240 - 0x178) / 4]), 0x100);
        write_volatile(addr_of_mut!((*ctrl3)[(0x244 - 0x178) / 4]), 0x0030_0000);
        // Restore `demf_ctrl[4]` strictly if a prior PPDU entered HT20 (`deferred_lut_idx != 0`),
        // keeping legacy OFDM 100% untouched.
        if read_volatile(addr_of_mut!((*ofdm).deferred_lut_idx)) != 0 {
            write_volatile(addr_of_mut!((*ofdm).deferred_lut_idx), 0);
            let ctrl4 = addr_of_mut!((*ofdm).demf_ctrl[4]);
            write_volatile(addr_of_mut!((*ctrl4)[(0x238 - 0x178) / 4]), 0x0604_0000);
            write_volatile(addr_of_mut!((*ctrl4)[(0x23c - 0x178) / 4]), 6);
            let w248 = read_volatile(addr_of_mut!((*ctrl4)[(0x248 - 0x178) / 4]));
            write_volatile(addr_of_mut!((*ctrl4)[(0x248 - 0x178) / 4]), w248 & !0xff00);
        }
    }
    write_volatile(addr_of_mut!((*ofdm).sym_at_sig), 0);
    write_volatile(addr_of_mut!((*ofdm).pkt_end_sent), 0);
    write_volatile(addr_of_mut!((*ofdm).lsig_capture[0]), 0);
    write_volatile(addr_of_mut!((*ofdm).lsig_capture[1]), 0);
    write_volatile(addr_of_mut!((*ofdm).robe_ready), 0);
    write_volatile(addr_of_mut!((*ofdm).payload_queued), 0);
    write_volatile(addr_of_mut!((*ofdm).waiting_for_lsig), 0);
    write_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig), 0);
    write_volatile(addr_of_mut!((*ofdm).cur_ppdu_is_post_tx), 0);
    write_mmio(ROBE4_SIG_CTRL_4020, 0);
    let mut gch: u32 = 0;
    while gch < 4 {
        let gval = read_mmio(RXTD_CH0_GAIN_META_C058 + (gch << 12));
        write_mmio(DEMFRONT_CH0_GAIN_META_268 + (gch << 3), gval);
        gch += 1;
    }

    // RXTD detection can follow an idle DMA request. Capture the previous
    // status before acknowledging stale errors on either PHY.

    let raw_demf = read_mmio(DEMFRONT_IRQ_STATUS);
    let raw_robe2 = read_mmio(ROBE2_IRQ_STATUS);
    crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(raw_demf, raw_robe2);
    write_mmio(DEMFRONT_IRQ_CLEAR, 0xFFFF_FFF7u32);
    if coupled {
        write_mmio(DEMFRONT_IRQ_CLEAR + COUPLED_PHY_STRIDE, 0xFFFF_FFF7u32);
    }
    // demf_sw::init (0x29dc4 -> 0x42fac) rewinds the preamble
    // descriptors after masking DEMFRONT and before the first bank.
    write_mmio(PCSS_DMAC2_BASE + 0x0058, 0);
    dmac_load_channel(PCSS_DMAC2_BASE, 0, addr_of_mut!((*ofdm).d2_ctrl[0][0]));
    dmac_load_channel(PCSS_DMAC2_BASE, 1, addr_of_mut!((*ofdm).d2_desc_ch1[0]));
    dmac_load_channel(PCSS_DMAC2_BASE, 2, addr_of_mut!((*ofdm).d2_banks[0][0]));
    if raw_demf & 1 != 0 {
        write_mmio(DEMFRONT_IRQ_STATUS, 1);
    }
    if coupled && read_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE) & 1 != 0 {
        write_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE, 1);
    }
    write_mmio(DEMFRONT_PKT_CFG_250, 0x22FF_0258);
    write_mmio(DEMFRONT_PKT_CFG_250 + 0x04, 0x0100_0000);
    write_mmio(DEMFRONT_PKT_CFG_250 + 0x08, 0);
    write_mmio(DEMFRONT_PKT_CFG_250 + 0x0C, 0);
    write_mmio(DEMFRONT_PKT_CFG_250 + 0x10, 0);
    write_mmio(DEMFRONT_PKT_CFG_250 + 0x14, 0);
    write_mmio(DEMFRONT_PKT_CFG_288, 0);
    let d388 = read_mmio(DEMFRONT_PKT_START_388);
    write_mmio(DEMFRONT_PKT_START_388, (d388 & !0xFFu32) | 0x01u32);
    if coupled {
        write_mmio(DEMFRONT_PKT_CFG_250 + COUPLED_PHY_STRIDE, 0x22FF_0258);
        write_mmio(
            DEMFRONT_PKT_CFG_250 + COUPLED_PHY_STRIDE + 0x04,
            0x0100_0000,
        );
        write_mmio(DEMFRONT_PKT_CFG_250 + COUPLED_PHY_STRIDE + 0x08, 0);
        write_mmio(DEMFRONT_PKT_CFG_250 + COUPLED_PHY_STRIDE + 0x0C, 0);
        write_mmio(DEMFRONT_PKT_CFG_250 + COUPLED_PHY_STRIDE + 0x10, 0);
        write_mmio(DEMFRONT_PKT_CFG_250 + COUPLED_PHY_STRIDE + 0x14, 0);
        write_mmio(DEMFRONT_PKT_CFG_288 + COUPLED_PHY_STRIDE, 0);
        let s388 = read_mmio(DEMFRONT_PKT_START_388 + COUPLED_PHY_STRIDE);
        write_mmio(
            DEMFRONT_PKT_START_388 + COUPLED_PHY_STRIDE,
            (s388 & !0xFFu32) | 0x01u32,
        );
    }
    write_demf_sym_cfg_mmio(ofdm, coupled, 0);
    write_mmio(DEMFRONT_CFG_38, 0x0200_0023);
    write_mmio(DEMFRONT_CFG_3C, 0x0000_0060);
    if coupled {
        write_mmio(DEMFRONT_CFG_38 + COUPLED_PHY_STRIDE, 0x0200_0023);
        write_mmio(DEMFRONT_CFG_3C + COUPLED_PHY_STRIDE, 0x0000_0060);
    }
    write_demf_sym_cfg_mmio(ofdm, coupled, 1);
    let d4b8 = read_mmio(DEMFRONT_PKT_4B8);
    write_mmio(DEMFRONT_PKT_4B8, (d4b8 & !0xFFu32) | 0x01u32);
    if coupled {
        let s4b8 = read_mmio(DEMFRONT_PKT_4B8 + COUPLED_PHY_STRIDE);
        write_mmio(
            DEMFRONT_PKT_4B8 + COUPLED_PHY_STRIDE,
            (s4b8 & !0xFFu32) | 0x01u32,
        );
    }
    // `0.4rx29` (`#500`/`#501` A/B proof): MUST write `ROBE4 + 0x4050 = 1, +0x4054 = 0`
    // before `0x0012_8038 = 0` — removing them in `0.4rx27`/`0.4rx28` caused
    // `DEMF_ERR_28 = 0x17` on packet #1 on BOTH `mac0` and `mac1`!
    write_mmio(ROBE4_CFG_4050, 1);
    write_mmio(ROBE4_CFG_4054, 0);
    systick::dsb();
    write_mmio(RXTD_FFT_COMMIT_38, 0);
    write_mmio(DEMFRONT_IRQ_CLEAR, !0x13du32);
    if coupled {
        write_mmio(DEMFRONT_IRQ_CLEAR + COUPLED_PHY_STRIDE, !0x13du32);
    }
    write_mmio(PHYRF_IRQ_STATUS, 0x20);
    systick::dsb();
}

/// Handle `RXTD` / `DFS` external IRQs (`24..=39`, `161..=168`, `228..=230`).
///
/// - **IRQ 32** (`0x0012_8018 bit[8] = 0x0100`, enabled strictly on 2.4 GHz `MACTX_PHY_ON`):
///   executes the 100% clean-room Rust 802.11b CCK RX state machine (`PCSS_DMAC1` ch 4/5/6/7 ->
///   `ROBE + 0x00F8`/`+0x0118` -> `AMPI -> WMAC RXPCU`) with a bounded `>= 1024` storm-breaker.
/// - **IRQ 24 / other RXTD lines**: strictly preserves `#218` non-disruptive W1C acknowledgment,
///   avoiding clearing `bit[8]` (`0x0100`) while CCK `IRQ 32` is armed so `IRQ 24` never swallows
///   CCK words, latching full `0x0012_8018` into `PDMEM + 0x09D4`.
pub fn handle_rxtd_dfs_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_RXTD_CCK {
        let _tripped = unsafe { handle_cck_irq32() };
        let (rxtd_cnt, demf_cnt, robe_cnt) = unsafe {
            write_volatile(addr_of_mut!((*st).last_rxtd_status), 0x0000_0100);
            let cnt = read_volatile(addr_of_mut!((*st).rxtd_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).rxtd_irqs), cnt);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
            (
                cnt,
                read_volatile(addr_of_mut!((*st).demfront_irqs)),
                read_volatile(addr_of_mut!((*st).robe_irqs)),
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_RXTD_PKT_START {
        // NVIC IRQ 35 (`RXTD_IRQ_STATUS bit[11]=0x0800` & `bit[4]=0x0010` OFDM preamble detect,
        // `m3_fw.elf 0x49294..0x4946a`): arm `cck_sync_armed = 1` on 2.4 GHz (without clobbering
        // an open CCK PPDU mid-stream) and arm OFDM per-PPDU state on both bands.
        let (rxtd_cnt, demf_cnt, robe_cnt, trip_storm) = unsafe {
            write_mmio(RXTD_IRQ_STATUS, 0x0000_0810);
            let eng = CCK_RX_ENGINE.as_ptr();
            if read_volatile(addr_of_mut!((*eng).armed)) != 0 && !is_rxtd_gated_for_tx() {
                let sync_state = read_volatile(addr_of_mut!((*eng).cck_sync_armed));
                let cur_word = read_volatile(addr_of_mut!((*eng).word_idx));
                if sync_state != 8 || cur_word == 0 {
                    write_volatile(addr_of_mut!((*eng).cck_sync_armed), 1);
                    write_volatile(addr_of_mut!((*eng).word_idx), 0);
                    write_volatile(addr_of_mut!((*eng).num_dwords), 0);
                }
            }
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            if read_volatile(addr_of_mut!((*ofdm).armed)) != 0 && !is_rxtd_gated_for_tx() {
                let nesting = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), nesting);
                let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
                let coupled = is_coupled_demf(ofdm);
                let streaming = read_volatile(addr_of_mut!((*eng).cck_sync_armed)) == 8;
                if !streaming {
                    close_pending_ofdm(ofdm);
                    // 0x4958e supplies 0x88 to 0x3df34 before dispatching task 17.
                    let rx_mask = read_mmio(RXTD_IRQ_MASK);
                    write_mmio(RXTD_IRQ_MASK, 0xffff_8f1f);
                    write_mmio(DEMFRONT_IRQ_CLEAR, u32::MAX);
                    if coupled {
                        write_mmio(DEMFRONT_IRQ_CLEAR + COUPLED_PHY_STRIDE, u32::MAX);
                    }
                    write_mmio(PCSS_DMAC2_BASE + 0x58, 0);
                    Nvic::clear_pending_irq(NVIC_IRQ_DEMF_FFT_SYM);
                    write_mmio(PCSS_PHY_STATE_SYNC, 0x88);
                    if coupled {
                        write_mmio(PCSS_PHY_STATE_SYNC + COUPLED_PHY_STRIDE, 0x88);
                    }
                    busy_delay_ticks(10);
                    // If a priority-0x00 TX ISR preempted us during `busy_delay_ticks(10)` and
                    // gated RXTD for TX, bail out immediately so we NEVER unmask `RXTD_IRQ_MASK`
                    // or touch `DEMFRONT`/`ROBE` mid-TX or after a deferred recovery flag!
                    if !is_rxtd_gated_for_tx()
                        && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
                    {
                        write_mmio(RXTD_FFT_COMMIT_38, 0);
                        write_mmio(RXTD_IRQ_MASK, rx_mask & !0x10);
                        write_mmio(DEMFRONT_IRQ_STATUS, 0x45);
                        if coupled {
                            write_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE, 0x45);
                        }
                        prepare_ofdm_training(ofdm, coupled);
                        write_volatile(addr_of_mut!((*ofdm).training_ready), 1);
                    }
                }
                let raw_demf = read_mmio(DEMFRONT_IRQ_STATUS);
                let raw_robe2 = read_mmio(ROBE2_IRQ_STATUS);
                crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(raw_demf, raw_robe2);
                let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | 0x01;
                write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                if is_5g {
                    let oc = read_volatile(addr_of_mut!((*ofdm).ofdm_irq_cnt)).wrapping_add(1);
                    write_volatile(addr_of_mut!((*ofdm).ofdm_irq_cnt), oc);
                }
                let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
            }
            let streak = read_volatile(addr_of_mut!((*eng).irq35_storm_streak)).saturating_add(1);
            write_volatile(addr_of_mut!((*eng).irq35_storm_streak), streak);
            write_volatile(addr_of_mut!((*st).last_rxtd_status), 0x0000_0810);
            let cnt = read_volatile(addr_of_mut!((*st).rxtd_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).rxtd_irqs), cnt);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
            (
                cnt,
                read_volatile(addr_of_mut!((*st).demfront_irqs)),
                read_volatile(addr_of_mut!((*st).robe_irqs)),
                streak >= CCK_SYNC_IRQ_STORM_LIMIT,
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        if trip_storm {
            Nvic::disable_irq(NVIC_IRQ_RXTD_PKT_START);
            Nvic::clear_pending_irq(NVIC_IRQ_RXTD_PKT_START);
        }
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_RXTD_ABORT {
        // NVIC IRQ 25 (`RXTD_IRQ_STATUS bit[1] = 0x0002`, `m3_fw.elf 0x1F588..0x1F838`):
        // RXTD abort / packet end -> W1C-clear `0x0012_84A0`; if a CCK PPDU is open in-flight
        // (`cck_sync_armed == 8 && word_idx > 0`), pad remaining ROBE words + emit `ch 7` abort
        // without touching `PCSS_PHY_STATE_SYNC` (`0x0008_0068`) so RXTD never freezes!
        let (rxtd_cnt, demf_cnt, robe_cnt, trip_storm) = unsafe {
            let ev = read_mmio(RXTD_IRQ_EV_STAT);
            write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
            write_mmio(RXTD_IRQ_STATUS, 0x0000_0002);
            trace_event(0x8900_0000 | (ev & 0xFFFF));
            let abort_detail = if (ev & 0x0000_0008) != 0 {
                read_mmio(RXTD_IRQ_EV_ABORT)
            } else {
                0
            };
            crate::pcss_ipc::update_ofdm_abort_err_xray_pdmem(ev, abort_detail, 0);
            let eng = CCK_RX_ENGINE.as_ptr();
            let gated_for_tx = is_rxtd_gated_for_tx();
            if !gated_for_tx && read_volatile(addr_of_mut!((*eng).armed)) != 0 {
                let sync_state = read_volatile(addr_of_mut!((*eng).cck_sync_armed));
                let cur_word = read_volatile(addr_of_mut!((*eng).word_idx));
                if sync_state == 8 && cur_word > 0 {
                    let mailbox = crate::ipc::M3_MAILBOX.as_ptr();
                    let now = read_volatile(addr_of_mut!((*mailbox).systick_ticks));
                    let last = read_volatile(addr_of_mut!((*eng).last_word_tick));
                    abort_open_cck_ppdu(eng);
                    if now.wrapping_sub(last) >= CCK_RX_IDLE_TICKS {
                        write_mmio(RXTD_IRQ_STATUS, 0x0903);
                        systick::dsb();
                        for irq in [NVIC_IRQ_RXTD_CCK, NVIC_IRQ_RXTD_PKT_START] {
                            Nvic::clear_pending_irq(irq);
                            Nvic::enable_irq(irq);
                        }
                    }
                }
                write_volatile(addr_of_mut!((*eng).cck_sync_armed), 0);
                write_volatile(addr_of_mut!((*eng).word_idx), 0);
                write_volatile(addr_of_mut!((*eng).num_dwords), 0);
            }
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            if !gated_for_tx && read_volatile(addr_of_mut!((*ofdm).armed)) != 0 {
                let nesting = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), nesting);
                let raw_demf = read_mmio(DEMFRONT_IRQ_STATUS);
                let raw_robe2 = read_mmio(ROBE2_IRQ_STATUS);
                crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(raw_demf, raw_robe2);
                let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | 0x80;
                write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                let ofdm_active = read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0;
                // 0x1f624 prioritizes events 4/5. Recovery is required if
                // another fault remains latched after the W1C at 0x1f5b6.
                let residual = read_mmio(RXTD_IRQ_EV_STAT);
                if ((ev & 0x30) == 0 && (ev & 0x1cf) != 0) || residual & 0x1f7 != 0 {
                    if ofdm_active {
                        finish_ofdm_ppdu(true, 0x10);
                    } else if read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0 {
                        // Discard stale FFT windows on an idle detector abort.
                        let coupled = is_coupled_demf(ofdm);
                        write_mmio(RXTD_OFDM_CTRL_420, 0);
                        write_mmio(RXTD_OFDM_WIN_424, 0);
                        write_mmio(ROBE4_SIG_CTRL_4020, 0);
                        write_mmio(ROBE4_CFG_4050, 0);
                        write_mmio(ROBE4_CFG_4054, 0);
                        write_mmio(DEMFRONT_IRQ_CLEAR, 0xFFFF_FFFF);
                        if coupled {
                            write_mmio(DEMFRONT_IRQ_CLEAR + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
                        }
                        write_mmio(RXTD_IRQ_STATUS, 0x0000_001Au32);
                        systick::dsb();
                    } else if read_volatile(addr_of_mut!((*eng).cck_sync_armed)) != 8 {
                        // Discard stale 2.4 GHz FFT/AGC latches on an idle detector abort
                        // without touching `DEMFRONT_IRQ_CLEAR` or `RXTD_SW_RST_CTRL`.
                        write_mmio(RXTD_OFDM_CTRL_420, 0);
                        write_mmio(RXTD_OFDM_WIN_424, 0);
                        write_mmio(RXTD_AGC_STATE_CLR2, 0);
                        write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
                        write_mmio(RXTD_IRQ_STATUS, 0x0000_001Au32);
                        systick::dsb();
                    }
                }
                publish_cck_xray(true);
                let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
            }
            let streak = read_volatile(addr_of_mut!((*eng).irq25_storm_streak)).saturating_add(1);
            write_volatile(addr_of_mut!((*eng).irq25_storm_streak), streak);
            write_volatile(addr_of_mut!((*st).last_rxtd_status), ev);
            let cnt = read_volatile(addr_of_mut!((*st).rxtd_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).rxtd_irqs), cnt);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
            (
                cnt,
                read_volatile(addr_of_mut!((*st).demfront_irqs)),
                read_volatile(addr_of_mut!((*st).robe_irqs)),
                streak >= CCK_SYNC_IRQ_STORM_LIMIT,
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        if trip_storm {
            Nvic::disable_irq(NVIC_IRQ_RXTD_ABORT);
            Nvic::clear_pending_irq(NVIC_IRQ_RXTD_ABORT);
        }
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_RXTD_OFDM_DET {
        crate::pcss_ipc::count_ofdm_irq(crate::pcss_ipc::OfdmIrq::Detection);
        // DMAC1 channel 1 schedules the FFT window from the hardware timestamp
        // and coarse CFO (0x48f08, 0x4abc0). IRQ 35 may already have loaded the preamble.
        let (rxtd_cnt, demf_cnt, robe_cnt) = unsafe {
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            let eng = CCK_RX_ENGINE.as_ptr();
            let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
            let cck_streaming = !is_5g && read_volatile(addr_of_mut!((*eng).cck_sync_armed)) == 8;
            if read_volatile(addr_of_mut!((*ofdm).armed)) != 0
                && !cck_streaming
                && !is_rxtd_gated_for_tx()
            {
                let nesting = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), nesting);
                close_pending_ofdm(ofdm);
                let trained = read_volatile(addr_of_mut!((*ofdm).training_ready));
                let ts_raw = read_mmio(RXTD_OFDM_DET_TS_458);
                let cfo_raw = read_mmio(RXTD_OFDM_DET_CFO_450);
                write_volatile(addr_of_mut!((*ofdm).last_cfo_raw), cfo_raw);
                let cfo_s16: i32 = (cfo_raw as i32) >> 16;
                let is_5g_160 = read_volatile(addr_of_mut!((*ofdm).is_5g)) == 3;
                if is_5g && !is_5g_160 && cfo_s16.abs() > 1500 {
                    // Reject impossible-CFO phantom triggers (`+2986..+3485` vs real `en1` `-135`,
                    // max IEEE ±20 ppm `~700`) without launching `DMAC1`/`DEMFRONT`/`ROBE` (`#754`).
                    write_mmio(RXTD_IRQ_STATUS, 8);
                    systick::dsb();
                    if trained != 0 {
                        finish_ofdm_ppdu(true, 0);
                    } else {
                        write_volatile(addr_of_mut!((*ofdm).ofdm_active), 0);
                        write_volatile(addr_of_mut!((*ofdm).training_ready), 0);
                        write_mmio(RXTD_OFDM_CTRL_420, 0);
                        write_mmio(RXTD_OFDM_WIN_424, 0);
                    }
                    let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
                    write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
                } else {
                    let bw_hi16: u32 = if is_5g_160 { 0x0402 } else { 0x0200 };
                    let chan_num = read_volatile(addr_of_mut!((*eng).chan_num));
                    let freq_mhz = chan_num_to_freq_mhz(chan_num).max(1) as i32;
                    let sfo: i32 = (cfo_s16.wrapping_mul(-0x0001_E000) / freq_mhz)
                        .clamp(-0x0002_0000, 0x0001_FFFF);

                    let sched = read_volatile(addr_of_mut!((*ofdm).saved_rxtd_3d8));
                    let t418 = read_mmio(RXTD_CCK_TIMING_418);
                    let fft_start = ts_raw.wrapping_add(0x2280) & 0xFFFF;
                    let fft_win = ts_raw.wrapping_add(0x2490) & 0xFFFF;
                    write_volatile(addr_of_mut!((*ofdm).fft_start_ts), fft_start);
                    write_volatile(addr_of_mut!((*ofdm).fft_win_ts), fft_win);
                    let timing = addr_of_mut!((*ofdm).rxtd_schedule);
                    write_volatile(
                        addr_of_mut!((*timing)[0]),
                        (bw_hi16 << 16) | (ts_raw.wrapping_add(0x1c80) & 0xffff),
                    );
                    write_volatile(addr_of_mut!((*timing)[2]), sched);
                    if !is_5g {
                        write_volatile(addr_of_mut!((*timing)[13]), 0);
                    } else if !is_5g_160 {
                        let s404 = read_volatile(addr_of_mut!((*ofdm).saved_rxtd_404));
                        write_volatile(addr_of_mut!((*timing)[13]), s404 & !0xFF00);
                    }
                    write_volatile(addr_of_mut!((*timing)[15]), sfo as u32);
                    write_volatile(addr_of_mut!((*timing)[18]), (t418 & 0xffff_0000) | 0x28);
                    write_volatile(addr_of_mut!((*timing)[20]), 0x0001_0000 | fft_start);
                    write_volatile(addr_of_mut!((*timing)[21]), fft_win);
                    if !is_rxtd_gated_for_tx()
                        && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
                    {
                        dmac1_load_channel(1, addr_of_mut!((*ofdm).d1_schedule[0]));
                        dmac1_trigger_channel(1);
                    }

                    let coupled = is_coupled_demf(ofdm);
                    if trained == 0 {
                        prepare_ofdm_training(ofdm, coupled);
                    }
                    write_volatile(addr_of_mut!((*ofdm).training_ready), 0);
                    write_mmio(RXTD_IRQ_STATUS, 8);
                    systick::dsb();

                    let irq27 = read_volatile(addr_of_mut!((*ofdm).ofdm_irq27_cnt)).wrapping_add(1);
                    write_volatile(addr_of_mut!((*ofdm).ofdm_irq27_cnt), irq27);
                    publish_ofdm_rx_xray(ofdm);

                    let ms = read_volatile(addr_of_mut!((*ofdm).max_sym_seen)) | 0x80;
                    write_volatile(addr_of_mut!((*ofdm).max_sym_seen), ms);
                    let _tripped = bump_ofdm_irq_and_check_storm(ofdm);
                    let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
                    write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
                }
            } else {
                write_mmio(RXTD_IRQ_STATUS, 0x0000_0008);
            }
            let cnt = read_volatile(addr_of_mut!((*st).rxtd_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).rxtd_irqs), cnt);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
            (
                cnt,
                read_volatile(addr_of_mut!((*st).demfront_irqs)),
                read_volatile(addr_of_mut!((*st).robe_irqs)),
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_RXTD_OFDM_SYM {
        // DMAC1 advances the FFT window once per symbol.
        let (rxtd_cnt, demf_cnt, robe_cnt) = unsafe {
            let raw_demf = read_mmio(DEMFRONT_IRQ_STATUS);
            let raw_robe2 = read_mmio(ROBE2_IRQ_STATUS);
            crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(raw_demf, raw_robe2);
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            if read_volatile(addr_of_mut!((*ofdm).armed)) != 0
                && read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0
                && read_volatile(addr_of_mut!((*ofdm).training_ready)) == 0
                && read_volatile(addr_of_mut!((*CCK_RX_ENGINE.as_ptr()).cck_sync_armed)) != 8
                && !is_rxtd_gated_for_tx()
            {
                let nesting = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), nesting);
                let rsc = read_volatile(addr_of_mut!((*ofdm).rxtd_sym_cnt)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).rxtd_sym_cnt), rsc);
                let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | 0x20;
                write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                let timing = addr_of_mut!((*ofdm).rxtd_schedule[0]);
                let current = read_volatile(timing);
                let mode_5g = read_volatile(addr_of_mut!((*ofdm).is_5g));
                let is_5g = mode_5g != 0;
                let is_5g_160 = mode_5g == 3;
                let cur_sym = read_volatile(addr_of_mut!((*ofdm).sym_cnt));
                let step = if is_5g_160 && cur_sym < 2 {
                    0x600
                } else if !is_5g
                    && read_volatile(addr_of_mut!((*ofdm).ht_stage)) == 3
                    && cur_sym >= 6
                    && read_volatile(addr_of_mut!((*ofdm).ht_short_gi)) != 0
                {
                    0x6c0 // 3.6 us Short GI HT20 symbol @ 480 MHz
                } else {
                    0x780 // 4.0 us Long GI OFDM/HT20 symbol @ 480 MHz
                };
                if !is_5g_160 {
                    // The initial window spans the first data symbol (M3 0x486ea).
                    let start = read_volatile(addr_of_mut!((*ofdm).fft_start_ts));
                    if (current & 0xffff) != (start.wrapping_sub(0x600) & 0xffff) {
                        let v404 = if is_5g {
                            (read_volatile(addr_of_mut!((*ofdm).saved_rxtd_404)) & !0xFF00) | 0x100
                        } else {
                            0x100
                        };
                        write_volatile(addr_of_mut!((*ofdm).rxtd_schedule[13]), v404);
                        write_volatile(addr_of_mut!((*ofdm).rxtd_schedule[20]), start);
                    }
                }
                write_volatile(
                    timing,
                    (current & 0xffff_0000) | (current.wrapping_add(step) & 0xffff),
                );
                if !is_rxtd_gated_for_tx()
                    && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
                {
                    dmac1_trigger_channel(1);
                }
                let _tripped = bump_ofdm_irq_and_check_storm(ofdm);
                let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
            }
            let cnt = read_volatile(addr_of_mut!((*st).rxtd_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).rxtd_irqs), cnt);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
            (
                cnt,
                read_volatile(addr_of_mut!((*st).demfront_irqs)),
                read_volatile(addr_of_mut!((*st).robe_irqs)),
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    let status = if irq_num == 25 {
        unsafe {
            let ev = read_mmio(RXTD_IRQ_EV_STAT);
            write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
            trace_event(0x8900_0000 | (ev & 0xFFFF));
            if (ev & 0x0000_0008) != 0 {
                let _abort_detail = read_mmio(RXTD_IRQ_EV_ABORT);
            }
            ev
        }
    } else {
        unsafe {
            let raw = read_mmio(RXTD_IRQ_STATUS);
            // Under `cck_rx`, `PDMEM + 0x09D4` (`+0x30`) is exclusively owned by `IRQ 25`
            // (`RXTD_EV_STAT` / `EV_ABORT`) and `IRQ 56` (`DEMFRONT_ERR_CODE_28`) so `IRQ 24`
            // never overwrites `lo16` with `0x0018`!
            #[cfg(not(feature = "cck_rx"))]
            crate::pcss_ipc::update_rxtd_abort_xray_pdmem(raw, irq_num);
            #[cfg(feature = "cck_rx")]
            let ack_mask = {
                let cck_armed = read_volatile(addr_of_mut!((*CCK_RX_ENGINE.as_ptr()).armed)) != 0;
                let ofdm_armed = read_volatile(addr_of_mut!((*OFDM_RX_ENGINE.as_ptr()).armed)) != 0;
                let mut protect_mask: u32 = 0;
                if cck_armed {
                    protect_mask |= 0x0000_090Au32;
                }
                if ofdm_armed {
                    protect_mask |= 0x0000_080A;
                    if read_volatile(addr_of_mut!((*OFDM_RX_ENGINE.as_ptr()).is_5g)) != 3 {
                        protect_mask |= 0x10;
                    }
                }
                raw & !protect_mask
            };
            #[cfg(not(feature = "cck_rx"))]
            let ack_mask = raw;
            if ack_mask != 0 {
                write_mmio(RXTD_IRQ_STATUS, ack_mask);
            }
            raw
        }
    };

    let is_dfs = (26..=28).contains(&irq_num) || (228..=230).contains(&irq_num);
    let (rxtd_cnt, demf_cnt, robe_cnt, trip_storm) = unsafe {
        write_volatile(addr_of_mut!((*st).last_rxtd_status), status);
        if is_dfs {
            let cnt = read_volatile(addr_of_mut!((*st).dfs_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).dfs_irqs), cnt);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::DfsEvent as u32);
        } else {
            let cnt = read_volatile(addr_of_mut!((*st).rxtd_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).rxtd_irqs), cnt);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
        }
        let streak = read_volatile(addr_of_mut!((*st).rxtd_storm_streak)).saturating_add(1);
        write_volatile(addr_of_mut!((*st).rxtd_storm_streak), streak);
        (
            read_volatile(addr_of_mut!((*st).rxtd_irqs)),
            read_volatile(addr_of_mut!((*st).demfront_irqs)),
            read_volatile(addr_of_mut!((*st).robe_irqs)),
            streak >= IRQ_STORM_STREAK_LIMIT,
        )
    };
    crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);

    if trip_storm {
        Nvic::disable_irq(irq_num);
        Nvic::clear_pending_irq(irq_num);
    }

    // Keep `RxTdDfs_IrqHandler` size mod-4 aligned with proven `0.5tx218` vector table.
    #[cfg(feature = "cck_rx")]
    unsafe {
        core::arch::asm!("nop", options(nomem, nostack, preserves_flags));
    }
    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Handle `TXTD` external IRQs (`40..=55`).
pub fn handle_txtd_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).txtd_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).txtd_irqs), cnt);
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::TxActive as u32);
        #[cfg(feature = "ota_tx_1chain")]
        {
            if irq_num == NVIC_IRQ_TXTD_START {
                write_mmio(TXTD_IRQ_ACK, 1 << 5);
            } else if irq_num == NVIC_IRQ_TXTD_0 {
                let error = read_mmio(TXTD_IRQ40_STAT);
                let detail = read_mmio(TXTD_IRQ40_DETAIL);
                let underrun_raw = read_mmio(TXTD_UNDERRUN_STAT);
                let txfd_1098 = read_mmio(TXFD_STATUS_1098);
                let underrun = underrun_raw == 1;
                let dma = read_volatile(addr_of_mut!((*OTA_TX_ENGINE.as_ptr()).dma.active)) != 0;
                write_mmio(TXTD_IRQ_ACK, 1);
                if dma && (error != 0 || underrun) {
                    let tx = OTA_TX_ENGINE.as_ptr();
                    write_volatile(addr_of_mut!((*tx).last_txtd_irq40_stat), error);
                    write_volatile(addr_of_mut!((*tx).last_txtd_irq40_detail), detail);
                    write_volatile(addr_of_mut!((*tx).last_txtd_underrun), underrun_raw);
                    write_volatile(addr_of_mut!((*tx).last_txfd_1098), txfd_1098);
                    // Stock `m3_fw.elf 0x25868..0x259d2`: `TXTD_0038 == 3` with `TXTD_0828 == 0`
                    // logs via warn handler (`0x4d450` idx 6) and NEVER aborts (`#97`).
                    // On a true `TXTD` underrun (`TXTD_0828 == 1`), send live one-shot
                    // `PHYTX_ABORT_REQUEST` + `PHYTX_RF_ONLY_ABORT` WITHOUT calling
                    // `reset_legacy_tx` beforehand (proven by `#119` 2x2 table: with `TXFD`
                    // bit 15 masked, `WMAC TXPCU` receives `PHYTX_ABORT_REQUEST` cleanly and
                    // replies with `BIT(8)` `MAC_ABORT` -> `finish_aborted_tx` ->
                    // `reset_legacy_tx` [`dmac_abort_reset(DMAC4)` + `ungate_rxtd_after_tx`] +
                    // `PHYTX_ABORT_ACK`, while `DUALTIMER0` stays armed as PA safety backstop).
                    if underrun {
                        let errs = read_volatile(addr_of_mut!((*tx).txtd_err_cnt)).wrapping_add(1);
                        write_volatile(addr_of_mut!((*tx).txtd_err_cnt), errs);
                        if read_volatile(addr_of_mut!((*tx).tx_in_flight)) != 0
                            && read_volatile(addr_of_mut!((*tx).tx_abort_sent)) == 0
                            && (read_mmio(TXFD_IRQ_STATUS) & (1 << 8)) == 0
                        {
                            write_volatile(addr_of_mut!((*tx).tx_abort_sent), 1);
                            send_phy_state_ack(PHYTX_ABORT_REQUEST);
                            send_phy_state_ack(PHYTX_RF_ONLY_ABORT);
                        }
                    }
                    publish_ota_tx_xray();
                }
                if underrun {
                    write_mmio(TXTD_UNDERRUN_CLR, 1);
                    systick::dsb();
                    if read_mmio(TXTD_UNDERRUN_STAT) == 1 {
                        let mask = read_mmio(TXTD_BASE + 0x838);
                        write_mmio(TXTD_BASE + 0x838, mask | 1);
                        write_mmio(TXTD_IRQ_ACK, 1);
                    }
                }
            } else {
                // IRQ 50 (`m3_fw.elf 0x30E68`): W1C `TXTD + 0x0028 = 0x0000_0400`.
                write_mmio(TXTD_IRQ_ACK, 0x0000_0400);
            }
        }
        #[cfg(not(feature = "ota_tx_1chain"))]
        {
            // Acknowledge TXTD completion / underrun status (`0x0008_8028 = 0x400`, matching `0x30E98`).
            write_mmio(TXTD_IRQ_ACK, 0x0000_0400);
        }
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Advance 2.4 GHz 802.11n HT20 DEMFRONT stages (`sym == 4` `HT-STF`, `sym == 5` 56-tone
/// `HT-LTF1`, `sym == 6` 52-tone `HT-DATA`) out-of-line so `DemFront_IrqHandler` stays compact
/// and 2-byte aligned (`0x0a2e`). Returns `true` if `DEMFRONT` commit should be deferred (aborted).
#[cfg(feature = "cck_rx")]
#[inline(never)]
unsafe fn apply_ht20_demf_stage(ofdm: *mut OfdmRxEngine, sym: u32) -> bool {
    let ht_stage = read_volatile(addr_of_mut!((*ofdm).ht_stage));
    if ht_stage == 0 {
        return false;
    }
    let ctrl4 = addr_of_mut!((*ofdm).demf_ctrl[4]);
    let tones = addr_of_mut!((*ofdm).demf_tones[2]);
    if sym == 4 {
        // Stock `0x3f338` + `0x3e974`: `HT-STF` blank/AGC symbol (clears Q-BPSK bit[0] & `0x248`).
        write_volatile(addr_of_mut!((*ctrl4)[(0x238 - 0x178) / 4]), 0x0904_0000);
        write_volatile(addr_of_mut!((*ctrl4)[(0x23c - 0x178) / 4]), 0x09);
        let w248 = read_volatile(addr_of_mut!((*ctrl4)[(0x248 - 0x178) / 4]));
        write_volatile(addr_of_mut!((*ctrl4)[(0x248 - 0x178) / 4]), w248 & !0xff00);
        write_volatile(addr_of_mut!((*tones)[1]), 0);
        write_volatile(addr_of_mut!((*tones)[10]), 1);
    } else if sym == 5 {
        // Stock `0x42444`: 56-tone `HT-LTF1` channel estimation (-28..+28).
        write_volatile(addr_of_mut!((*ctrl4)[(0x238 - 0x178) / 4]), 0x0b04_0000);
        write_volatile(addr_of_mut!((*ctrl4)[(0x23c - 0x178) / 4]), 0x0b);
        write_volatile(addr_of_mut!((*tones)[6]), 0x0100_0038);
        write_volatile(addr_of_mut!((*tones)[10]), 0x010c);
        write_volatile(addr_of_mut!((*tones)[20]), 0x0000_ffe4);
        write_volatile(addr_of_mut!((*tones)[21]), 0);
        write_volatile(addr_of_mut!((*tones)[37]), 0);
    } else if sym == 6 {
        if ht_stage == 3 {
            // Stock `0x3efe0` + RODATA `0x19fdc`: 52-tone `HT-DATA`
            // (`tones[16] = mod_idx << 8`, verified stock `0x435ba`).
            let mcs = read_volatile(addr_of_mut!((*ofdm).ht_mcs));
            let mod_idx: u32 = ((mcs + 1) >> 1).min(3);
            write_volatile(addr_of_mut!((*ctrl4)[(0x238 - 0x178) / 4]), 0x1d04_0000);
            write_volatile(addr_of_mut!((*ctrl4)[(0x23c - 0x178) / 4]), 0x1d);
            write_volatile(addr_of_mut!((*tones)[1]), 0);
            write_volatile(addr_of_mut!((*tones)[6]), 0x0104_0034);
            write_volatile(addr_of_mut!((*tones)[10]), 0x0302);
            write_volatile(addr_of_mut!((*tones)[16]), mod_idx << 8);
            write_volatile(addr_of_mut!((*tones)[20]), 0x0005_ffe4);
            write_volatile(addr_of_mut!((*tones)[21]), 0xfff8_0011);
            write_volatile(addr_of_mut!((*tones)[37]), 0x0000_0034);
        } else {
            finish_ofdm_ppdu(true, 0);
            return true;
        }
    }
    false
}

/// Handle `DEMFRONT` external IRQs (`56..=71`, `169..=176`).
///
/// W1C-clears `DEMFRONT_IRQ_STATUS` (`0x0013_0018`, matching `m3_fw.elf 0x30532`), mirrors
/// raw status into `PDMEM + 0x09E0`, and enforces a bounded `>= 256` storm-breaker.
pub fn handle_demfront_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);
    #[cfg(feature = "cck_rx")]
    crate::pcss_ipc::note_demf_irq_num_if_empty_pdmem(irq_num);

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_DEMF_ERR {
        // Exact stock `IRQ 56` (`DEMF_130018 bit[0]` = `DEMFRONT_ERROR_IRQ`, `m3_fw.elf 0x27BD0`):
        // read `DEMFRONT + 0x0028` hardware error code (`1..64`), latch into `PDMEM + 0x09D4[7:0]`
        // (WITHOUT clobbering `PDMEM + 0x09E0`!), W1C-clear `bit[0]` only, and guard against storm.
        let (rxtd_cnt, demf_cnt, robe_cnt, trip_storm) = unsafe {
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            let coupled = is_coupled_demf(ofdm);
            let mut err_code = read_mmio(DEMFRONT_ERR_CODE_28);
            let status = read_mmio(DEMFRONT_IRQ_STATUS);
            write_mmio(
                DEMFRONT_IRQ_STATUS,
                (status & 0x0000_0001u32) | 0x0000_0001u32,
            );
            let sec_status = if coupled {
                let ss = read_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE);
                if (err_code & 0xFF) == 0 {
                    err_code = read_mmio(DEMFRONT_ERR_CODE_28 + COUPLED_PHY_STRIDE);
                }
                write_mmio(
                    DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE,
                    (ss & 0x0000_0001u32) | 0x0000_0001u32,
                );
                ss
            } else {
                0
            };
            systick::dsb();
            Nvic::clear_pending_irq(NVIC_IRQ_DEMF_ERR);
            crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(status | sec_status, 0);
            crate::pcss_ipc::update_ofdm_abort_err_xray_pdmem(0, 0, err_code);
            trace_event(0x7D00_0000 | (err_code & 0xFF));
            let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
            let cck_streaming = !is_5g
                && read_volatile(addr_of_mut!((*CCK_RX_ENGINE.as_ptr()).cck_sync_armed)) == 8;
            if !is_rxtd_gated_for_tx()
                && read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0
                && !cck_streaming
            {
                let nesting = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), nesting);
                finish_ofdm_ppdu(true, 0x20);
                let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
            }
            let cnt = read_volatile(addr_of_mut!((*st).demfront_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).demfront_irqs), cnt);
            write_volatile(addr_of_mut!((*st).last_demf_status), status);
            let streak = read_volatile(addr_of_mut!((*st).demf_storm_streak)).saturating_add(1);
            write_volatile(addr_of_mut!((*st).demf_storm_streak), streak);
            (
                read_volatile(addr_of_mut!((*st).rxtd_irqs)),
                cnt,
                read_volatile(addr_of_mut!((*st).robe_irqs)),
                streak >= IRQ_STORM_STREAK_LIMIT,
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        if trip_storm {
            Nvic::disable_irq(NVIC_IRQ_DEMF_ERR);
            Nvic::clear_pending_irq(NVIC_IRQ_DEMF_ERR);
        }
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_DEMF_SYM_BIT2
        || irq_num == NVIC_IRQ_DEMF_SYM_BIT3
        || irq_num == NVIC_IRQ_DEMF_FFT_SYM
        || irq_num == NVIC_IRQ_DEMF_SYM4
        || irq_num == NVIC_IRQ_DEMF_SYM5
        || irq_num == NVIC_IRQ_DEMF_SIG
    {
        let (rxtd_cnt, demf_cnt, robe_cnt) = unsafe {
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            let eng = CCK_RX_ENGINE.as_ptr();
            let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
            let coupled = is_coupled_demf(ofdm);
            let status = read_mmio(DEMFRONT_IRQ_STATUS);
            let sec_status = if coupled {
                read_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE)
            } else {
                0
            };
            // `0.4rx39`: Exact stock `m3_fw.elf` `IRQ 170` (`0x30f28 -> 0x3FBF4 -> 0x3FC34/42`)!
            // NEVER write `0x0000_000C` (`bit[3]` = next-symbol config commit!) to
            // `DEMFRONT_IRQ_STATUS` BEFORE `write_demf_sym_cfg_mmio(..., 2)` writes the L-SIG
            // symbol table — writing `0x0C` early double-committed an un-updated bank and latched
            // `DEMF_ERR_28 = 0x17`! Only `IRQ 60`/`61` W1C their own `0x10`/`0x20` bit upfront.
            let is_irq60_61 = irq_num == NVIC_IRQ_DEMF_SYM4 || irq_num == NVIC_IRQ_DEMF_SYM5;
            if is_irq60_61 {
                let ack_bits = if irq_num == NVIC_IRQ_DEMF_SYM4 {
                    0x0000_0010u32
                } else {
                    0x0000_0020u32
                };
                write_mmio(DEMFRONT_IRQ_STATUS, (status & ack_bits) | ack_bits);
                if coupled {
                    write_mmio(
                        DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE,
                        (sec_status & ack_bits) | ack_bits,
                    );
                }
                systick::dsb();
                Nvic::clear_pending_irq(irq_num);
            }
            let raw_robe2 = read_mmio(ROBE2_IRQ_STATUS);
            crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(status | sec_status, raw_robe2);

            let cck_streaming = !is_5g && read_volatile(addr_of_mut!((*eng).cck_sync_armed)) == 8;
            let ofdm_active = read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0;
            if irq_num == NVIC_IRQ_DEMF_FFT_SYM {
                crate::pcss_ipc::count_ofdm_irq(crate::pcss_ipc::OfdmIrq::Fft);
                if ofdm_active && !cck_streaming {
                    crate::pcss_ipc::count_ofdm_irq(crate::pcss_ipc::OfdmIrq::ActiveFft);
                }
            }
            if read_volatile(addr_of_mut!((*ofdm).armed)) != 0
                && ofdm_active
                && !cck_streaming
                && !is_rxtd_gated_for_tx()
                && !bump_ofdm_irq_and_check_storm(ofdm)
            {
                let nesting = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), nesting);
                let dc = read_volatile(addr_of_mut!((*ofdm).demf_stage_irqs)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).demf_stage_irqs), dc);
                if irq_num == NVIC_IRQ_DEMF_FFT_SYM {
                    // Exact stock `IRQ 170` (`m3_fw.elf 0x3FBF4..0x3FC5C` -> `0x3E5E0`):
                    // NEVER writes `RXTD_OFDM_CTRL_420` or `RXTD_OFDM_WIN_424` (overwriting
                    // `0x0012_8420/+424` inside `IRQ 170` caused `RXTD EV_ABORT = 0x01` mid-L-LTF2!).
                    // Arm `ROBE2`/`ROBE4` strictly on `sym == 1` (`0x3E5E0` — never re-write
                    // `ROBE4 + 0x4068..+0x407C` on `sym == 2` while Viterbi decodes L-SIG!), then
                    // push L-SIG (`sym_stage = 2`) + `ROBE4 + 0x4050/54`!
                    let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | 0x02;
                    write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                    let sym = read_volatile(addr_of_mut!((*ofdm).sym_cnt)).wrapping_add(1);
                    write_volatile(addr_of_mut!((*ofdm).sym_cnt), sym);
                    let prev_ms = read_volatile(addr_of_mut!((*ofdm).max_sym_seen));
                    let sym_capped = sym.min(0x7F);
                    if sym_capped > (prev_ms & 0x7F) {
                        write_volatile(
                            addr_of_mut!((*ofdm).max_sym_seen),
                            (prev_ms & 0x80) | sym_capped,
                        );
                    }
                    let sig_parsed = read_volatile(addr_of_mut!((*ofdm).sig_parsed));
                    if sym >= 16 && sig_parsed == 0 {
                        finish_ofdm_ppdu(true, 0);
                    } else {
                        let is_5g_160 = read_volatile(addr_of_mut!((*ofdm).is_5g)) == 3;
                        let mut defer_demf_commit = false;
                        if sym == 1 {
                            if !is_5g_160 {
                                // Stock `m3_fw.elf 0x3e616`: set `[0x480b] = 1` so `sym == 2`
                                // pauses `DEMFRONT` until `IRQ 178` parses `L-SIG` and commits
                                // `demf_ctrl[3]`/`demf_tones[2]` + `ROBE4` payload config!
                                write_volatile(addr_of_mut!((*ofdm).waiting_for_lsig), 1);
                                write_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig), 0);
                            }
                            if !is_rxtd_gated_for_tx()
                                && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
                            {
                                let r2 = read_mmio(ROBE2_CFG_2298);
                                write_mmio(ROBE2_CFG_2298, r2 | 0x0000_007Fu32);
                                write_mmio(ROBE4_SIG_CTRL_4020, 1);
                                dmac_trigger_channel(PCSS_DMAC3_BASE, 0);
                            }
                        } else if !is_5g_160 {
                            if sym == 2 {
                                // Exact stock `m3_fw.elf 0x417cc`: if `IRQ 178` (`L-SIG` decoded)
                                // has not run yet, pause `DEMFRONT` here (`demf_paused_at_lsig = 1`)
                                // until `IRQ 178` commits `DMAC3 ch 3/0` + `DMAC2 ch 0/2` atomically!
                                if read_volatile(addr_of_mut!((*ofdm).waiting_for_lsig)) != 0 {
                                    write_volatile(addr_of_mut!((*ofdm).demf_paused_at_lsig), 1);
                                    defer_demf_commit = true;
                                }
                            } else if sym == 3 {
                                let ht_stage = read_volatile(addr_of_mut!((*ofdm).ht_stage));
                                if !is_5g && ht_stage == 1 {
                                    // Exact stock `m3_fw.elf 0x2abbe` (`IRQ 60` = `DEMFRONT_IRQ_STATUS
                                    // bit[4] = 0x10`): ONLY hardware bit[4] indicates Q-BPSK HT-SIG1!
                                    // (`DEMFRONT + 0x138[25:22]` at `0x3e732` is the 20 MHz subband
                                    // mask, which is non-zero on EVERY 20 MHz packet and previously
                                    // misclassified 100% of 30-byte 6 Mbps Auth Reqs as HT20!)
                                    let qbpsk = (status & 0x10) != 0;
                                    if qbpsk {
                                        write_mmio(DEMFRONT_IRQ_STATUS, 0x10);
                                        // 802.11n mixed-mode HT-SIG1 confirmed; decode 48-bit HT-SIG1+2.
                                        write_volatile(addr_of_mut!((*ofdm).ht_stage), 2);
                                        write_volatile(addr_of_mut!((*ofdm).deferred_lut_idx), 1);
                                        write_volatile(addr_of_mut!((*ofdm).robe_ready), 0);
                                        write_volatile(addr_of_mut!((*ofdm).payload_queued), 0);
                                        let ctrl4 = addr_of_mut!((*ofdm).demf_ctrl[4]);
                                        // Exact stock `0x2abe4`/`0x2ac14`/`0x3e91e`/`0x3f114`:
                                        // set `0x238[7:0] = 1` (Q-BPSK 90° de-rotation for HT-SIG2)
                                        // and `0x248[15:8] = 1` (`[0x10e1] = 1`). Do NOT reset
                                        // `ROBE4` (`DMAC3 ch 0` already armed `sym == 3` `HT-SIG1`
                                        // at `sym == 2`; `0x2abbe`/`0x3f10c` never overwrite
                                        // `robe4_cfg_words` here so hardware decodes 48-bit
                                        // `HT-SIG1+2` when `HT-SIG2` arrives tagged `0x08/0x2f`).
                                        write_volatile(
                                            addr_of_mut!((*ctrl4)[(0x238 - 0x178) / 4]),
                                            0x0804_0001,
                                        );
                                        write_volatile(
                                            addr_of_mut!((*ctrl4)[(0x23c - 0x178) / 4]),
                                            0x2f,
                                        );
                                        let w248 = read_volatile(addr_of_mut!(
                                            (*ctrl4)[(0x248 - 0x178) / 4]
                                        ));
                                        write_volatile(
                                            addr_of_mut!((*ctrl4)[(0x248 - 0x178) / 4]),
                                            (w248 & !0xff00) | 0x0100,
                                        );
                                    } else {
                                        // Plain 6 Mbps legacy OFDM (e.g. `30 B` Auth/Assoc): `0x4C`
                                        // + `DMAC3 ch 0` already ran at `sym == 2` (zero dropped
                                        // bits on Symbol 3!). Emit deferred `0x53 -> 0x66 -> 0x4E`
                                        // strictly via hardware-DREQ `PCSS_DMAC3 ch 3` AFTER `ch 0`
                                        // (ZERO CPU MMIO to `0x0012_00F8` post-`ch 0`!) and restore
                                        // `demf_ctrl[3]`/`demf_tones[2]`.
                                        write_volatile(addr_of_mut!((*ofdm).ht_stage), 0);
                                        dmac_wait_channel_idle(PCSS_DMAC3_BASE, 0);
                                        dmac_trigger_channel(PCSS_DMAC3_BASE, 3);
                                        let ctrl3 = addr_of_mut!((*ofdm).demf_ctrl[3]);
                                        write_volatile(
                                            addr_of_mut!((*ctrl3)[(0x23c - 0x178) / 4]),
                                            6,
                                        );
                                        write_volatile(
                                            addr_of_mut!((*ctrl3)[(0x240 - 0x178) / 4]),
                                            0x100,
                                        );
                                        write_volatile(addr_of_mut!((*ofdm).demf_tones[2][1]), 0);
                                        write_volatile(
                                            addr_of_mut!((*ofdm).demf_tones[2][10]),
                                            0x0302,
                                        );
                                    }
                                } else {
                                    write_volatile(addr_of_mut!((*ofdm).demf_tones[2][1]), 0);
                                    write_volatile(addr_of_mut!((*ofdm).demf_tones[2][10]), 0x0302);
                                }
                            } else if !is_5g && sym <= 6 {
                                defer_demf_commit = apply_ht20_demf_stage(ofdm, sym);
                            }
                        }
                        // The first completion schedules L-SIG. On 20/40/80 MHz `sym == 2`, when
                        // `IRQ 178` has not yet arrived (`defer_demf_commit`), leave `DEMFRONT`
                        // paused until `IRQ 178` commits `DMAC2 ch 0/2` + `DMAC3 ch 0` together.
                        if !defer_demf_commit
                            && !is_rxtd_gated_for_tx()
                            && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
                        {
                            write_demf_sym_cfg_mmio(ofdm, coupled, if sym == 1 { 2 } else { 3 });
                            write_mmio(ROBE4_CFG_4050, 1);
                            write_mmio(ROBE4_CFG_4054, 0);
                            systick::dsb();
                            let post_robe2 = read_mmio(ROBE2_IRQ_STATUS);
                            if post_robe2 != 0 {
                                crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(0, post_robe2);
                            }
                        }
                        let ht_stage_now = read_volatile(addr_of_mut!((*ofdm).ht_stage));
                        let ht_active = ht_stage_now == 3;
                        let min_done_sym = if ht_stage_now != 0 { 7 } else { 4 };
                        if !defer_demf_commit
                            && !is_5g_160
                            && read_volatile(addr_of_mut!((*ofdm).sig_parsed)) != 0
                            && sym >= min_done_sym
                        {
                            let last_sym = read_volatile(addr_of_mut!((*ofdm).last_data_symbol));
                            if sym >= last_sym {
                                // Unconditionally close at `sym >= last_sym` after bounded ROBE
                                // drain (`RXTD` stops at `last_sym` on 20 MHz legacy OFDM, so
                                // `last_sym + 1` never fires).
                                let done_now = legacy_data_done(ofdm);
                                finish_ofdm_ppdu(false, if done_now { 0 } else { 0x10 });
                            } else if !ht_active
                                && sym + 1 >= last_sym
                                && legacy_data_done_now(ofdm)
                            {
                                finish_ofdm_ppdu(false, 0);
                            }
                        }
                    }
                } else if is_irq60_61 {
                    // Exact stock `IRQ 60`/`61` (`0x305C4`/`0x305F0`): manual `RXTD_OFDM_CTRL_420`
                    // + `write_demf_sym_cfg_mmio(2)` advance is strictly for 160 MHz (`is_5g == 3`);
                    // on 20/40/80 MHz (`!is_5g_160`), keep W1C-only so `IRQ 60/61` never clobbers
                    // `RXTD_420` or double-commits `DEMFRONT` (`DEMF_ERR = 0x17`, `#696`/`#730`).
                    let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | 0x04;
                    write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                    if read_volatile(addr_of_mut!((*ofdm).is_5g)) == 3 {
                        let next_start = read_volatile(addr_of_mut!((*ofdm).fft_start_ts))
                            .wrapping_add(0x0780)
                            & 0xFFFF;
                        let next_win = read_volatile(addr_of_mut!((*ofdm).fft_win_ts))
                            .wrapping_add(0x0780)
                            & 0xFFFF;
                        write_volatile(addr_of_mut!((*ofdm).fft_start_ts), next_start);
                        write_volatile(addr_of_mut!((*ofdm).fft_win_ts), next_win);
                        if !is_rxtd_gated_for_tx()
                            && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
                        {
                            write_mmio(RXTD_OFDM_CTRL_420, 0x0001_0000 | next_start);
                            write_mmio(RXTD_OFDM_WIN_424, next_win);
                            write_demf_sym_cfg_mmio(ofdm, coupled, 2);
                            write_mmio(ROBE4_CFG_4050, 1);
                            write_mmio(ROBE4_CFG_4054, 0);
                        }
                    }
                    systick::dsb();
                    Nvic::clear_pending_irq(irq_num);
                }
                let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
            } else {
                if coupled {
                    write_mmio(DEMFRONT_IRQ_CLEAR, u32::MAX);
                    write_mmio(DEMFRONT_IRQ_CLEAR + COUPLED_PHY_STRIDE, u32::MAX);
                } else {
                    write_mmio(DEMFRONT_IRQ_STATUS, 4);
                }
                systick::dsb();
                Nvic::clear_pending_irq(irq_num);
            }
            let cnt = read_volatile(addr_of_mut!((*st).demfront_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).demfront_irqs), cnt);
            write_volatile(addr_of_mut!((*st).last_demf_status), status);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
            (
                read_volatile(addr_of_mut!((*st).rxtd_irqs)),
                cnt,
                read_volatile(addr_of_mut!((*st).robe_irqs)),
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_DEMF_AUX {
        let (rxtd_cnt, demf_cnt, robe_cnt) = unsafe {
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            let eng = CCK_RX_ENGINE.as_ptr();
            let is_5g = read_volatile(addr_of_mut!((*ofdm).is_5g)) != 0;
            let coupled = is_coupled_demf(ofdm);
            let status = read_mmio(DEMFRONT_IRQ_STATUS);
            let sec_status = if coupled {
                read_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE)
            } else {
                0
            };
            // `0.4rx20`: ALWAYS W1C-clear BOTH primary (`0x0013_0018`) AND coupled secondary
            // (`0x0033_0018`) FIRST + `dsb()` + `Nvic::clear_pending_irq(irq_num)` so HW-triggered
            // `PCSS_DMAC2 ch 1` (`IRQ 170`) NEVER storms on a sticky `bit[2]` (`0x0004`)!
            write_mmio(DEMFRONT_IRQ_STATUS, status | 0x0000_003Cu32);
            if coupled {
                write_mmio(
                    DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE,
                    sec_status | 0x0000_003Cu32,
                );
            }
            systick::dsb();
            Nvic::clear_pending_irq(irq_num);
            let post_pri = read_mmio(DEMFRONT_IRQ_STATUS);
            let post_sec = if coupled {
                read_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE)
            } else {
                0
            };
            if ((post_pri | post_sec) & 0x0000_0004u32) != 0 {
                write_mmio(DEMFRONT_IRQ_STATUS, 0xFFFF_FFFF);
                if coupled {
                    write_mmio(DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
                }
                systick::dsb();
                Nvic::clear_pending_irq(irq_num);
            }
            crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(status | sec_status, 0);

            let cck_streaming = !is_5g && read_volatile(addr_of_mut!((*eng).cck_sync_armed)) == 8;
            let ofdm_active = read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0;
            // `0.4rx23`: STRICTLY require `ofdm_active != 0` so a late `IRQ 170` arriving AFTER
            // `IRQ 25` (`finish_ofdm_ppdu`) can NEVER re-write `RXTD_OFDM_CTRL_420 bit[16] = 1`
            // into an idle `RXTD` (which froze `mac1` at 100.00% `RX_CLEAR` on packet #1!).
            if read_volatile(addr_of_mut!((*ofdm).armed)) != 0
                && ofdm_active
                && !cck_streaming
                && !is_rxtd_gated_for_tx()
                && !bump_ofdm_irq_and_check_storm(ofdm)
            {
                let nesting = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), nesting);
                let dc = read_volatile(addr_of_mut!((*ofdm).demf_stage_irqs)).wrapping_add(1);
                write_volatile(addr_of_mut!((*ofdm).demf_stage_irqs), dc);
                let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | 0x04;
                write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                let next_start =
                    read_volatile(addr_of_mut!((*ofdm).fft_start_ts)).wrapping_add(0x0780) & 0xFFFF;
                let next_win =
                    read_volatile(addr_of_mut!((*ofdm).fft_win_ts)).wrapping_add(0x0780) & 0xFFFF;
                write_volatile(addr_of_mut!((*ofdm).fft_start_ts), next_start);
                write_volatile(addr_of_mut!((*ofdm).fft_win_ts), next_win);
                if !is_rxtd_gated_for_tx()
                    && read_volatile(addr_of_mut!((*ofdm).rx_needs_recovery)) == 0
                {
                    write_mmio(RXTD_OFDM_CTRL_420, 0x0001_0000 | next_start);
                    write_mmio(RXTD_OFDM_WIN_424, next_win);
                    write_demf_sym_cfg_mmio(ofdm, coupled, 2);
                    write_mmio(ROBE4_CFG_4050, 1);
                    write_mmio(ROBE4_CFG_4054, 0);
                    dmac_trigger_channel(PCSS_DMAC3_BASE, 0);
                }
                systick::dsb();
                Nvic::clear_pending_irq(irq_num);
                publish_cck_xray(true);
                let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
                write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
            } else {
                write_mmio(DEMFRONT_IRQ_STATUS, status | 0x0000_013Du32);
                if coupled {
                    write_mmio(
                        DEMFRONT_IRQ_STATUS + COUPLED_PHY_STRIDE,
                        sec_status | 0x0000_013Du32,
                    );
                }
                systick::dsb();
                Nvic::clear_pending_irq(irq_num);
            }
            let cnt = read_volatile(addr_of_mut!((*st).demfront_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).demfront_irqs), cnt);
            write_volatile(addr_of_mut!((*st).last_demf_status), status);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
            (
                read_volatile(addr_of_mut!((*st).rxtd_irqs)),
                cnt,
                read_volatile(addr_of_mut!((*st).robe_irqs)),
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    let status = unsafe { read_mmio(DEMFRONT_IRQ_STATUS) };
    crate::pcss_ipc::update_demf_robe_xray_pdmem(status, 0);
    let (rxtd_cnt, demf_cnt, robe_cnt, trip_storm) = unsafe {
        let ack = if irq_num == 63 {
            status | 0x0000_0080
        } else {
            status
        };
        if ack != 0 {
            write_mmio(DEMFRONT_IRQ_STATUS, ack);
        }
        let cnt = read_volatile(addr_of_mut!((*st).demfront_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).demfront_irqs), cnt);
        write_volatile(addr_of_mut!((*st).last_demf_status), status);
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
        let streak = read_volatile(addr_of_mut!((*st).demf_storm_streak)).saturating_add(1);
        write_volatile(addr_of_mut!((*st).demf_storm_streak), streak);
        (
            read_volatile(addr_of_mut!((*st).rxtd_irqs)),
            cnt,
            read_volatile(addr_of_mut!((*st).robe_irqs)),
            streak >= IRQ_STORM_STREAK_LIMIT,
        )
    };
    crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);

    if trip_storm {
        Nvic::disable_irq(irq_num);
        Nvic::clear_pending_irq(irq_num);
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Handle `ROBE` / `MU-RX` external IRQs (`88..=119`, `177..=184`).
///
/// W1C-clears `ROBE2_IRQ_STATUS` (`0x0012_2018`, matching `m3_fw.elf 0x48104`), mirrors
/// raw status into `PDMEM + 0x09E0`, and enforces a bounded `>= 256` storm-breaker.
pub fn handle_robe_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    #[cfg(feature = "cck_rx")]
    if irq_num == NVIC_IRQ_ROBE_SIG_BIT3
        || irq_num == NVIC_IRQ_ROBE_SIG_BIT4
        || irq_num == NVIC_IRQ_ROBE_SIG0
        || irq_num == NVIC_IRQ_ROBE_SIG1
        || irq_num == NVIC_IRQ_ROBE_AUX
        || irq_num == NVIC_IRQ_ROBE_PPDU_END
    {
        let (rxtd_cnt, demf_cnt, robe_cnt) = unsafe {
            let status = read_mmio(ROBE2_IRQ_STATUS);
            crate::pcss_ipc::update_ofdm_raw_status_xray_pdmem(0, status);
            let ofdm = OFDM_RX_ENGINE.as_ptr();
            let eng = CCK_RX_ENGINE.as_ptr();
            let gated_for_tx = is_rxtd_gated_for_tx();
            let cck_streaming = read_volatile(addr_of_mut!((*ofdm).is_5g)) == 0
                && read_volatile(addr_of_mut!((*eng).cck_sync_armed)) == 8;
            let nesting = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).wrapping_add(1);
            write_volatile(addr_of_mut!((*ofdm).in_rx_isr), nesting);
            let w1c_bit: u32 = if irq_num == NVIC_IRQ_ROBE_PPDU_END {
                if !gated_for_tx && !cck_streaming && status & 0x40 != 0 {
                    crate::pcss_ipc::count_ofdm_irq(crate::pcss_ipc::OfdmIrq::PpduEnd);
                    let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | 0x40;
                    write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                    finish_ofdm_ppdu(false, 0x20);
                }
                0x0000_0040u32
            } else if irq_num == NVIC_IRQ_ROBE_AUX {
                let mut dmac3_cleared = false;
                if !gated_for_tx
                    && !cck_streaming
                    && read_volatile(addr_of_mut!((*ofdm).ofdm_active)) != 0
                {
                    let rac = read_volatile(addr_of_mut!((*ofdm).robe_aux_cnt)).wrapping_add(1);
                    write_volatile(addr_of_mut!((*ofdm).robe_aux_cnt), rac);
                    write_volatile(addr_of_mut!((*ofdm).robe_ready), 1);
                    dmac3_cleared = start_robe_payload(ofdm);
                    let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | 0x40;
                    write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                    let _tripped = bump_ofdm_irq_and_check_storm(ofdm);
                }
                if dmac3_cleared {
                    0
                } else {
                    0x0000_0020u32
                }
            } else {
                let bit = if irq_num == NVIC_IRQ_ROBE_SIG0 || irq_num == NVIC_IRQ_ROBE_SIG_BIT3 {
                    0x08u32
                } else {
                    0x10u32
                };
                if !gated_for_tx {
                    if irq_num == NVIC_IRQ_ROBE_SIG0 {
                        crate::pcss_ipc::count_ofdm_irq(crate::pcss_ipc::OfdmIrq::RobeSig);
                    }
                    let seen = read_volatile(addr_of_mut!((*ofdm).irq_seen_mask)) | bit;
                    write_volatile(addr_of_mut!((*ofdm).irq_seen_mask), seen);
                    let rc = read_volatile(addr_of_mut!((*ofdm).robe_sig_irqs)).wrapping_add(1);
                    write_volatile(addr_of_mut!((*ofdm).robe_sig_irqs), rc);
                    if irq_num == NVIC_IRQ_ROBE_SIG0 {
                        handle_ofdm_sig_decoded();
                    }
                }
                bit
            };
            // Exact stock `m3_fw.elf 0x31d64/0x30490 + 0x48104`: W1C ONLY the matching ROBE2 bit
            // AFTER `handle_ofdm_sig_decoded()` reads `lsig_capture[0]` (no `clear_pending_irq` so
            // back-to-back SIG/PPDU_END IRQs are never discarded!).
            if w1c_bit != 0 {
                write_mmio(ROBE2_IRQ_STATUS, w1c_bit);
                systick::dsb();
            }
            let post = read_volatile(addr_of_mut!((*ofdm).in_rx_isr)).saturating_sub(1);
            write_volatile(addr_of_mut!((*ofdm).in_rx_isr), post);
            let cnt = read_volatile(addr_of_mut!((*st).robe_irqs)).wrapping_add(1);
            write_volatile(addr_of_mut!((*st).robe_irqs), cnt);
            write_volatile(addr_of_mut!((*st).last_robe_status), status);
            write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
            (
                read_volatile(addr_of_mut!((*st).rxtd_irqs)),
                read_volatile(addr_of_mut!((*st).demfront_irqs)),
                cnt,
            )
        };
        crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);
        trace_ipsr();
        set_active_irq_dbg(0x0000_FFFF);
        return;
    }

    let status = unsafe { read_mmio(ROBE2_IRQ_STATUS) };
    crate::pcss_ipc::update_demf_robe_xray_pdmem(0, status);
    let (rxtd_cnt, demf_cnt, robe_cnt, trip_storm) = unsafe {
        if status != 0 {
            write_mmio(ROBE2_IRQ_STATUS, status);
        }
        let cnt = read_volatile(addr_of_mut!((*st).robe_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).robe_irqs), cnt);
        write_volatile(addr_of_mut!((*st).last_robe_status), status);
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
        let streak = read_volatile(addr_of_mut!((*st).robe_storm_streak)).saturating_add(1);
        write_volatile(addr_of_mut!((*st).robe_storm_streak), streak);
        (
            read_volatile(addr_of_mut!((*st).rxtd_irqs)),
            read_volatile(addr_of_mut!((*st).demfront_irqs)),
            cnt,
            streak >= IRQ_STORM_STREAK_LIMIT,
        )
    };
    crate::pcss_ipc::update_rx_irq_xray_pdmem(rxtd_cnt, demf_cnt, robe_cnt);

    if trip_storm {
        Nvic::disable_irq(irq_num);
        Nvic::clear_pending_irq(irq_num);
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Handle `TXFD` / HE-SIG-B / OFDMA / TXBF external IRQs (`120..=152`, `185..=199`, `227`).
pub fn handle_txfd_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    let status = unsafe { read_mmio(TXFD_IRQ_STATUS) };
    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).txfd_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).txfd_irqs), cnt);
        write_volatile(addr_of_mut!((*st).last_txfd_status), status);
        if irq_num == NVIC_IRQ_TXFD_ERROR && status & 1 != 0 {
            // A latched fault can preempt MAC_ABORT and all DMA completions.
            // Re-enable this interrupt after the TX core has been reset.
            #[cfg(feature = "ota_tx_1chain")]
            if read_volatile(addr_of_mut!((*OTA_TX_ENGINE.as_ptr()).dma.active)) != 0 {
                Nvic::disable_irq(NVIC_IRQ_TXFD_ERROR);
            }
            write_mmio(TXFD_IRQ_STATUS, 1);
            systick::dsb();
        }
    }

    #[cfg(feature = "ota_tx_1chain")]
    {
        let tx = OTA_TX_ENGINE.as_ptr();
        let (is_armed, coupled) = unsafe {
            (
                read_volatile(addr_of_mut!((*tx).armed)) != 0,
                read_volatile(addr_of_mut!((*tx).coupled)) != 0,
            )
        };
        if is_armed {
            // Fast path for per-symbol `DMAC4 ch 4` (`NVIC_IRQ_TX_SYM_DMA = 189`, `m3_fw.elf 0x39b78`):
            // OFDM symbols are 3.6–4.0 us, so ack `1 << 6` and re-arm ch 4 immediately without
            // bloating ISR latency with PDMEM telemetry writes or tripping the 256-ISR storm limit
            // on valid long PPDUs (bounded to `<= 1050` symbols + hardware 2–6 ms `DUALTIMER0` wdog).
            if irq_num == NVIC_IRQ_TX_SYM_DMA {
                let sym_cnt = unsafe { handle_tx_sym_dma(addr_of_mut!((*tx).dma)) };
                // Cover full 5.484 ms IEEE 802.11n 6-MPDU A-MPDU (`<= 1,523` SGI symbols).
                if sym_cnt > 1600 {
                    send_phy_state_ack(PHYTX_ABORT_REQUEST);
                    on_ring0_ota_tx_disarm(coupled);
                }
                trace_ipsr();
                set_active_irq_dbg(0x0000_FFFF);
                return;
            }
            let mut trip_storm = false;
            let mut publish_xray = true;
            unsafe {
                let phy_desc = irq_num == NVIC_IRQ_TX_PHY_DESC;
                let slow_start = irq_num == NVIC_IRQ_TXFD_PKT_START && status & (1 << 4) != 0;
                if phy_desc || slow_start {
                    if slow_start {
                        write_mmio(TXFD_IRQ_STATUS, 1 << 4);
                    }
                    // Channel 2 reports both PHY_DESC and USER_DESC_COMMON.
                    let idle = read_volatile(addr_of_mut!((*tx).tx_in_flight)) == 0;
                    let header = read_volatile(addr_of_mut!((*tx).dma.phy[0]));
                    let start = idle && (slow_start || (header >> 1) & 0x1ff == 0x30);
                    if start {
                        arm_tx_wdog_2ms();
                        write_volatile(addr_of_mut!((*tx).tx_in_flight), 1);
                        write_volatile(addr_of_mut!((*tx).tx_abort_sent), 0);
                        let starts = read_volatile(addr_of_mut!((*tx).tx_start_cnt));
                        write_volatile(addr_of_mut!((*tx).tx_start_cnt), starts.wrapping_add(1));
                        write_volatile(
                            addr_of_mut!((*st).state),
                            PhyBasebandState::TxActive as u32,
                        );
                    } else {
                        publish_xray = false;
                    }
                    if phy_desc && (!idle || start) {
                        handle_tx_phy_desc(addr_of_mut!((*tx).dma), start, coupled);
                    }
                } else if irq_num == NVIC_IRQ_TX_LSIG_B {
                    handle_tx_lsig_b(addr_of_mut!((*tx).dma), coupled);
                } else if irq_num == NVIC_IRQ_TXFD_USER_ACK && status & (1 << 10) != 0 {
                    // Stock `m3_fw.elf 0x22f7a -> 0x31354 -> 0x3137a` (`[0x59e8]`): for non-HE
                    // (`mode != 4`: 11a/g OFDM, 11n HT, 11ac VHT), immediately W1C-ack bit 10
                    // so `TXFD` advances past symbol 1 instead of stalling at `TXFD_1098 = 1`.
                    write_mmio(TXFD_IRQ_STATUS, 1 << 10);
                    systick::dsb();
                    publish_xray = false;
                } else if irq_num == NVIC_IRQ_TXFD_MAC_ABORT && status & (1 << 8) != 0 {
                    // Only `MAC_ABORT` (`BIT(8)`, `m3_fw.elf 0x4d86e`) triggers `finish_aborted_tx`;
                    // `BIT(15)` stays masked per stock `0x39C2_D2AE`.
                    finish_aborted_tx(status);
                } else if irq_num == NVIC_IRQ_TXFD_PKT_DONE && status & (1 << 13) != 0 {
                    write_mmio(TXFD_IRQ_STATUS, 1 << 13);
                    if status & (1 << 8) == 0 {
                        let c0 = read_mmio(TXFD_RUNTIME_CTRL_0C);
                        write_mmio(TXFD_RUNTIME_CTRL_0C, (c0 & 0xffff_0000) | 0x96);
                        let df0 = read_mmio(TXFD_HE_SIGB_CFG);
                        write_mmio(TXFD_HE_SIGB_CFG, df0 & !0xff00);
                        if read_volatile(addr_of_mut!((*tx).dma.active)) != 0 {
                            // Match stock `0x21c48 -> 0x3636c -> 0x36408..0x36414`: pause `DMAC4 ch 4`
                            // and `ch 6` once `TXFD_PKT_DONE` asserts so no extra symbol DMA fires.
                            dmac_set_channel_enable(PCSS_DMAC4_BASE, 4, false);
                            dmac_set_channel_enable(PCSS_DMAC4_BASE, 6, false);
                            publish_xray = false;
                        } else {
                            disarm_tx_wdog();
                            write_volatile(addr_of_mut!((*tx).tx_in_flight), 0);
                            write_volatile(addr_of_mut!((*tx).tx_abort_sent), 0);
                            write_volatile(
                                addr_of_mut!((*st).state),
                                PhyBasebandState::RxActive as u32,
                            );
                        }
                    }
                } else if irq_num == NVIC_IRQ_TXFD_TLV4 && status & (1 << 26) != 0 {
                    write_mmio(TXFD_IRQ_STATUS, 1 << 26);
                    write_mmio(TXFD_MAC_TX_DONE_ACK, 1);
                } else if irq_num == NVIC_IRQ_TXFD_TLV9 && status & (1 << 31) != 0 {
                    write_mmio(TXFD_IRQ_STATUS, 1 << 31);
                }

                let streak = read_volatile(addr_of_mut!((*tx).tx_storm_streak)).saturating_add(1);
                write_volatile(addr_of_mut!((*tx).tx_storm_streak), streak);
                if streak >= IRQ_STORM_STREAK_LIMIT {
                    trip_storm = true;
                }
            }
            if trip_storm {
                send_phy_state_ack(PHYTX_ABORT_REQUEST);
                on_ring0_ota_tx_disarm(coupled);
            } else if publish_xray {
                publish_ota_tx_xray();
            }
        }
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
    // Keep `TxFd_IrqHandler` tail 8-byte aligned so `TXTD(56)` (`m8=7`) and all following
    // vectors stay `0/256` mod-8 vs `0.5tx282` and `0/256` mod-4 vs `0.5tx218`.
    #[cfg(feature = "ota_tx_1chain")]
    unsafe {
        core::arch::asm!("nop", "nop", options(nomem, nostack, preserves_flags));
    }
}

/// Cold-path fallback if `PCSS_DMAC0 ch 0` ever stalls after `DMAC1_POLL_LIMIT`: copy TX
/// timestamps from `PHYRF_TX_TIMESTAMPS` and emit the 16-word `PHYTX_PKT_END` TLV over AMPI
/// before `0x715` so `WMAC` never misses `PHYTX_PKT_END` (`#636`).
#[cfg(feature = "ota_tx_1chain")]
#[inline(never)]
unsafe fn push_pkt_end_cpu_fallback(tx: *mut OtaTx1ChainEngine) {
    let tlv = addr_of_mut!((*tx).dma.end_tlv[0]);
    let mut i: usize = 0;
    while i < 8 {
        write_volatile(
            tlv.add(1 + i),
            read_mmio(PHYRF_TX_TIMESTAMPS + (i as u32) * 4),
        );
        i += 1;
    }
    let mut w: usize = 0;
    while w < 16 {
        write_mmio(TXFD_PHY_STATE_ACK, read_volatile(tlv.add(w)));
        w += 1;
    }
    systick::dsb();
}

/// Handle `PHYRF` external IRQs (`0..=15`, `153..=160`).
pub fn handle_phyrf_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).phyrf_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).phyrf_irqs), cnt);
        #[cfg(feature = "ota_tx_1chain")]
        if irq_num == NVIC_IRQ_PHYRF_PKT_END {
            let tx = OTA_TX_ENGINE.as_ptr();
            if read_volatile(addr_of_mut!((*tx).dma.active)) != 0
                && read_volatile(addr_of_mut!((*tx).tx_in_flight)) != 0
            {
                let coupled_secondary = read_volatile(addr_of_mut!((*tx).coupled)) != 0;
                #[cfg(feature = "cck_rx")]
                {
                    let ofdm = OFDM_RX_ENGINE.as_ptr();
                    write_volatile(
                        addr_of_mut!((*ofdm).last_tx_end_phyrf_ts),
                        read_mmio(PHYRF_TS_5C10),
                    );
                    write_volatile(addr_of_mut!((*ofdm).has_tx_end_ts), 1);
                }
                // Wait for `DMAC0 ch 0` (which pushes `PHYTX_PKT_END` and clears `1 << 4` in
                // Link 3) BEFORE clearing `PHYRF_IRQ_STATUS = 1 << 4` (`#636` / stock `0x2b120`).
                let mut ch0_polls: u32 = 0;
                while ch0_polls < DMAC1_POLL_LIMIT {
                    if (read_mmio(PCSS_DMAC0_BASE + 0x0080) & 1) == 0 {
                        break;
                    }
                    ch0_polls += 1;
                }
                dmac_wait_channel_idle(PCSS_DMAC0_BASE, 0);
                if ch0_polls >= DMAC1_POLL_LIMIT {
                    push_pkt_end_cpu_fallback(tx);
                }
                write_mmio(PHYRF_IRQ_STATUS, 1 << 4);
                let done_syms = read_volatile(addr_of_mut!((*tx).dma.sym_idx));
                write_volatile(addr_of_mut!((*tx).last_done_sym_idx), done_syms);

                // `0.5tx173`: Eliminate `TXPCU = 0x0400_028b` abort-race wedge without crossing
                // the 10 us SIFS boundary (`0.5tx172`'s 12 us wait could overlap a back-to-back
                // SIFS TX and cause `wdog` trips): if `handle_txtd_irq()` sent `PHYTX_ABORT_REQUEST`
                // (`tx_abort_sent != 0`) or `MAC_ABORT` (`BIT(8)`) is already latched, wait up to
                // 4.0 us (`0x0A00` SysTick cycles @ 640 MHz) for `WMAC2`'s `MAC_ABORT` BEFORE
                // pulsing `0x715` so `reset_legacy_tx()` never swallows `MAC_ABORT`.
                let mut txfd_stat = read_mmio(TXFD_IRQ_STATUS);
                if read_volatile(addr_of_mut!((*tx).tx_abort_sent)) != 0
                    || (txfd_stat & (1 << 8)) != 0
                {
                    let start = read_mmio(systick::SYST_CVR_ADDR);
                    let mut iters: u32 = 0;
                    while (txfd_stat & (1 << 8)) == 0 && iters < 0x1400 {
                        txfd_stat = read_mmio(TXFD_IRQ_STATUS);
                        let now = read_mmio(systick::SYST_CVR_ADDR);
                        if (start.wrapping_sub(now) & 0x00FF_FFFF) >= 0x0A00 {
                            break;
                        }
                        core::hint::spin_loop();
                        iters += 1;
                    }
                    if (txfd_stat & (1 << 8)) != 0 {
                        let mask = read_mmio(PHYRF_IRQ_MASK);
                        write_mmio(PHYRF_IRQ_MASK, mask | (1 << 4));
                        finish_aborted_tx(txfd_stat);
                        write_volatile(addr_of_mut!((*tx).tx_storm_streak), 0);
                        write_volatile(addr_of_mut!((*tx).consecutive_wdog_trips), 0);
                        publish_ota_tx_xray();
                        trace_ipsr();
                        set_active_irq_dbg(0x0000_FFFF);
                        return;
                    }
                }

                disarm_tx_wdog();
                reset_legacy_tx(coupled_secondary, false);

                let mask = read_mmio(PHYRF_IRQ_MASK);
                write_mmio(PHYRF_IRQ_MASK, mask | (1 << 4));
                let done = read_volatile(addr_of_mut!((*tx).tx_done_cnt));
                write_volatile(addr_of_mut!((*tx).tx_done_cnt), done.wrapping_add(1));
                write_volatile(addr_of_mut!((*tx).tx_in_flight), 0);
                write_volatile(addr_of_mut!((*tx).tx_abort_sent), 0);
                write_volatile(addr_of_mut!((*tx).tx_storm_streak), 0);
                write_volatile(addr_of_mut!((*tx).consecutive_wdog_trips), 0);
                write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);
                publish_ota_tx_xray();
            }
        }
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Handle `PCSS_DUALTIMER` external IRQs (`214` = Timer0, `215` = Timer1).
///
/// Under `ota_tx_1chain`, Timer0 (`IRQ 214`) acts as the bounded 2 ms TX PA-mute watchdog:
/// if a PPDU is still in-flight when Timer0 expires, M3 immediately forces `PHYRF + 0x1A1B4C`
/// PA mute and requests an RF abort over the PHY-to-MAC mailbox.
pub fn handle_dualtimer_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).dualtimer_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).dualtimer_irqs), cnt);
        if irq_num == NVIC_IRQ_DUALTIMER0 {
            write_mmio(DUALTIMER0_CTRL, 0);
            write_mmio(DUALTIMER0_INTCLR, 0xFFFF_FFFF);
            #[cfg(feature = "ota_tx_1chain")]
            {
                let tx = OTA_TX_ENGINE.as_ptr();
                if read_volatile(addr_of_mut!((*tx).tx_in_flight)) != 0 {
                    let coupled = read_volatile(addr_of_mut!((*tx).coupled)) != 0;
                    let phyrf_stride = if coupled { COUPLED_PHY_STRIDE } else { 0 };
                    let was_unmuted = read_mmio(PHYRF_PA_ABORT_CTRL + phyrf_stride) == 0;
                    let dma_active = read_volatile(addr_of_mut!((*tx).dma.active)) != 0;

                    // Immediate hardware PA mute BEFORE any reset/abort so RF cuts off instantly.
                    force_pa_mute_hw(coupled);
                    let pre_rst_status = read_mmio(TXFD_IRQ_STATUS);
                    write_volatile(
                        addr_of_mut!((*tx).last_txfd_1098),
                        read_mmio(TXFD_STATUS_1098),
                    );
                    write_volatile(addr_of_mut!((*tx).last_txfd_abort_status), pre_rst_status);

                    let w_cnt = read_volatile(addr_of_mut!((*tx).wdog_trips)).wrapping_add(1);
                    let a_cnt = read_volatile(addr_of_mut!((*tx).tx_abort_cnt)).wrapping_add(1);
                    let streak =
                        read_volatile(addr_of_mut!((*tx).consecutive_wdog_trips)).saturating_add(1);
                    write_volatile(addr_of_mut!((*tx).wdog_trips), w_cnt);
                    write_volatile(addr_of_mut!((*tx).tx_abort_cnt), a_cnt);
                    write_volatile(addr_of_mut!((*tx).consecutive_wdog_trips), streak);
                    write_volatile(addr_of_mut!((*tx).tx_in_flight), 0);
                    write_volatile(addr_of_mut!((*tx).tx_abort_sent), 0);
                    write_volatile(addr_of_mut!((*st).state), PhyBasebandState::RxActive as u32);

                    if streak < TX_WDOG_LOCKOUT_STREAK && dma_active {
                        // Tier 1: Send live `PHYTX_ABORT_REQUEST` before resetting (while PA is
                        // hardware-muted), wait up to 7.0 us for `MAC_ABORT`, then reset TX cores.
                        abort_tx_live_then_reset(coupled, pre_rst_status);
                        if was_unmuted {
                            write_mmio(PHYRF_PA_ABORT_CTRL + phyrf_stride, 0);
                            if coupled {
                                write_mmio(PHYRF_PA_ABORT_CTRL, 0);
                            }
                            systick::dsb();
                            write_volatile(addr_of_mut!((*tx).pa_muted), 0);
                        } else {
                            write_volatile(addr_of_mut!((*tx).pa_muted), 1);
                        }
                        publish_ota_tx_xray();
                        trace_event(0xDEAD_1214 | ((streak & 0xF) << 12));
                    } else {
                        // Tier 2: Repeated consecutive stalls (or non-DMA TX) -> permanent
                        // emergency PA-mute lockout until Q6 explicitly re-arms TX.
                        if (pre_rst_status & (1 << 8)) != 0 {
                            write_mmio(TXFD_IRQ_STATUS, 0x2100);
                            systick::dsb();
                            send_phy_state_ack(PHYTX_ABORT_ACK);
                        } else {
                            send_phy_state_ack(PHYTX_ABORT_REQUEST);
                            send_phy_state_ack(PHYTX_RF_ONLY_ABORT);
                        }
                        write_volatile(addr_of_mut!((*tx).armed), 0);
                        stop_tx_phy_dma(addr_of_mut!((*tx).dma));
                        ungate_rxtd_after_tx(coupled);
                        write_volatile(addr_of_mut!((*tx).pa_muted), 1);
                        publish_ota_tx_xray();
                        trace_event(0xDEAD_0214);
                    }
                }
            }
        } else {
            write_mmio(DUALTIMER1_INTCLR, 0xFFFF_FFFF);
        }
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Handle `WCSS_PHY_NOC` bus error external IRQs (`211`, `212`), mirroring `0x26230`.
pub fn handle_noc_err_irq(irq_num: u32, use_bank0: bool) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    let (w0, w1, w2) = unsafe {
        if use_bank0 {
            (
                read_mmio(NOC_ERR_BANK0_REG0),
                read_mmio(NOC_ERR_BANK0_REG1),
                read_mmio(NOC_ERR_BANK0_REG2),
            )
        } else {
            (
                read_mmio(NOC_ERR_BANK1_REG0),
                read_mmio(NOC_ERR_BANK1_REG1),
                read_mmio(NOC_ERR_BANK1_REG2),
            )
        }
    };

    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).noc_err_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).noc_err_irqs), cnt);
        write_volatile(addr_of_mut!((*st).noc_err_words[0]), w0);
        write_volatile(addr_of_mut!((*st).noc_err_words[1]), w1);
        write_volatile(addr_of_mut!((*st).noc_err_words[2]), w2);
        write_volatile(
            addr_of_mut!((*st).state),
            PhyBasebandState::ErrorRecovery as u32,
        );
    }

    trace_event(0xABCD_0123);
    trace_event(w0);
    trace_event(w1);
    trace_event(w2);
    trace_event(0xBADC_0FFE);

    // Clear PHYRF recovery byte [7:0] (mirrors `0x272CE`).
    unsafe {
        let rf_ctrl = read_mmio(PHYRF_ERR_CTRL);
        write_mmio(PHYRF_ERR_CTRL, rf_ctrl & !0xFFu32);
    }

    set_active_irq_dbg(0x0000_FFFF);
}

/// Read a summary snapshot of baseband state and IRQ counters.
pub fn snapshot_summary() -> BasebandSummary {
    let st = BASEBAND_STATE.as_ptr();
    unsafe {
        BasebandSummary {
            state: read_volatile(addr_of_mut!((*st).state)),
            phy_hw_ver: read_volatile(addr_of_mut!((*st).phy_hw_ver)),
            txtd_irqs: read_volatile(addr_of_mut!((*st).txtd_irqs)),
            txfd_irqs: read_volatile(addr_of_mut!((*st).txfd_irqs)),
            rxtd_irqs: read_volatile(addr_of_mut!((*st).rxtd_irqs)),
            demfront_irqs: read_volatile(addr_of_mut!((*st).demfront_irqs)),
            robe_irqs: read_volatile(addr_of_mut!((*st).robe_irqs)),
            dfs_irqs: read_volatile(addr_of_mut!((*st).dfs_irqs)),
        }
    }
}

/// Short bounded spin delay (safe without relying on SysTick wrap timing).
#[inline]
fn busy_delay_ticks(mut count: u32) {
    while count > 0 {
        core::hint::spin_loop();
        count -= 1;
    }
}
