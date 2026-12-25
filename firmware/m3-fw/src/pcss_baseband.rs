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

/// `PCSS_DUALTIMER` base (`0x0008_1800`, ARM SP804-style DualTimer).
pub const PCSS_DUALTIMER_BASE: u32 = 0x0008_1800;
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
/// `TXTD + 0x028`: TXTD IRQ status / acknowledge (`0x400`).
pub const TXTD_IRQ_ACK: u32 = TXTD_BASE + 0x0028;
/// `TXTD + 0x540`: TXTD status dump base.
#[allow(dead_code)]
pub const TXTD_STATUS_BASE: u32 = TXTD_BASE + 0x0540;

/// `TXFD_MAC` / PDG interface block (`0x000E_8000`).
pub const TXFD_MAC_BASE: u32 = 0x000E_8000;
/// `TXFD_MAC + 0x090`: Ring 0 command control (`bit 2` = op 1, `bit 3` = op 2).
pub const TXFD_MAC_CMD_CTRL: u32 = TXFD_MAC_BASE + 0x0090;

/// `TXFD` (Transmit Frequency-Domain: HE-SIG-B / OFDMA / TXBF / MAC-to-PHY TLV FIFO) block (`0x0011_8000`).
pub const TXFD_BASE: u32 = 0x0011_8000;
/// `TXFD + 0x018`: TXFD IRQ status register (`bit 8` cleared on `MACTX_PHY_OFF`, `0x22A72`).
pub const TXFD_IRQ_STATUS: u32 = TXFD_BASE + 0x0018;
/// `TXFD + 0x020`: TXFD IRQ mask register (`0x39C2_D2AE`).
pub const TXFD_IRQ_MASK: u32 = TXFD_BASE + 0x0020;
/// `TXFD + 0x030`: TXFD MAC-to-PHY TLV FIFO IRQ mask (`0xFFFF_0000` unmasks NVIC IRQ 152, `0x2301E`).
pub const TXFD_MAC_TLV_IRQ_MASK: u32 = TXFD_BASE + 0x0030;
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
/// `ROBE + 0x058`: ROBE / MU-RX AMPI config (`0x0000_0400` in `mu_rx::phyOn`, `m3_fw.elf 0x2001C`).
pub const ROBE_MU_CFG_58: u32 = ROBE_BASE + 0x0058;
/// `ROBE + 0x0B8`: ROBE global active configuration 0 (`0x0003_0101` reset assert in `robe_sw::phyOn` `0x2DACE`,
/// then `bits[15:8]` cleared to `0x0003_0001` in `mu_rx::phyOn` `0x2007A` to release ROBE from soft-reset!).
pub const ROBE_CFG_0: u32 = ROBE_BASE + 0x00B8;
/// `ROBE + 0x0BC`: ROBE global active configuration 1 (`0x0000_0000` on PHYON, `0x2DAD6`).
pub const ROBE_CFG_1: u32 = ROBE_BASE + 0x00BC;
/// `ROBE + 0x0C0`: ROBE hardware PPDU completion status (`[31:16]` = HW PPDU counter, `m3_fw.elf 0x1EE50`).
#[allow(dead_code)]
pub const ROBE_PPDU_CNT_STAT: u32 = ROBE_BASE + 0x00C0;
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
/// `ROBE + 0x180`: CCK PSDU byte length register (`m3_fw.elf 0x1F1CA`).
#[allow(dead_code)]
pub const ROBE_CCK_PSDU_LEN: u32 = ROBE_BASE + 0x0180;
/// `ROBE + 0x184`: CCK PSDU length latch control (`clear [23:16]/[7:0], write +0x180, set [23:16]=1`, `0x1F1AA`).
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
/// `RXTD + 0x040`: RXTD global control register.
pub const RXTD_GLOBAL_CTRL: u32 = RXTD_BASE + 0x0040;
/// `RXTD + 0x048`: RXTD AGC/CCA FSM soft-reset pulse control (`1 -> 0` on `MACTX_PHY_ON`, `m3_fw.elf 0x4a5b2..0x4a5c2`).
pub const RXTD_SW_RST_CTRL: u32 = RXTD_BASE + 0x0048;
/// `RXTD + 0x178`: RXTD RX-disable / ungate control (`0x00FF_0000` active RX, `0x00FF_0101` disabled;
/// `m3_fw.elf 0x22958..0x22960` & `0x229BE..0x229C2`).
pub const RXTD_RX_DISABLE_CTRL: u32 = RXTD_BASE + 0x0178;
/// `RXTD + 0x3A0`: 802.11b CCK PLCP header capture (`psdu_len = bits[20:4]`, `rate = bits[23:22]`,
/// `short_preamble = bit[24]`, `m3_fw.elf 0x1EEFC`: `0x0012_80D8 + 0x2C8`).
#[allow(dead_code)]
pub const RXTD_CCK_PLCP_HDR: u32 = RXTD_BASE + 0x03A0;
/// `RXTD + 0x408`: RXTD CCA/AGC window config (`0x0F00` 2.4 GHz / `0x1E00` 5 GHz, `m3_fw.elf 0x4b620/0x4b62e/0x4b64e`).
pub const RXTD_CCA_WINDOW_CFG: u32 = RXTD_BASE + 0x0408;
/// `RXTD + 0x418`: RXTD CCK timing word (`[15:0] = 0x0280` on CCK start, `m3_fw.elf 0x1F23E`).
#[allow(dead_code)]
pub const RXTD_CCK_TIMING_418: u32 = RXTD_BASE + 0x0418;
/// `RXTD + 0x428` / `0x430` / `0x4A8`: RXTD AGC/CCA state clear registers (`0` on `MACTX_PHY_ON`, `m3_fw.elf 0x4a388/4a4a8/4a4ae`).
pub const RXTD_AGC_STATE_CLR0: u32 = RXTD_BASE + 0x0428;
pub const RXTD_AGC_STATE_CLR1: u32 = RXTD_BASE + 0x0430;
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
/// `PHYRF + 0x018`: PHYRF IRQ status.
#[allow(dead_code)]
pub const PHYRF_IRQ_STATUS: u32 = PHYRF_BASE + 0x0018;
/// `PHYRF + 0x090`: `PHYRF_SW_PHY_ON_STAT` (`bit 2` set on `0x19B`, `bit 3` on `0x2D`, `bit 10` = live `PHY_ON`).
pub const PHYRF_SW_PHY_ON_STAT: u32 = PHYRF_BASE + 0x0090;
/// `PHYRF + 0x0C4`: `rxtd_sw::startRx` RX control (`bits[11:8] = 0`, `m3_fw.elf 0x4A356`).
#[allow(dead_code)]
pub const PHYRF_RX_CTRL_C4: u32 = PHYRF_BASE + 0x00C4;
/// `PHYRF + 0x5BD0`: PHYRF error-recovery control register.
pub const PHYRF_ERR_CTRL: u32 = PHYRF_BASE + 0x5BD0;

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
/// Bounded poll limit for `PCSS_DMAC1` busy checks (emulator-safe, never hangs).
const DMAC1_POLL_LIMIT: u32 = 256;
#[cfg(feature = "cck_rx")]
/// Sanity bounds for 802.11b CCK PSDU length in bytes (`m3_fw.elf 0x1EF28` > 13, IEEE 802.11 max 2346).
const CCK_MIN_PSDU_BYTES: u32 = 14;
#[cfg(feature = "cck_rx")]
const CCK_MAX_PSDU_BYTES: u32 = 2346;

/// Exact 24-byte `PCSS_DMAC` channel descriptor (`m3_fw.elf 0x3575c..0x357ee`).
#[cfg(feature = "cck_rx")]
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

#[cfg(feature = "cck_rx")]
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
    write_mmio(base + 0x14, read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).dst_hi)));
    write_mmio(base + 0x10, read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).src_hi)));
    write_mmio(base + 0x0C, read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).next_desc)));
    write_mmio(base + 0x08, read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).dst_lo)));
    write_mmio(base + 0x04, read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).src_lo)));
    systick::dsb();
    write_mmio(base, read_volatile(addr_of_mut!((*(desc as *mut PcssDmacDesc)).ctrl)));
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
#[inline]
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
    write_volatile(addr_of_mut!((*eng).rssi_tlv[0]), encode_ampi_tlv_hdr(0x4C, 0x90));
    // `m3_fw.elf 0x1F2CE..0x1F2EC`: `bits[15:8]` = `rx_chain_mask` (`0x0F`), `bits[3:0]` = `2` (CCK SU).
    write_volatile(addr_of_mut!((*eng).rssi_tlv[1]), 0x0000_0F02);
    let freq_mhz: u32 = if (1..=13).contains(&chan_num) {
        2407u32.wrapping_add(chan_num.wrapping_mul(5))
    } else if chan_num == 14 {
        2484
    } else {
        2412
    };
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

    write_volatile(addr_of_mut!((*eng).lsig_b_tlv[0]), encode_ampi_tlv_hdr(0x54, 0x04));
    write_volatile(addr_of_mut!((*eng).lsig_b_tlv[1]), 0);

    write_volatile(addr_of_mut!((*eng).pkt_end1_tlv[0]), encode_ampi_tlv_hdr(0x66, 0x04));
    write_volatile(addr_of_mut!((*eng).pkt_end1_tlv[1]), 0);

    write_volatile(addr_of_mut!((*eng).common_usr_tlv[0]), encode_ampi_tlv_hdr(0x4E, 0x0C));
    write_volatile(addr_of_mut!((*eng).common_usr_tlv[1]), 0x0100_0000);
    write_volatile(addr_of_mut!((*eng).common_usr_tlv[2]), 0);
    write_volatile(addr_of_mut!((*eng).common_usr_tlv[3]), 0);

    write_volatile(addr_of_mut!((*eng).data_word_buf), 0);
    write_volatile(addr_of_mut!((*eng).data_done_tlv), encode_ampi_tlv_hdr(0x67, 0x00));

    write_volatile(addr_of_mut!((*eng).pkt_end_tlv[0]), encode_ampi_tlv_hdr(0x4F, 0x84));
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

/// Publish the current CCK RX engine state into `PDMEM + 0x09E0` with the given `armed` flag.
#[cfg(feature = "cck_rx")]
fn publish_cck_xray(armed: bool) {
    let eng = CCK_RX_ENGINE.as_ptr();
    let (op4, op5, reason, pkts, irq_cnt) = unsafe {
        (
            read_volatile(addr_of_mut!((*eng).op4_seen)) != 0,
            read_volatile(addr_of_mut!((*eng).op5_seen)) != 0,
            read_volatile(addr_of_mut!((*eng).reason)),
            read_volatile(addr_of_mut!((*eng).pkts_done)),
            read_volatile(addr_of_mut!((*eng).irq32_cnt)),
        )
    };
    crate::pcss_ipc::update_cck_rx_xray_pdmem(armed, op4, op5, reason, pkts, irq_cnt);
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

/// Arm 2.4 GHz 802.11b CCK RX (`PCSS_DMAC1` ch 4/5/6/7 + NVIC IRQ 32) strictly AFTER `WMI_VDEV_UP`
/// has initialized `SFM`, armed `RXDMA0`, unpaused `RXPCU`, and completed `MACTX_PHY_ON`.
///
/// `0.4rx9j` (`#281`): NO `RXTD_GLOBAL_CTRL[15:8]` band guard. Each PHY runs its own M3 instance
/// and Q6 sends `opcode 4` exclusively to the `PHYB` (2.4 GHz) M3, so the band is implied by the
/// command itself; only `chan_num` (`1..=14`) is validated.
#[cfg(feature = "cck_rx")]
pub fn arm_cck_rx_after_vdev_up(chan_num: u32) {
    let eng = CCK_RX_ENGINE.as_ptr();
    if !(1..=14).contains(&chan_num) {
        disarm_cck_rx_irq32();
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
    unsafe {
        write_volatile(addr_of_mut!((*eng).vdev_up_enabled), 1);
        write_volatile(addr_of_mut!((*eng).chan_num), chan_num);
        write_volatile(addr_of_mut!((*eng).reason), 0);
        arm_cck_rx_dmac1(chan_num);
        // Unmask `RXTD_IRQ_MASK` bits `1` (IRQ 25 abort), `8` (IRQ 32 CCK word), and `11`
        // (IRQ 35 preamble/packet start), matching stock `0xFFFF_8404`, and clear stale flags.
        let irq_m = read_mmio(RXTD_IRQ_MASK);
        write_mmio(RXTD_IRQ_MASK, irq_m & !0x0000_0902u32);
        write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
        write_mmio(RXTD_IRQ_STATUS, 0x0000_0902);
    }
    systick::dsb();
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_ABORT);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_PKT_START);
    Nvic::clear_pending_irq(NVIC_IRQ_RXTD_CCK);
    Nvic::enable_irq(NVIC_IRQ_RXTD_ABORT);
    Nvic::enable_irq(NVIC_IRQ_RXTD_PKT_START);
    Nvic::enable_irq(NVIC_IRQ_RXTD_CCK);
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
    disarm_cck_rx_irq32();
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
    if was_armed {
        unsafe {
            write_mmio(DMAC1_ENABLE, 0);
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
    disarm_cck_rx_irq32();
    publish_cck_xray(false);
    Nvic::disable_irq(24);
    Nvic::clear_pending_irq(24);
    Nvic::disable_irq(56);
    Nvic::clear_pending_irq(56);
    Nvic::disable_irq(104);
    Nvic::clear_pending_irq(104);
    if was_armed {
        unsafe {
            write_mmio(DMAC1_ENABLE, 0);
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

    let irq_cnt = read_volatile(addr_of_mut!((*eng).irq32_cnt)).wrapping_add(1);
    write_volatile(addr_of_mut!((*eng).irq32_cnt), irq_cnt);

    let streak = read_volatile(addr_of_mut!((*eng).storm_streak)).saturating_add(1);
    write_volatile(addr_of_mut!((*eng).storm_streak), streak);
    if streak >= CCK_IRQ32_STORM_STREAK_LIMIT {
        disarm_cck_rx_irq32();
        write_volatile(addr_of_mut!((*eng).reason), 3);
        publish_cck_xray(false);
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
        write_volatile(addr_of_mut!((*eng).rssi_tlv[1]), (ppdu_id << 16) | 0x0000_0F02);
        write_volatile(addr_of_mut!((*eng).lsig_b_tlv[1]), (psdu_len << 4) | rate_field);
        write_volatile(addr_of_mut!((*eng).pkt_end1_tlv[1]), dur_us);
        write_volatile(addr_of_mut!((*eng).common_usr_tlv[1]), 0x0100_0000 | ppdu_id);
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

        // 2. Program `ROBE_CCK_PSDU_LEN` (`0x0012_0180`) via `0x0012_0184` handshake (`0x1F1AA..0x1F1D6`).
        let c184 = read_mmio(ROBE_CCK_PSDU_LEN_CTRL);
        write_mmio(ROBE_CCK_PSDU_LEN_CTRL, c184 & !0x00FF_00FFu32);
        write_mmio(ROBE_CCK_PSDU_LEN, psdu_len);
        let c184_b = read_mmio(ROBE_CCK_PSDU_LEN_CTRL);
        write_mmio(
            ROBE_CCK_PSDU_LEN_CTRL,
            (c184_b & !0x00FF_0000u32) | 0x0001_0000u32,
        );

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
        write_mmio(RXTD_AGC_STATE_CLR2, 0);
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
    write_mmio(RXTD_AGC_STATE_CLR2, 0);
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
        write_mmio(TXFD_PHY_STATE_ACK, (prev & 0xFFFC_0000) | (ack_word & 0x0003_FFFF));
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
            write_mmio(PCSS_GLOBAL_CONFIG_L + COUPLED_PHY_STRIDE, s_cfg | (1u32 << 10));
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
        let cca_win = if is_2g { 0x0000_0F00u32 } else { 0x0000_1E00u32 };
        let agc_snap_target = if is_2g { 0x0101_140Cu32 } else { 0x0101_1410u32 };

        write_mmio(RXTD_CCA_WINDOW_CFG, cca_win);
        let irq_m = read_mmio(RXTD_IRQ_MASK);
        write_mmio(RXTD_IRQ_MASK, irq_m & !0x0000_0010u32);
        write_mmio(RXTD_AGC_STATE_CLR2, 0);
        write_mmio(RXTD_AGC_STATE_CLR0, 0);
        write_mmio(RXTD_AGC_STATE_CLR1, 0);
        if read_mmio(RXTD_AGC_SNAP0) == 0x0101_1F1F {
            write_mmio(RXTD_AGC_SNAP0, agc_snap_target);
        }
        write_mmio(RXTD_SW_RST_CTRL, 1);
        systick::dsb();
        write_mmio(RXTD_SW_RST_CTRL, 0);

        if coupled_secondary {
            write_mmio(RXTD_CCA_WINDOW_CFG + COUPLED_PHY_STRIDE, cca_win);
            let s_irq_m = read_mmio(RXTD_IRQ_MASK + COUPLED_PHY_STRIDE);
            write_mmio(RXTD_IRQ_MASK + COUPLED_PHY_STRIDE, s_irq_m & !0x0000_0010u32);
            write_mmio(RXTD_AGC_STATE_CLR2 + COUPLED_PHY_STRIDE, 0);
            write_mmio(RXTD_AGC_STATE_CLR0 + COUPLED_PHY_STRIDE, 0);
            write_mmio(RXTD_AGC_STATE_CLR1 + COUPLED_PHY_STRIDE, 0);
            if read_mmio(RXTD_AGC_SNAP0 + COUPLED_PHY_STRIDE) == 0x0101_1F1F {
                write_mmio(RXTD_AGC_SNAP0 + COUPLED_PHY_STRIDE, agc_snap_target);
            }
            // Stock `m3_fw.elf` `rxtd_sw::startRx` (`0x4a5b2..0x4a5c2`) pulses `0x0012_8048` ONLY
            // on master `PHYA0`, NEVER `0x0032_8048` on coupled slave `PHYA1`.
        }

        write_mmio(RXTD_RX_DISABLE_CTRL, 0x00FF_0000);
        write_mmio(RXTD_IRQ_EV_STAT, 0xFFFF_FFFF);
        write_mmio(RXTD_IRQ_STATUS, 0xFFFF_FFFF);
        write_mmio(DEMFRONT_IRQ_STATUS, 0xFFFF_FFFF);
        write_mmio(ROBE2_IRQ_STATUS, 0xFFFF_FFFF);
        if coupled_secondary {
            write_mmio(RXTD_RX_DISABLE_CTRL + COUPLED_PHY_STRIDE, 0x00FF_0000);
            write_mmio(RXTD_IRQ_EV_STAT + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
            write_mmio(RXTD_IRQ_STATUS + COUPLED_PHY_STRIDE, 0xFFFF_FFFF);
        }

        #[cfg(feature = "cck_rx")]
        {
            let eng = CCK_RX_ENGINE.as_ptr();
            let vdev_up = read_volatile(addr_of_mut!((*eng).vdev_up_enabled)) != 0;
            if !vdev_up {
                disarm_cck_rx_irq32();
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

/// Execute stock `m3_fw.elf` `MACTX_PHY_OFF` (`0x2B`) cleanup (`0x22A32..0x22BE2`):
/// clears `TXFD_IRQ_STATUS bit[8]`, `PCSS_GLOBAL_CONFIG_L bit[10]` (`CF_ACTIVE = 0`),
/// and `RXTD_GLOBAL_CTRL[7:0] = 0` (plus coupled `PHYA1` when active), then writes `ack_word` to `TXFD + 0x10B8`.
fn handle_mactx_phy_off(ack_word: u32, set_phyrf_rst_bit: bool, coupled_secondary: bool) {
    let st = BASEBAND_STATE.as_ptr();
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
            write_mmio(PCSS_GLOBAL_CONFIG_L + COUPLED_PHY_STRIDE, s_cfg & !(1u32 << 10));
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
    if !from_irq && armed == 0 {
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
            write_volatile(addr_of_mut!((*eng).storm_streak), 0);
            write_volatile(addr_of_mut!((*eng).irq35_storm_streak), 0);
            write_volatile(addr_of_mut!((*eng).irq25_storm_streak), 0);
        }
    }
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
        // NVIC IRQ 35 (`RXTD_IRQ_STATUS bit[11] = 0x0800`, `m3_fw.elf 0x49294..0x49628`):
        // Packet / CCK preamble start -> arm `cck_sync_armed = 1` & reset `word_idx = 0`,
        // EXCEPT when a CCK PPDU is already actively streaming (`cck_sync_armed == 8`, exact
        // stock `0x4933c: cmp r0, #3; bgt` guard — never clobber an open PPDU mid-stream!).
        let (rxtd_cnt, demf_cnt, robe_cnt, trip_storm) = unsafe {
            write_mmio(RXTD_IRQ_STATUS, 0x0000_0800);
            let eng = CCK_RX_ENGINE.as_ptr();
            if read_volatile(addr_of_mut!((*eng).armed)) != 0 {
                let sync_state = read_volatile(addr_of_mut!((*eng).cck_sync_armed));
                let cur_word = read_volatile(addr_of_mut!((*eng).word_idx));
                if sync_state != 8 || cur_word == 0 {
                    write_volatile(addr_of_mut!((*eng).cck_sync_armed), 1);
                    write_volatile(addr_of_mut!((*eng).word_idx), 0);
                    write_volatile(addr_of_mut!((*eng).num_dwords), 0);
                }
            }
            let streak = read_volatile(addr_of_mut!((*eng).irq35_storm_streak)).saturating_add(1);
            write_volatile(addr_of_mut!((*eng).irq35_storm_streak), streak);
            write_volatile(addr_of_mut!((*st).last_rxtd_status), 0x0000_0800);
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
            if (ev & 0x0000_0008) != 0 {
                let _abort_detail = read_mmio(RXTD_IRQ_EV_ABORT);
            }
            let eng = CCK_RX_ENGINE.as_ptr();
            if read_volatile(addr_of_mut!((*eng).armed)) != 0 {
                let sync_state = read_volatile(addr_of_mut!((*eng).cck_sync_armed));
                let cur_word = read_volatile(addr_of_mut!((*eng).word_idx));
                if sync_state == 8 && cur_word > 0 {
                    abort_open_cck_ppdu(eng);
                }
                write_volatile(addr_of_mut!((*eng).cck_sync_armed), 0);
                write_volatile(addr_of_mut!((*eng).word_idx), 0);
                write_volatile(addr_of_mut!((*eng).num_dwords), 0);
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
            crate::pcss_ipc::update_rxtd_abort_xray_pdmem(raw, irq_num);
            #[cfg(feature = "cck_rx")]
            let ack_mask = {
                let cck_armed = read_volatile(addr_of_mut!((*CCK_RX_ENGINE.as_ptr()).armed)) != 0;
                if cck_armed { raw & !0x0000_0902u32 } else { raw }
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
        // Acknowledge TXTD completion / underrun status (`0x0008_8028 = 0x400`, matching `0x30E98`).
        write_mmio(TXTD_IRQ_ACK, 0x0000_0400);
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Handle `DEMFRONT` external IRQs (`56..=71`, `169..=176`).
///
/// W1C-clears `DEMFRONT_IRQ_STATUS` (`0x0013_0018`, matching `m3_fw.elf 0x30532`), mirrors
/// raw status into `PDMEM + 0x09E0`, and enforces a bounded `>= 256` storm-breaker.
pub fn handle_demfront_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    let status = unsafe { read_mmio(DEMFRONT_IRQ_STATUS) };
    crate::pcss_ipc::update_demf_robe_xray_pdmem(status, 0);
    let (rxtd_cnt, demf_cnt, robe_cnt, trip_storm) = unsafe {
        let ack = if irq_num == 63 { status | 0x0000_0080 } else { status };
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
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::TxActive as u32);
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Handle `PHYRF` external IRQs (`0..=15`, `153..=160`).
pub fn handle_phyrf_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).phyrf_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).phyrf_irqs), cnt);
    }

    trace_ipsr();
    set_active_irq_dbg(0x0000_FFFF);
}

/// Handle `PCSS_DUALTIMER` external IRQs (`214` = Timer0, `215` = Timer1).
pub fn handle_dualtimer_irq(irq_num: u32) {
    let st = BASEBAND_STATE.as_ptr();
    set_active_irq_dbg(irq_num);

    unsafe {
        let cnt = read_volatile(addr_of_mut!((*st).dualtimer_irqs)).wrapping_add(1);
        write_volatile(addr_of_mut!((*st).dualtimer_irqs), cnt);
        if irq_num == 214 {
            write_mmio(DUALTIMER0_INTCLR, 0xFFFF_FFFF);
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
        write_volatile(addr_of_mut!((*st).state), PhyBasebandState::ErrorRecovery as u32);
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
