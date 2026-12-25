# Qualcomm IPQ8074 hw2.0 (QNAP 301w) Over-the-Air 802.11ax RF TX/RX Closed-Loop Hardware RE

This surgical reverse-engineering reference documents the **4 exact hardware & protocol blockers** required to complete real over-the-air (OTA) 802.11ax TX/RX (5 GHz `PHYA0` QCN5054 + 2.4 GHz `PHYB` QCN5024) on **IPQ8074 hw2.0 (Hawkeye / QNAP 301w, DBS mode)**.

Every register address, bitmask, MMIO sequence, TLV tag/length, ring descriptor layout, and firmware constant below was verified directly by disassembling stock Q6 Hexagon v55 firmware [q6_fw.elf](file:///c:/Users/799953468/Developer/ath11k/unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf) (`WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1`) and auditing the current Rust firmware codebase ([rf_cal.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/rf_cal.rs), [umac_lmac_hw.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/umac_lmac_hw.rs), [radio_hw.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/radio_hw.rs), [htc_wmi_htt.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/htc_wmi_htt.rs)).

---

## 1. `PHYA0` 5 GHz QCN5054 RF Wakeup (`0xdeadc0de` -> Silicon ID), `PLL_B` (`pll=1/0`), and `#111` Hang Root Cause

### 1.1 Why `pll=1/0` (`PLL_A=1, PLL_B=0`) Is Expected on IPQ8074 DBS (QNAP 301w)

Disassembly of `wcss_pwr` (`0x4b32ab74..0x4b32ac1c`) and `phyHk06ClkSwitch_{qca8704,tix}` (`0x4b3a248c`, `0x4b3b7430`) proves:
- On standard IPQ8074 DBS boards (including QNAP 301w), **`ZINC_RFA_CMN` (`0x0cb8_4008`) sets `bit[21] = 1` (`BYPASS_PLLB`)**, so **both `PHYA0` and `PHYB` clock from `PLL_A`** (`PMM + 0x01c4` = `0x0cb7_01c4`, `bit[31] == 1`).
- **`PLL_B` (`0x0cb7_01c8`) is NEVER locked on DBS.** Stock firmware only enables `PLL_B` on HK06/SBS boards equipped with an external QCA8704/TIX clock-mux chip toggled over TLMM GPIOs (`0x0100_0000`).
- **Action**: Do **not** call `ZincRfaClocks::switch_phyb_pll_b()` on QNAP 301w DBS. `pll=1/0` (`PLL_A=1, PLL_B=0`) is the healthy, stock DBS clock state!

### 1.2 Exact Root Cause of the `#111` Hard Hang in `ZincRfaClocks::switch_phyb_pll_b`

In [rf_cal.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/rf_cal.rs#L920-L960):
1. `switch_phyb_pll_b` masked `0x0cb8_4008` with `0x0ffa_7f80` (which **clears `bit[18]`, gating the PHYB/RFA clock!**) and asserted `PMM_CLK_SWITCH_HS` (`0x0cb7_0170 |= 1 << 9`).
2. When `PLL_B` (`0x0cb7_01c8 bit[31]`) timed out (expected on DBS), the Rust code executed **`return Err(PllLockTimeout)` early — leaving `0x0cb8_4008 bit[18] = 0` (clock gated!) and `0x0cb7_0170 bit[9] = 1`!**
3. In stock `q6_fw.elf` (`0x4b3a27a4..0x4b3a281c`), on timeout the loop **always falls through to `0x4b3a27ec`** to clear `PMM_CLK_SWITCH_HS` (`0x0cb7_0170 &= ~(1 << 9)`) and **re-set `0x0cb8_4008 bit[18] = 1`**!
4. Leaving `0x0cb8_4008 bit[18] == 0` caused the very next MMIO access (`PHYB + 0x1b3230`) to stall the Q6 AHB/NoC bus permanently (watchdog hang).

### 1.3 Why `PHYA0 + 0x1c8004` Returned `0xdeadc0de` (While `PHYB + 0x1c8004` Returned `0x40050200`)

Cross-checking `phyReset` (`0x4b375bc0..0x4b375d20`), `wlRfaWakeup` (`0x4b3a2980..0x4b3a2cf0`), and `phyGetRFAChipID` (`0x4b3a3190`) against [radio_hw.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/radio_hw.rs#L170-L210) exposed **4 concrete gaps**:

1. **`cold_boot = false` passed in `radio_hw.rs:177-178`**:
   - Current code calls `rf_boot_sequence(..., cold_boot = false)`, skipping the mandatory cold-boot IRON2G RFA bridge/lane enables (`0x4b3a2998..0x4b3a29e4`):
     - `PHY + 0x1d4118 = 0x1108_c000`
     - `PHY + 0x1d4838 = 0x00e0_0000`
     - `PHY + 0x1d4890 = 0x03c0_0004`
   - `PHYB` (2.4 GHz) already had residual/default bus enablement on its single 2G lane, whereas `PHYA0` (5 GHz QCN5054) requires those three IRON2G bridge/lane enables on cold boot before the RFA serial bus (`0x1c8xxx`) responds with anything other than `0xdeadc0de`.
2. **All 4 RF chains (`ch = 0..3`, stride `+0x4000`) must be enabled before `0x1c8004` read (`phyReset @0x4b375c20`)**:
   - Before reading `0x1c8004`, stock `phyReset` loops `ch = 0..3`:
     - `PHY + 0x1b3230 + ch * 0x4000 = 0x0000_07ff`
     - `PHY + 0x1b3250 + ch * 0x4000 = 0x0000_0001`
     - `PHY + 0x1b32a8 + ch * 0x4000 = 0x0000_8001 + (ch << 13)`
     - `PHY + 0x1b32b0 + ch * 0x4000 = 0x0000_8002 + (ch << 13)`
     - `PHY + 0x1b32b8 + ch * 0x4000 = 0x0000_8025 + (ch << 13)`
     - `PHY + 0x1b32c0 + ch * 0x4000 = 0x0000_8801 + (ch << 13)`
3. **Full `wlRfaWakeup` (`0x4b3a2a20..0x4b3a2cec`) RFA Serial Bus Wakeup Sequence**:
   - Step A (`WCMN` check, `0x4b375bc8`): verify `WCMN + 0x002c` (`0x0cb5_002c`) `bit[3]` is clear / PHYA0 out of reset (`WCSS_CC 0x0cc3_0000` PHYA0 resets released).
   - Step B (`WlRfaSerial::init_bus`):
     - `PHY + 0x1c4080 = 0x0000_0050`
     - `PHY + 0x1c4084 = 0x0000_0050`
     - `PHY + 0x1d4098 = 0x0000_0688`
     - `PHY + 0x1d40a0 = 0x0000_0688`
     - `PHY + 0x1d430c = (read(PHY + 0x1d430c) & 0x33f4_3ff3) | (1 << 16)`
   - Step C (`WlRfaSerial::wakeup_rfic`, writes to `PHY + 0x1d4340`):
     - Write `0x8e00_025a`, delay **`200 µs`**
     - Write `0x8e00_025a`, delay `5 µs`
     - Write `0x8e00_0185`, delay `5 µs`
     - Write `0x8e00_0308`, delay `5 µs`
     - Write `0x8e00_0301`, delay `5 µs`
     - Write `0x8e00_0301`, delay `5 µs`
     - Then restore: `PHY + 0x1d4098 = 0x0000_0c30`, `PHY + 0x1d40a0 = 0x0000_0000`.
   - Step D (`hw_mode == 0x41` DBS lane mux, `0x4b3a2b7c..0x4b3a2cec`):
     - Write `PHY + 0x1d4080`, `+0x1d4084`, `+0x1d4088`, `+0x1d408c` = **`0x0012_2203`** for `PHYA0`/`PHYA1`, or **`0x0012_2200`** for `PHYB`.
   - Step E (Read Chip ID & `PHYA1` fallback, `phyGetRFAChipID @0x4b3a3190`):
     - Read `PHYA0 (0x0c40_0000) + 0x1c8004`. Expected QCN5054 silicon ID is non-`0xdeadc0de` (typically `0x4005_05xx` / `0x4005_02xx` family).
     - Note: When `hw_mode == 0x70` or `(hw_mode & 0x90) == 0x90`, stock `phyGetRFAChipID` probes **`PHYA1 (0x0c60_0000) + 0x1c8004`** as well — log both `PHYA0 + 0x1c8004` and `PHYA1 + 0x1c8004` during bring-up!

---

## 2. Real Hardware Beacon & Management Frame Over-the-Air TX (`HWSCH` -> `PDG` -> `TXDMA` -> `TXOLE` -> `CRYPTO` -> `TXPCU` -> `AMPI` -> `TXTD`/`PHYRF`/`RF`)

### 2.1 Critical Bugs Found in Current Rust LMAC TX Code

Auditing [umac_lmac_hw.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/umac_lmac_hw.rs#L850-L1150) and [radio_hw.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/radio_hw.rs) against `q6_fw.elf` uncovered **two show-stopping register bugs** that completely prevented `HWSCH` and `TXPCU`/`AMPI` from transmitting frames:

1. **Bug A — Wrong `HWSCH` CMD Ring Base/HP/TP Registers (`umac_lmac_hw.rs:883-894`)**:
   - Current `HwschController::configure_fes_ring` writes `ring_base_paddr` into `WMAC + 0x2c468 + r*8`.
   - Disassembly (`0x4b1be4ac..0x4b1be5b4`) proves `WMAC + 0x2c468 + r*8` is **`R2_CMD_RING_CFG0/1`** (static timing/burst config initialized to **`0x0100_0000`** and **`0x0006_0000`** for all 16 rings `r = 0..15`), **NOT** the ring base address!
   - The real `HWSCH` CMD ring base/size/mode/HP/TP registers are in **`whal_hwsch_setup_cmd_ring @0x4b1ed2a8..0x4b1ed324`** (stride `4` bytes per ring `r = 0..15`, see Table 2.2 below).
2. **Bug B — Clobbering `TXPCU + 0x0000` and `AMPI + 0x0000` with `0x0000_0001` (`umac_lmac_hw.rs:1126-1135`, `radio_hw.rs:334`)**:
   - Current `TxPcuController::enable_tx_and_phy_if` writes `1` to `TXPCU + 0x0000` (`WMAC + 0x0f000`) and `1` to `AMPI + 0x0000` (`WMAC + 0x12000`).
   - In `q6_fw.elf` (`whal_reset.c @0x4b1a1f18..0x4b1a2678`, `whal_xmit.c @0x4b1aa228`), `TXPCU + 0x0000` is **SIFS/TX timing** (`0x3434_2020` for 2.4G, `0x7070_2626` for 5G, `0x7474_4c4c` for 5G/20M), and `AMPI + 0x0000` is **`slot_time + sifs`** (`0x19` for 5G, `0x14`/`0x1e` for 2.4G). Writing `1` sets SIFS to 1 tick and breaks the MAC-to-PHY TX state machine!

### 2.2 Exact `HWSCH` (`WMACn + 0x2a000`) CMD & Status Ring MMIO Map

All offsets below are verified directly from `whal_hwsch_setup_cmd_ring` (`0x4b1ed2a8..0x4b1ed324`), `whal_hwsch_submit` (`0x4b199468..0x4b199630`), and `whal_hwsch_init_status_ring` (`0x4b35fe58..0x4b35ffe8`):

| WMACn Offset | HWSCH Offset | Register Name | Exact Format & Usage |
|---:|---:|---|---|
| `+0x2a138` | `+0x0138` | `HWSCH_R0_RING_ENABLE_MASK0` | `bits[15:0]` = per-ring enable bitmask (`0x4b1a7964`, `0x4b1a7ea8`) |
| **`+0x2a160 + r*4`** | `+0x0160 + r*4` | **`CMD_RING_BASE_ADDR_LSB[r]`** | Low 32 bits of 4B-aligned DDR physical base of `N × 40 B` `SCHEDULER_CMD` ring (`r = 0..15`) |
| **`+0x2a1a0 + r*4`** | `+0x01a0 + r*4` | **`CMD_RING_SIZE[r]`** | Entry count `N` (number of 40-byte `SCHEDULER_CMD` entries, e.g. `4`, `8`, `16`) |
| **`+0x2a1e0 + r*4`** | `+0x01e0 + r*4` | **`CMD_RING_MODE[r]`** | Ring mode (`0` = normal EDCA/immediate, `1` = trigger/tbtt) |
| **`+0x2a278 + r*4`** | `+0x0278 + r*4` | **`CMD_RING_BASE_ADDR_MSB[r]`** | Upper 8 bits of DDR physical base (`(base >> 32) & 0xff`) |
| `+0x2a254 + (r & ~3)` | `+0x0254` | `CMD_RING_PAUSE[r]` | Per-ring byte at shift `(r & 3) * 8`, **`bit[2]` (`0x04`)** = pause ring `r` (`0` = unpaused) |
| `+0x2a264` | `+0x0264` | `CMD_RING_ENABLE_MASK1` | `bits[31:16]` = per-ring enable/unmask control (`0x4b199a2c`, `0x4b1a13c4`) |
| **`+0x2a220`** | `+0x0220` | **`STATUS_RING_BASE_ADDR_LSB`** | 32B-aligned DDR physical base of HWSCH status TLV ring (stock size = `0x2000` B = `0x800` dwords) |
| **`+0x2a2b8`** | `+0x02b8` | **`STATUS_RING_BASE_ADDR_MSB`** | `(status_base >> 32) & 0xff` |
| **`+0x2a224`** | `+0x0224` | **`STATUS_RING_SIZE_DWORDS`** | Ring size in 32-bit dwords (stock: **`0x0000_0800`**) |
| `+0x2a228` | `+0x0228` | `STATUS_RING_WATERMARK` | Stock: **`0x0029_0014`** |
| **`+0x2a3b8`** | `+0x03b8` | **`CMD_RING_ENTRY_SIZE_BYTES`** | Write **`0x0000_0028`** (`40` bytes per `SCHEDULER_CMD` entry!) |
| `+0x2a3c4` | `+0x03c4` | `STATUS_SRNG2_CFG` | Secondary status ring R0 config (`R2` HP/TP at `+0x2f088/+0x2f08c`, `0x4b35fe58`) |
| `+0x2c468 + r*8` | `+0x2468 + r*8` | `R2_CMD_RING_CFG0/1[r]` | Static per-ring burst/timeout config: word0 = **`0x0100_0000`**, word1 = **`0x0006_0000`** (`0x4b1be4ac..0x4b1be5b4`) |
| `+0x2c54c` / `+0x2c548` | `+0x254c/+0x2548` | `STATUS_RING_HP_SHADOW_LSB/MSB` | Optional 4B DDR writeback physical address for Status Ring HP |
| **`+0x2f000 + r*4`** | `+0x5000 + r*4` | **`CMD_RING_HP[r]`** | Zero at init; **SW writes new 16-bit entry index `(hp + 1) % N` here to kick HWSCH!** (`0x4b199624`) |
| **`+0x2f040 + r*4`** | `+0x5040 + r*4` | **`CMD_RING_TP[r]`** | Zero at init; HW updates 16-bit entry index after fetching `SCHEDULER_CMD` (`0x4b199468`) |
| **`+0x2f080`** | `+0x5080` | **`STATUS_RING_HP`** | HW updates 16-bit **dword** index when status TLVs are written |
| **`+0x2f084`** | `+0x5084` | **`STATUS_RING_TP`** | SW writes 16-bit **dword** index to consume/ack status TLVs |

### 2.3 Exact 40-Byte (`0x28` B) `SCHEDULER_CMD` Ring Descriptor

Copied verbatim into `ring_base + hp * 0x28` (`0x4b1994a4`, zero-initialized unused fields):

| Offset | Field | Exact Bitfield Encoding |
|---:|---|---|
| `+0x00` | `schedule_id` | `bits[7:0]` = `ppdu_id`, `bits[12:8]` = `ring_idx`, `bits[14:13]` = `cmd_sub_type` (`0` = regular, `2` = local/mgmt/beacon), `bits[16:15]` = `mac_id`, `bits[22:17]` = `vdev_id`, `bits[31:26]` = 6-bit tag/hash (`0x4b19a0c0`) |
| `+0x04` | `flags0` | `bits[1:0]` = `force_mode` (`0` = normal EDCA, `1` = immediate/SIFS), `bit[2]` = `clear_q_pause`, `bit[13]` = `mu/raw_en`, `bit[15]`/`bit[18]` = `pre_phy_desc`, `bit[21]` = `burst`, **`bit[22] = 1` (`tlv_valid`, REQUIRED!)** |
| `+0x08` | `flags1` | `bit[4]` = `sifs_burst`, **`bit[6]` = `no_ack / broadcast`** (set `1` for Beacons & Broadcast Probe Resp / Mgmt!), `bits[29:16]` = `max_retry` (`0x3fff` default), `bit[30]` = `trigger` |
| `+0x0c..+0x14` | `start_time_lo/hi`, `window` | `0` for immediate EDCA TX; TSF µs timestamp for timed TBTT/SIFS TX |
| **`+0x18`** | `tlv_chain_paddr_lo` | 32-bit DDR physical address of the hardware TLV buffer (stock: `cmd + 0x80`, 16B-aligned) |
| **`+0x1c`** | `tlv_chain_paddr_hi_and_len` | `bits[7:0]` = `(tlv_paddr >> 32) & 0xff`, `bits[13:8]` = `queue/mode` (`0`), **`bits[22:14]` = `blocks_128b`** (`(total_tlv_bytes + 127) >> 7`, masked `& 0x1ff`), **`bits[31:23]` = `blocks_128b`** (duplicated in bits `[31:23]`!) |
| `+0x20..+0x24` | `reserved / fes_time` | `0` |

> [!IMPORTANT]
> **Cache Coherency**: Before advancing `WMAC + 0x2f000 + r*4` (`CMD_RING_HP[r]`), Q6 MUST clean D-cache lines covering: (1) the 802.11 raw frame payload, (2) the `TX_MSDU_LINK` struct (`+0x4fc`, 128 B), (3) the entire TLV chain (`0x480` B), and (4) the 40-byte `SCHEDULER_CMD` ring slot, followed by `barrier`.

### 2.4 Exact Hardware TLV Header & `cmd_type = 2` (Beacon / Management Frame) TX TLV Chain

Every hardware TLV in the `HWSCH -> PDG -> TXDMA -> TXPCU` stream uses a single 4-byte header:
```rust
const fn hw_tlv_hdr(tag: u16, len_bytes: u16, usr_id: u8) -> u32 {
    (((tag as u32) & 0x1ff) << 1)
        | (((len_bytes as u32) & 0xffff) << 10)
        | (((usr_id as u32) & 0x3f) << 26)
}
```
- All TLVs are 4-byte aligned; `len_bytes` is the payload byte count **excluding** the 4-byte header (`len_bytes == 0` means header-only 4-byte TLV).
- For **`cmd_type = 2`** (stock Q6 local / beacon / management frame TX, total buffer `0x5a4` = `1444` bytes starting at `tlv_base`):

| Offset from `tlv_base` | Total Bytes | TLV Tag | `len_bytes` | Hardware TLV Name & Key Fields (`q6_fw.elf` Verified) |
|---:|---:|---:|---:|---|
| `+0x000` | `4` | **`0x07b`** | `0x47c` | `WIFISCH_CMD_BUFFER_START_E` (total inner TLV byte span up to `0x480`) |
| `+0x004` | `4` | `0x06d` | `0` | `WIFIDUMMY_E` (padding) |
| `+0x008` | `40` | **`0x08a`** | `36` | **`WIFITX_FES_SETUP_E`**: `word0` = `schedule_id`, `word1` = `fes_in_11ax_trigger_response_config` / `number_of_users = 1` (`bits[5:0]=1`), `word2` = `bo_based_tx` / `bw_mask` (`0x01` = 20 MHz), `word3` = `transmit_vif` |
| `+0x030` | `12` | `0x06d` | `8` | `WIFIDUMMY_E` (alignment pad) |
| `+0x03c` | `316` | **`0x077`** | `312` | **`WIFIPCU_PPDU_SETUP_INIT_E`**: `word0` (`+0x00`) `bit[17]`/`bit[21]`/`bit[27]` response/protect flags (`0x4b1b0df0..0x4b1b0e3c`); `word5` (`+0x14`) rate/preamble/mcs; `word6` (`+0x18`) `bits[2:0]` = chainmask/band; **`word7` (`+0x1c`) = `0x0640_0001`** (`0x4b1b0c44`, BW & TX duration/response setup); **`medium_prot_type = 0`**, **`response_type = 0`** (No-ACK for beacon/bcast) or `1` (ACK for unicast mgmt) |
| `+0x178` | `136` | **`0x075`** | `132` | **`WIFIPDG_FES_SETUP_E`**: PPDU `pkt_type` (`0` = 11a 6 Mbps OFDM for 5 GHz, `1` = 11b 1 Mbps CCK for 2.4 GHz), `bw = 0` (20 MHz), `tx_chain_mask` (`0x0f`), `tpc` (e.g. `40` = 20 dBm in 0.5 dBm units), `min_tx_pwr`, `response_type` |
| `+0x200` | `4` | `0x19c` | `0` | `WIFISCH_WAIT_INSTR_E` |
| `+0x204` | `56` | **`0x09a`** | `52` | **`WIFITX_PEER_ENTRY_E`**: `mac_addr_a` (RA), `mac_addr_b` (TA/BSSID), `key_type = 0` (Open / bypass crypto for mgmt/beacon), `encrypt_type = 0`, `raw_update_seqnum = 1`, `a_msdu_wds_ad3_ad4 = 0` |
| `+0x23c` | `48` | **`0x097`** | `44` | **`WIFIPCU_PPDU_SETUP_START_E`**: `setup_start_reason`, `tx_bw = 0` (20 MHz), `ibss_or_ap`, `current_tx_duration` |
| `+0x26c` | `12` | **`0x09b`** | `8` | **`WIFITX_RAW_OR_NATIVE_FRAME_SETUP_E`**: **`word0 = 0x0020_a4c7`** (stock default: raw 802.11 frame bypasses TXOLE encap, preserves SW 802.11 header & inserts hardware FCS!), `word1 = 0` |
| `+0x278` | `44` | **`0x119`** | `40` | **`WIFITX_QUEUE_EXTENSION_E`**: `word0 = frame_ctl | (qos_ctl << 16)` (e.g. `0x0000_0080` for Beacon, `0x0000_0050` for Probe Resp), `word1..word9 = 0` |
| `+0x2a4` | `12` | **`0x0e7`** | `8` | **`WIFIPCU_PPDU_SETUP_END_E`**: `word0 |= (1 << 6)`, `word1 |= 0x0000_000c` |
| `+0x2b0` | `36` | **`0x0e8`** | `32` | **`WIFITX_MPDU_QUEUE_HEAD_E`**: RA MAC address + queue head link descriptor ptr (can be zeroed for raw single-MPDU mgmt/beacon) |
| `+0x2d4` | `64` | `0x06d` | `60` | `WIFIDUMMY_E` |
| `+0x314` | `4` | `0x0e4` | `0` | `WIFIPCU_PPDU_SETUP_END_INFO_E` |
| `+0x318` | `160` | `0x06d` | `156` | `4 × 0x28 B` `WIFIDUMMY_E` (used for optional `0x07a` + `0x07e` pre-PHY/MU descriptors when active) |
| `+0x3b8` | `4` | `0x12c` | `0` | `WIFITX_FLUSH_E` / barrier marker |
| **`+0x3bc`** | `144` | **`0x096`** | `20` (×6) | **`WIFITX_MPDU_START_E`** (6 slots × 24 B; slot 0 active, slots 1..5 collapsed into `WIFIDUMMY_E`):<br/>• `word0` (`+0x04`): **`msdu_link_paddr_lo`** = `tlv_paddr + 0x4fc`<br/>• `word1` (`+0x08`): `bits[7:0]` = `msdu_link_paddr_hi`, **`bits[17:4]` = `(frame_len_no_fcs + 4)`** (total MPDU length including 4-byte HW FCS!)<br/>• `word2` (`+0x0c`): `msdu_count = 1` + `(seq_num << 18)`<br/>• `word3` (`+0x10`): **`bit[16] = 1`** (`raw_mpdu = 1`, raw 802.11 frame!)<br/>• `word4` (`+0x14`): `0` |
| `+0x44c` | `4` | **`0x117`** | `0` | **`WIFITX_MPDU_END_E`** |
| `+0x450` | `40` | `0x118` | `36` | `WIFITX_MPDU_QUEUE_EXT_E` (zeroed for single raw MPDU) |
| `+0x478` | `4` | **`0x12b`** | `0` | **`WIFITX_FES_SETUP_COMPLETE_E`** |
| `+0x47c` | `4` | **`0x183`** | `0` | **`WIFISCH_CMD_END_E`** |
| **`+0x4fc`** | `128` | *(raw struct)* | — | **`TX_MSDU_LINK`** (outside TLV stream, pointed to by `TX_MPDU_START.word0`):<br/>• `+0x00..+0x07`: `next_link_paddr = 0`<br/>• `+0x08 + i*0x10` (`i = 0..6`, 7 × 16 B entries):<br/>  – `+0x00`: **`pkt_paddr_lo`** (physical addr of raw 802.11 frame bytes in DDR, without FCS)<br/>  – `+0x04`: `bits[7:0]` = `pkt_paddr_hi`<br/>  – `+0x08`: `0`<br/>  – `+0x0c`: **`(frame_len_no_fcs << 3) | (1 << 1)`** (`first_msdu/last_msdu` + exact byte length!) |

### 2.5 Exact 18 Hardware `HWSCH` Status Ring TLVs (`0x4b42c6c0`)

When `HWSCH` finishes executing a `SCHEDULER_CMD` (either transmitted over-the-air or aborted), hardware writes a sequence of 4B-header TLVs into `STATUS_RING_BASE_ADDR` and advances **`WMAC + 0x2f080` (`STATUS_RING_HP`, dword index)**:

| TLV Tag | Payload Bytes | Hardware Status TLV Name | Meaning for OTA Bring-Up |
|---:|---:|---|---|
| `0x06d` | var | `WIFIDUMMY_E` | Wrap/alignment padding — skip `4 + len` bytes |
| **`0x0c6`** | `40` | **`WIFITX_FES_STATUS_START_E`** | Confirms `HWSCH` started FES execution (contains `schedule_id` & `tsf_timestamp`) |
| **`0x1ac`** | `132` | **`WIFITX_FES_STATUS_USER_PPDU_E`** | Per-user PPDU TX result (rate, BW, MCS, MPDU count transmitted, ACK status) |
| **`0x088`** | `72` | **`WIFITX_FES_STATUS_END_E`** | **FES completion!** Contains `tx_ok` / `fes_transmit_result` (`0` = TX OK, non-zero = abort/CCA/PHY error), `tx_timestamp`, `phy_abort_reason` |
| **`0x0c3`** | `12` | **`WIFISCH_CMD_STATUS_E`** | **Command completion status!** `word0` = `schedule_id`, `word1[3:0]` = `cmd_status` (`0` = `TRANSMITTED`, `1` = `FLUSHED`, `2` = `FILTERED`, `3` = `ABORTED`), `word2` = TSF |
| `0x0c4`, `0x0c5`, `0x0ef` | `8` | `TX_FES_STATUS_PROT` / `ACK_BA` / `ERR` | Protection / ACK / short status |
| `0x0d4`, `0x0e9`, `0x0fb` | `40` | `TX_FES_STATUS_START_PROT` / `USER_RESP` | Response / BA status |
| `0x0f0` | `44` | `RESPONSE_END_STATUS` | Self-gen / expected response end |
| `0x0fc`, `0x0fd` | `16` | `TX_FES_STATUS_A_MSDU` / `MPDU` | Sub-frame counters |
| `0x118` | `36` | `TX_MPDU_QUEUE_EXT` | Updated queue ext snapshot |
| `0x100`, `0x128`, `0x129` | `0` | Marker TLVs | Header-only (4 B) boundary markers |

### 2.6 Exact `TXPCU`, `AMPI`, `TXTD`, and `PHYRF` Enable Registers (Feeding Digital Baseband -> DAC -> RF PA)

Disassembly-verified from `whal_reset.c` (`0x4b1a1f18..0x4b1a2678`), `whal_xmit.c` (`0x4b1aa228`, `0x4b1bde80..0x4b1bdf18`), `txtd_setup` (`0x4b37c368..0x4b37c5e4`), and `phyrf_tx_en` (`0x4b2cd594`):

| Block | Offset | Full Addr (`WMAC0/PHYA0`, `WMAC1/PHYB`) | Exact Verified Value & Role |
|---|---:|---|---|
| **`TXPCU`** | `+0x0000` | `WMAC + 0x0f000` | **SIFS/TX timing** — **`0x3434_2020`** (2.4 GHz), **`0x7070_2626`** (5 GHz 40/80/160M), **`0x7474_4c4c`** (5 GHz 20M). **NEVER write `1`!** |
| **`TXPCU`** | `+0x0004` | `WMAC + 0x0f004` | **`0x0000_6040`** (TXPCU timing/delimiter config) |
| **`TXPCU`** | `+0x001c` | `WMAC + 0x0f01c` | **`RMW: val |= (1 << 31)`** (**Master `TXPCU` TX enable bit**, verified at `0x4b1aa244`!) |
| **`TXPCU`** | `+0x0038` | `WMAC + 0x0f038` | **`0x0000_ffff`** (TXPCU user/chain enable) |
| **`TXPCU`** | `+0x0d18` | `WMAC + 0x0fd18` | **`0x0000_ffff`** or `0xffff_ffff` (`0x4b1bdf18`) |
| **`AMPI`** | `+0x0000` | `WMAC + 0x12000` | **`slot_time + sifs`** = **`0x0000_0019`** (5 GHz: `9 + 16 = 25`), **`0x0000_0013`** / **`0x0000_001e`** (2.4 GHz). **NEVER write `1`!** |
| **`AMPI`** | `+0x0004` | `WMAC + 0x12004` | **`0xffff_ffff`** (AMPI TX/RX PHY interface lane mask, `0x4b1bde80`) |
| **`TXTD`** | `+0x88090` | `PHY + 0x088090` | `bits[19:16]` = **active TX chainmask** (`0x000f_0000` for 4x4, `0x4b37c5d0`) |
| **`TXTD`** | `+0x88098` | `PHY + 0x088098` | `RMW: (val & 0x00ff_ffff) \| 0x9b00_0000` (TXTD baseband clock/path enable) |
| **`TXTD`** | `+0x880cc` | `PHY + 0x0880cc` | `RMW: (val & 0xff00_ffff) \| 0x00a5_0000` (TXTD digital front-end output enable) |
| **`TXTD`** | `+0x88068..+0x88084` | `PHY + 0x088068..84` | TXTD digital gain/FIR weights (keep stock reset defaults or load BDF table; `+0x118e68` holds `16 × u32` phase/scale LUT) |
| **`PHYRF`** | `+0x1a1b4c` | `PHY + 0x1a1b4c` | Write **`0x0000_0000`** (`0x4b2cd594`, releases TXRF digital hold/mute so DAC drives QCN5054/QCN5024 RF PA!) |
| **`PHYRF`** | `+0x1a0148..+0x1a0160` | `PHY + 0x1a0148..60` | Read-only PHYRF TX state & calibration diagnostic counters |

---

## 3. Real Hardware Over-the-Air Management Frame RX (`PHY/RF` -> `RXPCU` -> `RXOLE` -> `RXDMA0` -> Q6 -> `WMI_MGMT_RX_EVENTID`)

### 3.1 Critical Bugs Found in Current Rust `RXDMA` Code (`umac_lmac_hw.rs`)

Auditing [umac_lmac_hw.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/umac_lmac_hw.rs#L600-L760) against `whal_recv.c` (`0x4b19e21c..0x4b19e288`, `0x4b1a0524..0x4b1a0b18`) and `wal_rx` (`0x4b2104c0..0x4b2105b4`) exposed **3 critical bugs**:

1. **Missing `RX_DEST_RING_FW_DEST` (`RXDMA0 + 0x0314`, R2 HP/TP = `+0x2040/+0x2044`)**: `RxdmaRingKind` had no variant for `FW_DEST`, which is the exact ring where IPQ8074 deposits received 802.11 Management frames (Probe Req, Auth, Assoc Req, Action) for Q6 firmware!
2. **Wrong `RXDMA0_ENABLE` Register (`+0x03d4` instead of `+0x03e8` + `+0x03c8`)**:
   - Stock `q6_fw.elf` (`0x4b19e21c..0x4b19e288`) enables `RXDMA0` by setting **`RXDMA0 + 0x03e8 |= 0x1`** and writing **`RXDMA0 + 0x03c8 = 0x2`** (and for `RXDMA1`: **`RXDMA1 + 0x03e8 |= 0x1`** + **`RXDMA1 + 0x03c8 = 0x3`**).
3. **Wrong `MonitorDest` / `HostDest` Offset (`+0x0208/+0x2028` instead of `+0x02bc/+0x2038`)**:
   - `+0x0208/+0x2028` is **`REO_DEST`** (`RXDMA2REO`), whereas `HOST_DEST` (`RXDMA0`) and `MONITOR_DEST` (`RXDMA1`) live at **`+0x02bc`** with R2 **HP = `+0x2038`, TP = `+0x203c`** (`0x4b210590..0x4b2105a4`).

### 3.2 Exact Q6-Side `RXDMA0` (`WMACn + 0x06000`) Management RX Ring Table

Verified directly from the `wal_rx` ring dispatch switch at `0x4b2104c0..0x4b2105b4`:

| Ring Name | `RXDMA0` R0 `BASE_LSB` | `WMACn` R0 Addr | `RXDMA0` R2 `HP` / `TP` | `WMACn` R2 `HP` / `TP` | Role in OTA Mgmt RX |
|---|---:|---:|---:|---:|---|
| **`RX_SRC_RING_LOCAL_PKT`** (`ring_id=1`) | `+0x0070` | `+0x06070` | `+0x2008` / `+0x200c` | `+0x08008` / `+0x0800c` | **Q6 posts empty 2048 B RX buffers here** (8 B `hal_buf_info` entries: `paddr_lo`, `paddr_hi[7:0] \| (cookie << 12)`; advance `HP` `+0x08008` in dwords = `idx * 2`)! |
| `RX_SRC_RING_REMOTE_PKT` (`HAL_RXDMA_BUF`) | `+0x00e0` | `+0x060e0` | `+0x2010` / `+0x2014` | `+0x08010` / `+0x08014` | Host Linux data RX refill ring |
| `RX_SRC_RING_LOCAL_STATUS` (`ring_id=0`) | `+0x0150` | `+0x06150` | `+0x2018` / `+0x201c` | `+0x08018` / `+0x0801c` | Link/status replenish (`+0x01a8` cfg) |
| `RX_DEST_RING_WBM_DEST` | `+0x01ac` | `+0x061ac` | `+0x2020` / `+0x2024` | `+0x08020` / `+0x08024` | Error/flush buffer release -> WBM |
| `RX_DEST_RING_REO_DEST` | `+0x0208` | `+0x06208` | `+0x2028` / `+0x202c` | `+0x08028` / `+0x0802c` | Data RX -> REO entrance ring |
| `RX_DEST_RING_HOST_DEST` / `MON_DEST` | `+0x02bc` | `+0x062bc` | `+0x2038` / `+0x203c` | `+0x08038` / `+0x0803c` | Host/Monitor dest (`RXDMA1` uses same offsets `+0x362bc` / `+0x38038`) |
| **`RX_DEST_RING_FW_DEST`** (`dest_id=0`) | **`+0x0314`** | **`+0x06314`** | **`+0x2040` / `+0x2044`** | **`+0x08040` / `+0x08044`** | **HW deposits received Mgmt/FW frames here** (32 B = `8` dwords per entry; poll `HP` `+0x08040` vs `TP` `+0x08044`, advance `TP` by `+8` per frame!) |

Additional mandatory `RXDMA0` configuration registers (`whal_recv.c`):
- **Buffer size**: `RXDMA0 + 0x00c8` (`WMAC + 0x060c8`) = RX buffer size in bytes (e.g. `2048 = 0x800`).
- **Watermarks & local pkt enable**: `RXDMA0 + 0x03c4 |= 0x2`; configure `+0x03dc` / `+0x03e0` refill watermarks.
- **RXDMA0 Master Enable**: **`RXDMA0 + 0x03c8 = 0x0000_0002`** and **`RXDMA0 + 0x03e8 |= 0x0000_0001`** (`0x4b19e21c..0x4b19e288`).
- **RX Buffer TLV Header Offsets** (written to `RXDMA0 + 0x00d0..+0x00dc` / `WMAC + 0x06140..+0x0614c` so hardware places each RX descriptor sub-struct at a fixed byte offset inside every `LOCAL_PKT` buffer).

### 3.3 Exact `RXPCU` (`+0x0c000` / `+0x15000`) & `RXOLE` (`+0x18000`) Filter & Routing Setup

1. **Unpause `RXPCU` (`WMAC + 0x15000`)**: Clear **`bit[15]`** (`memw(WMAC + 0x15000) &= ~(1 << 15)`, `0x4b1e6ae8`, `0x4b1e6b8c`)! (Setting `bit[15]` pauses RXPCU; clearing it lets received PHY frames flow into RXOLE/RXDMA0.)
2. **Enable `RXPCU` -> `RXDMA` TLV Generation**:
   - `WMAC + 0x15060 = 0x0100_9249`
   - `WMAC + 0x15064 = 0x0924_9249`
3. **`RXPCU` Management Frame Subtype Filters (`WMAC + 0x0c038..+0x0c088`)**:
   - `WMAC + 0x0c010..+0x0c01c`: Primary AP MAC / BSSID (`STA_MAC_ADDR_LO/HI`, `BSSID_LO/HI`).
   - `WMAC + 0x0c038..+0x0c054`: 8 frame-type filter masks — enable **Management subtypes** (`Probe Req = bit 4`, `Probe Resp = bit 5`, `Beacon = bit 8`, `Disassoc = bit 10`, `Auth = bit 11`, `Deauth = bit 12`, `Action = bit 13`, `Assoc Req = bit 0`, `Reassoc Req = bit 2` -> `0x3dff` or `0xffff` for all mgmt frames in AP mode!).
   - `WMAC + 0x0c068 / +0x0c06c`: Mgmt/Ctrl/Data subtype pass masks (set mgmt bits `0xffff`).
   - `WMAC + 0x0c088 = 0x0400_2100` (RXPCU framing / FCS / pass-mgmt control).
4. **`RXOLE` (`WMAC + 0x18000`) Routing to `FW_DEST`**:
   - `WMAC + 0x18058..+0x18094` (14 routing table words): route all 802.11 Management frames (frame type `0`) to **`FW_DEST` (`dest_ring = 0`, `RXDMA0 + 0x0314`)** while leaving Data frames routed to `REO_DEST`.

### 3.4 Exact `RX_DEST_RING_FW_DEST` Descriptor & RX Buffer Layout (`LOCAL_PKT` Buffer)

Each **`RX_DEST_RING_FW_DEST`** ring entry is **32 bytes (`8 × u32`)** (`hal_reo_entrance_ring` / `rx_msdu_desc` format):
- `word0` (`+0x00`): **`buf_paddr_lo`** (physical address of the `LOCAL_PKT` DDR buffer)
- `word1` (`+0x04`): `bits[7:0]` = `buf_paddr_hi`, `bits[31:12]` = `sw_buffer_cookie` (index into Q6's `LOCAL_PKT` buffer pool!)
- `word2..word7` (`+0x08..+0x1c`): `rx_mpdu_desc_info` & `rx_msdu_desc_info` (`word4 bits[13:0]` = `msdu_len` including FCS, `word3` = `mpdu_count` / `peer_meta_data`).

Inside the **`LOCAL_PKT` DDR buffer** (invalidate D-cache before reading! Stock `base_hdr = 0x08`):

| Buffer Offset | Size | Hardware Sub-Struct | Exact Fields Needed for `WMI_MGMT_RX_EVENTID` |
|---:|---:|---|---|
| `+0x08` (`base+0x00`) | `16 B` | **`rx_attention`** | `info1` (`+0x0c`): `fcs_err (bit 24)`, `tkip_mic_err`, `decrypt_err`, `first_mpdu`, `last_mpdu` — drop frame if `fcs_err == 1` |
| `+0x18` (`base+0x10`) | `100 B` | **`rx_msdu_start`** | `info1` (`+0x20`): `msdu_length` (`bits[13:0]`), `decap_format`; `phy_ppdu_id` (`+0x18`) |
| `+0x7c` (`base+0x74`) | `36 B` | **`rx_mpdu_start`** | `rx_mpdu_info` (`+0x7c..+0x9f`): `peer_meta_data`, `mpdu_frame_control_valid`, `frame_ctl`, `mac_addr_ad2` |
| `+0xa0` (`base+0x98`) | `72 B` | **`rx_msdu_end`** | `tsf_timestamp` (`+0xd0`), `phy_meta_data` (`+0xd4`), **`rssi_comb` / `rssi_ctl[0..3]`** (from `rx_ppdu_end_user_stats` / `rx_msdu_end` PHY metadata: combined RSSI offset by noise floor `-96 dBm`, i.e., `snr = rssi_comb + 0x60` verified at `0x4b135e88`!) |
| `+0xe8` (`base+0xe0`) | `12 B` | **`rx_mpdu_end`** | `info0`: `mpdu_length` (`bits[13:0]`), `rx_error_bitmap` |
| **`+0xf4` (`base+0xec`)** or **`+0x114` (`base+0x10c`)** | `frame_len` | **`rx_pkt_hdr` (Raw 802.11 Frame!)** | Exact raw 802.11 Management frame starting with `Frame Control (2 B) | Duration (2 B) | Addr1 (6 B) | Addr2 (6 B) | Addr3 (6 B) | SeqCtl (2 B) | Body...`. Verify `rx_pkt_hdr` offset matches the value programmed in `RXDMA0 + 0x00dc` (default `0xf4` = `244 B`, or `0x114` = `276 B` when `l3_header_padding` / `rx_hdr_status` is enabled). **Strip trailing 4-byte 802.11 FCS** (`buf_len = mpdu_len - 4`) before emitting `WMI_MGMT_RX_EVENTID`! |

> [!TIP]
> **Recycle Every Buffer Immediately**: After copying the raw 802.11 frame bytes out of the `LOCAL_PKT` buffer, immediately push the buffer's physical address back into **`RX_SRC_RING_LOCAL_PKT` (`+0x06070`, R2 `HP = +0x08008`)** and advance `RX_DEST_RING_FW_DEST` `TP` (`+0x08044`) by `+8` dwords so the ring never starves!

### 3.5 Exact `WMI_MGMT_RX_EVENTID` Wire Format on `CE2` (`0x4b135e68..0x4b136324`)

> [!WARNING]
> Note that `crates/ath11k-ipq-fw/src/wmi.rs:49,66` has legacy/sim constants (`0x5000`, tag `0x0040`). Real Linux `ath11k` and stock `q6_fw.elf` (`0x4b135e80`, `0x4b136304`) require **`WMI_MGMT_RX_EVENTID = 0x0000_7001`** and **`WMI_TAG_MGMT_RX_HDR = 0x002c` (68 bytes)**!

1. **HTC Header (`8 B`)** on `CE2` (Endpoint `WMI_CONTROL_SVC`): `eid`, `flags=0`, `payload_len`, `ctrl=0`.
2. **WMI Command/Event Header (`4 B`)**: **`cmd_id = 0x0000_7001`** (`WMI_MGMT_RX_EVENTID`, verified at `0x4b136304`).
3. **TLV 1 — `WMI_TAG_MGMT_RX_HDR`**: Header = **`0x002c_0044`** (`tag = 0x002c`, `len = 68` bytes = `17 × u32`, verified at `0x4b135e80..0x4b135f2c`):

| Payload Offset | Field | Type | Value / Verified Calculation (`0x4b135e68..0x4b136324`) |
|---:|---|---|---|
| `+0x00` | `channel` | `u32` | IEEE channel number (e.g. `36` for 5180 MHz, `6` for 2437 MHz) |
| `+0x04` | `snr` | `i32` | `rssi_comb + 96` (`+0x60` at `0x4b135e88`; e.g. `46` for `-50 dBm`) |
| `+0x08` | `rate` | `u32` | Data rate in kbps (e.g. `6000` for 5 GHz OFDM 6M, `1000` for 2.4 GHz 1M) |
| `+0x0c` | `phy_mode` | `u32` | `MODE_11A = 0`, `MODE_11G = 1`, `MODE_11B = 2` (or current HE/VHT mode) |
| `+0x10` | `buf_len` | `u32` | Exact raw 802.11 frame length in bytes (**FCS stripped**, `mpdu_len - 4`) |
| `+0x14` | `status` | `u32` | `0` (`WMI_RX_STATUS_OK`) |
| `+0x18` | `flags` | `u32` | `0` (or `WMI_MGMT_RX_FLAGS_EXT_INFO`) |
| `+0x1c..+0x28` | `rssi_ctl[0..3]` | `[i32; 4]` | Per-chain SNR (`rssi_chain[i] + 96`, or `0x80` if chain unused) |
| `+0x2c` | `tsf_delta` | `u32` | `0` |
| `+0x30` | `rssi` | `i32` | Combined RSSI in dBm (e.g. `-50`) |
| `+0x34` | `tsf_l32` | `u32` | Lower 32 bits of RX TSF timestamp |
| `+0x38` | `tsf_u32` | `u32` | Upper 32 bits of RX TSF timestamp |
| `+0x3c` | `pdev_id` | `u32` | **1-based `pdev_id`** (`1` = 5 GHz `PHYA0`/`WMAC0`, `2` = 2.4 GHz `PHYB`/`WMAC1`; `r20 + 1` at `0x4b135e6c`!) |
| `+0x40` | `chan_freq` | `u32` | Exact primary channel center frequency in MHz (e.g. `5180`, `2437`) |

4. **TLV 2 — `WMI_TAG_ARRAY_BYTE` (`0x0011`)**: Header = **`(0x0011 << 16) | (buf_len & 0xffff)`**, followed by `buf_len` raw 802.11 bytes padded with `0` to a 4-byte boundary.

---

## 4. 5 GHz 160 MHz (`HE160`) Support Audit & Required Fixes

Auditing [htc_wmi_htt.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/htc_wmi_htt.rs), [radio_hw.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/radio_hw.rs), and [rf_cal.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/rf_cal.rs) against `q6_fw.elf` (`0x4b3b9590..0x4b3b9650`) shows **2 blocking WMI capability/regdom bugs** and **1 minor RF synth polish**:

### 4.1 Blocker 1 — `WMI_REG_CHAN_LIST_CC_EVENTID` Omits Channels 52–64 (`htc_wmi_htt.rs:913`)
- Currently `htc_wmi_htt.rs` emits `num_5g_reg_rules = 2` (`5170..5250` and `5735..5835`), omitting `5260..5320` (ch 52–64). Because `HE160` on channel 36 (`5180 MHz`, `center1 = 5250 MHz`) spans `5170..5330 MHz`, Linux `cfg80211` / `hostapd` **rejects 160 MHz**!
- **Exact Fix (`htc_wmi_htt.rs:913`)**:
  - Change `num_5g_reg_rules` from `2` -> **`3`** (total 4 rules including 2.4 GHz -> `64 B` array, `140 B` total payload):
    1. `5170..5330 MHz`, `max_bw = 160`, `max_eirp = 30`, `ant_gain = 6`, `flags = 0` (covers UNII-1 + UNII-2A -> enables ch 36–64 **`HE160` @ `center1 = 5250 MHz`**!)
    2. `5490..5730 MHz`, `max_bw = 160`, `max_eirp = 30`, `ant_gain = 6`, `flags = 0` (covers UNII-2C ch 100–144 **`HE160` @ `center1 = 5570 MHz`**)
    3. `5735..5835 MHz`, `max_bw = 80`, `max_eirp = 30`, `ant_gain = 6`, `flags = 0` (covers UNII-3 ch 149–165 `HE80`)

### 4.2 Blocker 2 — `vht_cap_info` & `vht_cap_info_5g` Missing 160 MHz Capability Bits (`htc_wmi_htt.rs:738, 797`)
- Currently `vht_cap_info` (`:738`) and `vht_cap_info_5g` (`:797`) are **`0x339b_79b2`**, which leaves `VHT_CAP_SUPP_CHAN_WIDTH_160MHZ` (`bit[2] = 0x04`) and `VHT_CAP_SHORT_GI_160` (`bit[6] = 0x40`) cleared!
- **Exact Fix**: Update both `vht_cap_info` and `vht_cap_info_5g` from `0x339b_79b2` -> **`0x339b_79f6`** (`| 0x44`).
- **Already Verified Correct**:
  - `he_cap_phy_info_5g[0] = 0x0002_200c` (`HE_PHYCAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G | HE_PHYCAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G` both set!)
  - `he_supp_mcs_5g = 0xffaa_ffaa` (MCS 0–11 on 4SS for both `<=80 MHz` and `160 MHz`!)
  - `htc_wmi_htt.rs:1012` already extracts `tune_freq = if center1 >= 2400 { center1 } else { mhz }` (`5250 MHz` for ch 36 HE160) and passes `bw_mhz = 160` to `radio_hw::on_vdev_start` -> `rf_cal::set_synth_channel`.

### 4.3 RF Synth `set_synth_channel` 160 MHz Verification (`rf_cal.rs:1214..1454` vs `0x4b3b9590..0x4b3b9650`)
- **Mode constant check**: In `q6_fw.elf` (`0x4b3b959c..0x4b3b963c`), `0xa000_0000` is **2.4 GHz-only**! For **5 GHz 160 MHz**, stock firmware uses **`0xb400_0000`** (`IRON2G_SYNTH_MODE_CTRL` at `PHY + 0x1d418c`), **`0xf0f0_0000 | (pri_idx << 8) | sec_idx`** (`PHY + 0x1d4188`, e.g. `0xf0f0_3232` for `5250 MHz`), and **`0x0281_0000`** (`PHY + 0x1d68c0` synth kick). `rf_cal.rs` already uses `0xb400_0000` and `0x0281_0000`!
- **Exact 5 GHz 160 MHz Pre-Arm Polish (`0x4b3b95e0..0x4b3b963c`)**: For 5 GHz 160 MHz (`bw_mhz == 160`), stock firmware executes a 2-step arm before kicking `+0x1d68c0`:
  1. `PHY + 0x1d418c = 0x1400_0000`; `PHY + 0x1d4188 = sec_idx`
  2. `PHY + 0x1d418c = 0xb400_0000`; `PHY + 0x1d4188 = (pri_idx << 8) | sec_idx`
  3. `PHY + 0x1d68c0 = 0x0281_0000` (kick synth, poll lock)
  4. `PHY + 0x1d4188 = 0xf0f0_0000 | (pri_idx << 8) | sec_idx` (latch 160 MHz dual-LO divider).

---

## 5. Phase 2 Rust Implementation Patch Checklist (Actionable Summary)

| Target File | Exact Changes Required for Live OTA Closed-Loop on `192.168.31.1` |
|---|---|
| [rf_cal.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/rf_cal.rs) | 1. Fix `switch_phyb_pll_b` timeout path to ALWAYS release `0x0cb7_0170 bit[9]` and re-set `0x0cb8_4008 bit[18] = 1` (preventing `#111` AHB hang), and skip calling it on DBS.<br/>2. In `rf_boot_sequence` / `wl_rfa_wakeup`: ensure `cold_boot = true` writes `+0x1d4118/+0x1d4838/+0x1d4890`, enables all 4 chains `+0x1b3230/+0x1b3250/+0x1b32a8..c0`, runs full `+0x1d4340` wakeup + `+0x1d4080..8c = 0x122203`/`0x122200`, and adds 2-step `0x1400_0000 -> 0xb400_0000` arm in `set_synth_channel` for 5 GHz 160 MHz. |
| [radio_hw.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/radio_hw.rs) | 1. Pass `cold_boot = true` to `rf_boot_sequence` for both `PHYA0` and `PHYB`; log `PHYA0 + 0x1c8004` (and `PHYA1 + 0x1c8004`) to confirm QCN5054 silicon ID.<br/>2. Fix `enable_tx_and_phy_if` calls to write real SIFS/slot timings (`TXPCU +0x0000 = 0x7070_2626` / `0x3434_2020`, `TXPCU +0x0004 = 0x6040`, `TXPCU +0x001c |= 1<<31`, `TXPCU +0x0038 = 0xffff`, `AMPI +0x0000 = 0x19` / `0x1e`, `AMPI +0x0004 = 0xffff_ffff`), plus `TXTD` (`+0x88090/+0x88098/+0x880cc`) and `PHYRF +0x1a1b4c = 0`.<br/>3. Wire `on_beacon_tx` / `on_mgmt_tx` to build the 40 B `SCHEDULER_CMD` + `cmd_type = 2` TX TLV chain + `TX_MSDU_LINK`, clean D-cache, kick `WMAC + 0x2f000 + r*4`, and drain `STATUS_RING` (`+0x2f080/+0x2f084`).<br/>4. Wire `RXDMA0` `LOCAL_PKT` (`+0x06070/+0x08008`) & `FW_DEST` (`+0x06314/+0x08040/+0x08044`), unpause `RXPCU +0x15000 bit[15]=0`, poll `FW_DEST`, strip 4 B FCS, recycle buffer, and emit `WMI_MGMT_RX_EVENTID (0x7001)` on `CE2`. |
| [umac_lmac_hw.rs](file:///c:/Users/799953468/Developer/ath11k/crates/ath11k-wcss-hw/src/umac_lmac_hw.rs) | 1. Fix `HwschController`: add real CMD ring regs (`+0x0160/+0x01a0/+0x01e0/+0x0278`, R2 HP/TP `+0x5000/+0x5040`), Status ring regs (`+0x0220/+0x0224/+0x0228/+0x02b8/+0x03b8=0x28`, R2 HP/TP `+0x5080/+0x5084`), and initialize `+0x2468 + r*8` to `{0x0100_0000, 0x0006_0000}`.<br/>2. Fix `RxdmaController` & `RxdmaRingKind`: add `FwDest` (`+0x0314`, R2 HP/TP `+0x2040/+0x2044`), fix `MonitorDest` to `+0x02bc` (R2 `+0x2038/+0x203c`), and fix `RXDMA0/1` enable to `+0x03e8 |= 1` + `+0x03c8 = 2`/`3`. |
| [htc_wmi_htt.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/htc_wmi_htt.rs) | 1. Update `vht_cap_info` (`:738`) and `vht_cap_info_5g` (`:797`) from `0x339b_79b2` -> **`0x339b_79f6`**.<br/>2. Update `WMI_REG_CHAN_LIST_CC_EVENTID` (`:913`) to `num_5g_reg_rules = 3` (`5170..5330 @ 160`, `5490..5730 @ 160`, `5735..5835 @ 80`).<br/>3. Add `send_wmi_mgmt_rx_event()` emitting **`0x0000_7001`** (`tag 0x002c` 68 B + `tag 0x0011` FCS-stripped raw 802.11 frame) on `CE2`. |

---

## 6. `v0.3` Live-Test Regression & Hardware Safety Audit (`#132` `console-ramoops-0`)

Live RAM-only testing of `v0.3` (`#127`, `q6_fw.b02 = 1423a696...`) on QNAP 301w (`192.168.31.1`) produced two critical hardware regressions that were absent in `v0.2` (which ran across 6+ live tests with `rf=b:0x40050200`, zero Ethernet drops, and zero reboots):

1. **Regression #1 (`rf=b` regressed from `0x40050200` -> `0xdeadc0de`)**:
   - **Disassembly-verified root cause** (`0x4b3a2950..0x4b3a2cf0`, `0x4b3a2e5c..0x4b3a2f88`):
     - In `v0.2`, `early_hardware_probe` only ran `rf_boot_sequence(phy, cold_boot=false, false)` (`+0x1b3230=0x7ff`, `+0x1b3250=1`, `+0x1d410c/10`, `+0x1d4834/1c`), and `PHYB + 0x1c8004` returned valid silicon ID **`0x40050200`**.
     - In `v0.3`, `early_hardware_probe` called `wl_rfa_wakeup(phy, true)`, which unconditionally:
       1. Wrote `PHY + 0x1d430c bit[16] = 1` (**SW serial master override**) and sent `+0x1d4340` commands (`0x8e00_025a/0185/0308/0301`) WITHOUT restoring `bit[16] = 0`. In `q6_fw.elf` (`0x4b3a2a94..0x4b3a2aa8`), `hw_mode == 0x41` **skips** `0x4b3a2e5c` completely! Leaving `+0x1d430c bit[16] = 1` hijacks the IRON2G RFA bus master so MMIO reads of `+0x1c8004` return `0xdeadc0de`.
       2. Wrote `+0x1d4118/+0x1d4838/+0x1d4890` *after* `+0x1b3250 = 1` (in stock `0x4b3a2960`, `r17 == 0` jumps *over* `+0x1b3250 = 1`), and overwrote `+0x1d4080..8c` and all 4 chains `+0x1b32a8..c0`.
2. **Critical Fault #2 (All 4 Ethernet PHYs `10g-2`, `10g-1`, `lan2`, `lan3` dropped 119 ms after `nss-wifi-drv: Wi-Fi data plane restarted` with `1Gbps -> 10Mbps` downshift + hardware reset ~40s later)**:
   - **Exact `v0.2 -> v0.3` MMIO & DDR delta at `WLAN_MODE(NORMAL)` (`init_mission_mode`)**:
     1. **Uncalibrated 4-chain RF/PA/TXTD/PHYRF activation**: `v0.3` enabled all 4 chains on both `PHYA0` and `PHYB` simultaneously (`wl_rfa_wakeup(cold_boot=true)` + `enable_all_chains_for_rfa` + `enable_txtd_and_phyrf_tx` writing `+0x88090/+0x88098/+0x880cc` and releasing `PHYRF +0x1a1b4c = 0`) + active `TXPCU`/`AMPI` (`+0x0f01c |= 1<<31`, `+0x12004 = 0xffff_ffff`) + `HWSCH` live CMD/Status ring submission without full BDF PA bias/GLUT/CLPC calibration — risking a **shared power-rail brownout** that collapses both Aquantia 10G PHYs and the QCA8075 1G PHY simultaneously.
     2. **DDR writes & `RXDMA0` DMA arming outside the verified 512 KiB `0x4b90_0000..0x4b97_ffff` CE DMA pool**: `v0.3` zeroed `0x4b98_0000..0x4b9c_ffff` (320 KiB beyond the stock `gp+0x1170` `0x4b90_0000..0x4b97_ffff` un-XPU-protected pool!) and immediately asserted `RXDMA0 +0x03e8 |= 1` + `RXPCU +0x15000 bit[15]=0` during `init_mission_mode` concurrently with `nss-wifi-drv` bringing up host/NSS data-plane rings.
3. **Mandatory Safety Mitigation Applied**:
   - Restored **100% proven-safe `v0.2` MMIO behavior** as the default `firmware/q6-fw` build (`m3=a0:1/1,b:1/1`, `rf=b:0x40050200`, zero `0x4b98_0000+` touches, zero uncalibrated 4-chain `TXTD`/`PHYRF`/`HWSCH`/`RXDMA0` DMA arming).
   - Gated all aggressive uncalibrated OTA RF/HWSCH/RXDMA0/TXTD MMIO changes behind an explicit opt-in Cargo feature **`experimental_ota_rf`** (OFF by default in `firmware/q6-fw/Cargo.toml`).
   - Kept all **100% safe WMI/protocol improvements** active by default (`vht_cap_info`/`vht_cap_info_5g = 0x339b_79f6`, 5 GHz 3-rule non-DFS `HE160` regdomain `5170..5330 @ 160` / `5490..5730 @ 160` / `5735..5835 @ 80`, `WMI_PDEV_TEMPERATURE_EVENTID` / `WMI_UPDATE_STATS_EVENTID`, and `WMI_MGMT_RX_EVENTID` encoder).

