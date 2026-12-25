# IPQ8074 (Hawkeye hw2.0) Safe PHYA0 Wake, Zero-PA Passive RX, and Single-Chain Calibrated TX Reverse Engineering

Every virtual address, register offset, bitfield, and sequencing rule in this document was
extracted directly from stock Qualcomm `unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf`
(`WLAN.HK.2.9.0.1-02146`, Hexagon QDSP6v55) and cross-checked against
`unpacked/IPQ8074/hw2.0/m3_fw/m3_fw.elf` (ARM Cortex-M3 Thumb-2).

This document directly resolves the `#141` live QNAP 301w findings (`rf=a0:0xdeadc0de` vs
`rf=b:0x40050200`) and the `#136` safety audit (`docs/ipq8074-ota-txrx-re.md` Section 6) to define:
1. **Exact Safe `PHYA0` (5 GHz QCN5054) RF Wake** — zero SW serial hijack (`+0x1d430c bit[16] == 0`), zero `PLL_B` / `PHYB_ROOTCLKGEN` disruption.
2. **Exact Zero-PA Passive RX-Only Chain (`safe_passive_rx`)** — zero TX PA enable (`PHYRF +0x1a1b4c` stays muted), 100% NSS-safe FW-owned `RXDMA0` rings (`LOCAL_PKT` + `FW_DEST`), strictly post-`WMI_VDEV_UP`, strictly inside the proven-safe `0x4b94_8000..=0x4b97_ffff` (224 KiB) stock CE DMA pool window.
3. **Exact Single-Chain (`chain 0`) Low-Power (`<= 10 dBm`) BDF-Calibrated TX Audit (`experimental_ota_tx_1chain`)** — gated behind a separate opt-in Cargo feature for Stage 2B after Passive RX is live-proven.

---

## 1. Root Cause of `rf=a0:0xdeadc0de` vs `rf=b:0x40050200` (`#141`)

### 1.1 Cortex-M3 (`m3_fw.elf`) Exclusion Proof
Scanning the entire 320 KiB `m3_fw.elf` binary for `IRON2G`/`RFA` constants (`0x1c8004`, `0x1d4xxx`, `0x0cb8xxxx`) confirms **zero references**. M3 handles only baseband PHY timing/AGC/calibration IPC; the `PHYRF <-> IRON2G` digital RF link and external QCN5054/QCN5024 wake are driven 100% by Q6 `phyDevLib`.

### 1.2 Exact `q6_fw.elf` Call Chain for `hw_mode == 0x41` (IPQ8074 DBS)
Disassembly of `HcaHwComponentTrxIron` (vtables `0x4b4f1f54` / `0x4b4f2e64` / `0x4b500970`) and `phyDevLib` dispatch:

| VA in `q6_fw.elf` | Routine / Dispatch | Verified Behavior |
|---|---|---|
| `0x4b3e85bc..0x4b3e866c` | `HcaHwComponentTrxIron` init | Invokes `phyDevLib` method `0x59` (`rfBootSeq_all`) and `0x5c` (`rfaSupportInit`). |
| `0x4b370f9c -> 0x4b371278 -> 0x4b5283b8 -> 0x4b371900` | Method `0x59` trampoline | Dispatches table index `r3 = 0x1b` -> `0x4b45fdb4[26] = 0x4b3a28dc` (`rfBootSeq_all`). |
| `0x4b3a28dc..0x4b3a290c` | `rfBootSeq_all` | Calls `rfBootSeq(phyId, flag, mode)` (`0x4b3a2910`) three times:<br>- `phyId = 0` (`PHYA0`, `0x0c40_0000`): **`mode = 0` (5 GHz QCN5054)**<br>- `phyId = 2` (`PHYA1`, `0x0c60_0000`): **`mode = 0` (5 GHz QCN5054)**<br>- `phyId = 1` (`PHYB`, `0x0c80_0000`): **`mode = 1` (2.4 GHz QCN5024)** |
| `0x4b3a2910..0x4b3a2a1c` | `rfBootSeq(phyId, flag, mode)` | **CRITICAL DISCOVERY**: `r17` (`mode`) is **band selection (`0 = 5 GHz`, `1 = 2.4 GHz`)**, NOT cold-vs-warm boot! |
| `0x4b3718e8` (`r3 = 0x1e`) -> `0x4b3a2a20..0x4b3a2cf0` | `rfaSupportInit` | Loads `phyRegRfaSupportIni` (`0x4b4e4c08` 2G / `0x4b4e4ce0` 5G), checks `hw_mode = *(u16*)(phyInput + 0x28)`: **ONLY `hw_mode == 0x30/0x31` calls `0x4b3a2e5c` (`+0x1d430c bit[16] = 1`)**. **`hw_mode == 0x41` (IPQ8074 DBS) SKIPS `0x4b3a2e5c` COMPLETELY** and jumps to `0x4b3a2b7c` to program DBS lane mux `+0x1d4080..+0x1d408c`! |
| `0x4b376228..0x4b37631c` & `0x4b375bc8..0x4b375c1c` | `WCMN + 0x002c` (`0x0cb5_002c`) | Per-PHY SW reset bits: `bit[0]` = `PHYA0`, `bit[1]` = `PHYA1`, `bit[2]` = `PHYB`. For 4x4 DBS (`is_sbs == 0`), `PHYA0` also clears `bit[3]` (`&= 0x0007_fff7`). |

### 1.3 Why `PHYB` Returned `0x40050200` While `PHYA0` Returned `0xdeadc0de`
In `v0.2`, `early_hardware_probe` called `rf_boot_sequence(phy, cold_boot=false, alt_lane_mode=false)` on both `PHYA0` and `PHYB`:
- For **`PHYB` (`mode = 1`, 2.4 GHz)**: stock `0x4b3a2950..0x4b3a2a18` executes:
  1. `+0x1b3230 = 0x0000_07ff` (`0x4b3a295c`)
  2. `+0x1b3250 = 0x0000_0001` (`0x4b3a2968`)
  3. `+0x1d410c = 0x87a0_a074` (`0x4b3a297c`)
  4. `+0x1d4110 = 0x75d7_4000` (`0x4b3a2984`)
  5. `+0x1d4834 = 0xaaaa_aaaa` (`0x4b3a2a08`)
  6. `+0x1d481c = 0x0c70_0000` (`0x4b3a2a18`)
  `v0.2` accidentally matched the **exact** 2.4 GHz branch (`mode == 1`), so `PHYB + 0x1c8004` returned `0x40050200`!
- For **`PHYA0` (`mode = 0`, 5 GHz)**: stock `0x4b3a2960` (`if (p0) jump 0x4b3a2998`) **SKIPS** `+0x1b3250 = 1` and **MUST** write three additional QCN5054 5 GHz link/bridge framing registers plus the DBS lane mux:
  1. `+0x1b3230 = 0x0000_07ff` (`0x4b3a295c`) — **NO premature `+0x1b3250 = 1`!**
  2. `+0x1d410c = 0x87a0_a074` (`0x4b3a29b4`)
  3. `+0x1d4110 = 0x75d7_4000` (`0x4b3a29bc`)
  4. **`+0x1d4118 = 0x1108_c000`** (`0x4b3a29c4` — `IRON2G_LINK_CFG_2`, omitted in `v0.2`!)
  5. **`+0x1d4838 = 0x00e0_0000`** (`0x4b3a29dc` — `IRON2G_LANE_EN`, omitted in `v0.2`!)
  6. **`+0x1d4890 = 0x03c0_0004`** (`0x4b3a29e4` — `IRON2G_BRIDGE_FRAME_CTRL`, omitted in `v0.2`!)
  7. `+0x1d4834 = 0xaaaa_aaaa` (`0x4b3a2a08`)
  8. `+0x1d481c = 0x0c70_0000` (`0x4b3a2a18`)
  9. **DBS (`hw_mode == 0x41`) Lane Mux (`0x4b3a2bac..0x4b3a2cec`)**:
     - `PHYA0` (`0x0c40_0000`): `+0x1d4080, +0x1d4084, +0x1d4088, +0x1d408c = 0x0012_2203`
     - `PHYB` (`0x0c80_0000`): `+0x1d4080, +0x1d4084, +0x1d4088, +0x1d408c = 0x0012_2200`

### 1.4 Why `ZINC_RFA_CMN` Clocks Are Already Correct
Scanning the entire `.text` of `q6_fw.elf` for `0x0cb8_xxxx` (`ZINC_RFA_CMN`) yields only 5 `immext` sites:
- `0x4b32abb8` & `0x4b32abc8` (`wcss_pwr` DAC bias + `PLL_A` lock + `PHYB_ROOTCLKGEN` bypass `bit[21]=1, bit[18]=1`), already replicated verbatim in `firmware/q6-fw/src/wcss_pwr.rs`.
- `0x4b3a24e8`, `0x4b3a25c8` (`rfClkSwitch.c`), and `0x4b3b748c` — only invoked for HK06/SBS `PLL_B` switching.
Therefore `pll=1/0` (`PLL_A` locked, `PLL_B` bypassed, `0x0cb8_4008 bit[18] == 1`) is the exact stock DBS steady-state clock configuration.

### 1.5 Exact Safe `PHYA0` + `PHYB` Wake Sequence (`dbs_safe_rfa_wake`)
Implemented in `crates/ath11k-wcss-hw/src/rf_cal.rs::dbs_safe_rfa_wake`:
1. **Deassert per-PHY SW reset in `WCMN + 0x002c` (`0x0cb5_002c`)**:
   - `PHYA0`: clear `bit[0]` (PHYA0 reset) and `bit[3]` (4x4 DBS mode, `is_sbs == 0`) via `val & 0x0007_fff6`.
   - `PHYA1`: clear `bit[1]` (`val & 0x0007_fffd`).
   - `PHYB`: clear `bit[2]` (`val & 0x0007_fffb`).
   - NEVER touch `ZINC_RFA_CMN_PHYB_ROOTCLKGEN` (`0x0cb8_4008`) or `PMM_PLL_B_CTL_STAT` (`0x0cb7_01c8`).
2. **Run band-accurate `rfBootSeq` (`0x4b3a2910..0x4b3a2a1c`)**:
   - `PHYA0` / `PHYA1` (`mode = 0`, 5 GHz): write `+0x1b3230 = 0x7ff` (skip `+0x1b3250`), `+0x1d410c = 0x87a0_a074`, `+0x1d4110 = 0x75d7_4000`, `+0x1d4118 = 0x1108_c000`, `+0x1d4838 = 0x00e0_0000`, `+0x1d4890 = 0x03c0_0004`, `+0x1d4834 = 0xaaaa_aaaa`, `+0x1d481c = 0x0c70_0000`.
   - `PHYB` (`mode = 1`, 2.4 GHz): write `+0x1b3230 = 0x7ff`, `+0x1b3250 = 1`, `+0x1d410c = 0x87a0_a074`, `+0x1d4110 = 0x75d7_4000`, `+0x1d4834 = 0xaaaa_aaaa`, `+0x1d481c = 0x0c70_0000`.
3. **Program DBS (`hw_mode == 0x41`) RF lane mux (`0x4b3a2bac..0x4b3a2cec`)**:
   - `PHYA0` / `PHYA1`: `+0x1d4080..+0x1d408c = 0x0012_2203`.
   - `PHYB`: `+0x1d4080..+0x1d408c = 0x0012_2200`.
4. **HARD INVARIANT**: **NEVER** write `PHY + 0x1d430c bit[16] = 1` (`IRON2G_WL_RFA_CTRL` SW serial override). Hardware-autonomous IRON2G link stays active so `PHY + 0x1c8004` returns the real external RFIC chip ID (`0x40050510` QCN5054 / `0x40050200` QCN5024).

---

## 2. Safe Zero-PA Passive RX-Only Chain (`safe_passive_rx`)

### 2.1 Zero-PA / Zero-TX RF & PHY Bring-Up (`bring_up_phy_rx_only`)
Disassembly of `rfaSupportInit` (`0x4b3a2a20`), `phyRegRfaSupportIni` (`0x4b4e4c08` 2G / `0x4b4e4ce0` 5G), `set_synth_channel` (`0x4b3b91bc`), `phy_dev_RxDCOCal` (`0x4b39c964`), and `phy_dev_NFCal` (`0x4b3ac888`):

| Step | Register(s) | Exact Value / Bitfield | Safety Guarantee |
|---|---|---|---|
| 1. DBS RF Link Wake | `dbs_safe_rfa_wake(bus, phy)` | Sec 1.5 above | No `+0x1d430c bit[16]`, no TX power |
| 2. RFIC Chip ID Read | `PHY + 0x1c8004` | Reject `0xdead_c0de` | Confirms QCN5054/QCN5024 link |
| 3. PLL Channel Tune | `set_synth_channel(bus, phy, freq, bw, rx_cm)` | Grid/SDM dividers + 5 GHz 13-subband tank (`+0x1e1500/8c/94/a0`) + synth kick (`+0x1d6a00`) | LO RX/TX synth only; PA remains muted |
| 4. DPD Bypass | `PHY + 0x1b0000 + ch*0x4000` | `&= 0x3fff_fffe` (`bit[0] = 0`) | Disables TX DPD engine |
| 5. `phyRegRfaSupportIni` RXTD / PHYRF | `PHY + 0x1280e8` (`RXTD_EDCCA_THR_0`)<br>`PHY + 0x1280ec` (`RXTD_EDCCA_THR_1`)<br>`PHY + 0x1280f0` (`RXTD_EDCCA_THR_2`)<br>`PHY + 0x1a1964` (`&= ~0xfff`)<br>`PHY + 0x1a1980` (`&= ~0x1fc0`)<br>`PHY + 0x1a1970` (`(v & ~0xfe00_0000) \| 0x1e00_0000`)<br>`PHY + 0x1b3190 + ch*0x4000` (`= 0x0080_4000`) | `0x1280e8`: `(v & !0x1fff_ffec) \| 0x0007_c004`<br>`0x1280ec`: `0x002d_0035`<br>`0x1280f0`: `0x09c4_002a` | Pure RX digital front-end / AGC / EDCCA init |
| 6. BDF / Default AGC RSSI | `PHY + 0x1280d0` (`RXTD_RSSI_THR_L`) | Packed 4× signed dBm from BDF Sec 7 (or `-82`) | Pure RX sensitivity threshold |
| 7. Hardware RXDCO + NFCal | `PHY + 0x1a1a70[3:0] = rx_cm`, `+0x1a1940 \|= (1<<6)`<br>`PHY + 0x1282e0 -> +0x1282d8` | Bounded poll `<= 4000` iters | Hardware-autonomous RX DC offset & noise floor |
| 8. **TX PA MUTE INVARIANT** | `PHY + 0x1a1b4c` (`PHYRF_PAPRD_ABORT_CTRL`)<br>`PHY + 0x88090 / +0x88098 / +0x880cc` (`TXTD`)<br>`TXPCU + 0x001c bit[31]` | **UNTOUCHED / MUTED**<br>NEVER write `+0x1a1b4c = 0`<br>NEVER enable `TXTD` or `TXPCU bit[31]` | **0 mW RF TX, 0 A PA draw, 0% brownout risk!** |

### 2.2 NSS-Safe FW-Owned vs Host/NSS-Owned `RXDMA0` Rings
Disassembly of `wal_rx` (`0x4b2104c0..0x4b2105fc`), `whal_recv.c` (`0x4b19e21c..0x4b19e288`, `0x4b19f464..0x4b19f6dc`), and `rxpcu_unpause` (`0x4b1e6ae8`, `0x4b1e6b8c`):

| Ring / Register | WMAC Offset | Owner | Action in `safe_passive_rx` |
|---|---|---|---|
| `RX_SRC_RING_LOCAL_PKT` (R0 / R2 HP,TP) | `+0x06070` / `+0x08008, +0x0800c` | **100% Q6 FW-owned** | Program strictly inside `0x4b96_0400..=0x4b97_1fff` ONLY after `WMI_VDEV_UP`. |
| `RX_DEST_RING_FW_DEST` (R0 / R2 HP,TP) | `+0x06314` / `+0x08040, +0x08044` | **100% Q6 FW-owned** | Program strictly inside `0x4b96_0800..=0x4b96_0fff` ONLY after `WMI_VDEV_UP`. |
| `LOCAL_PKT_BUF_SIZE` / `WATERMARK_EN` / `MODE_CFG` / `RXDMA0_ENABLE` | `+0x060c8` / `+0x063c4` / `+0x063c8` / `+0x063e8` | Shared control (RMW safe post-`VDEV_UP`) | Set `+0x060c8 = 2048`, `+0x063c4 \|= 2`, `+0x063c8 = 2`, **`+0x063e8 \|= 1` (RMW preserving bits[7:1])**. |
| `RXPCU_TLV_EN1` (Local/Mgmt TLV mask) | `+0x15064` | **100% Q6 FW-owned** | Write `0x0924_9249` ONLY after `WMI_VDEV_UP`. |
| `RXPCU_MGMT_FRAME_CTRL` / `RX_FILTER_CTRL0..7` | `+0x0c088` / `+0x0c038..+0x0c054` | LMAC RXPCU mgmt filter | Write `+0x0c088 = 0x0400_2100`, accept Mgmt frames (`0xffff_ffff`), unpause `+0x15000 &= ~(1<<15)`. |
| `RX_SRC_RING_REMOTE_PKT` | `+0x060e0` | **Host / `nss-wifi-drv`** | **DO NOT CLOBBER** (only program when host sends `HTT_H2T_MSG_TYPE_SRING_SETUP`). |
| `RX_DEST_RING_REO_DEST` / `HOST_DEST` | `+0x06208` / `+0x062bc` | **Host / `nss-wifi-drv`** | **DO NOT CLOBBER**. |
| `RXPCU_TLV_EN0` (Host/REO TLV mask) | `+0x15060` | **Host / `nss-wifi-drv`** | **DO NOT CLOBBER** in `enable_nss_safe_fw_mgmt_rx`! |
| `RXDMA1` Monitor rings | `+0x36xxx` | **Host / `nss-wifi-drv`** | **DO NOT CLOBBER**. |

### 2.3 Mandatory NSS-Safe Lifecycle Ordering
1. **Boot-2 `early_hardware_probe`**:
   - Boots M3 on `PHYA0` & `PHYB`, runs `dbs_safe_rfa_wake` on `PHYA0` & `PHYB` (NO `+0x1d430c bit[16]`), reads `raw_a0` & `raw_b` and `pll_a/b`, and writes initial SMEM item `421` telemetry `rf=a0:0x<id>,b:0x<id> rx=0/0` (WITHOUT asserting SMP2P fatal!).
2. **`init_mission_mode` (during QMI/WMI/HTT bring-up while `nss-wifi-drv` is initializing host rings)**:
   - Runs M3 boot, BDF parse, `init_umac_datapath` (AST at `0x4b94_8000`, never touching host REO regs), and `dbs_safe_rfa_wake` ONLY.
   - **NEVER** writes `RXDMA0 +0x03e8`, **NEVER** clears `RXPCU +0x15000 bit[15]`, **NEVER** enables `TXTD` / `PHYRF +0x1a1b4c = 0`, **NEVER** touches `0x4b98_0000+`.
3. **`WMI_VDEV_START_REQUEST_CMDID`**:
   - Stores `(freq_mhz, bw_mhz, bcn_intval_tu, mac_addr)` and calls `bring_up_phy_rx_only` (PLL tune + DPD bypass + RXTD/AGC + RXDCO + NFCal; ZERO PA/TX enable).
4. **`WMI_VDEV_UP_CMDID` (ONLY AFTER host & `nss-wifi-drv` have finished `HTT_H2T_MSG_TYPE_SRING_SETUP` and brought the vdev up)**:
   - Programs FW-owned `LOCAL_PKT` (`+0x06070`) & `FW_DEST` (`+0x06314`) strictly inside `0x4b96_0400..=0x4b97_1fff`, pre-posts 15 buffers (`16` entries × 2048 B), calls `enable_rxdma0_local_fw_rx(&mut io, 2048)`, and calls `RxPcuController::enable_nss_safe_fw_mgmt_rx(&mut io, 0x0f)` (preserves host `+0x15060`!).
5. **`poll_ota_tx_rx` loop**:
   - Polls `FW_DEST` R2 `HP/TP` (`+0x08040/+0x08044`), validates `buf_paddr` inside our `LOCAL_PKT` pool, parses via `parse_rxdma_local_pkt_buffer` (strips 4-byte FCS), recycles buffer into `LOCAL_PKT`, increments `(rx_pkts, rx_bytes)`, forwards frame via `WMI_MGMT_RX_EVENTID (0x0000_7001)` on `CE2`, and updates SMEM `421` telemetry `rf=a0:0x<id>,b:0x<id> rx=<pkts>/<bytes>`.

### 2.4 Non-Overlapping DDR Layout Strictly Inside `0x4b94_8000..=0x4b97_ffff` (224 KiB)
`CeDmaPools` ends at `0x4b94_0c80`. Every ring, descriptor, shadow pointer, and RX/TX buffer in both `safe_passive_rx` and `experimental_ota_tx_1chain` fits with **56 KiB of unused headroom** below `0x4b98_0000` (ZERO touches of `0x4b98_0000+`):

| Address Range | Size | Purpose |
|---|---|---|
| `0x4b90_0000..=0x4b94_0c7f` | 259 KiB | `CeDmaPools` (CE0..CE11 descriptors & buffers — untouched) |
| `0x4b94_8000..=0x4b94_ffff` | 32 KiB | `AST_DDR_BASE` (`1024` UMAC AST entries) |
| `0x4b95_0000..=0x4b95_7fff` | 32 KiB | `PEER_TABLE_DDR_BASE` (`256 × 128 B` `HwPeerEntry`) |
| `0x4b95_8000..=0x4b95_9fff` | 8 KiB | `BCN_TMPL_DDR_BASE` (`4 × 2 KiB` Beacon templates) |
| `0x4b95_a000..=0x4b95_afff` | 4 KiB | `MGMT_TX_FRAME_DDR_BASE` (`2 × 2 KiB` Mgmt TX buffers) |
| `0x4b95_b000..=0x4b95_cfff` | 8 KiB | `TX_TLV_CHAIN_DDR_BASE` (`4 × 2 KiB` `cmd_type = 2` TX TLV chains) |
| `0x4b95_d000..=0x4b95_dfff` | 4 KiB | `HWSCH_CMD_RING_DDR_BASE` (`4 × 1 KiB`, `16 × 40 B` per ring) |
| `0x4b95_e000..=0x4b95_ffff` | 8 KiB | `HWSCH_STATUS_RING_DDR_BASE` (`2 × 4 KiB`, `0x400` dwords per MAC) |
| `0x4b96_0000..=0x4b96_00ff` | 256 B | `HWSCH_STATUS_SHADOW_DDR_BASE` |
| `0x4b96_0100..=0x4b96_01ff` | 256 B | `RXDMA_SHADOW_DDR_BASE` |
| `0x4b96_0400..=0x4b96_07ff` | 1 KiB | `RXDMA_LOCAL_PKT_RING_BASE` (`2 × 512 B`, `16 × 8 B` per MAC) |
| `0x4b96_0800..=0x4b96_0fff` | 2 KiB | `RXDMA_FW_DEST_RING_BASE` (`2 × 1024 B`, `16 × 32 B` per MAC) |
| `0x4b96_2000..=0x4b97_1fff` | 64 KiB | `RXDMA_LOCAL_PKT_BUF_BASE` (`2 × 32 KiB`, `16 × 2048 B` per MAC) |
| `0x4b97_2000..=0x4b97_ffff` | 56 KiB | Reserved guard headroom (**NEVER touches `0x4b98_0000+`**) |

---

## 3. Stage 2B Audit: Single-Chain (`chain 0`) Low-Power (`<= 10 dBm`) Calibrated TX (`experimental_ota_tx_1chain`)

Gated behind `experimental_ota_tx_1chain` (which depends on `safe_passive_rx`, OFF by default), for live testing **only after** `safe_passive_rx` is live-proven.

### 3.1 Verified Disassembly Sites (`q6_fw.elf`)
- **`txtd_setup` (`0x4b37c368..0x4b37c5e4`)**:
  - `PHY + 0x088090` (`TXTD_CHAINMASK_CTRL`): `(cur & !0x000f_0000) | ((tx_chain_mask & 0x0f) << 16)`. Setting **`tx_chain_mask = 0x01`** (`chain 0` ONLY) reduces peak PA inrush current by **75%** compared to 4-chain (`0x0f`)!
  - `PHY + 0x088098` (`TXTD_CLK_PATH_EN`): `(cur & 0x00ff_ffff) | 0x9b00_0000`.
  - `PHY + 0x0880cc` (`TXTD_DFE_OUT_EN`): `(cur & 0xff00_ffff) | 0x00a5_0000`.
- **`phyrf_tx_en` (`0x4b2cd540..0x4b2cd5b8`)**:
  - `PHY + 0x1a1b4c` (`PHYRF_PAPRD_ABORT_CTRL = 0x0000_0000`) releases TX PA mute — **MUST ONLY** execute AFTER `TpcOlpcController::configure_olpc` and `CalHwTrigger::trigger_and_poll` complete for `chain_mask = 0x01`!
- **`whal_xmit` / `whal_reset` (`0x4b1a1f18..0x4b1a2678`, `0x4b1aa214..0x4b1aa24c`)**:
  - `TXPCU + 0x0000 = 0x7070_2626` (5G) / `0x3434_2020` (2.4G) — NEVER `1`.
  - `TXPCU + 0x0004 = 0x0000_6040` (`DELIM_CFG`).
  - `TXPCU + 0x001c |= (1 << 31)` (`TX_ENABLE_BIT`).
  - `TXPCU + 0x0038 = 0x0000_0001` (`USER_ENABLE`: single-user SU Beacon/Mgmt only).
  - `AMPI + 0x0000 = 0x0000_0019` (5G) / `0x0000_001e` (2.4G), `AMPI + 0x0004 = 0xffff_ffff`.

### 3.2 Mandatory Low-Power Single-Chain TX Safety Gates (`enable_single_chain_calibrated_tx`)
1. **Strict Power Ceiling**: Clamp BDF `effective_power_qdbm` to **`<= 40` quarter-dBm (`10.0 dBm`, `<= 20` half-dBm)**; default cap `MAX_SAFE_1CHAIN_TX_POWER_QDBM = 40`.
2. **Strict Single-Chain Mask**: Always enforce `tx_chain_mask = 0x01` (`chain 0` ONLY) in `TpcOlpcController::configure_olpc`, `CalHwTrigger::trigger_and_poll`, `TXTD_CHAINMASK_CTRL`, and `HwschTxFrameParams`.
3. **Strict Ordering**:
   - Step A: Parse BDF (`0x4b0c_0000`), extract `BdfTpcAgcParams`, clamp power `<= 40` qdBm and OLPC gain index `<= 20`.
   - Step B: Program `TpcOlpcController::configure_olpc(bus, phy, clamped_qdbm, clamped_gain, 0x01)`.
   - Step C: Run `CalHwTrigger::trigger_and_poll(bus, phy, 0x01, 10, DEFAULT_RXDCO_POLLS)`.
   - Step D: Enable `TXTD` with `chain_mask = 0x01` and release `PHYRF + 0x1a1b4c = 0`.
   - Step E: Configure `TxPcuController::configure_ota_tx_single_chain(&mut io, is_5ghz)` and `HWSCH` Beacon/Mgmt CMD + Status rings inside `0x4b95_8000..=0x4b96_00ff` **ONLY AFTER `WMI_VDEV_UP`**.
   - Step F: Submit 40-byte `HwschSchedulerCmd` + `cmd_type = 2` TX TLV with `tx_chain_mask = 0x01`, `tx_power_half_dbm = clamped_qdbm / 2` (`<= 20`).

---

## 4. `#147` Live Silicon Root-Cause Resolution (`0.3rx` -> `0.3rx2`) & Zero-`/dev/mem` `pdev_stats` Hardware X-Ray

Live RAM testing of `0.3rx` on QNAP 301w (`#146`) confirmed **zero Ethernet flaps, zero Q6 crashes/wdog/fatal interrupts, ~26°C PHY thermals, and dual-band 5G 160 MHz + 2.4G `AP-ENABLED`**, while exposing two concrete silicon gaps now resolved by deep `q6_fw.elf` disassembly:

### 4.1 Why `rf=a0` Was STILL `0xdeadc0de` in `#146` (`rfBootSeq_tix.c` + `rfaConfig_tix`)
- **Stock Disassembly Proof**:
  - `rfBootSeq_tix.c` (`0x4b3b7894..0x4b3b797c`): writes `+0x1b3230 = 0x7ff` **AND** **`+0x1b3250 = 1`** (`PHYRF_CH_RFA_BUS_COMMIT`) alongside `+0x1d410c/+0x1d4110/+0x1d4118/+0x1d4838/+0x1d4890/+0x1d4834/+0x1d481c`.
  - `rfaConfig_tix` (`0x4b3b80a4..0x4b3b80c8`): executes `memw(phyBase + 0x1b3230) = 0x7ff` AND **`memw(phyBase + 0x1b3250) = 1`** in the **exact same VLIW packet** as calling `0x4b3b7f68` (which reads `PHYA0 + 0x1c8004`)!
  - `phyReset` (`0x4b375c20..0x4b375ce8`): enables `+0x1b3230 = 0x7ff` & `+0x1b3250 = 1` across **all 4 chains (`ch=0..3`, stride `+0x4000`)**.
  - `WCMN + 0x002c` (`0x4b3ce978..0x4b3cea50`): clears `bit[0]` (`PHYA0`), `bit[1]` (`PHYA1`), and `bit[3]` (4x4 DBS) followed by a **`1000 us` settle delay**.
- **Root Cause**: `v0.2` had `+0x1b3250 = 1` without `+0x1d4118/+0x1d4838/+0x1d4890/+0x1d4080..8c`; `0.3rx` had `+0x1d4118/+0x1d4838/+0x1d4890/+0x1d4080..8c` without `+0x1b3250 = 1` (and without 4-chain bus commit or `1000 us` settle)!
- **Fix in `0.3rx2` (`dbs_safe_rfa_wake`)**: Releases `WCMN + 0x002c` (`bit[0]|bit[1]|bit[3]` for `PHYA0`) + `1000 us` delay -> commits `+0x1b3230 = 0x7ff` & `+0x1b3250 = 1` across all 4 chains -> writes `rfBootSeq_tix` framing + DBS lane mux (`+0x1d4080..8c = 0x0012_2203`) -> re-commits `+0x1b3230/+0x1b3250` + `50 us` delay -> reads `PHYA0`, `PHYA1`, and `PHYB` chip IDs (**still ZERO `+0x1d430c bit[16]` SW serial hijack!**).

### 4.2 Why `PHYB` (`2.4 GHz`, `rf=b:0x40050200`) Received `rx=0/0` in `#146` — Complete 5-Link Passive RX Chain
Disassembly of `phyReset.c` (`0x4b373458..0x4b37390c`), `rfaConfig` (`0x4b3a3420..0x4b3a3680`, `rf_2g_fe 0x4b4eb068`, `rf_5g_fe 0x4b4ede88`), `wal_rx_setup` (`0x4b1e6360..0x4b1e6614`), `whal_rx_global_en` (`0x4b19b0e0..0x4b19b170`), `whal_recv_enable` (`0x4b19e21c..0x4b19e2c4`), and `whal_recv_set_filters` (`0x4b19e74c..0x4b19e97c`, `0x4b19f464..0x4b19f500`) revealed **five missing passive-RX links**:

| Missing Link | Exact Stock VA | Exact Register(s) & Value(s) | Effect |
|---|---|---|---|
| **1. PHY Baseband RX Active + IRON2G RX FE BW** | `0x4b3734b0`, `0x4b37387c..0x4b37390c`, `0x4b4fb278`, `0x4b4eb068` / `0x4b4ede88` | `PHY + 0x0006bc` (`[15:8]=phy_id`)<br>`PHY + 0x0007d8 = 1` (`PHY_BB_RX_EN`)<br>`PHY + 0x000800 \|= 1` (`PHY_BB_ACTIVE_0`)<br>`PHY + 0x000828 \|= 1` (`PHY_BB_ACTIVE_1`)<br>`PHY + 0x1a007c = rx_cm`<br>`PHY + 0x1e0868 + ch*0x8000` (`0x8040_0000` 20M, `0x9040_0000` 40M, `0xb040_0000` 80M, `0xc040_0000` 160M) | Turns on PHY RXTD/AGC/DEMFRONT & IRON2G RX filter/ADC while keeping `PHYRF + 0x1a1b4c` muted & `TXTD` OFF (**0 mW TX**). |
| **2. `AMPI` PHY-to-MAC Bridge** | `0x4b1a2380..0x4b1a2560` | `WMAC + 0x12000 = 0x19` (5G) / `0x1e` (2.4G)<br>`WMAC + 0x12004 = 0xffff_ffff` | Connects PHY RX baseband to LMAC `RXPCU` (was skipped in `0.3rx` when TX wasn't armed!). |
| **3. `MCMN` Global RX Pipe Enable** | `0x4b19e28c..0x4b19e2c4`, `0x4b19b148..0x4b19b16c` (`r1 = 4`) | `WMAC + 0x09224 \|= (1 << 1)`<br>`WMAC + 0x09248 = (cur & 0x1bdb) \| 0x0424` | Enables `MCMN` RX path & RXPCU-to-RXDMA0 pipe. |
| **4. `RXPCU` FW-Owned (`ring_id == 1`) Subtype Filter & TLV Masks** | `0x4b1e6448..0x4b1e6480`, `0x4b19e7a8..0x4b19e978`, `0x4b19f470..0x4b19f4b4` | `WMAC + 0x15004 &= 0x00ff_f03f`<br>**`WMAC + 0x15064 = 0x0000_00bf`** (NOT `0x0924_9249`!)<br>`WMAC + 0x15098 = 0x0924_9249` (Mgmt 0..9 -> `FW_DEST`)<br>`WMAC + 0x1509c = 0x0000_9249` (Mgmt 10..15 -> `FW_DEST`)<br>`WMAC + 0x150a0 = 0`, `+0x150a4 = 0`, `+0x15094 = 0`<br>`WMAC + 0x150ac = 0x0000_00bf`, `+0x150b0 = 0` | Routes Mgmt frames (Beacon, Probe Req/Resp, Auth, Assoc) to `FW_DEST` with all 6 RX TLVs enabled while leaving host/NSS `+0x15060` & `+0x15074..+0x15090` 100% untouched! |
| **5. `RXDMA0` `LOCAL_PKT` TLV Byte Offsets** | `0x4b19f4b8..0x4b19f500`, `0x4b1e63f0..0x4b1e6444` | `RXDMA0 + 0x00d0 = 0x0114_00f4`<br>`RXDMA0 + 0x00d4 = 0x00e8_0018`<br>`RXDMA0 + 0x00d8 = 0x00a0_007c`<br>`RXDMA0 + 0x00dc = 0x0000_0008` | Tells `RXDMA0` exact byte offsets inside the 2048 B `LOCAL_PKT` buffer (`0x08` RX_ATTN, `0x18` MSDU_START, `0x7c` MPDU_START, `0xa0` MSDU_END, `0xe8` MPDU_END, `0xf4` PKT_HDR, `0x114` 802.11 payload). |

### 4.3 Verified WMAC Hardware MIB & RXPCU FSM Diagnostic Registers (`q6_fw.elf`)
Extracted from `whal_mib_get_cycle_counts` (`0x4b1a3280..0x4b1a337c`) and `whal_recv.c:RXPCU_FSM_STATUS` (`0x4b19c6cc..0x4b19c6e8`):
- `WMAC + 0x2c520`: `TX_FRAME_COUNT`
- `WMAC + 0x2c524`: `RX_FRAME_COUNT` (increments on PHY RX preamble detection)
- `WMAC + 0x2c528`: `CYCLE_COUNT` (WMAC reference clock cycles)
- `WMAC + 0x2c52c`: `RX_CLEAR_COUNT` (CCA busy cycles — increments on RF energy)
- `WMAC + 0x2c53c`: `MY_BSS_RX_CYCLE_COUNT`
- `WMAC + 0x0c150`: `RXPCU` RX status/OK counter
- `WMAC + 0x0d0b4 / +0x0d0b8 / +0x0d0bc`: `RXPCU_FSM_STATUS 0 / 1 / 2`
- `WMAC + 0x330c0`: `SFM_R0_AVAILABLE_BUFFERS` (`bits[9:0]`)

### 4.4 Zero-`/dev/mem` Live Hardware X-Ray Table (`pdev_stats`, `safe_passive_rx` ONLY)
On live routers where `/dev/mem` is disabled, running:
```sh
cat /sys/kernel/debug/ath11k/ipq8074*/mac0/fw_stats/pdev_stats   # pdev_id=1 (5 GHz PHYA0/WMAC0)
cat /sys/kernel/debug/ath11k/ipq8074*/mac1/fw_stats/pdev_stats   # pdev_id=2 (2.4 GHz PHYB/WMAC1)
```
triggers `WMI_REQUEST_STATS_CMDID (0x0001_6001)` -> `WMI_UPDATE_STATS_EVENTID (0x0001_d004)` with a 228-byte `struct wmi_pdev_stats` (`base` 28 B + `tx` 140 B + `rx` 60 B). Under `safe_passive_rx`, `radio_hw::fill_pdev_stats_xray` populates every field with live read-only MMIO snapshots (default `v0.2` build leaves it as a no-op):

| Byte Off | `wmi_pdev_stats` Field | Linux `ath11k` DebugFS Label | Live Hardware X-Ray Readback |
|---|---|---|---|
| `+0x00` | `base.chan_nf` (`s32`) | `Channel noise floor` | Live `PHY + 0x1282d8` (`RXTD_NFCAL_LOAD`) |
| `+0x04` | `base.tx_frame_count` (`u32`) | `Channel TX cycles` | Live `WMAC + 0x2c520` (`TX_FRAME_COUNT`) |
| `+0x08` | `base.rx_frame_count` (`u32`) | `Channel RX cycles` | Live `WMAC + 0x2c524` (`RX_FRAME_COUNT`) |
| `+0x0c` | `base.rx_clear_count` (`u32`) | `Channel busy cycles` | Live `WMAC + 0x2c52c` (`RX_CLEAR_COUNT` — CCA busy) |
| `+0x10` | `base.cycle_count` (`u32`) | `Channel total cycles` | Live `WMAC + 0x2c528` (`CYCLE_COUNT`) |
| `+0x14` | `base.phy_err_count` (`u32`) | `Channel PHY err` | Live `WMAC + 0x0c150` (`RXPCU_RX_STAT`) |
| `+0x18` | `base.chan_tx_pwr` (`u32`) | `Channel TX power` | `0` in `safe_passive_rx` (Zero-PA proof) |
| `+0x1c` | `tx.comp_queued` (`s32`) | `HTT cookies queued` | **Live `PHY + 0x1c8004`** (`PHYA0` on mac0 / `PHYB` on mac1 Chip ID) |
| `+0x20` | `tx.comp_delivered` (`s32`) | `HTT cookies disp.` | **Live `PHY + 0x1d4080`** (`IRON2G_DBS_LANE_MUX_0`: `0x0012_2203` 5G / `0x0012_2200` 2.4G — updated in `0.3rx3`, ZERO `PHYA1`!) |
| `+0x24` | `tx.msdu_enqued` (`s32`) | `MSDU queued` | Live `WCMN + 0x002c` (`0x0cb5_002c` PHY SW reset / DBS mode) |
| `+0x28` | `tx.mpdu_enqued` (`s32`) | `MPDU queued` | Live `PMM + 0x01c4` (`0x0cb7_01c4` `PLL_A` lock `bit[31]`) |
| `+0x2c` | `tx.wmm_drop` (`s32`) | `MSDUs dropped by WMM` | **Live `PHY + 0x1a007c`** (`PHYRF_RX_CHAIN_MASK`, active RX mask in `bits[23:16]` — updated in `0.3rx3`, ZERO `PCSS_PDMEM`!) |
| `+0x30` | `tx.local_enqued` (`s32`) | `Local frames queued` | Live `PHY + 0x1d4188` (`IRON2G_SYNTH_CHAN_CFG`) |
| `+0x34` | `tx.local_freed` (`s32`) | `Local frames done` | Live `PHY + 0x1a1b4c` (`PHYRF_PAPRD_ABORT_CTRL`, non-zero = PA muted) |
| `+0x38` | `tx.hw_queued` (`s32`) | `Queued to HW` | Live `PHY + 0x1280d0` (`RXTD_RSSI_THR_L`) |
| `+0x3c` | `tx.hw_reaped` (`s32`) | `PPDUs reaped` | Live `PHY + 0x1282e0` (`RXTD_NFCAL_MEASURED`) |
| `+0x40` | `tx.underrun` (`s32`) | `Underruns` | Live `WMAC + 0x09224` (`MCMN_RX_ENABLE`) |
| `+0x44` | `tx.hw_paused` (`u32`) | `HW paused` | Live `WMAC + 0x09248` (`MCMN_RX_PIPE_EN`) |
| `+0x48` | `tx.tx_abort` (`s32`) | `PPDUs cleaned` | Live `WMAC + 0x12000` (`AMPI_SLOT_SIFS`: `0x19` 5G / `0x1e` 2.4G) |
| `+0x4c` | `tx.mpdus_requeued` (`s32`) | `MPDUs requeued` | Live `WMAC + 0x15000` (`RXPCU_PAUSE`, `bit[15]==0` unpaused) |
| `+0x50` | `tx.tx_ko` (`u32`) | `Excessive retries` | Live `WMAC + 0x15064` (`RXPCU_TLV_EN1`: `0x0000_00bf`) |
| `+0x54` | `tx.tx_xretry` (`u32`) | `TX xretry` | Live `WMAC + 0x15098` (`RXPCU_FW_MGMT_FILTER0`: `0x0924_9249`) |
| `+0x58` | `tx.data_rc` (`u32`) | `HW rate` | Live `WMAC + 0x150ac` (`RXPCU_FW_RING_TLV_EN0`: `0x0000_00bf`) |
| `+0x5c` | `tx.self_triggers` (`u32`) | `Sched self triggers` | Live `WMAC + 0x0d0b4` (`RXPCU_FSM_STATUS_0`) |
| `+0x60` | `tx.sw_retry_failure` (`u32`) | `SW retry failure` | Live `WMAC + 0x0d0b8` (`RXPCU_FSM_STATUS_1`) |
| `+0x64` | `tx.illgl_rate_phy_err` (`u32`) | `Illegal rate phy err` | Live `WMAC + 0x0d0bc` (`RXPCU_FSM_STATUS_2`) |
| `+0x68` | `tx.pdev_cont_xretry` (`u32`) | `PDEV cont xretry` | Live `WMAC + 0x330c0` (`SFM_R0_AVAILABLE_BUFFERS`) |
| `+0x6c` | `tx.pdev_tx_timeout` (`u32`) | `PDEV tx timeout` | Live `WMAC + 0x063e8` (`RXDMA0_ENABLE`) |
| `+0x70` | `tx.pdev_resets` (`u32`) | `PDEV resets` | **`(vdev_start_mask << 8) \| vdev_up_armed_mask`** (`0x0303` = both mac0+mac1 started & up!) |
| `+0x74` | `tx.stateless_tid_alloc_failure` (`u32`) | `Stateless TID alloc fail` | **`(chan_freq_mhz << 16) \| chan_bw_mhz`** (e.g. `0x143c00a0` = 5180 MHz / 160 MHz) |
| `+0x78` | `tx.phy_underrun` (`u32`) | `PHY/BB underrun` | Live `PHY + 0x1b3250` (`PHYRF_CH_RFA_BUS_COMMIT`: `1`) |
| `+0x7c` | `tx.txop_ovf` (`u32`) | `TXOP overflow` | Live `PHY + 0x1d430c` (`IRON2G_WL_RFA_CTRL`, `bit[16]==0`) |
| `+0xa8` | `rx.mid_ppdu_route_change` (`s32`) | `Mid PPDU route change` | **`(LOCAL_PKT_HP << 16) \| LOCAL_PKT_TP`** (`+0x08008/+0x0800c`) |
| `+0xac` | `rx.status_rcvd` (`s32`) | `Status rcvd` | **`(FW_DEST_HP << 16) \| FW_DEST_TP`** (`+0x08040/+0x08044`) |
| `+0xc8` | `rx.loc_msdus` (`s32`) | `MSDUs delivered to local` | This MAC's captured FW mgmt **`rx_pkts`** |
| `+0xcc` | `rx.loc_mpdus` (`s32`) | `MPDUs delivered to local` | This MAC's captured FW mgmt **`rx_bytes`** |
| `+0xd4` | `rx.phy_errs` (`s32`) | `PHY errors` | Live `WMAC + 0x2c53c` (`MY_BSS_RX_CYCLE_COUNT`) |
| `+0xdc` | `rx.mpdu_errs` (`s32`) | `MPDU errors` | Live `RXDMA0 + 0x00d0` (`LOCAL_PKT_HDR_OFF0`: `0x0114_00f4`) |

*(Note: Linux `ath11k` prints `s32` fields as signed decimal; e.g. `0x40050200` prints as `1074070016`, `0x40050510` prints as `1074070800`, and `0xdeadc0de` prints as `-559038242`. Convert any value to 32-bit hex via `printf "0x%08x\n" $((val & 0xffffffff))`.)*

---

## 7. `#150` Live Hard-Reset Root-Cause Audit & `0.3rx3` Clock-Domain Verification (`#151`)

In live RAM-only (`tmpfs`) testing (`#150`), `0.3rx2` (`F8E92B24...`) caused an **immediate hard SoC/NOC reset** (empty `/sys/fs/pstore`, router auto-recovered cleanly to stock Flash), whereas `0.3rx` (`#146`) ran with 100% stability. A complete MMIO-by-MMIO audit of every delta between `0.3rx` and `0.3rx2` against `firmware/q6-fw/src/wcss_pwr.rs`, `firmware/m3-fw/src/pcss_ipc.rs`, and stock `q6_fw.elf` (`HWIOBaseMap`) identified **three concrete bugs**, all eliminated in **`0.3rx3`** and permanently gated by **`SafetyViolation::UnclockedMmioAccess`** in `crates/ath11k-sim/src/wcss_bus.rs`.

### 7.1 Verified `wcss_pwr.rs` Clock Domains (DBS 2-Radio Mode)

`firmware/q6-fw/src/wcss_pwr.rs` (`stage2_pmm_rfa_cc_wcmn_acmt`, matching stock `0x4b32a908..0x4b32d71c`) enables ONLY two MAC/PHY domains:
- **`DOMAIN_A`** (`0x0cc3_00b8`, `0x0cc3_0150`, `0x0cc3_0178`): **`PHYA0` (`0x0c40_0000..=0x0c5f_ffff`)** + **`WMAC0` (`0x0ca8_0000..=0x0cab_ffff`)** + `PCSS0` (M3 booted by `m3_loader.rs`).
- **`DOMAIN_B`** (`0x0cc3_010c`, `0x0cc3_01a0`): **`PHYB` (`0x0c80_0000..=0x0c9f_ffff`)** + **`WMAC1` (`0x0cac_0000..=0x0caf_ffff`)** + `PCSS1` (M3 booted by `m3_loader.rs`).
- **UNCLOCKED / POWER-GATED (NEVER touched in `v0.2` or `0.3rx`)**:
  - **`PHYA1` (`0x0c60_0000..=0x0c7f_ffff`)** — no M3 loaded, no `WCSS_CC` domain enabled.
  - **`WMAC2` (`0x0cb0_0000..=0x0cb3_ffff`)** — no `WCSS_CC` domain enabled.

### 7.2 Three Root Causes Found in `0.3rx2`

1. **ROOT CAUSE #1 (FATAL — Immediate Hard SoC/NOC Reset on `bind`): Unclocked `PHYA1` (`0x0c60_0000`) & `WCMN + 0x002c bit[1]` Access**
   - In `0.3rx2`, `early_hardware_probe` (which executes immediately during `ath11k` `bind`, BEFORE `wifi up`) and `init_mission_mode` called `dbs_safe_rfa_wake(&mut rf_bus, PhyId::PhyA1_5gLo)` and read `PHYA1 + 0x1c8004` (`0x0c7c_8004`), `dbs_safe_rfa_wake(PhyA0)` cleared `WCMN + 0x002c bit[1]` (`WCMN_PHYA1_SW_RESET_BIT`), and `read_rx_phy_xray(PhyA0)` read `PHYA1 + 0x1c8004`.
   - Stock `0x4b3ce978..0x4b3ce9c0` proves `WCMN + 0x002c bit[1]` is ONLY touched when 8x8 chained `PHYA1` is active; 4x4 DBS ONLY clears `bit[0]` (`0x7fffe`).
   - Reading or writing an unclocked slave (`0x0c60_0000..=0x0c7f_ffff`) stalls the WCSS/System NOC fabric -> immediate NOC watchdog / SBL-TZ hard SoC reset with empty `/sys/fs/pstore`!
   - **Fix in `0.3rx3`**: Removed ALL `PHYA1` (`0x0c60_0000`) accesses, removed `WCMN + 0x002c bit[1]` from `dbs_safe_rfa_wake(PhyA0)`, and clamped `pdev_to_wmac`/`pdev_to_phy` in `safe_passive_rx` strictly to clocked `WMAC0`/`WMAC1` & `PHYA0`/`PHYB` (never `WMAC2`/`PHYA1`).

2. **ROOT CAUSE #2 (M3 `PCSS_PDMEM` SRAM Corruption): `PHY + 0x0006bc / +0x0007d8 / +0x000800 / +0x000828`**
   - `phyBase + 0x0000_0000..+0x0007_ffff` is **`PCSS_PDMEM`** (512 KiB live Cortex-M3 SRAM), NOT hardware PHY baseband registers!
   - Verified in `firmware/m3-fw/src/pcss_ipc.rs` (`PcssPdmemHeader` at `0x0480..0x0a00`) and `firmware/m3-fw/out/m3_fw_ipq8074.elf` (`.pcss_pdmem_hdr` `0x0480..0x0a00`, `.text` `0x0a00..`):
     - `phyBase + 0x06bc` (`bits[15:8]`) is **`PCSS_PDMEM_HDR.coupled_mode` (`+0x06bd`)**, which Rust `m3-fw` uses to select WCSS PHY NOC error banks (`use_noc_bank0()`)! Writing `phy_id << 8` corrupted `coupled_mode = 1` on `PHYB`!
     - `phyBase + 0x07d8 / +0x0800 / +0x0828` are inside `PCSS_PDMEM_HDR.rx_config_rest` (stock M3 software virtual registers, NOT hardware registers).
   - **Fix in `0.3rx3`**: Removed ALL 4 `PCSS_PDMEM` writes from `bring_up_phy_rx_only` and replaced `PHY + 0x0800` in `read_rx_phy_xray` with clocked read-only `PHY + 0x1a007c` (`PHYRF_RX_CHAIN_MASK`).

3. **ROOT CAUSE #3 (Incorrect Bitfield Write to Read-Only `PHYRF_RX_CHAIN_MASK`): `PHY + 0x1a007c`**
   - Exhaustive audit of ALL 12 sites referencing `+0x1a007c` in stock `q6_fw.elf` (`0x4b3ac7b4`, `0x4b3ac820`, `0x4b3f157c`, `0x4b374840`) proves the active RX chain mask lives in **`bits[23:16]`** (`extractu(r2, #4, #0x10)` / `extractu(r2, #8, #0x10)`), and 11/12 sites ONLY **read** it.
   - `0.3rx2` wrote `0x0000_000f` to `+0x1a007c`, zeroing `bits[23:16]` and clobbering `bits[15:0]`.
   - **Fix in `0.3rx3`**: Removed the write to `+0x1a007c` from `bring_up_phy_rx_only`; kept strictly read-only sampling in `read_rx_phy_xray` (`pdev_stats +0x2c`).

### 7.3 Complete Register-by-Register Clock-Domain Audit Table (`0.3rx` -> `0.3rx2` -> `0.3rx3`)

| Register / Range | Hardware Block | Clocked by `wcss_pwr.rs`? | Stock `q6_fw.elf` Verification | `0.3rx2` Action | `0.3rx3` Verdict |
|---|---|---|---|---|---|
| `0x0c60_0000..=0x0c7f_ffff` (`PHYA1`) | `PHYA1` | **NO (GATED!)** | Only accessed when `phy_id == 2` / 8x8 active (`0x4b3b78c4`) | R/W in `early_hardware_probe`, `init_mission_mode`, `read_rx_phy_xray` | **REMOVED 100%** (gated by `SafetyViolation::UnclockedMmioAccess`) |
| `0x0cb0_0000..=0x0cb3_ffff` (`WMAC2`) | `WMAC2` | **NO (GATED!)** | Not in `DOMAIN_A`/`DOMAIN_B` | Reachable if `pdev_id == 3` | **REMOVED / CLAMPED** (gated by `SafetyViolation::UnclockedMmioAccess`) |
| `WCMN + 0x002c` `bit[1]` (`0x0cb5_002c`) | `WCMN` (`PHYA1` rst) | `WCMN` yes; `PHYA1` **NO** | `0x4b3ce9b4`: 4x4 DBS clears ONLY `bit[0]` (`0x7fffe`) | Cleared `bit[1]` during `PHYA0` wake | **REMOVED 100%** (gated by `SafetyViolation::UnclockedMmioAccess`) |
| `WCMN + 0x002c` `bit[0,2,3]` (`0x0cb5_002c`) | `WCMN` (`PHYA0`/`PHYB` rst) | **YES** (`0.3rx` proven) | `0x4b3ce944..0x4b3ce9c0` | Cleared `bit[0]\|bit[3]` (`PHYA0`), `bit[2]` (`PHYB`) | **KEEP** (100% verified safe in `#146`) |
| `PHYA0/PHYB + 0x06bc/07d8/0800/0828` | `PCSS_PDMEM` (**M3 SRAM**) | YES, but **M3 live SRAM!** | `0x4b3734b0`, `0x4b37387c` (M3 VRs; `+0x06bd` = `coupled_mode`) | Written in `bring_up_phy_rx_only`; `+0x0800` read in X-ray | **REMOVED 100%** (zero Q6 writes into `PCSS_PDMEM`!) |
| `PHYA0/PHYB + 0x1a007c` | `PHYRF` (`RX_CHAIN_MASK`) | **YES** (`DOMAIN_A`/`B`) | 11/12 sites R/O (`bits[23:16]` at `0x4b3ac7b4`, `0x4b3ac820`) | Overwritten with `0x0000_000f` (zeroed `bits[23:16]`) | **WRITE REMOVED**; read-only in X-ray (`+0x2c`) |
| `PHYA0/PHYB + 0x1b3230/+0x1b3250` (`ch=0..3`) | `PHYRF` (RFA bus) | **YES** (`0.3rx` wrote `+0x1b3190..bf190`) | `0x4b375c20..0x4b375ca0` (4 chains), `0x4b3b78f0..f8`, `0x4b3b80c8` | Written on `PHYA0`/`PHYB` `ch=0..3` | **KEEP** (strictly on clocked `PHYA0`/`PHYB`) |
| `PHYA0/PHYB + 0x1e0868 + ch*0x8000` | `IRON2G` (RX FE BW) | **YES** (`v0.2`/`0.3rx` wrote `+0x1e0004..1f8004`) | `rf_2g_fe 0x4b4eb0a0` / `rf_5g_fe 0x4b4edec0` (`0x821a<<2 = 0x20868`) | Written in `bring_up_phy_rx_only` (only if chip ID valid) | **KEEP** (clocked `IRON2G` chain aperture) |
| `WMAC0/1 + 0x12000/+0x12004` | `AMPI` | **YES** (`v0.2` proven) | `0x4b1a2380..0x4b1a2560` (`0x19` 5G / `0x1e` 2.4G, `0xffff_ffff`) | Written in `enable_nss_safe_fw_mgmt_rx` | **KEEP** (clocked `WMAC0`/`WMAC1` only) |
| `WMAC0/1 + 0x09224/+0x09248` | `MCMN` | **YES** (`v0.2`/`0.3rx` wrote `+0x0a054`) | `0x4b19e28c..0x4b19e2c4` (`\|=2`), `0x4b19b148..6c` (`&0x1bdb\|0x424`) | Written in `enable_nss_safe_fw_mgmt_rx` | **KEEP** (clocked `WMAC0`/`WMAC1` only) |
| `WMAC0/1 + 0x15004/+0x15064/+0x15094..b0` | `RXPCU` (FW ring 1) | **YES** (`0.3rx` wrote `+0x15000/+15064`) | `0x4b19f470..b4`, `0x4b19e7a8..978` (preserves host `+0x15060`/`+0x15074..90`) | Written in `enable_nss_safe_fw_mgmt_rx` | **KEEP** (clocked `WMAC0`/`WMAC1`, NSS-safe) |
| `WMAC0/1 + 0x060d0..+0x060dc` | `RXDMA0` (`LOCAL_PKT` offs) | **YES** (`0.3rx` wrote `+0x060c8/+063e8`) | `0x4b19f4b8..0x4b19f500` | Written in `enable_rxdma0_local_fw_rx` | **KEEP** (clocked `WMAC0`/`WMAC1`) |
| `WMAC0/1 + 0x0c150/+0d0b4..bc/+2c520..3c/+330c0` | `RXPCU`/`HWSCH`/`SFM` | **YES** (`DOMAIN_A`/`B`) | `0x4b1a3280..0x4b1a3340`, `0x4b19c6cc..e8` | Read-only in `read_lmac_rx_xray` (`pdev_stats`) | **KEEP** (strictly read-only on `WMAC0`/`WMAC1`) |

### 7.4 Simulator Regression Gate (`SafetyViolation::UnclockedMmioAccess`)

`crates/ath11k-sim/src/wcss_bus.rs` now models `wcss_pwr.rs`'s exact DBS clock domains (`PHYA0`, `PHYB`, `WMAC0`, `WMAC1` clocked; `PHYA1` `0x0c60_0000..=0x0c7f_ffff` and `WMAC2` `0x0cb0_0000..=0x0cb3_ffff` unclocked by default) across **both `read32` and `write32`**, plus guards against clearing `WCMN + 0x002c bit[1]` (`WCMN_PHYA1_SW_RESET_BIT`). Unit test `safety_gate_catches_150_unclocked_phya1_wmac2_and_wcmn_bit1_accesses` verifies both negative detection and zero violations across the entire `0.3rx3` passive-RX + X-ray pipeline.

---

## 8. `#155` Live Hardware X-Ray Diagnosis & `0.3rx4` 4-Smoking-Gun Fixes

Live RAM-only testing of `0.3rx3` (`#155`) on IPQ8074 hw2.0 (QNAP 301w) ran with **100% stability** (zero hard reset, zero Ethernet drops, zero Q6 fatal/wdog, cool `26.9-27.9°C` thermals), and its dual-snapshot `pdev_stats` X-ray (`T=0s` vs `T=+10s`) pinpointed the exact **4 smoking guns** blocking passive OTA RX. Every register below was reverse-engineered directly from `unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf` and verified to reside strictly inside clocked `DOMAIN_A`/`DOMAIN_B`/`WCMN` apertures (ZERO `PHYA1`, ZERO `WMAC2`, ZERO `WCMN bit[1]`, ZERO `PCSS_PDMEM`, ZERO `0x4b98_0000+`, ZERO TX PA).

### 8.1 Smoking Gun #1 — `WMAC + 0x2c528` (`cycle_count = 0 -> 0`)

- **Root Cause (`q6_fw.elf` `0x4b1c0138..0x4b1c0220`, `0x4b1a261c..0x4b1a2650`, `0x4b1be2e4..0x4b1be3a0`, `0x4b1a323c..0x4b1a3328`)**:
  - `WMAC + 0x2c520..0x2c53c` are `HWSCH` MIB counters (`TX_FRAME_COUNT`, `RX_FRAME_COUNT`, `CYCLE_COUNT`, `RX_CLEAR_COUNT`, `MY_BSS_RX_CYCLE_COUNT`).
  - `0.3rx3` never set `HWSCH_R2_MIB_CONTROL` (`WMAC + 0x2c57c bit[0] = 1`), `MIB_TIMER_CTRL` (`+0x2c550 bit[0] = 1`), `MIB_CFG` (`+0x2c51c = 0xc1`), `MIB_MODE_CFG` (`+0x2c50c = 0x3`), `MIB_BANK_EN` (`+0x2c58c bit[2] = 1`), `RXPCU_CLK_CTRL` (`+0x0c284 bit[3] = 1`), or `HWSCH_SCHED_ENABLE` (`+0x2a108 bit[0] = 1`) / `HWSCH_GLOBAL_CTRL` (`+0x2a024 = 0x140`, 320 MHz) because `HwschController::init_fes_scheduler` was only compiled under `experimental_ota_tx_1chain`.
- **Fix (`0.3rx4`)**: Added `RxPcuController::enable_mib_counters_and_hwsch_clk` in `crates/ath11k-wcss-hw/src/umac_lmac_hw.rs`, invoked post-`WMI_VDEV_UP` on clocked `WMAC0`/`WMAC1` only — starts WMAC MIB counters and scheduler core clock WITHOUT resetting the MAC (`whal_reset_mac` would wipe Linux/NSS rings) and WITHOUT arming any TX ring or PA.

### 8.2 Smoking Gun #2 — `WMAC + 0x330c0` (`SFM_R0_AVAIL = 0`)

- **Root Cause (`q6_fw.elf` `whal_sfm_init` at `0x4b32d480..0x4b32d534`, 10-client table at `0x4b45d184`)**:
  - Shared Frame Memory (`SFM`, `WMAC + 0x33000..=0x330d8`) was never initialized in `0.3rx3`, so `SFM_R0_AVAILABLE_BUFFERS` (`+0x330c0`) stayed `0` and `RXPCU` had zero frame buffers to accept incoming MPDUs.
  - Exact stock 10-client `(min, max)` table (`0x4b45d184`, written to `+0x33000 + i*4` & `+0x33028 + i*4`):
    `0:RXPCU0 (0x4a, 0x70)`, `1:RXPCU1 (0x10, 0x10)`, `2:TXPCU0 (0x40, 0x287)`, `3:TXPCU1 (0x08, 0x1e)`, `4:HWSCH (0x188, 0x192)`, `5:PDG (0x0a, 0x25)`, `6:TXDMA (0x32, 0x6f)`, `7:RXDMA0 (0x08, 0x32)`, `8:RXOLE (0x126, 0x130)`, `9:RXDMA1 (0x08, 0x32)` (sum of `min = 924`, leaving `1021 - 924 = 97` dynamic buffers in `SFM_R0_AVAIL`).
  - Exact init handshake: write 10 `(min, max)` pairs -> `+0x330d8 = 0x3ff` -> `+0x330d4 = (cur & 2) | 1` -> rewrite client 8 (`0x126`/`0x130`) -> bounded poll `+0x330d4 bit[1] == 1` (`<= 10_000` iters) -> `+0x330d8 = 0x3fd` (`1021`) -> clear `bit[0]` -> ack `bit[1]`.
- **Fix (`0.3rx4`)**: Added `SfmController::init_sfm` in `crates/ath11k-wcss-hw/src/umac_lmac_hw.rs`, invoked post-`WMI_VDEV_UP` on clocked `WMAC0`/`WMAC1` only.

### 8.3 Smoking Gun #3 — `PHYA0` Baseband Alive (`+0x1280d0 = 0x12880ab1`) While `PHYA0` RFA Returns `0xdeadc0de`

- **RE Findings (`q6_fw.elf` `0x4b32a908..0x4b32d778`, `0x4b375c20..0x4b375c84`, `0x4b376240..0x4b3762e0`, `0x4b3a2910..0x4b3a2cf0`, `0x4b3ce900..0x4b3cea50`)**:
  1. Exhaustive audit confirmed `wcss_pwr.rs` matches stock `WCSSAON`/`GCC`/`PMM`/`ZINC_RFA_CMN`/`WCSS_CC`/`ACMT`, and `q6_fw.elf` performs **zero** `TLMM` (`0x0100_xxxx`) GPIO accesses.
  2. Two clocked sequences present in stock `q6_fw.elf` were missing from `0.3rx3`'s `dbs_safe_rfa_wake`:
     - **Active `WCMN + 0x002c` reset pulse (`0x4b3762a8..0x4b3762d8`, `0x4b3ce978..0x4b3cea04`)**: stock asserts `bit[0] = 1` (for `PHYA0`) / `bit[2] = 1` (for `PHYB`) for `2 us` before deasserting `0` (`1000 us` settle), while strictly leaving `bit[1]` (`PHYA1`, unclocked) untouched! `0.3rx3` only cleared `bit[0]` without pulsing it.
     - **4-chain `PHYRF` RFA-bus bridge lane registers (`0x4b375c20..0x4b375c84`)**: for `ch = 0..4` (`stride 0x4000`), stock programs `+0x1b32a8 = 0x8001 + (ch<<13)`, `+0x1b32b0 = 0x8002 + (ch<<13)`, `+0x1b32b8 = 0x8025 + (ch<<13)`, `+0x1b32c0 = 0x8801 + (ch<<13)` alongside `+0x1b3230 = 0x7ff` and `+0x1b3250 = 1`.
  3. **Fix & Fallback Note (`0.3rx4`)**: Upgraded `dbs_safe_rfa_wake` in `crates/ath11k-wcss-hw/src/rf_cal.rs` to perform the safe `WCMN bit[0]/bit[2]` pulse (NEVER touching `bit[1]`) and `enable_all_chains_for_rfa` (`+0x1b32a8..c0` across all 4 chains), still strictly forbidding `PHY + 0x1d430c bit[16] = 1` and `0x0cb8_4008 bit[18] = 0`. If external QCN5054 (`PHYA0`) on QNAP 301w additionally depends on stock `rfaSupportInit` serial-bus RFIC strap (`0x4b3a2e5c..0x4b3a30a0`) or a board-specific external rail/clock line outside `DOMAIN_A`, already-alive `PHYB` (`2.4 GHz`, `0x40050200`) is fully unlocked for immediate passive OTA RX via Fixes #1, #2, and #4!

### 8.4 Smoking Gun #4 — `bw_mhz` Mis-Parsed & `LOCAL_PKT HP == TP == 30` / DST Ring `HP_ADDR_LSB`

- **Root Cause A (`firmware/q6-fw/src/htc_wmi_htt.rs`)**:
  - `wmi_chan_mode_to_bw_mhz` used wrong enum numbers (`20` -> `80 MHz`, `21` -> `160 MHz`), causing Linux `ath11k` `MODE_11AX_HE160 (20)` on `mac0` to parse as `80 MHz` and `MODE_11AX_HE20_2G (21)` on `mac1` to parse as `160 MHz` (breaking 2.4 GHz `PHYB` FE bandwidth tuning!). Also for 160 MHz, Linux `ath11k` puts primary 80 MHz center (`5210`) in `band_center_freq1` (`+0x74`) and full 160 MHz center (`5250`) in `band_center_freq2` (`+0x78`).
  - **Fix (`0.3rx4`)**: Implemented exact Linux `ath11k` `enum wmi_phy_mode` decoding in `ChannelBandwidth::from_wmi_phy_mode_mhz` (`15|20 => 160`, `10|13|14|18|19|23 => 80`, `6|7|9|12|17|22 => 40`, `_ => 20`) and `ChannelBandwidth::resolve_wmi_tune_freq_mhz` (`center2` when `bw == 160 && center2 >= 5000`), so `mac0` tunes `5250 MHz / 160 MHz` (`0x148200a0`) and `mac1` tunes `2412 MHz / 20 MHz` (`0x096c0014`).
- **Root Cause B (`crates/ath11k-wcss-hw/src/umac_lmac_hw.rs` & `firmware/q6-fw/src/radio_hw.rs`)**:
  - Disassembly of stock `whal_srng_hw_init` (`0x4b1a42f0..0x4b1a43dc`) proved SRC rings (`r17 == 0`, e.g. `LocalPkt`) write `TP_ADDR_LSB/MSB` to **`R0 + 0x14 / +0x18`** and clear `+0x2c = 0`, whereas DST rings (`r17 == 1`, e.g. **`FwDest`**) write `HP_ADDR_LSB/MSB` to **`R0 + 0x1c / +0x20`** and clear `+0x3c = 0`! `0.3rx3` mistakenly wrote `+0x14/+0x18` for `FwDest`.
  - Additionally, `arm_fw_local_rxdma` previously pre-posted `15` descriptors into a `16`-entry ring via 15 separate HP MMIO writes *before* `enable_rxdma0_local_fw_rx`; `RXDMA0`'s internal 16-entry prefetch FIFO immediately prefetched all 15 descriptors upon enable (`HP == TP == 30`).
  - **Fix (`0.3rx4`)**: Fixed `RxdmaController::setup_ring` SRC vs DST pointer offsets (`+0x14/+0x18/+0x2c` vs `+0x1c/+0x20/+0x3c`), reordered `arm_fw_local_rxdma` to enable `RXDMA0` before writing `LOCAL_PKT HP` once after populating DDR + barrier, and expanded `RXDMA_RING_ENTRIES` from `16` to **`24`** (`23` posted -> `HP = 46`, pool `0x4b96_2000..=0x4b97_9fff`, strictly `<= 0x4b97_ffff` with 24 KiB headroom below `0x4b98_0000`).

### 8.5 Complete Clock-Domain Audit of All Newly Touched `0.3rx4` MMIO Addresses

| Register / Range | Hardware Block | Clocked Domain | Stock `q6_fw.elf` Proof | `0.3rx4` Usage |
|---|---|---|---|---|
| `WMAC0/1 + 0x2a024` | `HWSCH` (`GLOBAL_CTRL`) | **YES** (`DOMAIN_A`/`B`) | `0x4b1a24b4`, `0x4b1be2f0`, `0x4b1bdde0` (`0x140`) | Write `320` MHz if `0` in `enable_mib_counters_and_hwsch_clk` |
| `WMAC0/1 + 0x2a108` | `HWSCH` (`SCHED_ENABLE`) | **YES** (`DOMAIN_A`/`B`) | `HwschController::init_fes_scheduler` (`bit[0] = 1`) | RMW `bit[0] = 1` (clock/core enable, zero TX rings) |
| `WMAC0/1 + 0x2c50c/1c/50/7c/8c` | `HWSCH` MIB control | **YES** (`DOMAIN_A`/`B`) | `0x4b1a261c`, `0x4b1c0138..0x4b1c01f0` | Enable `cycle_count` / `rx_clear_count` / `rx_frame_count` |
| `WMAC0/1 + 0x0c284` | `RXPCU` (`CLK_CTRL`) | **YES** (`DOMAIN_A`/`B`) | `0x4b1c0204..0x4b1c021c` (`(cur & 0xff07) \| 8`) | Enable RXPCU MIB/RX clock bit |
| `WMAC0/1 + 0x33000..=0x3304c` | `SFM` client min/max | **YES** (`DOMAIN_A`/`B`) | `whal_sfm_init` `0x4b32d480`, table `0x4b45d184` | 10-client SFM min/max buffer allocation |
| `WMAC0/1 + 0x330c0/d4/d8` | `SFM` avail/init/total | **YES** (`DOMAIN_A`/`B`) | `whal_sfm_init` `0x4b32d4ac..0x4b32d534` | Trigger SFM HW init (`0x3ff -> 0x3fd`, `avail > 0`) |
| `WMAC0/1 + 0x06070 + 0x2c` | `RXDMA0` `LOCAL_PKT` R0 | **YES** (`DOMAIN_A`/`B`) | `whal_srng_hw_init` `0x4b1a43dc` (SRC clear) | Clear `+0x2c = 0` on `LocalPkt` SRC ring |
| `WMAC0/1 + 0x06314 + 0x1c/20/3c` | `RXDMA0` `FW_DEST` R0 | **YES** (`DOMAIN_A`/`B`) | `whal_srng_hw_init` `0x4b1a43a0..a8` (DST HP_ADDR) | Write `FW_DEST` `HP_ADDR_LSB/MSB` at `+0x1c/+0x20`, clear `+0x3c` |
| `WCMN + 0x002c` `bit[0,2]` (`0x0cb5_002c`) | `WCMN` (`PHYA0`/`PHYB` rst) | **YES** (`WCMN`) | `0x4b37624c..0x4b3762d8`, `0x4b3ce978..0x4b3cea04` | Pulse `1 -> 2us -> 0` (NEVER touches `bit[1]`!) |
| `PHYA0/PHYB + 0x1b32a8/b0/b8/c0 + ch*0x4000` | `PHYRF` RFA bus bridge | **YES** (`DOMAIN_A`/`B`) | `0x4b375c20..0x4b375c84` (4 chains) | Program RFA bus bridge lane routing across `ch = 0..3` |

---

## 9. `#160` Live Hardware X-Ray Diagnosis & `0.3rx5` `PHYB` 2.4 GHz Zero-PA Passive RX Bring-Up

Live silicon X-ray `#160` of `0.3rx4` on IPQ8074 hw2.0 (QNAP 301w) proved the **entire digital WMAC RX pipeline is live and healthy** (`SFM_R0_AVAIL = 294`, `mac0 = 5250/160` & `mac1 = 2412/20`, `LOCAL_PKT HP=46, TP=32` actively prefetching 16 entries from DDR, 1.00 MHz WMAC counter ticking `Δ = +9.98M/10s`, 0 Ethernet drops, 0 crashes, ~26°C thermals), while exposing the exact remaining blockers keeping `PHYB` (`0x0c80_0000`, QCN5024, `rf=b:0x40050200`) silent (`chan_nf = 1`, `rxtd_nfcal_measured = 1`, `RXPCU_FSM = 0`, `rx_pkts = 0`).

### 9.1 Exact Hawkeye WMAC MIB & `RXPCU_FSM_STATUS` Register Offsets (`q6_fw.elf`)

Disassembly of `whal_mib_get_cycle_counts` (`0x4b1a323c..0x4b1a337c`, `0x4b27ec1c..0x4b27ec74`) and `whal_recv.c` (`0x4b19db78..0x4b19dba8`) corrected every Hawkeye WMAC counter/FSM offset:

| Logical Field | Old `0.3rx4` Offset | Exact Hawkeye Stock Offset | Stock `q6_fw.elf` Proof |
|---|---|---|---|
| `RX_CLEAR_COUNT` (CCA busy, 1 MHz) | `WMAC + 0x2c52c` | **`WMAC + 0x2c520`** | `0x4b1a32e4`, `0x4b27ec48` (explains `#160` `Δ=+9.98M/10s` at `+0x2c520` when `PHYB` was offline -> 100% CCA busy!) |
| `RX_CLEAR_EXT20` | — | **`WMAC + 0x2c524`** | `0x4b1a333c` |
| `TX_FRAME_COUNT` | `WMAC + 0x2c520` | **`WMAC + 0x2c528`** | `0x4b1a3304`, `0x4b27ec6c` |
| `CYCLE_COUNT` (1 MHz total clock) | `WMAC + 0x2c528` | **`WMAC + 0x2c538`** | `0x4b1a32c0`, `0x4b27ec34` |
| `MY_BSS_RX_CYCLE_COUNT` | `WMAC + 0x2c530` | **`WMAC + 0x2c53c`** | `0x4b1a3310` |
| `RX_FRAME_COUNT` | `WMAC + 0x2c524` | **`WMAC + 0x2a110`** | `0x4b1a32f0`, `0x4b27ec58` (`HWSCH` RX frame counter) |
| `RXPCU_FSM_STATUS_0/1/2` | `WMAC + 0x0d0b4/b8/bc` | **`WMAC + 0x11074 / 0x11078 / 0x1107c`** | `0x4b19db78..0x4b19dba8` (`whal_recv.c` RXPCU FSM readback) |

### 9.2 Four Root Causes Blocking `PHYB` 2.4 GHz Passive RX & Exact `0.3rx5` Fixes

1. **Missing `PHYB` Baseband RX INI (`phyRegIni 0x4b373f70..0x4b375980`)**:
   - `0.3rx4` never loaded the 2.4 GHz `PHYB` baseband RX INI tables (`BB_INIT_0 0x4b4f4148`, `BB_MODE_2G_20M 0x4b4f4db0`, `BB_POST 0x4b4fcd28`, `BB_4b536540[1] 0x4b4fb4a8`) or post-INI setup (`WFAX_PCSS_GLOBAL_CONFIG_L +0x080000 = 0x09c0`, `RXTD_GLOBAL_CTRL +0x128040 = 0x0100`, `DEMFRONT +0x130020 = 0xfec2`, `ROBE +0x1200b8`, 4-chain RXTD gain `+0x128310/+0x128314`).
   - **Fix (`0.3rx5`)**: Added `crates/ath11k-wcss-hw/src/phyb_2g_rx_ini.rs` + `apply_phyb_2g_rx_bb_ini` in `rf_cal.rs`, strictly omitting `TXTD` (`+0x088xxx`), `TXFD` (`+0x0exxx`/`+0x11xxxx`), and `PHYRF + 0x1a0148` (`TPC_GEN_CTRL`).
2. **Missing QCN5024 2.4 GHz RFA INI, Synth VCO Bias & RX Gain LUTs (`rfaConfig 0x4b3a3420..0x4b3a4d70`)**:
   - `0.3rx4` only wrote `set_synth_channel` without QCN5024's cold Synth/PLL/VCO bias (`+0x1d6140/4c/68`), per-chain LNA/Mixer/TIA/ADC analog bias (`RFA_2G_COMMON_20M 0x4b4e96b0`), RXDCO LUT clear (`+0x1e4000`, 1024 words), 192-word RX Gain dB LUT (`+0x1e5c00`), 384-word 20 MHz RX LNA/TIA/PGA Gain LUT (`+0x1e5000`, `0x4b4e9e00`), or post-synth RF bridge commit (`0x4b4ee048`: `+0x1d410c/110/834/81c`).
   - **Fix (`0.3rx5`)**: Added `apply_phyb_2g_rx_rfa_ini` and `apply_phyb_2g_post_synth` in `rf_cal.rs`, strictly omitting TX PA gain/bias registers (`+0x1e1300..+0x1e137c`, `+0x1e1040..+0x1e105c`). Verified `m3_fw.elf` (`GlobalSw::phyOn` at `0x4b02ea1c`) does NOT require changes because `firmware/m3-fw/` already boots cleanly (`a0:1/1,b:1/1`), runs `apply_phy_on`, and owns `PCSS_PDMEM`.
3. **Missing Hardware `NFCal` Trigger (`phy_dev_NFCal.c 0x4b39245c..0x4b3925b0`, `0x4b3ac758..0x4b3aca08`)**:
   - `0.3rx4` read `+0x1282e0` without enabling `+0x128188 bit[8]`, triggering `+0x128480 = 1`, or reading the actual per-chain 10-bit signed measured NF at `+0x12c078 / +0x12d078 / +0x12e078 / +0x12f078`.
   - **Fix (`0.3rx5`)**: Added `AgcAniController::trigger_and_latch_nf_cal` and `sign_extend_nf10`, wired into `bring_up_phy_rx_only`.
4. **WMAC `RXPCU` Abort Clobber + Missing `MACTX_PHY_ON` (`startPcuReceive 0x4b19d024..0x4b19daf8`)**:
   - `0.3rx4`'s `on_vdev_up` called `set_rx_filters(&[0xffff_ffff; 8])`, which wrote `0xffff_ffff` to **`WMAC + 0x0c038..+0x0c054`** — stock `startPcuReceive` proves `+0x0c038..+0x0c04c` are `RXPCU` RX-abort/mask registers that MUST be cleared (`+0x0920c = 0`, `+0x09210 &= 0x000f_0000`, `+0x0c038/40/48 = 0`, `+0x0c03c/44/4c &= 0x8000_0000`)!
   - Stock `startPcuReceive` (`0x4b19d078..0x4b19d0b4`) also asserts **`WMAC + 0x0a220`** (`bit[1] = 1`, then rising edge `bit[3]: 0 -> 1`) to send **`MACTX_PHY_ON`** over `AMPI` to `PHYB`, waking the PHY->WMAC RX interface (`WMAC + 0x09288` status `0x0ba0`).
   - **Fix (`0.3rx5`)**: Removed the bogus `set_rx_filters(&[0xffff_ffff; 8])` call from `on_vdev_up` and updated `RxPcuController::enable_nss_safe_fw_mgmt_rx` to execute the exact `startPcuReceive` abort-clear + `WMAC + 0x0a220` `MACTX_PHY_ON` pulse.

### 9.3 Complete Clock-Domain Audit of All Newly Touched `0.3rx5` MMIO Addresses

| Register / Range | Hardware Block | Clocked Domain | Stock `q6_fw.elf` Proof | `0.3rx5` Usage (Zero-PA) |
|---|---|---|---|---|
| `PHYB + 0x080000` | `PCSS` (`GLOBAL_CONFIG_L`) | **YES** (`DOMAIN_B`, outside `PCSS_PDMEM`!) | `0x4b4f4db0`, `0x4b37417c` (`0x09c0`) | 2.4 GHz 20 MHz mode config (NEVER `< 0x080000`) |
| `PHYB + 0x120090..+0x12223c` | `ROBE` | **YES** (`DOMAIN_B`) | `0x4b4f4148`, `0x4b374740` | RX baseband engine INI + `+0x1200b8` post-INI |
| `PHYB + 0x128020..+0x129660` | `RXTD` | **YES** (`DOMAIN_B`) | `0x4b4f4148/db0/cd28/b4a8`, `0x4b39245c` | Un-halt (`+0x128040 = 0x100`), AGC/CCA/RSSI, `NFCal` (`+0x128188`, `+0x128480`) |
| `PHYB + 0x12c050..+0x12f078` | `RXTD` per-chain NF | **YES** (`DOMAIN_B`) | `0x4b392508..0x4b392594`, `0x4b3ac758` | Read `+0x12c078..f078`, load `+0x12c050..f050` |
| `PHYB + 0x130020..+0x1304d8` | `DEMFRONT` | **YES** (`DOMAIN_B`) | `0x4b4f4148`, `0x4b374750` | RX demodulator frontend enable (`0xfec2`) |
| `PHYB + 0x1a0058..+0x1a019c` | `PHYRF` RX timing | **YES** (`DOMAIN_B`) | `0x4b4f4148/db0` (omits `+0x1a0148` TPC!) | RX/RF-IF timing (ZERO TPC, `+0x1a1b4c` stays muted) |
| `PHYB + 0x1d4008..+0x1d4834` | `IRON2G` global/bridge | **YES** (`DOMAIN_B`) | `0x4b4e4db8`, `0x4b4ee048` | Broadcast mask, lane mux, post-synth bridge commit |
| `PHYB + 0x1d6024`, `+0x1d6140/4c/68` | `IRON2G` Synth0 PLL | **YES** (`DOMAIN_B`) | `0x4b4e4db8`, `0x4b3c817c` (`bit[14]` lock) | QCN5024 2.4 GHz VCO/PLL bias + read-only lock status |
| `PHYB + 0x1e000c..+0x1f8468` | `IRON2G` per-chain RX FE | **YES** (`DOMAIN_B`) | `0x4b4e4db8`, `0x4b4e96b0` (ZERO TX PA regs) | QCN5024 RX LNA/Mixer/TIA/ADC analog bias |
| `PHYB + 0x1e4000..+0x1e5efc` | `IRON2G` RXDCO & Gain LUTs | **YES** (`DOMAIN_B`) | `0x4b4e4db8`, `0x4b4e9e00` | RXDCO clear (`+0x1e4000`), Gain dB (`+0x1e5c00`) & 20M (`+0x1e5000`) LUTs |
| `WMAC0/1 + 0x0920c/10/88` | `MCMN` RX abort/status | **YES** (`DOMAIN_A`/`B`) | `startPcuReceive 0x4b19d048..0x4b19d064` | Clear RX abort (`+0x0920c = 0`), sample `+0x09288` |
| `WMAC0/1 + 0x0a220` | `MACTX` (`PHY_ON_CTRL`) | **YES** (`DOMAIN_A`/`B`) | `startPcuReceive 0x4b19d078..0x4b19d0b4` | Assert `MACTX_PHY_ON` (`bit[1]=1`, `bit[3]: 0->1`) |
| `WMAC0/1 + 0x0c038..+0x0c04c` | `RXPCU` RX abort/mask | **YES** (`DOMAIN_A`/`B`) | `startPcuReceive 0x4b19d0dc..0x4b19d124` | Clear RX aborts (removes `0.3rx4` `0xffff_ffff` clobber) |
| `WMAC0/1 + 0x11074..+0x1107c`, `+0x2a110`, `+0x2c520..3c` | `RXPCU` FSM & `HWSCH` MIB | **YES** (`DOMAIN_A`/`B`) | `0x4b19db78`, `0x4b1a323c..0x4b1a337c` | Strictly read-only X-ray sampling |

### 9.4 Updated `0.3rx5` `pdev_stats` Hardware X-Ray Layout

| Offset | `wmi_pdev_stats` Field | `0.3rx5` Live Hardware Source | Expected Healthy `PHYB` (`2412/20`) Value |
|---|---|---|---|
| `+0x00` | `chan_nf` | Signed 10-bit CH0 HW NF (`PHY + 0x12c078[9:0]`) | `-98 .. -80 dBm` (`0xffff_ffa1` .. `0xffff_ffb0`) |
| `+0x04` | `tx_frame_count` | `WMAC + 0x2c528` (fixed!) | `0` (Zero-PA!) |
| `+0x08` | `rx_frame_count` | `WMAC + 0x2a110` (fixed!) | Incrementing on 2.4 GHz beacons/probes! |
| `+0x0c` | `rx_clear_count` | `WMAC + 0x2c520` (fixed!) | Real CCA busy count (`< cycle_count`!) |
| `+0x10` | `cycle_count` | `WMAC + 0x2c538` (fixed!) | Ticking at `1.00 MHz` (`Δ ≈ +10M / 10s`) |
| `+0x5c/+0x60/+0x64` | `self_triggers`/`sw_retry`/`illgl_rate` | `WMAC + 0x11074 / 0x11078 / 0x1107c` (fixed `RXPCU_FSM_STATUS_0/1/2`!) | Non-zero / active RXPCU FSM |
| `+0x80` | `tx.seq_posted` | `PHY + 0x1d6024` (`IRON2G_SYNTH0_PLL_STAT`) | `bit[14] == 1` (`0x4000` **PLL LOCKED!**) |
| `+0x84` | `tx.seq_failed_queueing` | `PHY + 0x1d4114` (`IRON2G_RFA_SYNTH_STATUS`) | Non-zero synth status |
| `+0x88` | `tx.seq_completed` | `PHY + 0x080000` (`WFAX_PCSS_GLOBAL_CONFIG_L`) | `0x0000_09c0` (2.4 GHz 20 MHz) |
| `+0x8c` | `tx.seq_restarted` | `PHY + 0x128040` (`RXTD_GLOBAL_CTRL`) | `0x0000_0100` (RXTD un-halted) |
| `+0x90` | `tx.mu_seq_posted` | `PHY + 0x128498` (`RXTD_AGC_SNAP0`) | Live AGC/CCA state |
| `+0x94` | `tx.mpdus_sw_flush` | `PHY + 0x12c078` (`RXTD_CH0_NFCAL_MEASURED`) | Signed 10-bit NF (e.g. `0x3a1` = `-95 dBm`) |
| `+0x98` | `tx.mpdus_hw_filter` | `PHY + 0x12d078` (`RXTD_CH1_NFCAL_MEASURED`) | Signed 10-bit NF |
| `+0x9c` | `tx.mpdus_truncated` | `PHY + 0x128480` (`RXTD_NFCAL_START`) | `bit[0] == 0` (NFCal complete) |
| `+0xa0` | `tx.mpdus_ack_failed` | `WMAC + 0x0a220` (`MACTX_PHY_ON_CTRL`) | `bit[3] == 1` (`MACTX_PHY_ON` asserted) |
| `+0xa4` | `tx.mpdus_expired` | `WMAC + 0x09288` (`MCMN_PHY_ON_STATUS`) | `0x0ba0` (PHY_ON ready) |
| `+0xb0` | `rx.rxdma_err` | `PHY + 0x1e0004` (`IRON2G_CH0_SYNTH_EN`) | `1` (RF chain 0 synth ungated) |
| `+0xb4` | `rx.rxdma_underrun` | `PHY + 0x1e0080` (`IRON2G_CH0_RX_GAIN_IDX`) | Live QCN5024 AGC gain index |
| `+0xb8` | `rx.mac_rx_err` | `PHY + 0x128198` (`RXTD_CCA_CTRL`) | `0x0006_eb91` |
| `+0xbc` | `rx.phy_err_drop` | `WMAC + 0x0c038` (`RXPCU_RX_ABORT0`) | `0` (NOT aborted!) |
