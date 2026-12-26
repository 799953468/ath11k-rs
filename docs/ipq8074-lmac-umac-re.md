# Qualcomm IPQ8074 (Hawkeye hw2.0) UMAC Data Path, LMAC Hardware MAC & `hostapd` WMI/HTT Protocol Reference

This hardware & protocol reference manual documents the verified MMIO initialization sequences, register maps, internal ring cross-linking, hardware descriptor pipelines, and Linux 7.3.9 `ath11k.ko` `hostapd` AP bring-up WMI/HTT wire specifications for **Qualcomm IPQ8074 (Hawkeye hw2.0 / QNAP 301w)**.

Every address, register offset, bitmask, ring linkage, WMI command/event ID, TLV tag, and struct offset below was extracted directly via static binary analysis of:
- **Stock Q6 Hexagon v55 firmware**: [q6_fw.elf](file:///c:/Users/799953468/Developer/ath11k/unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf) (`WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1`, `3,219,952` B `.text` disassembled via `llvm-objdump --mcpu=hexagonv55`)
- **Live Router Linux 7.3.9 Driver**: `/lib/modules/7.3.9/ath11k.ko` (`806,696` B AArch64 kernel module pulled from QNAP 301w and disassembled with full symbol table via `llvm-objdump`)
- **Cross-referenced against**: [ipq8074-wcss-re-map.md](file:///c:/Users/799953468/Developer/ath11k/docs/ipq8074-wcss-re-map.md) and [htc_wmi_htt.rs](file:///c:/Users/799953468/Developer/ath11k/firmware/q6-fw/src/htc_wmi_htt.rs)

---

## 1. Q6 Firmware Source Module Map & LMAC Addressing Architecture

### 1.1 Exact `whal_*` / `wal_*` Code Map Inside `q6_fw.elf`

Decoding Qualcomm's 10-byte `A_ASSERT` descriptors (`struct { u16 line; u32 expr_ptr; u32 file_ptr; }`) in `q6_fw.elf` `.rodata` (`0x4b4121f0..0x4b506610`) yields exact code address ranges for all UMAC/LMAC hardware modules:

| Q6 Source Module | Code Range in `q6_fw.elf` | Hardware Scope |
|---|---|---|
| `whal_hwsch.c` | `0x4b19941c..0x4b19bc00` | LMAC `HWSCH` (`+0x2a000`), `MCMN` (`+0x09000`) |
| `whal_interrupt.c` | `0x4b19bc80..0x4b19c800` | LMAC/UMAC IRQ dispatch & watchdog masks |
| `whal_recv.c` | `0x4b19c834..0x4b1a09d0` | `RXPCU` (`+0x0c000`), `RXOLE` (`+0x15000`), `RXDMA0/1` (`+0x06000`/`+0x36000`) |
| `whal_recv_recovery.c` | `0x4b1a09e0..0x4b1a1020` | `RXDMA0/1` & `WBM2RXDMA_LINK` ring recovery |
| `whal_reo` (`whal_sring` REO) | `0x4b1a1024..0x4b1a14a0` | `REO` (`0x0ca3_8000`) ring init & error/aging control |
| `whal_reset.c` | `0x4b1a1ad8..0x4b1a41a0` | `TXPCU`, `RXPCU`, `PDG`, `HWSCH`, `AMPI`, `CRYPTO` reset/enable |
| `whal_sring.c` | `0x4b1a41a0..0x4b1a4e00` | Generic UMAC/LMAC SRNG R0/R2 hardware programmer (`0x4b1a4424`) |
| `whal_tcl.c` | `0x4b1a4e68..0x4b1a5780` | `TCL` (`0x0ca4_4000`) ring & AST/hash table setup |
| `whal_tqm.c` | `0x4b1a57fc..0x4b1a5dd0` | `TQM` (`0x0ca3_c000`) global enable (`0x4b1a58b0`) & status |
| `whal_wbm.c` | `0x4b1a5fc8..0x4b1a6700` | `WBM` (`0x0ca3_4000`) idle/link/release ring setup & enable |
| `whal_xmit.c` | `0x4b1a6834..0x4b1b5000` | `HWSCH` FES rings, `PDG`, `TXDMA`, `TXOLE`, `TXPCU`, `SFM`, `TSF` |
| `whal_beacon.c` / `wal_swba.c` | `0x4b1b50b8..0x4b1b69ec` | Beacon `TBTT` / `TSF` / `SWBA` timer (`0x4b356bb0`) |
| `wal_soc_dev_hw.c` | `0x4b1ced98..0x4b1cf680` | `UMCMN` (`0x0ca4_0000`) IRQ mux & global enable |
| `wal_ast.c` | `0x4b1d5e08..0x4b1d7008` | Address Search Table (AST) peer/WDS/mcast management |
| `wal_tqm_cmn.c` / `wal_tqm.c` | `0x4b221324..0x4b23b8c8` | TQM flow queue (`TX_MSDU_FLOW`), MPDU gen/remove commands |
| `wal_dev_init.c` | `0x4b363338..0x4b3670b4` | Master UMAC/LMAC cold-init sequence (`0x4b364c50..0x4b365e50`) |

### 1.2 How Q6 Addresses Per-LMAC Hardware (`g_whal_mac_ctx`)

Verified at `0x4b2f69ec..0x4b2f6a38` in `q6_fw.elf`:
- Global array `g_whal_mac_ctx` lives at `0x4b6d37c8` with `0xb8` (`184` B) stride per MAC (`hw_mac_id` in `{0, 1, 2}`).
- For each LMAC `m`:
  - `g_whal_mac_ctx[m] + 0x04` = Q6 Virtual Base = `0xe5a8_0000 + (m << 18)` (`+0x40000` stride)
  - `g_whal_mac_ctx[m] + 0x08` = Physical Base = `0x0ca8_0000 + (m << 18)` (`WMAC0 = 0x0ca8_0000`, `WMAC1 = 0x0cac_0000`, `WMAC2 = 0x0cb0_0000`)
- All UMAC engines (`WBM`, `REO`, `TQM`, `UMCMN`, `TCL`, `CMN_PARSER`, `CCE`) are accessed via direct static Q6 VAs (`VA = phys - 0x0c00_0000 + 0xe500_0000`). In bare-metal Rust Q6 firmware (flat 1:1 physical mapping), replace `0xe5xx_xxxx` directly with `0x0cxx_xxxx`.

---

## 2. UMAC Hardware Data-Path Engine Initialization (`WBM`, `REO`, `TQM`, `TCL`, `UMCMN`, `RXDMA0/1`)

### 2.1 Master UMAC Bring-Up Order (Extracted from `wal_dev_init.c` `0x4b364c50..0x4b365e50`)

Q6 brings up the entire UMAC hardware fabric in **6 deterministic phases** (after WCSS clocks/resets/ACMT are released):

```mermaid
flowchart LR
    P1["1. Cross-link Internal Rings<br/>TCL<->TQM, TQM<->WBM, REO<->WBM"] --> P2["2. TCL Global & AST Base<br/>TCL+0x0864..70, 0x04b0..e4, 0x0014/28"]
    P2 --> P3["3. TQM Global Enable<br/>TQM+0x0000, 0x046c, 0x04e0, 0x0530"]
    P3 --> P4["4. REO Global & Ring Enable<br/>REO+0x0000, QDESC_LUT, AGING, HASH"]
    P4 --> P5["5. WBM Global & Ring Enable<br/>WBM+0x0000, 0x0004, 0x000c, 0x0010"]
    P5 --> P6["6. UMCMN IRQ Mux & LMAC RXDMA<br/>UMCMN+0x0080..c4 + HTT SRING_SETUP"]
```

### 2.2 Complete UMAC Internal & Host-Visible SRNG Inventory

Every hardware SRNG in the IPQ8074 UMAC fabric (exact names extracted from `q6_fw.elf` `0x4b42ca46..0x4b42cc60`) uses the uniform `0x58`-byte R0 configuration block (`BASE_LSB +0x00`, `BASE_MSB +0x04`, `ID +0x08`, `MISC +0x10`, `HP/TP_ADDR_LSB +0x14`, `HP/TP_ADDR_MSB +0x18`, `INT_SETUP +0x1c..+0x28`) and `0x08`-byte R2 `{HP, TP}` pair (`bits[19:0]` dword index).

#### Producer-to-Consumer Cross-Linking (`0x4b364c50..0x4b365060`)

In Qualcomm Hawkeye UMAC, internal hardware-to-hardware rings operate autonomously without CPU intervention by programming each **producer's `TP_ADDR`** to the **consumer's R2 `TP` MMIO physical address**, and each **consumer's `HP_ADDR`** to the **producer's R2 `HP` MMIO physical address**:

| Internal Ring Name | Producer R0 `BASE_LSB` | Producer R2 `HP` / `TP` | Consumer R0 `BASE_LSB` | Consumer R2 `HP` / `TP` | Verified PC in `q6_fw.elf` |
|---|---|---|---|---|---|
| **`TCL2TQM_ENT_RING`** (TCL -> TQM TX flow) | `TCL+0x06c8` (`0x0ca4_46c8`) | `TCL+0x2028` / `TCL+0x202c` | `TQM+0x0010` (`0x0ca3_c010`) | `TQM+0x3000` / `TQM+0x3004` | `0x4b364cf4..0x4b364d38` |
| **`TQM_CMD_RING` / `FW2TQM_ENT`** | Q6 SW / `HWSCH` | `TQM+0x3010` (`0x0ca3_f010`) | `TQM+0x00c0` (`0x0ca3_c0c0`) | `TQM+0x3010` / `TQM+0x3014` | `0x4b364c54..0x4b364c94` |
| **`TQM2WBM_REL_RING`** (TX comp -> WBM) | `TQM+0x02d0` (`0x0ca3_c2d0`) | `TQM+0x3040` / `TQM+0x3044` | `WBM+0x05a0` (`0x0ca3_45a0`) | `WBM+0x3070` / `WBM+0x3074` | `0x4b364d50..0x4b364d90` |
| **`WBM2TQM_DESC_RING`** (Link desc -> TQM) | `WBM+0x0128` (`0x0ca3_4128`) | `WBM+0x3008` / `WBM+0x300c` | `TQM+0x0328` (`0x0ca3_c328`) | `TQM+0x3048` / `TQM+0x304c` | `0x4b364da4..0x4b364de4` |
| **`REO2WBM_REL_RING`** (REO release -> WBM) | `REO+0x013c` (`0x0ca3_813c`) | `REO+0x3018` / `REO+0x301c` | `WBM+0x05f8` (`0x0ca3_45f8`) | `WBM+0x3078` / `WBM+0x307c` | `0x4b364e30..0x4b364e70` |
| **`WBM2REO_DESC_RING`** (Link desc -> REO) | `WBM+0x0180` (`0x0ca3_4180`) | `WBM+0x3010` / `WBM+0x3014` | `REO+0x04ac` (`0x0ca3_84ac`) | `REO+0x3068` / `REO+0x306c` | `0x4b364e84..0x4b364ec4` |
| **`SW2WBM_RELEASE`** (Host/FW -> WBM) | `WBM+0x08b8` (`0x0ca3_48b8`) | `WBM+0x30b8` / `WBM+0x30bc` | WBM internal | `WBM+0x30bc` | `0x4b364ed8..0x4b364f18` |
| **`WBM2FW_LINK_RING`** (Link desc -> FW) | `WBM+0x00d0` (`0x0ca3_40d0`) | `WBM+0x3000` / `WBM+0x3004` | Q6 SW | `WBM+0x3000` | `0x4b364f30..0x4b364f78` |
| **`WBM2FW_REL_BUF_RING`** (FW rel -> WBM) | `WBM+0x0230` (`0x0ca3_4230`) | `WBM+0x3020` / `WBM+0x3024` | Q6 SW | `WBM+0x3020` | `0x4b364f90..0x4b364fd4` |
| **`SW2REO_REINJECT`** (FW/Host -> REO) | `REO+0x0454` (`0x0ca3_8454`) | `REO+0x3060` / `REO+0x3064` | REO internal | `REO+0x3064` | `0x4b365010..0x4b36505c` |

### 2.3 `TQM` (`0x0ca3_c000`) Exact Initialization Sequence

Verified directly from `whal_tqm.c` (`0x4b1a58b0..0x4b1a58e4`) and `wal_dev_init.c` (`0x4b364cc4..0x4b364ce0`, `0x4b3657c4..0x4b3657f4`):

| Step | Physical Addr | Offset | Register Role | Exact Q6 Operation / Value |
|---:|---|---:|---|---|
| 1 | `0x0ca3_c010` | `+0x0010` | `TQM_R0_TCL2TQM_ENT_RING` (`BASE_LSB`..`+0x54`) | Configure entrance ring DDR base, size, ID, `TP_ADDR = 0x0ca4_602c` (`TCL+0x202c`) |
| 2 | `0x0ca3_c0c0` | `+0x00c0` | `TQM_R0_CMD_RING0` (`TQM_HIPRI_CMD_RING`) | Configure Q6 high-priority TQM command ring (`HP = 0x0ca3_f010`) |
| 3 | `0x0ca3_c118` / `+0x0170` | `+0x0118..+0x0278` | `TQM_LOWPRI_CMD` / `STATUS` rings | Configure low-priority cmd & status rings (`R2` at `0x0ca3_f018..0x0ca3_f03c`) |
| 4 | `0x0ca3_c2d0` | `+0x02d0` | `TQM_R0_TQM2WBM_REL_RING` | TX completion / MSDU release ring -> `WBM+0x05a0` (`HP_ADDR = 0x0ca3_7074`) |
| 5 | `0x0ca3_c328` | `+0x0328` | `TQM_R0_WBM2TQM_DESC_RING` | Link-descriptor replenish ring <- `WBM+0x0128` (`TP_ADDR = 0x0ca3_7008`) |
| 6 | `0x0ca3_c4e0` | `+0x04e0` | `TQM_R0_TX_COMP_ROUTING` / `MISC_CTRL` | `RMW`: `val = (val & 0x0007_efbf) \| 0x0038_1000` (routes TX release completions to WBM rings & sets descriptor cache policy) |
| 7 | `0x0ca3_c000` | `+0x0000` | `TQM_R0_GEN_CONTROL` (`whal_tqm_init`) | `val &= 0x1b`; `val &= 0x1d` (clear reset/halt bits 2,1); then `val = (val & 0x1e) \| 0x01` (**set bit 0 `TQM_ENABLE`**) |
| 8 | `0x0ca3_c46c` | `+0x046c` | `TQM_R0_FLOW_QUEUE_CTRL` / `CACHE_CTRL` | Clear bit 17 (`val &= ~(1 << 17)`) to enable hardware flow-queue cache (`0x4b1a58e4`) |
| 9 | `0x0ca3_c530` | `+0x0530` | `TQM_R0_AGING_TIMER_CTRL` / `WATCHDOG` | Write `0x6400` into `bits[27:0]`, mask `& 0x73ff_ffff`, then **set bit 31 (`0x8000_6400`)** to enable TQM watchdog/timer (`0x4b3657c8..0x4b3657f4`) |
| 10 | `0x0ca3_c604`, `+0x069c`, `+0x0734` | `+0x0604/+0x069c/+0x0734` | `TQM_R0_QDESC_CACHE_CFG0..2` | Flow-queue (`TX_MSDU_FLOW` / `TX_MPDU_QUEUE`) DDR base & cache control (`wal_tqm.c` `0x4b22990c..0x4b229964`) |
| 11 | `0x0ca3_c960` | `+0x0960` | `TQM_R0_HW_RING_SYNC` / `THRESHOLD` | Sync/flow-empty threshold register (13 refs in `wal_tqm`, `0x4b1514dc`) |

### 2.4 `TCL` (`0x0ca4_4000`) Exact Initialization Sequence

Verified directly from `wal_dev_init.c` (`0x4b365094..0x4b3651dc`), `whal_tcl.c` (`0x4b1a4e2c..0x4b1a56f8`), and `0x4b35de28..0x4b35de90`:

| Step | Physical Addr | Offset | Register Role | Exact Q6 Operation / Value |
|---:|---|---:|---|---|
| 1 | `0x0ca4_4864` | `+0x0864` | **`TCL_R0_AST_BASE_ADDR_LSB`** | Write 32-bit physical base address of the DDR **Address Search Table (AST)** (`memw(TCL+0x864) = ast_paddr_lo`, `0x4b3650bc`) |
| 2 | `0x0ca4_4868` | `+0x0868` | **`TCL_R0_AST_BASE_ADDR_MSB`** | Write upper 8 bits `[39:32]` of AST physical base (`ast_paddr_hi & 0xff`, `0x4b3650cc`) |
| 3 | `0x0ca4_486c` | `+0x086c` | **`TCL_R0_AST_HASH_ENTRY_COUNT`** | Write `max_ast_entries` (`u16` from SOC config, e.g. `4096`, `0x4b3650d8`) |
| 4 | `0x0ca4_4870` | `+0x0870` | **`TCL_R0_AST_HASH_SEED` / `VDEV_CFG`** | Write `(seed_hi << 16) \| ast_hash_cfg` (`0x4b3650dc`) |
| 5 | `0x0ca4_44b0..+0x04b8` | `+0x04b0..+0x04b8` | `TCL_R0_VDEV_MAP_BASE_LSB/MSB/CTRL` | Write Peer/VDEV metadata base & enable bit 0 (`0x4b3650fc..0x4b365118`) |
| 6 | `0x0ca4_4014` | `+0x0014` | **`TCL_R0_CONS_RING_CMN_CTRL_REG`** | `RMW`: `val = (val & 0x000f_fff9) \| 0x06` (`0x4b36518c`). Later in `whal_tcl_init` (`0x4b1a5098..0x4b1a5108`), sequentially sets **bit 7** (`0x80` = `TCL_SW_RING_ENABLE`), **bit 3** (`SW2TCL1`), **bit 4** (`SW2TCL2`), **bit 5** (`SW2TCL3`), polling `TCL+0x0408` after each bit! |
| 7 | `0x0ca4_4028` | `+0x0028` | **`TCL_R0_MISC_CTRL`** | `RMW`: `val = (val & 0xfeeb_f1e3) \| 0x0114_0000 \| ((addrx_en ^ 1) << 3)` (`0x4b365198..0x4b3651a0`) — enables `TCL_DATA -> TQM` hardware routing & AST lookup! |
| 8 | `0x0ca4_44e4` | `+0x04e4` | `TCL_R0_DSCP_TID_MAP_CTRL` | `RMW`: set bit 8 (`0x100`), then set bit 5 (`0x20`) (`0x4b3651a4..0x4b3651c8`) |
| 9 | `0x0ca4_704c` | `CMN_PARSER+0x004c` | `CMN_PARSER_R0_ENABLE` | `RMW`: `val = (val & 0x0f00) \| 0x00ff` (enables L2/L3/L4 header parser for TCL/TXOLE, `0x4b3651d8`) |
| 10 | `0x0ca4_46c8` | `+0x06c8` | `TCL_R0_FW2TCL1` / `TCL2TQM` output | Ring setup (`HP_ADDR = 0x0ca3_f000` `TQM+0x3000`, `R2 = 0x0ca4_6028/602c`) |
| 11 | `0x0ca4_4510..+0x0618` | `+0x0510..+0x0618` | `SW2TCL1..SW2TCL4` R0 (`0x58` stride) | Programmed by Host Linux `ath11k` / NSS `wifili`; R2 HP/TP at `0x0ca4_6000..0x0ca4_601c` |
| 12 | `0x0ca4_4670` / `+0x0720` | `+0x0670` / `+0x0720` | `SW2TCL_CMD` (`GSE`) & `TCL_STATUS` | GSE AST-update command & status rings (`R2` at `0x0ca4_6020..0x0ca4_6034`) |
| 13 | `0x0ca4_5014..+0x1020` | `+0x1014..+0x1020` | `TCL_R1_QDESC_LUT_BASE0/1` (R1) | Secondary peer-entry / TID lookup base registers (`0x4b35de28..0x4b35de88`) |

### 2.5 `REO` (`0x0ca3_8000`) Exact Initialization Sequence (Q6 + Host `ath11k.ko`)

`REO` initialization is split cleanly between **Q6 firmware** (`wal_dev_init.c` `0x4b365810..0x4b365a80` + `0x4b35dd74..0x4b35de10`) and **Host Linux `ath11k.ko`** (`ath11k_hw_ipq8074_reo_setup` at `0x37a20` + `ath11k_hal_reo_init_cmd_ring` at `0x506c`):

#### Q6 Firmware `REO` Setup (`q6_fw.elf`)
1. **Cross-link REO <-> WBM** (`0x4b364e30..0x4b364ec4`):
   - `REO+0x013c` (`REO2WBM_REL_RING`) -> `WBM+0x05f8` (`HP/TP = REO+0x3018 / WBM+0x307c`)
   - `WBM+0x0180` (`WBM2REO_DESC_RING`) -> `REO+0x04ac` (`REO_CMD`, `HP/TP = WBM+0x3010 / REO+0x306c`)
   - `REO+0x0454` (`SW2REO_REINJECT`) (`R2 = REO+0x3060/3064`)
2. **Program `RX_REO_QUEUE` Lookup Tables** (`0x4b35dd74..0x4b35de04`):
   - `REO+0x067c` (`HAL_REO1_QDESC_LUT_BASE0`) = 32-bit physical base `[31:0]` of `RX_REO_QUEUE` descriptor pool
   - `REO+0x0680` (`HAL_REO1_QDESC_LUT_BASE1`) = upper address / bank 1 base
   - `REO+0x0684` / `REO+0x0688` (`HAL_REO1_MISC_CTL`) = secondary LUT & cache enable
3. **Global Ring Enable (`REO+0x0000` = `HAL_REO1_GEN_ENABLE`)** (`0x4b365814..0x4b365a7c`):
   - Q6 inspects `BASE_MSB` (`bits[23:8]` or `bits[27:8]` non-zero) for every configured REO ring and sets its exact bit in **`REO+0x0000`**, plus **bit 0 (`GLOBAL_ENABLE`)**:
     - `bit 0`: Global REO enable
     - `bit 8` (`+0x0038` `SW2REO0` / `RXDMA2REO0`), `bit 9` (`+0x0090` `RXDMA2REO1`), `bit 10` (`+0x00e8` `RXDMA2REO2`), `bit 11` (`+0x0140` `REO2WBM`), `bit 12` (`+0x02a0` `REO2SW1`), `bit 13` (`+0x02f8` `REO2SW2`), `bit 14` (`+0x0350` `REO2SW3`), `bit 15` (`+0x03a8` `REO2SW4`), `bit 16` (`+0x0400` `REO_EXCEPTION`), `bit 17` (`+0x0458` `SW2REO_REINJECT`), `bit 18` (`+0x04b0` `REO_CMD`), `bit 19` (`+0x0508` `REO_STATUS`), `bit 20` (`+0x0198` `REO2FW`), `bit 21` (`+0x01f0` `REO2TCL`).

#### Host Linux `ath11k.ko` `REO` Setup (`ath11k_hw_ipq8074_reo_setup` at `0x37a20`)
1. `REO+0x0000` (`HAL_REO1_GEN_ENABLE`): `val = (read(REO+0x0000) & 0xfc7f_ffff) | 0x0000_000c` (clears hash-override bits `[25:23]`, sets **bit 2 `AGING_LIST_ENABLE`** + **bit 3 `AGING_FLUSH_ENABLE`**).
2. `REO1_AGING_THRESHOLD_IX_0..3` (`+0x0564`, `+0x0568`, `+0x056c`, `+0x0570` for BE/BK/VI/VO): write **`0x0000_9c40`** (`40,000` µs = 40 ms aging timeout) to all 4 registers.
3. `REO1_DEST_RING_CTRL_IX_0..3` (`REO+0x0004`, `+0x0008`, `+0x000c`, `+0x0010`):
   - Write **`0x8d18_d100`** to all 4 registers (or `0x0046_8800` to `IX_0` when single-ring / non-hashed).
   - Bitfield encoding of `0x8d18_d100`: `bits[7:0] = 0`, followed by eight 3-bit hash slots `[10:8]..[31:29]` = `{1, 2, 3, 4, 1, 2, 3, 4}` -> round-robin hash steering across **`REO2SW1..REO2SW4`**!
4. `ath11k_hal_reo_init_cmd_ring` (`0x506c`): pre-stamps every descriptor in `REO_CMD` (`+0x04ac`) at `desc+0x04` with sequential 16-bit `cmd_number = 1..N`.

### 2.6 `WBM` (`0x0ca3_4000`) Exact Initialization Sequence

Verified directly from `wal_dev_init.c` (`0x4b365920..0x4b365bfc`) and `whal_wbm.c` (`0x4b1a5ddc..0x4b1a6620`):

| Step | Physical Addr | Offset | Register Role | Exact Q6 Operation / Value |
|---:|---|---:|---|---|
| 1 | `0x0ca3_4860` | `+0x0860` | **`WBM_R0_IDLE_LINK_RING_BASE_LSB`** | Host/FW allocates link-descriptor pool in DDR and populates `WBM_IDLE_LINK` (`R2 HP/TP = 0x0ca3_70b0/70b4`) |
| 2 | `0x0ca3_4000` | `+0x0000` | **`WBM_R0_WBM_IDLE_LIST_CONTROL`** | `RMW`: `val = (read(WBM+0x0000) & 0x82) \| 0x7d` (enables WBM scatter-gather, idle-link fetch, and link-desc recycle, `0x4b365a88..0x4b365a90`) |
| 3 | `0x0ca3_4004` | `+0x0004` | **`WBM_R0_LINK_RING_ENABLE`** | Bitmask of active WBM->Consumer link rings (`BASE_MSB[23:8] != 0`): `bit 0` (`+0x00d4` `WBM2FW_LINK`), `bit 1` (`+0x012c` `WBM2TQM`), `bit 2` (`+0x0184` `WBM2REO`), `bit 3` (`+0x01dc` `WBM2RXDMA_LINK`), `bit 4` (`+0x0234` `WBM2FW_REL`), `bit 5` (`+0x028c` `WBM2RXDMA0`), `bit 6` (`+0x02e4` `WBM2RXDMA1`), `bit 7` (`+0x033c` `WBM2RXDMA2`) (`0x4b365a94..0x4b365b18`) |
| 4 | `0x0ca3_400c` | `+0x000c` | **`WBM_R0_RELEASE_RING_ENABLE`** | Bitmask of active Producer->WBM release rings: `bit 0` (`+0x05a4` `TQM2WBM`), `bit 1` (`+0x05fc` `REO2WBM`), `bit 2` (`+0x0654` `FW2WBM`), `bit 4` (`+0x0704` `RXDMA0_2WBM`), `bit 5` (`+0x075c` `RXDMA1_2WBM`), `bit 6` (`+0x07b4` `RXDMA2_2WBM`) (`0x4b365b1c..0x4b365b80`) |
| 5 | `0x0ca3_4010` | `+0x0010` | **`WBM_R0_SW_RELEASE_RING_ENABLE`** | Bitmask of active Host SW release rings: `bit 0` (`+0x08bc` `SW2WBM_RELEASE`), `bit 1` (`+0x0914` `WBM2SW0` TX comp 0), `bit 2` (`+0x096c` `WBM2SW1` TX comp 1), `bit 3` (`+0x09c4` `WBM2SW2` TX comp 2), `bit 4` (`+0x0a1c` `WBM2SW3` RX err/rel), `bit 5` (`+0x0a74` `WBM2SW4` aux) (`0x4b365b84..0x4b365bfc`) |

### 2.7 `UMCMN` (`0x0ca4_0000`) Interrupt Routing & Mux Setup

Verified directly from `wal_dev_init.c` (`0x4b365d40..0x4b365e50`):
Q6 programs the 18 `UMCMN` interrupt enable/mask registers (`+0x0080..+0x00c4`) to route UMAC SRNG interrupts (TCL/TQM/REO/WBM) to Q6 L2VIC and APPS GIC:
- `UMCMN+0x0080 = 0x0001_ffff`, `+0x0084 = 0x00ff_ffff`, `+0x0088 = 0x0001_007f`, `+0x008c = 0x0000_000f`
- `UMCMN+0x0090 = 0xff3f_ffff`, `+0x0094 = 0x1fff_ffff`, `+0x0098 = 0x1fff_ffff`, `+0x009c = 0x0000_7fff`
- `UMCMN+0x00a0 = 0xffff_000f`, `+0x00a4 = 0xffff_ff7f`, `+0x00a8 = 0x00ff_ffff`, `+0x00ac = 0x0000_ffff`, `+0x00b0 = 0x0003_ffff`
- `UMCMN+0x0038..+0x0064` & `+0x007c`: corresponding W1C interrupt status registers serviced in `wal_soc_dev_hw.c` (`0x4b1ceef8..0x4b1cf620`).

### 2.8 Per-LMAC `RXDMA0` (`WMACn + 0x06000`) & `RXDMA1` (`WMACn + 0x36000`) -> `REO` Routing

Verified directly from `whal_recv.c` (`0x4b19f374..0x4b1a0870`) and `ath11k_dp_tx_htt_srng_setup` (`0x29db0`):
When Linux `ath11k` sends **`HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)`** (52 bytes) on CE4 for each radio (`pdev_id = 1..3`), Q6 programs the LMAC `RXDMA0` / `RXDMA1` SRNG registers directly:

| `RXDMA` Instance | R0 `BASE_LSB` Offset | R2 `HP` / `TP` Offset | Hardware Ring Name (`q6_fw.elf`) | Role & Routing |
|---|---:|---:|---|---|
| **`RXDMA0` (`+0x06000`)** | `+0x0070` | `+0x2008` / `+0x200c` | `RX_SRC_RING_LOCAL_PKT` | Q6-local RX buffer refill ring (mgmt/control/FW RX) |
| **`RXDMA0` (`+0x06000`)** | `+0x00e0` | `+0x2010` / `+0x2014` | `RX_SRC_RING_REMOTE_PKT` (`HAL_RXDMA_BUF`) | **Host/NSS RX data buffer refill ring** (programmed via `HTT_SRING_SETUP` `ring_type=0x0e`, `ring_id=0x00`) |
| **`RXDMA0` (`+0x06000`)** | `+0x0150` | `+0x2018` / `+0x201c` | `RX_SRC_RING_LOCAL_DESC` (`WBM2RXDMA_LINK`) | Link descriptors supplied from WBM (`WBM+0x0288/02e0/0338`) |
| **`RXDMA0` (`+0x06000`)** | `+0x01ac` | `+0x2020` / `+0x2024` | `RX_DEST_RING_WBM_DEST` (`RXDMA2WBM_REL`) | RX error/flush buffers released to `WBM+0x0700/0758/07b0` |
| **`RXDMA0` (`+0x06000`)** | `+0x0204` / `+0x0208` | `+0x2028` / `+0x202c` | `RX_DEST_RING_REO_DEST` (`RXDMA2REO_CMD`) | **Primary Data RX -> REO Entrance Ring** (cross-linked to `REO+0x0034/+0x008c/+0x00e4` `RXDMA2REO0..2`!) |
| **`RXDMA0` (`+0x06000`)** | `+0x0138/+0x013c/+0x014c` | — | `RXDMA0_MISC_CFG` / `REO_ROUTE_CTL` | Selects default destination (`REO` vs `FW` vs `WBM`) per frame type (Data -> REO, Mgmt/Ctrl -> `FW_DEST`!) |
| **`RXDMA0` (`+0x06000`)** | `+0x03d4` / `+0x0438` | — | `RXDMA0_ENABLE` / `STATUS` | Global RXDMA0 enable & flush status |
| **`RXDMA1` (`+0x36000`)** | `+0x00e0` | `+0x2010` / `+0x2014` | `RX_SRC_RING_MONITOR_PKT` (`HAL_RXDMA_MONITOR_BUF`) | Host monitor-mode RX packet refill (`HTT_SRING_SETUP` `ring_type=0x10`) |
| **`RXDMA1` (`+0x36000`)** | `+0x0150` | `+0x2018` / `+0x201c` | `RX_SRC_RING_MONITOR_STATUS` (`HAL_RXDMA_MONITOR_STATUS`) | Host monitor status/PPDU stats ring (`HTT_SRING_SETUP` `ring_type=0x0f`) |
| **`RXDMA1` (`+0x36000`)** | `+0x0208` | `+0x2028` / `+0x202c` | `RX_DEST_RING_MONITOR_DEST` (`HAL_RXDMA_MONITOR_DST`) | Host monitor dest ring (`HTT_SRING_SETUP` `ring_type=0x11`) |
| **`RXDMA1` (`+0x36000`)** | `+0x0138/+0x013c/+0x014c/+0x01a8/+0x03d8/+0x03fc/+0x0414` | — | `RXDMA1` filter, TLV enable & drain control | Programmed on `HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG (0x0c)` |

---

## 3. LMAC Hardware MAC Engine (`WMAC0` / `WMAC1` / `WMAC2`)

All register offsets below are relative to `WMACn_BASE` (`WMAC0 = 0x0ca8_0000`, `WMAC1 = 0x0cac_0000`, `WMAC2 = 0x0cb0_0000`) and each sub-block's local offset from [ipq8074-wcss-re-map.md](file:///c:/Users/799953468/Developer/ath11k/docs/ipq8074-wcss-re-map.md).

### 3.1 `HWSCH` (`WMACn + 0x2a000`, Size `0x6000`) — Scheduler Command Ring (FES), TSF & Beacon TBTT

Verified directly from `whal_hwsch.c` (`0x4b1999a0..0x4b199d00`), `whal_xmit.c` (`0x4b1a7720..0x4b1a8040`, `0x4b1b4f60..0x4b1b5040`), and `whal_beacon.c` (`0x4b1b5238`, `0x4b356bb0..0x4b356c80`):

| Sub-Block Offset | WMAC Offset | Register Role | Exact Hardware Format & Q6 Verified Sequence |
|---:|---:|---|---|
| `HWSCH+0x0000` | `+0x2a000` | `HWSCH_R0_SCHED_CMD_RING_CFG[n]` | Per-ring (`0..15`) scheduler priority / EDCA queue mapping (`0x4b1a7734`) |
| `HWSCH+0x0024` | `+0x2a024` | `HWSCH_R0_GLOBAL_CTRL` | Master HWSCH enable & pause/resume control (`0x4b1a24b4`) |
| `HWSCH+0x0108` | `+0x2a108` | `HWSCH_R0_SCHED_ENABLE` | Master TX scheduler enable (bit 0 = enable, `0x4b1a25a4`) |
| `HWSCH+0x0110` | `+0x2a110` | `HWSCH_R0_RING_PAUSE_CTRL0` | Cleared to `0` on init to unpause FES rings `0..15` (`0x4b1999b0`) |
| `HWSCH+0x0114` | `+0x2a114` | `HWSCH_R0_RING_PAUSE_CTRL1` | Cleared to `0` on init (`0x4b1999bc`) |
| `HWSCH+0x0118` | `+0x2a118` | **`HWSCH_R0_TSF_AND_RING_CTRL`** | `bits[18:17]` = **`TSF1` / `TSF2` timer enable bits** (read via `lsr(r4, #0x11) & 3` at `0x4b356bdc..0x4b356be8`!); masked with `0x03e7_ffff` during ring reset (`0x4b1999e0`) |
| `HWSCH+0x011c` | `+0x2a11c` | `HWSCH_R0_FES_CTRL` | FES execution mode / flush control (`0x4b1a248c`) |
| `HWSCH+0x0134` / `+0x014c` | `+0x2a134/+0x2a14c` | `HWSCH_R0_IFS_SLOT_CFG` | Slot time (9 µs / 20 µs), SIFS (10/16 µs), PIFS, EIFS (`0x4b1a208c`, `0x4b1a2574`) |
| `HWSCH+0x0244..+0x0250` | `+0x2a244..+0x2a250` | **`HWSCH_R0_EDCA_BACKOFF_TIMER[0..3]`** | 4 hardware EDCA/AIFS backoff timers (AC_BE/BK/VI/VO): `bit 31` = enable, `bits[14:0]` = timer value (`min(val, 0x7fff) \| 0x8000_0000`, `0x4b1a7f78..0x4b1a8024`) |
| `HWSCH+0x0264` / `+0x0268` | `+0x2a264/+0x2a268` | `HWSCH_R0_SCHED_CMD_RING_EN` | `[31:16]` = 16-bit per-ring enable bitmask (1 bit per FES command ring `0..15`, `0x4b199a24..0x4b199a34`) |
| **`HWSCH+0x02bc..+0x02c8`** | `+0x2a2bc..+0x2a2c8` | **`HWSCH_R0_TSF1_TIMER_LOAD` (`TSF1`)** | **4-word TSF1 / Beacon TBTT1 timer**: `+0x02bc` = `TSF1_NEXT_TBTT_LO`, `+0x02c0` = `TSF1_NEXT_TBTT_HI`, `+0x02c4` = `TSF1_PERIOD` (beacon interval in µs, e.g. `102400`), `+0x02c8` = `TSF1_CTRL` (`0` = start/arm, `0x4b1b4fd0..0x4b1b4ff4`) |
| **`HWSCH+0x02fc..+0x0308`** | `+0x2a2fc..+0x2a308` | **`HWSCH_R0_TSF2_TIMER_LOAD` (`TSF2`)** | **4-word TSF2 / Beacon TBTT2 timer**: `+0x02fc` = `TSF2_NEXT_TBTT_LO`, `+0x0300` = `TSF2_NEXT_TBTT_HI`, `+0x0304` = `TSF2_PERIOD`, `+0x0308` = `TSF2_CTRL` (`0x4b1b4f7c..0x4b1b4fa0`) |
| **`HWSCH+0x033c`** | `+0x2a33c` | **`HWSCH_R0_TBTT_TIMER_CTRL`** | Beacon TBTT / Pre-TBTT / SWBA timer enable & mask (`bit 0` = TSF1 TBTT enable, `bit 4` = TSF2 TBTT enable; `bits[31:12]` = 20-bit pre-TBTT / DMA beacon alert offset in µs, `0x4b1b4fa8`, `0x4b1b5238`, `0x4b356c2c`) |
| `HWSCH+0x0354` | `+0x2a354` | `HWSCH_R0_SWBA_CTRL` | Selects TSF1 (`bit 1 = 0`) vs TSF2 (`bit 1 = 1`) for SWBA interrupt (`0x4b356c64..0x4b356c80`) |
| `HWSCH+0x035c` / `+0x03c0` | `+0x2a35c/+0x2a3c0` | `HWSCH_R0_NAV_CCA_CTRL` | NAV / CCA / TXOP limit / protection control (`0x4b1a23a0..0x4b1a23c0`) |
| **`HWSCH+0x2468 + r*8`** | `+0x2c468 + r*8` | **`HWSCH_R2_CMD_RING[0..15]_BASE_AND_CFG`** | **16 FES Scheduler Command Rings** (`r = 0..15`, 8 bytes each: `+0` = ring base / descriptor ptr, `+4` = HP/TP/size control, `0x4b1a7f5c..0x4b1a7f70`) |
| `HWSCH+0x24f4` / `+0x24fc` | `+0x2c4f4/+0x2c4fc` | `HWSCH_R2_CMD_RING_FLUSH_0/1` | Cleared to `0` during ring init (`0x4b1999c8..0x4b1999d4`) |
| `HWSCH+0x2510` / `+0x2514` | `+0x2c510/+0x2c514` | `HWSCH_R2_RING_ARB_WEIGHT_0/1` | Ring arbitration weights: init `0x0f0f_aaaa` (`-0x0f0f5556`) & `0xffff_fffe` (`-2`, `0x4b199bf8..0x4b199c04`) |
| `HWSCH+0x2574` | `+0x2c574` | `HWSCH_R2_SCHED_RING_STATUS` | Active/idle status of all 16 FES rings (`0x4b199a40`) |
| `HWSCH+0x25e4` | `+0x2c5e4` | `HWSCH_R2_CMD_RING_GLOBAL_EN` | Written `0x0100_0001` (`bit 0` + `bit 24`) to arm FES scheduler command fetcher (`0x4b199be4`) |
| `HWSCH+0x25ec..+0x2600` | `+0x2c5ec..+0x2c600` | `HWSCH_R2_RING_HP_TP_CFG[0..5]` | Initialized with `0x0f0f_aaaa` arbitration/burst config (`0x4b199c10..0x4b199c50`) |

> [!TIP]
> **FES (Frame Exchange Sequence) Ring Architecture**: Each of the 16 `HWSCH` command rings holds a ring of `SCHEDULER_CMD` descriptors (`128` bytes each, pointing to a DDR TLV chain starting with `TX_FES_SETUP` -> `PDG_FES_SETUP` -> `PCU_PPDU_SETUP_INIT` -> `TX_MPDU_QUEUE_EXT` / `TX_RAW_OR_NATIVE_FRAME_SETUP` for beacons & mgmt frames). Ring 0..3 typically serve AC_BE/BK/VI/VO data, a dedicated high-priority ring serves **beacons** (triggered autonomously on TBTT by `HWSCH+0x033c`), and a dedicated ring serves **management frames** (`wal_tx_de_mgmt.c` / `WMI_MGMT_TX_SEND_CMDID`).

### 3.2 `PDG` (`WMACn + 0x00000`, Size `0x3000`) & TX Pipeline (`TXDMA` -> `TXOLE` -> `CRYPTO` -> `TXPCU` -> `AMPI`)

Verified from `q6_fw.elf` TLV pipeline strings (`0x4b45d05b..0x4b45d09b`: `pdg_txdma_tlv`, `txdma_txole_tlv`, `crypto_txpcu_tlv`, `txpcu_ampi_tlv`) and `whal_xmit.c` / `whal_reset.c`:

```mermaid
flowchart LR
    HWSCH["HWSCH (+0x2a000)<br/>SCHEDULER_CMD -> TX_FES_SETUP"] --> PDG["PDG (+0x00000)<br/>PDG_FES_SETUP / Rate & PPDU"]
    PDG --> TXDMA["TXDMA (+0x03000)<br/>Fetch MPDU/MSDU from DDR"]
    TXDMA --> TXOLE["TXOLE (+0x1e000)<br/>802.3->802.11 Encap, TSO, Cksum"]
    TXOLE --> CRYPTO["CRYPTO (+0x27000)<br/>Open / CCMP-128 / GCMP-256"]
    CRYPTO --> TXPCU["TXPCU (+0x0f000)<br/>A-MPDU Delim, Duration, BA"]
    TXPCU --> AMPI["AMPI (+0x12000)<br/>PHY TXFD/TXTD Interface"]
```

- **`PDG` (`WMACn + 0x00000`)**:
  - Control registers: `+0x0040..+0x00b8` (`PDG_R0_MISC_CTL`, `PDG_R0_MIN_MAX_TX_POWER`, `PDG_R0_RESPONSE_RATE_TABLE` for self-gen ACK/BA/CTS rates).
  - **Per-FES `PDG_FES_SETUP` TLV** (fed by `HWSCH` into `PDG` for every TX frame — beacons, mgmt, or data):
    - **PPDU Type (`pkt_type`)**: `0 = 802.11a (OFDM)`, `1 = 802.11b (CCK/DSSS)`, `2 = 802.11n (HT)`, `3 = 802.11ac (VHT)`, `4 = 802.11ax (HE)`
    - **Bandwidth (`bw`)**: `0 = 20 MHz`, `1 = 40 MHz`, `2 = 80 MHz`, `3 = 160 / 80+80 MHz`
    - **Rate / MCS (`rate_mcs`)**:
      - Legacy 11b: `0=1M, 1=2M, 2=5.5M, 3=11M` (with `short_preamble` bit)
      - Legacy 11a/g: `0=48M, 1=24M, 2=12M, 3=6M, 4=54M, 5=36M, 6=18M, 7=9M` (standard 802.11a SIGNAL rate nibble)
      - HT/VHT/HE: `MCS 0..11`, `NSS = 0..3` (`1..4` spatial streams), `GI/LTF` (`0=0.8µs, 1=1.6µs, 2=3.2µs`), `LDPC` (`0=BCC, 1=LDPC`), `STBC`, `tx_chain_mask` (`0x0f` for 4x4), `tpc` (0.5 dBm steps).
    - **Response Expectation (`response_type`)**: `0 = NO_RESPONSE` (beacons/multicast), `1 = ACK`, `2 = BA_64`, `3 = BA_256`, `4 = CTS` (after RTS).
- **`TXDMA` (`WMACn + 0x03000`)**:
  - `+0x0004/+0x0008/+0x000c` (`TXDMA_R0_CFG0..2`, enable & AXI burst size, `0x4b1bfb30..0x4b1bfbf8`)
  - `+0x0050/+0x0054/+0x0070/+0x0088..+0x00d4`: TX SFM buffer allocation & descriptor fetch control (`0x4b2f71a0..0x4b2f7350`)
  - `+0x09d4/+0x09e0/+0x09e4`: TXDMA watchdog & error status (`0x4b2f72c8..0x4b2f7508`)

### 3.3 `MCMN`, `TXPCU`, `RXPCU`, `AMPI` & `SFM` — MAC/BSSID Filter, Self-Gen ACK/BA/CTS, RX Enable & PHY Interface

Verified directly from `whal_hwsch.c` (`0x4b19b190..0x4b19b580`), `whal_recv.c` (`0x4b19dab0..0x4b19e000`), `whal_reset.c` (`0x4b1a1ec8..0x4b1a2d00`), and `whal_xmit.c` (`0x4b1a6c28..0x4b1a73c0`, `0x4b1b3230..0x4b1b34dc`):

| Sub-Block & Offset | WMAC Offset | Register Role | Verified Q6 Behavior / Bitfields |
|---|---:|---|---|
| **`MCMN+0x0000..+0x0050`** | `+0x09000..+0x09050` | `MCMN_R0_INTR_STATUS` / `MASK` | Per-MAC interrupt status & enable masks (HWSCH, TXPCU, RXPCU, RXDMA0/1, SWBA, TBTT, WDOG; `0x4b19b1b8..0x4b19b570`) |
| **`MCMN+0x0100..+0x0144`** | `+0x09100..+0x09144` | `MCMN_R0_INTR_ENABLE_0..N` | Paired enable registers (`+0x0100`..`+0x0144`) corresponding to `+0x0000`..`+0x0044` (`0x4b19b190..0x4b19b3d8`) |
| **`MCMN+0x0230` / `+0x0288`** | `+0x09230/+0x09288` | `MCMN_R0_TSF_CLK_CTRL` / `MAC_STATE` | MAC clock/TSF global tick control (`0x4b1a1f60`, `0x4b1a695c`) |
| **`MCMN+0x1054`** | `+0x0a054` | `MCMN_R1_MAC_ACTIVE_CTRL` | Direct per-MAC active flag written for `WMAC0` (`0x0ca8_a054`) and `WMAC1` (`0x0cac_a054`) (`0x4b193388..0x4b193398`) |
| **`RXPCU+0x0010..+0x001c`** | `+0x0c010..+0x0c01c` | **`RXPCU_R0_STA_MAC_ADDR_LO/HI` & `BSSID_LO/HI`** | Hardware primary MAC address & BSSID match registers (additional up to 16 vdev MAC/BSSIDs live in the hardware AST / BSSID mask table) (`0x4b1a278c..0x4b1a2aa0`) |
| **`RXPCU+0x0038..+0x0054`** | `+0x0c038..+0x0c054` | **`RXPCU_R0_RX_FILTER_CTRL0..7`** | 802.11 frame-type RX filter masks (Mgmt: Probe Req, Auth, Assoc Req, Beacon, Action; Ctrl: PS-Poll, BAR, BA, RTS/CTS; Data: unicast/mcast/bcast) (`0x4b19dab0..0x4b1a2c94`) |
| **`RXPCU+0x0060` / `+0x0064`** | `+0x0c060/+0x0c064` | `RXPCU_R0_PHY_RX_ENABLE` / `MISC_CTRL` | Master RX path enable & PHY-to-MAC RX framing control (`0x4b19df54..0x4b19df60`) |
| **`RXPCU+0x0068` / `+0x006c`** | `+0x0c068/+0x0c06c` | `RXPCU_R0_RX_CHAIN_EN` / `FLUSH_CTRL` | RX pause/flush & active chain mask (`0x4b19dfa4..0x4b19dfb4`, `0x4b19f984`) |
| **`RXPCU+0x0074`** | `+0x0c074` | `RXPCU_R0_BEACON_FILTER` | Beacon/TBTT RX filter & TSF sync (`whal_beacon.c` `0x4b1b53fc`) |
| **`RXPCU+0x0094` / `+0x00b8` / `+0x00c8`** | `+0x0c094/+0x0c0b8/+0x0c0c8` | **`RXPCU_R0_SELFGEN_RESPONSE_CTRL`** | **Hardware self-gen ACK / BlockAck / CTS response enable**, SIFS response timing, & NAV/CCA virtual carrier sense (`0x4b1a23cc..0x4b1a25dc`) |
| **`RXPCU+0x014c`** | `+0x0c14c` | `RXPCU_R0_TSF_TBTT_CFG` | Written `0x0005_0300` during beacon/TSF bring-up (`0x4b1b5038`) |
| **`TXPCU+0x0000`** | `+0x0f000` | **`TXPCU_R0_GLOBAL_CTRL`** | Master TXPCU enable, self-gen TX enable, A-MPDU delimiter & padding (`0x4b1a1ec8..0x4b1a1f14`, `0x4b1a25e8`) |
| **`TXPCU+0x0008` / `+0x0024` / `+0x0034`** | `+0x0f008/+0x0f024/+0x0f034` | `TXPCU_R0_PHY_TX_CTRL` / `SELFGEN_CTRL` | PHY interface enable, self-gen ACK/BA/CTS TX power & rate fallback (`0x4b199654`, `0x4b1a1468`, `0x4b1a223c`) |
| **`TXPCU+0x02b0..+0x02c0`** | `+0x0f2b0..+0x0f2c0` | `TXPCU_R0_HE_SIG_CFG0..4` | 802.11ax HE-SIG-A / BSS Color / TXOP duration configuration (`0x4b1a6c28..0x4b1a6c80`) |
| **`AMPI+0x0000`** | `+0x12000` | **`AMPI_R0_PHY_IF_ENABLE`** | MAC-to-PHY (`PHYA0`/`PHYA1`/`PHYB`) digital interface enable & clock sync (`0x4b1a2458..0x4b1a2464`) |
| **`SFM+0x0020..+0x0868`** | `+0x33020..+0x33868` | `SFM_R0_CLIENT0..9_ALLOC` | Shared Frame Memory SRAM partition for all 10 hardware clients (`SFM_CLIENT0_RXPCU0`, `1_RXPCU1`, `2_TXPCU0`, `3_TXPCU1`, `4_HWSCH`, `5_PDG`, `6_TXDMA`, `7_RXDMA0`, `8_RXOLE`, `9_RXDMA1`; verified at `0x4b42c80e..0x4b42c8b5`) |

### 3.4 `CRYPTO` (`WMACn + 0x27000`, Size `0x3000`) — Hardware Key Table & Cipher Engines

Verified directly from `q6_fw.elf` (`0x4b1a14a0..0x4b1a14e0`, `0x4b35e288..0x4b35e348`, `0x4b1d2324..0x4b1d2350`) and Hawkeye `hal_rx`/`peer_entry` structures:

| Sub-Block Offset | WMAC Offset | Register Role | Exact Q6 Operation / Format |
|---:|---:|---|---|
| **`CRYPTO+0x0014`** | `+0x27014` | **`CRYPTO_R0_GLOBAL_CTRL`** | `RMW`: `val = (val & 0x1f00_00ff) \| cfg` (`cfg = 0x000f_0000` when disabled/bypass, or active key-cache enable flags, `0x4b1a14cc..0x4b1a14dc`) |
| `CRYPTO+0x0018` | `+0x27018` | `CRYPTO_R0_KEY_CACHE_CFG` | Key-cache mode / peer-entry fetch policy (`0x4b1bdef8`) |
| **`CRYPTO+0x0020`** | `+0x27020` | **`CRYPTO_R0_KEY_CACHE_FLUSH_CMD`** | Write `val = (val & 0x06) \| 0x01` (bit 0 = execute/invalidate) and **poll bit 0 until `0`** (up to 10 iterations, `0x4b35e2c0..0x4b35e304`)! |
| **`CRYPTO+0x0044..+0x0050`** | `+0x27044..+0x27050` | **`CRYPTO_R0_KEY_DATA_0..3`** | 4× 32-bit key/FIPS/inline test write registers (`0x4b35e294..0x4b35e2bc`) |
| `CRYPTO+0x0054..+0x0060` | `+0x27054..+0x27060` | `CRYPTO_R0_KEY_READBACK_0..3` | 4× 32-bit status/readback registers (`0x4b35e310..0x4b35e348`) |
| `CRYPTO+0x0084` | `+0x27084` | `CRYPTO_R0_MISC_ENABLE` | Crypto engine clock/bypass enable (`0x4b1bfbac`) |
| `CRYPTO+0x1000..+0x101c` | `+0x28000..+0x2801c` | `CRYPTO_R1_STATUS` / `ERR_LOG` | Error status & MIC failure counters (`0x4b1d232c..0x4b1d2350`) |

#### Hawkeye Hardware Key Table (`peer_entry` / `rx_peer_entry` in DDR, Indexed by `AST` / `key_id`)
Unlike legacy `ath9k` on-chip 128-entry SRAM key caches, IPQ8074 `CRYPTO` fetches keys **directly from DDR `peer_entry` / `tx_peer_entry` / `rx_peer_entry` descriptors** (128 bytes each, pointed to by the AST entry / `WMI_VDEV_INSTALL_KEY_CMDID`) and caches them internally (flushing stale entries via `CRYPTO+0x0020`):
- **`key_type` (4-bit Hardware Cipher Enum — matches `WMI_CIPHER_*` -> Hawkeye `CRYPTO`):**
  - `0` (`NONE` / Open): bypass encryption/decryption
  - `1` (`WEP_40`), `2` (`WEP_104`), `3` (`TKIP_NO_MIC`), `4` (`WEP_128`), `5` (`TKIP_WITH_MIC`)
  - **`7` (`AES_CCMP_128`)** — WPA2-Personal/Enterprise AES-CCMP (`16`-byte key, 48-bit PN `{PN0..PN5}`, 8-byte MIC)
  - **`8` (`AES_CCMP_256`)** — `32`-byte key, 16-byte MIC
  - **`9` (`AES_GCMP_128`)** — `16`-byte key, 16-byte GMAC tag
  - **`10` (`AES_GCMP_256`)** — WPA3-SAE / Suite-B-192 GCMP-256 (`32`-byte key, 16-byte GMAC tag)
  - `11` (`WAPI`)
- **Key Slot Layout in `peer_entry` (`128` B aligned in DDR)**:
  - `+0x00..+0x1f`: Peer MAC, `key_type` (4b), `key_id` (`0..3` for GTK/pairwise), `ast_idx`, `vdev_id`, `a_msdu_en`, `decap_type`, `encrypt_type`
  - `+0x20..+0x3f`: **`key[32]`** (bytes `0..15` used for CCMP-128 / GCMP-128; full `0..31` for CCMP-256 / GCMP-256)
  - `+0x40..+0x47`: **48-bit TX Packet Number (`TX_PN[0..5]`)** (auto-incremented by `CRYPTO` on every TX MPDU!)
  - `+0x48..+0x57`: **RX Replay Window (`RX_PN` + 64-bit replay bitmap)** (checked by `CRYPTO`/`REO` on RX!)

### 3.5 `RXOLE` (`WMACn + 0x15000`), `TXOLE` (`WMACn + 0x1e000`) & `AST` (`TCL` / `wal_ast.c`)

Verified directly from `whal_recv.c` (`0x4b19e76c..0x4b19f76c`), `whal_xmit.c` (`0x4b1b162c`, `0x4b1d3454..0x4b1d3468`), and `wal_ast.c`:

- **`RXOLE` (`WMACn + 0x15000`)**:
  - `RXOLE+0x0004` / `+0x0008` / `+0x000c` / `+0x0010`: Global RXOLE control — enables **802.11 -> 802.3 Ethernet decapsulation** (RFC 1042 SNAP/LLC stripping), A-MSDU de-aggregation, IPv4/TCP/UDP hardware checksum verification, and **AST TA/RA peer lookup** (`0x4b19ec70..0x4b19f76c`).
  - `RXOLE+0x0020..+0x0058`: Default decap mode (RAW / Native-WiFi / Ethernet II), VLAN stripping, and exception routing (frames with `AST miss`, `crypto err`, or `mgmt/ctrl` bypass Ethernet decap and route raw 802.11 to `RX_DEST_RING_FW_DEST`!).
  - `RXOLE+0x0060` / `+0x0064` / `+0x006c`: RXOLE -> RXDMA0/RXDMA1 output ring routing masks (`0x4b19f478..0x4b19f6ec`).
  - `RXOLE+0x0074..+0x00a8`: Toeplitz RSS hash seed (`+0x0078..+0x0084`, `+0x0098..+0x00a4`) & Toeplitz hash enable (`+0x0074`, `+0x0094`, `+0x00a8`) for `REO2SW1..4` multi-CPU RX steering (`0x4b19e76c..0x4b19e814`).
- **`TXOLE` (`WMACn + 0x1e000`)**:
  - `TXOLE+0x0004` / `+0x0010` / `+0x0014`: Global TXOLE enable — **802.3 Ethernet -> 802.11 encapsulation** (inserts 802.11 QoS Data header + RFC 1042 `AA AA 03 00 00 00` SNAP header using peer/vdev metadata from `TCL`), TSO segmentation, and IPv4/TCP/UDP TX checksum insertion (`0x4b1b162c`, `0x4b1bdef0`, `0x4b1bfbe0`).
  - `TXOLE+0x1000..+0x101c`: R1 error/overflow status registers (`0x4b1d3454..0x4b1d3468`, `0x4b35d72c..0x4b35d744`).
- **`AST` (Address Search Table, shared by `TCL` + `RXOLE`)**:
  - Base physical address programmed at `TCL+0x0864` (LSB) / `TCL+0x0868` (MSB), entry count at `TCL+0x086c` (`max_ast_index = 4096`), hash seed at `TCL+0x0870`.
  - Each peer (`WMI_PEER_CREATE_CMDID`) allocates a unique `ast_idx` (`0..4095`) and `hw_peer_id` mapping the 6-byte peer MAC -> `sw_peer_id` + `vdev_id` + `peer_entry` DDR pointer (`CRYPTO` key + `RX_REO_QUEUE` pointer + `TQM` flow queue).
  - Updated dynamically by Q6 via `TCL_GSE_CMD_RING` (`SW2TCL_CMD`, `TCL+0x0670`) or direct DDR write + cache invalidate, and reported to Host Linux `ath11k` via **`HTT_T2H_MSG_TYPE_PEER_MAP2 (0x1e)`**!

---

## 4. Complete `hostapd` / `wifi up` Linux 7.3.9 `ath11k.ko` WMI & HTT Protocol Specification

Every command ID, event ID, TLV tag, struct size, and byte offset below is **100% verified directly from `/lib/modules/7.3.9/ath11k.ko` AArch64 disassembly**.

### 4.1 Framing Reminder (All CE WMI & HTT Messages)

- **8-byte HTC Header** (on every CE frame):
  - `+0x00` (`u32`): `(payload_len << 16) | endpoint_id` (`EP_HTT = 1` on `CE4`/`CE1`; `EP_WMI0 = 2`, `EP_WMI1 = 3`, `EP_WMI2 = 4` on `CE3`/`CE7`/`CE9` H2T and `CE2` T2H)
  - `+0x04` (`u32`): `0` (control/credits)
- **4-byte WMI Command/Event Header** (immediately at `+0x08` after HTC header):
  - `+0x08` (`u32`): `cmd_id` or `event_id` (low 24 bits `[23:0]` = ID; upper byte `[31:24]` = 0)
- **WMI-TLV Header** (immediately at `+0x0c` and before every TLV):
  - `tlv_hdr (u32) = ((tag as u32) << 16) | (body_len as u32)` — note `body_len` excludes the 4-byte `tlv_hdr` itself, and every TLV body is padded to a 4-byte boundary!

### 4.2 End-to-End AP Bring-Up & Client Join Sequence (`wifi up` / `hostapd`)

```mermaid
sequenceDiagram
    participant Host as Linux 7.3.9 ath11k.ko / hostapd
    participant Q6 as Q6 Firmware (CE2/CE3/CE7/CE9 + CE1/CE4)

    Note over Host,Q6: Phase 0: Init & Default Regulatory Domain (eliminates "failed to receive default regd during init")
    Host->>Q6: WMI_INIT_CMDID (0x0001)
    Q6-->>Host: WMI_READY_EVENTID (0x0002)
    Q6-->>Host: WMI_REG_CHAN_LIST_CC_EVENTID (0x0003_a001) for phy_id=0 (5 GHz)
    Q6-->>Host: WMI_REG_CHAN_LIST_CC_EVENTID (0x0003_a001) for phy_id=1 (2.4 GHz)

    Note over Host,Q6: Phase 1: hostapd Interface Bring-Up (phy0-ap0 / phy1-ap0)
    Host->>Q6: WMI_VDEV_CREATE_CMDID (0x5001) [vdev_id, type=AP(1), mac]
    Host->>Q6: WMI_PEER_CREATE_CMDID (0x6001) [self/BSS peer = AP BSSID]
    Q6-->>Host: HTT_T2H_MSG_TYPE_PEER_MAP2 (0x1e) on CE1 [vdev_id, peer_id, mac, hw_peer_id, ast_hash]
    Host->>Q6: WMI_VDEV_START_REQUEST_CMDID (0x5003) [bcn_intval, dtim, ssid, wmi_channel]
    Q6-->>Host: WMI_VDEV_START_RESP_EVENTID (0x5001) [vdev_id, status=0]
    Host->>Q6: WMI_BCN_TMPL_CMDID (0x7003) [802.11 Beacon frame + TIM offset]
    Host->>Q6: WMI_VDEV_UP_CMDID (0x5005) [vdev_id, assoc_id=0, bssid]
    Host->>Q6: WMI_VDEV_INSTALL_KEY_CMDID (0x5009) [GTK for WPA2/WPA3]
    Q6-->>Host: WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID (0x5003)

    Note over Host,Q6: Phase 2: Phone Scans, Probes, Auths, Assocs & 4-Way Handshake
    Q6-->>Host: WMI_MGMT_RX_EVENTID (0x7001) [Probe Req / Auth / Assoc Req 802.11 frame]
    Host->>Q6: WMI_MGMT_TX_SEND_CMDID (0x7008) [Probe Resp / Auth / Assoc Resp]
    Q6-->>Host: WMI_MGMT_TX_COMPLETION_EVENTID (0x7006) [desc_id, status=0, pdev_id]
    Host->>Q6: WMI_PEER_CREATE_CMDID (0x6001) [STA MAC]
    Q6-->>Host: HTT_T2H_MSG_TYPE_PEER_MAP2 (0x1e) on CE1
    Host->>Q6: WMI_PEER_ASSOC_CMDID (0x6005) [STA rates, HT/VHT/HE caps]
    Q6-->>Host: WMI_PEER_ASSOC_CONF_EVENTID (0x6006) [vdev_id, peer_mac]
    Host->>Q6: WMI_VDEV_INSTALL_KEY_CMDID (0x5009) [PTK CCMP-128 / GCMP-256]
    Q6-->>Host: WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID (0x5003)
```

---

### 4.3 `WMI_REG_CHAN_LIST_CC_EVENTID` (`0x0003_a001`) — Eliminating `failed to receive default regd during init`

Verified directly from `ath11k_wmi_tlv_op_rx` (`0xe5c0`), `0x7cac` (`is_ext=0` at `0x80d4..0x81e8`), and `0x6a28` (`reg_rule` parser):

> [!IMPORTANT]
> **Why `ath11k` logged `failed to receive default regd during init`**: After `WMI_READY_EVENTID (0x0002)`, Linux `ath11k_core_start()` waits on `ab->regd_updated` for one `WMI_REG_CHAN_LIST_CC_EVENTID (0x0003_a001)` per PHY (`phy_id = 0` and `phy_id = 1`, matching `num_phy = 2` from `WMI_SERVICE_READY_EXT`). Emitting **two** `WMI_REG_CHAN_LIST_CC_EVENTID` events immediately after `WMI_READY_EVENTID` completely eliminates the warning and unlocks all 2.4 GHz + 5 GHz AP channels in `cfg80211` / `hostapd`!
> *(Note: `WMI_REG_CHAN_LIST_CC_EXT_EVENTID = 0x0003_a003` with tag `0x03aa` is only used if Q6 advertises `WMI_TLV_SERVICE_REG_CC_EXT_EVENT_SUPPORT`; keeping that service bit 0 uses the much simpler standard `0x0003_a001` event below!)*

- **Event ID**: **`0x0003_a001`** (`WMI_REG_CHAN_LIST_CC_EVENTID`) on `CE2` (`EP_WMI0 = 2`)
- **TLV 1**: Tag **`0x0261`** (`WMI_TAG_REG_CHAN_LIST_CC_EVENT`), `body_len = 56` (`0x38` bytes; `60` bytes with TLV header):

| Body Offset | Field (`u32` LE) | Value for PHY 0 (5 GHz) | Value for PHY 1 (2.4 GHz) | Verified Offset in `0x80f8..0x8180` |
|---:|---|---:|---:|---|
| `+0x00` | `status_code` | `0` (`PASS`) | `0` (`PASS`) | `ldr w0, [x1]` |
| `+0x04` | `phy_id` | `0` | `1` | `ldr w0, [x1, #0x4]` |
| `+0x08` | `alpha2` (ASCII in `[15:0]`) | `0x0000_5355` (`"US"`) | `0x0000_5355` (`"US"`) | `ldrh w0, [x1, #0x8]` |
| `+0x0c` | `num_phy` | `2` | `2` | `ldr w0, [x1, #0xc]` |
| `+0x10` | `country_id` | `840` (`CTRY_UNITED_STATES`) | `840` | `ldr w0, [x1, #0x10]` |
| `+0x14` | `domain_code` | `0x3a` (`FCC`) | `0x3a` (`FCC`) | `ldr w0, [x1, #0x14]` |
| `+0x18` | `dfs_region` | `1` (`FCC`) | `1` (`FCC`) | `ldr w0, [x1, #0x18]` |
| `+0x1c` | `phybitmap` | `0` | `0` | `ldr w0, [x1, #0x1c]` |
| `+0x20` | `min_bw_2g` | `5` | `5` | `ldr w0, [x1, #0x20]` |
| `+0x24` | `max_bw_2g` | `40` | `40` | `ldr w0, [x1, #0x24]` |
| `+0x28` | `min_bw_5g` | `5` | `5` | `ldr w0, [x1, #0x28]` |
| `+0x2c` | `max_bw_5g` | `160` | `160` | `ldr w0, [x1, #0x2c]` |
| `+0x30` | **`num_2g_reg_rules`** | `1` (or `0`) | `1` | `ldr w22, [x1, #0x30]` |
| `+0x34` | **`num_5g_reg_rules`** | `2` | `2` (or `0`) | `ldr w24, [x1, #0x34]` |

- **TLV 2** (immediately following at `x1 + 0x38` — note `0x811c`: `add x20, x1, #0x3c` skips this 4-byte array header!):
  - Tag **`0x0012`** (`WMI_TAG_ARRAY_STRUCT`), `body_len = (num_2g_reg_rules + num_5g_reg_rules) * 16`
  - Contains `num_2g_reg_rules` entries followed immediately by `num_5g_reg_rules` entries.
  - Each **16-byte `wmi_regulatory_rule_struct`** entry (verified at `0x6a60..0x6a90`):
    - `+0x00`: `tlv_hdr = (0x0262 << 16) | 12` (`WMI_TAG_REG_RULE`, len 12)
    - `+0x04`: `freq_info`: `[15:0] = start_freq` (MHz), `[31:16] = end_freq` (MHz)
    - `+0x08`: `bw_pwr_info`: `[15:0] = max_bw` (MHz), `[23:16] = max_reg_power` (dBm), `[31:24] = max_ant_gain` (dBi)
    - `+0x0c`: `flag_info`: `[15:0] = reg_flags` (`0` = unrestricted AP TX; bit 4 `0x10` = DFS)
  - **Recommended minimal non-DFS rule set (`num_2g = 1, num_5g = 2`, total `3` rules = `48` B array, total frame = `8 + 4 + 60 + 4 + 48 = 124` B)**:
    - 2G rule 0: `2402..2472 MHz`, `max_bw = 40`, `reg_pwr = 30 dBm`, `ant_gain = 6`, `flags = 0` -> `w1 = 0x09a8_0962`, `w2 = 0x061e_0028`, `w3 = 0`
    - 5G rule 0 (UNII-1): `5170..5250 MHz`, `max_bw = 80`, `reg_pwr = 30 dBm`, `ant_gain = 6`, `flags = 0` -> `w1 = 0x1482_1432`, `w2 = 0x061e_0050`, `w3 = 0`
    - 5G rule 1 (UNII-3): `5735..5835 MHz`, `max_bw = 80`, `reg_pwr = 30 dBm`, `ant_gain = 6`, `flags = 0` -> `w1 = 0x16cb_1667`, `w2 = 0x061e_0050`, `w3 = 0`

---

### 4.4 `WMI_VDEV_CREATE_CMDID` (`0x0000_5001`)

Verified from `ath11k_wmi_vdev_create` (`0x8dc8..0x8eb0`):
- **Command ID**: `0x0000_5001` (total payload after 4B WMI hdr = `76` B; fire-and-forget, no response event)
- **TLV 1**: Tag `0x0056` (`WMI_TAG_VDEV_CREATE_CMD`), `len = 36` (`0x24`):
  - `+0x04`: `vdev_id (u32)`
  - `+0x08`: `vdev_type (u32)` (`1 = AP`, `2 = STA`, `3 = IBSS`, `4 = MONITOR`)
  - `+0x0c`: `vdev_subtype (u32)` (`0 = NONE`, `1 = P2P_DEV`, `2 = P2P_CLI`, `3 = P2P_GO`, `5 = MESH_11S`)
  - `+0x10..+0x17`: `vdev_macaddr` (`6B` MAC + `2B` pad)
  - `+0x18`: `num_cfg_txrx_streams (u32)` (`2`)
  - `+0x1c`: `pdev_id (u32)` (`1` = 5 GHz, `2` = 2.4 GHz)
  - `+0x20`: `mbssid_flags (u32)`
  - `+0x24`: `mbssid_tx_vdev_id (u32)`
- **TLV 2 (`+0x28`)**: Tag `0x0012` (`WMI_TAG_ARRAY_STRUCT`), `len = 32` containing 2× 16-byte `WMI_TAG_VDEV_CREATE_SUB_TLV (0x019b, len=12)` (`{ band, supported_tx_streams, supported_rx_streams }` for 2G and 5G).

### 4.5 `WMI_VDEV_START_REQUEST_CMDID` (`0x0000_5003`) & `WMI_VDEV_RESTART_REQUEST_CMDID` (`0x0000_5004`)

Verified from `ath11k_wmi_vdev_start` (`0x9120..0x9408`):
- **Command ID**: `0x0000_5003` (`START`) or `0x0000_5004` (`RESTART`), total payload = **`140` B (`0x8c`)**
- **TLV 1 (`+0x00..+0x6b`)**: Tag `0x0058` (`WMI_TAG_VDEV_START_REQUEST_CMD`), `len = 104` (`0x68`):
  - `+0x04`: `vdev_id`, `+0x08`: `requestor_id`, `+0x0c`: `bcn_intval` (TU, e.g. `100`), `+0x10`: `dtim_period` (e.g. `2`), `+0x14`: `flags` (`bit 3 = LDPC_RX/HIDDEN_SSID`, `bit 4 = PMF_ENABLED`)
  - `+0x18..+0x3b`: `ssid { u32 ssid_len; u8 ssid[32]; }`
  - `+0x3c`: `bcn_tx_rate`, `+0x40`: `bcn_txPower`, `+0x44`: `num_noa_descriptors`, `+0x48`: `disable_hw_ack`, `+0x4c`: `preferred_tx_streams`, `+0x50`: `preferred_rx_streams`, `+0x54`: `he_ops`, `+0x58`: `cac_duration_ms`, `+0x5c`: `regdomain`, `+0x60`: `min_data_rate`, `+0x64`: `mbssid_flags`, `+0x68`: `mbssid_tx_vdev_id`
- **TLV 2 (`+0x6c..+0x87`, 28 B)**: Tag **`0x0050`** (`WMI_TAG_CHANNEL`), `len = 24` (`0x18`):
  - `+0x70`: **`mhz`** (primary channel frequency in MHz, e.g. `2412` / `5180`)
  - `+0x74`: **`band_center_freq1`** (center freq 1 in MHz, e.g. `2422` / `5210`)
  - `+0x78`: **`band_center_freq2`** (center freq 2 for `80+80` / `160` MHz when `mode` in `{0x0e, 0x13, 0x14}`)
  - `+0x7c`: **`info`** (`u32`):
    - `bits[5:0]`: `WMI_CHAN_MODE` (`0=11A, 1=11G, 2=11B, 5=11NA_HT20, 6=11NG_HT20, 7=11NA_HT40+, 8=11NA_HT40-, 9=11NG_HT40+, 10=11NG_HT40-, 11=11AC_VHT20, 12=11AC_VHT40+, 13=11AC_VHT40-, 14=11AC_VHT80, 15=11AC_VHT160, 16=11AC_VHT80_80, 17=11AX_HE20, 18=11AX_HE40+, 19=11AX_HE40-, 20=11AX_HE80, 21=11AX_HE160, 22=11AX_HE80_80`)
    - `bit 6 (0x40)`: `HALF_RATE`, `bit 7 (0x80)`: `ALLOW_HT`, `bit 8 (0x100)`: `ALLOW_VHT`, `bit 10 (0x400)`: `DFS`, `bit 11 (0x800)`: `PASSIVE`, `bit 12 (0x1000)`: `ALLOW_HE`, `bit 16 (0x10000)`: `QUARTER_RATE`, `bit 17 (0x20000)`: `PSC`
  - `+0x80`: **`reg_info_1`**: `[15:8] = max_power`, `[23:16] = max_reg_power`
  - `+0x84`: **`reg_info_2`**: `[7:0] = antenna_max`, `[15:8] = max_tx_power`
- **TLV 3 (`+0x88`)**: Tag `0x0012`, `len = 0` (empty `noa_descriptors`).
- **Required Reply**: **`WMI_VDEV_START_RESP_EVENTID (0x0000_5001)`**, Tag `0x0028`, `len = 28`: `{ vdev_id, requestor_id, resp_type (0=START, 1=RESTART), status (0), chain_mask (0x0f), smps_mode (0), mac_id }`.

### 4.6 `WMI_VDEV_UP_CMDID` (`0x0000_5005`)

Verified from `ath11k_wmi_vdev_up` (`0x94b0..0x9544`):
- **Command ID**: `0x0000_5005` (fire-and-forget, total payload = `36` B)
- **TLV 1**: Tag `0x005c` (`WMI_TAG_VDEV_UP_CMD`), `len = 32` (`0x20`):
  - `+0x04`: `vdev_id`, `+0x08`: `vdev_assoc_id` (`0` for AP), `+0x0c..+0x13`: `vdev_bssid` (`6B` + `2B` pad), `+0x14..+0x1b`: `trans_bssid` (MBSSID, 0 if unused), `+0x1c`: `profile_idx`, `+0x20`: `profile_num`.

### 4.7 `WMI_BCN_TMPL_CMDID` (`0x0000_7003`) & Beacon Offload vs. `WMI_HOST_SWBA_EVENTID`

Verified from `ath11k_wmi_bcn_tmpl` (`0xa640..0xa718`) and `ath11k_wmi_tlv_op_rx` (`0xe360`, `0xea1c`, `0xeaa0`):
- **Command ID**: **`0x0000_7003`** (`WMI_BCN_TMPL_CMDID`, fire-and-forget)
- **TLV 1 (`+0x00..+0x37`)**: Tag **`0x0067`** (`WMI_TAG_BCN_TMPL_CMD`), `len = 52` (`0x34`):
  - `+0x04`: `vdev_id`
  - `+0x08`: `tim_ie_offset` (byte offset of the 802.11 TIM IE inside the beacon frame, so Q6 updates DTIM count/bitmap dynamically!)
  - `+0x0c`: `buf_len` (exact unpadded length of the 802.11 Beacon frame in bytes)
  - `+0x10`: `csa_switch_count_offset` (0 if no CSA)
  - `+0x14`: `ext_csa_switch_count_offset`
  - `+0x18`: `csa_event_bitmap`
  - `+0x1c`: `mbssid_ie_offset`
  - `+0x34`: `ema_params`
- **TLV 2 (`+0x38..+0x43`)**: Tag **`0x0069`** (`WMI_TAG_BCN_PRB_INFO`), `len = 8`: `{ caps (u32), erp (u32) }` (zeroed by `ath11k`).
- **TLV 3 (`+0x44..`)**: Tag **`0x0011`** (`WMI_TAG_ARRAY_BYTE`), `len = buf_len` (4-byte padded): **complete raw 802.11 Beacon frame** (starts with `0x80 0x00` FC, duration, `ff:ff:ff:ff:ff:ff` DA, AP BSSID SA/BSSID, seqctl, 8B TSF timestamp placeholder, 2B beacon interval, 2B capability, SSID/Rates/DS/TIM/RSN/HT/VHT/HE IEs!).
- **Beacon Interrupt Events in Linux 7.3.9 `ath11k.ko`**:
  - **Primary mode on IPQ8074**: `ath11k` uses **firmware beacon template offload** (`WMI_BCN_TMPL_CMDID` + `HWSCH` TBTT autonomous TX)! Q6 does **not** need to send `SWBA` on every TBTT for normal beaconing.
  - **`WMI_HOST_SWBA_EVENTID = 0x0000_7004`** (Tag `0x00de`, body `+0x00 = vdev_id`, verified at `0xe360` -> `0xea1c..0xea7c`): schedules `arvif->bcn_tx_work` -> `ath11k_mac_bcn_tx_event()` (`0x1ae40`) which fetches an updated beacon from `mac80211` and re-sends `WMI_BCN_TMPL_CMDID` (only needed on CSA / TIM updates, or optional periodic refresh).
  - **`WMI_TBTTOFFSET_UPDATE_EVENTID = 0x0000_7005`** / **`WMI_TBTTOFFSET_EXT_UPDATE_EVENTID = 0x0000_b001`** / **`WMI_OFFLOAD_BCN_TX_STATUS_EVENTID = 0x0000_a001`** (Tag `0x0254`, `0xeaa0`): optional telemetry/TBTT drift notifications.

### 4.8 `WMI_VDEV_INSTALL_KEY_CMDID` (`0x0000_5009`)

Verified from `ath11k_wmi_vdev_install_key` (`0xa7c0..0xa898`):
- **Command ID**: `0x0000_5009`
- **TLV 1 (`+0x00..+0x67`)**: Tag **`0x0060`** (`WMI_TAG_VDEV_INSTALL_KEY_CMD`), `len = 100` (`0x64`):
  - `+0x04`: `vdev_id`
  - `+0x08..+0x0f`: `peer_macaddr` (`6B` + `2B` pad; AP BSSID for GTK, STA MAC for PTK)
  - `+0x10`: `key_idx` (`0` for PTK, `1/2` for GTK, `4/5` for IGTK)
  - `+0x14`: `key_flags` (`bit 0 = PAIRWISE`, `bit 1 = GROUP`, `bit 2 = TX_USAGE`, `bit 3 = RX_USAGE`, `bit 4 = GROUP_IGTK`)
  - `+0x18`: `key_cipher` (`0=NONE, 1=WEP, 2=TKIP, 4=AES_CCM (CCMP-128), 6=AES_CMAC (BIP), 8=AES_GCM (GCMP-128), 9=AES_GCM_256 (GCMP-256), 10=AES_CCM_256`)
  - `+0x1c..+0x53`: `key_rsc_counter` / `key_global_rsc_counter` / `key_tsc_counter` / `wapi` IVs
  - `+0x54`: `key_len` (`16` for CCMP-128/GCMP-128, `32` for GCMP-256/CCMP-256, `0` on key delete)
  - `+0x58`: `key_txmic_len`, `+0x5c`: `key_rxmic_len`
- **TLV 2 (`+0x68..`)**: Tag `0x0011` (`WMI_TAG_ARRAY_BYTE`), `len = key_len` (4-byte padded): raw key material.
- **Required Reply**: **`WMI_VDEV_INSTALL_KEY_COMPLETE_EVENTID (0x0000_5003)`**, Tag `0x002a`, `len = 24`: `{ vdev_id, peer_mac[8], key_idx, key_flags, status (0) }`.

### 4.9 `WMI_PEER_CREATE_CMDID` (`0x0000_6001`) + `HTT_T2H_MSG_TYPE_PEER_MAP2` (`0x1e`)

Verified directly from `ath11k_wmi_send_peer_create_cmd` (`0x9620`), `ath11k_dp_htt_htc_t2h_msg_handler` (`0x2f7f8..0x2f828`), and `ath11k_peer_map_event` (`0x362a4..0x363e4`):
- **Command ID**: `0x0000_6001` (total payload = `20` B)
- **TLV 1**: Tag **`0x0061`** (`WMI_TAG_PEER_CREATE_CMD`), `len = 16`:
  - `+0x04`: `vdev_id`, `+0x08..+0x0f`: `peer_macaddr` (`6B` + `2B` pad), `+0x10`: `peer_type` (`0 = DEFAULT`, `1 = BSS`, `2 = TDLS`).
- **Required Reply — `HTT_T2H_MSG_TYPE_PEER_MAP2` (`0x1e`) on `CE1` (`EP_HTT = 1`)**:
  - Total payload after 8B HTC header = **`20` bytes (`5 × u32`)** (or `24` bytes; `ath11k.ko` reads offsets `+0x00..+0x0f`):

| Payload Offset | Word / Bitfields (Little-Endian) | Verified AArch64 Extraction in `ath11k.ko` (`0x2f800..0x2f828`) |
|---:|---|---|
| `+0x00` (`w0`) | `[7:0] = 0x1e` (`PEER_MAP2`), `[15:8] = vdev_id`, `[31:16] = sw_peer_id` | `ubfx x1, x19, #8, #8` (`vdev_id`); `lsr w2, w19, #16` (`peer_id`) |
| `+0x04` (`w1`) | `mac_addr_l32` (`mac[0] \| mac[1]<<8 \| mac[2]<<16 \| mac[3]<<24`) | `ldp w0, w5, [x21, #0x4]` -> `ath11k_dp_htt_get_mac_addr` |
| `+0x08` (`w2`) | `[15:0] = mac_addr_h16` (`mac[4] \| mac[5]<<8`), **`[31:16] = ast_hash`** (`hw_peer_id_or_ast_hash`) | `lsr w5, w5, #16` -> stored at `peer+0x2c` (`u16 ast_hash`)! |
| `+0x0c` (`w3`) | **`[15:0] = hw_peer_id`** (`ast_idx`, 0..4095), `[31:16] = flags` (`0`) | **`ldrh w4, [x21, #0xc]`** -> stored at `peer+0x28` (`u16 hw_peer_id`)! |
| `+0x10` (`w4`) | `0` (reserved / `tx_q_id` / `phymode`) | — |

> [!WARNING]
> **Critical Bug Caught in Existing `htc_wmi_htt.rs` (`PEER_MAP2`)**: `htc_wmi_htt.rs` currently writes `0` into `word3` (`+0x0c`), leaving `peer->hw_peer_id = 0` for every peer! Linux 7.3.9 `ath11k.ko` (`0x2f810`) explicitly loads **`hw_peer_id` from `word3[15:0]` (`ldrh w4, [x21, #0xc]`)** and **`ast_hash` from `word2[31:16]` (`lsr w5, w5, #16`)**! Both must be populated with the real non-zero `hw_peer_id` (`ast_idx`) and `ast_hash` for real data-path TX/RX and NSS offload!

### 4.10 `WMI_PEER_ASSOC_CMDID` (`0x0000_6005`) & `WMI_PEER_ASSOC_CONF_EVENTID` (`0x0000_6006`)

Verified from `ath11k_wmi_send_peer_assoc_cmd` (`0xa904..0xad10`) and `ath11k_wmi_tlv_op_rx` (`0xe8fc..0xe970`):
- **Command ID**: `0x0000_6005`
- **TLV Sequence**:
  1. Tag **`0x0065`** (`WMI_TAG_PEER_ASSOC_COMPLETE_CMD`): `+0x04..+0x0b` = `peer_macaddr`, `+0x0c` = `vdev_id`, `+0x10` = `peer_new_assoc`, `+0x14` = `peer_associd`, `+0x18` = `peer_flags` (QoS/HT/VHT/HE/PMF/LDPC/STBC), `+0x1c` = `peer_caps`, `+0x20` = `peer_listen_intval`, `+0x24` = `peer_ht_caps`, `+0x28` = `peer_max_mpdu`, `+0x2c` = `peer_mpdu_density`, `+0x30` = `peer_rate_caps`, `+0x34` = `peer_nss`, `+0x38` = `peer_vht_caps`, `+0x3c` = `peer_phymode`, `+0x7c..+0xa4` = `peer_he_cap_info` / `peer_he_ops` / `peer_he_mcs_count`.
  2. Tag `0x0011` (`WMI_TAG_ARRAY_BYTE`): `peer_legacy_rates` + `peer_ht_rates`
  3. Tag **`0x0066`** (`WMI_TAG_VHT_RATE_SET`, `len = 20`): `{ rx_max_rate, rx_mcs_set, tx_max_rate, tx_mcs_set, tx_max_mcs_nss }`
  4. Tag `0x0012` (`WMI_TAG_ARRAY_STRUCT`) containing `peer_he_mcs_count` × Tag **`0x0285`** (`WMI_TAG_HE_RATE_SET`, `len = 16`).
- **Required Reply**: **`WMI_PEER_ASSOC_CONF_EVENTID (0x0000_6006)`**, Tag **`0x01b2`** (`0xd90 / 8`), `len = 12`: `{ vdev_id (u32), peer_macaddr (8B) }`.

### 4.11 `WMI_MGMT_TX_SEND_CMDID` (`0x0000_7008`) & `WMI_MGMT_TX_COMPLETION_EVENTID` (`0x0000_7006`)

Verified directly from `ath11k_wmi_mgmt_send` (`0x8ae0..0x8c54`) and `ath11k_wmi_tlv_op_rx` (`0xe350` -> `0xf640` -> `0x8530`):
- **Command ID**: **`0x0000_7008`** (`WMI_MGMT_TX_SEND_CMDID`)
- **TLV 1 (`+0x00..+0x23`)**: Tag **`0x01a6`** (`WMI_TAG_MGMT_TX_SEND_CMD`), `len = 32` (`0x20`):
  - `+0x04`: `vdev_id`, `+0x08`: **`desc_id`** (opaque `idr` token — MUST be echoed verbatim in completion!), `+0x0c`: `chanfreq` (MHz or `0`), `+0x10`: **`paddr_lo`**, `+0x14`: **`paddr_hi`** (host DDR DMA address of full 802.11 mgmt frame!), `+0x18`: **`frame_len`** (full frame byte length), `+0x1c`: **`buf_len`** (`min(frame_len, 64)`), `+0x20`: `tx_params_valid` (`0` or `1`).
- **TLV 2 (`+0x24..`)**: Tag `0x0011` (`WMI_TAG_ARRAY_BYTE`), `len = buf_len` (4-byte aligned): first `<= 64` bytes of the 802.11 frame (for full TX, DMA from `paddr_lo | (paddr_hi << 32)` of length `frame_len`!).
- **TLV 3 (only if `tx_params_valid == 1`)**: Tag **`0x0284`** (`WMI_TAG_TX_SEND_PARAMS`), `len = 8`: `+0x08` bit 21 (`0x0020_0000` = `tx_params` flags).
- **Required Reply — `WMI_MGMT_TX_COMPLETION_EVENTID` (`0x0000_7006`)** (verified at `0x8530..0x8640`):
  - **Event ID**: **`0x0000_7006`** on `CE2`
  - **TLV 1**: Tag **`0x01a7`** (`WMI_TAG_MGMT_TX_COMPL_EVENT`), `len = 20` (`0x14`, total frame = `8 + 4 + 4 + 20 = 36` B):
    - `+0x00` (`[x1+0x00]`): **`desc_id`** (`u32`, echoed from `WMI_MGMT_TX_SEND_CMDID`)
    - `+0x04` (`[x1+0x04]`): **`status`** (`u32`, `0 = WMI_MGMT_TX_COMP_TYPE_COMPLETE_OK` -> sets `IEEE80211_TX_STAT_ACK`!)
    - `+0x08` (`[x1+0x08]`): **`pdev_id`** (`u32`, `1` for 5 GHz, `2` for 2.4 GHz!)
    - `+0x0c` (`[x1+0x0c]`): `ppdu_id` (`u32`, `0`)
    - `+0x10` (`[x1+0x10]`): `ack_rssi` (`u32`, e.g. `0` or RSSI)

### 4.12 `WMI_MGMT_RX_EVENTID` (`0x0000_7001`) — Delivering Received 802.11 Probe Req / Auth / Assoc Req to `hostapd`

Verified directly from `ath11k_wmi_tlv_op_rx` (`0xe384`), `ath11k_wmi_tlv_mgmt_rx_parse` (`0x66c0`), and `0x652c..0x665c`:
- **Event ID**: **`0x0000_7001`** (`WMI_MGMT_RX_EVENTID`) on `CE2`
- **TLV 1**: Tag **`0x002c`** (`WMI_TAG_MGMT_RX_HDR`), `len = 68` (`0x44` bytes; verified reads up to `[x1, #0x40]` at `0x658c`!):

| Body Offset | Field (`u32` LE) | Required Value / Notes | Verified In `0x6584..0x65e4` |
|---:|---|---|---|
| `+0x00` | **`channel`** | Frequency in **MHz** (`2412`..`2472` or `5180`..`5825`) | `ldr w0, [x1]` |
| `+0x04` | **`snr`** | SNR in dB (e.g. `40` -> signal = `-95 + snr = -55 dBm`) | `ldr w0, [x1, #0x4]` |
| `+0x08` | `rate` | Legacy rate in kbps (e.g. `1000` for 2.4G / `6000` for 5G) | `ldr w0, [x1, #0x8]` |
| `+0x0c` | `phy_mode` | `WMI_CHAN_MODE` (`1=11G` / `0=11A`) | `ldr w0, [x1, #0xc]` |
| `+0x10` | **`buf_len`** | Exact raw 802.11 mgmt frame length (**MUST be `>= 24` bytes**; `0x65e4: cmp w0, #0x17; b.ls drop`!) | `ldr w0, [x1, #0x10]` |
| `+0x14` | **`status`** | `0` (`WMI_RX_STATUS_OK`; non-zero CRC/decrypt errors dropped) | `ldr w2, [x1, #0x14]` |
| `+0x18` | `flags` | `0` (or `WMI_RX_FLAG_DECRYPTED` if decrypted) | `ldr w1, [x1, #0x18]` |
| `+0x1c..+0x27` | `rssi` / `tsf_delta` / `tsf` | `0` (or hardware TSF timestamp) | — |
| `+0x28..+0x37` | `rssi_ctl[0..3]` | Per-chain RSSI (e.g. `40, 40, 40, 40`) | `ldr w2, [x1, #0x28..0x30]` |
| `+0x3c` | **`band`** | `0 = 2.4 GHz (NL80211_BAND_2GHZ)`, `1 = 5 GHz (NL80211_BAND_5GHZ)` | `ldr w0, [x1, #0x3c]` |
| `+0x40` | **`pdev_id`** | **`1` for 5 GHz radio, `2` for 2.4 GHz radio** | `ldr w0, [x1, #0x40]` |

- **TLV 2**: Tag **`0x0011`** (`WMI_TAG_ARRAY_BYTE`), `len = buf_len` (4-byte padded): **raw 802.11 Management frame** (starting at Frame Control bytes `[0..1]`, e.g., `0x40 0x00` Probe Request, `0xb0 0x00` Auth, `0x00 0x00` Assoc Request, `0xc0 0x00` Deauth, `0xd0 0x00` Action — excluding FCS, or stripped by `ath11k`). `ath11k` strips the WMI header in-place (`skb_pull` to TLV 2 payload, `skb_trim` to `buf_len`) and hands the `sk_buff` directly to `ieee80211_rx_ni()` -> `nl80211` -> **`hostapd`**!

---

## 5. Summary Implementation Checklist for Bare-Metal Rust Q6 AP Bring-Up

1. **Eliminate `regd` init warning immediately**: After `WMI_READY_EVENTID (0x0002)`, emit `WMI_REG_CHAN_LIST_CC_EVENTID (0x0003_a001)` (`tag = 0x0261`, `56` B body + `tag = 0x0012` array of `16` B `0x0262` rules) for both `phy_id = 0` and `phy_id = 1`.
2. **Fix `HTT_T2H_MSG_TYPE_PEER_MAP2 (0x1e)`**: Populate `word2[31:16] = ast_hash` AND `word3[15:0] = hw_peer_id` (`ast_idx`) so `ath11k_peer_map_event` binds non-zero AST/HW peer indices.
3. **Add `WMI_MGMT_TX_SEND_CMDID (0x7008)` -> `WMI_MGMT_TX_COMPLETION_EVENTID (0x7006, tag 0x01a7)`** and **`WMI_MGMT_RX_EVENTID (0x7001, tag 0x002c + 0x0011)`** so `hostapd` can send/receive Probe Req/Resp, Auth, and Assoc frames over real LMAC `HWSCH`/`RXDMA0`.
4. **Add `WMI_BCN_TMPL_CMDID (0x7003, tag 0x0067 + 0x0069 + 0x0011)`** handler to stage the 802.11 Beacon frame into DDR, arm `HWSCH+0x02bc..0x02c8` (`TSF1`) + `HWSCH+0x033c` (`TBTT`) + `HWSCH+0x0118` (`bit 17`), and schedule beacon FES descriptors on TBTT.
5. **Bring up UMAC & LMAC engines in hardware order**:
   - UMAC: cross-link `TCL2TQM`/`TQM2WBM`/`WBM2TQM`/`REO2WBM`/`WBM2REO` -> program `TCL` AST (`+0x0864..0x0870`) & enable (`+0x0014/+0x0028`) -> enable `TQM` (`+0x0000/+0x046c/+0x04e0/+0x0530`) -> enable `REO` (`+0x0000` + `QDESC_LUT`) -> enable `WBM` (`+0x0000/+0x0004/+0x000c/+0x0010`) -> unmask `UMCMN` (`+0x0080..0x00c4`) -> program LMAC `RXDMA0/1` on `HTT_H2T_SRING_SETUP`.
   - LMAC (`WMAC0/1/2`): program `SFM` clients -> `MCMN` MAC active (`+0x1054`) & IRQ masks (`+0x0100..0x0144`) -> `RXOLE`/`TXOLE` decap/encap -> `CRYPTO` (`+0x0014`, flush `+0x0020`) -> `RXPCU` MAC/BSSID (`+0x0010..0x001c`), filter (`+0x0038..0x0054`), self-gen ACK/BA (`+0x0094..0x00c8`), RX enable (`+0x0060`) -> `TXPCU` (`+0x0000/+0x0008`) & `AMPI` (`+0x0000`) -> `HWSCH` FES rings (`+0x2468`, `+0x25e4 = 0x0100_0001`, `+0x0264`, `+0x0108`).
