# IPQ8074 (Hawkeye v2.0) PHY PCSS & Cortex-M3 (`m3_fw.elf`) + Q6<->M3 Boot & IPC Reverse-Engineering Manual

> **Firmware Sources Verified (Byte-Exact Disassembly)**
> - **PHY M3 Firmware**: `unpacked/IPQ8074/hw2.0/m3_fw/m3_fw.elf` (`327,680` B = `0x50000` B, ARM Cortex-M3 Thumb-2, entry `0x0000_0401`, build footer `@0x4f6e4 = 0x000d_0bc6` -> Branch `3014`, Build `13`, caps `@0x4f6f0 = 0x0003_0037`).
> - **Q6 Firmware**: `unpacked/IPQ8074/hw2.0/q6_fw/q6_fw.elf` (`WLAN.HK.2.9.0.1-02146-QCAHKSWPL_SILICONZ-1`, Hexagon QDSP6v56).
> - **Cross-reference**: [ipq8074-wcss-re-map.md](file:///c:/Users/799953468/Developer/ath11k/docs/ipq8074-wcss-re-map.md).

---

## 1. Executive Summary & Address-Space Architecture

In the Qualcomm IPQ8074 WCSS, each PHY baseband instance (`PHYA0`, `PHYA1`, `PHYB`) embeds an **ARM Cortex-M3** real-time PHY controller subsystem (**PCSS**) running at **640 MHz** directly out of local writable **PDMEM** (`320 KiB`, local address `0x0000_0000..0x0004_ffff`).

- **Single PHY M3 Image Across All 3 PHYs**: Q6 receives **one** `m3_fw.b02` image in DDR (`0x4b00_0000`, size `0x50000`) via QMI (`QMI_WLFW_M3_INFO_REQ`, `qmi_platform.c @0x4b193f40`). Q6 uses each PHY's local **`PCSS_DMAC0`** engine to copy that same `320 KiB` image into `PHYA0` (`0x0c40_0000`), `PHYA1` (`0x0c60_0000`), and `PHYB` (`0x0c80_0000`) PDMEM, then customizes per-PHY Virtual Registers (`PDMEM + 0x0480..0x09ff`) before releasing Cortex-M3 reset.
- **Separate UMAC M3 (`MAC_M3`)**: A separate `192 KiB` M3 image (`0x4bdc_0000`, size `0x30000`) is loaded into `MPSS_TOP` (`0x0c20_0000`) via Q6 CE/DMA and released via `0x0c28_0000` bit 4 (`platform_m3.c @0x4b186110`, `@0x4b186d94`).
- **Address-Space Mapping Between Q6, WCSS Physical Bus, and Cortex-M3 Local Bus**:

| Domain | WCSS Physical Base | Q6 Virtual Base (`0xe500_0000 + off`) | M3 Local Address | Size / Role |
|---|---:|---:|---:|---|
| **PHYA0** (`phyId = 0`, 5 GHz / Primary) | `0x0c40_0000` | `0xe540_0000` | `0x0000_0000..0x001f_ffff` | PDMEM (`0x00000..0x4ffff`) + PCSS/Baseband MMIO (`0x80000..0x1fffff`) |
| **PHYA1** (`phyId = 2`, 5 GHz / Coupled Aux) | `0x0c60_0000` | `0xe560_0000` | `0x0000_0000..0x001f_ffff` (own)<br>`0x0020_0000..0x003f_ffff` (from PHYA0) | In 160 MHz / 80+80 MHz mode, PHYA0 M3 directly accesses PHYA1 registers at `local + 0x0020_0000` |
| **PHYB** (`phyId = 1`, 2.4 GHz) | `0x0c80_0000` | `0xe580_0000` | `0x0000_0000..0x001f_ffff` | PDMEM + PCSS/Baseband + `IRON2G` (`0x1c0000`) |
| **MPSS_TOP** (UMAC M3) | `0x0c20_0000` | `0xe520_0000` | `0x0000_0000..0x0002_ffff` | UMAC M3 PDMEM (`192 KiB`), ctrl at `0x0c28_0000` |
| **WCSS_WCMN** | `0x0cb5_0000` | `0xe5b5_0000` | — | PHY warm-reset register `+0x2c` |
| **WCSS_CC** | `0x0cc3_0000` | `0xe5c3_0000` | — | PHY NoC reset registers `+0xbc` (PHYA0/A1), `+0x110` (PHYB) |
| **ARM PPB** | — | — | `0xe000_e000..0xe000_efff` | Cortex-M3 SysTick, NVIC (`240` external IRQs), SCB |

> **Critical Indexing Distinction (`phyId` vs `M3_ADDR_TBL` index)**
> - **HALPHY / WAL `phyId`** (used in `phyWarmRst.c @0x4b376238`, `PcssIpcRingIRQHandler @0x4b2ceb10`, `wal_phy_dev_hw.c @0x4b1cca64`):
>   - `phyId = 0` -> **`PHYA0`** (`0x0c40_0000`)
>   - `phyId = 1` -> **`PHYB`** (`0x0c80_0000`)
>   - `phyId = 2` -> **`PHYA1`** (`0x0c60_0000`)
> - **`platform_m3.c` `M3_ADDR_TBL @0x4b4281f8`** (used in `platform_m3.c` DMA loader & assert handler `@0x4b187014`):
>   - `idx = 0` -> `0x0040_0000` (**`PHYA0`** `0x0c40_0000`, Assert IRQ `0x25`)
>   - `idx = 1` -> `0x0060_0000` (**`PHYA1`** `0x0c60_0000`, Assert IRQ `0x29`)
>   - `idx = 2` -> `0x0080_0000` (**`PHYB`** `0x0c80_0000`, Assert IRQ `0x2d`)

---

## 2. Pillar 1: Q6 -> M3 Firmware Load, DMA Copy, Reset-Release & Boot Handshake

### 2.1 DDR Firmware Segment Tables (`q6_fw.elf`)

| Q6 Symbol / Table | Q6 VA | Layout / Contents |
|---|---:|---|
| `PHY_M3_TBL` | `0x4b50d0e4` | `entries = 1`, `vaddr = paddr = 0x4b00_0000`, `filesz = memsz = 0x50000` (`320 KiB`), populated by `QMI_WLFW_M3_INFO_REQ` (`qmi_platform.c @0x4b193f40`) |
| `MAC_M3_TBL` | `0x4b50cee0` | `entries = 1`, `vaddr = paddr = 0x4bdc_0000`, `size = 0x30000` (`192 KiB`) |
| `M3_ADDR_TBL` | `0x4b4281f8` | `u32[3] = { 0x0040_0000, 0x0060_0000, 0x0080_0000 }` (offsets added to Q6 WCSS VA `0xe500_0000`) |
| HW Revision Flag | `0x4b6cf838` | `u8 == 2` on Hawkeye v2.0 (IPQ8074 hw2.0); selects direct `PCSS_DMAC0` `0x7f80`-byte chunking |

### 2.2 Per-PHY Reset & L2VIC IRQ Wiring (`q6_fw.elf`)

Verified in `phyWarmRst.c @0x4b376238..0x4b376318`, `PcssIpcRingIRQHandler @0x4b2ceb10`, and `platform_m3.c @0x4b187014`:

| PHY Instance | HALPHY `phyId` | `M3_ADDR_TBL` `idx` | WCSS Phys Base | Q6 L2VIC Assert IRQ (`PCSS+0x20` bit 0) | Q6 L2VIC Gen IPC IRQ (`PCSS+0x20` bit 1) | Q6 L2VIC Ring IRQ (`PCSS+0x20` bit 2) | `WCMN+0x2c` (`0x0cb5_002c`) Warm Reset Bit | `WCSS_CC` NoC Reset Reg & Bit |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| **PHYA0** | `0` | `0` | `0x0c40_0000` | `0x25` (37) | `0x26` (38) | `0x27` (39) | bit `0` (`0x1`) | `0x0cc3_00bc` bit `2` (`0x4`) |
| **PHYB** | `1` | `2` | `0x0c80_0000` | `0x2d` (45) | `0x2e` (46) | `0x2f` (47) | bit `2` (`0x4`) | `0x0cc3_0110` bit `2` (`0x4`) |
| **PHYA1** | `2` | `1` | `0x0c60_0000` | `0x29` (41) | `0x2a` (42) | `0x2b` (43) | bit `1` (`0x2`) | `0x0cc3_00bc` bit `2` (`0x4`) |

### 2.3 Step-by-Step Firmware Load Sequence (`platform_m3.c`)

#### Step 1 — Hold M3 in Reset & Enable PDMEM (`0x4b185e34`)
For a given `idx` (`0 = PHYA0`, `1 = PHYA1`, `2 = PHYB`), Q6 looks up `off = M3_ADDR_TBL[idx]` and writes:
```c
*(volatile uint32_t *)(0xe5080010 + off) = 0x00000041; // PCSS + 0x10: bit6=1, bit0=1, bit1=0 (M3 held in reset)
udelay(70);                                            // 0x46 us via 0x4b12ca1c
```

#### Step 2 — Chunked Hardware DMA Copy from DDR to PDMEM via `PCSS_DMAC0` (`0x4b186144` -> `0x4b185f10` -> `0x4b185a50`)
On IPQ8074 hw2.0 (`*(u8*)0x4b6cf838 == 2`), `0x4b186144(idx)` iterates the segment descriptors at `0x4b6d0a80` and calls `0x4b185f10(idx, seg_list, seg_idx, is_mac=0)`. Each segment (`0x50000` B total) is split into chunks of **`0x7f80` B** (`32,640` B = `0xff0` 8-byte words; fallback path in `0x4b186224` uses `0x7ff8` B = `0xfff` qwords; legacy rev uses `0xfffc` B via CE `0x4b18718c`).

For each chunk, Q6 calls `pcss_dmac0_xfer(idx, src_ddr_64, dst_pdmem_64, num_qwords)` at **`0x4b185a50`**:

| Register | Offset from `phyBase` | Offset from `DMAC0` (`+0x80400`) | Value Written by `0x4b185a50` | Semantics |
|---|---:|---:|---|---|
| `DMAC0_START` | `+0x80400` | `+0x00` | `1` (then poll until `0` at `0x4b185a28`) | Write `1` to trigger transfer; hardware clears to `0` when complete |
| `DMAC0_ENABLE` | `+0x80440` | `+0x40` | `1` before start, `0` after completion | DMA channel enable |
| `DMAC0_DESC_CTRL` | `+0x80480` | `+0x80` | `((chunk_bytes >> 3) << 20) \| 0x0a01` | `[31:20]` = 8-byte word count (max `0xfff`); `[11:0] = 0x0a01` (burst/transfer config) |
| `DMAC0_SRC_LO` | `+0x80484` | `+0x84` | `(uint32_t)(src_ddr_addr & 0xffffffff)` | DDR physical source address low (`0x4b00_0000 + offset`) |
| `DMAC0_DST_LO` | `+0x80488` | `+0x88` | `(uint32_t)(dst_pdmem_addr & 0xffffffff)` | Local PDMEM destination offset low (`0x0000_0000 + offset`) |
| `DMAC0_SRC_HI` | `+0x80490` | `+0x90` | `((src_ddr_addr >> 32) & 0x1f) \| 0x20` | Upper 5 address bits + **bit 5 (`0x20`) = WCSS NOC/DDR target** |
| `DMAC0_DST_HI` | `+0x80494` | `+0x94` | `(dst_pdmem_addr >> 32) & 0x3f` | Upper 6 address bits (bit 5 = `0` -> local PDMEM) |

*(Verification note: in `0x4b185a68..0x4b185a78`, Hexagon VLIW packet `{ r2 = setbit(r8, #5); memw(r16 + 0x80484) = r2 }` writes the **old** `r2` = `src_ddr_lo` to `+0x80484`, then the next packet writes the **new** `r2` = `(src_hi & 0x1f) | 0x20` to `+0x80490`.)*

> **UMAC M3 Load (`0x4b186110`, `0x4b186d94`)**: When loading `MAC_M3` (`idx = 3`, `is_mac = 1`), `0x4b185f10` copies `0x30000` B from DDR `0x4bdc_0000` via Q6 DMA helper `0x4b18718c` to `0x0000_0010_0010_0000 + offset` (in `0xfffc` B chunks), and `0x4b186d94` de-asserts UMAC M3 reset via bit 4 of `0x0c28_0000` (`MPSS_TOP + 0x80000`).

#### Step 3 — Pre-Boot Virtual Register Initialization (`m3Config.c`: `phyM3Ini @0x4b37384c`, `m3Config @0x4b3732d0`)
Before releasing M3 reset, Q6 writes configuration Virtual Registers directly into `phyBase + 0x0480..0x09ff`:
1. **Static 185-entry INI Table (`0x4b4600f0`)**: `{ uint32_t pdmem_off; uint32_t value; }[185]`. Key entries include:
   - `PDMEM + 0x0480 = 0x0000_0006` (IPC schema/version magic checked by M3 at `0x2ea70`!)
   - `PDMEM + 0x0484 = 0x0004_eee0` (IPC Ring Directory base offset checked by M3 at `0x2ea7a`!)
   - `PDMEM + 0x04b0 = 0x0100_0000` (initial config flags, later patched by `0x4b373618`)
   - `PDMEM + 0x0940 = 0x0000_0001` (initial Q6 feature enable mask)
2. **Band/Bandwidth-Dependent 6-row Table (`0x4b4606b8`, 6 rows x 6 mode columns)**: writes `PDMEM + {0x6bc, 0x6c8, 0x6cc, 0x718, 0x8f8, 0x8fc}` based on band (2G vs 5G) and bandwidth (20/40/80/160).
3. **Runtime Operating Parameters (`m3Config.c @0x4b3732d0..0x4b373940`)**: populates channel number, center frequency, band, chainmask, coupled-PHY flag (`+0x6bd`), RX config (`+0x6e0`), and DFS detector enables (`+0x7d8`, `+0x800`, `+0x828`).

#### Step 4 — M3 Clock Enable, Reset Release & Boot-Alive Polling (`m3_init.c:phyM3Boot @0x4b372ff4`)
All reset/clock control lives in **`WFAX_PCSS_M3_CTRL` at `phyBase + 0x80010` (`PCSS + 0x10`)**:

| Bit | Mask | Field Name / Verified Meaning |
|---:|---:|---|
| `0` | `0x001` | `PCSS_EN` / PDMEM enable (set to `1` during load and RF clock switch) |
| `1` | `0x002` | `M3_RESET_N` (`0` = M3 held in reset, `1` = M3 reset de-asserted / running from `0x0000_0401`) |
| `6` | `0x040` | Pre-DMA PCSS config bit (set via `0x41` in `0x4b185e34`) |
| `7` | `0x080` | `M3_CLK_640MHZ_EN` (640 MHz clock enable; also set on coupled `PHYA1` when `phyId == 0`) |
| `8` | `0x100` | `M3_BOOT_RUN_EN` (set immediately after releasing `M3_RESET_N`) |

Exact `phyM3Boot` (`0x4b372ff4`) execution sequence:
1. Read `val = *(u32*)(phyBase + 0x80010)`.
2. If `(val & 0x2) != 0` (`"M3 is already Running. Asserting Reset"`):
   - Write `val & 0x1fd` to `phyBase + 0x80010` (assert reset, bit 1 = `0`).
   - Clear `PDMEM + 0x0488` bits 0 and 1 (`&= ~0x3`).
3. Set bit 7 (`|= 0x80`) in `phyBase + 0x80010`.
4. Set bit 1 (`|= 0x02`) in `phyBase + 0x80010` (**de-asserts Cortex-M3 reset** -> M3 fetches `SP = 0x0004_fff0` from `0x0000_0000` and `Reset_Handler = 0x0000_0401` from `0x0000_0004`).
5. Set bit 8 (`|= 0x100`) in `phyBase + 0x80010`.
6. If `phyId == 0` and `phyBaseExt != 0` (`PHYA1` coupled for 160/80+80 MHz): set bit 7 (`|= 0x80`) in `phyBaseExt + 0x80010`.
7. Log `"M3 Reset de-asserted [Running @640MHz]"`.
8. **Boot-Alive Handshake Loop** (up to **`3000` (`0xbb8`) iterations**):
   - Read `status = *(volatile uint32_t *)(phyBase + 0x0488)`.
   - If `(status & 0x1) != 0`: **BOOT COMPLETE** -> logs `"M3 is idle"` and returns success. *(M3 sets `PDMEM + 0x0488 = 1` at `0x4ca4c` after all 7 subsystem inits succeed!)*
   - Every 100 polls, check `(status & 0x2) != 0`: if set, logs `"Alert: M3 has reported boot failure"` -> fatal assert.
   - If 3000 iterations expire without bit 0 set: logs `"Error: Could not detect M3 Boot completion"` -> fatal assert.

*(Secondary Boot Check during RF Clock Switch — `rfClkSwitch.c @0x4b3a2828..0x4b3a289c`: writes bit 0 then bit 1 of `phyBase + 0x80010`, and polls `*(u32*)(phyBase + 0x3f3f0)` until non-zero -> `"M3 Boot Complete"`.)*

```mermaid
sequenceDiagram
    participant Host as Linux ath11k
    participant Q6 as Hexagon Q6 (q6_fw.elf)
    participant DMAC as PCSS_DMAC0 (+0x80400)
    participant M3 as Cortex-M3 (m3_fw.elf)

    Host->>Q6: QMI_WLFW_M3_INFO_REQ (DDR 0x4b00_0000, 0x50000 B)
    loop For each PHY (PHYA0, PHYA1, PHYB)
        Q6->>DMAC: PCSS+0x10 = 0x41 (hold M3 reset, enable PDMEM) + udelay(70)
        loop Chunks of 0x7f80 B
            Q6->>DMAC: Program SRC/DST (SRC_HI bit5=1 NOC), CTRL=(qwords<<20)|0xa01
            Q6->>DMAC: DMAC0+0x40=1, DMAC0+0x00=1; poll DMAC0+0x00 == 0
        end
        Q6->>M3: phyM3Ini() writes 185 INI VRs + 6 band/BW VRs to PDMEM+0x480..0x9ff
        Q6->>M3: PCSS+0x10 |= 0x80 (640MHz), |= 0x02 (release reset), |= 0x100
        activate M3
        M3->>M3: 0x00401 Reset -> SysTick -> 0x4cbc8 Ctor -> 0x26300 Wait 0x83038 != 0
        M3->>M3: Init 7 subsystems (@0x1bd60), GlobalSw::phyOn(1), verify 0x480==6 & 0x484==0x4eee0
        M3-->>Q6: PDMEM+0x0488 = 1 (bit 0 = boot done / M3 idle)
        Q6->>Q6: Poll PDMEM+0x0488 bit 0 (max 3000 iters) -> "M3 is idle"
        M3->>M3: Enter 0x3066c cooperative scheduler WFI loop
        deactivate M3
    end
```

---

## 3. Pillar 2: Q6 <-> M3 Shared PDMEM Mailbox, IPC Ring Protocol & PCSS Doorbells

### 3.1 Complete Shared PDMEM Layout (`phyBase + offset` == M3 `0x0000_0000 + offset`)

| PDMEM Offset | Size | Name / Verified Purpose | Writer -> Reader | Exact Value / Bitfields |
|---:|---:|---|---|---|
| `0x0000` | `0x400` | Cortex-M3 Vector Table (`SP`, Reset, Exceptions, IRQ0..239) | M3 (dynamic patching via `0x3283c`) | `0x0000 = 0x4fff0`, `0x0004 = 0x401`, `0x0040+4*irq` |
| `0x0480` | `4` | `VR_IPC_MAGIC` / Init Schema Version | Q6 (`phyM3Ini`) -> M3 (`0x2ea70`) | Must be **`0x0000_0006`** (M3 asserts at `0x2ec64` if `!= 6`) |
| `0x0484` | `4` | `VR_IPC_RING_DIR_OFF` | Q6 (`phyM3Ini`) -> Q6 (`0x4b3ebae0`) & M3 (`0x2ea7a`) | Must be **`0x0004_eee0`** (M3 hardcodes `0x4eee0` into `0x1d174` at `0x4ca1e` and asserts if `!= 0x4eee0`) |
| `0x0488` | `4` | `VR_M3_BOOT_STATUS` | M3 (`0x4ca4c`) -> Q6 (`phyM3Boot`) | `bit 0` = M3 Boot Complete / Idle; `bit 1` = Boot Failure |
| `0x0490` | `4` | `VR_M3_TRACE_RING_BASE` | M3 (`0x27960`) -> Q6 | **`0x0001_d17c`** (PDMEM offset of M3 Event Trace Ring) |
| `0x0494` | `4` | `VR_M3_TRACE_RING_DEPTH` | M3 (`0x2796c`) -> Q6 | **`0x0000_0008`** (8 records per trace channel) |
| `0x0498..0x04a0` | `12` | Boot-zeroed status words | M3 (`0x4ca56..0x4ca66`) | Cleared to `0` just before entering `0x3066c` scheduler |
| `0x04b0` | `4` | `VR_M3_CFG_FLAGS` | Q6 (`m3Config.c @0x4b373618`) -> M3 | 4-byte packed config flags (`0x0100_0000` default) |
| `0x04c0` | `4` | `VR_M3_RUNTIME_CTRL` | Q6 <-> M3 | `bit 4` (`0x10`) cleared on `GlobalSw::phyOn` (`0x2ea50`) |
| `0x04c8` | `4` | **`VR_Q6_TO_M3_10_L`** (`PerformPhyOff` Mailbox) | Q6 writes `1` -> M3 (`0x2d42c`) clears `0` | Q6 writes `1`, pulses `PCSS+0x24` bit 0, polls until M3 clears to `0` |
| `0x0500` | `4` | `VR_M3_DEBUG_STATS_PTR` | M3 (`0x26338`) -> Q6 | **`0x0000_11cc`** (M3 runtime debug/stats struct offset) |
| `0x0504` | `4` | **`VR_M3_CRASH_INFO_PTR`** | M3 (`0x2632e`) -> Q6 (`0x4b3cd1b8`) | **`0x0001_d28c`** (`M3CrashInfo` struct; Q6 reads crash msg ptr at `+(0x50)`) |
| `0x0508` | `4` | **`VR_M3_TO_Q6_EVENT_FLAGS`** | M3 (`0x2f31a`) -> Q6 (`0x4b3eb70c`) | **`bit 4` (`0x10`) = M3 Warm Reset Request**; Q6 reads and clears to `0` |
| `0x050c..0x0554` | `76` | M3 Error / Recovery Counters | M3 -> Q6 | `+0x518` err count, `+0x51c` ROBE abort, `+0x524` err handler count, `+0x528` recovery count, `+0x52c` RXTD counter |
| `0x056b` | `1` | `VR_PHY_MODE_FLAG` | Q6 -> M3 (23 refs) | Referenced by `rxtd`, `txfd`, `demf`, `dfs`, `mu_rx`, `phyrf` |
| `0x05e8` | `4` | `VR_M3_WARM_RST_REQ_CNT` | M3 (`0x2f326`) -> Q6 | Incremented on every code-7 warm reset request |
| `0x06b0..0x06bc` | `16` | Channel / Band / Mode VRs | Q6 (`m3Config.c`) -> M3 | `+0x6bd`: **PHY/Coupled Mode** (`1` = alternate NOC bank `0x8518c`, else `0x8558c`; `2` = secondary init `0x264e0`) |
| `0x06c0` | `4` | **`WFAX_PCSS_VR_OP_PARAMS_3_L`** | Q6 <-> M3 | `bit 16` (`+0x6c2`) = `PHYON_RCVD`; `bit 24` (`+0x6c3`) = `PHYOFF_RCVD`; `+0x6c1` set to `1` by M3 after init (`0x26466`) |
| `0x06c4` | `4` | **`WFAX_PCSS_VR_OP_PARAMS_3_U`** | Q6 -> M3 | `bit 0` (`+0x6c4`) = `RX_DISABLE`; `+0x6c5` = assert-on-err enable; `[31:24]` (`+0x6c7`) = `CHANNEL_NUM` |
| `0x06c8..0x06d8` | `20` | `WFAX_PCSS_VR_OP_PARAMS_4..6` | Q6 -> M3 | `+0x6c9` = PHY rev/hw flag (zeroed by M3 at `0x260aa`); `+0x6d4` = `OP_PARAMS_5_U`; `+0x6d8` = active chainmask/BW (13 refs) |
| `0x06e0..0x073c` | `96` | `WFAX_PCSS_VR_RX_CONFIG_PARAMS_*` | Q6 -> M3 | `+0x6e0` bit 8 (`+0x6e1` bit 0) = `DCN_COMP_EN`; `+0x718`/`+0x71a` = band timing (`0x096c`/`0x09bc` 2G vs `0x143c`/`0x148c` 5G, verified at `0x263a0`) |
| `0x07d8..0x08c4` | `240` | DFS Config & Per-Detector Stats | Q6 <-> M3 (`fw_dfs.cpp`) | `+0x7d8`/`+0x800`/`+0x828` = DFS enable/control; `+0x844`/`+0x884`/`+0x8c4` = DFS Detector 0/1/2 IPC packet counters |
| `0x0940` | `4` | **`VR_Q6_FEATURE_ENABLE_MASK`** | Q6 (`0x4b3cd18c`) -> M3 | ANDed with M3 caps (`+0x4f6f0`); bits `0, 1, 2, 4, 5` |
| `0x0948` | `4` | **`VR_PHYOFF_REQ_STATUS`** | Q6 (`0x4b3cef64`) <-> M3 | `bit 24` (`+0x94b` bit 0) set to `1` by Q6 to request `phyOff`, polled until M3 clears |
| `0x0001_d17c` | `0x110` | **M3 Event Trace Ring** (`M3TraceRing`) | M3 (`0x3209c..0x3211c`) -> Q6 | 136-byte channels: `u32 seq` + `8 x 16B {systick, w0, w1, w2}` |
| `0x0001_d28c` | `0x54` | **M3 Crash Info Struct** (`M3CrashInfo`) | M3 (`0x2f2d4`) -> Q6 (`0x4b3cd1b8`) | Registers + `{code, file_ptr, line, systick, msg_ptr}` |
| `0x0004_eee0` | `0x800` | **Shared IPC Ring Arena** (`0x4eee0..0x4f6df`) | Q6 & M3 | `PcssIpcRingDir` (`0x64` B) followed by `PcssIpcRingDesc` + `u64` ring buffers |
| `0x0004_f6e0` | `0x14` | **M3 Build Info & Capabilities Footer** | Static in `m3_fw.elf` -> Q6 (`0x4b3cd070`) | `+0x4f6e0 = 0xd7ed97c7`, `+0x4f6e4 = 0x000d0bc6` (`branch = val & 0xffff = 3014`, `build = val >> 16 = 13`), `+0x4f6e8 = 0x00721759`, **`+0x4f6f0 = 0x00030037`** (caps bitmask: bits `0,1,2,4,5,16,17`) |

### 3.2 Exact C-Struct Definitions (Byte-Exact from Disassembly)

```c
/* Shared IPC Ring Directory at PDMEM + 0x0004_eee0 (size = 0x64 bytes)
 * Verified in Q6 pcss_ring_feeder (0x4b3eb...) and M3 (0x4ca8c..0x4cbc4). */
typedef struct __attribute__((packed)) {
    uint32_t num_rings;            /* +0x00: 12 (0x0c) */
    uint32_t irq_pending[12];      /* +0x04..+0x33: per-ring pending flag (1 = active, 0 = acked) */
    uint32_t ring_desc_offset[12]; /* +0x34..+0x63: PDMEM-relative offset to PcssIpcRingDesc (0 = unused) */
} PcssIpcRingDir;

/* Per-Ring Descriptor Header (0x50 bytes), immediately followed by 8-byte aligned
 * uint64_t entries[num_entries] inside the 0x800-byte arena (0x4eee0..0x4f6df).
 * Verified in Q6 0x4b3eb... and M3 0x4eb2c..0x4ec60. */
typedef struct __attribute__((packed)) {
    uint32_t buf_offset;           /* +0x00: PDMEM-relative offset of uint64_t entries[] */
    uint32_t elem_size;            /* +0x04: always 8 bytes (sizeof(uint64_t)) */
    uint32_t num_entries;          /* +0x08: ring capacity (usable slots = num_entries - 1) */
    uint8_t  dst_core;             /* +0x0c: 0 = Q6 (M3->Q6 ring), 1 = M3 (Q6->M3 ring) */
    uint8_t  reserved_0d[0x1f];    /* +0x0d..+0x2b */
    uint32_t write_idx;            /* +0x2c: producer head index (0..num_entries-1) */
    uint32_t shadow_write_idx;     /* +0x30: uncommitted alloc head (rolled back by 0x4cb98) */
    uint32_t read_idx;             /* +0x34: consumer tail index (0..num_entries-1) */
    uint32_t shadow_read_idx;      /* +0x38: uncommitted peek tail */
    uint32_t flags;                /* +0x3c: ring control flags */
    uint32_t reserved_40;          /* +0x40 */
    uint32_t phy_base_q6_va;       /* +0x44: Q6 virtual base (0xe540_0000 / 0xe560_0000 / 0xe580_0000) */
    uint32_t initialized;          /* +0x48: 1 once initialized */
    uint32_t reserved_4c;          /* +0x4c */
} PcssIpcRingDesc;                 /* sizeof == 0x50 */

/* M3 Crash Info Struct at PDMEM + 0x0001_d28c (pointer stored at PDMEM + 0x0504).
 * Verified in M3 0x2f2d4..0x2f3a8 and Q6 0x4b3cd1b4..0x4b3cd1d4. */
typedef struct __attribute__((packed)) {
    uint32_t r0_or_lr;             /* +0x00: stacked r0 (code==5) or caller LR (other codes) */
    uint32_t r1;                   /* +0x04: stacked r1 (code==5) */
    uint32_t r2;                   /* +0x08: stacked r2 (code==5) */
    uint32_t r3;                   /* +0x0c: stacked r3 (code==5) */
    uint32_t reserved_10[8];       /* +0x10..+0x2f */
    uint32_t r12;                  /* +0x30: stacked r12 (code==5) */
    uint32_t reserved_34;          /* +0x34 */
    uint32_t exc_lr;               /* +0x38: stacked LR (code==5) */
    uint32_t exc_pc;               /* +0x3c: stacked PC (code==5) */
    uint32_t crash_code;           /* +0x40: 2 = assert, 5 = HardFault/exception, 7 = warm-reset req */
    uint32_t file_str_off;         /* +0x44: PDMEM ptr to C++ source filename string */
    uint32_t line_num;             /* +0x48: source line number */
    uint32_t systick_val;          /* +0x4c: SysTick CVR (0xe000_e018) snapshot */
    uint32_t msg_str_off;          /* +0x50: PDMEM ptr to crash message string (read by Q6 @0x4b3cd1c0!) */
} M3CrashInfo;                     /* sizeof == 0x54 */

/* M3 Event Trace Ring Channel at PDMEM + 0x0001_d17c (base in +0x0490, depth=8 in +0x0494).
 * Verified in M3 0x2795c, 0x3209c, 0x320d8, 0x3211c. */
typedef struct __attribute__((packed)) {
    uint32_t seq;                  /* +0x00: monotonic sequence counter (slot = seq & 7) */
    uint32_t reserved;             /* +0x04 */
    struct {
        uint32_t systick_cvr;      /* SysTick current value (0xe000_e018) */
        uint32_t word0;
        uint32_t word1;
        uint32_t word2;
    } entries[8];                  /* +0x08..+0x87 (8 * 16B = 128B) */
} M3TraceChannel;                  /* sizeof == 0x88 (136 bytes) */
```

### 3.3 Complete 12-Ring IPC Directory Table (Rings `0..11`)

Q6's ring size table at `0x4b5172a8` and feeder skip bitmask **`0x403`** (`bits 0, 1, 10` skipped during DDR buffer-pool allocation) define all 12 rings. For all DDR-backed rings, every 64-bit buffer physical address has **bit 5 of the upper 32-bit word set (`addr | 0x0000_0020_0000_0000`)** for WCSS NOC routing.

| Ring ID | Direction (`dst_core`) | Capacity (`num_entries`) | DDR Buffer Size | Feeder Skip (`0x403`) | Subsystem Owner & Exact Protocol |
|---:|---|---:|---:|:---:|---|
| **0** | Q6 -> M3 (`1`) | Inline `u64` | None (inline) | Yes (bit 0) | **Synchronous Control Command Ring** (M3 `0x4e664`): `byte[3]` = opcode (`0`=NOP, `1`=TXFD cmd `0x22696` setting `0x000e_8090 |= 0x4` + 100us delay, `2`=TXFD cmd `0x22d30` calling `0x22a32` + `0x000e_8090 |= 0x8` + 2us delay; any other opcode asserts `0x2f900`). |
| **1** | M3 -> Q6 (`0`) | Inline `u64` | None (inline) | Yes (bit 1) | **Synchronous Control Response Ring** (M3 `0x4e6b6..0x4e6e0`): M3 replies with `byte[3] = echoed_opcode (1 or 2)` and `word1 = 0x0000_a6a6`, then rings `PCSS+0x20` bit 2. |
| **2** | M3 -> Q6 (`0`) | `17` (16 usable) | `0x40d8` B | No | **DFS Radar Detector 0** (`fw_dfs.cpp`, table `0x19a90[0]`, `0x324e4`): M3 stamps `word1 = 0xa500_0020`, increments `PDMEM+0x0844`, commits + rings `PCSS+0x20` bit 2. |
| **3** | M3 -> Q6 (`0`) | `17` (16 usable) | `0x40d8` B | No | **DFS Radar Detector 1** (`fw_dfs.cpp`, table `0x19a90[1]`, `0x32574`): M3 stamps `word1 = 0xa500_0021`, increments `PDMEM+0x0884`, commits + rings doorbell. |
| **4** | M3 -> Q6 (`0`) | `17` (16 usable) | `0x40d8` B | No | **DFS Radar Detector 2** (`fw_dfs.cpp`, table `0x19a90[2]`, `0x32604`): M3 stamps `word1 = 0xa500_0022`, increments `PDMEM+0x08c4`, commits + rings doorbell. |
| **5** | M3 -> Q6 (`0`) | `17` (16 usable) | `0x1000` B | No | **DFS Detector 0 Auxiliary / Spectral Ring** (`fw_dfs.cpp`, table `0x19a9c[0]`, `0x209c2`, `0x33a7a`). |
| **6** | M3 -> Q6 (`0`) | `17` (16 usable) | `0x1000` B | No | **DFS Detector 1 Auxiliary / Spectral Ring** (`fw_dfs.cpp`, table `0x19a9c[1]`, `0x209d2`, `0x33a7a`). |
| **7** | M3 -> Q6 (`0`) | `17` (16 usable) | `0x1000` B | No | **DFS Detector 2 Auxiliary / Spectral Ring** (`fw_dfs.cpp`, table `0x19a9c[2]`, `0x209fa`, `0x33a7a`). |
| **8** | M3 -> Q6 (`0`) | `13` (12 usable) | DDR pool | No | **TXBF Sounding / CBF & DEMFRONT Feedback Ring** (`fw_txfd_txbfer_sounding.cpp @0x3af1e`, `0x390c0`, `0x32774`; `demf_sw.cpp @0x3f8ee`, `0x32278`). |
| **9** | M3 -> Q6 (`0`) | `22` (21 usable) | DDR pool | No | **RXTD / PHY-Error / Spectral Capture Ring** (`rxtd_sw.cpp @0x1e53e`, `0x4a67e`, `0x4ae6c`, `0x31574`). |
| **10** | — | `0` | — | Yes (bit 10) | Unused / Reserved. |
| **11** | M3 -> Q6 (`0`) | `9` (8 usable) | DDR pool | No | **ROBE / MU-RX / CFR Capture Ring** (`robe_sw.cpp @0x46c24`, `0x31182`, `0x26fc4`, `0x4d766`, `0x4e4cc`). |

**Ring Commit & Doorbell Logic (`m3_fw.elf @0x4cb28`, `q6_fw.elf @0x4b3eb...`)**:
1. Producer allocates slot via `0x4caec(ring_id, &count)` (advances `shadow_write_idx`). On abort, producer rolls back `shadow_write_idx = write_idx` via `0x4cb98(ring_id)`.
2. Producer commits via `0x4cb28(ring_id, count, ring_doorbell=1)`:
   - Advances `desc->write_idx` via `0x4ec3c`.
   - Sets `dir->irq_pending[ring_id] = 1` (if currently `0`).
   - If `ring_doorbell == 1`: checks `desc->dst_core` (`0x4ebac`):
     - If `dst_core == 0` (target Q6): writes **`0x4`** (bit 2) to **`PCSS + 0x20`** (`0x0008_0020`), firing Q6 L2VIC IRQ `0x27` (PHYA0) / `0x2f` (PHYB) / `0x2b` (PHYA1).
     - If `dst_core == 1` (target M3): writes **`0x4`** (bit 2) to **`PCSS + 0x24`** (`0x0008_0024`), firing M3 NVIC **IRQ 203**.

### 3.4 Exact `PCSS` Doorbell, Control & Debug Trace Registers (`0x0008_0000`, Q6 `phyBase + 0x80000`)

| M3 Local Addr | Q6 Offset from `phyBase` | Register Name | Bitfields & Verified Behavior |
|---:|---:|---|---|
| `0x0008_0000` | `+0x80000` | `WFAX_PCSS_GLOBAL_CONFIG_L` | `bit 10` (`0x400`) = `CF_ACTIVE`; snapshotted by M3 at boot into `0x0000_6bd8` (`0x2613c`) |
| `0x0008_0010` | `+0x80010` | `WFAX_PCSS_M3_CTRL` | `bit 0`: PCSS/PDMEM en; `bit 1`: M3 reset release (`1`=run); `bit 6`: pre-DMA cfg; `bit 7`: 640 MHz clk en; `bit 8`: M3 boot en |
| `0x0008_0020` | `+0x80020` | **`M3_TO_Q6_IPC`** (Doorbell) | M3 writes `0x1` (bit 0 -> Q6 Assert IRQ `0x25/0x29/0x2d`, `0x3290c`); `0x2` (bit 1 -> Q6 Gen IPC IRQ `0x26/0x2a/0x2e`); `0x4` (bit 2 -> Q6 Ring IRQ `0x27/0x2b/0x2f`, `0x4cb80`) |
| `0x0008_0024` | `+0x80024` | **`Q6_TO_M3_IPC`** (Doorbell) | Q6 writes `0x1` (bit 0 -> M3 NVIC **IRQ 201** `PerformPhyOff`); `0x4` (bit 2 -> M3 NVIC **IRQ 203** IPC Ring); bit 4 -> M3 NVIC **IRQ 205** |
| `0x0008_0030` | `+0x80030` | `PCSS_TRACE_IPSR` | M3 writes `(seq << 24) \| IPSR` at the end of every major IRQ handler (`seq` at `0x0001_d2e0`) |
| `0x0008_0034` | `+0x80034` | `PCSS_TRACE_EVENT` | M3 writes tagged state/debug words: `0xb001_0000\|task_id` (task start), `0x1700_0000\|code` (crash/warm-rst), `0x1800_0000\|IPSR` (fault), `0x1100_00xx` (PHYON/PHYOFF), `0x1500_dead`/`0x1600_dead` (timer cancel), `0xabcd_0123`..`0xbadc_0ffe` (NOC error dump) |
| `0x0008_0038` | `+0x80038` | `PCSS_TRACE_AUX` | Auxiliary debug trace register (`0x47390`) |
| `0x0008_0068` | `+0x80068` | `PCSS_PHY_STATE_SYNC` | Written with `0xea` / `0x60` / `0x100` during `PHYON`/`PHYOFF` (`0x2ead4`, `0x4eac4`, `0x4eaf2`); also written at `0x0028_0068` for coupled `PHYA1` (`0x2eade`, `0x4ead6`) |
| `0x0008_0070` | `+0x80070` | `PCSS_PHY_HW_VER` | Read by M3 at `0x26084`: `(val >> 16)` checked for `0` or `3` (else asserts `ERR_COMMON_INVALID_PHY_VERSION`) |
| `0x0008_3004` | `+0x83004` | `PCSS_ACTIVE_IRQ_DBG` | Written with active `irq_num` on default ISR entry (`0x301f6`), cleared to `0xffff` on exit (`0x301fe`) |
| `0x0008_3038` | `+0x83038` | `PCSS_BOOT_SYNC_GATE` | **Critical boot spinlock**: M3 spins in `0x26308` until `*(u32*)0x0008_3038 != 0` before initializing subsystems! (In silicon, non-zero hardware status/clock-ready bit.) |

### 3.5 Verified Q6 <-> M3 Handshake Protocols

1. **Feature Capability Negotiation (`Qca8074_v2_pcss.cpp @0x4b3cd078..0x4b3cd190`)**:
   - Q6 reads M3 capabilities `caps = *(u32*)(phyBase + 0x4f6f0)` (`0x0003_0037`) and current enable mask `en = *(u32*)(phyBase + 0x940)`.
   - Feature query (`0x4b3cd078`): checks `(caps & en)` for bit `0` (feature 1), bit `1` (feature 2), bit `2` (feature 4), bit `4` (feature `0x20`), bit `5` (feature `0x40`), and `caps` bits `16`/`17` (`0x10`/`0x11`).
   - Feature enable (`0x4b3cd118`): sets bits `0, 1, 2, 4, 5` in `PDMEM + 0x0940`.
2. **`PerformPhyOff` Synchronous Shutdown (`Q6` <-> `M3 IRQ 201 @0x2d3f0`)**:
   - Q6 writes `1` to `PDMEM + 0x04c8` (`VR_Q6_TO_M3_10_L`), pulses `PCSS + 0x24 = 0x1` (bit 0 -> M3 NVIC IRQ 201), and polls `PDMEM + 0x04c8 == 0`.
   - M3 IRQ 201 (`0x2d3f0`) increments `PDMEM + 0x0a4c`, logs event `0x20e`, flushes/halts `fw_txfd` (`0x22a32`, `0x22cda`), delays `0x780` SysTick cycles (`0x302a0`), writes `0x100` to `PCSS + 0x68` and `0x1100_0100` to `PCSS + 0x34`, clears **`PDMEM + 0x04c8 = 0`**, and logs IPSR to `PCSS + 0x30`.
3. **VREG `phyOff` Handshake (`0x4b3cef64`)**:
   - Q6 sets bit 24 of `PDMEM + 0x0948` (`*(u8*)(phyBase + 0x94b) |= 1`) and polls until M3 clears bit 24.
4. **M3-Initiated Warm Reset (`M3 0x2f30e..0x2f352` -> `Q6 0x4b3eb70c`)**:
   - M3 calls `CrashHandler(code=7, ...)`: sets **`PDMEM + 0x0508 |= 0x10`** (bit 4), increments `PDMEM + 0x05e8`, writes `0x1700_0007` to `PCSS + 0x34`, and pulses `PCSS + 0x20 = 0x1`.
   - Q6 reads `PDMEM + 0x0508`, detects bit 4, clears `PDMEM + 0x0508 = 0`, and executes `phyWarmRst` (`WCMN + 0x2c` + `WCSS_CC + 0xbc`/`0x110`).
5. **M3 Fatal Crash / HardFault Reporting (`M3 0x2f2d4` -> `Q6 0x4b3cd194`)**:
   - M3 populates `M3CrashInfo` at `0x0001_d28c` (`+0x50 = msg_str_off`), dumps `TXTD` registers `0x0008_8540`..`+0x1dc` into `0x0001_78b0`, and writes `1` to `PCSS + 0x20` (Assert IRQ `0x25/0x29/0x2d`).
   - Q6's assert handler (`0x4b3cd1b4`) reads `info = phyBase + *(u32*)(phyBase + 0x504)`, reads `msg = phyBase + *(u32*)(info + 0x50)`, saves `msg` to `gp+0x618`, and triggers Q6 target assert with the M3 crash string.

---

## 4. Pillar 3: Cortex-M3 Runtime, Local PHY Baseband MMIO & State Machines

### 4.1 Cortex-M3 Memory Map & Runtime Architecture (`m3_fw.elf`)

| Local Address Range | Size | Purpose |
|---|---:|---|
| `0x0000_0000..0x0000_03ff` | `1 KiB` | Writable NVIC Vector Table (`SP = 0x4fff0`, `Reset = 0x401`, `NMI = 0x44d`, `HardFault = 0x42d`, `PendSV = 0x30209`, external `IRQ0..239` default `0x301d1`) |
| `0x0000_0400..0x0000_047f` | `128 B` | Startup (`0x401` enables SysTick `0xe000_e010`, jumps to `__main`) & Fault stubs |
| `0x0000_0480..0x0000_09ff` | `1.4 KiB` | Q6 <-> M3 Shared Virtual Registers (`WFAX_PCSS_VR_*`) |
| `0x0000_0f78..0x0001_81ff` | `~93 KiB` | Root `GlobalSw` Singleton (`0x0f78`) embedding all PHY subsystem C++ objects |
| `0x0001_a000..0x0001_bd5f` | `~7.5 KiB` | Read-only tables, vtables, C++ source filename strings, DFS/IRQ lookup tables (`0x19a84..0x19bfc`) |
| `0x0001_bd60..0x0001_d4ff` | `~6 KiB` | `SubsysInit[7]` (`0x1bd60`), `TaskObj[32]` (`0x1c8d4`), `ShadowIrqVec[240]` (`0x1cd84`), `IpcDirPtr` (`0x1d174`), `M3TraceRing` (`0x1d17c`), `M3CrashInfo` (`0x1d28c`), `TaskReadyMask` (`0x1d2e8`), `TaskFn[32]` (`0x1d380`) |
| `0x0001_d500..0x0004_ede0` | `~198 KiB` | Thumb-2 Firmware Code (14 C++ modules) |
| `0x0004_eee0..0x0004_f6df` | `2 KiB` | Shared IPC Ring Arena (`PcssIpcRingDir` + ring descriptors + entry arrays) |
| `0x0004_f6e0..0x0004_f6ff` | `32 B` | M3 Build Info & Capabilities Footer (`0x000d_0bc6`, `0x0003_0037`) |
| `0x0004_f700..0x0004_fff0` | `~2.2 KiB` | Cortex-M3 Main Stack (grows downward from `0x4fff0`) |

#### Dynamic NVIC Patching (`0x0001_cd84`)
Because PDMEM is RAM at `0x0000_0000`, M3 patches hardware vector entries directly instead of using a static vector table:
- `0x0001_cd84` holds `void (*shadow_vec[240])(void)` (zeroed at boot `0x26342`).
- `irq_install_enable(void **slot)` (`0x3283c`): computes `irq = (slot - 0x1cd84) / 4`, writes `*slot` directly into `*(0x0000_0040 + irq*4)`, and enables `irq` in `NVIC_ISER` (`0xe000_e100 + (irq >> 5)*4`).
- `irq_update_vec(void **slot)` (`0x328e0`): updates `*(0x0000_0040 + irq*4)` without touching `NVIC_ISER` (used when `shadow_vec[irq]` was already non-null).
- `irq_disable(void **slot)` (`0x32890`): disables `irq` in `NVIC_ICER` (`0xe000_e180`) and restores `0x0003_1149` (null stub) in `*(0x0000_0040 + irq*4)`.

#### Cooperative 32-Task + `PendSV`-Abortable Scheduler (`0x3066c..0x30716`)
- **State**: `TaskReadyMask` (`u32 @0x0001_d2e8`), `TaskFn[32]` (`@0x0001_d380`), `TaskObj[32]` (`@0x0001_c8d4`), `CurrentTaskId` (`@0x0001_cd80`, `0x15` = idle), `setjmp` recovery buffer (`@0x0001_c68c`).
- **Loop (`0x306dc..0x30716`)**:
  1. Disables IRQs (`cpsid i`), reads `mask = *(0x1d2e8)`. If `mask == 0`, executes `wfi`, then `cpsie i; cpsid i`, and re-checks.
  2. Selects highest-priority set bit (`rbit` + `clz`), clears bit from `TaskReadyMask`, saves `CurrentTaskId`, logs `0xb001_0000 | task_id` to `PCSS + 0x34`, calls `TaskFn[task_id](task_id)` (`0x32945` -> loads `obj = TaskObj[task_id]`, calls `obj->vtable[0](obj)`).
  3. **Hardware-Abortable Preemption**: If a high-priority PHY abort/reset IRQ cancels the currently running task (`0x32174` / `0x302cc`), it sets **`ICSR.PENDSVSET` (`0xe000_ed04 = 0x1000_0000`)**. When `PendSV` (`0x30208`) runs at lowest exception priority (`SHPR3` at `0xe000_ed22`), it rewrites the stacked exception return PC to `longjmp(0x1c68c)` (`0x4ecd1`), cleanly unwinding the aborted task straight back into the scheduler loop!

#### 7 Boot Subsystem Constructors (`0x0001_bd60`) & 14 Registered Cooperative Tasks (`0x32164`)

| Boot Init Index | Function PC | Target Object | Role |
|---:|---:|---:|---|
| `[0]` | `0x0003_1d39` | — | Core trace / timer pre-setup |
| `[1]` | `0x0002_d341` | `0x0000_10f8` | **Q6 -> M3 IPC Doorbells** (installs NVIC IRQs `201`, `203`, `205`) |
| `[2]` | `0x0003_02fd` | `0x0000_13a8` | **PCSS DualTimer** (`0x0008_1800`, installs NVIC IRQs `214`, `215`; disables `216`) |
| `[3]` | `0x0003_1dc5` | `0x0000_99d0` | **`fw_dfs`** (DFS radar detectors & DMA rings) |
| `[4]` | `0x0003_02c1` | `0x0001_7d68` | **`fw_phyrf`** (`0x2afd8`: installs PHYRF IRQs & `0x001a_xxxx` RF registers) |
| `[5]` | `0x0003_21bd` | `0x0001_7880` | **`fw_txtd`** (`0x259d6`: configures TXTD DMA descriptors & `0x0008_8000`) |
| `[6]` | `0x0002_2019` | `0x0000_9ee0` | **`fw_txfd`** (`0x22e4c`: installs TXFD/HE-SIG-B/OFDMA/TXBF IRQs & tasks) |

| Task ID | Object Address | Registration PC | Vtable / Dispatch Target | Subsystem Role |
|---:|---:|---:|---:|---|
| **3** | `0x0001_c298` | `0x1e14c` | `0x0003_2919` (`fw_dfs @0x99d0 -> 0x211f0`) | `rxtd_sw` -> `fw_dfs` deferred processing |
| **4** | `0x0001_bd7c` | `0x30e64` | `0x0003_2985` (`0x4ca8c(0x1d144)` -> `0x3096d` -> `0x4e664`) | **Q6 -> M3 IPC Ring 0 Command Dispatcher** (scheduled by IRQ 203!) |
| **6** | `0x0001_62d0` (`9ee0+c3f0`) | `0x24962` | `fw_txfd` task object | `fw_txfd` HE-SIG-B / OFDMA worker 0 |
| **7** | `0x0001_6310` (`9ee0+c430`) | `0x231a4` | `fw_txfd` task object | `fw_txfd` TXFD worker 1 |
| **8** | `0x0001_6340` (`9ee0+c460`) | `0x231d4` | `fw_txfd` task object | `fw_txfd` TXFD worker 2 |
| **9** | `0x0001_6300` (`9ee0+c420`) | `0x2318c` | `fw_txfd` task object | `fw_txfd` TXFD worker 3 |
| **10** | `0x0001_6320` (`9ee0+c440`) | `0x231bc` | `fw_txfd` task object | `fw_txfd` TXFD worker 4 |
| **11** | `0x0001_6330` (`9ee0+c450`) | `0x25278` | `fw_txfd_txbfer` task object | TXBF Sounding / Steering worker 0 |
| **13** | `0x0001_6360` (`9ee0+c480`) | `0x252a8` | `fw_txfd_txbfer` task object | TXBF Sounding / Steering worker 1 |
| **14** | `0x0001_62e0` (`9ee0+c400`) | `0x24978` | `fw_txfd` task object | `fw_txfd` HE-SIG-B / OFDMA worker 1 |
| **15** | `0x0001_6350` (`9ee0+c470`) | `0x25290` | `fw_txfd_txbfer` task object | TXBF Sounding / Steering worker 2 |
| **17** (`0x11`) | `0x0001_bd44` | `0x1e136` | `0x0003_2959` (`demf_sw @0x13c8 -> 0x29c7c`) | `rxtd_sw` -> `demf_sw` handoff task |
| **19** (`0x13`) | `0x0001_62f0` (`9ee0+c410`) | `0x24990` | `fw_txfd` task object | `fw_txfd` HE-SIG-B / OFDMA worker 2 |
| **20** (`0x14`) | `0x0001_bd38` | `0x28186` | `0x0003_296d` (`0x27524` + `0x2b2e8(0x89b0)`) | `demf_sw` / `robe_sw` post-demod cleanup task |

### 4.2 Root `GlobalSw` (`0x0000_0f78`) Object Tree & 14 C++ Source Modules

Verified from `0x4cbc8..0x4d1d0` (`GlobalSw` constructor) and embedded assert strings (`0x1ad20..0x1aeb3`):

| Member Offset from `0x0f78` | Absolute M3 Addr | Module (`*.cpp`) | Local MMIO Base(s) | Shadow NVIC Base(s) (`0x1cd84 + off`) |
|---:|---:|---|---:|---|
| `+0x0000` | `0x0000_0f78` | `global_sw.cpp` / `dispatch.cpp` | `0x0008_0000` (`PCSS`) | Root dispatcher & `PHYON`/`PHYOFF` state machine |
| `+0x0180` | `0x0000_10f8` | `ipc_doorbell` | `0x0008_0020/24` | `+0x324` (IRQs `201..208`) |
| `+0x0188..+0x01a8` | `0x1100..0x1120` | `dmac` objects | `0x080800`, `0x082c00`, `0x282c00` | `PCSS_DMAC1`, `DMAC_2C00` (primary & coupled `PHYA1`) |
| `+0x01b8` | `0x0000_1130` | `fw_err_handler.cpp` | `0x0008_0034` | Hardware error / abort recovery & crash logging |
| `+0x0410..+0x0430` | `0x1388..0x13a8` | `dmac` + `DualTimer` | `0x080c00`, `0x081000`, `0x081800` | `+0x358` (IRQs `214..216` DualTimer0/1) |
| `+0x0450` | `0x0000_13c8` | `demf_sw.cpp` | `0x0013_0000` (`DEMFRONT`) | `+0x0e0` (IRQs `56..71`), `+0x2a4` (IRQs `169..176`) |
| `+0x5970` | `0x0000_68e8` | `rxtd_sw.cpp` | `0x0012_8000` (`RXTD`) | `+0x060` (IRQs `24..39`), `+0x284` (IRQs `161..168`), `+0x37c` (IRQs `223..230`) |
| `+0x7060` | `0x0000_7fd8` | `robe_sw.cpp` | `0x0012_0000..0x0012_4fff` (`ROBE`) | `+0x1a0` (IRQs `104..119`), `+0x2c4` (IRQs `177..184`) |
| `+0x8820` | `0x0000_9798` | `mu_rx.cpp` / `pmi_sw.cpp` | `0x0012_0000`, `0x0016_8db8` | `+0x160` (IRQs `88..103`), `+0x2c4` (IRQs `177..184`) |
| `+0x8a58` | `0x0000_99d0` | `fw_dfs.cpp` | `0x0012_8000`, `0x0032_8000` | `+0x060` (IRQs `24..39`), `+0x37c` (IRQs `223..230`) |
| `+0x8f48..+0x8f58` | `0x9ec0..0x9ed0` | `dmac` objects | `0x080400`, `0x081400` | `PCSS_DMAC0`, `DMAC_1400` |
| `+0x8f68` | `0x0000_9ee0` | `fw_txfd.cpp`, `fw_txfd_txbfer_sounding.cpp`, `fw_txfd_txbfer_steering.cpp` | `0x0011_8000`, `0x0031_8000`, `0x000e_8000`, `0x002e_8000` | `+0x1e0` (IRQs `120..151`), `+0x2e4` (IRQs `185..199`), `+0x37c` (IRQs `223..230`) |
| `+0x16908` | `0x0001_7880` | `fw_txtd.cpp` | `0x0008_8000` (`TXTD`) | `+0x0a0` (IRQs `40..55`) |
| `+0x16df0` | `0x0001_7d68` | `fw_phyrf.cpp` | `0x001a_0000`, `0x003a_0000` (`PHYRF`) | `+0x000` (IRQs `0..15`), `+0x264` (IRQs `153..160`) |

### 4.3 Local PHY Baseband Hardware Register Map (`0x0008_0000..0x003f_ffff`)

Every local M3 address `0x0008_0000..0x001f_ffff` maps 1:1 to `phyBase + local_addr` on Q6/WCSS (`PHYA0 = 0x0c40_0000`, `PHYA1 = 0x0c60_0000`, `PHYB = 0x0c80_0000`). Coupled `PHYA1` accesses from `PHYA0` add `+0x0020_0000` (`0x0028_0000..0x003f_ffff`).

| Hardware Block | M3 Local Base | Q6 Phys (`PHYA0`/`PHYB`) | Key Verified Register Offsets & Observed Usage in `m3_fw.elf` |
|---|---:|---:|---|
| **PCSS** | `0x0008_0000` | `0x0c48_0000` / `0x0c88_0000` | `+0x00` `GLOBAL_CONFIG_L`, `+0x10` `M3_CTRL`, `+0x20` `M3_TO_Q6_IPC`, `+0x24` `Q6_TO_M3_IPC`, `+0x30/34/38` Trace, `+0x68` `PHY_STATE_SYNC` (`+0x280068` coupled), `+0x70` `PHY_HW_VER` |
| **PCSS_DMAC0..5** | `0x0008_0400` | `0x0c48_0400` / `0x0c88_0400` | `DMAC0` `+0x0400` (FW load & TXFD), `DMAC1` `+0x0800` (`+0xa14/+0xa2c/+0xa38`), `DMAC2` `+0x0c00`, `DMAC3` `+0x1000`, `DMAC4` `+0x1400`, `DMAC5` `+0x2c00` (coupled `+0x282c00`); channel descriptors use `0x0010_0209`, `0x0010_0605`, `0x0010_060d`, `0x0011_060f`, `0x0011_061b` as DMAC hardware burst/control headers (`0x25b24`, `0x1ffa4`) |
| **PCSS_DUALTIMER** | `0x0008_1800` | `0x0c48_1800` / `0x0c88_1800` | ARM SP804-style DualTimer (`Timer0` `+0x00/+0x08/+0x0c`, `Timer1` `+0x20/+0x28/+0x2c`; load reg, ctrl `0xa3`/`0x03`, intclr `0xffffffff`, verified at `0x3d9c4..0x3da72`) |
| **PCSS_IRQ_SCRATCH** | `0x0008_3000` | `0x0c48_3000` / `0x0c88_3000` | `+0x3004` active IRQ debug ID, `+0x300c`/`+0x3034` status, `+0x3038` boot sync gate (polled `!= 0` at `0x26308`) |
| **WCSS_PHY_NOC** | `0x0008_5000` | `0x0c48_5000` / `0x0c88_5000` | Error logger bank 0 (`+0x518c`, `+0x5194`, `+0x5198` when `PDMEM+0x6bd==1`) and bank 1 (`+0x558c`, `+0x5594`, `+0x5598`), read by NOC error ISR `0x26230` |
| **TXTD** | `0x0008_8000` | `0x0c48_8000` / `0x0c88_8000` | `+0x008` ctrl, `+0x028` IRQ status/clear (`0x400` written at `0x30e98`), `+0x480`, `+0x540..+0x71c` TXTD status regs (dumped on crash at `0x2f3b0`), `+0x670`, `+0x6ec`, `+0x830`/`+0x838` (`[0x88028+0x810]` mask at `0x25a88`), `+0x1ae4`, `+0x1ec0`, `+0x24c0`, `+0x6840` (`0x0008_e840` abort) |
| **TXFD_MAC / PDG** | `0x000e_8000` | `0x0c4e_8000` / `0x0c8e_8000` | `+0x018`, `+0x028`, `+0x090` (Ring 0 opcodes `1`/`2` set bit 2 `0x4` / bit 3 `0x8` at `0x226a6`/`0x22d46`), `+0x1128` (`0x000e_9128`); coupled `PHYA1` at `0x002e_8000` |
| **TXFD** (HE-SIG-B / OFDMA / TXBF) | `0x0011_8000` | `0x0c51_8000` / `0x0c91_8000` | `+0x018` **TXFD IRQ Status** (20 refs! read in `0x22038`, `0x30e7c` bit 8 check), `+0x020` **TXFD IRQ Mask** (`0x39c2_d2ae` at `0x22ed2`, `~0x200000` on coupled `PHYA1` `0x0031_8020` at `0x22eee`), `+0x048`, `+0xdec..+0xe10` (HE-SIG-B/OFDMA config), `+0x10b8` (`0x22708`), `+0x12c0/+0x1340/+0x13c0` (TXBF sounding/steering tables) |
| **ROBE** | `0x0012_0000` | `0x0c52_0000` / `0x0c92_0000` | `+0x028` **ROBE IRQ Mask** (`~0x2d` at `0x1ff34`, `0xffffffff` clear at `0x272da`), `+0x038` (`[0x1200b8-128]` = `~1`), `+0x0b8`, `+0x118/+0x138/+0x140/+0x168/+0x184` (ROBE engine/CFR), `+0x2018/+0x2020` (ROBE2 IRQ status/clear `0xffffffff` at `0x272f2`), `+0x2100/+0x211c/+0x2298`, `+0x4020/+0x4030/+0x4050/+0x4060/+0x4090` (ROBE4 buffers/control) |
| **RXTD** | `0x0012_8000` | `0x0c52_8000` / `0x0c92_8000` | `+0x018` RXTD IRQ status, `+0x020` **RXTD IRQ Mask** (`0xffff_8404` at `0x1f8a8`), `+0x028/+0x038`, `+0x040` RXTD global ctrl (14 refs, byte 0 patched at `0x4e6fc`), `+0x048/+0x0d0/+0x0d8/+0x120`, `+0x178` (`0x00ff_0101` at `0x2209c`), `+0x198/+0x1a8/+0x3b8`, `+0x410..+0x5b8` (AGC/CCA/DCN; `+0x498/+0x49c` snapshotted into `0x6bf8/0x6bfc` at boot `0x26354`), `+0x4004..+0x7040` (`0x0012_c000..0x0012_f040` RXTD per-chain / DFS radar detector HW banks); coupled `PHYA1` at `0x0032_8000` |
| **DEMFRONT** | `0x0013_0000` | `0x0c53_0000` / `0x0c93_0000` | `+0x018` DEMF IRQ status, `+0x020` **DEMF IRQ Clear/Mask** (`0xffffffff` at `0x272e8`), `+0x0fc..+0x5a8` (demodulator/equalizer/LDPC/Viterbi; `+0x498/+0x49c` 12 refs), `+0x0da8`, `+0x104c/+0x10d4`, `0x0015_0da8`, `0x0016_2fc8`, `0x0016_8da8`/`0x0016_8db8` (MU-RX/CBF/MIMO matrix regs, 11 refs) |
| **PHYRF** | `0x001a_0000` | `0x0c5a_0000` / `0x0c9a_0000` | `+0x018` PHYRF IRQ status, `+0x020` (`[0x1a0018+8]` = `0xfffe_dfde` mask at `0x2b0a4`), `+0x140`, `+0x1a78` (coupled check `0x003a_1a78` at `0x22dc6`), `+0x1b48/+0x1b60`, `+0x5bc8/+0x5bd0` (cleared `[7:0]` on error recovery `0x272ce`), `+0x5c10` (7 refs, RF gain/synth control), `+0x5c18/+0x5c38`, `+0x9a14` |
| **IRON2G** (PHYB) | `0x001c_0000` | `0x0c9c_0000` | `+0x11b1a` (`0x001d_1b1a`), `+0x3ffe0`/`+0x3ffe4` (`0x001f_ffe0`/`e4` 2.4 GHz radio/BB scratch) |
| **ARM_PPB** | `0xe000_e000` | Internal M3 only | `0xe000_e010` `SYST_CSR`, `0xe000_e018` `SYST_CVR`, `0xe000_e100..e11c` `NVIC_ISER0..7`, `0xe000_e180..e19c` `NVIC_ICER0..7`, `0xe000_e200..e21c` `NVIC_ISPR0..7`, `0xe000_e280..e29c` `NVIC_ICPR0..7`, `0xe000_ed00` `CPUID`, `0xe000_ed04` `ICSR` (PendSV), `0xe000_ed22` `SHPR3`, `0xe000_ed24` `SHCSR` |

### 4.4 Complete M3 NVIC IRQ Routing Table (`IRQ 0..239`)

Derived directly from `GlobalSw` (`0x4cbc8`) `0x0001_cd84` base-pointer assignments, every call to `0x3283c`/`0x328e0`/`0x32890`, and direct `NVIC_ISER` writes at `0x263cc..0x264de`:

| NVIC IRQ Range | Shadow Offset (`0x1cd84 +`) | Subsystem Owner | Verified Active IRQs & Handler PCs |
|---|---:|---|---|
| **0..15** | `+0x000..+0x03c` | **`fw_phyrf`** (`0x17d68`) | **IRQ 0** `0x313e5`, **IRQ 4** disabled, **IRQ 5** `0x30fa5` (`0x2afd8`) |
| **24..39** | `+0x060..+0x09c` | **`rxtd_sw`** (`0x68e8`) + **`fw_dfs`** (`0x99d0`) | **IRQ 24** `0x312c1`, **IRQ 25** `0x31295`, **IRQ 26/27/28** (`0x19a84`: DFS radar IRQs `0x322d9`/`0x32305`/`0x32331`; RXTD **IRQ 27** `0x3107d`, **IRQ 28** disabled at `0x1daba`), **IRQ 32** `0x315ed`, **IRQ 33/34** disabled, **IRQ 35** `0x31491`, plus DFS aux IRQs (`0x19b3c`: `0x32639`/`0x32665`/`0x32691`) |
| **40..55** | `+0x0a0..+0x0dc` | **`fw_txtd`** (`0x17880`) | **IRQ 40** `0x313b5`, **IRQ 50** (`+40`) `0x30e69` (TXTD completion/underrun handler `0x30e68` clears `0x0008_8028 = 0x400`) |
| **56..71** | `+0x0e0..+0x11c` | **`demf_sw`** (`0x13c8`) | **IRQ 56** `0x3121d`, **IRQ 58/59** disabled, **IRQ 60** `0x305c5`, **IRQ 61** `0x305f1`, **IRQ 63** `0x304e9`, **IRQ 64** `0x30aa5` (`0x28056`) |
| **88..103** | `+0x160..+0x19c` | **`mu_rx` / `robe_aux`** (`0x9798`) | **IRQ 88** `0x311c5`, **IRQ 93** (`+20`) `0x311f1` (`0x1ff2a`) |
| **104..119** | `+0x1a0..+0x1dc` | **`robe_sw`** (`0x7fd8`) | **IRQ 104** `0x31269`, **IRQ 107/108** disabled, **IRQ 109** (`+0x1b4`) `0x30259`, **IRQ 110** (`+24`) `0x32035` (`0x2d9da`) |
| **120..151** | `+0x1e0..+0x25c` | **`fw_txfd`** (`0x9ee0`: HE-SIG-B / OFDMA / TXBF) | **IRQ 120** `0x2185d`, **IRQ 124/126** disabled, **IRQ 128** `0x21d59`, **IRQ 130** `0x31355`, **IRQ 131** `0x30975`, **IRQ 133** `0x21be1`, **IRQ 136/140/141** disabled, **IRQ 138** (`+72`) TXBF, **IRQ 139** (`+76`) `0x31bbd`, **IRQ 145** (`+100`) `0x310d5`, **IRQ 146** (`+104`) `0x317d1`, **IRQ 151** (`+124`) `0x31899`, **IRQ 152** (`+128`) `0x3043d` (`0x22e4c`, `0x251c2`) |
| **153..160** | `+0x264..+0x280` | **`fw_phyrf` (aux)** (`0x17d68`) | **IRQ 153** `0x30fcd`, **IRQ 155** (`+8`) `0x30901`, **IRQ 157** (`+16`) `0x3092d`, **IRQ 158** (`+20`) `0x3094d` (`0x2b028`, `0x3d92e`) |
| **161..168** | `+0x284..+0x2a0` | **`rxtd_sw` (aux/err)** (`0x68e8`) | **IRQ 161** `0x310a9`, **IRQ 162/163/164** disabled (`0x49c9a`), **IRQ 167** (`+24`) `0x3156d` / `0x314bd` (dynamic swap on Ring 9 capture `0x1d93a`, `0x1e61c`) |
| **169..176** | `+0x2a4..+0x2c0` | **`demf_sw` (aux/err)** (`0x13c8`) | **IRQ 170** (`+4`) `0x30f29`, **IRQ 171** disabled, **IRQ 173** (`+16`) `0x3114d`, **IRQ 174** (`+20`) `0x3116d` (`0x28102`) |
| **177..184** | `+0x2c4..+0x2e0` | **`robe_sw` / `mu_rx` (aux)** (`0x7fd8`, `0x9798`) | **IRQ 178** (`+4`) `0x31d5d`, **IRQ 179** (`+8`) `0x30595` (`mu_rx`), **IRQ 182** (`+20`) `0x30489` (`0x1ff86`, `0x2da74`) |
| **185..199** | `+0x2e4..+0x31c` | **`fw_txfd` (aux/TXBF)** (`0x9ee0`) | **IRQ 185** `0x317a5`/`0x31b39`, **IRQ 187** (`+8`) `0x31c35`/`0x31541`/`0x3186d`, **IRQ 188** (`+12`) `0x31709`/`0x31cd5`/`0x3223d`, **IRQ 189** (`+16`) `0x31ac1`, **IRQ 190** (`+20`) `0x327e5`, **IRQ 191** (`+24`) `0x308c9`/`0x3145d`/`0x321c9`, **IRQ 192** (`+28`) `0x32811`/`0x3037d`/`0x314e9` |
| **201..208** | `+0x324..+0x340` | **`Q6 -> M3 IPC Doorbells`** (`0x10f8`) | **IRQ 201** (`+0`) **`0x2d3f1`** (`PerformPhyOff`, `PCSS+0x24` bit 0); **IRQ 203** (`+8`) **`0x31c99`** (IPC Ring doorbell, `PCSS+0x24` bit 2 -> schedules Task 4); **IRQ 205** (`+16`) **`0x31249`** (trace-only); IRQs `202,204,206,207,208` disabled (`0x2d346`) |
| **211..212** | `+0x34c..+0x350` | **`WCSS NOC / Bus Error`** | **IRQ 211 & 212** (`NVIC_ISER6` bits 19 & 20) -> **`0x26231`** (reads `0x0008_518c..98` or `0x0008_558c..98`, logs to `PCSS+0x34` & `0x1c610`) |
| **214..216** | `+0x358..+0x360` | **`PCSS DualTimer`** (`0x13a8`) | **IRQ 214** (`Timer0`) **`0x31945`**, **IRQ 215** (`Timer1`) **`0x31c61`**, **IRQ 216** disabled (`0x30346`) |
| **223..230** | `+0x37c..+0x398` | **`DFS / Shared DMAC`** (`0x99d0`, `0x9ee0`) | **IRQ 227** (`+16`) `0x32741` (TXFD/TXBF); **IRQs 228, 229, 230** (`0x19bfc = [7, 5, 6]` + `223` -> `0x19aa8`: `0x32499`/`0x32529`/`0x325b9` = **DFS Detector 0/1/2 DMA-Done & Ring 2/3/4 Commit ISRs!**) |
| **231..232** | `+0x39c..+0x3a0` | **`PCSS Wake / Misc`** | **IRQ 231** (`NVIC_ISER7` bit 7) **`0x30591`** (`bx lr`), **IRQ 232** (`NVIC_ISER7` bit 8) **`0x25ff1`** (`bx lr`) |

### 4.5 Cortex-M3 PHY Baseband State Machine Transitions

```mermaid
stateDiagram-v2
    [*] --> Reset_Init : Q6 PCSS+0x10 bit1=1 (0x0000_0401)
    Reset_Init --> Boot_Wait_HW : SysTick en + GlobalSw ctor (0x4cbc8)
    Boot_Wait_HW --> Subsys_Init : *(0x0008_3038) != 0
    Subsys_Init --> PhyOn_Config : 7 inits (@0x1bd60) + NVIC IRQs 211/212/231/232
    PhyOn_Config --> Idle_WFI : GlobalSw::phyOn(1) (0x2ea1c)\nPDMEM+0x488 = 1 -> 0x3066c WFI

    Idle_WFI --> Ring0_Cmd : NVIC IRQ 203 (PCSS+0x24 bit2) -> Task 4
    Ring0_Cmd --> Idle_WFI : Exec Ring0 op 1/2 (0x4e664)\nReply Ring1 0xa6a6 + PCSS+0x20 bit2

    Idle_WFI --> TX_Active : TXFD/TXTD IRQs (40..55, 120..152, 185..192)
    TX_Active --> Idle_WFI : HE-SIG-B/OFDMA/TXBF done\n(CBF Ring 8 if sounding)

    Idle_WFI --> RX_Active : RXTD/DEMF/ROBE/MURX IRQs (24..39, 56..119)
    RX_Active --> Idle_WFI : Demod/ROBE done\n(Ring 9 PHYerr / Ring 11 ROBE)

    Idle_WFI --> DFS_Radar : DFS Radar IRQs (26..28, 228..230)
    DFS_Radar --> Idle_WFI : DMA radar report -> Ring 2..7\n+ PCSS+0x20 bit2

    Idle_WFI --> PhyOff_Quiesce : NVIC IRQ 201 (PCSS+0x24 bit0)
    TX_Active --> PhyOff_Quiesce : NVIC IRQ 201 (PendSV abort)
    RX_Active --> PhyOff_Quiesce : NVIC IRQ 201 (PendSV abort)
    PhyOff_Quiesce --> Idle_WFI : Stop TXFD, wait 0x780, PCSS+0x68=0x100\nClear PDMEM+0x4c8=0

    TX_Active --> Error_Recovery : fw_err_handler (0x27120/0x272c0)
    RX_Active --> Error_Recovery : Clear NVIC_ICPR, reset DMAC/ROBE/DEMF/RXTD
    Error_Recovery --> Idle_WFI : Recovered
    Error_Recovery --> Warm_Reset_Req : Code 7 -> PDMEM+0x508|=0x10 + PCSS+0x20=1
    Error_Recovery --> Fatal_Crash : Code 2/5 -> M3CrashInfo@0x1d28c + PCSS+0x20=1
    Warm_Reset_Req --> Reset_Init : Q6 phyWarmRst (WCMN+0x2c)
```

#### Concrete Event-by-Event Transitions
1. **Reset -> Boot -> Idle (`0x401` -> `0x4ca00` -> `0x26300` -> `0x3066c`)**:
   - Enables SysTick (`0xe000_e010`), runs C++ static constructors (`GlobalSw` at `0x0f78` via `0x4cbc8`), sets `IpcDirPtr (0x1d174) = 0x4eee0`, initializes `M3TraceRing` (`+0x490 = 0x1d17c`, `+0x494 = 8`).
   - Waits for `*(u32*)0x0008_3038 != 0` (`0x26308`), clears `PDMEM + 0x6c1..0x6c3`, publishes `+0x504 = 0x1d28c` and `+0x500 = 0x11cc`, zeroes `0x0001_cd84` (`0x3c0` B), checks `PCSS+0x70 >> 16` (`0` or `3`), runs all 7 `SubsysInit` constructors (`0x1bd60`), configures `PDMEM+0x718/71a` band timing, installs IRQs `231`, `232`, `211`, `212`, runs `GlobalSw::phyOn(1)` (`0x2ea1c`), sets `PDMEM+0x6c1 = 1`, registers IPC Task 4 (`0x30e44`), writes **`PDMEM + 0x0488 = 1`**, zeroes `0x498..0x4a0`, and enters `0x3066c` WFI loop.
2. **Q6 Channel-Config / `PHYON` (`0x2ea1c(0xf78, phyOn=1, skip=0)`)**:
   - Clears `PDMEM + 0x4c0` bit 4, computes `rx_en = !(*(u8*)0x6c4)` (`RX_DISABLE`), initializes `fw_err_handler` (`0x4e3a0`), verifies `*(u32*)0x480 == 6 && *(u32*)0x484 == 0x4eee0`, registers Ring 0 callback `0x3096d` (`0x4ca70`), syncs `PCSS + 0x68 = 0xea` (and coupled `0x0028_0068 = 0xea` if `*(u8*)0xb5f != 0`), waits 12 ticks, releases `PCSS + 0x68 = 0`, and initializes `rxtd_sw` (`0x1da84`), `demf_sw` (`0x28056`), `robe_sw` (`0x2d9da`), `mu_rx` (`0x1ff2a`).
3. **TX Path (`fw_txfd`, `fw_txtd`, `fw_txfd_txbfer_sounding/steering`)**:
   - `TXFD` IRQs (`120..152`, `185..192`) drive HE-SIG-B/OFDMA symbol programming (`0x0011_8dec..+0xe10`), TXBF sounding/steering matrix DMA (`0x0011_92c0..+0x13c0`, Ring 8 CBF feedback), and schedule cooperative tasks `6..11, 13..15, 19`.
   - `TXTD` IRQ 50 (`0x30e68`) checks `0x0011_8018` bit 8, acknowledges `0x0008_8028 = 0x400`, and invokes `fw_err_handler` (`0x4d900`) on underrun.
4. **RX Path (`rxtd_sw`, `demf_sw`, `robe_sw`, `mu_rx`)**:
   - `RXTD` IRQs (`24..35`, `161..167`) handle packet detection, AGC/DCN, PHY-error capture (Ring 9), and trigger Tasks `3` (`fw_dfs`) & `17` (`demf_sw`).
   - `DEMFRONT` IRQs (`56..64`, `170..174`) and `ROBE`/`MU_RX` IRQs (`88..110`, `178..182`) handle MIMO/MU-RX demodulation, CBF extraction (Ring 8), CFR/ROBE captures (Ring 11), and Task `20` cleanup.
5. **DFS Radar Path (`fw_dfs.cpp @0x99d0`)**:
   - Supports 3 concurrent hardware radar detectors (`det = 0, 1, 2`) across `0x0012_8000` (primary) and `0x0032_8000` (coupled secondary).
   - Detector radar IRQs (`0x19a84`: `0x322d9`/`0x32305`/`0x32331`) trigger hardware DMA into pre-allocated DDR buffers from **Rings 2, 3, 4** (`0x40d8` B) and **Rings 5, 6, 7** (`0x1000` B); DMA completion IRQs `230, 228, 229` (`0x19aa8`: `0x32499`/`0x32529`/`0x325b9`) stamp `0xa500_0020 | det`, bump `PDMEM + 0x844/884/8c4`, commit the ring, and ring `PCSS + 0x20` bit 2 to wake Q6 `PcssIpcRingIRQHandler`.
6. **Hardware Error Recovery (`fw_err_handler.cpp @0x27120`, `0x272c0`)**:
   - Clears pending NVIC bits across `NVIC_ICPR0..6` (`0xe000_e280..+0x18`), clears `0x001a_5bd0[7:0]`, writes `0xffffffff` to `ROBE` (`0x0012_0028`, `0x0012_2020`) and `DEMFRONT` (`0x0013_0020`) IRQ-clear registers, resets `DMAC_2C00` (`0x1110`, and coupled `0x1120`), and restores RXTD/DEMF/ROBE IRQ masks.

---

## 5. Emulator / Driver Implementation Checklist

To bring up `q6_fw.elf` cleanly in an IPQ8074 emulator or driver harness, implement **either** full Cortex-M3 execution OR a lightweight Q6-side PCSS behavioral stub satisfying these exact contracts:

1. **`PCSS_DMAC0` (`phyBase + 0x80400`)**: On write `1` to `+0x00` (with `+0x40 == 1`), copy `((CTRL >> 20) * 8)` bytes from DDR `((SRC_HI & 0x1f) << 32) | SRC_LO` into `phyBase + DST_LO`, then immediately clear `+0x00` to `0`.
2. **`WFAX_PCSS_M3_CTRL` (`phyBase + 0x80010`)**:
   - **Native M3 mode**: When `bit 1` transitions `0 -> 1`, start Cortex-M3 at `*(u32*)(phyBase + 0x04)` (`0x0000_0401`) with `SP = *(u32*)(phyBase + 0x00)` (`0x0004_fff0`), and ensure `*(u32*)(phyBase + 0x83038)` returns non-zero (e.g. `1`) and `*(u32*)(phyBase + 0x80070)` returns `(3 << 16)` so `0x26084` & `0x26308` pass.
   - **Stub mode**: On `bit 1` rising edge, write `PDMEM + 0x0488 = 1`, `PDMEM + 0x0490 = 0x1d17c`, `PDMEM + 0x0494 = 8`, `PDMEM + 0x0500 = 0x11cc`, `PDMEM + 0x0504 = 0x1d28c`, `PDMEM + 0x06c1 = 1`, and keep the `m3_fw.elf` footer at `+0x4f6e0..0x4f6f0` (`0x000d_0bc6`, `0x0003_0037`) intact from the DMA copy!
3. **`Q6_TO_M3_IPC` (`phyBase + 0x80024`)**:
   - Write bit 0 (`0x1`): either raise M3 NVIC IRQ `201` (native) or clear `PDMEM + 0x04c8 = 0` (stub).
   - Write bit 2 (`0x4`): either raise M3 NVIC IRQ `203` (native) or consume Ring 0 (`0x4eee0`) opcodes `1`/`2`, push `{byte[3]=op, word1=0xa6a6}` to Ring 1, set `dir->irq_pending[1] = 1`, and raise Q6 L2VIC IRQ `0x27` (`PHYA0`) / `0x2f` (`PHYB`) / `0x2b` (`PHYA1`).
4. **VREG `phyOff` (`PDMEM + 0x0948`)**: In stub mode, clear bit 24 whenever Q6 sets it.
5. **RF Clock Switch (`phyBase + 0x3f3f0`)**: Return non-zero after reset release during `rfClkSwitch.c`.
