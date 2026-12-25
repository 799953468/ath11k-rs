# Bare-Metal Rust `ath11k` Firmware — Memory-Leak & Long-Run Stability Audit

> **Scope**: Complete static audit of `firmware/q6-fw/src/` (Hexagon QDSP6v55), `firmware/m3-fw/src/` (ARM Cortex-M3 PCSS), `crates/ath11k-wcss-hw/src/` (IPQ8074 hardware/BDF/RF/UMAC/LMAC drivers), the `crates/ath11k-ipq-fw/src/` runtime entrypoints linked by Q6, and the Linux 7.3.9 `ath11k.ko` + Qualcomm `nss-wifi-drv` host memory-ownership contract.

---

## Executive Summary

| Subsystem | Allocator / Storage Model | Direct Monotonic Leak? | Long-Run Stability Verdict |
| :--- | :--- | :--- | :--- |
| **Q6 Heap (`allocator.rs`)** | 1 MiB static `.bss.q6_heap`, **intrusive address-sorted free-list** with bidirectional coalescing (NOT a bump allocator) | No direct leak in allocator math | **Needs hardening**: steady-state heap churn every 256 loop ticks (`main.rs:330`), no double-free cycle guard, no peak/OOM/free-heap counter in `wmi_pdev_stats` |
| **M3 Firmware (`firmware/m3-fw/src/`)** | 100% `#![no_std]` static/stack (no `alloc` crate) | **None** | **Clean on memory**; minor Ring 1 drop & unacked baseband IRQ edge cases |
| **CE0..CE9 & HTC/WMI/HTT (`ce_dma.rs`, `htc_wmi_htt.rs`)** | Static DDR pools (`0x4b90_0000`) & fixed arrays (`vdevs[16]`, `peers[64]`, `srings[16]`) | **YES — Host Linux `sk_buff`/`kmalloc` leaks & Q6 table exhaustion** | **P0/P1 Fixes Required**: silent `send_t2h` drops on 15-slot rings, `peers[64]` vs `num_total_peers=512` `PEER_UNMAP2` omission, `next_peer_id` wrap collision with AP self-peer `1`, missing HTC credit trailers, incomplete `reset()` |
| **GLINK-SMEM / QRTR / QMI (`glink.rs`, `qrtr.rs`, `qmi_live.rs`)** | Fixed arrays + SMEM 478/479/480 FIFOs (`GlinkTransport` boxed once at boot) | **YES — Intent table exhaustion & intent leak on full FIFO** | **P1/P2 Fixes Required**: `local_intents[16]` never reclaimed/reset on `CMD_CLOSE`; `CMD_RX_DONE_W_REUSE` silently dropped if `FIFO_1` full |
| **RXDMA0 / HWSCH OTA (`radio_hw.rs`, `umac_lmac_hw.rs`)** | Fixed DDR rings (`0x4b94_8000..=0x4b97_ffff`) | **YES — `LOCAL_PKT` RX buffer pool leak on posted-write race** | **P0/P1 Fixes Required**: `FW_DEST` advances `TP` before `buf_paddr` check & never clears consumed descriptor; `HWSCH` CMD ring lacks `TP` check; `drain_hwsch_status_ring` clamps TLV >256 B |

### Prioritized Finding Matrix

| ID | Severity | Location (`file:line`) | Issue Summary | Failure Mode Over Hours |
| :--- | :---: | :--- | :--- | :--- |
| **F-01** | **P0** | `firmware/q6-fw/src/htc_wmi_htt.rs:787,890,920,983,1036,1135,1211,1226,1240,1309,1351,1369,1393,1402,1437,1483,1501,1523` | All 18 `ce_dma.send_t2h()` calls discard `bool` return on a 15-slot ring (`CE_RING_LEN=16`) | Dropped `WMI_MGMT_TX_COMPLETION` permanently leaks host `sk_buff` + `txmgmt_idr` (stalls all mgmt TX after 512 drops); dropped `PEER_UNMAP2`/`VDEV_STOPPED` causes `-ETIMEDOUT` + `struct ath11k_peer` leak |
| **F-02** | **P0** | `firmware/q6-fw/src/htc_wmi_htt.rs:316,908,1325-1330,1383-1394` | `peers: [PeerRecord; 64]` vs `num_total_peers = 512`; `next_peer_id` wraps `512 -> 1` without checking active peers | Peer #65+ omits `HTT_PEER_UNMAP2` (permanent host `ath11k_peer` + NSS peer leak); after 512 STA join/leave cycles, `peer_id=1` collides with AP self-peer |
| **F-03** | **P0** | `firmware/q6-fw/src/radio_hw.rs:1714-1782, 2798-2864` | `RXDMA0 FW_DEST` advances `TP` before checking `buf_paddr`, never zeroes consumed descriptor, and `repost_local_pkt_buf` ignores `LOCAL_PKT TP` | AXI posted-write race permanently leaks 2 KiB `LOCAL_PKT` buffers (starves RXDMA0 after 23 races) or double-reposts stale `buf_paddr` on wraparound |
| **F-04** | **P1** | `firmware/q6-fw/src/main.rs:330` -> `crates/ath11k-ipq-fw/src/runtime.rs:364` | `fw.snapshot()` clones `String` (`fw_build_id`) on Q6 DDR heap every 256 main-loop ticks, then drops it unused | Continuous steady-state uncached-DDR heap churn (thousands of alloc/dealloc pairs/sec) + fragmentation risk |
| **F-05** | **P1** | `firmware/q6-fw/src/htc_wmi_htt.rs:200-210,693,737` | `HTC_MSG_READY` advertises 32 credits, but `write_htc_hdr` never attaches `HTC_RECORD_CREDITS` trailers nor honors `HTC_FLAG_NEED_CREDIT_UPDATE` | Masked on IPQ8074 while host `.credit_flow=false`, but stalls WMI TX after 32 cmds if credit flow is enabled |
| **F-06** | **P1** | `firmware/q6-fw/src/htc_wmi_htt.rs:457-468`, `ce_dma.rs:325-328`, `radio_hw.rs:1267` | `HtcWmiHttEngine::reset()` does not clear `vdevs`, `peers`, `srings`, `sring_count`, `next_peer_id`; `ce_dma.arm_all()` & `init_mission_mode()` are one-shot | QMI `WLAN_MODE(OFF) -> NORMAL` soft restart without Q6 reboot causes CE HP/TP desync and stale vdev/peer/sring entries |
| **F-07** | **P1** | `firmware/q6-fw/src/radio_hw.rs:1012-1032,1089,1541-1569` & `umac_lmac_hw.rs:1676-1680` | `submit_hwsch_cmd` never checks `HWSCH TP`; single shared TX TLV/frame buffer overwritten in-flight; `drain_hwsch_status_ring` clamps `payload_dw.min(64)` | Burst TX overwrites in-flight DMA; any hardware status TLV >256 B desyncs parser and permanently stalls HWSCH status ring |
| **F-08** | **P1** | `firmware/q6-fw/src/glink.rs:207-208,550-553,856-870,1005-1012` | `local_intents[16]` never freed or reset on `CMD_CLOSE`; `CMD_CLOSE` leaves `tx_queue`/`intent_req_pending` dirty; `CMD_RX_DONE_W_REUSE` ignores FIFO full | Leaks APPS GLINK intents if `FIFO_1` full; channel close/reopen leaves `intent_req_pending=true` permanently wedging GLINK TX |
| **F-09** | **P2** | `firmware/q6-fw/src/ce_dma.rs:668-671` | `poll_h2t` returns `None` forever without bounded retry if `rx_len == 0` in `stat_ring` | Single zero-length/malformed H2T descriptor permanently livelocks that CE pipe and stalls host `CE_SRC` `sk_buff` completions |
| **F-10** | **P2** | `firmware/q6-fw/src/allocator.rs:172-225,269-275` | `dealloc_inner` lacks arena bounds & double-free cycle check; `stats()` lacks peak/OOM/free-block telemetry and is not exposed in `wmi_pdev_stats` | Double-free corrupts free list into infinite loop; heap health invisible without `/dev/mem` |
| **F-11** | **P2** | `firmware/q6-fw/src/radio_hw.rs:1364,1119` -> `crates/ath11k-wcss-hw/src/bdf.rs:463,314` | Every `WMI_VDEV_START` / channel switch re-parses 128 KiB BDF from uncached DDR via 6 heap `Vec` allocations | Unnecessary heap churn + OOM panic risk on channel switch if heap is fragmented |
| **F-12** | **P2** | `firmware/q6-fw/src/htc_wmi_htt.rs:1228-1241,1404-1503`, `radio_hw.rs:1494-1531,1760` | `WMI_VDEV_DELETE` skips `on_vdev_stop`/peer purge; `WMI_REQUEST_STATS` returns `PDEV_STAT` for `BCN_STAT`; `WMI_STOP_SCAN` unhandled; `on_install_key` clobbers `HwPeerEntry`; `publish_smem_telemetry` called per RX frame | Host `fw_stats` mismatch / scan abort timeout / key overwrite on hourly GTK rekey / high SMEM bus contention |
| **F-13** | **P3** | `firmware/m3-fw/src/pcss_ipc.rs:823-826`, `pcss_baseband.rs:469-591`, `q6-fw/src/m3_loader.rs:219` | M3 Ring 1 drops reply if full after popping Ring 0; non-TXTD baseband IRQ handlers don't ack HW status regs | Potential Q6 M3-IPC timeout under bursts; level-triggered baseband IRQ storm once PHY IRQs are active |

---

## 1. Q6 Heap / Allocator Audit & Complete Allocation Call-Site Inventory

### 1.1 Allocator Architecture (`firmware/q6-fw/src/allocator.rs`)

* **Design**: `Q6HeapAllocator` (`allocator.rs:229-291`) manages a static 1 MiB arena (`Q6_HEAP_SIZE = 1024 * 1024` at `allocator.rs:20`, placed in `.bss.q6_heap` at `allocator.rs:36-39`).
* **Free-list vs. Bump**: It is an **intrusive, address-sorted singly-linked free-list allocator with bidirectional coalescing** (NOT a bump allocator):
  * `alloc_inner` (`allocator.rs:90-170`) performs first-fit traversal, splits tails `>= MIN_BLOCK_SIZE (16 B)` (`L140-149`), records `(block_start, block_size)` in an 8-byte `AllocHeader` immediately before `user_addr` (`L157-159`), and increments `used_bytes`.
  * `dealloc_inner` (`allocator.rs:172-225`) decrements `used_bytes`, inserts the freed block in ascending address order (`L199-209`), coalesces with the next contiguous free block (`L212-215`), and coalesces with the previous contiguous free block (`L218-224`).
  * `acquire`/`release` (`allocator.rs:246-266`) avoid `memw_locked` on uncached DDR by using volatile loads/stores on `in_use` + `compiler_fence(Ordering::SeqCst)`.
* **Allocator Defects Found**:
  1. **No double-free or arena-bounds validation (`allocator.rs:178-210`)**: `dealloc_inner` only checks `user_addr < ALLOC_HEADER_SIZE` and `block_size < MIN_BLOCK_SIZE`. If `block_start` equals an already-free block (`curr as usize == block_start`), `(*freed).next = curr` creates a **self-cycle** (`freed.next == freed`), causing an infinite hang on the next allocation.
  2. **No in-place `realloc` (`allocator.rs:278-291`)**: Inherits default `GlobalAlloc::realloc` (`alloc` + `copy` + `dealloc`), worsening fragmentation when `Vec` grows (e.g., `BdfImage::parse`).
  3. **No peak/OOM/fragmentation metrics (`allocator.rs:53-57, 269-275`)**: Only `used_bytes` is tracked, and it is only published to DDR `Q6_SHM_CONTROL` (`mailbox.rs:383-387`), invisible from Linux debugfs (`pdev_stats`) without `/dev/mem`.

### 1.2 Exhaustive Heap Allocation Call-Site Inventory

#### A. Steady-State / Post-Boot Runtime Allocation Sites (MUST ELIMINATE)

| File:Line | Code / Call Chain | Trigger Frequency | Memory Impact |
| :--- | :--- | :--- | :--- |
| `firmware/q6-fw/src/main.rs:330` -> `crates/ath11k-ipq-fw/src/runtime.rs:364` | `let snap = fw.snapshot();` -> `fw_build_version: self.qmi.fw_build_id.clone()` | **Every 256 main-loop ticks** (thousands/sec in steady state!) | Allocates + immediately frees ~48 B `String` on uncached Q6 DDR heap; `mailbox::update_runtime_telemetry` (`mailbox.rs:332-390`) **never reads `fw_build_version`** |
| `firmware/q6-fw/src/radio_hw.rs:1364` (`safe_passive_rx`) & `radio_hw.rs:1119` (`experimental_ota_tx_1chain`) -> `radio_hw.rs:922` -> `crates/ath11k-wcss-hw/src/bdf.rs:463` | `parse_cached_bdf()` -> `BdfImage::parse()` -> `parse_tlv_sections()` -> `Vec::new()` growing to 30 `BdfSection`s | Every `WMI_VDEV_START` / `VDEV_RESTART` / channel switch | 5 growing `Vec` reallocations (`0->4->8->16->32` × 20 B) + 128 KiB uncached DDR XOR16 pass; dropped on return, but risks OOM panic if heap fragmented |
| `crates/ath11k-wcss-hw/src/rf_cal.rs:2250` (called from `rf_cal.rs:2569,2664,2769`) -> `crates/ath11k-wcss-hw/src/bdf.rs:314` | `bdf.radio_chain_masks()` -> `Vec::with_capacity(radio_count)` | Every `WMI_VDEV_START` / channel switch (when BDF present) | 1× `Vec<BdfRadioChainMask>` allocation (3 × 12 B) + dealloc per channel change |
| `firmware/q6-fw/src/main.rs:160, 320, 325` -> `crates/ath11k-ipq-fw/src/ce.rs:344` | `DOORBELL_CE_H2T`: `Vec::with_capacity(payload.len())`; `fw.snapshot()`; `fw.tick()` -> `active_h2t_ce_ids()` (`Vec::new()`) | Only if host pokes `Q6ShmControl` mailbox (idle on normal QMI/CE boot, active in mailbox tests) | `flush_t2h_ce_frames` (`main.rs:122-138`) drains only **1** frame per call; if >1 T2H event is produced per H2T request, `t2h_payloads: VecDeque<Vec<u8>>` grows until drained |

#### B. One-Time Boot Allocation Sites (Bounded, Acceptable)

| File:Line | Expression | Size / Lifetime |
| :--- | :--- | :--- |
| `firmware/q6-fw/src/main.rs:65, 71, 75, 81` | `String::from("q6_fw.mdt")`, `String::from(version::SHORT_FW_VERSION)`, `String::from("m3_fw.mdt")`, `String::from("WLAN.HK.RUST.M3-0.1.0")` | ~200 B total, stored once in `fw.boot` |
| `firmware/q6-fw/src/main.rs:204` | `IpqFirmware::new(active_target())` -> `runtime.rs:80-110` (`Vec`s for `profile`, `ce`, `dp`, `wmi`, `qmi`, `boot`) | ~30–60 KiB retained permanently for unused-in-live-mode `IpqFirmware` |
| `firmware/q6-fw/src/main.rs:228` | `Box::new(glink::GlinkTransport::new())` | ~17 KiB (`8192 B` RX buffer + `16 × 516 B` TX queue), lives forever |
| `firmware/q6-fw/src/radio_hw.rs:293, 2432` | `BdfImage::parse(bdf_slice)` (in default `v0.2` and `experimental_ota_rf` `init_mission_mode`) | One-time at boot, dropped at end of `init_mission_mode` |

#### C. Verified Zero-Allocation Modules

* **Q6 Live Path (`0` heap allocations)**: `ce_dma.rs`, `htc_wmi_htt.rs`, `glink.rs`, `qrtr.rs`, `qmi_live.rs`, `smp2p.rs`, `smem.rs`, `m3_loader.rs`, `wcss_pwr.rs`, `mailbox.rs`, `boot_asm.rs`, `version.rs`.
* **M3 Firmware (`0` heap allocations, no `alloc` crate)**: `ipc.rs`, `main.rs`, `pcss_baseband.rs`, `pcss_ipc.rs`, `systick.rs`, `version.rs`.
* **`ath11k-wcss-hw` (`0` heap allocations outside `bdf.rs`)**: `ce_hw.rs`, `hwio.rs`, `lmac.rs`, `nss.rs`, `phy_rf.rs`, `rf_cal.rs` (except its call into `bdf.rs:314`), `srng_hw.rs`, `umac_lmac_hw.rs`. (`bdf.rs:344, 366, 398` also construct `Vec::new()` in `cal_piers_2g_mhz`/`cal_piers_5g_mhz`/`pre_cal_dpd_freqs_mhz`, currently uncalled from Q6.)

---

## 2. Ring, Buffer & Table Leak / Exhaustion Audit

### 2.1 Hardware Copy Engine Rings (`CE0..CE9` in `firmware/q6-fw/src/ce_dma.rs`)

* **Ring Wraparound Math (Verified Sound)**:
  * `CE_RING_LEN = 16` (`ce_dma.rs:55`), `ring_mask = 15`.
  * H2T pipes (`CE0, CE3, CE4, CE7, CE9`): `arm_h2t_dst_pipe` (`L475-565`) pre-posts 15 buffers (`dst_ring[0..15] -> rx_bufs[0..15]`, leaving `dst_ring[15] = 0`, `h2t_dst_hp = 15`, `h2t_stat_tp = 0`). Each `poll_h2t` (`L635-711`) reads `rx_bufs[sw_tp]`, clears `stat_ring[sw_tp].flags = 0`, replenishes `dst_ring[dst_hp]` with `rx_bufs[dst_hp]`, and advances both pointers mod 16. The 1:1 buffer-to-slot invariant holds cleanly across wraparound.
  * T2H pipes (`CE1, CE2, CE5`): `send_t2h` (`L570-625`) checks `next_hp == hw_tp` (`L590`), writes `tx_bufs[sw_hp]` and `src_ring[sw_hp]`, and advances `SRC_HP` mod 16.
* **Bugs & Exhaustion Risks**:
  1. **Silent T2H Frame Drops on 15-Slot Ring (F-01)**: `CE_RING_LEN = 16` provides only **15** in-flight slots (vs. Linux host `CE1=512`, `CE2=32`, `CE4=256` in `ce_hw.rs:525-605`). Every single caller in `htc_wmi_htt.rs` does `let _ = ce_dma.send_t2h(...);` (18 sites). Under OTA RX bursts (`WMI_MGMT_RX_EVENTID` on `CE2`), `CE2` fills transiently and silently drops critical WMI completions (`WMI_MGMT_TX_COMPLETION_EVENTID`, `WMI_PEER_DELETE_RESP_EVENTID`, `WMI_VDEV_STOPPED_EVENTID`, `WMI_UPDATE_STATS_EVENTID`).
  2. **Zero-Length `stat_ring` Livelock (F-09, `ce_dma.rs:668-671`)**: Returning `None` when `rx_len == 0` guards against AXI posted-write ordering, **but** has no bounded retry cap. If hardware ever completes a 0-byte or error descriptor, `sw_tp` never advances, permanently wedging that H2T pipe and freezing APPS `CE_SRC_TP`.
  3. **One-Shot `arm_all()` Breaks Soft Restart (F-06, `ce_dma.rs:325-328`)**: `if self.armed { return; }` prevents re-arming CE hardware registers and resetting `h2t_dst_hp`/`h2t_stat_tp`/`t2h_src_hp` if APPS cycles `WLAN_MODE(OFF)` -> `WLAN_MODE(NORMAL)` without rebooting Q6.

### 2.2 GLINK-SMEM (`glink.rs`), QRTR (`qrtr.rs`), QMI (`qmi_live.rs`)

* **GLINK FIFO Wraparound (`glink.rs:340-483`)**: Circular wraparound on `FIFO_0` (SMEM 479) and `FIFO_1` (SMEM 480) properly aligns to 8 bytes, reserves 16 bytes (`GLINK_TX_FIFO_RESERVE`), and issues `smem::mem_barrier()`.
* **GLINK Table & Flow-Control Leaks (F-08)**:
  1. `local_intents: [LocalIntent; 16]` (`glink.rs:207-208`): `advertise_initial_intents` (`L523-526`) inserts 6 intents; `send_single_local_intent` (`L550-553`) appends up to 16 and **never removes consumed intents or resets `local_intent_count`**.
  2. **`CMD_CLOSE` Incomplete Reset (`glink.rs:856-870`)**: Clears `remote_intents` and calls `qrtr.reset()`, **but forgets to reset**: `local_intent_count = 0`, `tx_q_head = tx_q_tail = tx_q_count = 0`, `rx_pkt_active = false`, `rx_pkt_len = 0`, `rx_pkt_overflow = false`, and **`intent_req_pending = false`** (if `CMD_CLOSE` happens while an intent request is pending, the reopened `"IPCRTR"` channel can never request intents again!).
  3. **Dropped `CMD_RX_DONE_W_REUSE` (`glink.rs:1005-1012`)**: `let _ = self.send_cmd8(CMD_RX_DONE_W_REUSE, ...)` ignores `false` if `FIFO_1` is momentarily full. Dropping it **permanently leaks one of Q6's 6 RX intents on APPS `qcom_glink_native`**; after 6 drops, APPS->Q6 QRTR traffic stalls permanently.
  4. **Dropped TX Queue Enqueue (`glink.rs:1020`)**: `let _ = self.enqueue_tx(...)` drops QRTR replies silently if `TX_QUEUE_CAPACITY (16)` is full.
* **QRTR (`qrtr.rs`) & QMI (`qmi_live.rs`)**: Stack-only, zero heap allocations. `qrtr.rs:303-311` properly replies `QRTR_TYPE_RESUME_TX` on `confirm_rx != 0`. `qmi_live.rs:325-330` wraps `next_ind_txn_id` skipping `0`. Note `qmi_live.rs:593` calls one-shot `radio_hw::init_mission_mode`.

### 2.3 HTC Credit Accounting (`firmware/q6-fw/src/htc_wmi_htt.rs`)

* **Finding F-05 (`htc_wmi_htt.rs:200-210, 690-697, 715-743`)**:
  * `send_htc_ready` (`L693`) advertises `credit_count = 32, credit_size = 2048`.
  * `handle_htc_ctrl` (`L737`) replies `CONNECT_SERVICE_RESP` with `flags = 0` (does not set `ATH11K_HTC_CONN_FLAGS_DISABLE_CREDIT_FLOW_CTRL`).
  * `write_htc_hdr` (`L200-204`) hardcodes `flags = 0, control_bytes = 0` and **never appends `HTC_RECORD_CREDITS` trailers** (`record_id=1, len=2, eid, delta`), nor checks `HTC_FLAG_NEED_CREDIT_UPDATE (0x01)` on incoming H2T frames.
  * **Why it hasn't tripped on IPQ8074 yet**: Linux `ath11k` sets `.credit_flow = false` in `ipq8074` `hw_params` (`drivers/net/wireless/ath/ath11k/hw.c`), so `ep->tx_credit_flow_enabled` stays `false` for IPQ8074 AHB. However, if any endpoint or driver build enables credit flow, WMI TX permanently deadlocks after 32 commands!

### 2.4 WMI VDEV / Peer / Key Tables (`htc_wmi_htt.rs`, `radio_hw.rs`)

* **Finding F-02 (`htc_wmi_htt.rs:316, 383-425, 908, 1311-1403`) — Repeated STA Connect/Disconnect Exhaustion & Collision**:
  1. **Capacity mismatch (`64` vs `512`)**: `send_wmi_ready` (`L908`) reports `num_total_peers = 512`, but `self.peers` (`L316`) only stores **64** `PeerRecord`s. Once >64 peers are active, `record_peer()` (`L400`) silently drops the record while `WMI_PEER_CREATE_CMDID` still sends `HTT_PEER_MAP2` (`L1351`). On `WMI_PEER_DELETE_CMDID` (`L1383`), `remove_peer()` returns `None` and **skips sending `HTT_PEER_UNMAP2`** -> host timeout + permanent kernel `ath11k_peer` leak!
  2. **512-cycle `next_peer_id` wraparound collision (`L1325-1327`)**:
     ```rust
     let peer_id = self.next_peer_id;
     let next_id = peer_id.wrapping_add(1);
     self.next_peer_id = if next_id == 0 || next_id > 512 { 1 } else { next_id };
     ```
     The AP's own self-peer (`vdev 0` BSSID) gets `peer_id = 1` at boot and stays active for the AP's entire lifetime. After **512 STA join/leave cycles**, the 513th STA is assigned **`peer_id = 1`** (colliding with the live self-peer in Linux `ab->peers` / `ab->peer_map` and `nss-wifi-drv`!).
* **Finding F-06 (`htc_wmi_htt.rs:457-468`) — Incomplete `HtcWmiHttEngine::reset()`**:
  * Clears boolean handshake flags, but leaves `vdevs[0..16]`, `peers[0..64]`, `srings[0..16]`, `sring_count`, and `next_peer_id` intact! On warm restart, `sring_count` stays at 12 and overflows `srings.len() = 16` after the 4th SRING setup.
* **Finding F-12 (`htc_wmi_htt.rs:1228-1241`, `radio_hw.rs:1494-1531`) — VDEV Delete & Key Table Hygiene**:
  * `WMI_VDEV_DELETE_CMDID` marks `self.vdevs[idx].active = false` but does **not** call `radio_hw::on_vdev_stop()` and does **not** purge orphaned `PeerRecord`s belonging to that `vdev_id`.
  * `WMI_VDEV_INSTALL_KEY_CMDID` (`htc_wmi_htt.rs:1284`) uses `lookup_peer_id(...).unwrap_or(0)` — unknown peers overwrite slot `0` of `PEER_TABLE_DDR_BASE`. Worse, `radio_hw::on_install_key` (`radio_hw.rs:1508`) constructs a fresh `HwPeerEntry::new_open(...)` on every call, wiping the existing PTK whenever a periodic WPA2/WPA3 GTK rekey arrives (and keys are never zeroed on `WMI_PEER_DELETE_CMDID`).

### 2.5 RXDMA0 & HWSCH Ring Wraparound (`radio_hw.rs`, `umac_lmac_hw.rs`)

* **Finding F-03 (`radio_hw.rs:925-944, 1709-1782, 2234-2251, 2788-2864`) — `RXDMA0 LOCAL_PKT` Pool Leak**:
  1. **Premature `FW_DEST TP` advance before validating descriptor (`radio_hw.rs:1719-1734`)**:
     * `poll_ota_tx_rx` reads `desc` (`L1720`) and **immediately advances `FW_DEST_TP`** (`L1723`) BEFORE verifying `buf_paddr64` is inside `[pool_start, pool_end)` (`L1732-1734`).
     * On an AXI posted-write race (HW advances MMIO `FW_DEST_HP` before DDR descriptor write lands, identical to the race handled in `ce_dma.rs:658`), `desc.buf_paddr()` reads `0`, `L1732` fails, and `repost_local_pkt_buf` (`L1776`) is **skipped** — permanently leaking 1 of the 23 `LOCAL_PKT` buffers! After 23 races, `RXDMA0` permanently starves.
  2. **Stale `FW_DEST` descriptor never cleared (`radio_hw.rs:1720`)**: After 24 packets wrap the `FW_DEST` ring, an AXI posted-write race reads the **previous lap's valid `buf_paddr`**, **double-reposting the same 2 KiB buffer** into `LOCAL_PKT` while permanently losing the new buffer!
  3. **`repost_local_pkt_buf` ignores hardware `LOCAL_PKT TP` (`radio_hw.rs:925-944`)**: No full-ring guard `(next_hp_entries * 2) == hw_tp` to prevent overwriting an unconsumed `LOCAL_PKT` slot.
  4. **Per-RX-frame SMEM walk (`radio_hw.rs:1760`)**: Calls `publish_smem_telemetry()` -> `smem::write_crash_reason_smem()` on **every single received 802.11 management frame**, scanning `$TOC` + SMEM partitions + `mem_barrier()` hundreds of times/sec in busy RF environments.
* **Finding F-07 (`radio_hw.rs:1012-1032, 1089, 1541-1569`, `umac_lmac_hw.rs:1653-1704`) — `HWSCH` Ring Overrun & Status Parser Desync**:
  1. `submit_hwsch_cmd` (`radio_hw.rs:1012-1032`, `L2141-2161`) never checks `hwsch.read_cmd_ring_tp(io, ring_idx)` before advancing `cur_hp % 16` — bursts overwrite unconsumed commands and wrap `HP == TP`.
  2. Only **1** `mgmt_tlv_paddr` (`2 KiB`) and **1** `MGMT_TX_FRAME_DDR_BASE` (`2 KiB`) exist per MAC (`radio_hw.rs:572, 576`), so back-to-back management frames overwrite the in-flight DMA buffer before `HWSCH` finishes transmitting.
  3. `drain_hwsch_status_ring` (`umac_lmac_hw.rs:1676-1680`) clamps `payload_dw = len_bytes.div_ceil(4).min(64)`. Any hardware status TLV larger than 256 bytes (`64` dwords) desynchronizes `cur` into payload bytes; once a bogus `len_bytes` yields `total_dw > avail`, `drain_hwsch_status_ring` breaks with `new_tp == cur_tp`, **permanently stalling `HWSCH_STATUS_RING`** and blocking future TX!
  4. `radio_hw.rs:1659-1664` & `L2747-2752` read DMA status ring DDR via `slice::from_raw_parts` (non-volatile reads) instead of `ptr::read_volatile`.

### 2.6 M3 Firmware IPC Rings (`firmware/m3-fw/src/`)

* **`M3_MAILBOX` (`m3-fw/src/ipc.rs:395-455`)**: `RING_CAPACITY = 8` (power-of-two). Uses free-running `u32` `head`/`tail` with `wrapping_sub` and `& (RING_CAPACITY - 1)`. Wraparound across `u32::MAX` is exact, and `cmd_ring` is not popped when `rsp_ring` is full (`L411-413`). **Zero leaks**.
* **PCSS Ring 0 / Ring 1 (`m3-fw/src/pcss_ipc.rs:723-841`)**:
  * Bounded modulo wraparound (`0..entries`).
  * **Minor risk (F-13)**: `process_ring0_commands` pops Ring 0 (`L784`) BEFORE checking if Ring 1 has space; if Ring 1 is full (`L823-826`), `push_ring1_response` silently drops the reply. Also `m3_loader.rs:219-227` doesn't check Ring 0 full before writing.
  * **Long-run IRQ stability (`pcss_baseband.rs:469-591`)**: `handle_rxtd_dfs_irq`, `handle_demfront_irq`, `handle_robe_irq`, `handle_txfd_irq`, and `handle_phyrf_irq` read IRQ status registers without writing clear/ack registers (unlike `handle_txtd_irq` `L502` and `handle_dualtimer_irq` `L583-585`), risking a level-triggered IRQ storm once PHY baseband IRQs become active.

---

## 3. Host Linux `ath11k` / `nss-wifi-drv` Kernel Memory Leak Risks

Over multi-hour operation on OpenWrt (Linux 7.3.9 `ath11k.ko` + `qca-nss-drv` / `nss-wifi-drv`), firmware protocol bugs translate directly into **unreclaimable Linux kernel `sk_buff` and `kmalloc` slab leaks**:

| Firmware Behavior / Missing Event | Linux `ath11k` / `nss-wifi-drv` Code Path | Leaked Kernel Resource | Trigger in Current Firmware |
| :--- | :--- | :--- | :--- |
| Dropped `WMI_MGMT_TX_COMPLETION_EVENTID (0x7006)` | `ath11k_mac_mgmt_tx_wmi()` pins DMA-mapped `sk_buff` in `ar->txmgmt_idr` until `ath11k_mgmt_tx_compl_event()` unmaps & `dev_kfree_skb_any()`s it | **`skbuff_head_cache`**, DMA mapping, `ar->txmgmt_idr` slot (hard cap 512 -> permanent `-ENOSPC` mgmt TX failure) | **Active risk (F-01)**: `htc_wmi_htt.rs:1211` discards `send_t2h` failure when 15-slot `CE2` is full |
| Missing/dropped `HTT_T2H_MSG_TYPE_PEER_UNMAP2 (0x1f)` or `WMI_PEER_DELETE_RESP_EVENTID (0x6007)` | `ath11k_peer_delete()` waits on `peer_delete_done` & `peer_mapping_wq`; `kfree(peer)` & `ath11k_nss_peer_delete()` run on `PEER_UNMAP2` | **`kmalloc-256`/`kmalloc-512` (`struct ath11k_peer`, `ath11k_ast_entry`)**, NSS `wifili` peer table slot | **Guaranteed leak (F-02)** for peer #65+ (`peers[64]` overflow at `L316/L1383`) & after 512 STA cycles (`peer_id=1` collision at `L1327`); also F-01 on `CE1`/`CE2` full |
| Dropped `WMI_VDEV_STOPPED_EVENTID (0x5002)` / `WMI_VDEV_DELETE_RESP_EVENTID (0x5006)` | `ath11k_mac_vdev_stop()` / `ath11k_mac_vdev_delete()` block on completion (`-ETIMEDOUT`), leaving `arvif` / `nss_wifili` vdev dangling | `nss_wifili` vdev state, `mac80211` teardown stall | **Active risk (F-01)** if `CE2` is full (`L1226`, `L1240`) |
| Mismatched `WMI_UPDATE_STATS_EVENTID (0x1d004)` for `WMI_REQUEST_BCN_STAT (0x10)` | `ath11k_wmi_pull_fw_stats()` allocates `struct ath11k_fw_stats_pdev` (`kzalloc`) into `ar->debug.fw_stats.pdevs` even when host asked for `bcn_stats` (`0x10`) or `peer_stats` (`0x01`) | **`kmalloc-256` (`ath11k_fw_stats_pdev`)** accumulation if `beacon_stats`/`peer_stats` queried repeatedly | **Active bug (F-12)** at `htc_wmi_htt.rs:1472-1502` |
| Unhandled `WMI_STOP_SCAN_CMDID (0x3002)` & hardcoded `pdev_id=1` in `WMI_SCAN_EVENTID` | `ath11k_scan_abort()` waits for `WMI_SCAN_EVENT_COMPLETED`; if `START_SCAN` completion was dropped on full `CE2`, scan stays `ABORTING` until timeout | Scan state wedge (prevents future scans / channel ops) | **Active bug (F-12)** at `htc_wmi_htt.rs:1404-1440, 1525` |
| Unreplenished HTC credits (`HTC_RECORD_CREDITS`) | `ath11k_htc_send()` decrements `ep->tx_credits` when `ep->tx_credit_flow_enabled == true` | Stalled WMI TX queue (`-EAGAIN` / `sk_buff` buildup) on credit-flow targets | **Latent risk (F-05)** at `htc_wmi_htt.rs:200-210` (masked on IPQ8074 `.credit_flow=false`) |
| Uncompleted H2T `CE` descriptors (`CE0/3/4/7/9`) | `ath11k_ce_send_done_cb()` frees host WMI/HTT TX `sk_buff` ONLY after HW advances `CE_SRC_TP` (requires Q6 to replenish `CE_DST_HP`) | **`skbuff_head_cache`** pinned in `ce_pipe->src_ring` | **Latent risk (F-09, F-06)** if `rx_len == 0` livelocks `poll_h2t` or `arm_all()` skips re-arm on soft restart |
| Uncompleted Data TX `sk_buff`s on `SW2TCL1..3` -> `WBM2SW0..2` | `ath11k_dp_tx()` pins every data TX `sk_buff` in `tx_ring->txbuf_idr` until `WBM2SW` completion arrives | **`skbuff_head_cache`** & `txbuf_idr` (up to 4096 per TCL ring) | **Expected until full UMAC TX data path is active**: once real STA data traffic flows, `TCL->TQM->LMAC->WBM2SW` must complete every frame |

---

## 4. Prioritized Fix Plan & Verification Strategy

### Priority 0 (Fix Before Any Multi-Hour Soak Test)

#### Fix P0-1: Zero-Drop T2H Outbound Queue + Larger CE2 Ring (`firmware/q6-fw/src/ce_dma.rs`, `htc_wmi_htt.rs`)
* **Target**: `ce_dma.rs:55` and `htc_wmi_htt.rs:304-324, 600-1599`.
* **Action**:
  1. Increase `CE_RING_LEN` from `16` to `32` (wait: check pool fit! Current `CeDmaPools` with `16` is `0x40c80` = 265 KiB inside `0x4b90_0000..0x4b94_7fff` = 288 KiB before `AST_DDR_BASE = 0x4b94_8000`! So instead of doubling all 8 pipes, either keep `CE_RING_LEN = 16` and add a **fixed static 16-slot retry ring** `T2hPendingQueue` for critical control-plane T2H frames on `CE1`/`CE2` (`WMI_MGMT_TX_COMPLETION`, `HTT_PEER_MAP2`/`UNMAP2`, `WMI_PEER_DELETE_RESP`, `WMI_VDEV_*_RESP`, `WMI_UPDATE_STATS`), drained at the start of every `HtcWmiHttEngine::tick()`, **and** throttle `send_wmi_mgmt_rx` (`L664`) to leave at least `4` free slots on `CE2`!).
  2. Add a `ce_dma.t2h_free_slots(ce_id: u8) -> usize` helper in `ce_dma.rs` so `poll_ota_tx_rx` never starves WMI control completions:
     ```rust
     // ce_dma.rs: check available T2H slots before sending non-critical OTA RX mgmt frames
     pub fn t2h_free_slots(&self, ce_id: u8) -> usize {
         let slot = match t2h_slot_for(ce_id) {
             Some(s) => s,
             None => { return 0; }
         };
         let ring_mask = CE_RING_LEN - 1;
         let sw_hp = self.t2h_src_hp[slot];
         smem::mem_barrier();
         let hw_tp = (((read32(ce_src_base(ce_id) + 0x404) & 0xffff) >> 2) as usize) & ring_mask;
         let used = sw_hp.wrapping_sub(hw_tp) & ring_mask;
         (CE_RING_LEN - 1).saturating_sub(used)
     }
     ```
  3. In `htc_wmi_htt.rs:661`, only pop/forward OTA `WMI_MGMT_RX_EVENTID` when `ce_dma.t2h_free_slots(CE_WMI_T2H) >= 4`. Route all control replies through `send_t2h_reliable(ce_dma, ce_id, frame)` which retries via the static pending queue (counting `t2h_drops` only if the retry queue itself overflows).

#### Fix P0-2: Collision-Free `peer_id` Allocator & `peers` Table Sizing (`firmware/q6-fw/src/htc_wmi_htt.rs:316, 383-425, 908, 1311-1403`)
* **Target**: `htc_wmi_htt.rs:316, 908, 1325-1330`.
* **Action**:
  1. Match `num_total_peers` advertised in `WMI_READY_EVENTID` (`L908`) to `MAX_PEERS` (either expand `peers: [PeerRecord; 128]` and advertise `num_total_peers = 128`, or keep `MAX_PEERS = 64` and advertise `64` — `128 × 12 B = 1536 B` fits easily in `HtcWmiHttEngine`!).
  2. Replace blind `next_peer_id` wraparound (`L1325-1327`) with a **bitmap or active-scan allocator** (`alloc_free_peer_id(&mut self) -> Option<u16>`) that skips any `peer_id` currently held by an active `PeerRecord` (guaranteeing AP self-peer `peer_id = 1` is NEVER overwritten even after 100,000 STA join/leave cycles!):
     ```rust
     fn is_peer_id_in_use(&self, candidate: u16) -> bool {
         let mut i = 0usize;
         while i < self.peers.len() {
             if self.peers[i].active && self.peers[i].sw_peer_id == candidate {
                 return true;
             }
             i += 1;
         }
         false
     }

     fn alloc_peer_id(&mut self) -> Option<u16> {
         let max_id = self.peers.len() as u16;
         let mut tries = 0u16;
         while tries < max_id {
             let cand = self.next_peer_id;
             let next = cand.wrapping_add(1);
             self.next_peer_id = if next == 0 || next > max_id { 1 } else { next };
             if !self.is_peer_id_in_use(cand) {
                 return Some(cand);
             }
             tries += 1;
         }
         None
     }
     ```
  3. On `WMI_PEER_CREATE_CMDID`: if the same `(vdev_id, mac)` already exists, reuse its existing `sw_peer_id` instead of allocating a duplicate.

#### Fix P0-3: Leak-Free `RXDMA0 FW_DEST` & `LOCAL_PKT` Ring Handling (`firmware/q6-fw/src/radio_hw.rs:925-944, 1714-1782`)
* **Target**: `radio_hw.rs:1714-1782` (and `L2798-2864`).
* **Action**:
  1. **Validate `buf_paddr64` BEFORE advancing `FW_DEST_TP`**: if `buf_paddr64 == 0`, return `None` WITHOUT advancing `tp_dw` (with a bounded retry counter, e.g., `1024` consecutive zero reads -> advance `tp_dw` and increment an error counter so it cannot livelock).
  2. **Zero the consumed `FW_DEST` descriptor** (`ptr::write_volatile(desc_paddr as *mut RxFwDestDesc, zeroed)`) + `smem::mem_barrier()` BEFORE advancing `FW_DEST_TP`, eliminating stale-descriptor double-repost aliasing on 24-packet wraparound!
  3. **Check `LOCAL_PKT` hardware `TP`** in `repost_local_pkt_buf` (`L925-944`) before advancing `rx_local_hp_entries`, and track an active-posted count (`<= RXDMA_RING_ENTRIES - 1`).
  4. **Rate-limit `publish_smem_telemetry()` (`L1760`)**: update SMEM `421` at most once per 64 RX packets (or via `wmi_pdev_stats`), not on every single management frame!

---

### Priority 1 (Fix for Production Stability & Warm-Restart Safety)

#### Fix P1-1: Eliminate Steady-State `fw.snapshot()` Heap Churn (`firmware/q6-fw/src/main.rs:320,330`)
* **Action**: Do NOT call `fw.snapshot()` (which clones `String` at `runtime.rs:364`) on every `(tick & 0xFF) == 0` in `main.rs:330`. Add a zero-allocation `mailbox::update_heap_telemetry(heap_used, heap_total)` helper for the periodic tick, or add a `Copy` `FirmwareTelemetry` struct (no `String`) in `ath11k-ipq-fw` for `mailbox::update_runtime_telemetry`.

#### Fix P1-2: Complete Reset & Re-Arm Paths (`htc_wmi_htt.rs:457-468`, `ce_dma.rs:325-328`, `glink.rs:856-870`)
* **Action**:
  1. In `HtcWmiHttEngine::reset()`: also zero `self.vdevs`, `self.peers`, `self.srings`, `self.sring_count = 0`, `self.next_peer_id = 1`, and the pending T2H retry queue.
  2. In `CeDmaEngine`: add `pub fn disarm(&mut self) { self.armed = false; }` called on `WLAN_MODE(OFF)` so a subsequent `WLAN_MODE(NORMAL)` properly re-runs `arm_all()` and re-zeros HW ring pointers.
  3. In `GlinkTransport` `CMD_CLOSE` (`glink.rs:856-870`): reset `local_intent_count = 0`, `tx_q_head = 0`, `tx_q_tail = 0`, `tx_q_count = 0`, `rx_pkt_active = false`, `rx_pkt_len = 0`, `rx_pkt_overflow = false`, and `intent_req_pending = false`. Queue failed `CMD_RX_DONE_W_REUSE` retries in a small static bitmask/ring so APPS intents are never leaked when `FIFO_1` is momentarily full.

#### Fix P1-3: HTC Credit Replenishment (`htc_wmi_htt.rs:200-210, 737`)
* **Action**: Track per-endpoint received H2T credits (`ep_credits_to_return: [u8; 8]`). Whenever `ep_credits_to_return[eid] > 0`, append a 4-byte `HTC_RECORD_CREDITS` trailer (`[HTC_RECORD_CREDITS(1), 2, eid, credits]`) to the outgoing T2H frame, set `flags |= 0x02` (`HTC_FLAG_TRAILER_PRESENT`), set `control_bytes[0] = 4`, and add `4` to `payload_len`. If an H2T frame sets `HTC_FLAG_NEED_CREDIT_UPDATE (0x01)` and no reply event is emitted, emit a 12-byte credit-only trailer frame on `CE1`/`CE2`.

#### Fix P1-4: `HWSCH` Ring Backpressure, Multi-Slot TX Buffers & Status TLV Parser (`radio_hw.rs:1012-1032`, `umac_lmac_hw.rs:1653-1704`)
* **Action**:
  1. In `submit_hwsch_cmd`: read `hw_tp = hwsch.read_cmd_ring_tp(io, ring_idx)?;` and refuse submission if `next_hp == hw_tp` (ring full).
  2. Partition `TX_TLV_CHAIN` and `MGMT_TX_FRAME` per ring slot (or at least 4 rotating slots indexed by `cur_hp & 3`) instead of overwriting a single shared buffer.
  3. In `drain_hwsch_status_ring` (`umac_lmac_hw.rs:1676`): remove `.min(64)` truncation! Use the real `payload_dw = usize::from(len_bytes).div_ceil(4)` and validate `total_dw <= ring_len / 2`; if `total_dw > ring_len / 2` (corrupted header), resync by advancing `cur = target` and incrementing a `parse_err_count` instead of stalling `tp_dw` forever. Read DDR via `ptr::read_volatile`.

---

### Priority 2 (Observability, Zero-Alloc BDF Cache & Edge-Case Hardening)

#### Fix P2-1: `Q6HeapAllocator` Safety Guard + Live Free-Heap Counter in `wmi_pdev_stats`
1. **In `firmware/q6-fw/src/allocator.rs`**:
   * Validate `block_start >= arena_start && block_start + block_size <= arena_end` in `dealloc_inner`, and reject `curr as usize == block_start` (double-free guard!) before inserting into the free list.
   * Track `peak_used_bytes: usize`, `alloc_count: u32`, `dealloc_count: u32`, `oom_count: u32` inside `HeapInner`, and expose:
     ```rust
     #[derive(Clone, Copy)]
     pub struct Q6HeapStats {
         pub total_bytes: u32,
         pub used_bytes: u32,
         pub free_bytes: u32,
         pub peak_used_bytes: u32,
         pub alloc_count: u32,
         pub dealloc_count: u32,
         pub oom_count: u32,
         pub free_block_count: u32,
     }

     pub fn detailed_stats(&self) -> Q6HeapStats { /* ... */ }
     ```
   * Export `pub fn heap_detailed_stats() -> Q6HeapStats` from `main.rs` (wrapping `Q6_ALLOC.detailed_stats()`).
2. **Expose Q6 Free-Heap & Peak-Heap Counters in `wmi_pdev_stats` (`radio_hw.rs:1816-1891` & `htc_wmi_htt.rs:1485-1501`)**:
   * Currently `fill_pdev_stats_xray` populates `0x00..=0x7c`, `0xa8..=0xac`, `0xc8..=0xcc`, `0xd4`, `0xdc`, leaving `wmi_pdev_stats_rx` offsets **`0x80..=0xa4`**, **`0xb0..=0xc4`**, **`0xd0`**, **`0xd8`**, **`0xe0`** completely unused (`0`)!
   * Map Q6 heap telemetry directly into unused `wmi_pdev_stats_rx` fields (zero `/dev/mem` needed — readable live via `cat /sys/kernel/debug/ieee80211/phy0/ath11k/fw_stats/pdev_stats`!):
     * `+0x80` (`mid_ppdu_route_change` / `rx_stats` word 0 — check exact Linux `struct wmi_pdev_stats_rx` offsets: `0x80` = `wmi_pdev_stats_tx` end / `rx` start):
       * **`+0xb0`** (`htt_fetch_buf_drop`): `Q6HeapStats::free_bytes` (bytes free in 1 MiB Q6 DDR heap — must remain constant over hours!)
       * **`+0xb4`** (`rx_ovfl_errs`): `Q6HeapStats::used_bytes`
       * **`+0xb8`** (`rx_fcs_errs`): `Q6HeapStats::peak_used_bytes`
       * **`+0xbc`** (`rx_mic_errs`): `(free_block_count << 16) | (oom_count & 0xffff)`
       * **`+0xc0`** (`rx_decrypt_errs`): `alloc_count.wrapping_sub(dealloc_count)` (live outstanding heap allocations — **MUST stay flat across hours!**)
       * **`+0xc4`** (`rx_delba_sent`): `t2h_drop_count` (from `HtcWmiHttEngine`, **MUST stay `0`!**)

#### Fix P2-2: Cache Parsed BDF Summary at Boot (`radio_hw.rs:911-923, 1364`)
* Parse `BdfTpcAgcParams` for `PhyA0_5gHi` and `PhyB_2g` **once** inside `init_mission_mode()` and cache those two `Copy` structs in `GlobalRadioState` (zero heap allocations on `WMI_VDEV_START` / channel switches!).

#### Fix P2-3: Remaining WMI & CE Hardening
* **`ce_dma.rs:669-671`**: Add `zero_len_retries: [u16; 5]`; after `256` consecutive `rx_len == 0` reads for the same `sw_tp`, force-advance `sw_tp`/`dst_hp` and increment an error counter.
* **`htc_wmi_htt.rs:1228-1241`**: On `WMI_VDEV_DELETE_CMDID`, invoke `radio_hw::on_vdev_stop` and deactivate any `PeerRecord` matching `vdev_id`.
* **`htc_wmi_htt.rs:1472-1502`**: Handle `WMI_REQUEST_BCN_STAT (0x10)` (`num_bcn_stats = 0` or `1`, `stats_id = 0x10`) separately from `WMI_REQUEST_PDEV_STAT (0x04)`.
* **`htc_wmi_htt.rs:1404-1440`**: Handle `WMI_STOP_SCAN_CMDID (0x3002)` by emitting `WMI_SCAN_EVENT_COMPLETED`, and derive `pdev_id` from `vdev_pdev_and_mac` instead of hardcoding `1`.
* **`radio_hw.rs:1508`**: Read-modify-write existing `HwPeerEntry` in `PEER_TABLE_DDR_BASE` instead of overwriting with `HwPeerEntry::new_open()`, and zero the slot on `WMI_PEER_DELETE_CMDID`.

---

### Recommended `ath11k-sim` 100,000-Iteration Leak & Wraparound Soak Test

Add a dedicated `crates/ath11k-sim/tests/memleak_soak.rs` (or test module in `crates/ath11k-sim/src/ota_sim.rs`) executed via `cargo test -p ath11k-sim --release -- --nocapture`:

```rust
#[test]
fn soak_100k_iterations_zero_leaks_and_ring_wraparound() {
    const ITERS: usize = 100_000;

    // 1. Q6HeapAllocator 100,000-iteration alloc/dealloc + fragmentation + double-free check:
    //    - Record `base_used` and `base_free_blocks` after boot allocations.
    //    - Loop 100,000 times alternating mixed sizes (32 B, 128 B, 512 B, 2048 B) and Vec growth.
    //    - Assert at T=50k and T=100k:
    //        stats.used_bytes == base_used
    //        stats.alloc_count == stats.dealloc_count
    //        stats.free_block_count == base_free_blocks (complete coalescing!)
    //        stats.oom_count == 0
    //    - Verify double-free of an already-freed pointer does not corrupt free-list or hang.

    // 2. WMI Peer & VDEV 100,000-cycle connect/disconnect soak:
    //    - Create AP self-peer (vdev=0, peer_id=1) and keep it active for the entire test.
    //    - Run 100,000 iterations of:
    //        WMI_PEER_CREATE(sta_mac_i) -> assert HTT_PEER_MAP2 emitted & peer_id != 1
    //        WMI_VDEV_INSTALL_KEY(PTK) + WMI_VDEV_INSTALL_KEY(GTK) -> assert PTK preserved
    //        WMI_MGMT_TX_SEND(desc_id = i) -> assert WMI_MGMT_TX_COMPLETION(desc_id = i) emitted
    //        WMI_PEER_DELETE(sta_mac_i) -> assert BOTH HTT_PEER_UNMAP2(same peer_id) AND WMI_PEER_DELETE_RESP
    //    - Assert at end: active_peers == 1 (only self-peer 1), t2h_drops == 0.

    // 3. RXDMA0 LOCAL_PKT <-> FW_DEST 100,000-frame wraparound + posted-write race test:
    //    - Arm 24-entry RXDMA0 rings (23 pre-posted buffers) on WcssSimBus.
    //    - Inject 100,000 Probe Request frames; every 97th frame simulate an AXI posted-write
    //      race (advance FW_DEST_HP before writing desc.buf_paddr, then write desc on next poll).
    //    - Assert: all 23 unique buf_paddrs remain in circulation (ZERO lost, ZERO duplicates!),
    //      parsed_ok == 100_000, local_pkt_in_flight == 23.

    // 4. HWSCH CMD (16-entry) & Status TLV (1024-dword) 100,000-command wraparound test:
    //    - Submit 100,000 Beacon/Mgmt commands, including status rings containing >256 B TLVs
    //      crossing the ring end boundary.
    //    - Assert: drain_hwsch_status_ring advances tp == hp cleanly on every wraparound,
    //      cmd_ok_count == 100_000, zero ring stalls or descriptor overwrites.

    // 5. GLINK-SMEM 100,000-packet + 1,000 CMD_CLOSE/reopen cycles:
    //    - Assert: local_intent_count <= 16, intent_req_pending == false after close,
    //      tx_q_count == 0, and every CMD_TX_DATA returns CMD_RX_DONE_W_REUSE.
}
```
