//! IPQ8074 address search and receive peer descriptors.
//!
//! RXPCU, RXOLE and TCL resolve the same address search entry. Word 5
//! points to a peer table entry. Stock Q6 at 0x4b1dc9a8 and 0x4b1df714
//! selects the temporal key at offset 0x94 + 32 * key_id.

use crate::lmac::{WmacId, WmacSubBlock};
use crate::umac_lmac_hw::{tcl_reg, HwCipherType, HwPeerEntry, OleTranslationMode, RegIo};

pub const KEY_COUNT: usize = 4;
pub const TID_COUNT: usize = 17;
pub const AST_ENTRIES: u16 = 256;
pub const MAX_PEERS: usize = 128;
pub const AST_HASH: u16 = 0;

/// A bounded linear search from bucket zero covers every mapped peer.
/// Keep the address search caches disabled while Q6 publishes entries
/// directly in shared memory. Linux can still supply the exact index to TCL.
pub fn configure_address_search(io: &mut impl RegIo, mac: WmacId, ast_base: u32) {
    // Every lookup starts at zero with the cache disabled. Budget for
    // all 128 DDR probes, including peers mapped near the end after churn.
    const SEARCH_TIMEOUT: u32 = 0x3000;
    const SEARCH_CTRL: u32 = (SEARCH_TIMEOUT << 16) | (1 << 9) | MAX_PEERS as u32;
    let rxpcu = WmacSubBlock::Rxpcu.phys_base(mac);
    let rxole = WmacSubBlock::Rxole.phys_base(mac);
    // Stock Q6 0x4b362350..0x4b3624bc and 0x4b3650bc..0x4b365118.
    for (base, hash) in [
        (tcl_reg::BASE + 0x864, tcl_reg::BASE + 0x4b0),
        (rxpcu + 0x1a0, rxpcu + 0x1c0),
        (rxole + 0x1ac, rxole + 0x128),
    ] {
        io.write32(base, ast_base);
        io.write32(base + 4, 0);
        io.write32(base + 8, u32::from(AST_ENTRIES));
        io.write32(base + 12, SEARCH_CTRL);
        io.write32(hash, 0);
        io.write32(hash + 4, 0);
        io.write32(hash + 8, 0);
    }
    io.write32_barrier(rxpcu + 0x1bc, mac as u32);
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct AddressSearchEntry {
    pub words: [u32; 16],
}

impl AddressSearchEntry {
    pub const VALID: u32 = 1 << 21;

    pub fn new(mac: WmacId, peer: &HwPeerEntry, peer_address: u32, aid: u16, local: bool) -> Self {
        let mut words = [0; 16];
        let [a, b, c, d, e, f] = peer.peer_mac;
        words[0] = u32::from_le_bytes([a, b, c, d]);
        words[1] = u32::from(u16::from_le_bytes([e, f]))
            | ((mac as u32) << 19)
            | Self::VALID
            | (u32::from(peer.key_type) << 25);
        // The AP's own entry supplies group TX keys. Remote stations use
        // the AddrX lookup result for unicast TX and address 2 on RX.
        if !local {
            words[2] = (1 << 30) | 0x1f;
        }
        words[5] = peer_address;
        words[9] = u32::from(peer.sw_peer_id);
        words[10] = u32::from(aid & 0x1fff);
        Self { words }
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct RxPeerEntry {
    pub control: u32,
    pub metadata: u32,
    pub classify: u32,
    pub queues: [[u32; 2]; TID_COUNT],
    pub keys: [[u8; 32]; KEY_COUNT],
    // WHO classification and software-specific words.
    reserved: [u32; 43],
}

impl RxPeerEntry {
    pub fn new(peer_id: u16, vdev_id: u8) -> Self {
        Self {
            control: HwCipherType::Open as u32 | ((OleTranslationMode::Ethernet as u32) << 16),
            metadata: u32::from(peer_id) | (u32::from(vdev_id) << 16),
            // REO2SW1, FP unicast and multicast data, SW buffer to REO.
            classify: 1 | (3 << 8) | (2 << 11) | (3 << 13),
            queues: [[0; 2]; TID_COUNT],
            keys: [[0; 32]; KEY_COUNT],
            reserved: [0; 43],
        }
    }

    /// Replace a PTK as a unit. GTK rotations may keep multiple key IDs live.
    pub fn update_key(&mut self, peer: &HwPeerEntry, key_id: u8, pairwise: bool) -> bool {
        const KEY_MASK: u32 = 0xf << 9;
        const REQUIRE_ENCRYPTION: u32 = 1 << 13;
        let index = usize::from(key_id);
        if index >= KEY_COUNT {
            return false;
        }
        let clear = peer.flags & HwPeerEntry::FLAG_VALID == 0
            || peer.flags & HwPeerEntry::FLAG_PTK_RETIRED != 0
            || peer.key_type == HwCipherType::Open as u8;
        let mut valid = self.control & KEY_MASK;
        if pairwise || (!clear && (self.control & 0xf) != u32::from(peer.key_type)) {
            self.keys.fill([0; 32]);
            valid = 0;
        }
        if clear {
            self.keys[index] = [0; 32];
            valid &= !(1 << (9 + index));
            if valid == 0 {
                self.control = (self.control & !0x3fff) | HwCipherType::Open as u32;
            } else {
                let default = (self.control >> 4) & 3;
                let next = if default == u32::from(key_id) {
                    (valid >> 9).trailing_zeros()
                } else {
                    default
                };
                self.control = (self.control & !(KEY_MASK | 0x30)) | valid | (next << 4);
            }
            return true;
        }
        self.keys[index] = peer.key;
        valid |= 1 << (9 + index);
        self.control =
            (self.control & !0x3fff) | valid | (u32::from(key_id) << 4) | u32::from(peer.key_type);
        if pairwise && peer.flags & HwPeerEntry::FLAG_AUTHORIZED != 0 {
            self.control |= REQUIRE_ENCRYPTION;
        }
        true
    }

    pub fn set_queue(&mut self, tid: u8, paddr: u64, queue_number: u16) -> bool {
        let Some(queue) = self.queues.get_mut(usize::from(tid)) else {
            return false;
        };
        if paddr == 0 || paddr >> 40 != 0 {
            return false;
        }
        *queue = [
            paddr as u32,
            ((paddr >> 32) as u32) | (u32::from(queue_number) << 16),
        ];
        true
    }

    pub fn remove_queues(&mut self, tid_mask: u32) {
        for (tid, queue) in self.queues.iter_mut().enumerate() {
            if tid_mask & (1 << tid) != 0 {
                *queue = [0; 2];
            }
        }
    }
}

const _: () = assert!(core::mem::size_of::<AddressSearchEntry>() == 64);
const _: () = assert!(core::mem::size_of::<RxPeerEntry>() == 448);
const _: () = assert!(core::mem::offset_of!(RxPeerEntry, queues) == 0x0c);
const _: () = assert!(core::mem::offset_of!(RxPeerEntry, keys) == 0x94);
