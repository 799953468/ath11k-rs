//! Internal IPQ8074 receive rings. Both engines share descriptor memory.
//! The producer writes its HP directly to the consumer's R2, and the consumer
//! writes its TP back to the producer. Linux owns the external rings.

use crate::hwio::WCSS_PHYS_BASE;
use crate::lmac::WmacId;
use crate::srng_hw::{r0_field, reo, wbm, SrngRingMmio, SRNG_R0_RING_STRIDE, SRNG_R2_RING_STRIDE};
use crate::umac_lmac_hw::{RegIo, RxdmaController, RxdmaRingKind, UmacSringController};

// Leave a slot per physical WMAC. HK09 uses slots 0 and 2 even in DBS mode.
pub const RINGS_BASE: u32 = 0x4b95_5100;
const MAC_BASE: u32 = RINGS_BASE + 0x300;
const MAC_STRIDE: u32 = 0x680;
pub const RINGS_END: u32 = MAC_BASE + 3 * MAC_STRIDE;

fn connect(
    io: &mut impl RegIo,
    producer: SrngRingMmio,
    consumer: SrngRingMmio,
    memory: u32,
    entries: u32,
    entry_dwords: u32,
) {
    // Program both endpoints while disabled. R2 counts dwords, not bytes.
    for ring in [producer, consumer] {
        io.write32_barrier(ring.r0_misc_phys(), 0);
    }
    for ring in [producer, consumer] {
        io.write32(ring.r2_hp_phys(), 0);
        io.write32(ring.r2_tp_phys(), 0);
        io.write32(ring.r0_base_lsb_phys(), memory);
        io.write32(ring.r0_base_msb_phys(), (entries * entry_dwords) << 8);
        io.write32(ring.r0_id_phys(), entry_dwords);
    }
    let dst = producer.r0_base_lsb_phys();
    let src = consumer.r0_base_lsb_phys();
    // Q6 translates HWIO to bus window 0x10_0000_0000 at 0x4b183fd4
    // and 0x4b18fab4. Only MMIO doorbells use this aperture. The ring
    // storage above is ordinary system DDR.
    let remote_hp = consumer.r2_hp_phys() - WCSS_PHYS_BASE;
    let remote_tp = producer.r2_tp_phys() - WCSS_PHYS_BASE;
    io.write32(dst + r0_field::DST_HP_ADDR_LSB, remote_hp);
    io.write32(dst + r0_field::DST_HP_ADDR_MSB, 0x10);
    io.write32(src + r0_field::SRC_TP_ADDR_LSB, remote_tp);
    io.write32(src + r0_field::SRC_TP_ADDR_MSB, 0x10);
    io.write32(dst + r0_field::DST_DONE_CLEAR, 0);
    io.write32(src + r0_field::SRC_DONE_CLEAR, 0);
    io.barrier();
    // Ring pointers provide ownership. Link descriptors carry no loop count.
    io.write32_barrier(consumer.r0_misc_phys(), 0x43);
    io.write32_barrier(producer.r0_misc_phys(), 0x43);
}

/// Configure once during UMAC initialization, before enabling any RXDMA.
pub fn init_common(io: &mut impl RegIo) {
    // Stock Q6 pairs at 0x4b364e30..0x4b364ec0.
    connect(
        io,
        SrngRingMmio::new("WBM2REO_LINK", wbm::BASE, 0x05f8, 0x3078),
        SrngRingMmio::new("WBM2REO_LINK", reo::BASE, 0x013c, 0x3018),
        RINGS_BASE,
        32,
        2,
    );
    connect(
        io,
        SrngRingMmio::new("REO_RELEASE", reo::BASE, 0x04ac, 0x3068),
        SrngRingMmio::new("REO_RELEASE", wbm::BASE, 0x0180, 0x3010),
        RINGS_BASE + 0x100,
        16,
        8,
    );
    UmacSringController.sync_umac_ring_enables(io);
}

/// Configure a quiesced RXDMA0 once per MAC reset. The other MAC may be active.
pub fn init_mac(io: &mut impl RegIo, mac: WmacId) {
    let index = mac as u32;
    let memory = MAC_BASE + index * MAC_STRIDE;
    let r0 = index * SRNG_R0_RING_STRIDE;
    let r2 = index * SRNG_R2_RING_STRIDE;
    let rx = RxdmaController::new(mac);
    let local = |kind: RxdmaRingKind| {
        SrngRingMmio::new(
            "RXDMA0",
            rx.rxdma0_base(),
            kind.r0_base_lsb_offset(),
            kind.r2_hp_offset(),
        )
    };
    // Stock Q6 selects the hardware WMAC instance at 0x4b19fd18,
    // 0x4b19dec8 and 0x4b19fda4.
    connect(
        io,
        SrngRingMmio::new("WBM2RXDMA_LINK", wbm::BASE, 0x0700 + r0, 0x3090 + r2),
        local(RxdmaRingKind::WbmLink),
        memory,
        16,
        2,
    );
    connect(
        io,
        local(RxdmaRingKind::ReoDest),
        SrngRingMmio::new("RXDMA2REO", reo::BASE, 0x0034 + r0, 0x3000 + r2),
        memory + 0x80,
        32,
        8,
    );
    connect(
        io,
        local(RxdmaRingKind::WbmDest),
        SrngRingMmio::new("RXDMA_RELEASE", wbm::BASE, 0x0288 + r0, 0x3028 + r2),
        memory + 0x480,
        16,
        8,
    );
    io.write32(rx.rxdma0_base() + 0x0204, 0); // Native-endian WBM link addresses.
    UmacSringController.sync_umac_ring_enables(io);
    rx.configure_host_links(io);
}
