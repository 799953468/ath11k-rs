use core::mem::{align_of, size_of};
use std::fs;
use std::path::PathBuf;

use ath11k_wcss_hw::bdf::{
    compute_xor16_checksum, recalculate_checksum_in_place, verify_xor16_checksum, BdfImage,
    BdfImageMut, BdfSectionId, BDF_XOR16_EXPECTED, IPQ6018_BDF_SIZE, IPQ8074_BDF_SIZE,
};
use ath11k_wcss_hw::ce_hw::{
    common_regs, dst_regs, src_regs, CeChannelMmio, CePipeDir, HalCeSrngDestDesc,
    HalCeSrngDstStatusDesc, HalCeSrngSrcDesc, CE_COUNT, IPQ8074_CE_PIPES,
};
use ath11k_wcss_hw::hwio::{
    soc, wcss, wcss_phys_to_q6_virt, wcss_q6_virt_to_phys, IPQ8074_WCSS_REGIONS, WCSS_PHYS_BASE,
    WCSS_Q6_VIRT_BASE,
};
use ath11k_wcss_hw::lmac::{WmacId, WmacMmio, WmacSubBlock, ALL_WMAC_SUB_BLOCKS};
use ath11k_wcss_hw::nss::{
    DatapathMode, NssWifiliRingConfig, RingOwner, IPQ8074_NSS_CONTRACT,
    IPQ8074_NSS_RING_ASSIGNMENTS,
};
use ath11k_wcss_hw::phy_rf::{pcss_m3_ipc, power_clock, zinc_rfa, PhyId, PhySubBlock};
use ath11k_wcss_hw::srng_hw::{
    find_umac_srng, reo, rxdma, tcl, wbm, IPQ8074_SUPPORTS_SHADOW_REGS, IPQ8074_UMAC_SRNGS,
};
use ath11k_wcss_hw::HwError;

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("crate sits under <workspace>/crates/ath11k-wcss-hw")
        .to_path_buf()
}

#[test]
fn ce_hardware_descriptor_sizes_and_alignment() {
    assert_eq!(size_of::<HalCeSrngSrcDesc>(), 16);
    assert_eq!(align_of::<HalCeSrngSrcDesc>(), 4);
    assert_eq!(size_of::<HalCeSrngDestDesc>(), 8);
    assert_eq!(align_of::<HalCeSrngDestDesc>(), 4);
    assert_eq!(size_of::<HalCeSrngDstStatusDesc>(), 16);
    assert_eq!(align_of::<HalCeSrngDstStatusDesc>(), 4);
}

#[test]
fn ce_descriptor_bitfield_round_trips() {
    let phys: u64 = 0x0000_00ab_4b12_3458;
    let src = HalCeSrngSrcDesc::new(phys, 1536, 0x1234, true, false, true);
    assert_eq!(src.phys_addr(), phys);
    assert_eq!(src.len(), 1536);
    assert!(!src.is_empty());
    assert!(src.gather());
    assert_eq!(src.meta_data(), 0x1234);
    assert_ne!(
        src.buffer_addr_info & HalCeSrngSrcDesc::ADDR_INFO_DEST_SWAP,
        0
    );
    assert_eq!(
        src.buffer_addr_info & HalCeSrngSrcDesc::ADDR_INFO_BYTE_SWAP,
        0
    );

    let dst = HalCeSrngDestDesc::new(phys);
    assert_eq!(dst.phys_addr(), phys);

    let st = HalCeSrngDstStatusDesc::new(2048, 0xabcd, 7, 5, true);
    assert_eq!(st.nbytes(), 2048);
    assert_eq!(st.meta_data(), 0xabcd);
    assert_eq!(st.ring_id(), 7);
    assert_eq!(st.loop_cnt(), 5);
    assert!(st.gather());
}

#[test]
fn hwio_and_ce_addresses_match_verified_ipq8074_map() {
    assert_eq!(WCSS_PHYS_BASE, 0x0c00_0000);
    assert_eq!(WCSS_Q6_VIRT_BASE, 0xe500_0000);
    assert_eq!(wcss_phys_to_q6_virt(0x0ca0_0034), Some(0xe5a0_0034));
    assert_eq!(wcss_q6_virt_to_phys(0xe5a3_4860), Some(0x0ca3_4860));
    assert_eq!(wcss_phys_to_q6_virt(0x0180_0000), None);
    assert_eq!(soc::TCSR_MUTEX_BASE, 0x0190_5000);
    assert_eq!(soc::GCC_WCSS_CSR, 0x0183_a000);
    assert_eq!(wcss::Q6SS_IPC_OUT_REG, 0x0cd8_5000);
    assert_eq!(wcss::Q6SS_IPC_BIT_SMP2P, 0x0000_0400);
    assert_eq!(wcss::Q6SS_IPC_BIT_GLINK, 0x0000_0800);
    assert!(IPQ8074_WCSS_REGIONS.len() >= 25);

    let ce0 = CeChannelMmio::new(0).expect("CE0 valid");
    assert_eq!(ce0.src_base(), 0x0ca0_0000);
    assert_eq!(ce0.dst_base(), 0x0ca0_1000);
    assert_eq!(ce0.src_reg(src_regs::CONSUMER_INT_SETUP_IX1), 0x0ca0_0034);
    assert_eq!(ce0.src_reg(src_regs::HP), 0x0ca0_0400);
    assert_eq!(ce0.dst_reg(dst_regs::STATUS_BASE_LSB), 0x0ca0_1058);
    assert_eq!(ce0.dst_reg(dst_regs::CTRL), 0x0ca0_10b0);
    assert_eq!(ce0.dst_reg(dst_regs::STATUS_HP), 0x0ca0_1408);
    assert_eq!(ce0.dst_reg(dst_regs::STATUS_TP), 0x0ca0_140c);

    let ce11 = CeChannelMmio::new(11).expect("CE11 valid");
    assert_eq!(ce11.src_base(), 0x0ca1_6000);
    assert_eq!(ce11.dst_base(), 0x0ca1_7000);
    assert_eq!(
        wcss::UMAC_CE_COMMON_BASE + common_regs::GXI_ERR_INTS,
        0x0ca1_8010
    );
    assert_eq!(
        CeChannelMmio::new(CE_COUNT),
        Err(HwError::InvalidCeIndex(12))
    );

    let active_host_pipes = IPQ8074_CE_PIPES
        .iter()
        .filter(|p| p.direction != CePipeDir::TargetInternal)
        .count();
    assert_eq!(active_host_pipes, 8);
}

#[test]
fn srng_lmac_phy_rfa_and_m3_ipc_addresses_match_q6_elf() {
    const {
        assert!(!IPQ8074_SUPPORTS_SHADOW_REGS);
    }
    assert_eq!(IPQ8074_UMAC_SRNGS.len(), 23);

    // TCL
    assert_eq!(tcl::SW2TCL1.r0_base_lsb_phys(), 0x0ca4_4510);
    assert_eq!(tcl::SW2TCL1.r2_hp_phys(), 0x0ca4_6000);
    assert!(tcl::sw2tcl_data_ring(3).is_err());
    assert_eq!(tcl::SW2TCL_CMD.r0_base_lsb_phys(), 0x0ca4_4618);
    assert_eq!(tcl::SW2TCL_CMD.r2_hp_phys(), 0x0ca4_6018);
    assert_eq!(tcl::FW2TCL1.r0_base_lsb_phys(), 0x0ca4_4670);
    assert_eq!(tcl::TCL2FW.r0_base_lsb_phys(), 0x0ca4_47d0);
    assert_eq!(tcl::TCL2FW.r2_hp_phys(), 0x0ca4_6040);
    assert_eq!(tcl::TCL_STATUS.r0_base_lsb_phys(), 0x0ca4_4720);
    assert_eq!(tcl::TCL_STATUS.r2_tp_phys(), 0x0ca4_6034);

    // REO
    assert_eq!(reo::REO2SW1.r0_base_lsb_phys(), 0x0ca3_829c);
    assert_eq!(reo::REO2SW1.r2_hp_phys(), 0x0ca3_b038);
    assert_eq!(reo::REO2SW4.r0_base_lsb_phys(), 0x0ca3_83a4);
    assert_eq!(reo::REO2SW4.r2_tp_phys(), 0x0ca3_b054);
    assert_eq!(reo::REO_CMD.r0_base_lsb_phys(), 0x0ca3_8194);
    assert_eq!(reo::REO_CMD.r2_hp_phys(), 0x0ca3_b020);
    assert_eq!(reo::REO_REINJECT.r0_base_lsb_phys(), 0x0ca3_81ec);
    assert_eq!(reo::REO_REINJECT.r2_hp_phys(), 0x0ca3_b028);
    assert_eq!(reo::REO_STATUS.r0_base_lsb_phys(), 0x0ca3_8504);
    assert_eq!(reo::REO_STATUS.r2_tp_phys(), 0x0ca3_b074);

    // WBM (critical IPQ8074 0x0860 / 0x0910 verification — NOT QCN9074 +0x14!)
    assert_eq!(wbm::IDLE_LINK.r0_base_lsb_phys(), 0x0ca3_4860);
    assert_eq!(wbm::IDLE_LINK.r2_hp_phys(), 0x0ca3_70b0);
    assert_eq!(wbm::SW2WBM_RELEASE.r0_base_lsb_phys(), 0x0ca3_41d8);
    assert_eq!(wbm::SW2WBM_RELEASE.r2_hp_phys(), 0x0ca3_7018);
    assert_eq!(wbm::FW2WBM_RELEASE.r0_base_lsb_phys(), 0x0ca3_4230);
    assert_eq!(wbm::FW2WBM_RELEASE.r2_hp_phys(), 0x0ca3_7020);
    assert_eq!(wbm::WBM2SW0.r0_base_lsb_phys(), 0x0ca3_4910);
    assert_eq!(wbm::WBM2SW0.r2_hp_phys(), 0x0ca3_70c0);
    assert_eq!(wbm::WBM2SW3.r0_base_lsb_phys(), 0x0ca3_4a18);
    assert_eq!(wbm::WBM2SW3.r2_tp_phys(), 0x0ca3_70dc);
    assert_eq!(find_umac_srng("WBM2SW0"), Ok(wbm::WBM2SW0));

    // LMAC0..2 & RXDMA0/1
    assert_eq!(ALL_WMAC_SUB_BLOCKS.len(), 19);
    assert_eq!(rxdma::bases_for_mac(0), Ok((0x0ca8_6000, 0x0cab_6000)));
    assert_eq!(rxdma::bases_for_mac(1), Ok((0x0cac_6000, 0x0caf_6000)));
    assert_eq!(rxdma::bases_for_mac(2), Ok((0x0cb0_6000, 0x0cb3_6000)));
    let mac2 = WmacMmio::new(WmacId::Wmac2);
    assert_eq!(mac2.sub_block_base(WmacSubBlock::Crypto), 0x0cb2_7000);
    assert_eq!(mac2.sub_block_base(WmacSubBlock::Hwsch), 0x0cb2_a000);

    // PHY / RFA / Power-Clock / M3 IPC
    assert_eq!(PhySubBlock::PcssPdmem.phys_base(PhyId::PhyA0), 0x0c40_0000);
    assert_eq!(PhySubBlock::Phyrf.phys_base(PhyId::PhyA1), 0x0c7a_0000);
    assert_eq!(PhySubBlock::Iron2g.phys_base(PhyId::PhyB), 0x0c9c_0000);
    assert_eq!(zinc_rfa::chain_slice_base(PhyId::PhyA0, 0), Ok(0x0cb8_8000));
    assert_eq!(zinc_rfa::chain_slice_base(PhyId::PhyB, 3), Ok(0x0cb8_d800));
    assert_eq!(power_clock::CC_BASE, 0x0cc3_0000);
    assert_eq!(
        pcss_m3_ipc::pdmem_addr(PhyId::PhyA0, pcss_m3_ipc::PDMEM_IPC_HEADER_OFFSET),
        0x0c40_0480
    );
    assert_eq!(
        pcss_m3_ipc::pdmem_addr(PhyId::PhyB, pcss_m3_ipc::PDMEM_IPC_RING_ACK_OFFSET),
        0x0c80_093c
    );
    assert_eq!(
        pcss_m3_ipc::pcss_reg(PhyId::PhyA0, pcss_m3_ipc::PCSS_IPC_DOORBELL_OFFSET),
        0x0c48_0034
    );
}

#[test]
fn nss_offload_contract_and_ring_assignments() {
    const {
        assert!(IPQ8074_NSS_CONTRACT.qmi_identical);
        assert!(IPQ8074_NSS_CONTRACT.apps_owns_ce_htc_wmi);
        assert!(IPQ8074_NSS_CONTRACT.requires_ethernet_encap_decap);
    }

    let tcl1 = IPQ8074_NSS_RING_ASSIGNMENTS
        .iter()
        .find(|a| a.ring == tcl::SW2TCL1)
        .expect("SW2TCL1 listed");
    assert_eq!(
        tcl1.owner_in(DatapathMode::StandardHost),
        RingOwner::AppsCpu
    );
    assert_eq!(
        tcl1.owner_in(DatapathMode::NssWifiliOffload),
        RingOwner::NssWifili
    );

    let cfg = NssWifiliRingConfig::from_srng(reo::REO2SW1, 0x4b90_0000, 8, 512);
    assert_eq!(cfg.hp_mmio_paddr, 0x0ca3_b038);
    assert_eq!(cfg.tp_mmio_paddr, 0x0ca3_b03c);
}

#[test]
fn real_ipq8074_all_11_bdfs_parse_verify_and_mutate() {
    let board_dir = workspace_root()
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board");

    let mut bdf_paths: Vec<PathBuf> = fs::read_dir(&board_dir)
        .expect("unpacked IPQ8074 board dir must exist")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("bin"))
        .collect();
    bdf_paths.sort();

    assert_eq!(
        bdf_paths.len(),
        11,
        "expected all 11 real IPQ8074 hw2.0 BDF files"
    );

    for path in &bdf_paths {
        let bytes = fs::read(path).expect("read BDF file");
        assert_eq!(bytes.len(), IPQ8074_BDF_SIZE);
        assert_eq!(compute_xor16_checksum(&bytes), Ok(BDF_XOR16_EXPECTED));
        verify_xor16_checksum(&bytes).expect("XOR16 checksum valid");

        let img = BdfImage::parse(&bytes).expect("parse real IPQ8074 BDF");
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .expect("valid UTF-8 filename");

        if name.contains("Yuncore-AX880") {
            assert_eq!(img.sections().len(), 29);
        } else {
            assert_eq!(img.sections().len(), 30);
        }

        let hdr = img.base_header().expect("base header");
        assert_eq!(hdr.bdf_length_field, 0x8000);
        assert_eq!(hdr.template_ver, 0x0418);
        assert_eq!(hdr.mac_addrs[0], [0x00, 0x03, 0x7f, 0x12, 0x34, 0x56]);
        assert_eq!(hdr.mac_addrs[5], [0x00, 0x03, 0x7f, 0x12, 0x34, 0x5b]);
        assert_eq!(hdr.reg_dmn, [0x0000, 0x0190, 0x0000, 0x0102]);

        let radios = img.radio_chain_masks().expect("tri-radio chain masks");
        assert_eq!(radios.len(), 3);

        let piers_2g = img.cal_piers_2g_mhz().expect("2G cal piers");
        assert!(!piers_2g.is_empty(), "2G cal piers non-empty for {name}");
        assert!(
            piers_2g.iter().all(|&f| (2400..=2500).contains(&f)),
            "2G cal piers in 2.4 GHz band for {name}: {piers_2g:?}"
        );
        assert!(
            piers_2g.windows(2).all(|w| w[0] < w[1]),
            "2G cal piers strictly ascending for {name}: {piers_2g:?}"
        );

        let piers_5g = img.cal_piers_5g_mhz().expect("5G cal piers");
        assert!(!piers_5g.is_empty(), "5G cal piers non-empty for {name}");
        assert!(
            piers_5g.iter().all(|&f| (5150..=5900).contains(&f)),
            "5G cal piers in 5 GHz band for {name}: {piers_5g:?}"
        );
        assert!(
            piers_5g.windows(2).all(|w| w[0] < w[1]),
            "5G cal piers strictly ascending for {name}: {piers_5g:?}"
        );

        assert!(!img.ctl_table().expect("CTL table").is_empty());
        assert!(!img.rx_gain_lna_table().expect("RX gain LNA").is_empty());

        if name.contains("qmi-board-id=658.bin") {
            assert_eq!(piers_2g, vec![2412, 2422, 2437, 2452, 2462, 2472]);
            assert_eq!(
                piers_5g,
                vec![5180, 5240, 5320, 5500, 5600, 5700, 5745, 5825]
            );
            assert_eq!(hdr.board_id_lo, 0x92);
            assert_eq!(hdr.checksum16, 0x40aa);
            assert_eq!(radios[0].tx_chain_mask_5g, 0x000f);
            assert_eq!(radios[0].tx_chain_mask_2g, 0x0000);
            assert_eq!(radios[1].tx_chain_mask_2g, 0x0003);
            assert_eq!(radios[1].tx_chain_mask_5g, 0x0000);
            assert_eq!(radios[2].tx_chain_mask_5g, 0x000f);
            assert_eq!(radios[2].active_rx_chain_mask(), 0x000f);
            assert_eq!(img.target_power_table().expect("tgt pwr")[0], 0x6c);
            assert!(img.pre_cal_dpd_freqs_mhz().expect("precal").is_empty());

            // Test safe in-place MAC + regDmn mutation and checksum preservation
            let mut copy = bytes.clone();
            {
                let mut m = BdfImageMut::new(&mut copy).expect("mutable BDF");
                let new_mac = [0x24, 0x5e, 0xbe, 0x30, 0x10, 0x01];
                let _ = m.set_mac_addr(0, new_mac).expect("set MAC 0");
                let _ = m
                    .set_reg_dmn([0x0000, 0x003a, 0x0000, 0x003a])
                    .expect("set regDmn");
                let re_img = m.as_image().expect("re-parse mutated BDF");
                let re_hdr = re_img.base_header().expect("re-read header");
                assert_eq!(re_hdr.mac_addrs[0], new_mac);
                assert_eq!(re_hdr.reg_dmn, [0x0000, 0x003a, 0x0000, 0x003a]);
            }
            verify_xor16_checksum(&copy).expect("mutated BDF keeps XOR16 == 0xFFFF");
        }

        if name.contains("qmi-board-id=528.bin") {
            assert_eq!(hdr.board_id_lo, 0x10);
            let precal = img.pre_cal_dpd_freqs_mhz().expect("Sec 28 precal");
            assert!(precal.starts_with(&[2412, 2437, 2462, 5180, 5240, 5300]));
            assert_eq!(
                img.section_by_kind(BdfSectionId::PreCalDpdRxGain)
                    .expect("Sec 28")
                    .section_len,
                0x3870
            );
        }

        if name.contains("Yuncore-AX880") {
            assert_eq!(img.target_power_table().expect("tgt pwr")[0], 0x50);
        }
    }
}

#[test]
fn real_ipq6018_bdf_compatibility() {
    let path = workspace_root()
        .join("unpacked")
        .join("IPQ6018")
        .join("hw1.0")
        .join("board")
        .join("006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=32.bin");
    let mut bytes = fs::read(&path).expect("read IPQ6018 BDF");
    assert_eq!(bytes.len(), IPQ6018_BDF_SIZE);
    let img = BdfImage::parse(&bytes).expect("parse IPQ6018 BDF");
    assert_eq!(img.sections().len(), 31);
    let hdr = img.base_header().expect("IPQ6018 header");
    assert_eq!(hdr.template_ver, 0x0101);
    assert_eq!(img.radio_chain_masks().expect("dual radio").len(), 2);

    // Flip a byte and verify checksum rejection + recalculation recovery
    bytes[0x0040] ^= 0x01;
    assert!(matches!(
        verify_xor16_checksum(&bytes),
        Err(HwError::ChecksumMismatch { .. })
    ));
    let _ = recalculate_checksum_in_place(&mut bytes).expect("recalc");
    verify_xor16_checksum(&bytes).expect("recalculated checksum valid");
}
