//! Zero-allocation `#![no_std]` dynamic regulatory domain parsers (`WMI_PDEV_SET_REGDOMAIN`,
//! `WMI_SET_CURRENT_COUNTRY`, `WMI_SET_INIT_COUNTRY`) and 2.4 GHz channel/rule tables.
//!
//! Supports:
//! - US / CA / FCC (`ch 1..=11`, active, 30 dBm)
//! - CN (`ch 1..=13`, active, 20 dBm)
//! - EU / ETSI (`ch 1..=13`, active, 20 dBm)
//! - JP / MKK (`ch 1..=13` active + `ch 14` 2484 MHz CCK-only `no_ofdm = true`, 20 dBm)
//! - World (`00`: `ch 1..=11` active, `ch 12..=13` passive-only / NO-IR, 20 dBm)

/// Linux `WMI_TAG_PDEV_SET_REGDOMAIN_CMD` (`drivers/net/wireless/ath/ath11k/wmi.h`).
pub const WMI_TAG_PDEV_SET_REGDOMAIN_CMD: u16 = 0x0055;
/// Linux `WMI_TAG_SET_CURRENT_COUNTRY_CMD`.
pub const WMI_TAG_SET_CURRENT_COUNTRY_CMD: u16 = 0x0263;
/// Linux `WMI_TAG_SET_INIT_COUNTRY_CMD`.
pub const WMI_TAG_SET_INIT_COUNTRY_CMD: u16 = 0x028b;

/// Linux `enum wmi_reg_chan_list_cc_event` DFS domain codes.
pub const WMI_DFS_UNINIT_REGION: u32 = 0;
pub const WMI_DFS_FCC_REGION: u32 = 1;
pub const WMI_DFS_ETSI_REGION: u32 = 2;
pub const WMI_DFS_MKK_REGION: u32 = 3;

/// Linux `enum set_init_cc_type`.
pub const WMI_COUNTRY_INFO_TYPE_ALPHA: u32 = 0;
pub const WMI_COUNTRY_INFO_TYPE_COUNTRY_CODE: u32 = 1;
pub const WMI_COUNTRY_INFO_TYPE_REGDOMAIN: u32 = 2;

/// Linux `WMI_REG_RULE` flag bits (`ath11k/wmi.h`).
pub const WMI_REG_RULE_FLAG_NO_OFDM: u32 = 1 << 0;
pub const WMI_REG_RULE_FLAG_PASSIVE: u32 = 1 << 4;

/// Common Qualcomm CTL (Conformance Test Limit) codes.
pub const CTL_FCC: u32 = 0x10;
pub const CTL_ETSI: u32 = 0x30;
pub const CTL_MKK: u32 = 0x40;

/// Common Qualcomm `reg_domain` / `reg_domain_2g` IDs.
pub const REGDMN_FCC_2G: u32 = 0x003a;
pub const REGDMN_ETSI_2G: u32 = 0x0037;
pub const REGDMN_MKK_2G: u32 = 0x0040;
pub const REGDMN_CN_2G: u32 = 0x0052;
pub const REGDMN_WORLD_2G: u32 = 0x0060;

/// Standard IEEE 802.11 2.4 GHz channel center frequencies (`ch 1..=14`) in MHz.
pub const FREQS_2G_MHZ: [u16; 14] = [
    2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472, 2484,
];

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
const fn upper_ascii(b: u8) -> u8 {
    if b >= b'a' && b <= b'z' {
        b - 32
    } else {
        b
    }
}

/// Convert a 2.4 GHz center frequency in MHz (`2412..=2484`) to its IEEE channel number (`1..=14`).
pub const fn freq_2g_to_channel(freq_mhz: u16) -> Option<u8> {
    if freq_mhz == 2484 {
        return Some(14);
    }
    if freq_mhz >= 2412 && freq_mhz <= 2472 && (freq_mhz - 2412) % 5 == 0 {
        return Some(((freq_mhz - 2412) / 5 + 1) as u8);
    }
    None
}

/// Convert an IEEE 2.4 GHz channel number (`1..=14`) to its center frequency in MHz.
pub const fn channel_to_freq_2g(ch: u8) -> Option<u16> {
    if ch >= 1 && ch <= 14 {
        Some(FREQS_2G_MHZ[(ch - 1) as usize])
    } else {
        None
    }
}

/// Parsed Linux `struct wmi_pdev_set_regdomain_cmd` (`28`-byte body after 4-byte TLV header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxPdevSetRegdomainCmd {
    pub pdev_id: u32,
    pub reg_domain: u32,
    pub reg_domain_2g: u32,
    pub reg_domain_5g: u32,
    pub ctl_2g: u32,
    pub ctl_5g: u32,
    pub dfs_domain: u32,
}

/// Zero-allocation parser for Linux `WMI_PDEV_SET_REGDOMAIN_CMDID` TLV stream (`tag 0x0055`).
pub fn parse_linux_pdev_set_regdomain(tlvs: &[u8]) -> Option<LinuxPdevSetRegdomainCmd> {
    if tlvs.len() < 4 {
        return None;
    }
    let hdr = read_u32_le(tlvs, 0);
    let tag = (hdr >> 16) as u16;
    let len = (hdr & 0xffff) as usize;
    if tag != WMI_TAG_PDEV_SET_REGDOMAIN_CMD || len < 28 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    Some(LinuxPdevSetRegdomainCmd {
        pdev_id: read_u32_le(body, 0),
        reg_domain: read_u32_le(body, 4),
        reg_domain_2g: read_u32_le(body, 8),
        reg_domain_5g: read_u32_le(body, 12),
        ctl_2g: read_u32_le(body, 16),
        ctl_5g: read_u32_le(body, 20),
        dfs_domain: read_u32_le(body, 24),
    })
}

/// Parsed Linux `struct wmi_set_current_country_cmd` (`8`-byte body after 4-byte TLV header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxSetCurrentCountryCmd {
    pub pdev_id: u32,
    pub alpha2: [u8; 2],
}

/// Zero-allocation parser for Linux `WMI_SET_CURRENT_COUNTRY_CMDID` TLV stream (`tag 0x0263`).
pub fn parse_linux_set_current_country(tlvs: &[u8]) -> Option<LinuxSetCurrentCountryCmd> {
    if tlvs.len() < 4 {
        return None;
    }
    let hdr = read_u32_le(tlvs, 0);
    let tag = (hdr >> 16) as u16;
    let len = (hdr & 0xffff) as usize;
    if tag != WMI_TAG_SET_CURRENT_COUNTRY_CMD || len < 8 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    let pdev_id = read_u32_le(body, 0);
    let raw_alpha = read_u32_le(body, 4);
    let b0 = upper_ascii((raw_alpha & 0xff) as u8);
    let b1 = upper_ascii(((raw_alpha >> 8) & 0xff) as u8);
    if !((b0.is_ascii_alphanumeric()) && (b1.is_ascii_alphanumeric())) {
        return None;
    }
    Some(LinuxSetCurrentCountryCmd {
        pdev_id,
        alpha2: [b0, b1],
    })
}

/// Parsed Linux `struct wmi_init_country_cmd` (`12`-byte body after 4-byte TLV header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxInitCountryCmd {
    pub pdev_id: u32,
    pub init_cc_type: u32,
    pub cc_info: u32,
}

impl LinuxInitCountryCmd {
    /// Extract normalized uppercase ISO alpha-2 when `init_cc_type == WMI_COUNTRY_INFO_TYPE_ALPHA`.
    pub const fn alpha2(&self) -> Option<[u8; 2]> {
        if self.init_cc_type != WMI_COUNTRY_INFO_TYPE_ALPHA {
            return None;
        }
        let b0 = upper_ascii((self.cc_info & 0xff) as u8);
        let b1 = upper_ascii(((self.cc_info >> 8) & 0xff) as u8);
        if b0.is_ascii_alphanumeric() && b1.is_ascii_alphanumeric() {
            Some([b0, b1])
        } else {
            None
        }
    }
}

/// Zero-allocation parser for Linux `WMI_SET_INIT_COUNTRY_CMDID` TLV stream (`tag 0x028b`).
pub fn parse_linux_init_country(tlvs: &[u8]) -> Option<LinuxInitCountryCmd> {
    if tlvs.len() < 4 {
        return None;
    }
    let hdr = read_u32_le(tlvs, 0);
    let tag = (hdr >> 16) as u16;
    let len = (hdr & 0xffff) as usize;
    if tag != WMI_TAG_SET_INIT_COUNTRY_CMD || len < 12 {
        return None;
    }
    let body = tlvs.get(4..4 + len)?;
    Some(LinuxInitCountryCmd {
        pdev_id: read_u32_le(body, 0),
        init_cc_type: read_u32_le(body, 4),
        cc_info: read_u32_le(body, 8),
    })
}

/// High-level 2.4 GHz regulatory domain family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegdomainRegion {
    /// US / CA / FCC: channels 1..=11 active (30 dBm).
    UsFcc,
    /// China (CN): channels 1..=13 active (20 dBm).
    Cn,
    /// Europe / ETSI / APAC-13: channels 1..=13 active (20 dBm).
    EuEtsi,
    /// Japan (JP / MKK): channels 1..=13 active + channel 14 CCK-only (`no_ofdm`, 20 dBm).
    JpMkk,
    /// World (`00`): channels 1..=11 active, channels 12..=13 passive-only (20 dBm).
    World,
}

/// Per-channel 2.4 GHz regulatory properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Regdomain2gChannel {
    pub channel: u8,
    pub freq_mhz: u16,
    /// Channel requires passive scanning / no-IR (`true` on World ch 12–13).
    pub passive_only: bool,
    /// Channel disallows OFDM/HT/HE (11b CCK only — `true` on JP ch 14).
    pub no_ofdm: bool,
    /// Regulatory maximum EIRP in dBm (hardware safety caps still apply independently).
    pub max_eirp_dbm: u8,
}

/// Compact 2.4 GHz rule ready for `WMI_REG_CHAN_LIST_CC_EVENTID` encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WmiRegRule2g {
    pub start_freq_mhz: u16,
    pub end_freq_mhz: u16,
    pub max_bw_mhz: u16,
    pub max_eirp_dbm: u8,
    pub flags: u32,
}

/// Zero-allocation dynamic 2.4 GHz regulatory domain descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Regdomain2g {
    pub alpha2: [u8; 2],
    pub region: RegdomainRegion,
    pub dfs_region: u32,
}

impl Regdomain2g {
    pub const fn us() -> Self {
        Self {
            alpha2: *b"US",
            region: RegdomainRegion::UsFcc,
            dfs_region: WMI_DFS_FCC_REGION,
        }
    }

    pub const fn cn() -> Self {
        Self {
            alpha2: *b"CN",
            region: RegdomainRegion::Cn,
            dfs_region: WMI_DFS_ETSI_REGION,
        }
    }

    pub const fn eu() -> Self {
        Self {
            alpha2: *b"EU",
            region: RegdomainRegion::EuEtsi,
            dfs_region: WMI_DFS_ETSI_REGION,
        }
    }

    pub const fn jp() -> Self {
        Self {
            alpha2: *b"JP",
            region: RegdomainRegion::JpMkk,
            dfs_region: WMI_DFS_MKK_REGION,
        }
    }

    pub const fn world() -> Self {
        Self {
            alpha2: *b"00",
            region: RegdomainRegion::World,
            dfs_region: WMI_DFS_UNINIT_REGION,
        }
    }

    /// Resolve a 2.4 GHz regulatory profile from an ISO-3166 alpha-2 code (case-insensitive).
    pub const fn from_alpha2(raw: [u8; 2]) -> Self {
        let a = [upper_ascii(raw[0]), upper_ascii(raw[1])];
        match &a {
            b"US" | b"CA" | b"MX" | b"PR" | b"TW" => Self {
                alpha2: a,
                region: RegdomainRegion::UsFcc,
                dfs_region: WMI_DFS_FCC_REGION,
            },
            b"CN" => Self {
                alpha2: *b"CN",
                region: RegdomainRegion::Cn,
                dfs_region: WMI_DFS_ETSI_REGION,
            },
            b"JP" => Self {
                alpha2: *b"JP",
                region: RegdomainRegion::JpMkk,
                dfs_region: WMI_DFS_MKK_REGION,
            },
            b"EU" | b"DE" | b"FR" | b"GB" | b"UK" | b"NL" | b"SE" | b"IT" | b"ES" | b"PL"
            | b"AT" | b"CH" | b"BE" | b"DK" | b"FI" | b"NO" | b"IE" | b"CZ" | b"AU" | b"NZ"
            | b"SG" | b"HK" | b"KR" | b"IN" | b"BR" => Self {
                alpha2: a,
                region: RegdomainRegion::EuEtsi,
                dfs_region: WMI_DFS_ETSI_REGION,
            },
            _ => Self::world(),
        }
    }

    /// Resolve a 2.4 GHz regulatory profile from a parsed `WMI_PDEV_SET_REGDOMAIN_CMD`.
    pub const fn from_wmi_regdomain(cmd: &LinuxPdevSetRegdomainCmd) -> Self {
        let rd2g = if cmd.reg_domain_2g != 0 {
            cmd.reg_domain_2g
        } else {
            cmd.reg_domain
        };
        if rd2g == REGDMN_CN_2G {
            return Self::cn();
        }
        if rd2g == REGDMN_MKK_2G || cmd.ctl_2g == CTL_MKK || cmd.dfs_domain == WMI_DFS_MKK_REGION {
            return Self::jp();
        }
        if rd2g == REGDMN_ETSI_2G || cmd.ctl_2g == CTL_ETSI || cmd.dfs_domain == WMI_DFS_ETSI_REGION
        {
            return Self::eu();
        }
        if rd2g == REGDMN_FCC_2G || cmd.ctl_2g == CTL_FCC || cmd.dfs_domain == WMI_DFS_FCC_REGION {
            return Self::us();
        }
        Self::world()
    }

    /// Resolve a 2.4 GHz regulatory profile from a parsed `WMI_SET_INIT_COUNTRY_CMD`.
    pub const fn from_init_country(cmd: &LinuxInitCountryCmd) -> Self {
        match cmd.init_cc_type {
            WMI_COUNTRY_INFO_TYPE_ALPHA => match cmd.alpha2() {
                Some(a) => Self::from_alpha2(a),
                None => Self::world(),
            },
            WMI_COUNTRY_INFO_TYPE_COUNTRY_CODE => match cmd.cc_info {
                840 | 124 => Self::us(), // ISO-3166 numeric US (840) / CA (124)
                156 => Self::cn(),       // China (156)
                392 => Self::jp(),       // Japan (392)
                276 | 250 | 826 | 528 | 380 | 724 => Self::eu(),
                _ => Self::world(),
            },
            WMI_COUNTRY_INFO_TYPE_REGDOMAIN => {
                Self::from_wmi_regdomain(&LinuxPdevSetRegdomainCmd {
                    pdev_id: cmd.pdev_id,
                    reg_domain: cmd.cc_info,
                    reg_domain_2g: cmd.cc_info,
                    reg_domain_5g: 0,
                    ctl_2g: 0,
                    ctl_5g: 0,
                    dfs_domain: 0,
                })
            }
            _ => Self::world(),
        }
    }

    /// Highest allowed 2.4 GHz channel number (`11` for US, `13` for CN/EU/World, `14` for JP).
    pub const fn max_channel(&self) -> u8 {
        match self.region {
            RegdomainRegion::UsFcc => 11,
            RegdomainRegion::Cn | RegdomainRegion::EuEtsi | RegdomainRegion::World => 13,
            RegdomainRegion::JpMkk => 14,
        }
    }

    /// Return regulatory properties for 2.4 GHz `freq_mhz`, or `None` if disallowed.
    pub const fn channel_info(&self, freq_mhz: u16) -> Option<Regdomain2gChannel> {
        let Some(ch) = freq_2g_to_channel(freq_mhz) else {
            return None;
        };
        if ch > self.max_channel() {
            return None;
        }
        match self.region {
            RegdomainRegion::UsFcc => Some(Regdomain2gChannel {
                channel: ch,
                freq_mhz,
                passive_only: false,
                no_ofdm: false,
                max_eirp_dbm: 30,
            }),
            RegdomainRegion::Cn | RegdomainRegion::EuEtsi => Some(Regdomain2gChannel {
                channel: ch,
                freq_mhz,
                passive_only: false,
                no_ofdm: false,
                max_eirp_dbm: 20,
            }),
            RegdomainRegion::JpMkk => Some(Regdomain2gChannel {
                channel: ch,
                freq_mhz,
                passive_only: false,
                no_ofdm: ch == 14,
                max_eirp_dbm: 20,
            }),
            RegdomainRegion::World => Some(Regdomain2gChannel {
                channel: ch,
                freq_mhz,
                passive_only: ch >= 12,
                no_ofdm: false,
                max_eirp_dbm: 20,
            }),
        }
    }

    /// Return `true` iff `freq_mhz` is permitted in this 2.4 GHz regdomain.
    pub const fn is_freq_allowed(&self, freq_mhz: u16) -> bool {
        self.channel_info(freq_mhz).is_some()
    }

    /// Return `true` iff active scanning (Probe Request TX) is allowed on `freq_mhz`.
    pub const fn is_active_scan_allowed(&self, freq_mhz: u16) -> bool {
        match self.channel_info(freq_mhz) {
            Some(info) => !info.passive_only,
            None => false,
        }
    }

    /// Populate `out` with all permitted 2.4 GHz center frequencies in MHz and return the count.
    pub fn allowed_freqs(&self, out: &mut [u16; 14]) -> usize {
        let count = usize::from(self.max_channel());
        out[..count].copy_from_slice(&FREQS_2G_MHZ[..count]);
        count
    }

    /// Populate `out` with Linux `WMI_REG_CHAN_LIST_CC_EVENTID` 2.4 GHz rules (`1` or `2` rules)
    /// and return the rule count.
    pub fn wmi_reg_rules_2g(&self, out: &mut [WmiRegRule2g; 2]) -> usize {
        match self.region {
            RegdomainRegion::UsFcc => {
                out[0] = WmiRegRule2g {
                    start_freq_mhz: 2402,
                    end_freq_mhz: 2472,
                    max_bw_mhz: 40,
                    max_eirp_dbm: 30,
                    flags: 0,
                };
                1
            }
            RegdomainRegion::Cn | RegdomainRegion::EuEtsi => {
                out[0] = WmiRegRule2g {
                    start_freq_mhz: 2402,
                    end_freq_mhz: 2482,
                    max_bw_mhz: 40,
                    max_eirp_dbm: 20,
                    flags: 0,
                };
                1
            }
            RegdomainRegion::JpMkk => {
                out[0] = WmiRegRule2g {
                    start_freq_mhz: 2402,
                    end_freq_mhz: 2482,
                    max_bw_mhz: 40,
                    max_eirp_dbm: 20,
                    flags: 0,
                };
                out[1] = WmiRegRule2g {
                    start_freq_mhz: 2474,
                    end_freq_mhz: 2494,
                    max_bw_mhz: 20,
                    max_eirp_dbm: 20,
                    flags: WMI_REG_RULE_FLAG_NO_OFDM,
                };
                2
            }
            RegdomainRegion::World => {
                out[0] = WmiRegRule2g {
                    start_freq_mhz: 2402,
                    end_freq_mhz: 2472,
                    max_bw_mhz: 40,
                    max_eirp_dbm: 20,
                    flags: 0,
                };
                out[1] = WmiRegRule2g {
                    start_freq_mhz: 2462,
                    end_freq_mhz: 2482,
                    max_bw_mhz: 20,
                    max_eirp_dbm: 20,
                    flags: WMI_REG_RULE_FLAG_PASSIVE,
                };
                2
            }
        }
    }
}
