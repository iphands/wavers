//! RSN (48), WPA1 (vendor 00:50:F2/1), WFA RSN Element Override and RSNX (244).

use serde::{Deserialize, Serialize};

use crate::reader::Reader;

pub const OUI_IEEE: [u8; 3] = [0x00, 0x0f, 0xac];
pub const OUI_MS: [u8; 3] = [0x00, 0x50, 0xf2];

/// A cipher or AKM suite selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Suite {
    pub oui: [u8; 3],
    pub kind: u8,
}

impl Suite {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let oui = r.array::<3>()?;
        Some(Suite { oui, kind: r.u8()? })
    }

    pub fn is_ieee(&self) -> bool {
        self.oui == OUI_IEEE
    }

    /// Cipher name as iw prints it.
    pub fn cipher_name(&self) -> String {
        if self.oui == OUI_IEEE || self.oui == OUI_MS {
            let n = match self.kind {
                0 => "Use group cipher suite",
                1 => "WEP-40",
                2 => "TKIP",
                4 => "CCMP",
                5 => "WEP-104",
                6 => "AES-128-CMAC",
                7 => "NO-GROUP",
                8 => "GCMP-128",
                9 => "GCMP-256",
                10 => "CCMP-256",
                11 => "BIP-GMAC-128",
                12 => "BIP-GMAC-256",
                13 => "BIP-CMAC-256",
                _ => "",
            };
            if !n.is_empty() {
                return n.into();
            }
        }
        self.raw_name()
    }

    /// AKM name as iw prints it (with "IEEE 802.1X" folded to "802.1X").
    pub fn akm_name(&self) -> String {
        if self.oui == OUI_MS {
            return match self.kind {
                1 => "802.1X".into(),
                2 => "PSK".into(),
                _ => self.raw_name(),
            };
        }
        if self.oui != OUI_IEEE {
            return self.raw_name();
        }
        match akm_iw_name(self.kind) {
            Some(n) => n.into(),
            None => self.raw_name(),
        }
    }

    fn raw_name(&self) -> String {
        format!("{:02x}-{:02x}-{:02x}:{}", self.oui[0], self.oui[1], self.oui[2], self.kind)
    }
}

/// IEEE 802.11-2020 Table 9-151 AKM numbers → iw's names (iw scan.c print_auth).
pub fn akm_iw_name(n: u8) -> Option<&'static str> {
    Some(match n {
        1 => "802.1X",
        2 => "PSK",
        3 => "FT/802.1X",
        4 => "FT/PSK",
        5 => "802.1X/SHA-256",
        6 => "PSK/SHA-256",
        7 => "TDLS/TPK",
        8 => "SAE",
        9 => "FT/SAE",
        11 => "802.1X/SUITE-B",
        12 => "802.1X/SUITE-B-192",
        13 => "FT/802.1X/SHA-384",
        14 => "FILS/SHA-256",
        15 => "FILS/SHA-384",
        16 => "FT/FILS/SHA-256",
        17 => "FT/FILS/SHA-384",
        18 => "OWE",
        19 => "FT/PSK/SHA-384",
        20 => "PSK/SHA-384",
        22 => "802.1X/SHA-384",
        24 => "SAE-EXT-KEY",
        25 => "FT/SAE-EXT-KEY",
        _ => return None,
    })
}

/// A decoded RSN-style element (RSNE, WPA1 IE or RSNE override).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rsn {
    pub version: u16,
    pub group_cipher: Option<Suite>,
    pub pairwise: Vec<Suite>,
    pub akms: Vec<Suite>,
    /// RSN Capabilities; `None` when the optional field is absent.
    pub capabilities: Option<u16>,
    pub pmkid_count: u16,
    pub group_mgmt_cipher: Option<Suite>,
}

impl Rsn {
    /// RSNE body (Version first). Absent optional trailing fields stay default.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let version = r.u16()?;
        Some(Self::parse_after_version(&mut r, version))
    }

    /// WPA1 body after the OUI and type octets.
    pub fn parse_wpa(body: &[u8]) -> Option<Self> {
        Self::parse(body)
    }

    /// RSN Element Override body (after OUI + type). Per WFA WPA3 spec it
    /// carries the RSNE fields starting at Version; tolerate encoders that
    /// omit the Version field.
    pub fn parse_override(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        if body.len() >= 2 && body[0] == 1 && body[1] == 0 {
            r.skip(2)?;
        }
        Some(Self::parse_after_version(&mut r, 1))
    }

    fn parse_after_version(r: &mut Reader<'_>, version: u16) -> Self {
        let mut rsn = Rsn { version, ..Default::default() };
        // Each optional field may be truncated away; stop quietly.
        let _ = (|| -> Option<()> {
            rsn.group_cipher = Some(Suite::read(r)?);
            let n = r.u16()?;
            for _ in 0..n {
                rsn.pairwise.push(Suite::read(r)?);
            }
            let n = r.u16()?;
            for _ in 0..n {
                rsn.akms.push(Suite::read(r)?);
            }
            rsn.capabilities = Some(r.u16()?);
            rsn.pmkid_count = r.u16()?;
            r.skip(16 * rsn.pmkid_count as usize)?;
            rsn.group_mgmt_cipher = Some(Suite::read(r)?);
            Some(())
        })();
        rsn
    }

    pub fn akm_names(&self) -> Vec<String> {
        self.akms.iter().map(Suite::akm_name).collect()
    }

    pub fn has_akm(&self, n: u8) -> bool {
        self.akms.iter().any(|s| s.is_ieee() && s.kind == n)
    }

    pub fn mfp_required(&self) -> bool {
        self.capabilities.is_some_and(|c| c & (1 << 6) != 0)
    }

    pub fn mfp_capable(&self) -> bool {
        self.capabilities.is_some_and(|c| c & (1 << 7) != 0)
    }
}

/// Decode RSN Capabilities into display labels (IEEE 802.11-2020 Fig. 9-341).
pub fn rsn_capability_labels(caps: u16) -> Vec<String> {
    const REPLAY: [u8; 4] = [1, 2, 4, 16];
    let mut v = Vec::new();
    let b = |n: u32| caps & (1 << n) != 0;
    if b(0) {
        v.push("Pre-authentication".into());
    }
    if b(1) {
        v.push("No pairwise cipher".into());
    }
    v.push(format!("PTKSA replay counters: {}", REPLAY[((caps >> 2) & 3) as usize]));
    v.push(format!("GTKSA replay counters: {}", REPLAY[((caps >> 4) & 3) as usize]));
    for (bit, name) in [
        (6, "PMF required"),
        (7, "PMF capable"),
        (8, "Joint multi-band RSNA"),
        (9, "PeerKey"),
        (10, "SPP-A-MSDU capable"),
        (11, "SPP-A-MSDU required"),
        (12, "PBAC"),
        (13, "Extended Key ID"),
        (14, "OCV capable"),
    ] {
        if b(bit) {
            v.push(name.into());
        }
    }
    v
}

/// RSNX capability bits (bit index from bit 0 of the first octet, whose low
/// nibble is the field length) → names (hostap WLAN_RSNX_CAPAB_*).
pub const RSNX_BITS: &[(u32, &str)] = &[
    (4, "Protected TWT"),
    (5, "SAE Hash-to-Element"),
    (6, "SAE-PK"),
    (8, "Secure LTF"),
    (9, "Secure RTT"),
    (10, "URNM-MFPR-X20"),
    (14, "SPP A-MSDU"),
    (15, "URNM-MFPR"),
    (18, "KEK in PASN"),
    (21, "SSID protection"),
];

/// RSNX element: little-endian capability bit string.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rsnx {
    pub bits: u32,
}

impl Rsnx {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.is_empty() {
            return None;
        }
        let mut b = [0u8; 4];
        for (i, v) in body.iter().take(4).enumerate() {
            b[i] = *v;
        }
        Some(Rsnx { bits: u32::from_le_bytes(b) })
    }

    pub fn labels(&self) -> Vec<&'static str> {
        RSNX_BITS.iter().filter(|(bit, _)| self.bits & (1 << bit) != 0).map(|(_, n)| *n).collect()
    }

    pub fn sae_h2e(&self) -> bool {
        self.bits & (1 << 5) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsne(akms: &[u8], caps: Option<u16>) -> Vec<u8> {
        let mut b = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
        b.extend((akms.len() as u16).to_le_bytes());
        for a in akms {
            b.extend([0x00, 0x0f, 0xac, *a]);
        }
        if let Some(c) = caps {
            b.extend(c.to_le_bytes());
        }
        b
    }

    #[test]
    fn rsn_pmf_bits() {
        // Mirrors WaveScope test_core PMF cases 0x80 / 0xc0 / 0x28
        let r = Rsn::parse(&rsne(&[2, 8], Some(0x80))).unwrap();
        assert!(r.mfp_capable() && !r.mfp_required());
        let r = Rsn::parse(&rsne(&[8], Some(0xc0))).unwrap();
        assert!(r.mfp_required());
        let r = Rsn::parse(&rsne(&[2], Some(0x28))).unwrap();
        assert!(!r.mfp_capable() && !r.mfp_required());
        assert_eq!(r.akm_names(), vec!["PSK"]);
        let r = Rsn::parse(&rsne(&[2], None)).unwrap();
        assert_eq!(r.capabilities, None);
    }

    #[test]
    fn group_mgmt_cipher_after_pmkids() {
        let mut b = rsne(&[8], Some(0xc0));
        b.extend([1, 0]);
        b.extend([0xaa; 16]);
        b.extend([0x00, 0x0f, 0xac, 12]);
        let r = Rsn::parse(&b).unwrap();
        assert_eq!(r.pmkid_count, 1);
        assert_eq!(r.group_mgmt_cipher.unwrap().cipher_name(), "BIP-GMAC-256");
    }

    #[test]
    fn capability_labels() {
        let l = rsn_capability_labels(0x00cc);
        assert!(l.contains(&"PMF required".to_string()));
        assert!(l.contains(&"PTKSA replay counters: 16".to_string()));
    }

    #[test]
    fn rsnx_bits() {
        let x = Rsnx::parse(&[0x20]).unwrap();
        assert_eq!(x.labels(), vec!["SAE Hash-to-Element"]);
    }
}
