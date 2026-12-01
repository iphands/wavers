//! IE-aware anonymiser for scan fixtures.
//!
//! Rewrites every identifying value while keeping the structure the decoder
//! and the grouping rules depend on:
//! - MACs keep octets 0-2 (OUI incl. U/L bit) and the low nibble of octet 5;
//!   octets 3-4 and the high nibble of octet 5 are remapped consistently, so
//!   group keys and LAA-derived pairs survive.
//! - SSIDs become `ssid-N` (hidden stays hidden); the OWE transition SSID too.
//! - RNR BSSIDs / MLD MACs / OWE transition BSSIDs are remapped; RNR short
//!   SSIDs are zeroed.
//! - WPS device name, model, serial and UUID are redacted (manufacturer kept);
//!   Cisco / Ubiquiti / Aruba AP names become `ap-N`; printable runs in other
//!   vendor elements are masked.

use std::collections::HashMap;

use wavers_core::backend::replay::Fixture;
use wavers_core::model::MacAddr;
use wavers_ie::element::{ID_EXTENSION, elements};
use wavers_ie::vendor::{OUI_ARUBA, OUI_MS, OUI_UBIQUITI, OUI_WFA};

#[derive(Default)]
pub struct Anonymizer {
    /// Every original MAC in the fixture; scrubbed from any element body.
    known_macs: Vec<[u8; 6]>,
    mac_core: HashMap<[u8; 3], [u8; 3]>,
    ssids: HashMap<Vec<u8>, Vec<u8>>,
    names: HashMap<Vec<u8>, Vec<u8>>,
}

impl Anonymizer {
    pub fn mac(&mut self, m: [u8; 6]) -> [u8; 6] {
        let key = [m[3], m[4], m[5] & 0xf0];
        let n = self.mac_core.len() as u32 + 1;
        let v = *self.mac_core.entry(key).or_insert_with(|| {
            let x = n.wrapping_mul(0x9e37_79b1) >> 8;
            [0xa0 ^ (x as u8), 0x5e ^ ((x >> 8) as u8), ((x >> 16) as u8) & 0xf0]
        });
        [m[0], m[1], m[2], v[0], v[1], v[2] | (m[5] & 0x0f)]
    }

    pub fn macaddr(&mut self, m: MacAddr) -> MacAddr {
        MacAddr(self.mac(m.0))
    }

    fn ssid(&mut self, s: &[u8]) -> Vec<u8> {
        if s.iter().all(|&b| b == 0) {
            return s.to_vec();
        }
        let n = self.ssids.len() + 1;
        self.ssids.entry(s.to_vec()).or_insert_with(|| format!("ssid-{n}").into_bytes()).clone()
    }

    fn name(&mut self, s: &[u8]) -> Vec<u8> {
        let n = self.names.len() + 1;
        self.names.entry(s.to_vec()).or_insert_with(|| format!("ap-{n}").into_bytes()).clone()
    }

    pub fn ies(&mut self, ies: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ies.len());
        for e in elements(ies) {
            let body: Vec<u8> = match (e.id, e.ext) {
                (0, _) | (114, _) => self.ssid(&e.body), // SSID, Mesh ID
                (201, _) => self.rnr(&e.body),
                (133, _) => self.cisco_133(&e.body),
                (221, _) => self.vendor(&e.body),
                (ID_EXTENSION, Some(107)) => self.multi_link(&e.body),
                _ => e.body.to_vec(),
            };
            let body = self.scrub_macs(body);
            let body = match e.ext {
                Some(x) => [vec![x], body].concat(),
                None => body,
            };
            // Re-emit, fragmenting if the rewrite grew past 255.
            let mut chunks = body.chunks(255);
            let first = chunks.next().unwrap_or(&[]);
            out.push(e.id);
            out.push(first.len() as u8);
            out.extend_from_slice(first);
            for c in chunks {
                out.push(242);
                out.push(c.len() as u8);
                out.extend_from_slice(c);
            }
        }
        out
    }

    fn scrub_macs(&mut self, mut b: Vec<u8>) -> Vec<u8> {
        for m in self.known_macs.clone() {
            let mut i = 0;
            while i + 6 <= b.len() {
                if b[i..i + 6] == m {
                    let r = self.mac(m);
                    b[i..i + 6].copy_from_slice(&r);
                    i += 6;
                } else {
                    i += 1;
                }
            }
        }
        b
    }

    fn rnr(&mut self, b: &[u8]) -> Vec<u8> {
        let mut v = b.to_vec();
        let mut pos = 0;
        while pos + 4 <= v.len() {
            let count = ((v[pos] >> 4) & 0x0f) as usize + 1;
            let len = v[pos + 1] as usize;
            pos += 4;
            if len == 0 {
                break;
            }
            for _ in 0..count {
                if pos + len > v.len() {
                    return v;
                }
                let has_bssid = matches!(len, 7 | 8 | 9 | 11 | 12 | 13) || len >= 16;
                if has_bssid {
                    let m: [u8; 6] = v[pos + 1..pos + 7].try_into().unwrap();
                    v[pos + 1..pos + 7].copy_from_slice(&self.mac(m));
                }
                let ssid_off = match len {
                    5 | 6 => Some(1),
                    11..=13 => Some(7),
                    l if l >= 16 => Some(7),
                    _ => None,
                };
                if let Some(o) = ssid_off {
                    v[pos + o..pos + o + 4].fill(0);
                }
                pos += len;
            }
        }
        v
    }

    fn cisco_133(&mut self, b: &[u8]) -> Vec<u8> {
        let mut v = b.to_vec();
        if v.len() >= 26 {
            let name = self.name(&v[10..26]);
            let mut field = [0u8; 16];
            field[..name.len().min(15)].copy_from_slice(&name[..name.len().min(15)]);
            v[10..26].copy_from_slice(&field);
        } else {
            mask_printable(&mut v);
        }
        v
    }

    fn multi_link(&mut self, b: &[u8]) -> Vec<u8> {
        let mut v = b.to_vec();
        if v.len() >= 9 && v[0] & 0x07 == 0 && v[2] >= 7 {
            let m: [u8; 6] = v[3..9].try_into().unwrap();
            v[3..9].copy_from_slice(&self.mac(m));
        }
        v
    }

    fn vendor(&mut self, b: &[u8]) -> Vec<u8> {
        if b.len() < 4 {
            return b.to_vec();
        }
        let oui = [b[0], b[1], b[2]];
        let mut v = b.to_vec();
        match (oui, b[3]) {
            (OUI_MS, 1 | 2) => {} // WPA1 / WMM: no identifiers
            (OUI_MS, 4) => redact_wps(&mut v[4..]),
            (OUI_WFA, 0x1c) => {
                // OWE transition: BSSID, SSID length, SSID, [op class, channel]
                if v.len() >= 11 {
                    let m: [u8; 6] = v[4..10].try_into().unwrap();
                    v[4..10].copy_from_slice(&self.mac(m));
                    let n = v[10] as usize;
                    if v.len() >= 11 + n {
                        let new = self.ssid(&v[11..11 + n]);
                        let tail = v[11 + n..].to_vec();
                        v.truncate(10);
                        v.push(new.len() as u8);
                        v.extend(new);
                        v.extend(tail);
                    }
                }
            }
            (OUI_WFA, _) => {}
            (OUI_UBIQUITI, 1) | (OUI_ARUBA, 1) => {
                let name = self.name(&v[4..]);
                let keep = if oui == OUI_ARUBA { 6.min(v.len()) } else { 4 };
                v.truncate(keep);
                if oui == OUI_UBIQUITI {
                    v.push(name.len() as u8);
                }
                v.extend(name);
            }
            _ => mask_printable(&mut v[3..]),
        }
        v
    }
}

/// Replace printable ASCII runs of 4+ characters with 'x'.
fn mask_printable(b: &mut [u8]) {
    let mut i = 0;
    while i < b.len() {
        let start = i;
        while i < b.len() && (0x20..0x7f).contains(&b[i]) {
            i += 1;
        }
        if i - start >= 4 {
            b[start..i].fill(b'x');
        }
        i += 1;
    }
}

fn redact_wps(b: &mut [u8]) {
    let mut pos = 0;
    while pos + 4 <= b.len() {
        let t = u16::from_be_bytes([b[pos], b[pos + 1]]);
        let l = u16::from_be_bytes([b[pos + 2], b[pos + 3]]) as usize;
        let s = pos + 4;
        if s + l > b.len() {
            break;
        }
        // Device Name, Model Name, Model Number, Serial, UUID-E, UUID-R
        if matches!(t, 0x1011 | 0x1023 | 0x1024 | 0x1042 | 0x1047 | 0x1048) {
            b[s..s + l].fill(if matches!(t, 0x1047 | 0x1048) { 0 } else { b'x' });
        }
        pos = s + l;
    }
}

pub fn anonymise(fx: &mut Fixture) {
    let mut a = Anonymizer::default();
    for f in &fx.frames {
        a.known_macs.extend(f.iface.mac.map(|m| m.0));
        a.known_macs.extend(f.station.as_ref().map(|s| s.mac.0));
        for b in &f.bss {
            a.known_macs.push(b.bssid.0);
            a.known_macs.extend(b.mld_addr.map(|m| m.0));
        }
    }
    a.known_macs.sort_unstable();
    a.known_macs.dedup();
    fx.note = format!("{} (anonymised)", fx.note).trim().to_string();
    for f in &mut fx.frames {
        if let Some(m) = f.iface.mac {
            f.iface.mac = Some(a.macaddr(m));
        }
        if let Some(s) = &f.iface.ssid {
            f.iface.ssid = Some(a.ssid(s));
        }
        for b in &mut f.bss {
            b.bssid = a.macaddr(b.bssid);
            b.mld_addr = b.mld_addr.map(|m| a.macaddr(m));
            b.ies = a.ies(&b.ies);
            b.beacon_ies = a.ies(&b.beacon_ies);
        }
        if let Some(s) = &mut f.station {
            s.mac = a.macaddr(s.mac);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_mapping_preserves_grouping() {
        let mut a = Anonymizer::default();
        let x = a.mac([0x84, 0x78, 0x48, 0xea, 0x44, 0xd7]);
        let y = a.mac([0x8a, 0x78, 0x48, 0xea, 0x44, 0xd7]);
        assert_eq!(x[3..], y[3..]);
        assert_eq!(x[5] & 0x0f, 0x07);
        assert_ne!(x[3..5], [0xea, 0x44]);
    }
}
