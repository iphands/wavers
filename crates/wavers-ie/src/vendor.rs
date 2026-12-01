//! Vendor-specific elements (221) and proprietary element IDs we understand.

use serde::{Deserialize, Serialize};

use crate::reader::Reader;

pub const OUI_MS: [u8; 3] = [0x00, 0x50, 0xf2];
pub const OUI_WFA: [u8; 3] = [0x50, 0x6f, 0x9a];
pub const OUI_UBIQUITI: [u8; 3] = [0x00, 0x15, 0x6d];
pub const OUI_ARUBA: [u8; 3] = [0x00, 0x0b, 0x86];
pub const OUI_RUCKUS: [u8; 3] = [0x00, 0x13, 0x92];
pub const OUI_MERAKI: [u8; 3] = [0x00, 0x18, 0x6e];

/// Wi-Fi Protected Setup attributes we display.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wps {
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub device_name: Option<String>,
    pub serial: Option<String>,
}

fn wps_str(b: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(b).trim_matches(|c: char| c == '\0' || c.is_whitespace()).to_string();
    (!s.is_empty()).then_some(s)
}

impl Wps {
    /// WPS body after OUI+type: big-endian TLVs.
    pub fn parse(body: &[u8]) -> Self {
        let mut w = Wps::default();
        let mut r = Reader::new(body);
        while let (Some(t), Some(l)) = (r.u16_be(), r.u16_be()) {
            let Some(v) = r.bytes(l as usize) else { break };
            match t {
                0x1021 => w.manufacturer = wps_str(v),
                0x1023 => w.model_name = wps_str(v),
                0x1024 => w.model_number = wps_str(v),
                0x1011 => w.device_name = wps_str(v),
                0x1042 => w.serial = wps_str(v),
                _ => {}
            }
        }
        w
    }
}

/// WFA OWE Transition Mode (vendor 50:6F:9A type 0x1C).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OweTransition {
    pub bssid: [u8; 6],
    pub ssid: Vec<u8>,
}

impl OweTransition {
    pub fn parse(body: &[u8]) -> Option<Self> {
        let mut r = Reader::new(body);
        let bssid = r.array::<6>()?;
        let n = r.u8()? as usize;
        let ssid = r.bytes(n)?.to_vec();
        Some(OweTransition { bssid, ssid })
    }
}

fn printable(b: &[u8]) -> String {
    b.iter().filter(|&&c| (32..127).contains(&c)).map(|&c| c as char).collect::<String>().trim().to_string()
}

/// Cisco CCX1 CKIP + Device Name (element 133): (AP name, client count).
pub fn cisco_133(body: &[u8]) -> (Option<String>, Option<u8>) {
    if body.len() >= 26 {
        let field = &body[10..26];
        let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
        let name = printable(&field[..end]);
        ((!name.is_empty()).then_some(name), body.get(26).copied())
    } else if let Some(i) = body.iter().position(|&b| b == 0x40) {
        let rest = &body[i + 1..];
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let name = printable(&rest[..end]);
        ((!name.is_empty()).then_some(name), None)
    } else {
        (None, None)
    }
}

/// Cisco radio power (element 150: 00 40 96 00 XX ..).
pub fn cisco_150_power(body: &[u8]) -> Option<i8> {
    if body.len() >= 6 && body[..4] == [0x00, 0x40, 0x96, 0x00] {
        let p = body[4] as i8;
        (-20..=40).contains(&p).then_some(p)
    } else {
        None
    }
}

/// Ubiquiti AP name: vendor data `01 <len> name` or `01 name`.
pub fn ubiquiti_name(data: &[u8]) -> Option<String> {
    if data.first() != Some(&0x01) {
        return None;
    }
    let name_bytes = if data.len() >= 3 && data[1] as usize == data.len() - 2 { &data[2..] } else { &data[1..] };
    let n = printable(name_bytes);
    (n.len() >= 3).then_some(n)
}

/// Aruba AP name: vendor data `01 03 00 name`.
pub fn aruba_name(data: &[u8]) -> Option<String> {
    if data.len() >= 4 && data[0] == 0x01 && data[1] == 0x03 {
        let n = printable(&data[2..]);
        (!n.is_empty()).then_some(n)
    } else {
        None
    }
}

/// Ruckus TX power: vendor data exactly `01 00 01 05 XX`, XX in half dB.
pub fn ruckus_power(data: &[u8]) -> Option<f32> {
    (data.len() == 5 && data[..4] == [0x01, 0x00, 0x01, 0x05] && data[4] != 0).then(|| data[4] as f32 / 2.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cisco_name_excludes_client_count() {
        let mut b = vec![0u8; 10];
        let mut name = b"AP-3F-EAST".to_vec();
        name.resize(16, 0);
        b.extend(name);
        b.push(b'A'); // 65 clients: printable, must not leak into the name
        b.extend([0, 0, 0]);
        assert_eq!(cisco_133(&b), (Some("AP-3F-EAST".into()), Some(65)));
    }

    #[test]
    fn wps_manufacturer() {
        let mut b = Vec::new();
        b.extend([0x10, 0x21, 0x00, 0x04]);
        b.extend(b"AVM ");
        assert_eq!(Wps::parse(&b).manufacturer.as_deref(), Some("AVM"));
    }

    #[test]
    fn vendor_names_and_power() {
        assert_eq!(ubiquiti_name(&[1, 5, b'L', b'o', b'b', b'b', b'y']).as_deref(), Some("Lobby"));
        assert_eq!(aruba_name(&[1, 3, 0, b'a', b'p', b'1']).as_deref(), Some("ap1"));
        assert_eq!(ruckus_power(&[1, 0, 1, 5, 37]), Some(18.5));
        assert_eq!(cisco_150_power(&[0, 0x40, 0x96, 0, 17, 0]), Some(17));
    }
}
