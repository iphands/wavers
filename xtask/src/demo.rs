//! Synthetic demo fixture: a busy office floor across 2.4 / 5 / 6 GHz with
//! Wi-Fi 4-7, multi-SSID radios, MLD, puncturing, RNR and assorted security.
//! Every BSS is real IE bytes, so the full decoder runs on it.

use wavers_core::backend::replay::{Fixture, Frame};
use wavers_core::backend::{BssStatus, IfaceInfo, IfaceType, RateInfo, RawBss, RawStation, RawSurvey};
use wavers_core::model::MacAddr;

fn ie(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![id, body.len() as u8];
    v.extend_from_slice(body);
    v
}
fn ext(x: u8, body: &[u8]) -> Vec<u8> {
    let mut b = vec![x];
    b.extend_from_slice(body);
    ie(255, &b)
}
fn vendor(oui: [u8; 3], data: &[u8]) -> Vec<u8> {
    let mut b = oui.to_vec();
    b.extend_from_slice(data);
    ie(221, &b)
}

#[derive(Clone, Copy, PartialEq)]
enum Sec {
    Open,
    Wpa2,
    Trans,
    Wpa3,
    Ent,
    Ent3,
    Owe,
    Wep,
}

fn rsne(akms: &[u8], caps: u16) -> Vec<u8> {
    let mut b = vec![1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4];
    b.extend((akms.len() as u16).to_le_bytes());
    for a in akms {
        b.extend([0x00, 0x0f, 0xac, *a]);
    }
    b.extend(caps.to_le_bytes());
    ie(48, &b)
}

fn security(s: Sec) -> Vec<u8> {
    match s {
        Sec::Open | Sec::Wep => vec![],
        Sec::Wpa2 => rsne(&[2], 0x000c),
        Sec::Trans => rsne(&[2, 8], 0x008c),
        Sec::Wpa3 => [rsne(&[8, 24], 0x00cc), ie(244, &[0x20])].concat(),
        Sec::Ent => rsne(&[1, 3], 0x0080),
        Sec::Ent3 => rsne(&[5], 0x00c0),
        Sec::Owe => rsne(&[18], 0x00c0),
    }
}

struct Ap {
    bssid: &'static str,
    ssid: &'static str,
    freq: u32,
    width: u16,
    wgen: u8,
    sec: Sec,
    dbm: f32,
    util: Option<u8>,
    clients: u16,
    color: u8,
    name: Option<&'static str>,
    mld: Option<&'static str>,
    punct: u16,
    country: bool,
}

fn chan(freq: u32) -> u8 {
    wavers_core::chan::freq_to_chan(freq) as u8
}

fn ap_ies(a: &Ap) -> Vec<u8> {
    let band6 = a.freq >= 5925;
    let band24 = a.freq < 3000;
    let ch = chan(a.freq);
    let mut v = ie(0, a.ssid.as_bytes());
    if band24 {
        v.extend(ie(1, &[0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]));
        v.extend(ie(50, &[0x30, 0x48, 0x60, 0x6c]));
    } else {
        v.extend(ie(1, &[0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]));
    }
    v.extend(ie(3, &[ch]));
    v.extend(ie(5, &[0, if a.ssid.contains("IoT") { 3 } else { 1 }, 0, 0]));
    if a.country {
        if band6 {
            v.extend(ie(7, &[b'U', b'S', 4, 201, 131, 0, 1, 59, 30]));
        } else if band24 {
            v.extend(ie(7, &[b'U', b'S', b' ', 1, 11, 30]));
        } else {
            v.extend(ie(7, &[b'U', b'S', b' ', 36, 4, 23, 52, 4, 24, 100, 12, 24, 149, 5, 30]));
        }
    }
    if let Some(u) = a.util {
        let mut b = a.clients.to_le_bytes().to_vec();
        b.push(u);
        b.extend([0, 0]);
        v.extend(ie(11, &b));
    }
    v.extend(security(a.sec));
    v.extend(ie(70, &[0x73, 0, 0, 0, 0]));
    let mut ec = vec![0u8; 11];
    ec[2] = 0x08; // BSS transition (bit 19)
    v.extend(ie(127, &ec));
    v.extend(ie(54, &[0x4a, 0x7e, 0x01]).into_iter().filter(|_| a.sec == Sec::Ent || a.sec == Sec::Wpa3));
    // HT
    if a.wgen >= 4 && !band6 {
        let mut b = vec![if a.width >= 40 && !band24 { 0x6e } else { 0x6c }, 0x01, 0x17];
        let mut mcs = [0u8; 16];
        mcs[0] = 0xff;
        mcs[1] = 0xff;
        b.extend(mcs);
        b.extend([0u8; 7]);
        v.extend(ie(45, &b));
        let sec_off = if a.width >= 40 { if (ch / 4) % 2 == 1 || band24 { 1 } else { 3 } } else { 0 };
        let sec_off = if band24 && a.width >= 40 { 1 } else { sec_off };
        v.extend(ie(61, &[ch, sec_off | if a.width >= 40 { 4 } else { 0 }, 0, 0, 0, 0]));
    }
    // VHT (5 GHz)
    if a.wgen >= 5 && !band6 && !band24 {
        v.extend(ie(191, &[if a.width == 160 { 0x04 } else { 0 }, 0, 0, 0, 0xaa, 0xff, 0, 0, 0xaa, 0xff, 0, 0]));
        let (_, chans) = wavers_core::chan::bonded_block(wavers_core::chan::Band::G5, ch as u16, a.width, None);
        let first = *chans.first().unwrap_or(&(ch as u16));
        let last = *chans.last().unwrap_or(&(ch as u16));
        let centre = ((first + last) / 2) as u8;
        let w = if a.width >= 80 { 1 } else { 0 };
        let (s0, s1) = if a.width == 160 {
            let c80 = if ch as u16 - first < 16 { centre - 8 } else { centre + 8 };
            (c80, centre)
        } else {
            (centre, 0)
        };
        v.extend(ie(192, &[w, s0, s1, 0, 0]));
    }
    // HE
    if a.wgen >= 6 {
        let phy0 = if band24 {
            0x02
        } else if a.width >= 160 || band6 {
            0x0c
        } else {
            0x04
        };
        let mut b = vec![0x05, 0, 0x18, 0, 0, 0];
        let mut phy = [0u8; 11];
        phy[0] = phy0;
        b.extend(phy);
        b.extend([0xaa, 0xff, 0xaa, 0xff]);
        if phy0 & 0x08 != 0 {
            b.extend([0xfa, 0xff, 0xfa, 0xff]);
        }
        v.extend(ext(35, &b));
        let mut op = vec![0x00, 0x00, if band6 { 0x02 } else { 0x00 }, a.color, 0xfc, 0xff];
        if band6 {
            let (_, chans) = wavers_core::chan::bonded_block(wavers_core::chan::Band::G6, ch as u16, a.width.min(160), None);
            let c = ((chans[0] + chans[chans.len() - 1]) / 2) as u8;
            let (w, c0, c1) = match a.width.min(160) {
                20 => (0, ch, 0),
                40 => (1, c, 0),
                80 => (2, c, 0),
                _ => (3, if (ch as u16) < c as u16 { c - 8 } else { c + 8 }, c),
            };
            op.extend([ch, w | (if a.ssid.contains("Guest") { 2 } else { 0 }) << 3, c0, c1, 6]);
        }
        v.extend(ext(36, &op));
        v.extend(ext(39, &[0x01]));
    }
    // EHT
    if a.wgen >= 7 {
        let mut b = vec![0, 0];
        let mut phy = [0u8; 9];
        if a.width == 320 {
            phy[0] = 0x02;
        }
        b.extend(phy);
        let n = if band24 { 1 } else { 3 };
        for _ in 0..n {
            b.extend([0x44, 0x44, 0x22]);
        }
        v.extend(ext(108, &b));
        let w = match a.width {
            20 => 0,
            40 => 1,
            80 => 2,
            160 => 3,
            _ => 4,
        };
        let (_, chans) = wavers_core::chan::bonded_block(
            if band6 {
                wavers_core::chan::Band::G6
            } else if band24 {
                wavers_core::chan::Band::G2_4
            } else {
                wavers_core::chan::Band::G5
            },
            ch as u16,
            a.width,
            None,
        );
        let c = ((chans[0] + chans[chans.len() - 1]) / 2) as u8;
        let mut op = vec![if a.punct != 0 { 0x03 } else { 0x01 }, 0, 0, 0, 0, w, if a.width >= 160 { c.wrapping_sub(16) } else { c }, c];
        if a.punct != 0 {
            op.extend(a.punct.to_le_bytes());
        }
        v.extend(ext(106, &op));
        if let Some(m) = a.mld {
            let mac: MacAddr = m.parse().unwrap();
            let mut ml = vec![0xb0, 0x01, 0x0d];
            ml.extend(mac.0);
            ml.extend([0, 0, 0, 0, 0, 0]);
            v.extend(ext(107, &ml));
        }
    }
    if let Some(n) = a.name {
        // Cisco IE 133 device name
        let mut b = vec![0u8; 10];
        let mut f = n.as_bytes().to_vec();
        f.resize(16, 0);
        b.extend(f);
        b.extend([a.clients as u8, 0, 0, 0]);
        v.extend(ie(133, &b));
        v.extend(ie(150, &[0x00, 0x40, 0x96, 0x00, if band24 { 14 } else { 20 }, 0]));
    }
    // 5 GHz radios of the Cisco APs advertise their 6 GHz siblings in an RNR.
    if a.name.is_some() && !band6 && !band24 {
        let six: MacAddr = a.bssid.parse().unwrap();
        let mut o = six.0;
        o[5] = (o[5] & 0xf0) | 0x08;
        let mut b = vec![0x00, 13, 131, 37, 0];
        b.extend(o);
        b.extend([0, 0, 0, 0, 0x42, 0]);
        v.extend(ie(201, &b));
    }
    v.extend(vendor([0x00, 0x50, 0xf2], &[2, 1, 1, 0, 0, 3, 0xa4, 0, 0, 0x27, 0xa4, 0, 0, 0x42, 0x43, 0x5e, 0, 0x62, 0x32, 0x2f, 0]));
    if a.ssid == "Bean & Leaf Café" {
        v.extend(vendor([0x00, 0x18, 0x6e], &[1, 2]));
    }
    v
}

pub fn demo_fixture() -> Fixture {
    let aps = [
        // Cisco AP 3F-EAST: 2.4 + 5 + 6 GHz radios, 3 SSIDs per radio, Wi-Fi 7 MLD
        Ap {
            bssid: "e8:0a:b9:c7:22:40",
            ssid: "Contoso-Corp",
            freq: 2412,
            width: 20,
            wgen: 7,
            sec: Sec::Ent,
            dbm: -48.0,
            util: Some(90),
            clients: 14,
            color: 12,
            name: Some("HQ-3F-EAST"),
            mld: Some("ea:0a:b9:c7:22:40"),
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:22:41",
            ssid: "Contoso-Guest",
            freq: 2412,
            width: 20,
            wgen: 7,
            sec: Sec::Owe,
            dbm: -49.0,
            util: Some(90),
            clients: 6,
            color: 12,
            name: Some("HQ-3F-EAST"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:22:42",
            ssid: "Contoso-IoT",
            freq: 2412,
            width: 20,
            wgen: 7,
            sec: Sec::Wpa2,
            dbm: -50.0,
            util: Some(90),
            clients: 22,
            color: 12,
            name: Some("HQ-3F-EAST"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:22:4e",
            ssid: "Contoso-Corp",
            freq: 5745,
            width: 80,
            wgen: 7,
            sec: Sec::Ent,
            dbm: -45.0,
            util: Some(40),
            clients: 31,
            color: 21,
            name: Some("HQ-3F-EAST"),
            mld: Some("ea:0a:b9:c7:22:40"),
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:22:4d",
            ssid: "Contoso-Guest",
            freq: 5745,
            width: 80,
            wgen: 7,
            sec: Sec::Owe,
            dbm: -46.0,
            util: Some(40),
            clients: 9,
            color: 21,
            name: Some("HQ-3F-EAST"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:22:4c",
            ssid: "Contoso-IoT",
            freq: 5745,
            width: 80,
            wgen: 7,
            sec: Sec::Wpa2,
            dbm: -47.0,
            util: Some(40),
            clients: 3,
            color: 21,
            name: Some("HQ-3F-EAST"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:22:48",
            ssid: "Contoso-Corp",
            freq: 6135,
            width: 320,
            wgen: 7,
            sec: Sec::Ent3,
            dbm: -43.0,
            util: Some(12),
            clients: 8,
            color: 33,
            name: Some("HQ-3F-EAST"),
            mld: Some("ea:0a:b9:c7:22:40"),
            punct: 0x0004,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:22:49",
            ssid: "Contoso-Guest",
            freq: 6135,
            width: 320,
            wgen: 7,
            sec: Sec::Owe,
            dbm: -44.0,
            util: Some(12),
            clients: 2,
            color: 33,
            name: Some("HQ-3F-EAST"),
            mld: None,
            punct: 0x0004,
            country: true,
        },
        // Cisco AP 3F-WEST
        Ap {
            bssid: "e8:0a:b9:c7:23:80",
            ssid: "Contoso-Corp",
            freq: 2437,
            width: 20,
            wgen: 6,
            sec: Sec::Ent,
            dbm: -66.0,
            util: Some(55),
            clients: 7,
            color: 5,
            name: Some("HQ-3F-WEST"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:23:8e",
            ssid: "Contoso-Corp",
            freq: 5180,
            width: 80,
            wgen: 6,
            sec: Sec::Ent,
            dbm: -64.0,
            util: Some(35),
            clients: 12,
            color: 9,
            name: Some("HQ-3F-WEST"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:23:8d",
            ssid: "Contoso-Guest",
            freq: 5180,
            width: 80,
            wgen: 6,
            sec: Sec::Owe,
            dbm: -65.0,
            util: Some(35),
            clients: 4,
            color: 9,
            name: Some("HQ-3F-WEST"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:23:88",
            ssid: "Contoso-Corp",
            freq: 6375,
            width: 160,
            wgen: 6,
            sec: Sec::Ent3,
            dbm: -71.0,
            util: Some(4),
            clients: 1,
            color: 9,
            name: Some("HQ-3F-WEST"),
            mld: None,
            punct: 0,
            country: true,
        },
        // 2F lobby (Cisco), weaker
        Ap {
            bssid: "e8:0a:b9:c7:25:c0",
            ssid: "Contoso-Corp",
            freq: 2462,
            width: 20,
            wgen: 6,
            sec: Sec::Ent,
            dbm: -78.0,
            util: Some(48),
            clients: 3,
            color: 5,
            name: Some("HQ-2F-LOBBY"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:25:ce",
            ssid: "Contoso-Corp",
            freq: 5500,
            width: 160,
            wgen: 6,
            sec: Sec::Ent,
            dbm: -74.0,
            util: Some(20),
            clients: 5,
            color: 9,
            name: Some("HQ-2F-LOBBY"),
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "e8:0a:b9:c7:25:c8",
            ssid: "Contoso-Corp",
            freq: 6455,
            width: 80,
            wgen: 6,
            sec: Sec::Ent3,
            dbm: -80.0,
            util: None,
            clients: 0,
            color: 17,
            name: Some("HQ-2F-LOBBY"),
            mld: None,
            punct: 0,
            country: true,
        },
        // Café downstairs (Meraki), open
        Ap {
            bssid: "9c:e3:30:4a:10:2c",
            ssid: "Bean & Leaf Café",
            freq: 5220,
            width: 40,
            wgen: 6,
            sec: Sec::Open,
            dbm: -52.0,
            util: Some(66),
            clients: 18,
            color: 2,
            name: None,
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "9c:e3:30:4a:10:21",
            ssid: "Bean & Leaf Café",
            freq: 2437,
            width: 40,
            wgen: 6,
            sec: Sec::Open,
            dbm: -58.0,
            util: Some(71),
            clients: 25,
            color: 2,
            name: None,
            mld: None,
            punct: 0,
            country: true,
        },
        // Studio (Ubiquiti), WPA2/WPA3 transition
        Ap {
            bssid: "f0:9f:c2:2b:77:10",
            ssid: "Fabrikam-Studio",
            freq: 5785,
            width: 80,
            wgen: 6,
            sec: Sec::Trans,
            dbm: -55.0,
            util: Some(22),
            clients: 6,
            color: 9,
            name: None,
            mld: None,
            punct: 0,
            country: false,
        },
        Ap {
            bssid: "f0:9f:c2:2b:77:11",
            ssid: "Fabrikam-Studio",
            freq: 6615,
            width: 160,
            wgen: 6,
            sec: Sec::Wpa3,
            dbm: -60.0,
            util: Some(8),
            clients: 2,
            color: 14,
            name: None,
            mld: None,
            punct: 0,
            country: false,
        },
        // Home routers in neighbouring flats
        Ap {
            bssid: "00:26:18:4e:12:a8",
            ssid: "ASUS_RT-BE96U",
            freq: 6935,
            width: 320,
            wgen: 7,
            sec: Sec::Wpa3,
            dbm: -62.0,
            util: None,
            clients: 0,
            color: 40,
            name: None,
            mld: Some("02:26:18:4e:12:a8"),
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "00:26:18:4e:12:a4",
            ssid: "ASUS_RT-BE96U",
            freq: 5300,
            width: 80,
            wgen: 7,
            sec: Sec::Trans,
            dbm: -68.0,
            util: None,
            clients: 0,
            color: 40,
            name: None,
            mld: Some("02:26:18:4e:12:a8"),
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "14:02:ec:8f:31:b0",
            ssid: "Northwind-Staff",
            freq: 6295,
            width: 160,
            wgen: 6,
            sec: Sec::Wpa3,
            dbm: -63.0,
            util: Some(30),
            clients: 11,
            color: 21,
            name: None,
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "14:02:ec:8f:31:a0",
            ssid: "Northwind-Staff",
            freq: 5260,
            width: 40,
            wgen: 6,
            sec: Sec::Trans,
            dbm: -70.0,
            util: Some(25),
            clients: 4,
            color: 21,
            name: None,
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "3c:a6:2f:19:5a:70",
            ssid: "FRITZ!Box 7590",
            freq: 5240,
            width: 80,
            wgen: 5,
            sec: Sec::Wpa2,
            dbm: -73.0,
            util: Some(14),
            clients: 3,
            color: 0,
            name: None,
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "3c:a6:2f:19:5a:6e",
            ssid: "FRITZ!Box 7590",
            freq: 2422,
            width: 20,
            wgen: 4,
            sec: Sec::Wpa2,
            dbm: -72.0,
            util: Some(60),
            clients: 5,
            color: 0,
            name: None,
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "a0:40:a0:11:c4:00",
            ssid: "NETGEAR42",
            freq: 5660,
            width: 80,
            wgen: 5,
            sec: Sec::Wpa2,
            dbm: -77.0,
            util: None,
            clients: 0,
            color: 0,
            name: None,
            mld: None,
            punct: 0,
            country: false,
        },
        Ap {
            bssid: "a2:40:a0:11:c4:01",
            ssid: "NETGEAR42-Guest",
            freq: 2442,
            width: 20,
            wgen: 4,
            sec: Sec::Wpa2,
            dbm: -84.0,
            util: None,
            clients: 0,
            color: 0,
            name: None,
            mld: None,
            punct: 0,
            country: false,
        },
        Ap {
            bssid: "c4:e9:84:a9:01:5e",
            ssid: "TP-Link_9E2C",
            freq: 2452,
            width: 40,
            wgen: 4,
            sec: Sec::Wpa2,
            dbm: -76.0,
            util: None,
            clients: 0,
            color: 0,
            name: None,
            mld: None,
            punct: 0,
            country: false,
        },
        Ap {
            bssid: "b4:fb:e4:77:31:90",
            ssid: "Woodgrove-BYOD",
            freq: 5580,
            width: 20,
            wgen: 6,
            sec: Sec::Ent3,
            dbm: -79.0,
            util: Some(10),
            clients: 2,
            color: 9,
            name: None,
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "b4:fb:e4:77:31:91",
            ssid: "",
            freq: 5580,
            width: 20,
            wgen: 6,
            sec: Sec::Wpa2,
            dbm: -79.0,
            util: Some(10),
            clients: 0,
            color: 9,
            name: None,
            mld: None,
            punct: 0,
            country: true,
        },
        Ap {
            bssid: "50:c7:bf:aa:01:02",
            ssid: "printer-setup",
            freq: 2412,
            width: 20,
            wgen: 4,
            sec: Sec::Wep,
            dbm: -81.0,
            util: None,
            clients: 0,
            color: 0,
            name: None,
            mld: None,
            punct: 0,
            country: false,
        },
    ];

    let iface = IfaceInfo {
        ifindex: 3,
        name: "wlan0".into(),
        mac: Some("02:00:5e:10:00:01".parse().unwrap()),
        wiphy: Some(0),
        iftype: IfaceType::Station,
        freq_mhz: Some(6135),
        width_mhz: Some(320),
        center1_mhz: Some(6105),
        center2_mhz: None,
        ssid: Some(b"Contoso-Corp".to_vec()),
        tx_power_mbm: Some(2000),
    };

    let mut frames = Vec::new();
    for f in 0..20u32 {
        let mut bss = Vec::new();
        for (i, a) in aps.iter().enumerate() {
            // Gentle deterministic signal wander; one AP drops out mid-way to show linger.
            if a.ssid == "NETGEAR42-Guest" && (8..14).contains(&f) {
                continue;
            }
            let wobble = (((f as f32) * 0.7 + i as f32 * 1.3).sin() * 2.5).round();
            let dbm = a.dbm + wobble;
            let mut cap: u16 = 0x0001;
            if a.sec != Sec::Open {
                cap |= 0x0010;
            }
            let ies = ap_ies(a);
            bss.push(RawBss {
                bssid: a.bssid.parse().unwrap(),
                freq_mhz: a.freq,
                freq_offset_khz: None,
                signal_mbm: Some((dbm * 100.0) as i32),
                signal_unspec: None,
                seen_ms_ago: Some(200 + (i as u32 * 97) % 1800),
                last_seen_boottime_ns: None,
                tsf: Some(1_000_000 * f as u64),
                beacon_tsf: None,
                beacon_interval: Some(if a.ssid.starts_with("printer") { 200 } else { 100 }),
                capability: Some(cap),
                status: (a.bssid == "e8:0a:b9:c7:22:48").then_some(BssStatus::Associated),
                presp_data: false,
                chain_signal: vec![],
                mld_addr: None,
                mlo_link_id: None,
                ies,
                beacon_ies: vec![],
            });
        }
        let station = RawStation {
            mac: "e8:0a:b9:c7:22:48".parse().unwrap(),
            inactive_ms: Some(10),
            rx_bytes: Some(1_200_000_000 + f as u64 * 9_000_000),
            tx_bytes: Some(300_000_000 + f as u64 * 2_000_000),
            rx_packets: Some(900_000 + f * 7000),
            tx_packets: Some(400_000 + f * 3000),
            tx_retries: Some(20_000 + f * 150),
            tx_failed: Some(120 + f),
            rx_drop_misc: Some(42),
            signal_dbm: Some(-43 + ((f as f32 * 0.7).sin() * 2.0) as i8),
            signal_avg_dbm: Some(-43),
            chain_signal: vec![-45, -47],
            chain_signal_avg: vec![-45, -46],
            beacon_signal_avg_dbm: Some(-44),
            tx_rate: Some(RateInfo {
                bitrate_100k: Some(57646),
                eht_mcs: Some(13),
                eht_nss: Some(2),
                eht_gi: Some(0),
                width_mhz: Some(320),
                ..Default::default()
            }),
            rx_rate: Some(RateInfo {
                bitrate_100k: Some(48038),
                eht_mcs: Some(12),
                eht_nss: Some(2),
                eht_gi: Some(0),
                width_mhz: Some(320),
                ..Default::default()
            }),
            connected_s: Some(3600 + f * 2),
            expected_throughput_kbps: Some(2_400_000),
            beacon_loss: Some(0),
            dtim_period: Some(1),
            beacon_interval: Some(100),
        };
        let survey = vec![RawSurvey {
            freq_mhz: 6135,
            noise_dbm: Some(-95),
            in_use: true,
            active_ms: Some(1_000_000 + f as u64 * 2000),
            busy_ms: Some(150_000 + f as u64 * 420),
            ..Default::default()
        }];
        frames.push(Frame { t_ms: f as u64 * 2000, iface: iface.clone(), bss, station: Some(station), survey });
    }
    let mut fx = Fixture::new(frames);
    fx.note = "Synthetic demo scene (cargo xtask gen-demo)".into();
    fx.driver = "demo".into();
    fx
}
