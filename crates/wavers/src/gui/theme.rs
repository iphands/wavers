//! Colours (WaveScope palette) and visuals.

use egui::Color32;
use wavers_core::chan::{Band, SignalZone, signal_zone};
use wavers_core::model::WifiGen;

pub const fn hex(c: u32) -> Color32 {
    Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

pub const SSID_COLORS: [Color32; 20] = [
    hex(0x4FC3F7),
    hex(0x81C784),
    hex(0xFFB74D),
    hex(0xE57373),
    hex(0xCE93D8),
    hex(0x4DB6AC),
    hex(0xF06292),
    hex(0xAED581),
    hex(0xFFD54F),
    hex(0x4DD0E1),
    hex(0xFF8A65),
    hex(0xA5D6A7),
    hex(0x90CAF9),
    hex(0xFFCC80),
    hex(0xEF9A9A),
    hex(0x80CBC4),
    hex(0x9FA8DA),
    hex(0xF48FB1),
    hex(0xB0BEC5),
    hex(0xFFF176),
];
pub const HIDDEN_GREY: Color32 = hex(0x888888);
pub const DFS_FILL: Color32 = hex(0xa952bd);
pub const DFS_AXIS: Color32 = hex(0x64b5f6);
pub const LINGER_DIM: Color32 = hex(0x4a5a72);
pub const AMBER: Color32 = hex(0xffb300);
pub const OK_GREEN: Color32 = hex(0x4caf50);
pub const BAD_RED: Color32 = hex(0xef5350);
pub const WPA2_BLUE: Color32 = hex(0x64b5f6);

pub fn signal_color(dbm: f32) -> Color32 {
    match signal_zone(dbm) {
        SignalZone::Excellent => hex(0x4caf50),
        SignalZone::Good => hex(0x8bc34a),
        SignalZone::Fair => hex(0xffc107),
        SignalZone::Weak => hex(0xff9800),
        SignalZone::Poor => hex(0xf44336),
    }
}

pub fn gen_color(g: WifiGen, dark: bool) -> Color32 {
    let c = match g {
        WifiGen::Wifi7 => hex(0x6A1B9A),
        WifiGen::Wifi6E => hex(0xAD1457),
        WifiGen::Wifi6 => hex(0x1565C0),
        WifiGen::Wifi5 => hex(0x00695C),
        WifiGen::Wifi4 => hex(0x2E7D32),
    };
    if dark { lighten(c, 0.45) } else { c }
}

pub fn util_color(pct: u8) -> Color32 {
    match pct {
        75.. => hex(0xf44336),
        50..=74 => hex(0xff9800),
        25..=49 => hex(0xffc107),
        _ => hex(0x4caf50),
    }
}

/// Security label colour: red for open/WEP/WPA1, green for WPA3/OWE.
pub fn security_color(label: &str) -> Option<Color32> {
    if label.starts_with("Open") || label == "WEP" || label.starts_with("WPA (") || label == "WPA" {
        Some(BAD_RED)
    } else if label.starts_with("WPA3") || label == "OWE" {
        Some(OK_GREEN)
    } else {
        None
    }
}

pub fn lighten(c: Color32, t: f32) -> Color32 {
    let f = |x: u8| (x as f32 + (255.0 - x as f32) * t) as u8;
    Color32::from_rgb(f(c.r()), f(c.g()), f(c.b()))
}

pub fn darken(c: Color32, t: f32) -> Color32 {
    let f = |x: u8| (x as f32 * (1.0 - t)) as u8;
    Color32::from_rgb(f(c.r()), f(c.g()), f(c.b()))
}

/// U-NII sub-band colour for a primary channel.
pub fn unii_chan_color(band: Band, ch: u16) -> Color32 {
    match band {
        Band::G2_4 => hex(0x8a9bb0),
        Band::G5 => match ch {
            ..=48 => hex(0x81c995),
            52..=64 => hex(0x64b5f6),
            100..=144 => hex(0xffcc80),
            149..=165 => hex(0xa5d6a7),
            _ => hex(0xef9a9a),
        },
        Band::G6 => match ch {
            ..=93 => hex(0x81c995),
            94..=114 => hex(0x64b5f6),
            115..=186 => hex(0xffcc80),
            _ => hex(0xef9a9a),
        },
    }
}

/// (lo MHz, hi MHz, colour, name) sub-band headers per band.
pub fn subbands(band: Band) -> &'static [(f64, f64, Color32, &'static str)] {
    const B24: &[(f64, f64, Color32, &str)] = &[(2400.0, 2500.0, hex(0x8a9bb0), "ISM")];
    const B5: &[(f64, f64, Color32, &str)] = &[
        (5150.0, 5250.0, hex(0x81c995), "U-NII-1"),
        (5250.0, 5350.0, hex(0x64b5f6), "U-NII-2A"),
        (5470.0, 5730.0, hex(0xffcc80), "U-NII-2C"),
        (5730.0, 5850.0, hex(0xa5d6a7), "U-NII-3"),
        (5850.0, 5925.0, hex(0xef9a9a), "U-NII-4"),
    ];
    const B6: &[(f64, f64, Color32, &str)] = &[
        (5925.0, 6425.0, hex(0x81c995), "U-NII-5"),
        (6425.0, 6525.0, hex(0x64b5f6), "U-NII-6"),
        (6525.0, 6875.0, hex(0xffcc80), "U-NII-7"),
        (6875.0, 7125.0, hex(0xef9a9a), "U-NII-8"),
    ];
    match band {
        Band::G2_4 => B24,
        Band::G5 => B5,
        Band::G6 => B6,
    }
}

pub struct GraphColors {
    pub bg: Color32,
    pub axis: Color32,
    pub grid: Color32,
}

pub fn graph_colors(dark: bool) -> GraphColors {
    if dark {
        GraphColors { bg: hex(0x0d1117), axis: hex(0x8a96b0), grid: Color32::from_rgba_unmultiplied(138, 150, 176, 28) }
    } else {
        GraphColors { bg: hex(0xf0f4f8), axis: hex(0x445566), grid: Color32::from_rgba_unmultiplied(68, 85, 102, 30) }
    }
}

pub fn with_alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// Small deterministic hue for vendor monogram chips.
pub fn vendor_chip_color(name: &str) -> Color32 {
    let h = name.bytes().fold(2166136261u32, |h, b| (h ^ b as u32).wrapping_mul(16777619));
    SSID_COLORS[(h % SSID_COLORS.len() as u32) as usize]
}
