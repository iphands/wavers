//! Country element (7), IEEE 802.11-2024 9.4.2.8.

use serde::{Deserialize, Serialize};

/// Global operating class → BSS bandwidth in MHz (Annex E Table E-4).
pub fn op_class_bw(c: u8) -> Option<u16> {
    Some(match c {
        115 | 118 | 121 | 124 | 125 | 131 | 136 => 20,
        116 | 117 | 119 | 120 | 122 | 123 | 126 | 127 | 132 => 40,
        128 | 130 | 133 | 135 => 80,
        129 | 134 => 160,
        137 => 320,
        _ => return None,
    })
}

pub fn is_6ghz_op_class(c: u8) -> bool {
    (131..=137).contains(&c)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CountryEnv {
    Any,
    Indoor,
    Outdoor,
    NonCountry,
    /// Annex E table number (e.g. 4 for Table E-4 global operating classes).
    Table(u8),
    Other(u8),
}

impl CountryEnv {
    pub fn label(&self) -> String {
        match self {
            CountryEnv::Any => "Indoor/Outdoor".into(),
            CountryEnv::Indoor => "Indoor only".into(),
            CountryEnv::Outdoor => "Outdoor only".into(),
            CountryEnv::NonCountry => "Noncountry entity".into(),
            CountryEnv::Table(4) => "Global (Table E-4 operating classes)".into(),
            CountryEnv::Table(n) => format!("Operating classes, Table E-{n}"),
            CountryEnv::Other(b) => format!("Unknown (0x{b:02x})"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Triplet {
    /// Subband: first channel, number of channels, max transmit power (dBm).
    Subband { first: u8, count: u8, max_power_dbm: i8 },
    /// Operating extension: starts an Operating/Subband Sequence.
    OpClass { ext_id: u8, op_class: u8, coverage: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Country {
    /// Two-letter code (lossy for non-ASCII).
    pub code: String,
    pub env: CountryEnv,
    pub triplets: Vec<Triplet>,
}

impl Country {
    pub fn parse(body: &[u8]) -> Option<Self> {
        if body.len() < 3 {
            return None;
        }
        let code: String = body[..2].iter().map(|&b| if b.is_ascii_graphic() { b as char } else { '?' }).collect();
        let env = match body[2] {
            b' ' => CountryEnv::Any,
            b'I' => CountryEnv::Indoor,
            b'O' => CountryEnv::Outdoor,
            b'X' => CountryEnv::NonCountry,
            n @ 1..=31 => CountryEnv::Table(n),
            n => CountryEnv::Other(n),
        };
        let mut triplets = Vec::new();
        for t in body[3..].as_chunks::<3>().0 {
            if t[0] >= 201 {
                triplets.push(Triplet::OpClass { ext_id: t[0], op_class: t[1], coverage: t[2] });
            } else if t[0] == 0 && t[1] == 0 {
                continue; // padding
            } else {
                triplets.push(Triplet::Subband { first: t[0], count: t[1], max_power_dbm: t[2] as i8 });
            }
        }
        Some(Country { code, env, triplets })
    }

    /// Whether any operating-class triplet is present.
    pub fn has_op_class(&self) -> bool {
        self.triplets.iter().any(|t| matches!(t, Triplet::OpClass { .. }))
    }

    /// Power-limit runs `(first, last, power_dbm)`. Channel spacing inside a
    /// subband is 1 on 2.4 GHz, else the BSS bandwidth of the current
    /// operating class (20 MHz = 4 channel numbers outside a sequence).
    /// Adjacent runs with equal power merge only when contiguous.
    pub fn power_runs(&self, bss_is_24ghz: bool, bss_is_6ghz: bool) -> Vec<(u8, u16, i8)> {
        let mut runs: Vec<(u8, u16, i8, u16)> = Vec::new();
        let mut six = bss_is_6ghz;
        let mut class_bw: u16 = 20;
        for t in &self.triplets {
            match *t {
                Triplet::OpClass { op_class, .. } => {
                    six = is_6ghz_op_class(op_class);
                    class_bw = op_class_bw(op_class).unwrap_or(20);
                }
                Triplet::Subband { first, count, max_power_dbm } => {
                    let step: u16 = if bss_is_24ghz && !six { 1 } else { (class_bw / 5).max(4) };
                    let n = count.max(1) as u16;
                    let lo = first;
                    let hi = first as u16 + step * (n - 1);
                    if let Some(last) = runs.last_mut()
                        && last.2 == max_power_dbm
                        && last.3 == step
                        && lo as u16 == last.1 + step
                    {
                        last.1 = hi;
                        continue;
                    }
                    runs.push((lo, hi, max_power_dbm, step));
                }
            }
        }
        runs.into_iter().map(|(a, b, p, _)| (a, b, p)).collect()
    }

    /// e.g. "ch 36–64: 23 dBm; ch 100–140: 30 dBm" (en dash), as WaveScope prints.
    pub fn power_summary(&self, bss_is_24ghz: bool, bss_is_6ghz: bool) -> String {
        self.power_runs(bss_is_24ghz, bss_is_6ghz)
            .iter()
            .map(|&(lo, hi, p)| if lo as u16 == hi { format!("ch {lo}: {p} dBm") } else { format!("ch {lo}\u{2013}{hi}: {p} dBm") })
            .collect::<Vec<_>>()
            .join("; ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn five_ghz_runs_merge_only_when_contiguous() {
        let c = Country::parse(&[b'U', b'S', b' ', 36, 4, 23, 52, 4, 23, 100, 11, 30, 149, 5, 30]).unwrap();
        assert_eq!(c.power_summary(false, false), "ch 36\u{2013}64: 23 dBm; ch 100\u{2013}140: 30 dBm; ch 149\u{2013}165: 30 dBm");
    }

    #[test]
    fn two_four_uses_step_one() {
        let c = Country::parse(&[b'D', b'E', b' ', 1, 13, 20, 0, 0, 0]).unwrap();
        assert_eq!(c.power_summary(true, false), "ch 1\u{2013}13: 20 dBm");
    }

    #[test]
    fn six_ghz_op_class_131_and_133() {
        // US, Table E-4, op class 131 (20 MHz): ch 1 x 59 → 1–233; op class 133 (80 MHz) step 16
        let c = Country::parse(&[b'U', b'S', 4, 201, 131, 0, 1, 59, 30, 201, 133, 0, 7, 14, 30]).unwrap();
        assert_eq!(c.env.label(), "Global (Table E-4 operating classes)");
        assert_eq!(c.power_runs(false, true), vec![(1, 233, 30), (7, 215, 30)]);
    }
}
