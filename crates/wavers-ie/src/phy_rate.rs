//! Theoretical PHY rates (shortest guard interval), as WaveScope computes them.

/// MCS index → (coded bits per subcarrier, coding rate numerator/denominator).
const MCS_MOD: [(u32, u32, u32); 14] = [
    (1, 1, 2),
    (2, 1, 2),
    (2, 3, 4),
    (4, 1, 2),
    (4, 3, 4),
    (6, 2, 3),
    (6, 3, 4),
    (6, 5, 6),
    (8, 3, 4),
    (8, 5, 6),
    (10, 3, 4),
    (10, 5, 6),
    (12, 3, 4),
    (12, 5, 6),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhyFamily {
    Ht,
    Vht,
    He,
    Eht,
}

fn he_nsd(bw: u16) -> Option<f64> {
    Some(match bw {
        20 => 234.0,
        40 => 468.0,
        80 => 980.0,
        160 => 1960.0,
        320 => 3920.0,
        _ => return None,
    })
}

fn vht_nsd(bw: u16) -> Option<f64> {
    Some(match bw {
        20 => 52.0,
        40 => 108.0,
        80 => 234.0,
        160 => 468.0,
        _ => return None,
    })
}

/// Rate in Mbit/s for one MCS / NSS / bandwidth.
pub fn phy_rate_mbps(family: PhyFamily, bw_mhz: u16, nss: u8, mcs: u8) -> f64 {
    let Some(&(bits, num, den)) = MCS_MOD.get(mcs as usize) else { return 0.0 };
    if nss == 0 {
        return 0.0;
    }
    let per_sc = bits as f64 * num as f64 / den as f64 * nss as f64;
    match family {
        PhyFamily::He | PhyFamily::Eht => he_nsd(bw_mhz).map_or(0.0, |n| n * per_sc / 13.6),
        PhyFamily::Vht | PhyFamily::Ht => vht_nsd(bw_mhz).map_or(0.0, |n| n * per_sc / 3.6),
    }
}

pub fn best_rate(family: PhyFamily, bw_mhz: u16, pairs: &[(u8, u8)]) -> f64 {
    pairs.iter().map(|&(mcs, nss)| phy_rate_mbps(family, bw_mhz, nss, mcs)).fold(0.0, f64::max)
}

/// HT rate from the highest MCS index (0-31) and SGI.
pub fn ht_rate_mbps(bw_mhz: u16, max_index: u8, sgi: bool) -> f64 {
    let nss = (max_index / 8 + 1) as f64;
    let Some(&(bits, num, den)) = MCS_MOD.get((max_index % 8) as usize) else { return 0.0 };
    let nsd = if bw_mhz >= 40 { 108.0 } else { 52.0 };
    nsd * bits as f64 * num as f64 / den as f64 * nss / if sgi { 3.6 } else { 4.0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 0.05
    }

    #[test]
    fn known_rates() {
        assert!(close(phy_rate_mbps(PhyFamily::He, 80, 1, 11), 600.5));
        assert!(close(phy_rate_mbps(PhyFamily::Eht, 320, 1, 13), 2882.4));
        assert!(close(phy_rate_mbps(PhyFamily::Vht, 80, 1, 9), 433.3));
        assert!(close(ht_rate_mbps(40, 15, true), 300.0));
        assert!(close(ht_rate_mbps(20, 7, false), 65.0));
    }
}
