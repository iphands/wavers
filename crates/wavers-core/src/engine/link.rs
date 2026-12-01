//! Link telemetry for our own association: station counters → LinkTelemetry,
//! channel busy % from survey counter deltas, TX retry/fail rate deltas.

use std::collections::HashMap;

use crate::backend::{RateInfo, RawStation, RawSurvey};
use crate::model::{LinkTelemetry, MacAddr};

/// "HE · MCS 11 · NSS 2 · GI 0.8 µs · DCM 0 · 80 MHz"
pub fn rate_phy_label(r: &RateInfo) -> String {
    let gi = |g: u8| match g {
        0 => "0.8 µs".to_string(),
        1 => "1.6 µs".to_string(),
        2 => "3.2 µs".to_string(),
        n => n.to_string(),
    };
    let mut p: Vec<String> = Vec::new();
    if let Some(m) = r.eht_mcs {
        p.push("EHT".into());
        p.push(format!("MCS {m}"));
        p.extend(r.eht_nss.map(|n| format!("NSS {n}")));
        p.extend(r.eht_gi.map(|g| format!("GI {}", gi(g))));
    } else if let Some(m) = r.he_mcs {
        p.push("HE".into());
        p.push(format!("MCS {m}"));
        p.extend(r.he_nss.map(|n| format!("NSS {n}")));
        p.extend(r.he_gi.map(|g| format!("GI {}", gi(g))));
        p.extend(r.he_dcm.map(|d| format!("DCM {d}")));
    } else if let Some(m) = r.vht_mcs {
        p.push("VHT".into());
        p.push(format!("MCS {m}"));
        p.extend(r.vht_nss.map(|n| format!("NSS {n}")));
        if r.short_gi {
            p.push("GI 0.4 µs".into());
        }
    } else if let Some(m) = r.ht_mcs {
        p.push("HT".into());
        p.push(format!("MCS {m}"));
        if r.short_gi {
            p.push("GI 0.4 µs".into());
        }
    }
    p.extend(r.width_mhz.map(|w| format!("{w} MHz")));
    p.join(" \u{00b7} ")
}

/// Per-(iface, freq) previous survey sample → busy % over the last interval.
#[derive(Default)]
pub struct SurveyTracker {
    prev: HashMap<(String, u32), (u64, u64)>,
}

impl SurveyTracker {
    pub fn busy_pct(&mut self, iface: &str, s: &RawSurvey) -> Option<f32> {
        let (active, busy) = (s.active_ms?, s.busy_ms?);
        let prev = self.prev.insert((iface.to_string(), s.freq_mhz), (active, busy));
        if let Some((pa, pb)) = prev
            && active > pa
            && busy >= pb
            && busy - pb <= active - pa
        {
            return Some((busy - pb) as f32 / (active - pa) as f32 * 100.0);
        }
        (active > 0).then(|| busy as f32 / active as f32 * 100.0)
    }
}

/// Previous TX counters per BSSID → retry / fail rate over the last interval.
#[derive(Default)]
pub struct CounterTracker {
    prev: HashMap<MacAddr, (u32, u32, u32)>,
}

impl CounterTracker {
    pub fn rates(&mut self, bssid: MacAddr, pkts: Option<u32>, retries: Option<u32>, failed: Option<u32>) -> (Option<f32>, Option<f32>) {
        let (Some(p), Some(r), Some(f)) = (pkts, retries, failed) else { return (None, None) };
        let prev = self.prev.insert(bssid, (p, r, f));
        if let Some((pp, pr, pf)) = prev
            && p > pp
            && r >= pr
            && f >= pf
        {
            let dp = (p - pp) as f32;
            return (Some((r - pr) as f32 / dp * 100.0), Some((f - pf) as f32 / dp * 100.0));
        }
        (None, None)
    }
}

pub fn build_telemetry(
    iface: &str,
    st: &RawStation,
    survey: &[RawSurvey],
    freq_mhz: u32,
    surveys: &mut SurveyTracker,
    counters: &mut CounterTracker,
) -> LinkTelemetry {
    let srv = survey.iter().find(|s| s.in_use).or_else(|| survey.iter().find(|s| s.freq_mhz == freq_mhz));
    let noise = srv.and_then(|s| s.noise_dbm);
    let busy = srv.and_then(|s| surveys.busy_pct(iface, s));
    let (retry, fail) = counters.rates(st.mac, st.tx_packets, st.tx_retries, st.tx_failed);
    let signal = st.signal_dbm.or(st.signal_avg_dbm);
    LinkTelemetry {
        signal_dbm: st.signal_dbm,
        signal_avg_dbm: st.signal_avg_dbm,
        chain_signal: st.chain_signal.clone(),
        chain_signal_avg: st.chain_signal_avg.clone(),
        tx_bitrate_mbps: st.tx_rate.as_ref().and_then(|r| r.bitrate_100k).map(|b| b as f32 / 10.0),
        rx_bitrate_mbps: st.rx_rate.as_ref().and_then(|r| r.bitrate_100k).map(|b| b as f32 / 10.0),
        tx_phy: st.tx_rate.as_ref().map(rate_phy_label).unwrap_or_default(),
        rx_phy: st.rx_rate.as_ref().map(rate_phy_label).unwrap_or_default(),
        tx_packets: st.tx_packets,
        rx_packets: st.rx_packets,
        tx_bytes: st.tx_bytes,
        rx_bytes: st.rx_bytes,
        tx_retries: st.tx_retries,
        tx_failed: st.tx_failed,
        rx_drop_misc: st.rx_drop_misc,
        tx_retry_rate_pct: retry,
        tx_fail_rate_pct: fail,
        inactive_ms: st.inactive_ms,
        connected_s: st.connected_s,
        expected_throughput_mbps: st.expected_throughput_kbps.map(|k| k as f32 / 1000.0),
        beacon_loss: st.beacon_loss,
        dtim_period: st.dtim_period,
        beacon_interval: st.beacon_interval,
        noise_dbm: noise,
        snr_db: match (signal, noise) {
            (Some(s), Some(n)) => Some(s as f32 - n as f32),
            _ => None,
        },
        channel_busy_pct: busy,
        iface: iface.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phy_label() {
        let r = RateInfo { he_mcs: Some(11), he_nss: Some(2), he_gi: Some(0), he_dcm: Some(0), width_mhz: Some(80), ..Default::default() };
        assert_eq!(rate_phy_label(&r), "HE \u{b7} MCS 11 \u{b7} NSS 2 \u{b7} GI 0.8 µs \u{b7} DCM 0 \u{b7} 80 MHz");
    }

    #[test]
    fn survey_deltas_and_counter_reset() {
        let mut t = SurveyTracker::default();
        let s = |a, b| RawSurvey { freq_mhz: 5180, active_ms: Some(a), busy_ms: Some(b), ..Default::default() };
        assert_eq!(t.busy_pct("w", &s(1000, 100)), Some(10.0));
        assert_eq!(t.busy_pct("w", &s(2000, 600)), Some(50.0));
        assert_eq!(t.busy_pct("w", &s(100, 50)), Some(50.0)); // reset → lifetime
    }

    #[test]
    fn retry_rates() {
        let mut c = CounterTracker::default();
        let m = MacAddr::default();
        assert_eq!(c.rates(m, Some(100), Some(10), Some(0)), (None, None));
        assert_eq!(c.rates(m, Some(200), Some(30), Some(5)), (Some(20.0), Some(5.0)));
    }
}
