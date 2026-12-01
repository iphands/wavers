//! Scan backends: sources of *raw* scan data (BSS entries with undecoded IE
//! bytes, station and survey counters). Decoding happens above this layer.

pub mod nl80211;
pub mod replay;

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::MacAddr;

/// What role a wireless interface has.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IfaceType {
    Station,
    Ap,
    Monitor,
    Adhoc,
    Mesh,
    P2p,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceInfo {
    pub ifindex: u32,
    pub name: String,
    pub mac: Option<MacAddr>,
    pub wiphy: Option<u32>,
    pub iftype: IfaceType,
    /// Operating frequency when the interface is on a channel.
    pub freq_mhz: Option<u32>,
    /// Operating channel width in MHz (0 = 20 MHz non-HT).
    pub width_mhz: Option<u32>,
    pub center1_mhz: Option<u32>,
    pub center2_mhz: Option<u32>,
    /// SSID the interface is associated with, raw bytes.
    #[serde(with = "hexbytes::opt")]
    pub ssid: Option<Vec<u8>>,
    pub tx_power_mbm: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BssStatus {
    Authenticated,
    Associated,
    IbssJoined,
}

/// One entry of the kernel's cfg80211 BSS table.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RawBss {
    pub bssid: MacAddr,
    pub freq_mhz: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freq_offset_khz: Option<u32>,
    /// Signal in mBm (dBm * 100), when the driver reports calibrated signal.
    pub signal_mbm: Option<i32>,
    /// Signal on an unspecified 0..100 scale (drivers without dBm).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_unspec: Option<u8>,
    pub seen_ms_ago: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_boottime_ns: Option<u64>,
    pub tsf: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_tsf: Option<u64>,
    pub beacon_interval: Option<u16>,
    pub capability: Option<u16>,
    pub status: Option<BssStatus>,
    /// `NL80211_BSS_PRESP_DATA`: `ies` came from a probe response.
    #[serde(default)]
    pub presp_data: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_signal: Vec<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mld_addr: Option<MacAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlo_link_id: Option<u8>,
    /// `NL80211_BSS_INFORMATION_ELEMENTS`: the most recent IE set (probe
    /// response if one was received, else beacon).
    #[serde(with = "hexbytes")]
    pub ies: Vec<u8>,
    /// `NL80211_BSS_BEACON_IES`: IEs from the last beacon.
    #[serde(with = "hexbytes", default)]
    pub beacon_ies: Vec<u8>,
}

impl RawBss {
    pub fn associated(&self) -> bool {
        matches!(self.status, Some(BssStatus::Associated) | Some(BssStatus::IbssJoined))
    }
}

/// PHY rate description from `NL80211_STA_INFO_{TX,RX}_BITRATE`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateInfo {
    /// Total bitrate in units of 100 kbit/s.
    pub bitrate_100k: Option<u32>,
    pub ht_mcs: Option<u8>,
    pub vht_mcs: Option<u8>,
    pub vht_nss: Option<u8>,
    pub he_mcs: Option<u8>,
    pub he_nss: Option<u8>,
    /// 0 = 0.8 µs, 1 = 1.6 µs, 2 = 3.2 µs.
    pub he_gi: Option<u8>,
    pub he_dcm: Option<u8>,
    pub eht_mcs: Option<u8>,
    pub eht_nss: Option<u8>,
    pub eht_gi: Option<u8>,
    pub width_mhz: Option<u32>,
    #[serde(default)]
    pub short_gi: bool,
}

/// Link statistics for the station entry of the AP we are associated to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawStation {
    pub mac: MacAddr,
    pub inactive_ms: Option<u32>,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub rx_packets: Option<u32>,
    pub tx_packets: Option<u32>,
    pub tx_retries: Option<u32>,
    pub tx_failed: Option<u32>,
    pub rx_drop_misc: Option<u64>,
    pub signal_dbm: Option<i8>,
    pub signal_avg_dbm: Option<i8>,
    #[serde(default)]
    pub chain_signal: Vec<i8>,
    #[serde(default)]
    pub chain_signal_avg: Vec<i8>,
    pub beacon_signal_avg_dbm: Option<i8>,
    pub tx_rate: Option<RateInfo>,
    pub rx_rate: Option<RateInfo>,
    pub connected_s: Option<u32>,
    pub expected_throughput_kbps: Option<u32>,
    pub beacon_loss: Option<u32>,
    pub dtim_period: Option<u8>,
    pub beacon_interval: Option<u16>,
}

/// One channel's survey counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawSurvey {
    pub freq_mhz: u32,
    pub noise_dbm: Option<i8>,
    #[serde(default)]
    pub in_use: bool,
    pub active_ms: Option<u64>,
    pub busy_ms: Option<u64>,
    pub ext_busy_ms: Option<u64>,
    pub rx_ms: Option<u64>,
    pub tx_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TriggerOutcome {
    /// Triggered directly over nl80211 (we have CAP_NET_ADMIN).
    Nl80211,
    /// Delegated to NetworkManager (`nmcli dev wifi rescan`), running in the background.
    Nmcli,
    /// No way to trigger; we rely on scans the system does on its own.
    Unavailable(String),
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("netlink: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, BackendError>;

/// A source of raw scan data. Implementations: [`nl80211::Nl80211Backend`]
/// (live kernel) and [`replay::ReplayBackend`] (recorded fixtures).
pub trait ScanBackend: Send {
    fn interfaces(&mut self) -> Result<Vec<IfaceInfo>>;
    fn scan_dump(&mut self, ifindex: u32) -> Result<Vec<RawBss>>;
    /// Station entry for `bssid` on `ifindex` (our association), if any.
    fn station(&mut self, ifindex: u32, bssid: MacAddr) -> Result<Option<RawStation>>;
    fn survey(&mut self, ifindex: u32) -> Result<Vec<RawSurvey>>;
    fn trigger_scan(&mut self, iface: &IfaceInfo) -> Result<TriggerOutcome>;
    /// Called once per engine cycle before any dump; replay backends use it
    /// to advance to the next recorded frame.
    fn begin_cycle(&mut self) {}
    /// Human-readable source name for the status bar.
    fn name(&self) -> String;
    /// Minimum interval between rescan triggers.
    fn rescan_min_interval(&self) -> Duration {
        Duration::from_secs(10)
    }
}

/// Serde helper: `Vec<u8>` as a lower-case hex string.
pub mod hexbytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        hex::decode(cleaned).map_err(serde::de::Error::custom)
    }

    pub mod opt {
        use serde::{Deserialize, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(b) => s.serialize_some(&hex::encode(b)),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
            Option::<String>::deserialize(d)?.map(|s| hex::decode(s).map_err(serde::de::Error::custom)).transpose()
        }
    }
}
