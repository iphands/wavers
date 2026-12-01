//! Live backend: reads the kernel's cfg80211 state over nl80211.
//!
//! Everything here is unprivileged except `TRIGGER_SCAN`, which needs
//! CAP_NET_ADMIN; without it we ask NetworkManager to rescan instead.

pub mod wire;

use std::io;
use std::process::{Command, Stdio};

use wire::{GenlSocket, Nla, nlas, push_nla};

use super::{BackendError, BssStatus, IfaceInfo, IfaceType, RateInfo, RawBss, RawStation, RawSurvey, Result, ScanBackend, TriggerOutcome};
use crate::model::MacAddr;

// Commands
const CMD_GET_INTERFACE: u8 = 5;
const CMD_GET_STATION: u8 = 17;
const CMD_GET_SCAN: u8 = 32;
const CMD_TRIGGER_SCAN: u8 = 33;
const CMD_GET_SURVEY: u8 = 50;

// Top-level attributes
const ATTR_WIPHY: u16 = 1;
const ATTR_IFINDEX: u16 = 3;
const ATTR_IFNAME: u16 = 4;
const ATTR_IFTYPE: u16 = 5;
const ATTR_MAC: u16 = 6;
const ATTR_STA_INFO: u16 = 21;
const ATTR_WIPHY_FREQ: u16 = 38;
const ATTR_BSS: u16 = 47;
const ATTR_SSID: u16 = 52;
const ATTR_SURVEY_INFO: u16 = 84;
const ATTR_WIPHY_TX_POWER_LEVEL: u16 = 98;
const ATTR_CHANNEL_WIDTH: u16 = 159;
const ATTR_CENTER_FREQ1: u16 = 160;
const ATTR_CENTER_FREQ2: u16 = 161;

// NL80211_BSS_*
const BSS_BSSID: u16 = 1;
const BSS_FREQUENCY: u16 = 2;
const BSS_TSF: u16 = 3;
const BSS_BEACON_INTERVAL: u16 = 4;
const BSS_CAPABILITY: u16 = 5;
const BSS_INFORMATION_ELEMENTS: u16 = 6;
const BSS_SIGNAL_MBM: u16 = 7;
const BSS_SIGNAL_UNSPEC: u16 = 8;
const BSS_STATUS: u16 = 9;
const BSS_SEEN_MS_AGO: u16 = 10;
const BSS_BEACON_IES: u16 = 11;
const BSS_BEACON_TSF: u16 = 13;
const BSS_PRESP_DATA: u16 = 14;
const BSS_LAST_SEEN_BOOTTIME: u16 = 15;
const BSS_CHAIN_SIGNAL: u16 = 19;
const BSS_FREQUENCY_OFFSET: u16 = 20;
const BSS_MLO_LINK_ID: u16 = 21;
const BSS_MLD_ADDR: u16 = 22;

// NL80211_STA_INFO_*
const STA_INACTIVE_TIME: u16 = 1;
const STA_RX_BYTES: u16 = 2;
const STA_TX_BYTES: u16 = 3;
const STA_SIGNAL: u16 = 7;
const STA_TX_BITRATE: u16 = 8;
const STA_RX_PACKETS: u16 = 9;
const STA_TX_PACKETS: u16 = 10;
const STA_TX_RETRIES: u16 = 11;
const STA_TX_FAILED: u16 = 12;
const STA_SIGNAL_AVG: u16 = 13;
const STA_RX_BITRATE: u16 = 14;
const STA_BSS_PARAM: u16 = 15;
const STA_CONNECTED_TIME: u16 = 16;
const STA_BEACON_LOSS: u16 = 18;
const STA_RX_BYTES64: u16 = 23;
const STA_TX_BYTES64: u16 = 24;
const STA_CHAIN_SIGNAL: u16 = 25;
const STA_CHAIN_SIGNAL_AVG: u16 = 26;
const STA_EXPECTED_THROUGHPUT: u16 = 27;
const STA_RX_DROP_MISC: u16 = 28;
const STA_BEACON_SIGNAL_AVG: u16 = 30;

// NL80211_STA_BSS_PARAM_*
const STA_BSS_PARAM_DTIM_PERIOD: u16 = 4;
const STA_BSS_PARAM_BEACON_INTERVAL: u16 = 5;

// NL80211_RATE_INFO_*
const RATE_BITRATE: u16 = 1;
const RATE_MCS: u16 = 2;
const RATE_40_MHZ: u16 = 3;
const RATE_SHORT_GI: u16 = 4;
const RATE_BITRATE32: u16 = 5;
const RATE_VHT_MCS: u16 = 6;
const RATE_VHT_NSS: u16 = 7;
const RATE_80_MHZ: u16 = 8;
const RATE_80P80_MHZ: u16 = 9;
const RATE_160_MHZ: u16 = 10;
const RATE_HE_MCS: u16 = 13;
const RATE_HE_NSS: u16 = 14;
const RATE_HE_GI: u16 = 15;
const RATE_HE_DCM: u16 = 16;
const RATE_320_MHZ: u16 = 18;
const RATE_EHT_MCS: u16 = 19;
const RATE_EHT_NSS: u16 = 20;
const RATE_EHT_GI: u16 = 21;

// NL80211_SURVEY_INFO_*
const SURVEY_FREQUENCY: u16 = 1;
const SURVEY_NOISE: u16 = 2;
const SURVEY_IN_USE: u16 = 3;
const SURVEY_TIME: u16 = 4;
const SURVEY_TIME_BUSY: u16 = 5;
const SURVEY_TIME_EXT_BUSY: u16 = 6;
const SURVEY_TIME_RX: u16 = 7;
const SURVEY_TIME_TX: u16 = 8;

pub struct Nl80211Backend {
    sock: GenlSocket,
    nmcli: Option<std::path::PathBuf>,
    /// Set once nl80211 TRIGGER_SCAN returned EPERM, so we stop retrying it.
    trigger_denied: bool,
}

impl Nl80211Backend {
    pub fn new() -> Result<Self> {
        let sock =
            GenlSocket::open("nl80211").map_err(|e| BackendError::Other(format!("cannot open nl80211 (is cfg80211 loaded?): {e}")))?;
        Ok(Self { sock, nmcli: find_binary("nmcli"), trigger_denied: false })
    }
}

fn ifindex_attr(ifindex: u32) -> Vec<u8> {
    let mut a = Vec::new();
    push_nla(&mut a, ATTR_IFINDEX, &ifindex.to_ne_bytes());
    a
}

fn width_code_mhz(code: u32) -> Option<u32> {
    Some(match code {
        0 | 1 => 20,
        2 => 40,
        3 => 80,
        4 | 5 => 160,
        6 => 5,
        7 => 10,
        13 => 320,
        _ => return None,
    })
}

fn parse_iftype(v: u32) -> IfaceType {
    match v {
        1 => IfaceType::Adhoc,
        2 => IfaceType::Station,
        3 => IfaceType::Ap,
        6 => IfaceType::Monitor,
        7 => IfaceType::Mesh,
        8..=10 => IfaceType::P2p,
        _ => IfaceType::Other,
    }
}

pub(crate) fn parse_interface(attrs: &[u8]) -> Option<IfaceInfo> {
    let mut i = IfaceInfo {
        ifindex: 0,
        name: String::new(),
        mac: None,
        wiphy: None,
        iftype: IfaceType::Other,
        freq_mhz: None,
        width_mhz: None,
        center1_mhz: None,
        center2_mhz: None,
        ssid: None,
        tx_power_mbm: None,
    };
    let mut have_index = false;
    for a in nlas(attrs) {
        match a.kind {
            ATTR_IFINDEX => {
                if let Some(v) = a.u32() {
                    i.ifindex = v;
                    have_index = true;
                }
            }
            ATTR_IFNAME => i.name = a.string(),
            ATTR_IFTYPE => i.iftype = a.u32().map(parse_iftype).unwrap_or(IfaceType::Other),
            ATTR_MAC => i.mac = MacAddr::from_slice(a.payload),
            ATTR_WIPHY => i.wiphy = a.u32(),
            ATTR_WIPHY_FREQ => i.freq_mhz = a.u32(),
            ATTR_CHANNEL_WIDTH => i.width_mhz = a.u32().and_then(width_code_mhz),
            ATTR_CENTER_FREQ1 => i.center1_mhz = a.u32(),
            ATTR_CENTER_FREQ2 => i.center2_mhz = a.u32(),
            ATTR_SSID => i.ssid = Some(a.payload.to_vec()),
            ATTR_WIPHY_TX_POWER_LEVEL => i.tx_power_mbm = a.u32(),
            _ => {}
        }
    }
    have_index.then_some(i)
}

/// Parse one GET_SCAN reply. Unknown or malformed attributes are skipped; a
/// BSS without a BSSID or frequency is dropped.
pub(crate) fn parse_bss(attrs: &[u8]) -> Option<RawBss> {
    let bss = nlas(attrs).find(|a| a.kind == ATTR_BSS)?;
    let mut bssid = None;
    let mut freq = None;
    let mut b = RawBss {
        bssid: MacAddr::default(),
        freq_mhz: 0,
        freq_offset_khz: None,
        signal_mbm: None,
        signal_unspec: None,
        seen_ms_ago: None,
        last_seen_boottime_ns: None,
        tsf: None,
        beacon_tsf: None,
        beacon_interval: None,
        capability: None,
        status: None,
        presp_data: false,
        chain_signal: Vec::new(),
        mld_addr: None,
        mlo_link_id: None,
        ies: Vec::new(),
        beacon_ies: Vec::new(),
    };
    for a in bss.nested() {
        match a.kind {
            BSS_BSSID => bssid = MacAddr::from_slice(a.payload),
            BSS_FREQUENCY => freq = a.u32(),
            BSS_FREQUENCY_OFFSET => b.freq_offset_khz = a.u32(),
            BSS_TSF => b.tsf = a.u64(),
            BSS_BEACON_TSF => b.beacon_tsf = a.u64(),
            BSS_BEACON_INTERVAL => b.beacon_interval = a.u16(),
            BSS_CAPABILITY => b.capability = a.u16(),
            BSS_INFORMATION_ELEMENTS => b.ies = a.payload.to_vec(),
            BSS_BEACON_IES => b.beacon_ies = a.payload.to_vec(),
            BSS_SIGNAL_MBM => b.signal_mbm = a.i32(),
            BSS_SIGNAL_UNSPEC => b.signal_unspec = a.u8(),
            BSS_STATUS => {
                b.status = match a.u32() {
                    Some(0) => Some(BssStatus::Authenticated),
                    Some(1) => Some(BssStatus::Associated),
                    Some(2) => Some(BssStatus::IbssJoined),
                    _ => None,
                }
            }
            BSS_SEEN_MS_AGO => b.seen_ms_ago = a.u32(),
            BSS_PRESP_DATA => b.presp_data = true,
            BSS_LAST_SEEN_BOOTTIME => b.last_seen_boottime_ns = a.u64(),
            BSS_CHAIN_SIGNAL => b.chain_signal = a.nested().filter_map(|c| c.i8()).collect(),
            BSS_MLO_LINK_ID => b.mlo_link_id = a.u8(),
            BSS_MLD_ADDR => b.mld_addr = MacAddr::from_slice(a.payload),
            _ => {}
        }
    }
    b.bssid = bssid?;
    b.freq_mhz = freq?;
    Some(b)
}

fn parse_rate(a: Nla<'_>) -> RateInfo {
    let mut r = RateInfo::default();
    for x in a.nested() {
        match x.kind {
            RATE_BITRATE => r.bitrate_100k = r.bitrate_100k.or(x.u16().map(u32::from)),
            RATE_BITRATE32 => r.bitrate_100k = x.u32(),
            RATE_MCS => r.ht_mcs = x.u8(),
            RATE_SHORT_GI => r.short_gi = true,
            RATE_VHT_MCS => r.vht_mcs = x.u8(),
            RATE_VHT_NSS => r.vht_nss = x.u8(),
            RATE_HE_MCS => r.he_mcs = x.u8(),
            RATE_HE_NSS => r.he_nss = x.u8(),
            RATE_HE_GI => r.he_gi = x.u8(),
            RATE_HE_DCM => r.he_dcm = x.u8(),
            RATE_EHT_MCS => r.eht_mcs = x.u8(),
            RATE_EHT_NSS => r.eht_nss = x.u8(),
            RATE_EHT_GI => r.eht_gi = x.u8(),
            RATE_40_MHZ => r.width_mhz = Some(40),
            RATE_80_MHZ => r.width_mhz = Some(80),
            RATE_80P80_MHZ | RATE_160_MHZ => r.width_mhz = Some(160),
            RATE_320_MHZ => r.width_mhz = Some(320),
            _ => {}
        }
    }
    if r.width_mhz.is_none() && (r.ht_mcs.is_some() || r.vht_mcs.is_some() || r.he_mcs.is_some() || r.eht_mcs.is_some()) {
        r.width_mhz = Some(20);
    }
    r
}

pub(crate) fn parse_station(attrs: &[u8]) -> Option<RawStation> {
    let mut s = RawStation::default();
    let mut mac = None;
    let mut info = None;
    for a in nlas(attrs) {
        match a.kind {
            ATTR_MAC => mac = MacAddr::from_slice(a.payload),
            ATTR_STA_INFO => info = Some(a),
            _ => {}
        }
    }
    s.mac = mac?;
    for a in info?.nested() {
        match a.kind {
            STA_INACTIVE_TIME => s.inactive_ms = a.u32(),
            STA_RX_BYTES => s.rx_bytes = s.rx_bytes.or(a.u32().map(u64::from)),
            STA_TX_BYTES => s.tx_bytes = s.tx_bytes.or(a.u32().map(u64::from)),
            STA_RX_BYTES64 => s.rx_bytes = a.u64(),
            STA_TX_BYTES64 => s.tx_bytes = a.u64(),
            STA_RX_PACKETS => s.rx_packets = a.u32(),
            STA_TX_PACKETS => s.tx_packets = a.u32(),
            STA_TX_RETRIES => s.tx_retries = a.u32(),
            STA_TX_FAILED => s.tx_failed = a.u32(),
            STA_RX_DROP_MISC => s.rx_drop_misc = a.uint(),
            STA_SIGNAL => s.signal_dbm = a.i8(),
            STA_SIGNAL_AVG => s.signal_avg_dbm = a.i8(),
            STA_BEACON_SIGNAL_AVG => s.beacon_signal_avg_dbm = a.i8(),
            STA_CHAIN_SIGNAL => s.chain_signal = a.nested().filter_map(|c| c.i8()).collect(),
            STA_CHAIN_SIGNAL_AVG => s.chain_signal_avg = a.nested().filter_map(|c| c.i8()).collect(),
            STA_TX_BITRATE => s.tx_rate = Some(parse_rate(a)),
            STA_RX_BITRATE => s.rx_rate = Some(parse_rate(a)),
            STA_CONNECTED_TIME => s.connected_s = a.u32(),
            STA_EXPECTED_THROUGHPUT => s.expected_throughput_kbps = a.u32(),
            STA_BEACON_LOSS => s.beacon_loss = a.u32(),
            STA_BSS_PARAM => {
                for p in a.nested() {
                    match p.kind {
                        STA_BSS_PARAM_DTIM_PERIOD => s.dtim_period = p.u8(),
                        STA_BSS_PARAM_BEACON_INTERVAL => s.beacon_interval = p.u16(),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Some(s)
}

pub(crate) fn parse_survey(attrs: &[u8]) -> Option<RawSurvey> {
    let info = nlas(attrs).find(|a| a.kind == ATTR_SURVEY_INFO)?;
    let mut s = RawSurvey::default();
    let mut freq = None;
    for a in info.nested() {
        match a.kind {
            SURVEY_FREQUENCY => freq = a.u32(),
            SURVEY_NOISE => s.noise_dbm = a.i8(),
            SURVEY_IN_USE => s.in_use = true,
            SURVEY_TIME => s.active_ms = a.uint(),
            SURVEY_TIME_BUSY => s.busy_ms = a.uint(),
            SURVEY_TIME_EXT_BUSY => s.ext_busy_ms = a.uint(),
            SURVEY_TIME_RX => s.rx_ms = a.uint(),
            SURVEY_TIME_TX => s.tx_ms = a.uint(),
            _ => {}
        }
    }
    s.freq_mhz = freq?;
    Some(s)
}

impl ScanBackend for Nl80211Backend {
    fn interfaces(&mut self) -> Result<Vec<IfaceInfo>> {
        let replies = self.sock.dump(CMD_GET_INTERFACE, &[])?;
        let mut v: Vec<IfaceInfo> = replies.iter().filter_map(|r| parse_interface(&r.attrs)).collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v.dedup_by_key(|i| i.ifindex);
        Ok(v)
    }

    fn scan_dump(&mut self, ifindex: u32) -> Result<Vec<RawBss>> {
        let replies = self.sock.dump(CMD_GET_SCAN, &ifindex_attr(ifindex))?;
        Ok(replies.iter().filter_map(|r| parse_bss(&r.attrs)).collect())
    }

    fn station(&mut self, ifindex: u32, bssid: MacAddr) -> Result<Option<RawStation>> {
        let replies = self.sock.dump(CMD_GET_STATION, &ifindex_attr(ifindex))?;
        Ok(replies.iter().filter_map(|r| parse_station(&r.attrs)).find(|s| s.mac == bssid))
    }

    fn survey(&mut self, ifindex: u32) -> Result<Vec<RawSurvey>> {
        match self.sock.dump(CMD_GET_SURVEY, &ifindex_attr(ifindex)) {
            Ok(replies) => Ok(replies.iter().filter_map(|r| parse_survey(&r.attrs)).collect()),
            // Drivers without survey support answer EOPNOTSUPP; that is "no data", not an error.
            Err(e) if matches!(e.raw_os_error(), Some(libc::EOPNOTSUPP)) => Ok(Vec::new()),
            Err(e) => Err(e.into()),
        }
    }

    fn trigger_scan(&mut self, iface: &IfaceInfo) -> Result<TriggerOutcome> {
        if !self.trigger_denied {
            match self.sock.command(CMD_TRIGGER_SCAN, &ifindex_attr(iface.ifindex)) {
                Ok(_) => return Ok(TriggerOutcome::Nl80211),
                // EBUSY: a scan is already running, which is just as good.
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) => return Ok(TriggerOutcome::Nl80211),
                Err(e) if matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) => {
                    self.trigger_denied = true;
                }
                Err(e) => return Err(e.into()),
            }
        }
        let Some(nmcli) = &self.nmcli else {
            return Ok(TriggerOutcome::Unavailable("no CAP_NET_ADMIN and nmcli not installed".into()));
        };
        spawn_nmcli_rescan(nmcli, &iface.name)?;
        Ok(TriggerOutcome::Nmcli)
    }

    fn name(&self) -> String {
        "nl80211".into()
    }
}

/// Fire-and-forget `nmcli dev wifi rescan`; the child is reaped on a helper thread.
fn spawn_nmcli_rescan(nmcli: &std::path::Path, ifname: &str) -> io::Result<()> {
    let mut cmd = Command::new(nmcli);
    cmd.args(["dev", "wifi", "rescan"]);
    if !ifname.is_empty() {
        cmd.args(["ifname", ifname]);
    }
    let mut child = cmd.env("LC_ALL", "C").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    std::thread::Builder::new().name("nmcli-rescan".into()).spawn(move || {
        let _ = child.wait();
    })?;
    Ok(())
}

/// Locate a binary on PATH, falling back to the sbin directories.
pub fn find_binary(name: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).chain(["/usr/sbin", "/sbin", "/usr/bin"].map(Into::into)).map(|d| d.join(name)).find(|p| p.is_file())
}
