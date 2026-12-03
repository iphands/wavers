//! Scanner engine: a background thread that polls a [`ScanBackend`],
//! decodes, post-processes and analyses each cycle and publishes an
//! immutable [`Snapshot`]. The UI talks to it only through [`Command`]s and
//! the snapshot slot; a waker closure tells the UI to repaint.

pub mod link;
pub mod post;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender};

use crate::analysis::{ChannelStatsMap, compute_channel_stats, find_bss_color_collisions};
use crate::backend::{IfaceInfo, IfaceType, RawBss, ScanBackend, TriggerOutcome};
use crate::derive::derive;
use crate::issues::{Issue, IssueSettings, detect_issues};
use crate::model::{Bss, MacAddr};
use crate::vendor::OuiDb;
use link::{CounterTracker, SurveyTracker, build_telemetry};
use post::{Linger, StickyCache, post_process};

pub const REFRESH_INTERVALS: [u64; 4] = [1, 2, 5, 10];

#[derive(Clone, Debug)]
pub enum Command {
    SetInterval(Duration),
    SetLinger(Duration),
    SetIssueSettings(IssueSettings),
    /// Paused: no polling (the last snapshot stays).
    Pause(bool),
    RescanNow,
    /// Replace the vendor database (after a registry download).
    SetOui(Arc<OuiDb>),
    Shutdown,
}

/// One published scan result.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub generation: u64,
    pub taken_at: Option<SystemTime>,
    pub aps: Vec<Arc<Bss>>,
    pub ifaces: Vec<IfaceInfo>,
    pub channel_stats: ChannelStatsMap,
    pub color_collisions: HashMap<MacAddr, Vec<MacAddr>>,
    pub issues: Vec<Issue>,
    pub source: String,
    /// Status-bar note ("No Wi-Fi interface detected", trigger mode …).
    pub note: Option<String>,
    pub error: Option<String>,
    pub trigger: Option<String>,
}

impl Snapshot {
    pub fn connected(&self) -> Option<&Arc<Bss>> {
        self.aps.iter().find(|b| b.associated && !b.lingering)
    }
}

#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub interval: Duration,
    pub linger: Duration,
    pub issues: IssueSettings,
    pub rescan_min: Duration,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(2),
            linger: Duration::from_secs(60),
            issues: IssueSettings::default(),
            rescan_min: Duration::from_secs(10),
        }
    }
}

pub type Waker = Box<dyn Fn() + Send + Sync>;

/// Owns the per-BSSID state that survives across cycles.
pub struct Engine {
    backend: Box<dyn ScanBackend>,
    cfg: EngineConfig,
    oui: Arc<OuiDb>,
    linger: Linger,
    sticky: StickyCache,
    surveys: SurveyTracker,
    counters: CounterTracker,
    last_rescan: Option<Instant>,
    cycle: u64,
    generation: u64,
    rescan_requested: bool,
}

impl Engine {
    pub fn new(backend: Box<dyn ScanBackend>, cfg: EngineConfig, oui: Arc<OuiDb>) -> Self {
        Self {
            backend,
            cfg,
            oui,
            linger: Linger::default(),
            sticky: StickyCache::default(),
            surveys: SurveyTracker::default(),
            counters: CounterTracker::default(),
            last_rescan: None,
            cycle: 0,
            generation: 0,
            rescan_requested: false,
        }
    }

    pub fn apply(&mut self, c: &Command) {
        match c {
            Command::SetInterval(d) => self.cfg.interval = *d,
            Command::SetLinger(d) => self.cfg.linger = *d,
            Command::SetIssueSettings(s) => self.cfg.issues = s.clone(),
            Command::RescanNow => self.rescan_requested = true,
            Command::SetOui(o) => self.oui = o.clone(),
            Command::Pause(_) | Command::Shutdown => {}
        }
    }

    /// Run one poll → decode → analyse cycle.
    pub fn cycle(&mut self) -> Snapshot {
        self.cycle += 1;
        self.generation += 1;
        let now = Instant::now();
        self.backend.begin_cycle();
        let mut snap =
            Snapshot { generation: self.generation, taken_at: Some(SystemTime::now()), source: self.backend.name(), ..Default::default() };

        let ifaces = match self.backend.interfaces() {
            Ok(v) => v,
            Err(e) => {
                snap.error = Some(e.to_string());
                return snap;
            }
        };
        let stations: Vec<IfaceInfo> = ifaces.iter().filter(|i| i.iftype == IfaceType::Station).cloned().collect();
        snap.ifaces = ifaces;
        if stations.is_empty() {
            snap.note = Some("No Wi-Fi interface detected".into());
        }

        // Rescan trigger: rate-limited, plus once on the 2nd cycle (hidden SSIDs need two scans).
        let due = self.rescan_requested
            || self.cycle == 2
            || self.last_rescan.is_none_or(|t| now.duration_since(t) >= self.cfg.rescan_min.max(self.backend.rescan_min_interval()));
        if due && let Some(ifc) = stations.first() {
            self.rescan_requested = false;
            self.last_rescan = Some(now);
            snap.trigger = Some(match self.backend.trigger_scan(ifc) {
                Ok(TriggerOutcome::Nl80211) => "nl80211".into(),
                Ok(TriggerOutcome::Nmcli) => "NetworkManager".into(),
                Ok(TriggerOutcome::Unavailable(why)) => format!("none ({why})"),
                Err(e) => format!("failed: {e}"),
            });
        }

        let mut by_bssid: HashMap<MacAddr, Bss> = HashMap::new();
        for ifc in &stations {
            let raws = match self.backend.scan_dump(ifc.ifindex) {
                Ok(v) => v,
                Err(e) => {
                    snap.error = Some(format!("{}: {e}", ifc.name));
                    continue;
                }
            };
            let raws = collapse_by_bssid(raws);
            // The survey lookup wants the channel we are on now; a just-switched
            // AP's scan entry may still be the old one.
            let assoc = raws.iter().find(|r| r.associated()).map(|r| (r.bssid, ifc.freq_mhz.unwrap_or(r.freq_mhz)));
            let mut decoded: Vec<Bss> = raws.iter().map(|r| derive(r, &ifc.name)).collect();
            if let Some((bssid, freq)) = assoc
                && let Ok(Some(st)) = self.backend.station(ifc.ifindex, bssid)
            {
                let survey = self.backend.survey(ifc.ifindex).unwrap_or_default();
                let tel = build_telemetry(&ifc.name, &st, &survey, freq, &mut self.surveys, &mut self.counters);
                if let Some(b) = decoded.iter_mut().find(|b| b.bssid == bssid) {
                    if b.dtim_period.is_none() {
                        b.dtim_period = tel.dtim_period;
                    }
                    if b.dbm_exact.is_none() {
                        b.dbm_exact = tel.signal_dbm.map(f32::from);
                    }
                    b.link = Some(tel);
                }
            }
            // Several radios may hear one BSS: keep the strongest (and the associated one).
            for b in decoded {
                match by_bssid.get(&b.bssid) {
                    Some(o) if o.associated || (!b.associated && o.dbm() >= b.dbm()) => {}
                    _ => {
                        by_bssid.insert(b.bssid, b);
                    }
                }
            }
        }
        let mut aps: Vec<Bss> = by_bssid.into_values().collect();
        post_process(&mut aps, &self.oui);
        for b in aps.iter_mut() {
            self.sticky.apply(b);
        }
        self.linger.merge(&mut aps, now, self.cfg.linger);
        let live: std::collections::HashSet<MacAddr> = aps.iter().map(|b| b.bssid).collect();
        self.sticky.retain(|k| live.contains(k));
        aps.sort_by_key(|b| (b.lingering, -b.dbm(), b.bssid));

        snap.channel_stats = compute_channel_stats(&aps);
        snap.color_collisions = find_bss_color_collisions(&aps);
        snap.issues = detect_issues(&aps, &self.cfg.issues);
        snap.aps = aps.into_iter().map(Arc::new).collect();
        snap
    }
}

/// Collapse one interface's scan dump to one entry per BSSID.
///
/// cfg80211 keys its BSS table by BSSID *and* channel, and when an AP we are
/// associated with switches channel the old entry keeps the "associated"
/// status while a fresh, status-less entry appears on the new channel. Keep
/// the most recently seen entry, and if any duplicate was associated, carry
/// that status over to it. Order of first appearance is preserved. MLO links
/// have distinct BSSIDs, so they are never merged here.
pub fn collapse_by_bssid(raws: Vec<RawBss>) -> Vec<RawBss> {
    fn newer(a: &RawBss, b: &RawBss) -> bool {
        match (a.last_seen_boottime_ns, b.last_seen_boottime_ns) {
            (Some(x), Some(y)) if x != y => return x > y,
            (Some(_), Some(_)) => {}
            _ => {
                let age = |r: &RawBss| r.seen_ms_ago.map_or(u64::MAX, u64::from);
                if age(a) != age(b) {
                    return age(a) < age(b);
                }
            }
        }
        // Equal recency: prefer the associated one.
        a.associated() && !b.associated()
    }
    let mut out: Vec<RawBss> = Vec::with_capacity(raws.len());
    let mut idx: HashMap<MacAddr, usize> = HashMap::new();
    for r in raws {
        match idx.get(&r.bssid) {
            None => {
                idx.insert(r.bssid, out.len());
                out.push(r);
            }
            Some(&i) => {
                let status = [&out[i], &r].into_iter().find(|x| x.associated()).and_then(|x| x.status);
                if newer(&r, &out[i]) {
                    out[i] = r;
                }
                if status.is_some() {
                    out[i].status = status;
                }
            }
        }
    }
    out
}

/// Handle to a running engine thread.
pub struct EngineHandle {
    tx: Sender<Command>,
    slot: Arc<Mutex<Arc<Snapshot>>>,
    join: Option<JoinHandle<()>>,
}

impl EngineHandle {
    pub fn spawn(engine: Engine, waker: Waker) -> Self {
        let (tx, rx) = crossbeam_channel::unbounded();
        let slot = Arc::new(Mutex::new(Arc::new(Snapshot::default())));
        let s2 = slot.clone();
        let join = std::thread::Builder::new()
            .name("wavers-engine".into())
            .spawn(move || run(engine, rx, s2, waker))
            .expect("spawn engine thread");
        Self { tx, slot, join: Some(join) }
    }

    pub fn send(&self, c: Command) {
        let _ = self.tx.send(c);
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.slot.lock().unwrap().clone()
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        let _ = self.tx.send(Command::Shutdown);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn run(mut engine: Engine, rx: Receiver<Command>, slot: Arc<Mutex<Arc<Snapshot>>>, waker: Waker) {
    let mut paused = false;
    loop {
        if !paused {
            let snap = engine.cycle();
            *slot.lock().unwrap() = Arc::new(snap);
            waker();
        }
        // Interruptible sleep: commands wake us early.
        let deadline = Instant::now() + engine.cfg.interval;
        loop {
            let timeout = if paused { Duration::from_secs(3600) } else { deadline.saturating_duration_since(Instant::now()) };
            match rx.recv_timeout(timeout) {
                Ok(Command::Shutdown) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(Command::Pause(p)) => {
                    paused = p;
                    if !p {
                        break;
                    }
                }
                Ok(Command::RescanNow) => {
                    engine.apply(&Command::RescanNow);
                    break;
                }
                Ok(c) => {
                    let interval_changed = matches!(c, Command::SetInterval(_) | Command::SetIssueSettings(_));
                    engine.apply(&c);
                    if interval_changed && !paused {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    if !paused {
                        break;
                    }
                }
            }
        }
    }
}
