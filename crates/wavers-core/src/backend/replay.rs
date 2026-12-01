//! Replay backend: plays back recorded scan frames from a fixture file.
//! Used by tests, `--demo`, and for reviewing saved sessions.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::{BackendError, IfaceInfo, RawBss, RawStation, RawSurvey, Result, ScanBackend, TriggerOutcome};
use crate::model::MacAddr;

pub const FIXTURE_FORMAT: &str = "wavers-scan";
pub const FIXTURE_VERSION: u32 = 1;

/// A recorded scan fixture: one or more frames (engine cycles).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Fixture {
    pub format: String,
    pub version: u32,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub driver: String,
    #[serde(default)]
    pub kernel: String,
    pub frames: Vec<Frame>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Frame {
    /// Milliseconds since the first frame.
    #[serde(default)]
    pub t_ms: u64,
    pub iface: IfaceInfo,
    pub bss: Vec<RawBss>,
    #[serde(default)]
    pub station: Option<RawStation>,
    #[serde(default)]
    pub survey: Vec<RawSurvey>,
}

impl Fixture {
    pub fn new(frames: Vec<Frame>) -> Self {
        Self {
            format: FIXTURE_FORMAT.into(),
            version: FIXTURE_VERSION,
            note: String::new(),
            driver: String::new(),
            kernel: String::new(),
            frames,
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::from_json(&text)
    }

    pub fn from_json(text: &str) -> Result<Self> {
        let f: Fixture = serde_json::from_str(text).map_err(|e| BackendError::Other(format!("fixture: {e}")))?;
        if f.format != FIXTURE_FORMAT {
            return Err(BackendError::Other(format!("not a {FIXTURE_FORMAT} file (format = {:?})", f.format)));
        }
        if f.version > FIXTURE_VERSION {
            return Err(BackendError::Other(format!("fixture version {} is newer than supported", f.version)));
        }
        if f.frames.is_empty() {
            return Err(BackendError::Other("fixture has no frames".into()));
        }
        Ok(f)
    }
}

pub struct ReplayBackend {
    fixture: Fixture,
    pos: usize,
    started: bool,
    /// Loop back to the first frame after the last one (demo mode).
    pub looping: bool,
}

impl ReplayBackend {
    pub fn new(fixture: Fixture) -> Self {
        Self { fixture, pos: 0, started: false, looping: true }
    }

    fn frame(&self) -> &Frame {
        &self.fixture.frames[self.pos]
    }

    pub fn fixture(&self) -> &Fixture {
        &self.fixture
    }
}

impl ScanBackend for ReplayBackend {
    fn begin_cycle(&mut self) {
        if !self.started {
            self.started = true;
            return;
        }
        if self.pos + 1 < self.fixture.frames.len() {
            self.pos += 1;
        } else if self.looping {
            self.pos = 0;
        }
    }

    fn interfaces(&mut self) -> Result<Vec<IfaceInfo>> {
        Ok(vec![self.frame().iface.clone()])
    }

    fn scan_dump(&mut self, _ifindex: u32) -> Result<Vec<RawBss>> {
        Ok(self.frame().bss.clone())
    }

    fn station(&mut self, _ifindex: u32, bssid: MacAddr) -> Result<Option<RawStation>> {
        Ok(self.frame().station.clone().filter(|s| s.mac == bssid))
    }

    fn survey(&mut self, _ifindex: u32) -> Result<Vec<RawSurvey>> {
        Ok(self.frame().survey.clone())
    }

    fn trigger_scan(&mut self, _iface: &IfaceInfo) -> Result<TriggerOutcome> {
        Ok(TriggerOutcome::Unavailable("replay".into()))
    }

    fn name(&self) -> String {
        "replay".into()
    }
}
