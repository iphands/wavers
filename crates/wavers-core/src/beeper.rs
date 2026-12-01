//! Find-AP tone mapping and WAV synthesis (port of beeper.py). Playback is
//! done by spawning the desktop's own player (`pw-play`, `paplay`, `aplay`).

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

pub const PLAYERS: [&str; 3] = ["pw-play", "paplay", "aplay"];
pub const DBM_MIN: f32 = -95.0;
pub const DBM_MAX: f32 = -30.0;
pub const PITCHES_HZ: [u32; 9] = [440, 523, 622, 740, 880, 1047, 1245, 1480, 1760];

fn norm(dbm: f32) -> f32 {
    ((dbm - DBM_MIN) / (DBM_MAX - DBM_MIN)).clamp(0.0, 1.0)
}

/// 1.5 s between beeps at -95 dBm down to 0.12 s at -30 dBm.
pub fn beep_interval_ms(dbm: f32) -> u64 {
    (1500.0 - norm(dbm) * (1500.0 - 120.0)).round() as u64
}

pub fn pitch_index(dbm: f32) -> usize {
    ((norm(dbm) * PITCHES_HZ.len() as f32) as usize).min(PITCHES_HZ.len() - 1)
}

/// 70 ms, 22.05 kHz, 16-bit mono sine with 6 ms fades.
pub fn tone_wav(freq: u32) -> Vec<u8> {
    let rate = 22050u32;
    let n = (rate as f32 * 0.07) as usize;
    let fade = (rate as f32 * 0.006) as usize;
    let mut pcm = Vec::with_capacity(n * 2);
    for i in 0..n {
        let env = 1.0f32.min(i as f32 / fade as f32).min((n - i) as f32 / fade as f32);
        let s = (12000.0 * env * (2.0 * std::f32::consts::PI * freq as f32 * i as f32 / rate as f32).sin()) as i16;
        pcm.extend_from_slice(&s.to_le_bytes());
    }
    let mut w = Vec::with_capacity(44 + pcm.len());
    w.extend_from_slice(b"RIFF");
    w.extend_from_slice(&(36 + pcm.len() as u32).to_le_bytes());
    w.extend_from_slice(b"WAVEfmt ");
    w.extend_from_slice(&16u32.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&rate.to_le_bytes());
    w.extend_from_slice(&(rate * 2).to_le_bytes());
    w.extend_from_slice(&2u16.to_le_bytes());
    w.extend_from_slice(&16u16.to_le_bytes());
    w.extend_from_slice(b"data");
    w.extend_from_slice(&(pcm.len() as u32).to_le_bytes());
    w.extend(pcm);
    w
}

/// Pre-renders tones into a private temp dir and plays them without blocking.
pub struct ToneBeeper {
    player: Option<PathBuf>,
    dir: PathBuf,
    child: Option<Child>,
}

impl ToneBeeper {
    pub fn new() -> Self {
        let player = PLAYERS.iter().find_map(|p| crate::backend::nl80211::find_binary(p));
        let dir = std::env::temp_dir().join(format!("wavers-tones-{}", std::process::id()));
        Self { player, dir, child: None }
    }

    pub fn player(&self) -> Option<&Path> {
        self.player.as_deref()
    }

    fn tone(&self, idx: usize) -> std::io::Result<PathBuf> {
        let p = self.dir.join(format!("tone{idx}.wav"));
        if !p.exists() {
            std::fs::create_dir_all(&self.dir)?;
            std::fs::write(&p, tone_wav(PITCHES_HZ[idx]))?;
        }
        Ok(p)
    }

    /// Returns false when no player is available (caller may fall back to a visual cue).
    pub fn beep(&mut self, dbm: f32) -> bool {
        let Some(player) = &self.player else { return false };
        if let Some(c) = &mut self.child
            && matches!(c.try_wait(), Ok(None))
        {
            return true; // previous beep still playing: skip
        }
        if let Ok(p) = self.tone(pitch_index(dbm)) {
            self.child = Command::new(player).arg(p).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok();
        }
        true
    }
}

impl Default for ToneBeeper {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ToneBeeper {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping() {
        assert_eq!(beep_interval_ms(-95.0), 1500);
        assert_eq!(beep_interval_ms(-30.0), 120);
        assert!(beep_interval_ms(-60.0) < beep_interval_ms(-80.0));
        assert_eq!(pitch_index(-100.0), 0);
        assert_eq!(pitch_index(-20.0), PITCHES_HZ.len() - 1);
        let w = tone_wav(440);
        assert_eq!(&w[..4], b"RIFF");
        assert_eq!(w.len(), 44 + 1543 * 2);
    }
}
