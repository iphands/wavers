//! Developer tasks: `cargo xtask <task>`.

mod anon;
mod demo;
mod diff;

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use wavers_core::backend::nl80211::Nl80211Backend;
use wavers_core::backend::replay::{Fixture, Frame};
use wavers_core::backend::{IfaceType, ScanBackend};

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    task: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Record live scan frames from an interface into a fixture file.
    Capture {
        #[arg(short, long)]
        iface: Option<String>,
        #[arg(short, long, default_value_t = 1)]
        frames: usize,
        /// Seconds between frames.
        #[arg(long, default_value_t = 2.0)]
        every: f64,
        /// Trigger a rescan before the first frame and wait for results.
        #[arg(long)]
        trigger: bool,
        /// Also save `iw dev <if> scan dump -u` text next to the fixture (dev oracle).
        #[arg(long)]
        with_iw: bool,
        #[arg(short, long)]
        out: PathBuf,
    },
    /// Write the synthetic demo fixture to fixtures/demo/scan.json.
    GenDemo,
    /// Regenerate assets/oui.tsv from the IEEE MA-L registry.
    GenOui,
    /// Anonymise a fixture (IE-aware) so it can be committed.
    Anonymise { input: PathBuf, output: PathBuf },
    /// Diff our decode of a fixture against WaveScope's iw-text parser.
    DiffWavescope {
        /// Fixture captured with `capture --with-iw`.
        #[arg(long)]
        fixture: PathBuf,
        /// WaveScope checkout (with its .venv).
        #[arg(long, default_value = "../WaveScope")]
        wavescope: PathBuf,
        /// Show every mismatch, not only the per-field summary.
        #[arg(short, long)]
        verbose: bool,
    },
}

fn main() -> Result<()> {
    match Args::parse().task {
        Task::Capture { iface, frames, every, trigger, with_iw, out } => capture(iface, frames, every, trigger, with_iw, out),
        Task::GenOui => gen_oui(),
        Task::GenDemo => {
            let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fixtures/demo/scan.json");
            std::fs::create_dir_all(p.parent().unwrap())?;
            std::fs::write(&p, serde_json::to_string(&demo::demo_fixture())?)?;
            eprintln!("wrote {}", p.display());
            Ok(())
        }
        Task::Anonymise { input, output } => {
            let mut fx = Fixture::load(&input)?;
            anon::anonymise(&mut fx);
            if let Some(d) = output.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(&output, serde_json::to_string_pretty(&fx)?)?;
            eprintln!("wrote {}", output.display());
            Ok(())
        }
        Task::DiffWavescope { fixture, wavescope, verbose } => diff::diff_wavescope(&fixture, &wavescope, verbose),
    }
}

fn capture(iface: Option<String>, n: usize, every: f64, trigger: bool, with_iw: bool, out: PathBuf) -> Result<()> {
    let mut be = Nl80211Backend::new()?;
    let ifaces = be.interfaces()?;
    let ifc = match &iface {
        Some(name) => ifaces.into_iter().find(|i| &i.name == name).with_context(|| format!("no interface {name}"))?,
        None => ifaces.into_iter().find(|i| i.iftype == IfaceType::Station).context("no managed interface")?,
    };
    if trigger {
        eprintln!("trigger: {:?}", be.trigger_scan(&ifc)?);
        std::thread::sleep(Duration::from_secs(6));
    }
    let start = Instant::now();
    let mut frames = Vec::with_capacity(n);
    for k in 0..n {
        if k > 0 {
            std::thread::sleep(Duration::from_secs_f64(every));
        }
        let iface = be.interfaces()?.into_iter().find(|i| i.ifindex == ifc.ifindex).context("interface vanished")?;
        let bss = be.scan_dump(ifc.ifindex)?;
        let station = match bss.iter().find(|b| b.associated()) {
            Some(a) => be.station(ifc.ifindex, a.bssid)?,
            None => None,
        };
        let survey = be.survey(ifc.ifindex)?;
        eprintln!("frame {k}: {} BSS", bss.len());
        frames.push(Frame { t_ms: start.elapsed().as_millis() as u64, iface, bss, station, survey });
    }
    if frames.iter().all(|f| f.bss.is_empty()) {
        bail!("scan cache is empty; try --trigger");
    }
    let mut fx = Fixture::new(frames);
    fx.driver = std::fs::read_link(format!("/sys/class/net/{}/device/driver", ifc.name))
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_default();
    fx.kernel = Command::new("uname").arg("-r").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    if let Some(dir) = out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&out, serde_json::to_string_pretty(&fx)?)?;
    eprintln!("wrote {}", out.display());
    if with_iw {
        let o = Command::new("iw").args(["dev", &ifc.name, "scan", "dump", "-u"]).env("LC_ALL", "C").output()?;
        let p = out.with_extension("iw.txt");
        std::fs::write(&p, &o.stdout)?;
        eprintln!("wrote {}", p.display());
    }
    Ok(())
}

/// Download the IEEE MA-L CSV and write `assets/oui.tsv` (`AABBCC<TAB>Name`, sorted).
fn gen_oui() -> Result<()> {
    let url = "https://standards-oui.ieee.org/oui/oui.csv";
    let out = Command::new("curl").args(["-fsSL", "--max-time", "120", "-A", "wavers-xtask", url]).output()?;
    if !out.status.success() {
        bail!("download failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rows: Vec<(String, String)> = Vec::new();
    for line in text.lines().skip(1) {
        let f = csv_fields(line);
        if f.len() >= 3 && f[1].len() == 6 && !f[2].trim().is_empty() {
            rows.push((f[1].to_uppercase(), f[2].trim().replace('\t', " ")));
        }
    }
    if rows.len() < 20000 {
        bail!("only {} rows parsed; registry format changed?", rows.len());
    }
    rows.sort();
    rows.dedup_by(|a, b| a.0 == b.0);
    let mut s = String::with_capacity(rows.len() * 32);
    for (k, v) in &rows {
        s.push_str(k);
        s.push('\t');
        s.push_str(v);
        s.push('\n');
    }
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../assets/oui.tsv");
    std::fs::write(&p, s)?;
    eprintln!("wrote {} entries to {}", rows.len(), p.display());
    Ok(())
}

/// Minimal RFC 4180 field splitter (quoted fields, doubled quotes).
fn csv_fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match (c, q) {
            ('"', true) if chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            ('"', _) => q = !q,
            (',', false) => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}
