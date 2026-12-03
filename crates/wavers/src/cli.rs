//! Command-line subcommands (debugging, scripting and fixture work).

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use wavers_core::backend::nl80211::Nl80211Backend;
use wavers_core::backend::{IfaceInfo, IfaceType, ScanBackend};
use wavers_core::derive::derive;
use wavers_core::model::Bss;

fn print_table(v: &[Bss]) {
    println!(
        "{:1} {:<24} {:<17} {:>4} {:>5} {:>4} {:<9} {:>5} {:>6} {:<8} {:<22} {:>5}",
        "", "SSID", "BSSID", "Ch", "Freq", "W", "Span", "dBm", "Rate", "Gen", "Security", "Util"
    );
    for b in v {
        let mut ssid = b.display_ssid();
        if ssid.chars().count() > 24 {
            ssid = ssid.chars().take(23).collect::<String>() + "\u{2026}";
        }
        println!(
            "{:1} {:<24} {:<17} {:>4} {:>5} {:>4} {:<9} {:>5} {:>6} {:<8} {:<22} {:>5}",
            if b.associated { "*" } else { "" },
            ssid,
            b.bssid.to_string(),
            b.channel,
            b.freq_mhz,
            b.width_mhz,
            b.channel_span(),
            b.dbm(),
            b.max_rate_mbps,
            b.wifi_gen.map(|g| g.label()).unwrap_or(""),
            b.security.label,
            b.chan_util_pct().map(|u| format!("{u}%")).unwrap_or_default(),
        );
    }
}

#[derive(Parser)]
#[command(name = "wavers", version, about = "Modern WiFi analyzer for Linux")]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<Cmd>,
    /// Start the GUI on recorded data instead of the live radio
    /// (no path: the built-in demo scene).
    #[arg(long, num_args = 0..=1, default_missing_value = "builtin", value_name = "FIXTURE")]
    pub demo: Option<std::path::PathBuf>,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// List wireless interfaces.
    Ifaces,
    /// Dump the kernel scan cache.
    Scan {
        #[arg(short, long)]
        iface: Option<String>,
        /// JSON output.
        #[arg(long)]
        json: bool,
        /// Raw kernel entries (undecoded IEs) instead of decoded BSSs.
        #[arg(long)]
        raw: bool,
        /// Ask for a fresh scan first.
        #[arg(long)]
        trigger: bool,
    },
    /// Decode a recorded fixture file.
    Decode {
        fixture: std::path::PathBuf,
        #[arg(long, default_value_t = 0)]
        frame: usize,
    },
    /// Run the scan engine and print each cycle's summary.
    Watch {
        #[arg(short = 'n', long, default_value_t = 3)]
        cycles: u32,
        #[arg(long, default_value_t = 2)]
        interval: u64,
        /// Replay a fixture instead of live data.
        #[arg(long)]
        fixture: Option<std::path::PathBuf>,
    },
    /// Rank channels for one AP from a single live snapshot (see the GUI's Channel Planner).
    Plan {
        /// Target BSSID (default: the AP we are associated with).
        #[arg(short, long)]
        target: Option<String>,
        #[arg(short, long)]
        iface: Option<String>,
        /// Show the interferers behind every candidate.
        #[arg(short, long)]
        verbose: bool,
        /// Record for this many seconds (requesting a rescan about every 8 s)
        /// instead of ranking a single snapshot.
        #[arg(long, default_value_t = 0)]
        secs: u64,
    },
    /// Show link statistics for the current association.
    Link {
        #[arg(short, long)]
        iface: Option<String>,
    },
    /// Show channel survey counters.
    Survey {
        #[arg(short, long)]
        iface: Option<String>,
    },
}

pub fn pick_iface(be: &mut dyn ScanBackend, name: Option<&str>) -> Result<IfaceInfo> {
    let ifaces = be.interfaces()?;
    match name {
        Some(n) => ifaces.into_iter().find(|i| i.name == n).with_context(|| format!("no wireless interface {n}")),
        None => match ifaces.into_iter().find(|i| i.iftype == IfaceType::Station) {
            Some(i) => Ok(i),
            None => bail!("no managed-mode wireless interface found"),
        },
    }
}

pub fn run(cmd: Cmd) -> Result<()> {
    if let Cmd::Watch { cycles, interval, fixture } = cmd {
        return watch(cycles, interval, fixture);
    }
    let mut be = Nl80211Backend::new()?;
    match cmd {
        Cmd::Ifaces => {
            for i in be.interfaces()? {
                println!("{}", serde_json::to_string(&i)?);
            }
        }
        Cmd::Decode { fixture, frame } => {
            let fx = wavers_core::backend::replay::Fixture::load(&fixture)?;
            let f = fx.frames.get(frame).with_context(|| format!("fixture has {} frames", fx.frames.len()))?;
            let v: Vec<_> = f.bss.iter().map(|r| derive(r, &f.iface.name)).collect();
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Cmd::Scan { iface, json, raw, trigger } => {
            let ifc = pick_iface(&mut be, iface.as_deref())?;
            if trigger {
                eprintln!("trigger: {:?}", be.trigger_scan(&ifc)?);
            }
            let bss = be.scan_dump(ifc.ifindex)?;
            if !raw {
                let mut v: Vec<_> = bss.iter().map(|r| derive(r, &ifc.name)).collect();
                v.sort_by_key(|b| -b.dbm());
                if json {
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else {
                    print_table(&v);
                }
                return Ok(());
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&bss)?);
            } else {
                for b in &bss {
                    println!(
                        "{} {:>5} MHz {:>7} dBm seen {:>6} ms {} ies={}B beacon_ies={}B",
                        b.bssid,
                        b.freq_mhz,
                        b.signal_mbm.map(|m| format!("{:.2}", m as f64 / 100.0)).unwrap_or("?".into()),
                        b.seen_ms_ago.map(|s| s.to_string()).unwrap_or("?".into()),
                        if b.associated() { "*" } else { " " },
                        b.ies.len(),
                        b.beacon_ies.len()
                    );
                }
                eprintln!("{} BSS on {}", bss.len(), ifc.name);
            }
        }
        Cmd::Watch { .. } => unreachable!(),
        Cmd::Plan { target, iface, verbose, secs } => {
            use std::sync::Arc;
            use std::time::{Duration, Instant};
            use wavers_core::engine::post::post_process;
            use wavers_core::planner::{PlanOptions, Survey, plan, plan_live};
            let ifc = pick_iface(&mut be, iface.as_deref())?;
            let oui = wavers_core::vendor::OuiDb::load(None);
            let snapshot = |be: &mut Nl80211Backend| -> Result<Vec<Arc<wavers_core::model::Bss>>> {
                let mut aps: Vec<_> = be.scan_dump(ifc.ifindex)?.iter().map(|r| derive(r, &ifc.name)).collect();
                post_process(&mut aps, &oui);
                Ok(aps.into_iter().map(Arc::new).collect())
            };
            let aps = snapshot(&mut be)?;
            let t = match target {
                Some(t) => t.parse()?,
                None => aps.iter().find(|b| b.associated).map(|b| b.bssid).context("not associated; pass --target")?,
            };
            let b = aps.iter().find(|b| b.bssid == t).context("target not in scan cache")?.clone();
            let p = if secs == 0 {
                plan_live(&aps, t, &PlanOptions::default()).context("target band unknown")?
            } else {
                let mut s = Survey::new(&b).context("target band unknown")?;
                s.mark_spot("here", 0.0);
                let start = Instant::now();
                let mut last_trigger: Option<Instant> = None;
                while start.elapsed() < Duration::from_secs(secs) {
                    if last_trigger.is_none_or(|l| l.elapsed() >= Duration::from_secs(8)) {
                        let _ = be.trigger_scan(&ifc);
                        last_trigger = Some(Instant::now());
                    }
                    let aps = snapshot(&mut be)?;
                    s.ingest(&aps, start.elapsed().as_secs_f64());
                    eprint!("\rrecording {:>3}/{secs} s, {} scans", start.elapsed().as_secs(), s.scan_count());
                    std::thread::sleep(Duration::from_secs(2));
                }
                eprintln!();
                plan(&s, &PlanOptions::default())
            };
            println!("target {} ch {} {} MHz\n", b.display_ssid(), b.channel_span(), b.width_mhz);
            for c in &p.candidates {
                println!(
                    "{:<8} score {:>5.1}  interference {:>6.1} dBm{}",
                    c.label(),
                    c.score,
                    c.avg_dbm,
                    if c.current { "  (current)" } else { "" }
                );
                if verbose {
                    for x in &c.contributors {
                        println!(
                            "           {:>6.1} dBm  ch {:>3}/{} MHz  {}",
                            x.avg_dbm,
                            x.channel,
                            x.width_mhz,
                            if x.ssid.is_empty() { "<hidden>" } else { &x.ssid }
                        );
                    }
                }
            }
            println!("\n{}", p.summary(b.width_mhz));
        }
        Cmd::Link { iface } => {
            let ifc = pick_iface(&mut be, iface.as_deref())?;
            let bss = be.scan_dump(ifc.ifindex)?;
            let Some(assoc) = bss.iter().find(|b| b.associated()) else {
                println!("not associated");
                return Ok(());
            };
            println!("{}", serde_json::to_string_pretty(&be.station(ifc.ifindex, assoc.bssid)?)?);
        }
        Cmd::Survey { iface } => {
            let ifc = pick_iface(&mut be, iface.as_deref())?;
            for s in be.survey(ifc.ifindex)? {
                println!("{}", serde_json::to_string(&s)?);
            }
        }
    }
    Ok(())
}

fn watch(cycles: u32, interval: u64, fixture: Option<std::path::PathBuf>) -> Result<()> {
    use std::sync::Arc;
    use wavers_core::backend::replay::{Fixture, ReplayBackend};
    use wavers_core::engine::{Engine, EngineConfig};
    use wavers_core::vendor::OuiDb;

    let backend: Box<dyn ScanBackend> = match fixture {
        Some(p) => Box::new(ReplayBackend::new(Fixture::load(&p)?)),
        None => Box::new(Nl80211Backend::new()?),
    };
    let t = std::time::Instant::now();
    let oui = Arc::new(OuiDb::load(None));
    eprintln!("OUI db: {} entries in {:?}", oui.len(), t.elapsed());
    let mut eng = Engine::new(backend, EngineConfig::default(), oui);
    for i in 0..cycles {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_secs(interval));
        }
        let t = std::time::Instant::now();
        let s = eng.cycle();
        let lingering = s.aps.iter().filter(|b| b.lingering).count();
        println!(
            "gen {} [{:?}] {} BSS ({} lingering), {} channels, {} issues, trigger={:?} note={:?} err={:?}",
            s.generation,
            t.elapsed(),
            s.aps.len(),
            lingering,
            s.channel_stats.len(),
            s.issues.len(),
            s.trigger,
            s.note,
            s.error
        );
        if let Some(c) = s.connected() {
            let l = c.link.as_ref();
            println!(
                "  connected: {} {} dBm, vendor {:?} ({}), tx {:?} rx {:?} snr {:?} busy {:?}",
                c.bssid,
                c.dbm(),
                c.manufacturer,
                c.manufacturer_source.label(),
                l.and_then(|l| l.tx_bitrate_mbps),
                l.and_then(|l| l.rx_bitrate_mbps),
                l.and_then(|l| l.snr_db),
                l.and_then(|l| l.channel_busy_pct)
            );
        }
    }
    let s = eng.cycle();
    let mut kinds: std::collections::BTreeMap<&str, usize> = Default::default();
    for i in &s.issues {
        *kinds.entry(i.check.as_str()).or_default() += 1;
    }
    println!("issues by check: {kinds:?}");
    let known = s.aps.iter().filter(|b| !b.manufacturer.is_empty()).count();
    println!("vendors resolved: {known}/{}", s.aps.len());
    Ok(())
}
