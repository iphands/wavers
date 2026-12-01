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
