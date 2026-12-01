//! Issues, Details and Connection tabs.

use egui::{Color32, RichText, Ui};
use wavers_core::analysis::{ap_congestion, mobility_domain_members, roam_candidates};
use wavers_core::fields::{gen_label, power_label, punct_label};
use wavers_core::issues::Severity;
use wavers_core::model::{Bss, MacAddr, Pmf};

use super::app::App;
use super::theme;

pub fn issues(app: &mut App, ui: &mut Ui) {
    let issues = app.snap.issues.clone();
    if issues.is_empty() {
        super::graph::empty_hint(ui, "\u{2714} No configuration issues detected");
        return;
    }
    let mut clicked: Option<Vec<MacAddr>> = None;
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
    egui_extras::TableBuilder::new(ui)
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .column(egui_extras::Column::exact(70.0))
        .column(egui_extras::Column::initial(240.0))
        .column(egui_extras::Column::initial(160.0))
        .column(egui_extras::Column::initial(70.0))
        .column(egui_extras::Column::remainder())
        .header(22.0, |mut h| {
            for t in ["Severity", "Issue", "SSID", "BSSIDs", "Why it matters"] {
                h.col(|ui| {
                    ui.strong(t);
                });
            }
        })
        .body(|body| {
            body.rows(22.0, issues.len(), |mut row| {
                let i = &issues[row.index()];
                let (sym, col) = match i.severity {
                    Severity::Error => ("\u{2716} error", theme::BAD_RED),
                    Severity::Warning => ("\u{26a0} warning", theme::AMBER),
                    Severity::Info => ("\u{2139} info", theme::WPA2_BLUE),
                };
                row.col(|ui| {
                    ui.label(RichText::new(sym).color(col));
                });
                row.col(|ui| {
                    ui.label(&i.title);
                });
                row.col(|ui| {
                    ui.label(&i.ssid);
                });
                row.col(|ui| {
                    ui.label(i.bssids.len().to_string())
                        .on_hover_text(i.bssids.iter().map(|m| m.to_string()).collect::<Vec<_>>().join("\n"));
                });
                row.col(|ui| {
                    ui.label(&i.detail).on_hover_text(&i.detail);
                });
                if row.response().clicked() {
                    clicked = Some(i.bssids.clone());
                }
            });
        });
    if let Some(ids) = clicked {
        app.select_only(&ids);
        app.scroll_to = ids.first().copied();
        super::table::sync_highlight(app);
    }
}

fn card(ui: &mut Ui, title: &str, rows: &[(&str, RichText)]) {
    egui::Frame::group(ui.style()).corner_radius(8.0).inner_margin(10.0).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(title).strong());
        ui.add_space(4.0);
        egui::Grid::new(title).num_columns(2).striped(false).spacing([16.0, 4.0]).show(ui, |ui| {
            for (k, v) in rows {
                ui.label(RichText::new(*k).weak());
                ui.add(egui::Label::new(v.clone()).wrap().selectable(true));
                ui.end_row();
            }
        });
    });
}

fn t(s: impl Into<String>) -> RichText {
    let s: String = s.into();
    if s.is_empty() { RichText::new("\u{2014}").weak() } else { RichText::new(s) }
}

fn opt<T: ToString>(v: Option<T>) -> RichText {
    t(v.map(|x| x.to_string()).unwrap_or_default())
}

fn yn(b: bool) -> RichText {
    t(if b { "yes" } else { "no" })
}

fn pmf_text(p: Option<Pmf>) -> RichText {
    match p {
        Some(Pmf::Required) => RichText::new("Required").color(theme::OK_GREEN),
        Some(Pmf::Optional) => RichText::new("Optional").color(theme::WPA2_BLUE),
        Some(Pmf::No) => RichText::new("No").color(theme::AMBER),
        _ => t("N/A"),
    }
}

pub fn details(app: &mut App, ui: &mut Ui) {
    let Some(b) = app.selected_ap() else {
        super::graph::empty_hint(ui, "Select an access point to see its details");
        return;
    };
    let dark = ui.visuals().dark_mode;
    let stats = &app.snap.channel_stats;
    let cong = ap_congestion(&b, stats);
    let collides = app.snap.color_collisions.get(&b.bssid).map(|v| v.len()).unwrap_or(0);
    let mld_links: Vec<String> = match b.mld_mac {
        Some(m) => app
            .aps
            .iter()
            .filter(|x| x.mld_mac == Some(m) && x.bssid != b.bssid)
            .map(|x| format!("{} ch {} ({})", x.band.map_or("?", |b| b.label()), x.channel, x.bssid))
            .collect(),
        None => vec![],
    };
    let rnr: Vec<String> = b
        .rnr
        .iter()
        .take(8)
        .map(|n| {
            let flags = [(n.same_ssid == Some(true), "same SSID"), (n.colocated == Some(true), "co-located")]
                .iter()
                .filter(|x| x.0)
                .map(|x| x.1)
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "op class {} ch {}{}{}",
                n.op_class,
                n.channel,
                n.bssid.map(|m| format!(" {}", MacAddr(m))).unwrap_or_default(),
                if flags.is_empty() { String::new() } else { format!(" ({flags})") }
            )
        })
        .collect();

    ui.horizontal(|ui| {
        ui.label(RichText::new(b.display_ssid()).size(20.0).color(app.ssid_color(&b)));
        ui.label(RichText::new(b.bssid.to_string()).monospace().weak());
        if let Some(l) = &b.label {
            ui.label(RichText::new(format!("\u{1f3f7} {l}")).color(theme::AMBER));
        }
        if b.associated {
            ui.label(RichText::new("\u{25b2} connected").color(theme::OK_GREEN));
        }
        if b.lingering {
            ui.label(RichText::new("lingering (not in the last scan)").weak());
        }
    });
    let sec_col = theme::security_color(&b.security.label).unwrap_or(theme::WPA2_BLUE);
    let left: Vec<(&str, RichText)> = vec![
        ("Manufacturer", t(format!("{} ({})", b.manufacturer, b.manufacturer_source.label()))),
        ("AP name", opt(b.ap_name.clone())),
        ("WPS manufacturer", opt(b.wps_manufacturer.clone())),
        (
            "Band / channel",
            t(format!(
                "{} \u{b7} ch {}{}{}",
                b.band.map_or("?", |x| x.label()),
                b.channel,
                if b.is_psc() { " (PSC)" } else { "" },
                if b.is_dfs() { " (DFS)" } else { "" }
            )),
        ),
        ("Frequency", t(format!("{} MHz", b.freq_mhz))),
        ("Width / span", t(format!("{} MHz \u{b7} ch {}{}", b.width_mhz, b.channel_span(), if b.is_80p80 { " (80+80)" } else { "" }))),
        ("Block center", t(format!("{:.0} MHz{}", b.draw_center(), b.center2_mhz.map(|c| format!(" + {c} MHz")).unwrap_or_default()))),
        ("Punctured", t(punct_label(&b))),
        ("Signal", RichText::new(format!("{} dBm ({}%)", b.dbm(), b.quality)).color(theme::signal_color(b.dbm() as f32))),
        (
            "Channel utilization",
            match b.chan_util_pct() {
                Some(u) => RichText::new(format!("{u}% ({} stations)", b.station_count.unwrap_or(0))).color(theme::util_color(u)),
                None => t(""),
            },
        ),
        (
            "Congestion",
            match cong {
                Some(c) => RichText::new(c.summary()).color(theme::util_color(c.score)),
                None => t(""),
            },
        ),
        (
            "Country",
            t(format!("{} {}", b.country.clone().unwrap_or_default(), b.country_env.clone().map(|e| format!("({e})")).unwrap_or_default())),
        ),
        ("Country power limits", opt(b.country_power.clone())),
        ("TX power", t(power_label(&b))),
        ("Transmit power envelope", opt(b.tpe_summary.clone())),
        ("Power constraint", opt(b.power_constraint_db.map(|d| format!("{d} dB")))),
        ("6 GHz AP power type", opt(b.he_6ghz_ap_type.clone())),
        (
            "Beacon interval / DTIM",
            t(format!(
                "{} TU / {}",
                b.beacon_interval_tu.map_or("?".into(), |x| x.to_string()),
                b.dtim_period.map_or("?".into(), |x| x.to_string())
            )),
        ),
        ("Last seen", opt(b.seen_ms_ago.map(|m| format!("{:.1} s ago", m as f64 / 1000.0)))),
        ("Interface", t(b.iface.clone())),
    ];
    let gen_rt = match b.wifi_gen {
        Some(g) => RichText::new(gen_label(&b)).color(theme::gen_color(g, dark)),
        None => t("Legacy"),
    };
    let right: Vec<(&str, RichText)> = vec![
        ("Security", RichText::new(&b.security.label).color(sec_col).strong()),
        ("AKM suites", t(b.security.akms.join(" "))),
        ("PMF (802.11w)", pmf_text(b.security.pmf)),
        (
            "Ciphers",
            t(format!(
                "group {} \u{b7} pairwise {}",
                b.security.group_cipher.clone().unwrap_or("\u{2014}".into()),
                b.security.pairwise.join(" ")
            )),
        ),
        ("Group mgmt cipher", opt(b.security.group_mgmt_cipher.clone())),
        ("RSN capabilities", t((wavers_core::fields::field("rsn_caps").unwrap().get)(&b))),
        ("RSNX", t(b.security.rsnx.join(", "))),
        ("RSN override AKMs", t(b.security.override_akms.join(" "))),
        (
            "OWE transition",
            t(b.owe_transition_bssid.map(|m| format!("{m} {}", b.owe_transition_ssid.clone().unwrap_or_default())).unwrap_or_default()),
        ),
        ("Generation", gen_rt),
        ("PHY", t(format!("{} \u{b7} max {} Mbps", b.phy_mode(), b.max_rate_mbps as i64))),
        ("Capabilities", t(b.phy_cap_summary.clone())),
        ("HE/EHT features", t(b.he_eht_features.clone())),
        (
            "BSS color",
            if collides > 0 {
                RichText::new(format!("{} \u{2014} \u{26a0} collides with {collides} other BSS", b.bss_color.unwrap_or(0)))
                    .color(theme::AMBER)
            } else {
                opt(b.bss_color.map(|c| format!("{c}{}", if b.bss_color_disabled { " (disabled)" } else { "" })))
            },
        ),
        (
            "Basic rates",
            t(format!(
                "{}{}",
                b.basic_rates.clone().unwrap_or_default(),
                if b.has_11b_rates == Some(true) { " (802.11b enabled)" } else { "" }
            )),
        ),
        (
            "802.11k / v / r",
            t(format!("{} / {} / {}", if b.rrm { "yes" } else { "no" }, if b.btm { "yes" } else { "no" }, if b.ft { "yes" } else { "no" })),
        ),
        (
            "Mobility domain",
            opt(b.mobility_domain.clone().map(|m| {
                format!(
                    "{m} ({} BSSIDs){}",
                    mobility_domain_members(&b, &app.aps),
                    if b.ft_over_ds == Some(true) { ", FT over DS" } else { "" }
                )
            })),
        ),
        (
            "MLD",
            t(b.mld_mac
                .map(|m| format!("{m}{}", if mld_links.is_empty() { String::new() } else { format!(" \u{2192} {}", mld_links.join("; ")) }))
                .unwrap_or_default()),
        ),
        ("Reduced neighbor report", t(rnr.join("\n"))),
        ("Vendor IE OUIs", t(wavers_core::fields::vendor_ouis_label(&b))),
        ("Radio params from", yn(b.radio_params_from.is_some())),
    ];
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        ui.columns(2, |cols| {
            card(&mut cols[0], "Radio", &left);
            card(&mut cols[1], "Security & capabilities", &right);
        });
    });
}

fn fmt_bytes(b: Option<u64>) -> String {
    match b {
        None => String::new(),
        Some(x) if x >= 1 << 30 => format!("{:.2} GiB", x as f64 / (1u64 << 30) as f64),
        Some(x) if x >= 1 << 20 => format!("{:.1} MiB", x as f64 / (1u64 << 20) as f64),
        Some(x) => format!("{x} B"),
    }
}

pub fn connection(app: &mut App, ui: &mut Ui) {
    let Some(b) = app.aps.iter().find(|b| b.associated && !b.lingering).cloned() else {
        super::graph::empty_hint(ui, "Not associated with any access point");
        return;
    };
    let l = b.link.clone().unwrap_or_default();
    let sig = l.signal_dbm.map(f32::from).or(b.dbm_exact).unwrap_or(b.dbm() as f32);
    let chains = |v: &[i8]| {
        if v.is_empty() { String::new() } else { format!("[{}] dBm", v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")) }
    };
    let left: Vec<(&str, RichText)> = vec![
        ("SSID", RichText::new(b.display_ssid()).color(app.ssid_color(&b)).strong()),
        ("BSSID", t(b.bssid.to_string())),
        ("AP", t(format!("{} {}", super::app::display_vendor(&b), b.ap_name.clone().unwrap_or_default()))),
        ("Interface", t(l.iface.clone())),
        ("Security", RichText::new(&b.security.label).color(theme::security_color(&b.security.label).unwrap_or(theme::WPA2_BLUE))),
        ("AKM / PMF", t(format!("{} / {}", b.security.akms.join(" "), b.security.pmf.map_or("\u{2014}", |p| p.label())))),
        ("Channel", t(format!("{} \u{b7} ch {} \u{b7} {} MHz", b.band.map_or("?", |x| x.label()), b.channel, b.width_mhz))),
        (
            "Signal",
            RichText::new(format!("{sig:.0} dBm (avg {})", l.signal_avg_dbm.map_or("?".into(), |x| x.to_string())))
                .color(theme::signal_color(sig)),
        ),
        ("Per-chain signal", t(chains(&l.chain_signal))),
        ("Per-chain average", t(chains(&l.chain_signal_avg))),
        ("Noise floor", opt(l.noise_dbm.map(|n| format!("{n} dBm")))),
        ("SNR", opt(l.snr_db.map(|s| format!("{s:.0} dB")))),
        ("Channel busy", opt(l.channel_busy_pct.map(|p| format!("{p:.1}%")))),
        ("Connected", opt(l.connected_s.map(|s| format!("{}h {:02}m {:02}s", s / 3600, (s / 60) % 60, s % 60)))),
        ("Inactive", opt(l.inactive_ms.map(|m| format!("{m} ms")))),
        (
            "DTIM / beacon",
            t(format!(
                "{} / {} TU",
                l.dtim_period.map_or("?".into(), |x| x.to_string()),
                l.beacon_interval.map_or("?".into(), |x| x.to_string())
            )),
        ),
    ];
    let pct = |v: Option<f32>| v.map(|x| format!("{x:.1}%"));
    let right: Vec<(&str, RichText)> = vec![
        ("TX bitrate", opt(l.tx_bitrate_mbps.map(|x| format!("{x:.1} Mbit/s")))),
        ("TX PHY", t(l.tx_phy.clone())),
        ("RX bitrate", opt(l.rx_bitrate_mbps.map(|x| format!("{x:.1} Mbit/s")))),
        ("RX PHY", t(l.rx_phy.clone())),
        ("Expected throughput", opt(l.expected_throughput_mbps.map(|x| format!("{x:.0} Mbit/s")))),
        ("TX packets / bytes", t(format!("{} / {}", l.tx_packets.map_or("?".into(), |x| x.to_string()), fmt_bytes(l.tx_bytes)))),
        ("RX packets / bytes", t(format!("{} / {}", l.rx_packets.map_or("?".into(), |x| x.to_string()), fmt_bytes(l.rx_bytes)))),
        (
            "TX retries / failed",
            t(format!("{} / {}", l.tx_retries.map_or("?".into(), |x| x.to_string()), l.tx_failed.map_or("?".into(), |x| x.to_string()))),
        ),
        ("TX retry rate (interval)", opt(pct(l.tx_retry_rate_pct))),
        ("TX fail rate (interval)", opt(pct(l.tx_fail_rate_pct))),
        ("RX dropped", opt(l.rx_drop_misc)),
        ("Beacon loss", opt(l.beacon_loss)),
    ];
    let cands: Vec<(String, Color32)> = roam_candidates(&b, &app.aps)
        .into_iter()
        .take(6)
        .map(|c| {
            let d = c.dbm() - b.dbm();
            (
                format!("{} \u{b7} {} ch {} \u{b7} {} dBm ({d:+} dB)", c.bssid, c.band.map_or("?", |x| x.label()), c.channel, c.dbm()),
                theme::signal_color(c.dbm() as f32),
            )
        })
        .collect();
    egui::ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
        ui.columns(2, |cols| {
            card(&mut cols[0], "Link", &left);
            card(&mut cols[1], "Statistics", &right);
            let rc: Vec<(&str, RichText)> = if cands.is_empty() {
                vec![("Roam candidates", t("none visible"))]
            } else {
                cands.iter().map(|(s, c)| ("Roam candidate", RichText::new(s).color(*c))).collect()
            };
            cols[1].add_space(6.0);
            card(&mut cols[1], "Same SSID & security", &rc);
        });
    });
}

#[allow(dead_code)]
fn _b(_: &Bss) {}
