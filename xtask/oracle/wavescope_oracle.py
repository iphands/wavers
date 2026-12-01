"""Differential oracle: run WaveScope's own iw-text parser and print the
fields wavers derives, as JSON keyed by lower-case BSSID.

Usage (with WaveScope's venv):  python wavescope_oracle.py <wavescope_dir> <iw_scan_dump_-u.txt>
"""
import json
import os
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, sys.argv[1])

from wavescope_app import core_scanner as sc  # noqa: E402

text = open(sys.argv[2], encoding="utf-8", errors="replace").read()
out = {}
for bssid, d in sc.parse_iw_scan(text).items():
    ap = sc._ap_from_iw(dict(d, bssid=bssid))
    if ap is None:
        continue
    sc._apply_iw_fields(ap, d, None)
    out[bssid] = {
        "ssid": ap.ssid,
        "freq_mhz": ap.freq_mhz,
        "dbm": round(d["dbm_exact"]) if d.get("dbm_exact") is not None else None,
        "wifi_gen": ap.wifi_gen or None,
        "width_mhz": ap.bandwidth_mhz,
        "center_mhz": d.get("iw_center_freq"),
        "channel_span": sc.get_ap_channel_span(ap),
        "akms": list(d.get("akm_suites", ())),
        "pmf": d.get("pmf"),
        "security": ap.security_short,
        "max_rate_mbps": ap.rate_mbps,
        "station_count": d.get("station_count"),
        "chan_util": d.get("chan_util"),
        "dtim_period": d.get("dtim_period"),
        "country": d.get("country"),
        "country_power": d.get("country_power"),
        "bss_color": d.get("bss_color"),
        "basic_rates": d.get("basic_rates"),
        "has_11b_rates": d.get("has_11b_rates"),
        "rrm": d.get("rrm"),
        "btm": d.get("btm"),
        "ft": d.get("ft", False),
        "mobility_domain": d.get("mobility_domain"),
        "phy_cap_summary": d.get("phy_cap_summary", ""),
        "he_eht_features": d.get("he_eht_features", ""),
        "tpc_tx_power_dbm": d.get("tpc_tx_power_dbm"),
        "power_constraint_db": d.get("power_constraint_db"),
        "wps_manufacturer": d.get("wps_manufacturer"),
        "ap_name": d.get("ap_name"),
        "group_mgmt_cipher": d.get("group_mgmt_cipher"),
        "mld_mac": d.get("mld_mac"),
        "beacon_interval_tu": d.get("beacon_interval_tu"),
        "rsnx": d.get("rsnx_caps", ""),
        "phy_mode": ap.phy_mode,
        "kvr": ap.kvr_flags,
        # iw 6.17 omits the HE MCS/NSS map for 20 MHz-only HE PHYs (it is
        # folded into "PPE Threshold"), so WaveScope's HE rate is unknown there.
        "_he_rx_sets_seen": bool(d.get("_he_rx_sets")),
    }
print(json.dumps(out, indent=1, sort_keys=True))
