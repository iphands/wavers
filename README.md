# wavers

A Wi-Fi analyzer for Linux, written in Rust. It is a rewrite of
[WaveScope](https://github.com/yurividal/WaveScope).

![wavers](docs/screenshot.png)

## What it does

- **Spectrum view.** One channel graph per band (2.4, 5 and 6 GHz). Shapes are
  drawn at the real bonded width, including 320 MHz and EHT puncturing. SSIDs
  that share one radio are grouped. Channel ticks are coloured by U-NII
  sub-band, and DFS and PSC channels are marked.
- **AP table.** 38 columns with sorting, multi-select, pinned columns, column
  profiles, filters, known SSIDs, labels and AP groups.
- **Analysis.** Channel congestion, BSS colour collisions, roaming candidates,
  and 17 configuration checks (6 GHz security rules, WPA3/OWE without PMF,
  802.11b rates, 2.4 GHz overlap and more).
- **Details and Connection tabs.** Every decoded element, plus link telemetry:
  PHY rate (MCS/NSS/GI), per-chain signal, SNR, channel-busy % and TX
  retry/fail rate.
- **Channel Planner.** Pick the AP to optimise and record while walking the
  house, marking rooms if you like (unmarked walks are split into 30 s
  segments). Every channel the AP could use in its band, at its current width,
  is ranked by the neighbour interference heard across all spots. Each spot
  counts equally, and a radio carrying several SSIDs counts once. You get a
  recommendation to move or to stay, the suggested primary channel for wide
  blocks, and the neighbours to blame. Surveys can be saved and reopened.
- **Tools.** Find AP (audio beeper), Compare, channel allocation charts,
  session save/open (WaveScope sessions open too) and CSV export.

## How it differs from WaveScope

| | WaveScope | wavers |
|---|---|---|
| Data source | regex-parses `iw` text output | nl80211 over netlink: raw kernel scan cache, station and survey dumps |
| 802.11 decoding | iw, plus hex for elements iw doesn't decode | own panic-free decoder (`wavers-ie`), fuzzed with proptest |
| Runtime | Python, PyQt6, pyqtgraph, numpy, iw | a single native binary |
| Privileges | none for scanning | none: reading the scan cache is unprivileged; fresh scans are requested via nl80211 when permitted, otherwise via `nmcli dev wifi rescan` |

Packet capture and the nmcli list data source are not ported.

## Running

```sh
cargo run --release              # live, first managed Wi-Fi interface
cargo run --release -- --demo    # built-in demo scene (6 GHz, Wi-Fi 7, MLD …)
cargo run --release -- scan      # CLI: decoded scan table (--json, --raw)
cargo run --release -- watch -n 5
cargo run --release -- link | survey | ifaces | decode <fixture>
```

Settings are stored in `~/.config/wavers/`. Labels, known SSIDs and the
downloaded OUI registry are in `~/.local/share/wavers/`. On first start, labels
and known SSIDs are imported once from WaveScope's data directory.

## Layout

| Crate | Contents |
|---|---|
| `crates/wavers-ie` | IEEE 802.11 element decoder: bytes in, typed structs out, no I/O |
| `crates/wavers-core` | GUI-free core: nl80211 / replay backends, derive (`Bss`), scanner engine, analysis, issues, field registry, vendor DB, persistence |
| `crates/wavers` | egui/eframe app and CLI |
| `xtask` | dev tasks: `capture`, `anonymise`, `diff-wavescope`, `gen-demo`, `gen-oui` |

## Testing

```sh
cargo test --workspace
cargo xtask capture --trigger --with-iw -o fixtures/private/x.json   # record live data
cargo xtask diff-wavescope --fixture fixtures/private/x.json        # parity vs WaveScope's parser
cargo xtask anonymise fixtures/private/x.json fixtures/<name>/scan.json
```

`fixtures/private/` is git-ignored. Only commit anonymised fixtures: the
anonymiser rewrites SSIDs, BSSIDs (including those inside RNR, MLD and vendor
elements), WPS identity and AP names, while preserving the OUI, U/L bit and
low nibble so that radio grouping still works.

To render a screenshot without touching your screen:
`WAVERS_SCREENSHOT=out.png [WAVERS_SCREENSHOT_TAB=details] wavers --demo`.

## License

MIT. See `LICENSE` and `NOTICE`.
