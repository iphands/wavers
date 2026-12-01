//! Manufacturer lookup from the IEEE OUI registry (port of core_vendor.py).

mod oui;

pub use oui::{OuiDb, format_display, group_display_label};
