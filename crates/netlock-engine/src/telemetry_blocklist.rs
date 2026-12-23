use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use netlock_domain::TelemetryCategoryState;

/// Curated opt-in Windows telemetry / spy blocklist inspired by WindowsSpyBlocker.
/// Carefully excludes Cloudflare WARP, DHCP, DNS 53, and loopback endpoints.
pub struct TelemetryCategory {
    pub id: &'static str,
    pub ipv4_cidrs: &'static [(Ipv4Addr, u32)],
}

pub const TELEMETRY_CATEGORIES: &[TelemetryCategory] = &[
    TelemetryCategory {
        id: "windows_telemetry",
        ipv4_cidrs: &[
            (Ipv4Addr::new(40, 77, 226, 0), 0xFFFF_FF00),    // Microsoft telemetry endpoints
            (Ipv4Addr::new(52, 184, 217, 0), 0xFFFF_FF00),   // Vortex / Diagnostics telemetry
            (Ipv4Addr::new(13, 66, 200, 0), 0xFFFF_FF00),    // DiagTrack telemetry pool
            (Ipv4Addr::new(20, 42, 65, 0), 0xFFFF_FF00),     // Events.data.microsoft.com pool
        ],
    },
    TelemetryCategory {
        id: "error_reporting",
        ipv4_cidrs: &[
            (Ipv4Addr::new(65, 55, 252, 0), 0xFFFF_FF00),    // watson.telemetry.microsoft.com
            (Ipv4Addr::new(64, 4, 54, 0), 0xFFFF_FF00),      // oca.telemetry.microsoft.com
        ],
    },
    TelemetryCategory {
        id: "advertising",
        ipv4_cidrs: &[
            (Ipv4Addr::new(20, 190, 128, 0), 0xFFFF_FF00),   // Optional ads/telemetry pool
        ],
    },
];

/// Returns all `(category_id, addr, mask)` entries whose state is `TelemetryCategoryState::Block`.
pub fn active_telemetry_block_cidrs(
    enabled: bool,
    categories: &BTreeMap<String, TelemetryCategoryState>,
) -> Vec<(&'static str, Ipv4Addr, u32)> {
    if !enabled {
        return Vec::new();
    }
    let mut out = Vec::new();
    for cat in TELEMETRY_CATEGORIES {
        let state = categories
            .get(cat.id)
            .copied()
            .unwrap_or(TelemetryCategoryState::Ignore);
        if state == TelemetryCategoryState::Block {
            for &(addr, mask) in cat.ipv4_cidrs {
                out.push((cat.id, addr, mask));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_blocklist_respects_opt_in_and_category_states() {
        let mut map = BTreeMap::new();
        map.insert("windows_telemetry".to_string(), TelemetryCategoryState::Block);
        map.insert("error_reporting".to_string(), TelemetryCategoryState::Allow);

        assert!(active_telemetry_block_cidrs(false, &map).is_empty());
        let active = active_telemetry_block_cidrs(true, &map);
        assert!(!active.is_empty());
        assert!(active.iter().all(|(id, _, _)| *id == "windows_telemetry"));
    }
}
