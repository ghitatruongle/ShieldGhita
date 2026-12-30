#![allow(dead_code)]

use super::bss::BssEntry;
use super::known::KnownDb;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Severity {
    Info,
    Warn,
    High,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiFinding {
    pub severity: Severity,
    pub kind: &'static str,
    pub ssid: String,
    pub bssid: String,
    pub detail: String,
}

pub fn security_strength(auth: u8) -> u8 {
    match auth {
        9 => 5,
        7 | 6 => 4,
        4 | 3 => 3,
        5 | 2 => 1,
        1 => 0,
        _ => 2,
    }
}

fn finding(severity: Severity, kind: &'static str, entry: &BssEntry, detail: &str) -> WifiFinding {
    WifiFinding {
        severity,
        kind,
        ssid: entry.ssid.clone(),
        bssid: entry.bssid.clone(),
        detail: detail.to_string(),
    }
}

fn evil_twins(by_ssid: &HashMap<&str, Vec<&BssEntry>>) -> Vec<WifiFinding> {
    let mut out = Vec::new();
    for group in by_ssid.values() {
        if group.len() < 2 {
            continue;
        }
        let weakest = group.iter().min_by_key(|e| security_strength(e.auth));
        let strongest = group.iter().max_by_key(|e| security_strength(e.auth));
        if let (Some(weak), Some(strong)) = (weakest, strongest) {
            if security_strength(strong.auth) - security_strength(weak.auth) >= 2 {
                out.push(finding(
                    Severity::High,
                    "evil-twin",
                    weak,
                    "cung SSID nhung bao mat yeu hon han",
                ));
            }
        }
    }
    out
}

fn channel_overlaps(bss: &[BssEntry]) -> Vec<WifiFinding> {
    let mut out = Vec::new();
    let mut by_channel: HashMap<u32, Vec<&BssEntry>> = HashMap::new();
    for entry in bss {
        if (1..=14).contains(&entry.channel) {
            by_channel.entry(entry.channel).or_default().push(entry);
        }
    }
    for (channel, group) in by_channel {
        if group.len() >= 3 {
            let loudest = group.iter().max_by_key(|e| e.rssi_dbm).unwrap();
            out.push(finding(
                Severity::Info,
                "channel-crowded",
                loudest,
                &format!("kenh {channel} co {} AP", group.len()),
            ));
        }
    }
    out
}

pub fn analyze(bss: &[BssEntry], known_before: &KnownDb, _now: i64) -> Vec<WifiFinding> {
    let mut findings = Vec::new();
    let mut by_ssid: HashMap<&str, Vec<&BssEntry>> = HashMap::new();
    for entry in bss {
        by_ssid.entry(entry.ssid.as_str()).or_default().push(entry);
        let strength = security_strength(entry.auth);
        if strength == 0 {
            findings.push(finding(
                Severity::High,
                "open-network",
                entry,
                "khong co mat khau",
            ));
        } else if strength <= 1 {
            findings.push(finding(
                Severity::High,
                "weak-crypto",
                entry,
                "WEP hoac WPA-NONE",
            ));
        }
        if !known_before.is_known(&entry.bssid) {
            findings.push(finding(
                Severity::Warn,
                "new-ap",
                entry,
                "chua tung thay tren may nay",
            ));
        }
    }
    findings.extend(evil_twins(&by_ssid));
    findings.extend(channel_overlaps(bss));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(bssid: &str, ssid: &str, auth: u8, channel: u32) -> BssEntry {
        BssEntry {
            ssid: ssid.to_string(),
            bssid: bssid.to_string(),
            channel,
            center_freq_mhz: 2437,
            rssi_dbm: -60,
            signal_percent: 80,
            auth,
            cipher: 4,
            phy: 0,
        }
    }

    #[test]
    fn test_open_network_is_high() {
        let db = KnownDb::empty_for_test();
        let bss = vec![entry("AA:BB:CC:00:00:03", "FreeWiFi", 1, 1)];
        let findings = analyze(&bss, &db, 5_000);
        assert!(findings
            .iter()
            .any(|f| f.kind == "open-network" && f.severity == Severity::High));
    }

    #[test]
    fn test_evil_twin_detected_on_same_ssid() {
        let db = KnownDb::empty_for_test();
        let bss = vec![
            entry("AA:BB:CC:00:00:04", "Nha", 7, 6),
            entry("AA:BB:CC:00:00:05", "Nha", 1, 6),
        ];
        let findings = analyze(&bss, &db, 5_000);
        assert!(findings.iter().any(|f| f.kind == "evil-twin"));
    }

    #[test]
    fn test_same_second_rescan_does_not_reflag_new_ap() {
        let mut db = KnownDb::empty_for_test();
        let bss = vec![entry("AA:BB:CC:00:00:06", "Moi", 7, 1)];

        let first = analyze(&bss, &db, 7_000);
        assert_eq!(first.iter().filter(|f| f.kind == "new-ap").count(), 1);
        db.merge(&bss, 7_000);

        let second = analyze(&bss, &db, 7_000);
        assert!(
            !second.iter().any(|f| f.kind == "new-ap"),
            "rescan in the same second must not reflag the AP as new"
        );
    }

    #[test]
    fn test_genuinely_new_ap_among_known_is_flagged_once() {
        let mut db = KnownDb::empty_for_test();
        db.merge(&[entry("AA:BB:CC:00:00:07", "Cu", 7, 6)], 1_000);
        let bss = vec![
            entry("AA:BB:CC:00:00:07", "Cu", 7, 6),
            entry("AA:BB:CC:00:00:08", "Moi", 7, 11),
        ];
        let findings = analyze(&bss, &db, 2_000);
        let new_aps: Vec<&str> = findings
            .iter()
            .filter(|f| f.kind == "new-ap")
            .map(|f| f.bssid.as_str())
            .collect();
        assert_eq!(new_aps, vec!["AA:BB:CC:00:00:08"]);
    }

    #[test]
    fn test_strong_single_ap_has_no_high_findings() {
        let db = KnownDb::empty_for_test();
        let bss = vec![entry("AA:BB:CC:00:00:09", "Nha", 9, 36)];
        assert!(!analyze(&bss, &db, 1)
            .iter()
            .any(|f| f.severity == Severity::High));
    }

    #[test]
    fn test_crowded_channel_is_info_only() {
        let db = KnownDb::empty_for_test();
        let bss = vec![
            entry("AA:00:00:00:00:01", "A", 7, 6),
            entry("AA:00:00:00:00:02", "B", 7, 6),
            entry("AA:00:00:00:00:03", "C", 7, 6),
        ];
        let findings = analyze(&bss, &db, 1);
        assert!(findings.iter().any(|f| f.kind == "channel-crowded"));
        assert!(findings
            .iter()
            .filter(|f| f.kind == "channel-crowded")
            .all(|f| f.severity == Severity::Info));
    }

    #[test]
    fn test_severity_as_str() {
        assert_eq!(Severity::Info.as_str(), "INFO");
        assert_eq!(Severity::Warn.as_str(), "WARN");
        assert_eq!(Severity::High.as_str(), "HIGH");
    }
}
