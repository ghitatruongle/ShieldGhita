#![allow(dead_code)]

use super::bss::BssEntry;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownAp {
    pub bssid: String,
    pub ssid: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub auth: u8,
    pub channel: u32,
}

#[derive(Debug, Clone, Default)]
pub struct KnownDb {
    path: PathBuf,
    entries: Vec<KnownAp>,
}

fn db_path() -> PathBuf {
    crate::modules::paths::data_dir().join("wifi_known_aps.json")
}

impl KnownDb {
    pub fn load() -> Self {
        let path = db_path();
        let entries = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<Vec<KnownAp>>(&text).ok())
            .unwrap_or_default();
        Self { path, entries }
    }

    pub fn empty_for_test() -> Self {
        Self {
            path: PathBuf::new(),
            entries: Vec::new(),
        }
    }

    pub fn is_known(&self, bssid: &str) -> bool {
        self.entries.iter().any(|k| k.bssid == bssid)
    }

    pub fn first_seen(&self, bssid: &str) -> Option<i64> {
        self.entries
            .iter()
            .find(|k| k.bssid == bssid)
            .map(|k| k.first_seen)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn merge(&mut self, bss: &[BssEntry], now: i64) {
        for entry in bss {
            match self.entries.iter_mut().find(|k| k.bssid == entry.bssid) {
                Some(known) => {
                    known.last_seen = now;
                    known.ssid = entry.ssid.clone();
                    known.auth = entry.auth;
                    known.channel = entry.channel;
                }
                None => self.entries.push(KnownAp {
                    bssid: entry.bssid.clone(),
                    ssid: entry.ssid.clone(),
                    first_seen: now,
                    last_seen: now,
                    auth: entry.auth,
                    channel: entry.channel,
                }),
            }
        }
    }

    pub fn prune(&mut self, retention_hours: u64, now: i64) {
        let cutoff = now.saturating_sub((retention_hours as i64).saturating_mul(3600));
        self.entries.retain(|k| k.last_seen >= cutoff);
    }

    pub fn save(&self) {
        if self.path.as_os_str().is_empty() {
            return;
        }
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(text) = serde_json::to_string_pretty(&self.entries) {
            let _ = std::fs::write(&self.path, text);
        }
    }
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
    fn test_merge_is_idempotent_and_keeps_first_seen() {
        let mut db = KnownDb::empty_for_test();
        db.merge(&[entry("AA:BB:CC:00:00:01", "Nha", 7, 6)], 1_000);
        db.merge(&[entry("AA:BB:CC:00:00:01", "Nha", 7, 6)], 2_000);
        assert_eq!(db.len(), 1);
        assert_eq!(db.first_seen("AA:BB:CC:00:00:01"), Some(1_000));
        assert!(db.is_known("AA:BB:CC:00:00:01"));
    }

    #[test]
    fn test_prune_drops_stale_entries() {
        let mut db = KnownDb::empty_for_test();
        db.merge(&[entry("AA:BB:CC:00:00:02", "Hang", 1, 11)], 0);
        assert!(db.is_known("AA:BB:CC:00:00:02"));
        db.prune(168, 169 * 3600);
        assert!(!db.is_known("AA:BB:CC:00:00:02"));
        assert!(db.is_empty());
    }

    #[test]
    fn test_prune_keeps_fresh_entry() {
        let mut db = KnownDb::empty_for_test();
        db.merge(&[entry("AA:BB:CC:00:00:03", "Moi", 7, 1)], 100 * 3600);
        db.prune(168, 200 * 3600);
        assert!(db.is_known("AA:BB:CC:00:00:03"));
    }

    #[test]
    fn test_empty_for_test_never_touches_disk() {
        let db = KnownDb::empty_for_test();
        assert!(db.is_empty());
        db.save();
        assert_eq!(db.first_seen("nope"), None);
    }
}
