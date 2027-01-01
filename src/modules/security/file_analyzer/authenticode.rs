use crate::modules::telemetry::cpu_map::{verify_authenticode_trust, SignerTrust};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

fn trust_cache() -> &'static Mutex<HashMap<(String, u64), SignerTrust>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, u64), SignerTrust>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn check_file_signature(path: &Path) -> SignerTrust {
    let key_path = path.to_string_lossy().to_ascii_lowercase();
    let mtime = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = (key_path.clone(), mtime);
    if let Ok(guard) = trust_cache().lock() {
        if let Some(hit) = guard.get(&key) {
            return *hit;
        }
    }
    let trust = verify_authenticode_trust(&path.to_string_lossy());
    if let Ok(mut guard) = trust_cache().lock() {
        if guard.len() > 2048 {
            guard.clear();
        }
        guard.insert(key, trust);
    }
    trust
}
