use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_listen_addr")]
    pub dns_listen_addr: String,
    #[serde(default = "default_listen_port")]
    pub dns_listen_port: u16,
    #[serde(default = "default_upstream_dns")]
    pub upstream_dns: Vec<String>,
    #[serde(default = "default_blocklist_urls")]
    pub blocklist_urls: Vec<String>,
    #[serde(default)]
    pub custom_blocked_domains: Vec<String>,
    #[serde(default)]
    pub custom_allowed_domains: Vec<String>,
    #[serde(default = "default_true")]
    pub protection_enabled: bool,
    #[serde(default = "default_true")]
    pub start_with_windows: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default = "default_true")]
    pub enable_block_notifications: bool,
    /// Auto-update checker (0.1.5-alpha2): query the GitHub releases API once
    /// at startup and every 12h. False = feature fully off (no network call).
    #[serde(default = "default_true")]
    pub check_updates: bool,
    #[serde(default = "default_log_max_entries")]
    pub log_max_entries: usize,
    #[serde(default = "default_auto_update_hours")]
    pub auto_update_blocklist_hours: u64,
    #[serde(default)]
    pub last_blocklist_update: Option<String>,
    #[serde(default = "default_false")]
    pub network_wide_adblock_enabled: bool,
    #[serde(default = "default_false")]
    pub attack_detection_enabled: bool,
    #[serde(default = "default_false")]
    pub auto_block_attacks: bool,
    #[serde(default = "default_false")]
    pub arp_spoof_detection: bool,
    #[serde(default = "default_rate_limit")]
    pub dns_flood_rate_limit: u32,
    #[serde(default = "default_window_width")]
    pub window_width: u32,
    #[serde(default = "default_window_height")]
    pub window_height: u32,
    #[serde(default = "default_window_coord")]
    pub window_x: i32,
    #[serde(default = "default_window_coord")]
    pub window_y: i32,
    #[serde(default)]
    pub window_maximized: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray_on_minimize: bool,
    #[serde(default)]
    pub start_hidden_in_tray: bool,
    /// Admin Edition only: serve the LAN web panel on port 2525.
    /// Toggling requires an app restart (the listener binds once at startup).
    #[serde(default = "default_true")]
    pub admin_panel_enabled: bool,
    /// RAM Map: automatically purge the standby list when free RAM drops
    /// below the threshold. Off by default — the manual buttons always work.
    #[serde(default)]
    pub rammap_auto_clean_enabled: bool,
    /// Free-RAM threshold (MB) that triggers the RAM Map auto-clean purge.
    #[serde(default = "default_ram_clean_threshold_mb")]
    pub rammap_auto_clean_threshold_mb: u64,
    /// One-time migration flag: legacy 5353 -> 53 port fix. Prevents
    /// overriding a deliberate user choice of 5353 on every load.
    #[serde(default)]
    pub port_migrated_from_5353: bool,
    /// WFP custom remote IPv4 addresses to block when protection is ON.
    /// Empty = DNS blocker only (default public path).
    #[serde(default)]
    pub wfp_blocked_ips: Vec<String>,
    /// WFP custom local TCP ports to block (inbound accept) when protection is ON.
    #[serde(default)]
    pub wfp_blocked_ports: Vec<u16>,
    #[serde(default = "default_location_scan_max_files")]
    pub location_scan_max_files: usize,
    #[serde(default)]
    pub location_scan_extensions: Vec<String>,
    #[serde(default)]
    pub onboarding_done: bool,
    #[serde(default)]
    pub adblock_client_rules: Vec<String>,
    /// "auto" = yield to a detected VPN/security DNS controller (LAN-only
    /// service, system DNS untouched). "override" = keep forcing 127.0.0.1.
    #[serde(default = "default_dns_conflict_mode")]
    pub dns_conflict_mode: String,
    #[serde(default = "default_false")]
    pub av_realtime_enabled: bool,
    #[serde(default = "default_false")]
    pub av_auto_quarantine_critical: bool,
    #[serde(default = "default_false")]
    pub av_canary_autolock: bool,
    #[serde(default = "default_false")]
    pub av_canary_in_folders: bool,
    #[serde(default)]
    pub av_signature_url: String,
    #[serde(default = "default_false")]
    pub wifi_probe_enabled: bool,
    #[serde(default = "default_false")]
    pub wifi_probe_allow_unknown: bool,
    #[serde(default = "default_probe_interval")]
    pub wifi_probe_interval_ms: u64,
    #[serde(default = "default_probe_max")]
    pub wifi_probe_max_attempts: usize,
    #[serde(default = "default_known_retention")]
    pub wifi_known_retention_hours: u64,
    #[serde(default = "default_rtl_host")]
    pub radio_rtl_tcp_host: String,
    #[serde(default = "default_rtl_port")]
    pub radio_rtl_tcp_port: u16,
    #[serde(default = "default_radio_volume")]
    pub radio_volume: u8,
    #[serde(default)]
    pub radio_last_station: String,
    #[serde(default = "default_radio_country")]
    pub radio_country: String,
}

fn default_dns_conflict_mode() -> String {
    "auto".to_string()
}

fn default_location_scan_max_files() -> usize {
    5000
}

fn default_ram_clean_threshold_mb() -> u64 {
    512
}

fn default_listen_addr() -> String {
    "127.0.0.1".to_string()
}

fn default_listen_port() -> u16 {
    53
}

fn default_upstream_dns() -> Vec<String> {
    vec![
        "https://1.1.1.1/dns-query".to_string(),
        "https://8.8.8.8/dns-query".to_string(),
        "https://9.9.9.9/dns-query".to_string(),
    ]
}

fn default_blocklist_urls() -> Vec<String> {
    vec![
        "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt".to_string(),
        "https://small.oisd.nl".to_string(),
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".to_string(),
        "https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt".to_string(),
        "https://raw.githubusercontent.com/bigdargon/hostsVN/master/hosts".to_string(),
        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt".to_string(),
    ]
}

fn default_log_max_entries() -> usize {
    1000
}

fn default_auto_update_hours() -> u64 {
    24
}

fn default_true() -> bool {
    true
}

fn default_false() -> bool {
    false
}

fn default_probe_interval() -> u64 {
    6000
}

fn default_probe_max() -> usize {
    8
}

fn default_known_retention() -> u64 {
    168
}

fn default_rtl_host() -> String {
    "127.0.0.1".to_string()
}

fn default_rtl_port() -> u16 {
    1234
}

fn default_radio_volume() -> u8 {
    70
}

fn default_radio_country() -> String {
    "VN".to_string()
}

fn default_rate_limit() -> u32 {
    80
}

fn default_window_width() -> u32 {
    1160
}

fn default_window_height() -> u32 {
    800
}

fn default_window_coord() -> i32 {
    -1
}

fn default_language() -> String {
    "vi".to_string()
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            dns_listen_addr: "127.0.0.1".to_string(),
            dns_listen_port: 53,
            upstream_dns: vec![
                "https://1.1.1.1/dns-query".to_string(),
                "https://8.8.8.8/dns-query".to_string(),
                "https://9.9.9.9/dns-query".to_string(),
            ],
            blocklist_urls: vec![
                "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt".to_string(),
                "https://small.oisd.nl".to_string(),
                "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".to_string(),
                "https://raw.githubusercontent.com/anudeepND/blacklist/master/adservers.txt"
                    .to_string(),
                "https://raw.githubusercontent.com/bigdargon/hostsVN/master/hosts".to_string(),
            ],
            custom_blocked_domains: Vec::new(),
            custom_allowed_domains: Vec::new(),
            protection_enabled: true,
            start_with_windows: true,
            minimize_to_tray: true,
            language: "vi".to_string(),
            enable_block_notifications: true,
            check_updates: true,
            log_max_entries: 1000,
            auto_update_blocklist_hours: 24,
            last_blocklist_update: None,
            network_wide_adblock_enabled: false,
            attack_detection_enabled: false,
            auto_block_attacks: false,
            arp_spoof_detection: false,
            dns_flood_rate_limit: 80,
            window_width: 1160,
            window_height: 800,
            window_x: -1,
            window_y: -1,
            window_maximized: false,
            minimize_to_tray_on_minimize: true,
            start_hidden_in_tray: false,
            admin_panel_enabled: true,
            rammap_auto_clean_enabled: false,
            rammap_auto_clean_threshold_mb: default_ram_clean_threshold_mb(),
            port_migrated_from_5353: false,
            wfp_blocked_ips: Vec::new(),
            wfp_blocked_ports: Vec::new(),
            location_scan_max_files: default_location_scan_max_files(),
            location_scan_extensions: Vec::new(),
            onboarding_done: false,
            adblock_client_rules: Vec::new(),
            dns_conflict_mode: default_dns_conflict_mode(),
            av_realtime_enabled: false,
            av_auto_quarantine_critical: false,
            av_canary_autolock: false,
            av_canary_in_folders: false,
            av_signature_url: String::new(),
            wifi_probe_enabled: false,
            wifi_probe_allow_unknown: false,
            wifi_probe_interval_ms: default_probe_interval(),
            wifi_probe_max_attempts: default_probe_max(),
            wifi_known_retention_hours: default_known_retention(),
            radio_rtl_tcp_host: default_rtl_host(),
            radio_rtl_tcp_port: default_rtl_port(),
            radio_volume: default_radio_volume(),
            radio_last_station: String::new(),
            radio_country: default_radio_country(),
        }
    }
}

impl AppConfig {
    pub fn config_path() -> PathBuf {
        let app_data = crate::modules::paths::data_base();
        PathBuf::from(app_data)
            .join("ShieldGhita")
            .join("config.toml")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        let file_existed = path.exists();
        let mut config = if file_existed {
            match fs::read_to_string(&path) {
                Ok(content) => match toml::from_str::<Self>(&content) {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::error!(
                            "config.toml is invalid ({}); quarantining and loading defaults",
                            e
                        );
                        let backup = path.with_extension("toml.corrupt");
                        let _ = fs::rename(&path, &backup);
                        Self::default()
                    }
                },
                Err(e) => {
                    tracing::warn!("Failed to read config.toml: {}; using defaults", e);
                    Self::default()
                }
            }
        } else {
            let config = Self {
                language: detect_first_run_language(),
                ..Self::default()
            };
            let _ = config.save();
            // Fresh install already carries the full default blocklists and
            // port 53, so skip the migration/merge steps below.
            return config;
        };

        // One-time 5353 -> 53 migration: legacy dev builds bound 5353. Only
        // migrate once (flag) so a deliberate user choice of 5353 is honored.
        if config.dns_listen_port == 5353 && !config.port_migrated_from_5353 {
            config.dns_listen_port = 53;
            config.port_migrated_from_5353 = true;
            let _ = config.save();
        }

        // Only merge new defaults on fresh installs (handled via early return
        // above). Existing user configs are left untouched so user removals
        // are not resurrected on every restart. New defaults reach existing
        // users via explicit "Update Blocklists" or a future schema version.
        let _ = file_existed;

        config
    }

    pub fn save(&self) -> Result<(), Box<dyn std::error::Error>> {
        let result = self.write_config();
        if let Err(e) = &result {
            // Track 2: callers use `let _ = save()` widely — surface silent
            // failures (disk full / ACL) in the log with the path for triage.
            tracing::warn!(
                "Config save failed ({}): {e}",
                Self::config_path().display()
            );
        }
        result
    }

    fn write_config(&self) -> Result<(), Box<dyn std::error::Error>> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = toml::to_string_pretty(self)?;
        // Atomic write: tmp + rename + sync so a crash mid-write cannot leave
        // a truncated config.toml.
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, &content)?;
        // Best-effort fsync before rename for durability (needs a write handle on Windows).
        if let Ok(f) = fs::OpenOptions::new().write(true).open(&tmp) {
            let _ = f.sync_all();
        }
        fs::rename(&tmp, &path)?;
        if let Some(parent) = path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }

    pub fn set_autostart_registry(enable: bool) {
        let exe_path =
            std::env::current_exe().unwrap_or_else(|_| PathBuf::from("shield_ghita.exe"));
        let exe_str = exe_path.to_string_lossy().to_string();

        let mut cmd = std::process::Command::new("reg");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        if enable {
            cmd.args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "ShieldGhita",
                "/t",
                "REG_SZ",
                "/d",
                &format!("\"{}\" --autostart", exe_str),
                "/f",
            ]);
        } else {
            cmd.args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "ShieldGhita",
                "/f",
            ]);
        }
        let _ = cmd.output();
    }
}

const INSTALLER_LANGUAGE_KEY: &str = r"Software\ShieldGhita";

fn map_ui_language_to_code(langid: u16) -> String {
    match langid & 0x03ff {
        0x002a => "vi".to_string(),
        0x0004 => "zh".to_string(),
        0x0019 => "ru".to_string(),
        _ => "en".to_string(),
    }
}

#[cfg(windows)]
fn read_installer_language_registry() -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};

    let subkey: Vec<u16> = INSTALLER_LANGUAGE_KEY
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let value_name: Vec<u16> = "Language"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = [0u16; 32];
    let mut data_size = (buf.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            PCWSTR(value_name.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut data_size),
        )
    };
    if status.is_err() {
        return None;
    }
    let chars_len = (data_size as usize / 2).min(buf.len());
    let text = String::from_utf16_lossy(&buf[..chars_len]);
    let text = text.trim_end_matches('\0').trim();
    match text {
        "vi" | "en" | "zh" | "ru" => Some(text.to_string()),
        _ => None,
    }
}

#[cfg(windows)]
fn detect_first_run_language() -> String {
    if let Some(code) = read_installer_language_registry() {
        return code;
    }
    let langid = unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() };
    map_ui_language_to_code(langid)
}

#[cfg(not(windows))]
fn detect_first_run_language() -> String {
    "vi".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_window_fields_roundtrip() {
        let cfg = AppConfig {
            window_width: 1280,
            window_height: 720,
            window_x: 55,
            window_y: 66,
            window_maximized: true,
            minimize_to_tray_on_minimize: false,
            start_hidden_in_tray: true,
            ..AppConfig::default()
        };

        let serialized = toml::to_string_pretty(&cfg).unwrap();
        let parsed: AppConfig = toml::from_str(&serialized).unwrap();

        assert_eq!(parsed.window_width, 1280);
        assert_eq!(parsed.window_height, 720);
        assert_eq!(parsed.window_x, 55);
        assert_eq!(parsed.window_y, 66);
        assert!(parsed.window_maximized);
        assert!(!parsed.minimize_to_tray_on_minimize);
        assert!(parsed.start_hidden_in_tray);
    }

    #[test]
    fn test_wfp_rule_fields_default_empty_and_roundtrip() {
        let cfg = AppConfig {
            wfp_blocked_ips: vec!["10.0.0.9".to_string()],
            wfp_blocked_ports: vec![445u16],
            ..AppConfig::default()
        };
        let json = toml::to_string_pretty(&cfg).unwrap();
        let parsed: AppConfig = toml::from_str(&json).unwrap();
        assert_eq!(parsed.wfp_blocked_ips, vec!["10.0.0.9".to_string()]);
        assert_eq!(parsed.wfp_blocked_ports, vec![445u16]);
        let empty: AppConfig = toml::from_str("language = \"en\"\n").unwrap();
        assert!(empty.wfp_blocked_ips.is_empty());
        assert!(empty.wfp_blocked_ports.is_empty());
    }

    #[test]
    fn test_legacy_config_without_window_fields_parses() {
        let legacy = r#"
dns_listen_addr = "127.0.0.1"
dns_listen_port = 53
upstream_dns = ["https://1.1.1.1/dns-query"]
blocklist_urls = ["https://example.invalid/hosts"]
custom_blocked_domains = []
custom_allowed_domains = []
protection_enabled = true
log_max_entries = 500
auto_update_blocklist_hours = 24
"#;
        let parsed: AppConfig = toml::from_str(legacy).expect("legacy config must parse");
        assert_eq!(parsed.window_width, 1160);
        assert_eq!(parsed.window_height, 800);
        assert_eq!(parsed.window_x, -1);
        assert_eq!(parsed.window_y, -1);
        assert!(!parsed.window_maximized);
        assert!(parsed.minimize_to_tray_on_minimize);
        assert!(!parsed.start_hidden_in_tray);
    }

    #[test]
    fn test_language_roundtrip_and_defaults() {
        use crate::modules::i18n::{code_to_index, EN, VI, ZH};
        for (code, expected) in [("vi", VI), ("en", EN), ("zh", ZH)] {
            let cfg = AppConfig {
                language: code.to_string(),
                ..AppConfig::default()
            };
            let serialized = toml::to_string_pretty(&cfg).unwrap();
            let parsed: AppConfig = toml::from_str(&serialized).unwrap();
            assert_eq!(parsed.language, code);
            assert_eq!(code_to_index(&parsed.language), expected);
        }

        let legacy = r#"
dns_listen_addr = "127.0.0.1"
dns_listen_port = 53
"#;
        let parsed: AppConfig = toml::from_str(legacy).unwrap();
        assert_eq!(parsed.language, "vi");
    }

    #[test]
    fn test_ui_language_mapping() {
        assert_eq!(map_ui_language_to_code(0x042a), "vi");
        assert_eq!(map_ui_language_to_code(0x0804), "zh");
        assert_eq!(map_ui_language_to_code(0x0c04), "zh");
        assert_eq!(map_ui_language_to_code(0x0409), "en");
        assert_eq!(map_ui_language_to_code(0x0419), "ru");
        assert_eq!(map_ui_language_to_code(0x0000), "en");
    }

    #[test]
    #[cfg(windows)]
    fn test_detect_first_run_language_returns_supported_code() {
        let code = detect_first_run_language();
        assert!(code == "vi" || code == "en" || code == "zh" || code == "ru");
    }

    #[test]
    fn test_wifi_defaults() {
        let config = AppConfig::default();
        assert!(!config.wifi_probe_enabled);
        assert!(!config.wifi_probe_allow_unknown);
        assert_eq!(config.wifi_probe_interval_ms, 6000);
        assert_eq!(config.wifi_probe_max_attempts, 8);
        assert_eq!(config.wifi_known_retention_hours, 168);
    }

    #[test]
    fn test_config_without_wifi_fields_still_parses() {
        let legacy = "dns_listen_port = 53\nlanguage = \"vi\"\n";
        let config: AppConfig = toml::from_str(legacy).expect("legacy config must still load");
        assert!(!config.wifi_probe_enabled);
        assert_eq!(config.wifi_probe_max_attempts, 8);
        assert_eq!(config.wifi_known_retention_hours, 168);
    }

    #[test]
    fn test_config_with_wifi_fields_parses() {
        let text = "wifi_probe_enabled = true\nwifi_probe_interval_ms = 9000\n";
        let config: AppConfig = toml::from_str(text).expect("wifi config must parse");
        assert!(config.wifi_probe_enabled);
        assert_eq!(config.wifi_probe_interval_ms, 9000);
        assert_eq!(config.wifi_probe_max_attempts, 8);
    }

    #[test]
    fn test_wifi_round_trip_serde() {
        let config = AppConfig {
            wifi_probe_enabled: true,
            wifi_probe_allow_unknown: true,
            wifi_probe_interval_ms: 7500,
            wifi_probe_max_attempts: 12,
            wifi_known_retention_hours: 336,
            ..Default::default()
        };
        let text = toml::to_string(&config).expect("serialize");
        let restored: AppConfig = toml::from_str(&text).expect("deserialize");
        assert_eq!(restored.wifi_probe_interval_ms, 7500);
        assert_eq!(restored.wifi_probe_max_attempts, 12);
        assert!(restored.wifi_probe_allow_unknown);
    }

    #[test]
    fn test_radio_defaults() {
        let config = AppConfig::default();
        assert_eq!(config.radio_rtl_tcp_host, "127.0.0.1");
        assert_eq!(config.radio_rtl_tcp_port, 1234);
        assert_eq!(config.radio_volume, 70);
        assert!(config.radio_last_station.is_empty());
        assert_eq!(config.radio_country, "VN");
    }

    #[test]
    fn test_config_without_radio_fields_still_parses() {
        let legacy = "dns_listen_port = 53
language = \"vi\"
";
        let config: AppConfig = toml::from_str(legacy).expect("legacy config must still load");
        assert_eq!(config.radio_rtl_tcp_port, 1234);
        assert_eq!(config.radio_volume, 70);
    }

    #[test]
    fn test_radio_round_trip_serde() {
        let config = AppConfig {
            radio_rtl_tcp_host: "10.0.0.5".to_string(),
            radio_rtl_tcp_port: 4321,
            radio_volume: 35,
            radio_last_station: "https://example/stream".to_string(),
            radio_country: "US".to_string(),
            ..Default::default()
        };
        let text = toml::to_string(&config).expect("serialize");
        let restored: AppConfig = toml::from_str(&text).expect("deserialize");
        assert_eq!(restored.radio_rtl_tcp_port, 4321);
        assert_eq!(restored.radio_volume, 35);
        assert_eq!(restored.radio_country, "US");
    }
}
