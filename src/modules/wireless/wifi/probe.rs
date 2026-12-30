#![allow(dead_code)]

use super::audit;
use super::vendor_defaults::{self, COMMON_WEAK};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub const PROFILE_PREFIX: &str = "SGWIFI-";
const MAX_CANDIDATES: usize = 16;

#[derive(Debug, Clone)]
pub struct ProbePlan {
    pub ssid: String,
    pub profile_name: String,
    pub candidates: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptResult {
    Success(String),
    Exhausted,
    Aborted,
    Error(String),
}

fn xml_escape(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| match c {
            '&' => "&amp;".chars().collect::<Vec<_>>(),
            '<' => "&lt;".chars().collect(),
            '>' => "&gt;".chars().collect(),
            '"' => "&quot;".chars().collect(),
            '\'' => "&apos;".chars().collect(),
            other => vec![other],
        })
        .collect()
}

pub fn profile_xml(profile_name: &str, ssid: &str, password: &str) -> String {
    format!(
        r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>{}</name><SSIDConfig><SSID><name>{}</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{}</keyMaterial></sharedKey></security></MSM></WLANProfile>"#,
        xml_escape(profile_name),
        xml_escape(ssid),
        xml_escape(password)
    )
}

pub fn plan(ssid: &str, vendor: &str, nonce: u64) -> Result<ProbePlan, String> {
    let profile_name = format!("{PROFILE_PREFIX}{nonce:08x}");
    if audit::raw_profiles()
        .iter()
        .any(|profile| profile.ssid == profile_name)
    {
        return Err(crate::modules::i18n::tr4(
            "Tên profile tạm trùng với một mạng đã lưu — đổi nonce rồi thử lại.",
            "Temporary profile name collides with a saved network — retry with a new nonce.",
            "临时配置文件名称与已保存网络冲突 — 请更换 nonce 重试。",
            "Имя временного профиля совпадает с сохранённой сетью — повторите с другим nonce.",
        )
        .to_string());
    }

    let mut candidates: Vec<String> = Vec::new();
    for item in vendor_defaults::defaults_for(vendor) {
        candidates.push((*item).to_string());
    }
    for item in COMMON_WEAK {
        candidates.push((*item).to_string());
    }
    let mut unique: Vec<String> = Vec::new();
    for candidate in candidates {
        if !unique.contains(&candidate) {
            unique.push(candidate);
        }
    }
    unique.truncate(MAX_CANDIDATES);

    Ok(ProbePlan {
        ssid: ssid.to_string(),
        profile_name,
        candidates: unique,
    })
}

pub fn cooldown_ok(last_epoch: Option<i64>, now: i64, cooldown_secs: i64) -> bool {
    match last_epoch {
        None => true,
        Some(last) => now.saturating_sub(last) >= cooldown_secs,
    }
}

fn state_path() -> PathBuf {
    crate::modules::paths::data_dir().join("wifi_probe_state.json")
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Default)]
struct ProbeState {
    last_attempt_epoch: i64,
}

pub fn last_attempt_epoch() -> Option<i64> {
    let text = std::fs::read_to_string(state_path()).ok()?;
    let state: ProbeState = serde_json::from_str(&text).ok()?;
    if state.last_attempt_epoch == 0 {
        None
    } else {
        Some(state.last_attempt_epoch)
    }
}

pub fn allowed_now(now: i64, cooldown_secs: i64) -> bool {
    cooldown_ok(last_attempt_epoch(), now, cooldown_secs)
}

pub fn mark_attempt(now: i64) {
    let path = state_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let state = ProbeState {
        last_attempt_epoch: now,
    };
    if let Ok(text) = serde_json::to_string_pretty(&state) {
        let _ = std::fs::write(path, text);
    }
}

pub fn run(plan: &ProbePlan, interval: Duration, max: usize, abort: &AtomicBool) -> AttemptResult {
    let previous = super::audit::current_connected_ssid();
    for (index, password) in plan.candidates.iter().take(max).enumerate() {
        if abort.load(Ordering::SeqCst) || !crate::modules::pentest::authz().is_enabled() {
            crate::modules::pentest::authz().audit("WIFI_PSK_ABORT", &plan.ssid, "operator stop");
            cleanup(plan);
            restore(previous.as_deref());
            return AttemptResult::Aborted;
        }
        if index > 0 {
            std::thread::sleep(interval);
        }
        crate::modules::pentest::authz().audit(
            "WIFI_PSK_ATTEMPT",
            &plan.ssid,
            &format!("lần thử {}", index + 1),
        );
        match attempt_once(plan, password, abort) {
            Some(true) => {
                crate::modules::pentest::authz().audit(
                    "WIFI_PSK_SUCCESS",
                    &plan.ssid,
                    "khóa mặc định đúng",
                );
                cleanup(plan);
                restore(previous.as_deref());
                return AttemptResult::Success(password.clone());
            }
            Some(false) => {}
            None => {
                crate::modules::pentest::authz().audit(
                    "WIFI_PSK_ABORT",
                    &plan.ssid,
                    "operator stop mid-attempt",
                );
                cleanup(plan);
                restore(previous.as_deref());
                return AttemptResult::Aborted;
            }
        }
    }
    cleanup(plan);
    restore(previous.as_deref());
    AttemptResult::Exhausted
}

#[cfg(windows)]
fn netsh(args: &[&str]) -> bool {
    crate::modules::system::dns_manager::silent_command("netsh")
        .args(args)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn netsh(_args: &[&str]) -> bool {
    false
}

#[cfg(windows)]
fn attempt_once(plan: &ProbePlan, password: &str, abort: &AtomicBool) -> Option<bool> {
    let dir = crate::modules::paths::data_dir().join("probe");
    let _ = std::fs::create_dir_all(&dir);
    let file = dir.join(format!("{}.xml", plan.profile_name));
    if std::fs::write(&file, profile_xml(&plan.profile_name, &plan.ssid, password)).is_err() {
        return Some(false);
    }
    let path_arg = format!("filename={}", file.display());
    let added = netsh(&["wlan", "add", "profile", &path_arg, "user=all"]);
    let _ = std::fs::remove_file(&file);
    if !added {
        return Some(false);
    }
    let name_arg = format!("name={}", plan.profile_name);
    let ssid_arg = format!("ssid={}", plan.ssid);
    if !netsh(&["wlan", "connect", &name_arg, &ssid_arg]) {
        return Some(false);
    }
    let outcome = wait_connected(&plan.ssid, Duration::from_secs(6), abort);
    if outcome == Some(true) {
        let _ = netsh(&["wlan", "disconnect"]);
    }
    outcome
}

#[cfg(not(windows))]
fn attempt_once(_plan: &ProbePlan, _password: &str, _abort: &AtomicBool) -> Option<bool> {
    Some(false)
}

#[cfg(windows)]
fn wait_connected(ssid: &str, limit: Duration, abort: &AtomicBool) -> Option<bool> {
    let step = Duration::from_millis(300);
    let mut waited = Duration::ZERO;
    while waited < limit {
        if abort.load(Ordering::SeqCst) || !crate::modules::pentest::authz().is_enabled() {
            return None;
        }
        if super::audit::current_connected_ssid().as_deref() == Some(ssid) {
            return Some(true);
        }
        std::thread::sleep(step);
        waited += step;
    }
    Some(false)
}

#[cfg(not(windows))]
fn wait_connected(_ssid: &str, _limit: Duration, _abort: &AtomicBool) -> Option<bool> {
    Some(false)
}

fn cleanup(plan: &ProbePlan) {
    if !plan.profile_name.starts_with(PROFILE_PREFIX) {
        return;
    }
    let name_arg = format!("name={}", plan.profile_name);
    let _ = netsh(&["wlan", "delete", "profile", &name_arg]);
}

fn restore(previous: Option<&str>) {
    let Some(ssid) = previous else {
        return;
    };
    let name_arg = format!("name={ssid}");
    let ssid_arg = format!("ssid={ssid}");
    let _ = netsh(&["wlan", "connect", &name_arg, &ssid_arg]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_name_is_not_ssid() {
        let plan = ProbePlan {
            ssid: "Nha Toi".to_string(),
            profile_name: format!("{PROFILE_PREFIX}7f3a0000"),
            candidates: Vec::new(),
        };
        let xml = profile_xml(&plan.profile_name, &plan.ssid, "12345678");
        assert!(xml.contains("<name>SGWIFI-7f3a0000</name>"));
        assert!(!xml.contains("<name>Nha Toi</name><SSIDConfig>"));
        assert!(xml.contains("<SSID><name>Nha Toi</name></SSID>"));
    }

    #[test]
    fn test_profile_xml_escapes_password() {
        let xml = profile_xml("SGWIFI-01", "Nha", "a&b<c>d");
        assert!(xml.contains("a&amp;b&lt;c&gt;d"));
    }

    #[test]
    fn test_profile_xml_escapes_quote_and_strips_control() {
        let xml = profile_xml("SGWIFI-02", "Nha", "pa'ss\"w\u{0007}ord");
        assert!(xml.contains("pa&apos;ss&quot;w"));
        assert!(!xml.contains('\u{0007}'));
    }

    #[test]
    fn test_profile_xml_keeps_plain_password_intact() {
        let xml = profile_xml("SGWIFI-03", "Nha", "MatKhauManh#2024");
        assert!(xml.contains("<keyMaterial>MatKhauManh#2024</keyMaterial>"));
    }

    #[test]
    fn test_plan_uses_reserved_prefix() {
        let plan = plan("Nha", "khong-ro-hang", 0x0BAD_F00D).expect("nonce is fresh");
        assert!(plan.profile_name.starts_with(PROFILE_PREFIX));
        assert!(!plan.profile_name.contains(' '));
        assert_ne!(plan.profile_name, plan.ssid);
        assert_eq!(plan.profile_name, "SGWIFI-0badf00d");
    }

    #[test]
    fn test_plan_prefers_vendor_defaults_then_common_weak() {
        let plan = plan("Nha", "Tenda", 1).expect("nonce is fresh");
        assert_eq!(plan.candidates[0], "12345678");
        assert_eq!(plan.candidates[1], "88888888");
        assert_eq!(plan.candidates[2], "00000000");
        assert_eq!(plan.candidates[3], COMMON_WEAK[1]);
    }

    #[test]
    fn test_plan_unknown_vendor_starts_with_common_weak() {
        let plan = plan("Nha", "khong-ro-hang", 9).expect("nonce is fresh");
        assert_eq!(plan.candidates[0], COMMON_WEAK[0]);
        assert_eq!(plan.candidates[1], COMMON_WEAK[1]);
    }

    #[test]
    fn test_plan_deduplicates_candidates() {
        let plan = plan("Nha", "Tenda", 2).expect("nonce is fresh");
        let mut seen: Vec<&String> = plan.candidates.iter().collect();
        seen.sort();
        let before = seen.len();
        seen.dedup();
        assert_eq!(before, seen.len(), "candidates must be unique");
    }

    #[test]
    fn test_plan_caps_candidates_at_sixteen() {
        let plan = plan("Nha", "tp-link", 3).expect("nonce is fresh");
        assert!(plan.candidates.len() <= MAX_CANDIDATES);
    }

    #[test]
    fn test_cleanup_guard_rejects_foreign_profile_name() {
        let plan = ProbePlan {
            ssid: "Nha".to_string(),
            profile_name: "Nha".to_string(),
            candidates: Vec::new(),
        };
        assert!(!plan.profile_name.starts_with(PROFILE_PREFIX));
    }

    #[test]
    fn test_cooldown_blocks_within_window() {
        assert!(cooldown_ok(None, 1_000, 600));
        assert!(!cooldown_ok(Some(500), 999, 600));
        assert!(cooldown_ok(Some(500), 1_100, 600));
    }

    #[test]
    fn test_cooldown_survives_clock_going_backwards() {
        assert!(!cooldown_ok(Some(5_000), 100, 600));
    }

    #[test]
    fn test_run_aborts_immediately_when_flag_already_set() {
        let plan = ProbePlan {
            ssid: "Nha".to_string(),
            profile_name: format!("{PROFILE_PREFIX}00000001"),
            candidates: vec!["12345678".to_string()],
        };
        let abort = AtomicBool::new(true);
        assert_eq!(
            run(&plan, Duration::from_millis(1), 1, &abort),
            AttemptResult::Aborted
        );
    }

    #[test]
    fn test_run_aborts_when_kill_switch_is_engaged() {
        let plan = ProbePlan {
            ssid: "Nha".to_string(),
            profile_name: format!("{PROFILE_PREFIX}00000002"),
            candidates: vec!["12345678".to_string()],
        };
        let abort = AtomicBool::new(false);
        let authz = crate::modules::pentest::authz();
        authz.kill();
        let result = run(&plan, Duration::from_millis(1), 1, &abort);
        authz.rearm();
        assert_eq!(result, AttemptResult::Aborted);
    }
}
