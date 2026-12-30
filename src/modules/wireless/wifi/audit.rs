use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const PSK_ATTEMPT_INTERVAL: Duration = Duration::from_secs(6);
const MAX_PSK_ATTEMPTS: usize = 8;
#[allow(dead_code)]
const SIGNAL_POOR: u32 = 40;

#[derive(Debug, Clone, serde::Serialize)]
pub struct WifiSurveyEntry {
    pub ssid: String,
    pub auth: String,
    pub cipher: String,
    pub signal_percent: u32,
    pub security_enabled: bool,
    pub is_weak: bool,
    pub note: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct WifiProfileEntry {
    pub ssid: String,
    pub auth: String,
    pub cipher: String,
    pub has_plaintext_key: bool,
    pub key_preview: String,
    pub strength_score: i32,
    pub strength_label: String,
    pub is_weak: bool,
    pub note: String,
}

pub struct WeakPskOutcome {
    pub cracked_password: Option<String>,
    pub attempts: usize,
    pub summary: String,
}

fn auth_label(algo: i32) -> &'static str {
    match algo {
        1 => "Open",
        2 => "WEP Shared",
        3 => "WPA Enterprise",
        4 => "WPA-PSK",
        5 => "WPA-NONE",
        6 => "WPA2 Enterprise",
        7 => "WPA2-PSK",
        9 => "WPA3-SAE",
        _ => "Other/IHV",
    }
}

fn cipher_label(cipher: i32) -> &'static str {
    match cipher {
        0 => "NONE",
        1 => "WEP40",
        2 => "TKIP",
        4 => "CCMP/AES",
        5 => "WEP104",
        6 => "WEP",
        _ => "Other",
    }
}

fn weak_auth(auth: &str) -> bool {
    matches!(auth, "Open" | "WEP Shared" | "WPA-PSK" | "WPA-NONE" | "WEP")
}

fn xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

pub fn survey_visible_networks() -> Vec<WifiSurveyEntry> {
    #[cfg(windows)]
    {
        ffi::visible_networks()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub struct RawProfile {
    pub ssid: String,
    pub auth: String,
    pub cipher: String,
    pub key: Option<String>,
}

pub fn raw_profiles() -> Vec<RawProfile> {
    #[cfg(windows)]
    {
        ffi::raw_profiles_ffi()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

pub fn current_connected_ssid() -> Option<String> {
    #[cfg(windows)]
    {
        ffi::current_connected_ssid()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn profile_entry_from_raw(raw: RawProfile) -> WifiProfileEntry {
    let (score, label, weak) = match &raw.key {
        Some(key) => {
            let (score, label) = crate::modules::vault::password_strength(key);
            (score, label.to_string(), score < 55)
        }
        None => (0, String::new(), weak_auth(&raw.auth)),
    };
    let key_preview = raw
        .key
        .as_deref()
        .unwrap_or("")
        .chars()
        .take(4)
        .collect::<String>()
        + "…";
    WifiProfileEntry {
        ssid: raw.ssid,
        auth: raw.auth,
        cipher: raw.cipher,
        has_plaintext_key: raw.key.is_some(),
        key_preview,
        strength_score: score,
        strength_label: label,
        is_weak: weak,
        note: if weak {
            crate::modules::i18n::tr4(
                "Mật khẩu đã lưu yếu — nên đổi sang mật khẩu ≥12 ký tự",
                "Stored password is weak — change to a ≥12-character passphrase",
                "已保存密码较弱 — 应更改为 ≥12 位密码",
                "Сохранённый пароль слаб — используйте ≥12 символов",
            )
            .to_string()
        } else {
            String::new()
        },
    }
}

pub fn stored_profiles() -> Vec<WifiProfileEntry> {
    raw_profiles()
        .into_iter()
        .map(profile_entry_from_raw)
        .collect()
}

static PSK_ABORT: AtomicBool = AtomicBool::new(false);

pub fn abort_weak_psk() {
    PSK_ABORT.store(true, Ordering::SeqCst);
}

pub fn attempt_weak_psk(ssid: &str) -> Result<WeakPskOutcome, String> {
    crate::modules::pentest::authz().check_target_lan_name(ssid)?;
    PSK_ABORT.store(false, Ordering::SeqCst);
    #[cfg(windows)]
    {
        ffi::attempt_weak_psk(ssid, &PSK_ABORT)
    }
    #[cfg(not(windows))]
    {
        let _ = ssid;
        Err("Wi-Fi audit is only supported on Windows".to_string())
    }
}

#[cfg(windows)]
mod ffi {
    use super::*;
    use std::path::PathBuf;
    use windows::core::GUID;
    use windows::core::PCWSTR;
    use windows::Win32::NetworkManagement::WiFi::{
        wlan_intf_opcode_current_connection, wlan_intf_opcode_interface_state, WlanCloseHandle,
        WlanEnumInterfaces, WlanFreeMemory, WlanGetAvailableNetworkList, WlanGetProfile,
        WlanGetProfileList, WlanOpenHandle, WlanQueryInterface, WLAN_AVAILABLE_NETWORK,
        WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_MANUAL_HIDDEN_PROFILES, WLAN_CONNECTION_ATTRIBUTES,
        WLAN_INTERFACE_INFO_LIST, WLAN_PROFILE_GET_PLAINTEXT_KEY, WLAN_PROFILE_INFO_LIST,
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn pwstr_to_string(ptr: windows::core::PWSTR) -> String {
        unsafe {
            let mut len = 0usize;
            while *ptr.as_ptr().add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr.as_ptr(), len))
        }
    }

    struct WlanSession {
        handle: windows::Win32::Foundation::HANDLE,
    }

    impl WlanSession {
        fn open() -> Result<Self, String> {
            let mut negotiated = 0u32;
            let mut handle = windows::Win32::Foundation::HANDLE::default();
            let status = unsafe { WlanOpenHandle(2, None, &mut negotiated, &mut handle) };
            if status != 0 {
                return Err(format!("WlanOpenHandle failed (error {status})"));
            }
            Ok(Self { handle })
        }

        fn interface_guids(&self) -> Vec<GUID> {
            let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
            let status = unsafe { WlanEnumInterfaces(self.handle, None, &mut list_ptr) };
            if status != 0 || list_ptr.is_null() {
                return Vec::new();
            }
            let guids = unsafe {
                let list = &*list_ptr;
                let count = list.dwNumberOfItems as usize;
                std::slice::from_raw_parts(list.InterfaceInfo.as_ptr(), count)
                    .iter()
                    .map(|info| info.InterfaceGuid)
                    .collect::<Vec<_>>()
            };
            unsafe { WlanFreeMemory(list_ptr as *const _) };
            guids
        }
    }

    impl Drop for WlanSession {
        fn drop(&mut self) {
            unsafe { WlanCloseHandle(self.handle, None) };
        }
    }

    fn ssid_bytes(network: &WLAN_AVAILABLE_NETWORK) -> String {
        let len = network.dot11Ssid.uSSIDLength as usize;
        String::from_utf8_lossy(&network.dot11Ssid.ucSSID[..len.min(32)])
            .trim_end_matches('\0')
            .to_string()
    }

    pub fn visible_networks() -> Vec<WifiSurveyEntry> {
        let Ok(session) = WlanSession::open() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for guid in session.interface_guids() {
            let mut list_ptr: *mut windows::Win32::NetworkManagement::WiFi::WLAN_AVAILABLE_NETWORK_LIST =
                std::ptr::null_mut();
            let status = unsafe {
                WlanGetAvailableNetworkList(
                    session.handle,
                    &guid,
                    WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_MANUAL_HIDDEN_PROFILES,
                    None,
                    &mut list_ptr,
                )
            };
            if status != 0 || list_ptr.is_null() {
                continue;
            }
            unsafe {
                let list = &*list_ptr;
                let items = std::slice::from_raw_parts(
                    list.Network.as_ptr(),
                    list.dwNumberOfItems as usize,
                );
                for network in items {
                    let ssid = ssid_bytes(network);
                    if ssid.is_empty() {
                        continue;
                    }
                    let auth = auth_label(network.dot11DefaultAuthAlgorithm.0);
                    let cipher = cipher_label(network.dot11DefaultCipherAlgorithm.0);
                    let weak = weak_auth(auth);
                    out.push(WifiSurveyEntry {
                        ssid,
                        auth: auth.to_string(),
                        cipher: cipher.to_string(),
                        signal_percent: network.wlanSignalQuality,
                        security_enabled: network.bSecurityEnabled.as_bool(),
                        is_weak: weak,
                        note: if weak {
                            crate::modules::i18n::tr4(
                                "Chuẩn mã hóa yếu — nên chuyển lên WPA2-PSK/WPA3",
                                "Weak security — upgrade to WPA2-PSK/WPA3",
                                "加密弱 — 应升级至 WPA2-PSK/WPA3",
                                "Слабая защита — перейдите на WPA2-PSK/WPA3",
                            )
                            .to_string()
                        } else {
                            String::new()
                        },
                    });
                }
            }
            unsafe { WlanFreeMemory(list_ptr as *const _) };
        }
        out.sort_by_key(|entry| std::cmp::Reverse(entry.signal_percent));
        out
    }

    fn extract_auth_cipher_key(xml: &str) -> (String, String, Option<String>) {
        let auth = xml_tag_value(xml, "authentication").unwrap_or_else(|| "unknown".into());
        let cipher = xml_tag_value(xml, "encryption").unwrap_or_else(|| "unknown".into());
        let key = xml_tag_value(xml, "keyMaterial").filter(|k| !k.is_empty());
        (auth, cipher, key)
    }

    pub fn raw_profiles_ffi() -> Vec<RawProfile> {
        let Ok(session) = WlanSession::open() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for guid in session.interface_guids() {
            let mut list_ptr: *mut WLAN_PROFILE_INFO_LIST = std::ptr::null_mut();
            let status = unsafe { WlanGetProfileList(session.handle, &guid, None, &mut list_ptr) };
            if status != 0 || list_ptr.is_null() {
                continue;
            }
            let profile_names: Vec<String> = unsafe {
                let list = &*list_ptr;
                std::slice::from_raw_parts(list.ProfileInfo.as_ptr(), list.dwNumberOfItems as usize)
                    .iter()
                    .map(|info| {
                        let end = info
                            .strProfileName
                            .iter()
                            .position(|c| *c == 0)
                            .unwrap_or(info.strProfileName.len());
                        String::from_utf16_lossy(&info.strProfileName[..end])
                    })
                    .collect()
            };
            unsafe { WlanFreeMemory(list_ptr as *const _) };

            for name in profile_names {
                let mut xml_ptr = windows::core::PWSTR::null();
                let mut flags = WLAN_PROFILE_GET_PLAINTEXT_KEY;
                let status = unsafe {
                    WlanGetProfile(
                        session.handle,
                        &guid,
                        PCWSTR(wide(&name).as_ptr()),
                        None,
                        &mut xml_ptr,
                        Some(&mut flags),
                        None,
                    )
                };
                if status != 0 {
                    continue;
                }
                let xml = if xml_ptr.as_ptr().is_null() {
                    String::new()
                } else {
                    let text = pwstr_to_string(xml_ptr);
                    unsafe { WlanFreeMemory(xml_ptr.as_ptr() as *const _) };
                    text
                };
                let (auth, cipher, key) = extract_auth_cipher_key(&xml);
                let key = key.filter(|k| {
                    !k.is_empty() && k != "1" && !k.starts_with('{') && k != "*Protected*"
                });
                out.push(RawProfile {
                    ssid: name,
                    auth,
                    cipher,
                    key,
                });
            }
        }
        out
    }

    fn is_connected() -> Result<bool, String> {
        let session = WlanSession::open()?;
        for guid in session.interface_guids() {
            let mut data_size = 0u32;
            let mut data_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            let status = unsafe {
                WlanQueryInterface(
                    session.handle,
                    &guid,
                    wlan_intf_opcode_interface_state,
                    None,
                    &mut data_size,
                    &mut data_ptr,
                    None,
                )
            };
            if status == 0 && !data_ptr.is_null() {
                let connected = data_size >= 4 && unsafe { *(data_ptr as *const u32) } == 1;
                unsafe { WlanFreeMemory(data_ptr) };
                return Ok(connected);
            }
        }
        Err("no WLAN interface state available".to_string())
    }

    pub fn current_connected_ssid() -> Option<String> {
        let session = WlanSession::open().ok()?;
        for guid in session.interface_guids() {
            let mut data_size = 0u32;
            let mut data_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
            let status = unsafe {
                WlanQueryInterface(
                    session.handle,
                    &guid,
                    wlan_intf_opcode_current_connection,
                    None,
                    &mut data_size,
                    &mut data_ptr,
                    None,
                )
            };
            if status == 0 && !data_ptr.is_null() {
                if (data_size as usize) < std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                    unsafe { WlanFreeMemory(data_ptr) };
                    continue;
                }
                let attrs: WLAN_CONNECTION_ATTRIBUTES =
                    unsafe { std::ptr::read(data_ptr as *const WLAN_CONNECTION_ATTRIBUTES) };
                unsafe { WlanFreeMemory(data_ptr) };
                let len = attrs.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize;
                let ssid = String::from_utf8_lossy(
                    &attrs.wlanAssociationAttributes.dot11Ssid.ucSSID[..len.min(32)],
                )
                .trim_end_matches('\0')
                .to_string();
                if !ssid.is_empty() {
                    return Some(ssid);
                }
            }
        }
        None
    }

    fn write_temp_profile(ssid: &str, password: &str) -> Result<PathBuf, String> {
        let safe_ssid = ssid.replace(['&', '<', '>', '"'], "_");
        let xml = format!(
            "<?xml version=\"1.0\"?>\n<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n  <name>{safe_ssid}</name>\n  <SSIDConfig><SSID><name>{safe_ssid}</name></SSID></SSIDConfig>\n  <connectionType>ESS</connectionType>\n  <connectionMode>manual</connectionMode>\n  <MSM><security>\n    <authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption>\n    <sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{password}</keyMaterial></sharedKey>\n  </security></MSM>\n</WLANProfile>\n"
        );
        let path = std::env::temp_dir().join(format!(
            "sg_psk_{}.xml",
            chrono::Local::now().timestamp_millis()
        ));
        std::fs::write(&path, xml).map_err(|e| format!("write profile: {e}"))?;
        Ok(path)
    }

    fn run_netsh(args: &[String]) -> bool {
        crate::modules::system::dns_manager::silent_command("netsh")
            .args(args)
            .output()
            .map(|out| out.status.success())
            .unwrap_or(false)
    }

    pub fn attempt_weak_psk(ssid: &str, abort: &AtomicBool) -> Result<WeakPskOutcome, String> {
        if ssid.trim().is_empty() {
            return Err("SSID is empty".to_string());
        }
        let _previous_ssid = current_connected_ssid();
        let candidates = crate::modules::pentest::default_credential_candidates();
        let mut attempts = 0usize;
        for (user, password) in candidates.iter().take(MAX_PSK_ATTEMPTS) {
            if abort.load(Ordering::SeqCst) {
                break;
            }
            let _ = user;
            attempts += 1;
            crate::modules::pentest::authz().audit(
                "WIFI_PSK_ATTEMPT",
                ssid,
                &format!("candidate #{attempts}"),
            );
            let profile_path = write_temp_profile(ssid, password)?;
            let _ = run_netsh(&[
                "wlan".into(),
                "add".into(),
                "profile".into(),
                "filename=".to_string() + &profile_path.to_string_lossy(),
                "user=all".into(),
            ]);
            let _ = std::fs::remove_file(&profile_path);
            let _ = run_netsh(&["wlan".into(), "connect".into(), "name=".to_string() + ssid]);
            let mut waited = Duration::ZERO;
            while waited < PSK_ATTEMPT_INTERVAL {
                if abort.load(Ordering::SeqCst) || !crate::modules::pentest::authz().is_enabled() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
                waited += Duration::from_millis(200);
            }
            if abort.load(Ordering::SeqCst) || !crate::modules::pentest::authz().is_enabled() {
                crate::modules::pentest::authz().audit(
                    "WIFI_PSK_ABORTED",
                    ssid,
                    "stopped by operator kill switch",
                );
                let _ = run_netsh(&[
                    "wlan".into(),
                    "delete".into(),
                    "profile".into(),
                    "name=".to_string() + ssid,
                ]);
                return Ok(WeakPskOutcome {
                    cracked_password: None,
                    attempts,
                    summary: crate::modules::i18n::tr4(
                        "Đã dừng theo yêu cầu.",
                        "Stopped on operator request.",
                        "已按要求停止。",
                        "Остановлено по запросу оператора.",
                    )
                    .to_string(),
                });
            }
            let connected_ssid = current_connected_ssid();
            if connected_ssid.as_deref() == Some(ssid) && is_connected().unwrap_or(false) {
                crate::modules::pentest::authz().audit(
                    "WIFI_PSK_SUCCESS",
                    ssid,
                    &format!("password matched candidate #{attempts} — change required"),
                );
                let _ = run_netsh(&[
                    "wlan".into(),
                    "delete".into(),
                    "profile".into(),
                    "name=".to_string() + ssid,
                ]);
                return Ok(WeakPskOutcome {
                    cracked_password: Some(password.to_string()),
                    attempts,
                    summary: crate::modules::i18n::tr4(
                        "KẾT NỐI ĐƯỢC bằng mật khẩu yếu — PHẢI ĐỔI NGAY",
                        "CONNECTED with a weak password — CHANGE IT NOW",
                        "使用弱密码成功连接 — 必须立即更改",
                        "ПОДКЛЮЧЕНО со слабым паролем — СРОЧНО СМЕНИТЕ",
                    )
                    .to_string(),
                });
            }
        }
        let _ = run_netsh(&[
            "wlan".into(),
            "delete".into(),
            "profile".into(),
            "name=".to_string() + ssid,
        ]);
        crate::modules::pentest::authz().audit(
            "WIFI_PSK_DONE",
            ssid,
            &format!("no weak password matched ({attempts} attempts)"),
        );
        Ok(WeakPskOutcome {
            cracked_password: None,
            attempts,
            summary: crate::modules::i18n::tr4(
                "Không kết nối được bằng các mật khẩu yếu phổ biến.",
                "No common weak password matched.",
                "常见弱密码均无法连接。",
                "Стандартные слабые пароли не подошли.",
            )
            .to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stored_profiles_never_exposes_full_key() {
        for profile in stored_profiles() {
            assert!(
                profile.key_preview.chars().count() <= 5,
                "key_preview must stay truncated: {:?}",
                profile.key_preview
            );
        }
    }

    #[test]
    fn test_profile_entry_truncates_long_key_to_four_chars() {
        let entry = profile_entry_from_raw(RawProfile {
            ssid: "Nha".to_string(),
            auth: "WPA2-PSK".to_string(),
            cipher: "AES".to_string(),
            key: Some("MatKhauRatDai123456".to_string()),
        });
        assert!(entry.has_plaintext_key);
        assert!(entry.key_preview.starts_with("MatK"));
        assert_eq!(entry.key_preview.chars().count(), 5);
        assert!(!entry.key_preview.contains("RatDai"));
    }

    #[test]
    fn test_profile_entry_without_key_is_scored_by_auth() {
        let entry = profile_entry_from_raw(RawProfile {
            ssid: "Mo".to_string(),
            auth: "Open".to_string(),
            cipher: "NONE".to_string(),
            key: None,
        });
        assert!(!entry.has_plaintext_key);
        assert!(entry.is_weak);
        assert_eq!(entry.strength_score, 0);
    }

    #[test]
    fn test_xml_tag_value_extracts_key_material() {
        let xml = "<sharedKey><keyType>passPhrase</keyType><keyMaterial>abc12345</keyMaterial></sharedKey>";
        assert_eq!(
            xml_tag_value(xml, "keyMaterial").as_deref(),
            Some("abc12345")
        );
        assert_eq!(xml_tag_value(xml, "missing"), None);
    }

    #[test]
    fn test_weak_auth_classification() {
        assert!(weak_auth("Open"));
        assert!(weak_auth("WEP Shared"));
        assert!(!weak_auth("WPA2-PSK"));
        assert!(!weak_auth("WPA3-SAE"));
    }

    #[test]
    fn test_signal_threshold_constant() {
        assert_eq!(SIGNAL_POOR, 40);
    }

    #[test]
    fn test_survey_and_profiles_do_not_panic() {
        let _ = survey_visible_networks();
        let _ = stored_profiles();
    }
}
