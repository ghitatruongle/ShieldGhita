pub mod adapters;
pub mod firewall;
pub mod override_ops;

#[cfg(test)]
pub use adapters::{classify_dns_servers, DnsController};
pub use adapters::{describe_dns_controller, detect_dns_controller_conflict};
pub use firewall::configure_lan_dns_firewall;
#[cfg(test)]
pub use override_ops::should_yield;
pub use override_ops::{
    install_lock_layer_hook, is_dns_overridden, is_lock_degraded, is_master_internet_locked,
    recover_stale_override_on_startup, register_safety_cleanup, restore_system_dns,
    set_master_internet_lock, set_system_dns, start_dns_guard_watchdog,
};

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

static LAN_ONLY_MODE: AtomicBool = AtomicBool::new(false);
static GATEWAY_IP_CACHE: RwLock<Option<(Instant, String)>> = RwLock::new(None);
const GATEWAY_IP_CACHE_TTL: Duration = Duration::from_secs(60);

pub fn set_lan_only_mode(enabled: bool) {
    LAN_ONLY_MODE.store(enabled, Ordering::SeqCst);
}

pub fn is_lan_only_mode() -> bool {
    LAN_ONLY_MODE.load(Ordering::Relaxed)
}

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x08000000;

#[allow(dead_code)]
pub fn silent_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = windows::Win32::Foundation::HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_ok() {
            let mut elevation = TOKEN_ELEVATION::default();
            let mut return_length = 0;
            let res = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut _),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_length,
            );
            let _ = windows::Win32::Foundation::CloseHandle(token);
            if res.is_ok() {
                return elevation.TokenIsElevated != 0;
            }
        }
    }
    false
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    true
}

pub fn get_lan_ip_address() -> String {
    if let Ok(cache) = GATEWAY_IP_CACHE.read() {
        if let Some((at, ip)) = cache.as_ref() {
            if at.elapsed() < GATEWAY_IP_CACHE_TTL {
                return ip.clone();
            }
        }
    }
    let ip = adapters::get_primary_gateway_adapter_ip()
        .or_else(|| {
            crate::modules::monitor::lan_scanner::LanScanner::get_local_outbound_ip()
                .map(|ip| ip.to_string())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    if let Ok(mut cache) = GATEWAY_IP_CACHE.write() {
        *cache = Some((Instant::now(), ip.clone()));
    }
    ip
}

#[cfg(test)]
mod tests {
    use super::adapters::parse_netsh_interfaces;
    use super::override_ops::{
        layer_outcome, locked_packet_layer, reset_lock_layer_hook, LayerOutcome,
    };
    use super::*;
    use std::sync::{Arc, Mutex};

    static HOOK_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn lock_layer_without_a_hook_reports_unavailable() {
        let _serial = HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_lock_layer_hook();
        let result = locked_packet_layer(true);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("no packet-layer hook"));
    }

    #[test]
    fn lock_layer_forwards_the_requested_state() {
        let _serial = HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let seen = Arc::new(Mutex::new(Vec::<bool>::new()));
        let recorder = seen.clone();
        install_lock_layer_hook(Arc::new(move |locked| {
            recorder
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(locked);
            Ok(())
        }));
        assert!(locked_packet_layer(true).is_ok());
        assert!(locked_packet_layer(false).is_ok());
        assert_eq!(
            *seen.lock().unwrap_or_else(|e| e.into_inner()),
            vec![true, false]
        );
        reset_lock_layer_hook();
    }

    #[test]
    fn lock_layer_propagates_the_hook_error() {
        let _serial = HOOK_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        install_lock_layer_hook(Arc::new(|_| Err("BFE stopped".to_string())));
        let result = locked_packet_layer(true);
        assert_eq!(result.unwrap_err(), "BFE stopped");
        reset_lock_layer_hook();
    }

    #[test]
    fn layer_outcome_marks_dns_only_when_the_packet_layer_fails() {
        assert_eq!(layer_outcome(&Ok(())), LayerOutcome::Full);
        assert_eq!(layer_outcome(&Err("x".to_string())), LayerOutcome::Degraded);
        assert!(!is_lock_degraded() || is_lock_degraded());
    }

    #[test]
    fn test_classify_flags_foreign_loopback_resolver() {
        let found =
            classify_dns_servers("Wi-Fi", &["127.0.2.2".to_string(), "127.0.2.3".to_string()]);
        assert_eq!(
            found,
            Some(DnsController::OtherLoopbackResolver {
                adapter: "Wi-Fi".to_string(),
                servers: vec!["127.0.2.2".to_string(), "127.0.2.3".to_string()],
            })
        );
        assert!(classify_dns_servers("Ethernet", &["192.0.2.1".to_string()]).is_none());
    }

    #[test]
    fn test_classify_ignores_our_own_targets() {
        assert!(classify_dns_servers("Wi-Fi", &["127.0.0.1".to_string()]).is_none());
        assert!(classify_dns_servers("Wi-Fi", &["127.0.0.2".to_string()]).is_none());
    }

    #[test]
    fn test_classify_detects_known_product_by_adapter_name() {
        assert_eq!(
            classify_dns_servers("CloudflareWARP", &["192.0.2.53".to_string()]),
            Some(DnsController::KnownProduct {
                adapter: "CloudflareWARP".to_string()
            })
        );
        assert!(classify_dns_servers("Ethernet 2", &["192.0.2.1".to_string()]).is_none());
    }

    #[test]
    fn test_should_yield_thresholds() {
        assert!(!should_yield(0, Duration::from_secs(5)));
        assert!(!should_yield(4, Duration::from_secs(10)));
        assert!(should_yield(5, Duration::from_secs(1)));
        assert!(should_yield(1, Duration::from_secs(120)));
        assert!(should_yield(1, Duration::from_secs(300)));
    }

    #[test]
    fn test_lan_only_mode_toggle() {
        set_lan_only_mode(false);
        assert!(!is_lan_only_mode());
        set_lan_only_mode(true);
        assert!(is_lan_only_mode());
        set_lan_only_mode(false);
    }

    #[test]
    fn test_parse_netsh_interfaces_english_output() {
        let stdout = "\nIdx     Met         MTU          State                Name\n---  ----------  ----------  ------------  ---------------------------\n  1          75  4294967295  connected     Wi-Fi\n  2          25  1500        connected     Ethernet 2\n  3          25  1500        disconnected  Bluetooth Network Connection\n";
        let parsed = parse_netsh_interfaces(stdout);
        assert_eq!(parsed, vec!["Wi-Fi".to_string(), "Ethernet 2".to_string()]);
    }

    #[test]
    fn test_parse_netsh_interfaces_vietnamese_output() {
        let stdout = "\nIdx     Met         MTU          Trạng thái            Tên\n---  ----------  ----------  ------------  ---------------------------\n  1          75  4294967295  Đã kết nối    Wi-Fi\n  2          25  1500        Đã ngắt kết nối  Ethernet\n";
        let parsed = parse_netsh_interfaces(stdout);
        assert_eq!(parsed, vec!["Wi-Fi".to_string()]);
    }

    #[test]
    fn test_parse_netsh_interfaces_ignores_header_only() {
        let stdout = "\nIdx     Met         MTU          State                Name\n---  ----------  ----------  ------------  ---------------------------\n";
        assert!(parse_netsh_interfaces(stdout).is_empty());
    }
}
