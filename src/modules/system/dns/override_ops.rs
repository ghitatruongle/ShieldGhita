use super::adapters::{
    adapter_guid_for_name, get_active_adapters, get_current_adapter_dns,
    get_current_adapter_dns_inner, get_current_adapter_ipv6_dns, AdapterDnsState,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

static DNS_OVERRIDDEN: AtomicBool = AtomicBool::new(false);
static MASTER_INTERNET_LOCKED: AtomicBool = AtomicBool::new(false);
static LOCK_DEGRADED: AtomicBool = AtomicBool::new(false);
static ORIGINAL_DNS_SETTINGS: RwLock<Option<HashMap<String, AdapterDnsState>>> = RwLock::new(None);
static ORIGINAL_IPV6_DNS_SETTINGS: RwLock<Option<HashMap<String, AdapterDnsState>>> =
    RwLock::new(None);
static CLEANUP_LOCK: Mutex<()> = Mutex::new(());

type LockLayerHook = Arc<dyn Fn(bool) -> Result<(), String> + Send + Sync>;
static LOCK_LAYER_HOOK: Mutex<Option<LockLayerHook>> = Mutex::new(None);

pub fn flush_dns_cache() {
    let _ = crate::modules::system::win32_net::flush_dns_cache();
}

#[cfg(windows)]
#[repr(C)]
struct DnsInterfaceSettings {
    version: u32,
    flags: u64,
    domain: *const u16,
    name_server: *const u16,
    search_list: *const u16,
    registration_enabled: u32,
    register_adapter_name: u32,
    enable_llmnr: u32,
    query_adapter_name: u32,
    profile_name_server: *const u16,
}

#[cfg(windows)]
fn parse_guid(raw: &str) -> Option<windows::core::GUID> {
    let s = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let data1 = u32::from_str_radix(parts[0], 16).ok()?;
    let data2 = u16::from_str_radix(parts[1], 16).ok()?;
    let data3 = u16::from_str_radix(parts[2], 16).ok()?;
    let p3 = parts[3];
    let p4 = parts[4];
    if p3.len() != 4 || p4.len() != 12 {
        return None;
    }
    let mut data4 = [0u8; 8];
    data4[0] = u8::from_str_radix(&p3[0..2], 16).ok()?;
    data4[1] = u8::from_str_radix(&p3[2..4], 16).ok()?;
    for i in 0..6 {
        data4[2 + i] = u8::from_str_radix(&p4[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(windows::core::GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

#[cfg(windows)]
fn apply_interface_dns_win32(guid_str: &str, ipv6: bool, servers_csv: &str) -> Result<(), String> {
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const DNS_SETTING_IPV6: u64 = 0x0001;
    const DNS_SETTING_NAMESERVER: u64 = 0x0002;

    let mut applied_api = false;
    if let Some(guid) = parse_guid(guid_str) {
        let dll_w: Vec<u16> = "iphlpapi.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let ns_w: Vec<u16> = servers_csv
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            if let Ok(module) = LoadLibraryW(PCWSTR(dll_w.as_ptr())) {
                if let Some(proc_addr) =
                    GetProcAddress(module, PCSTR(c"SetInterfaceDnsSettings".as_ptr().cast()))
                {
                    type SetIfDnsFn = unsafe extern "system" fn(
                        windows::core::GUID,
                        *const DnsInterfaceSettings,
                    ) -> u32;
                    let func: SetIfDnsFn = std::mem::transmute(proc_addr);
                    let mut flags = DNS_SETTING_NAMESERVER;
                    if ipv6 {
                        flags |= DNS_SETTING_IPV6;
                    }
                    let settings = DnsInterfaceSettings {
                        version: 1,
                        flags,
                        domain: std::ptr::null(),
                        name_server: ns_w.as_ptr(),
                        search_list: std::ptr::null(),
                        registration_enabled: 0,
                        register_adapter_name: 0,
                        enable_llmnr: 0,
                        query_adapter_name: 0,
                        profile_name_server: std::ptr::null(),
                    };
                    let rc = func(guid, &settings);
                    if rc == 0 {
                        applied_api = true;
                    }
                }
                let _ = windows::Win32::Foundation::FreeLibrary(module);
            }
        }
    }
    if applied_api {
        return Ok(());
    }
    let service = if ipv6 { "Tcpip6" } else { "Tcpip" };
    let key = format!(
        r"HKLM\SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{guid_str}"
    );
    crate::modules::system::win32_reg::reg_write_string(&key, "NameServer", servers_csv)
}

#[cfg(not(windows))]
fn apply_interface_dns_win32(
    _guid_str: &str,
    _ipv6: bool,
    _servers_csv: &str,
) -> Result<(), String> {
    Ok(())
}

pub fn set_system_dns(dns_server: &str) -> Result<(), String> {
    let _guard = CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let adapters = get_active_adapters();
    if adapters.is_empty() {
        return Err("No active network adapters detected; refusing to guess".to_string());
    }

    {
        let mut orig_guard = ORIGINAL_DNS_SETTINGS
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if orig_guard.is_none() {
            *orig_guard = Some(HashMap::new());
        }
        if let Some(map) = orig_guard.as_mut() {
            for adapter in &adapters {
                if !map.contains_key(adapter) {
                    map.insert(adapter.clone(), get_current_adapter_dns(adapter));
                }
            }
        }
        let mut orig6_guard = ORIGINAL_IPV6_DNS_SETTINGS
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if orig6_guard.is_none() {
            *orig6_guard = Some(HashMap::new());
        }
        if let Some(map6) = orig6_guard.as_mut() {
            for adapter in &adapters {
                if !map6.contains_key(adapter) {
                    map6.insert(adapter.clone(), get_current_adapter_ipv6_dns(adapter));
                }
            }
        }
    }

    let mut success_count = 0usize;
    let mut last_err = String::new();
    let mut failed_adapters = Vec::new();
    for adapter in &adapters {
        let Some(guid) = adapter_guid_for_name(adapter) else {
            last_err = format!("GUID not found for {adapter}");
            failed_adapters.push(adapter.clone());
            continue;
        };
        match apply_interface_dns_win32(&guid, false, dns_server) {
            Ok(()) => {
                info!(
                    "Master DNS Controller: Win32 set IPv4 DNS to {} on '{}'",
                    dns_server, adapter
                );
                success_count += 1;
            }
            Err(e) => {
                last_err = e;
                failed_adapters.push(adapter.clone());
            }
        }
        let _ = apply_interface_dns_win32(&guid, true, "");
    }

    flush_dns_cache();
    if success_count > 0 {
        DNS_OVERRIDDEN.store(true, Ordering::SeqCst);
        persist_override_backup();
        if !failed_adapters.is_empty() {
            return Err(format!(
                "Partial failure setting DNS to {}: failed on [{}]; last error: {}",
                dns_server,
                failed_adapters.join(", "),
                last_err.trim()
            ));
        }
        Ok(())
    } else {
        Err(format!("Failed to set DNS: {}", last_err.trim()))
    }
}

#[derive(Serialize, Deserialize)]
struct OverrideBackupFile {
    ipv4: HashMap<String, AdapterDnsState>,
    ipv6: HashMap<String, AdapterDnsState>,
}

fn override_backup_path() -> std::path::PathBuf {
    let app_data = std::env::var("APPDATA").unwrap_or_else(|_| ".".to_string());
    std::path::PathBuf::from(app_data)
        .join("ShieldGhita")
        .join("dns_override_backup.json")
}

fn persist_override_backup() {
    let ipv4 = ORIGINAL_DNS_SETTINGS
        .read()
        .ok()
        .and_then(|guard| guard.clone());
    let ipv6 = ORIGINAL_IPV6_DNS_SETTINGS
        .read()
        .ok()
        .and_then(|guard| guard.clone());
    let Some((ipv4_map, ipv6_map)) = ipv4.zip(ipv6) else {
        return;
    };
    let Ok(payload) = serde_json::to_vec(&OverrideBackupFile {
        ipv4: ipv4_map,
        ipv6: ipv6_map,
    }) else {
        return;
    };
    let _ = crate::modules::paths::atomic_write_file(&override_backup_path(), &payload);
}

fn clear_override_backup() {
    let _ = std::fs::remove_file(override_backup_path());
}

pub fn recover_stale_override_on_startup() -> Option<String> {
    let path = override_backup_path();
    let text = std::fs::read_to_string(&path).ok()?;
    let parsed: OverrideBackupFile = serde_json::from_str(&text).ok()?;
    if parsed.ipv4.is_empty() {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    {
        let mut guard = ORIGINAL_DNS_SETTINGS
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(parsed.ipv4);
        let mut guard6 = ORIGINAL_IPV6_DNS_SETTINGS
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard6 = Some(parsed.ipv6);
    }
    let result = restore_system_dns_inner(false);
    if result.is_ok() {
        clear_override_backup();
    }
    match result {
        Ok(()) => Some(
            crate::modules::i18n::tr4(
                "Đã phục hồi DNS gốc từ phiên trước bị ngắt đột ngột.",
                "Recovered the original DNS from a previous interrupted session.",
                "已从上次中断的会话恢复原始 DNS。",
                "Исходные DNS восстановлены после прерванного сеанса.",
            )
            .to_string(),
        ),
        Err(e) => Some(format!("stale DNS recovery failed: {e}")),
    }
}

pub fn restore_system_dns() -> Result<(), String> {
    restore_system_dns_inner(true)
}

pub(super) fn restore_system_dns_inner(take_lock: bool) -> Result<(), String> {
    let _guard = if take_lock {
        Some(CLEANUP_LOCK.lock().unwrap_or_else(|e| e.into_inner()))
    } else {
        None
    };
    if let Err(error) = locked_packet_layer(false) {
        warn!("Packet-layer release during DNS restore failed: {error}");
    }
    LOCK_DEGRADED.store(false, Ordering::SeqCst);
    MASTER_INTERNET_LOCKED.store(false, Ordering::SeqCst);
    let adapters = get_active_adapters();
    let backup_map = ORIGINAL_DNS_SETTINGS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let Some(backup_map) = backup_map else {
        DNS_OVERRIDDEN.store(false, Ordering::SeqCst);
        return Ok(());
    };
    let backup_map6 = ORIGINAL_IPV6_DNS_SETTINGS
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .take();

    let mut failures = Vec::new();
    for adapter in &adapters {
        let Some(original_state) = backup_map.get(adapter).cloned() else {
            continue;
        };
        let Some(guid) = adapter_guid_for_name(adapter) else {
            failures.push(format!("guid:{adapter}"));
            continue;
        };
        let v4_csv = match original_state {
            AdapterDnsState::Dhcp => String::new(),
            AdapterDnsState::Static(ref ips) => ips.join(","),
        };
        if apply_interface_dns_win32(&guid, false, &v4_csv).is_err() {
            failures.push(format!("v4:{adapter}"));
        }
        if let Some(map6) = backup_map6.as_ref() {
            if let Some(state6) = map6.get(adapter) {
                let v6_csv = match state6 {
                    AdapterDnsState::Dhcp => String::new(),
                    AdapterDnsState::Static(ips6) => ips6.join(","),
                };
                if apply_interface_dns_win32(&guid, true, &v6_csv).is_err() {
                    failures.push(format!("v6:{adapter}"));
                }
            }
        }
    }

    flush_dns_cache();
    if failures.is_empty() {
        DNS_OVERRIDDEN.store(false, Ordering::SeqCst);
        clear_override_backup();
        info!("Master DNS Controller: System DNS fully restored via Win32 API");
        Ok(())
    } else {
        error!(
            "DNS restore incomplete ({} step(s) failed): {}",
            failures.len(),
            failures.join(", ")
        );
        Err(format!("restore incomplete: {}", failures.join(", ")))
    }
}

pub fn install_lock_layer_hook(hook: LockLayerHook) {
    let mut guard = LOCK_LAYER_HOOK.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(hook);
}

pub(super) fn locked_packet_layer(locked: bool) -> Result<(), String> {
    let hook = LOCK_LAYER_HOOK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    match hook {
        Some(hook) => hook(locked),
        None => Err("no packet-layer hook registered".to_string()),
    }
}

pub fn is_lock_degraded() -> bool {
    LOCK_DEGRADED.load(Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LayerOutcome {
    Full,
    Degraded,
}

pub(super) fn layer_outcome(result: &Result<(), String>) -> LayerOutcome {
    if result.is_ok() {
        LayerOutcome::Full
    } else {
        LayerOutcome::Degraded
    }
}

#[cfg(test)]
pub(super) fn reset_lock_layer_hook() {
    let mut guard = LOCK_LAYER_HOOK.lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

pub fn set_master_internet_lock(locked: bool) -> Result<(), String> {
    if locked {
        engage_master_internet_lock()
    } else {
        release_master_internet_lock()
    }
}

fn engage_master_internet_lock() -> Result<(), String> {
    let prev = MASTER_INTERNET_LOCKED.load(Ordering::SeqCst);
    if let Err(error) = set_system_dns("127.0.0.2") {
        MASTER_INTERNET_LOCKED.store(prev, Ordering::SeqCst);
        return Err(error);
    }
    let packet = locked_packet_layer(true);
    match layer_outcome(&packet) {
        LayerOutcome::Full => LOCK_DEGRADED.store(false, Ordering::SeqCst),
        LayerOutcome::Degraded => {
            LOCK_DEGRADED.store(true, Ordering::SeqCst);
            warn!(
                "MASTER INTERNET LOCK IS DNS-ONLY: packet layer failed: {}",
                packet.err().unwrap_or_default()
            );
        }
    }
    MASTER_INTERNET_LOCKED.store(true, Ordering::SeqCst);
    info!("MASTER INTERNET LOCK ACTIVATED: external resolution blackholed");
    Ok(())
}

fn release_master_internet_lock() -> Result<(), String> {
    if let Err(error) = locked_packet_layer(false) {
        warn!("Packet-layer unlock failed (filters are session-bound): {error}");
    }
    LOCK_DEGRADED.store(false, Ordering::SeqCst);
    let prev = MASTER_INTERNET_LOCKED.load(Ordering::SeqCst);
    match set_system_dns("127.0.0.1") {
        Ok(()) => {
            MASTER_INTERNET_LOCKED.store(false, Ordering::SeqCst);
            info!("MASTER INTERNET LOCK DEACTIVATED: normal protection resumed");
            Ok(())
        }
        Err(error) => {
            MASTER_INTERNET_LOCKED.store(prev, Ordering::SeqCst);
            Err(error)
        }
    }
}

pub fn is_master_internet_locked() -> bool {
    MASTER_INTERNET_LOCKED.load(Ordering::Relaxed)
}

#[allow(dead_code)]
pub fn is_dns_overridden() -> bool {
    DNS_OVERRIDDEN.load(Ordering::Relaxed)
}

fn system_dns_matches(target: &str) -> bool {
    let adapters = get_active_adapters();
    if adapters.is_empty() {
        return false;
    }
    for adapter in &adapters {
        match get_current_adapter_dns_inner(adapter, true) {
            AdapterDnsState::Static(ips) => {
                if !ips.iter().any(|ip| ip == target) {
                    return false;
                }
            }
            AdapterDnsState::Dhcp => return false,
        }
    }
    true
}

fn local_resolver_responsive(listen_addr: &str) -> bool {
    use std::net::UdpSocket;
    let bind: std::net::IpAddr = listen_addr
        .parse()
        .unwrap_or_else(|_| std::net::IpAddr::from([127, 0, 0, 1]));
    let target = std::net::SocketAddr::new(bind, 53);
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return false;
    };
    if socket
        .set_read_timeout(Some(Duration::from_millis(400)))
        .is_err()
    {
        return false;
    }
    let mut query = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in "shieldghita-liveness-probe".split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0x00);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    if socket.send_to(&query, target).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    matches!(socket.recv_from(&mut buf), Ok((size, _)) if size >= 12)
}

pub fn should_yield(fight_streak: u32, elapsed: Duration) -> bool {
    fight_streak >= 5 || elapsed >= Duration::from_secs(120)
}

pub fn register_safety_cleanup() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        if DNS_OVERRIDDEN.load(Ordering::SeqCst) {
            eprintln!("[SHIELD GHITA EMERGENCY] Panic detected, restoring system DNS...");
            let _ = restore_system_dns_inner(false);
        }
        default_hook(panic_info);
    }));

    #[cfg(windows)]
    unsafe {
        use windows::Win32::System::Console::SetConsoleCtrlHandler;
        unsafe extern "system" fn ctrl_handler(_: u32) -> windows::Win32::Foundation::BOOL {
            if DNS_OVERRIDDEN.load(Ordering::SeqCst) {
                let _ = restore_system_dns_inner(false);
            }
            windows::Win32::Foundation::BOOL(1)
        }
        let _ = SetConsoleCtrlHandler(Some(ctrl_handler), true);
    }
}

pub async fn start_dns_guard_watchdog(protection_enabled: Arc<AtomicBool>, listen_addr: String) {
    let mut interval_secs: u64 = 8;
    let mut fight_streak: u32 = 0;
    let mut fight_started: Option<Instant> = None;
    loop {
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
        if !(protection_enabled.load(Ordering::Relaxed)
            && !MASTER_INTERNET_LOCKED.load(Ordering::Relaxed)
            && DNS_OVERRIDDEN.load(Ordering::Relaxed))
        {
            if fight_streak > 0 {
                info!(
                    "DNS guard: protection off, releasing enforcement (was fighting {} cycles)",
                    fight_streak
                );
                fight_streak = 0;
                fight_started = None;
            }
            interval_secs = 8;
            continue;
        }
        if system_dns_matches(&listen_addr) {
            if fight_streak > 0 {
                info!(
                    "DNS guard: system DNS stable again after {} fight cycle(s)",
                    fight_streak
                );
                fight_streak = 0;
                fight_started = None;
            }
            interval_secs = 8;
            continue;
        }
        {
            let probe_addr = listen_addr.clone();
            let alive = tokio::task::spawn_blocking(move || local_resolver_responsive(&probe_addr))
                .await
                .unwrap_or(false);
            if !alive {
                let restore = tokio::task::spawn_blocking(restore_system_dns)
                    .await
                    .unwrap_or_else(|e| Err(format!("join: {e}")));
                super::set_lan_only_mode(true);
                fight_streak = 0;
                fight_started = None;
                interval_secs = 8;
                match restore {
                    Ok(()) => warn!(
                        "DNS guard: local resolver stopped answering — original DNS restored, switched to LAN-only mode"
                    ),
                    Err(e) => error!(
                        "DNS guard: local resolver dead and DNS restore failed ({}).",
                        e
                    ),
                }
                continue;
            }
        }
        let enforcement_addr = listen_addr.clone();
        let result = tokio::task::spawn_blocking(move || set_system_dns(&enforcement_addr))
            .await
            .unwrap_or_else(|e| Err(format!("dns guard task join: {}", e)));
        if let Err(e) = &result {
            warn!("DNS guard: enforcement attempt failed: {}", e);
        }
        if result.is_ok() {
            fight_streak = 0;
            fight_started = None;
            interval_secs = 8;
            continue;
        }
        fight_streak += 1;
        if fight_started.is_none() {
            fight_started = Some(Instant::now());
        }
        let elapsed = fight_started
            .map(|started| started.elapsed())
            .unwrap_or_default();
        if should_yield(fight_streak, elapsed) {
            let restore = tokio::task::spawn_blocking(restore_system_dns)
                .await
                .unwrap_or_else(|e| Err(format!("join: {e}")));
            super::set_lan_only_mode(true);
            fight_streak = 0;
            fight_started = None;
            interval_secs = 8;
            match restore {
                Ok(()) => warn!(
                    "DNS guard: gave up after {}s — original DNS restored, switched to LAN-only mode",
                    elapsed.as_secs()
                ),
                Err(e) => error!("DNS guard: restore failed ({}).", e),
            }
            continue;
        }
        if fight_streak >= 3 {
            warn!(
                "DNS guard: external change keeps reverting DNS ({} consecutive fixes). Backing off",
                fight_streak
            );
            interval_secs = (interval_secs * 2).min(300);
        }
    }
}
