use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AdapterDnsState {
    Dhcp,
    Static(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsController {
    OtherLoopbackResolver {
        adapter: String,
        servers: Vec<String>,
    },
    KnownProduct {
        adapter: String,
    },
}

const AGENT_ADAPTER_HINTS: &[&str] = &[
    "warp",
    "cloudflare",
    "nordlynx",
    "wireguard",
    "tailscale",
    "zerotier",
    "adguard",
    "mullvad",
    "protonvpn",
    "expressvpn",
    "anyconnect",
    "forticlient",
    "zscaler",
    "kaspersky",
    "bitdefender",
    "norton",
    "sophos",
    "malwarebytes",
    "eset",
    "f-secure",
    "avast",
    "avg",
    "avira",
    "fortinet",
    "paloalto",
];

pub fn classify_dns_servers(adapter: &str, ips: &[String]) -> Option<DnsController> {
    for ip in ips {
        let Ok(parsed) = ip.trim().parse::<IpAddr>() else {
            continue;
        };
        if !parsed.is_loopback() {
            continue;
        }
        let normalized = ip.trim();
        if normalized == "127.0.0.1" || normalized == "127.0.0.2" {
            continue;
        }
        return Some(DnsController::OtherLoopbackResolver {
            adapter: adapter.to_string(),
            servers: ips.to_vec(),
        });
    }
    let lowered = adapter.to_lowercase();
    if AGENT_ADAPTER_HINTS
        .iter()
        .any(|hint| lowered.contains(hint))
    {
        return Some(DnsController::KnownProduct {
            adapter: adapter.to_string(),
        });
    }
    None
}

pub fn describe_dns_controller(conflict: &DnsController) -> String {
    match conflict {
        DnsController::OtherLoopbackResolver { adapter, servers } => format!(
            "{} {} ({})",
            crate::modules::i18n::tr4(
                "Phát hiện xung đột:",
                "Conflict detected:",
                "检测到冲突：",
                "Обнаружен конфликт:"
            ),
            adapter,
            servers.join(", ")
        ),
        DnsController::KnownProduct { adapter } => format!(
            "{} {}",
            crate::modules::i18n::tr4(
                "Phát hiện VPN/phần mềm bảo mật:",
                "Detected VPN / security product:",
                "检测到 VPN/安全软件：",
                "Обнаружен VPN / средство защиты:"
            ),
            adapter
        ),
    }
}

pub fn is_valid_physical_adapter(name: &str) -> bool {
    let lower = name.to_lowercase();
    !lower.contains("loopback")
        && !lower.contains("vmware")
        && !lower.contains("virtualbox")
        && !lower.contains("vbox")
        && !lower.contains("vethernet")
        && !lower.contains("bluetooth")
        && !lower.contains("local area connection*")
        && !lower.contains("pseudo")
        && !lower.contains("warp")
        && !lower.contains("cloudflare")
        && !lower.contains("tailscale")
        && !lower.contains("zerotier")
        && !lower.contains("openvpn")
        && !lower.contains("wireguard")
        && !lower.contains("hyper-v")
        && !lower.contains("wsl")
        && !lower.contains("tap")
        && !lower.contains("tunnel")
        && !lower.contains("vpn")
        && !lower.is_empty()
}

pub fn get_active_adapters() -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    if let Ok(list) = crate::modules::system::win32_net::list_active_adapters() {
        for a in list {
            let name = a.friendly_name.trim();
            if is_valid_physical_adapter(name) && seen.insert(name.to_string()) {
                out.push(name.to_string());
            }
        }
    }
    if out.is_empty() {
        tracing::warn!(
            "DNS manager: no active physical adapters detected via GetAdaptersAddresses"
        );
    }
    out
}

pub(super) fn adapter_guid_for_name(adapter: &str) -> Option<String> {
    let list = crate::modules::system::win32_net::list_adapters(false).ok()?;
    list.into_iter()
        .find(|a| {
            a.friendly_name.eq_ignore_ascii_case(adapter) || a.name.eq_ignore_ascii_case(adapter)
        })
        .map(|a| a.name)
        .filter(|g| !g.is_empty())
}

fn parse_nameserver_list(raw: &str, include_loopback: bool) -> AdapterDnsState {
    let mut servers = Vec::new();
    for tok in raw.split([',', ';', ' ']) {
        let ip = tok.trim();
        if ip.is_empty() || ip.eq_ignore_ascii_case("None") {
            continue;
        }
        let bare = ip.split('%').next().unwrap_or(ip);
        if bare.parse::<IpAddr>().is_err() {
            continue;
        }
        if !include_loopback && (bare == "127.0.0.1" || bare == "127.0.0.2" || bare == "::1") {
            continue;
        }
        if !servers.iter().any(|s| s == ip) {
            servers.push(ip.to_string());
        }
    }
    if servers.is_empty() {
        AdapterDnsState::Dhcp
    } else {
        AdapterDnsState::Static(servers)
    }
}

pub(super) fn get_current_adapter_dns_inner(
    adapter: &str,
    include_loopback: bool,
) -> AdapterDnsState {
    let Some(guid) = adapter_guid_for_name(adapter) else {
        return AdapterDnsState::Dhcp;
    };
    let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}");
    match crate::modules::system::win32_reg::reg_read_string(&key, "NameServer") {
        Some(raw) => parse_nameserver_list(&raw, include_loopback),
        None => AdapterDnsState::Dhcp,
    }
}

pub fn get_current_adapter_dns(adapter: &str) -> AdapterDnsState {
    get_current_adapter_dns_inner(adapter, false)
}

pub(super) fn get_current_adapter_ipv6_dns(adapter: &str) -> AdapterDnsState {
    let Some(guid) = adapter_guid_for_name(adapter) else {
        return AdapterDnsState::Dhcp;
    };
    let key =
        format!(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{guid}");
    match crate::modules::system::win32_reg::reg_read_string(&key, "NameServer") {
        Some(raw) => parse_nameserver_list(&raw, true),
        None => AdapterDnsState::Dhcp,
    }
}

pub fn detect_dns_controller_conflict() -> Option<DnsController> {
    for adapter in get_active_adapters() {
        let AdapterDnsState::Static(ips) = get_current_adapter_dns_inner(&adapter, true) else {
            continue;
        };
        if let Some(found) = classify_dns_servers(&adapter, &ips) {
            return Some(found);
        }
    }
    None
}

pub(super) fn get_primary_gateway_adapter_ip() -> Option<String> {
    let routes = crate::modules::system::win32_net::read_default_gateways();
    let adapters = crate::modules::system::win32_net::list_active_adapters().ok()?;
    for route in routes {
        if let Some(adapter) = adapters.iter().find(|a| a.if_index == route.if_index) {
            if !is_valid_physical_adapter(&adapter.friendly_name) {
                continue;
            }
            if let Some((v4, _)) = adapter.ipv4_addrs.first() {
                if !v4.is_loopback() && !v4.is_unspecified() {
                    return Some(v4.to_string());
                }
            }
        }
    }
    for adapter in adapters {
        if !is_valid_physical_adapter(&adapter.friendly_name) || adapter.gateways.is_empty() {
            continue;
        }
        if let Some((v4, _)) = adapter.ipv4_addrs.first() {
            if !v4.is_loopback() && !v4.is_unspecified() {
                return Some(v4.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
pub(super) fn parse_netsh_interfaces(stdout: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in stdout.lines().skip(3) {
        let lower_line = line.to_lowercase();
        if lower_line.contains("disconnected") || lower_line.contains("ngắt") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let state_idx = match parts.iter().position(|token| {
            let lower = token.to_lowercase();
            lower.contains("connected") || lower == "kết"
        }) {
            Some(idx) => idx,
            None => continue,
        };
        let mut name_start = state_idx + 1;
        if parts[state_idx].to_lowercase() == "kết"
            && parts
                .get(name_start)
                .map(|t| t.to_lowercase() == "nối")
                .unwrap_or(false)
        {
            name_start += 1;
        }
        if name_start >= parts.len() {
            continue;
        }
        out.push(parts[name_start..].join(" "));
    }
    out
}
