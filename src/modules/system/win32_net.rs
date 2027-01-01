use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdapterKind {
    Primary,
    SecondaryLan,
    Hotspot,
    VirtualOrVpn,
    Loopback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub if_index: u32,
    pub if_type: u32,
    pub name: String,
    pub friendly_name: String,
    pub description: String,
    pub oper_up: bool,
    pub kind: AdapterKind,
    pub mac: Option<String>,
    pub ipv4_addrs: Vec<(Ipv4Addr, u8)>,
    pub ipv6_addrs: Vec<(Ipv6Addr, u8)>,
    pub gateways: Vec<IpAddr>,
    pub dns_servers: Vec<IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeighborEntry {
    pub ip: IpAddr,
    pub mac: String,
    pub if_index: u32,
    pub state: String,
    pub is_router: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayRoute {
    pub gateway: IpAddr,
    pub if_index: u32,
    pub metric: u32,
}

#[cfg(windows)]
#[link(name = "iphlpapi")]
extern "system" {
    fn SendARP(dest_ip: u32, src_ip: u32, p_mac_addr: *mut u8, phy_addr_len: *mut u32) -> u32;
}

#[cfg(windows)]
#[link(name = "dnsapi")]
extern "system" {
    fn DnsFlushResolverCache() -> i32;
}

pub fn flush_dns_cache() -> bool {
    #[cfg(windows)]
    {
        unsafe { DnsFlushResolverCache() != 0 }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn send_arp_probe(ip: Ipv4Addr) -> Option<String> {
    #[cfg(windows)]
    {
        let dest_ip = u32::from_ne_bytes(ip.octets());
        let mut mac = [0u8; 6];
        let mut len = 6u32;
        let res = unsafe { SendARP(dest_ip, 0, mac.as_mut_ptr(), &mut len) };
        if res == 0 && len == 6 {
            let mac_str = format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            );
            if mac_str != "00:00:00:00:00:00" && mac_str != "FF:FF:FF:FF:FF:FF" {
                return Some(mac_str);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        None
    }
}

#[allow(dead_code)]
#[cfg(windows)]
pub fn icmp_ping(ip: Ipv4Addr, timeout_ms: u32) -> Option<u32> {
    use std::ffi::c_void;
    use windows::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
    };
    let handle = unsafe { IcmpCreateFile().ok()? };
    let payload = *b"SG-PING!";
    let mut reply_buf = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 16];
    let dest = u32::from_ne_bytes(ip.octets());
    let replies = unsafe {
        IcmpSendEcho(
            handle,
            dest,
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            None,
            reply_buf.as_mut_ptr() as *mut c_void,
            reply_buf.len() as u32,
            timeout_ms,
        )
    };
    let rtt = if replies > 0 {
        let reply = unsafe { &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
        if reply.Status == 0 {
            Some(reply.RoundTripTime)
        } else {
            None
        }
    } else {
        None
    };
    unsafe {
        let _ = IcmpCloseHandle(handle);
    }
    rtt
}

#[cfg(not(windows))]
pub fn icmp_ping(_ip: Ipv4Addr, _timeout_ms: u32) -> Option<u32> {
    None
}

#[allow(dead_code)]
pub fn resolve_mac(ip: &IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(v4) => send_arp_probe(*v4),
        IpAddr::V6(_) => None,
    }
}

#[cfg(windows)]
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

#[cfg(windows)]
unsafe fn pstr_to_string(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).to_string()
}

#[cfg(windows)]
unsafe fn sockaddr_to_ip(
    sa: *const windows::Win32::Networking::WinSock::SOCKADDR,
) -> Option<IpAddr> {
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
    if sa.is_null() {
        return None;
    }
    match (*sa).sa_family {
        AF_INET => {
            let sin = &*(sa as *const SOCKADDR_IN);
            let bytes = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(bytes)))
        }
        AF_INET6 => {
            let sin6 = &*(sa as *const SOCKADDR_IN6);
            let bytes = sin6.sin6_addr.u.Byte;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 {
        return None;
    }
    if bytes.iter().all(|&b| b == 0) || bytes.iter().all(|&b| b == 0xFF) {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn classify_adapter(friendly: &str, desc: &str, if_type: u32, has_gw: bool) -> AdapterKind {
    const IF_TYPE_LOOPBACK: u32 = 24;
    if if_type == IF_TYPE_LOOPBACK {
        return AdapterKind::Loopback;
    }
    let combo = format!("{} {}", friendly, desc).to_ascii_lowercase();
    if combo.contains("hotspot")
        || combo.contains("wi-fi direct")
        || combo.contains("hosted network")
    {
        return AdapterKind::Hotspot;
    }
    if combo.contains("vmware")
        || combo.contains("virtualbox")
        || combo.contains("hyper-v")
        || combo.contains("vethernet")
        || combo.contains("wsl")
        || combo.contains("warp")
        || combo.contains("wireguard")
        || combo.contains("tap-")
        || combo.contains("tun")
        || combo.contains("vpn")
        || combo.contains("zerotier")
        || combo.contains("tailscale")
        || combo.contains("docker")
    {
        return AdapterKind::VirtualOrVpn;
    }
    if has_gw {
        AdapterKind::Primary
    } else {
        AdapterKind::SecondaryLan
    }
}

#[cfg(windows)]
pub fn list_adapters(only_up: bool) -> Result<Vec<AdapterInfo>, String> {
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut size: u32 = 16_384;
    let mut buf = vec![0u8; size as usize];
    for attempt in 0..4 {
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut size,
            )
        };
        if ret == NO_ERROR.0 {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW.0 && attempt < 3 {
            buf.resize(size as usize, 0);
            continue;
        }
        return Err(format!("GetAdaptersAddresses failed: {ret}"));
    }

    let mut adapters = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        unsafe {
            let a = &*cur;
            let oper_up = a.OperStatus == IfOperStatusUp;
            if !only_up || oper_up {
                let name = pstr_to_string(a.AdapterName.0);
                let friendly_name = pwstr_to_string(a.FriendlyName.0);
                let description = pwstr_to_string(a.Description.0);
                let if_index = a.Anonymous1.Anonymous.IfIndex;
                let if_type = a.IfType;
                let mac_len = (a.PhysicalAddressLength as usize).min(a.PhysicalAddress.len());
                let mac = format_mac(&a.PhysicalAddress[..mac_len]);

                let mut ipv4_addrs = Vec::new();
                let mut ipv6_addrs = Vec::new();
                let mut u = a.FirstUnicastAddress;
                while !u.is_null() {
                    let ua = &*u;
                    if let Some(ip) = sockaddr_to_ip(ua.Address.lpSockaddr) {
                        match ip {
                            IpAddr::V4(v4) => ipv4_addrs.push((v4, ua.OnLinkPrefixLength)),
                            IpAddr::V6(v6) => ipv6_addrs.push((v6, ua.OnLinkPrefixLength)),
                        }
                    }
                    u = ua.Next;
                }

                let mut gateways = Vec::new();
                let mut g = a.FirstGatewayAddress;
                while !g.is_null() {
                    let ga = &*g;
                    if let Some(ip) = sockaddr_to_ip(ga.Address.lpSockaddr) {
                        if !ip.is_unspecified() {
                            gateways.push(ip);
                        }
                    }
                    g = ga.Next;
                }

                let mut dns_servers = Vec::new();
                let mut d = a.FirstDnsServerAddress;
                while !d.is_null() {
                    let da = &*d;
                    if let Some(ip) = sockaddr_to_ip(da.Address.lpSockaddr) {
                        dns_servers.push(ip);
                    }
                    d = da.Next;
                }

                let kind =
                    classify_adapter(&friendly_name, &description, if_type, !gateways.is_empty());

                adapters.push(AdapterInfo {
                    if_index,
                    if_type,
                    name,
                    friendly_name,
                    description,
                    oper_up,
                    kind,
                    mac,
                    ipv4_addrs,
                    ipv6_addrs,
                    gateways,
                    dns_servers,
                });
            }
            cur = a.Next;
        }
    }
    Ok(adapters)
}

#[cfg(not(windows))]
pub fn list_adapters(_only_up: bool) -> Result<Vec<AdapterInfo>, String> {
    Ok(Vec::new())
}

pub fn list_active_adapters() -> Result<Vec<AdapterInfo>, String> {
    list_adapters(true)
}

#[cfg(windows)]
pub fn read_ip_net_table() -> Result<Vec<NeighborEntry>, String> {
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpNetTable2, MIB_IPNET_TABLE2,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

    let mut table_ptr: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    let ret = unsafe { GetIpNetTable2(AF_UNSPEC, &mut table_ptr) };
    if ret != NO_ERROR || table_ptr.is_null() {
        return Err(format!("GetIpNetTable2 failed: {:?}", ret));
    }
    let mut entries = Vec::new();
    unsafe {
        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
        for row in rows {
            let ip = match row.Address.si_family {
                AF_INET => {
                    let bytes = row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                    IpAddr::V4(Ipv4Addr::from(bytes))
                }
                AF_INET6 => {
                    let bytes = row.Address.Ipv6.sin6_addr.u.Byte;
                    IpAddr::V6(Ipv6Addr::from(bytes))
                }
                _ => continue,
            };
            let mac_len = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
            let Some(mac) = format_mac(&row.PhysicalAddress[..mac_len]) else {
                continue;
            };
            let state = match row.State.0 {
                1 => "Incomplete",
                2 => "Probe",
                3 => "Delay",
                4 => "Stale",
                5 => "Reachable",
                6 => "Permanent",
                _ => "Unreachable",
            };
            if state == "Unreachable" || state == "Incomplete" {
                continue;
            }
            let is_router = (row.Anonymous.Flags & 0x01) != 0;
            entries.push(NeighborEntry {
                ip,
                mac,
                if_index: row.InterfaceIndex,
                state: state.to_string(),
                is_router,
            });
        }
        FreeMibTable(table_ptr as *const _);
    }
    Ok(entries)
}

#[cfg(not(windows))]
pub fn read_ip_net_table() -> Result<Vec<NeighborEntry>, String> {
    Ok(Vec::new())
}

#[cfg(windows)]
pub fn read_default_gateways() -> Vec<GatewayRoute> {
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let ret = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table_ptr) };
    if ret != NO_ERROR || table_ptr.is_null() {
        return Vec::new();
    }
    let mut routes = Vec::new();
    unsafe {
        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let gw = match row.NextHop.si_family {
                AF_INET => {
                    let bytes = row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                    IpAddr::V4(Ipv4Addr::from(bytes))
                }
                AF_INET6 => {
                    let bytes = row.NextHop.Ipv6.sin6_addr.u.Byte;
                    IpAddr::V6(Ipv6Addr::from(bytes))
                }
                _ => continue,
            };
            if gw.is_unspecified() {
                continue;
            }
            routes.push(GatewayRoute {
                gateway: gw,
                if_index: row.InterfaceIndex,
                metric: row.Metric,
            });
        }
        FreeMibTable(table_ptr as *const _);
    }
    routes.sort_by_key(|r| r.metric);
    routes
}

#[cfg(not(windows))]
pub fn read_default_gateways() -> Vec<GatewayRoute> {
    Vec::new()
}

pub fn detect_default_gateway_ip() -> Option<String> {
    static CACHE: std::sync::OnceLock<
        std::sync::RwLock<(Option<String>, Option<std::time::Instant>)>,
    > = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::RwLock::new((None, None)));
    if let Ok(guard) = cache.read() {
        if let Some(at) = guard.1 {
            if at.elapsed() < std::time::Duration::from_secs(60) {
                return guard.0.clone();
            }
        }
    }
    let result = gateway_from_route_table();
    if let Ok(mut guard) = cache.write() {
        *guard = (result.clone(), Some(std::time::Instant::now()));
    }
    result
}

fn gateway_from_route_table() -> Option<String> {
    let routes = read_default_gateways();
    if let Some(v4) = routes.iter().find(|r| matches!(r.gateway, IpAddr::V4(_))) {
        return Some(v4.gateway.to_string());
    }
    routes.first().map(|r| r.gateway.to_string())
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn test_win32_adapters_and_neighbors_non_empty() {
        let adapters = list_active_adapters().expect("GetAdaptersAddresses must work");
        assert!(!adapters.is_empty());
        let _neighbors = read_ip_net_table().expect("GetIpNetTable2 must work");
        let _gws = read_default_gateways();
    }
}
