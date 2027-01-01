use tracing::{info, warn};

#[cfg(windows)]
struct ComGuard {
    uninit: bool,
}

#[cfg(windows)]
impl ComGuard {
    fn init() -> Self {
        use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self { uninit: hr.is_ok() }
    }
}

#[cfg(windows)]
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.uninit {
            unsafe {
                windows::Win32::System::Com::CoUninitialize();
            }
        }
    }
}

#[cfg(windows)]
pub fn upsert_inbound_allow_rule(
    name: &str,
    is_tcp: bool,
    port: u16,
    remote_addresses: &str,
) -> Result<(), String> {
    use windows::core::BSTR;
    use windows::Win32::Foundation::VARIANT_TRUE;
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_ALLOW,
        NET_FW_IP_PROTOCOL_TCP, NET_FW_IP_PROTOCOL_UDP, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN,
    };
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};

    let _com = ComGuard::init();
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("NetFwPolicy2 CoCreateInstance: {e}"))?;
        let rules = policy
            .Rules()
            .map_err(|e| format!("INetFwPolicy2::Rules: {e}"))?;
        let b_name = BSTR::from(name);
        let _ = rules.Remove(&b_name);
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("NetFwRule CoCreateInstance: {e}"))?;
        rule.SetName(&b_name).map_err(|e| e.to_string())?;
        rule.SetDirection(NET_FW_RULE_DIR_IN)
            .map_err(|e| e.to_string())?;
        rule.SetAction(NET_FW_ACTION_ALLOW)
            .map_err(|e| e.to_string())?;
        rule.SetProtocol(if is_tcp {
            NET_FW_IP_PROTOCOL_TCP.0
        } else {
            NET_FW_IP_PROTOCOL_UDP.0
        })
        .map_err(|e| e.to_string())?;
        rule.SetLocalPorts(&BSTR::from(port.to_string()))
            .map_err(|e| e.to_string())?;
        if !remote_addresses.is_empty() {
            rule.SetRemoteAddresses(&BSTR::from(remote_addresses))
                .map_err(|e| e.to_string())?;
        }
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
            .map_err(|e| e.to_string())?;
        rule.SetEnabled(VARIANT_TRUE).map_err(|e| e.to_string())?;
        rules.Add(&rule).map_err(|e| format!("rules.Add: {e}"))?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn upsert_inbound_allow_rule(
    _name: &str,
    _is_tcp: bool,
    _port: u16,
    _remote_addresses: &str,
) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub fn remove_firewall_rule(name: &str) -> Result<(), String> {
    use windows::core::BSTR;
    use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};

    let _com = ComGuard::init();
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("NetFwPolicy2 CoCreateInstance: {e}"))?;
        let rules = policy
            .Rules()
            .map_err(|e| format!("INetFwPolicy2::Rules: {e}"))?;
        let _ = rules.Remove(&BSTR::from(name));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn remove_firewall_rule(_name: &str) -> Result<(), String> {
    Ok(())
}

pub fn configure_lan_dns_firewall(enable: bool) {
    if enable {
        if let Err(e) = upsert_inbound_allow_rule("ShieldGhita_LAN_DNS", false, 53, "LocalSubnet") {
            warn!("Windows Firewall UDP 53 rule failed: {e}");
        }
        if let Err(e) =
            upsert_inbound_allow_rule("ShieldGhita_LAN_DNS_TCP", true, 53, "LocalSubnet")
        {
            warn!("Windows Firewall TCP 53 rule failed: {e}");
        }
        info!(
            "Windows Firewall COM rule configured: Port 53 UDP/TCP opened for LAN Network Adblock"
        );
    } else {
        let _ = remove_firewall_rule("ShieldGhita_LAN_DNS");
        let _ = remove_firewall_rule("ShieldGhita_LAN_DNS_TCP");
        info!("Windows Firewall COM rule cleaned up: Port 53 LAN access closed");
    }
}
