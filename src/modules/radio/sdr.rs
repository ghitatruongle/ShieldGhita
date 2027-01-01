#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SdrDevice {
    pub name: String,
    pub instance_id: String,
    pub status: String,
}

pub fn looks_like_rtl(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("rtl2832")
        || lower.contains("rtl2838")
        || lower.contains("rtl-sdr")
        || lower.contains("bulk-in, interface")
        || (lower.contains("vid_0bda") && lower.contains("pid_283"))
}

#[allow(dead_code)]
pub fn parse_devices(json: &str) -> Vec<SdrDevice> {
    let value: serde_json::Value = match serde_json::from_str(json) {
        Ok(value) => value,
        Err(_) => return Vec::new(),
    };
    let items = match value {
        serde_json::Value::Array(items) => items,
        other => vec![other],
    };
    items
        .into_iter()
        .filter_map(|item| {
            let name = item.get("FriendlyName")?.as_str()?.to_string();
            let instance_id = item
                .get("InstanceId")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let status = item
                .get("Status")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let joined = format!("{name} {instance_id}");
            if looks_like_rtl(&joined) {
                Some(SdrDevice {
                    name,
                    instance_id,
                    status,
                })
            } else {
                None
            }
        })
        .collect()
}

#[cfg(windows)]
fn device_reg_string(
    hdevinfo: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
    info: &windows::Win32::Devices::DeviceAndDriverInstallation::SP_DEVINFO_DATA,
    prop: windows::Win32::Devices::DeviceAndDriverInstallation::SETUP_DI_REGISTRY_PROPERTY,
) -> Option<String> {
    use windows::Win32::Devices::DeviceAndDriverInstallation::SetupDiGetDeviceRegistryPropertyW;
    let mut required = 0u32;
    let _ = unsafe {
        SetupDiGetDeviceRegistryPropertyW(hdevinfo, info, prop, None, None, Some(&mut required))
    };
    if required == 0 {
        return None;
    }
    let mut buf = vec![0u8; required as usize];
    if unsafe {
        SetupDiGetDeviceRegistryPropertyW(
            hdevinfo,
            info,
            prop,
            None,
            Some(&mut buf),
            Some(&mut required),
        )
    }
    .is_err()
    {
        return None;
    }
    let u16s: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    let s = String::from_utf16_lossy(&u16s).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[cfg(windows)]
pub fn detect() -> Vec<SdrDevice> {
    use windows::core::PCWSTR;
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
        SetupDiGetDeviceInstanceIdW, DIGCF_ALLCLASSES, DIGCF_PRESENT, SPDRP_DEVICEDESC,
        SPDRP_FRIENDLYNAME, SP_DEVINFO_DATA,
    };
    let enumerator: Vec<u16> = "USB".encode_utf16().chain(std::iter::once(0)).collect();
    let Ok(hdevinfo) = (unsafe {
        SetupDiGetClassDevsW(
            None,
            PCWSTR(enumerator.as_ptr()),
            None,
            DIGCF_ALLCLASSES | DIGCF_PRESENT,
        )
    }) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut info = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        if unsafe { SetupDiEnumDeviceInfo(hdevinfo, idx, &mut info) }.is_err() {
            break;
        }
        idx += 1;
        let mut id_buf = [0u16; 512];
        let mut id_len = 0u32;
        let instance_id = if unsafe {
            SetupDiGetDeviceInstanceIdW(hdevinfo, &info, Some(&mut id_buf), Some(&mut id_len))
        }
        .is_ok()
        {
            let end = id_buf.iter().position(|&c| c == 0).unwrap_or(id_buf.len());
            String::from_utf16_lossy(&id_buf[..end])
        } else {
            String::new()
        };
        let name = device_reg_string(hdevinfo, &info, SPDRP_FRIENDLYNAME)
            .or_else(|| device_reg_string(hdevinfo, &info, SPDRP_DEVICEDESC))
            .unwrap_or_default();
        let joined = format!("{name} {instance_id}");
        if looks_like_rtl(&joined) {
            out.push(SdrDevice {
                name,
                instance_id,
                status: "OK".to_string(),
            });
        }
    }
    let _ = unsafe { SetupDiDestroyDeviceInfoList(hdevinfo) };
    out
}

#[cfg(not(windows))]
pub fn detect() -> Vec<SdrDevice> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_devices_filters_non_sdr() {
        let json = r#"[{"FriendlyName":"Bulk-In, Interface (Interface 0)","InstanceId":"USB\\VID_0BDA&PID_2838","Status":"OK"},{"FriendlyName":"USB Composite Device","InstanceId":"USB\\VID_046D","Status":"OK"}]"#;
        let devices = parse_devices(json);
        assert_eq!(devices.len(), 1);
        assert!(devices[0].name.contains("Bulk-In"));
    }

    #[test]
    fn test_parse_devices_single_object_and_bad_json() {
        let single =
            r#"{"FriendlyName":"RTL-SDR","InstanceId":"USB\\VID_0BDA&PID_2832","Status":"OK"}"#;
        assert_eq!(parse_devices(single).len(), 1);
        assert!(parse_devices("not json").is_empty());
        assert!(parse_devices("[]").is_empty());
    }

    #[test]
    fn test_looks_like_rtl_matches_known_ids() {
        assert!(looks_like_rtl("USB\\VID_0BDA&PID_2838"));
        assert!(looks_like_rtl("Bulk-In, Interface (Interface 0)"));
        assert!(!looks_like_rtl("Intel Wireless Bluetooth"));
    }
}
