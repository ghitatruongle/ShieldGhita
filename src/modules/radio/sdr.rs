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

pub fn detect() -> Vec<SdrDevice> {
    let output = crate::modules::system::dns_manager::silent_command("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Get-PnpDevice -PresentOnly | Select-Object FriendlyName, InstanceId, Status | ConvertTo-Json",
        ])
        .output();
    match output {
        Ok(result) if result.status.success() => {
            parse_devices(String::from_utf8_lossy(&result.stdout).as_ref())
        }
        _ => Vec::new(),
    }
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
