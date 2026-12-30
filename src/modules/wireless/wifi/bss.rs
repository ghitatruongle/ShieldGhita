#![allow(dead_code)]

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BssEntry {
    pub ssid: String,
    pub bssid: String,
    pub channel: u32,
    pub center_freq_mhz: u32,
    pub rssi_dbm: i32,
    pub signal_percent: u8,
    pub auth: u8,
    pub cipher: u8,
    pub phy: u32,
}

const IE_RSN: u8 = 48;
const IE_VENDOR: u8 = 221;
const OUI_IEEE: [u8; 3] = [0x00, 0x0F, 0xAC];
const OUI_MSFT: [u8; 3] = [0x00, 0x50, 0xF2];

pub fn channel_from_freq_mhz(freq_mhz: u32) -> u32 {
    match freq_mhz {
        2412..=2472 => (freq_mhz - 2407) / 5,
        2484 => 14,
        5000..=5895 => (freq_mhz - 5000) / 5,
        5955..=7115 => (freq_mhz - 5950) / 5,
        _ => 0,
    }
}

pub fn rssi_to_percent(rssi_dbm: i32) -> u8 {
    if rssi_dbm >= -50 {
        100
    } else if rssi_dbm <= -100 {
        0
    } else {
        ((rssi_dbm + 100) * 2).clamp(0, 100) as u8
    }
}

pub fn bssid_to_string(bytes: &[u8; 6]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub(crate) fn ie_walk(blob: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        if pos + 2 > blob.len() {
            return None;
        }
        let id = blob[pos];
        let len = blob[pos + 1] as usize;
        let start = pos + 2;
        if start + len > blob.len() {
            return None;
        }
        pos = start + len;
        Some((id, &blob[start..start + len]))
    })
}

fn is_suite_oui(oui: &[u8]) -> bool {
    oui == OUI_IEEE || oui == OUI_MSFT
}

fn cipher_from_suite(suite: &[u8]) -> u8 {
    if suite.len() < 4 || !is_suite_oui(&suite[0..3]) {
        return 4;
    }
    match suite[3] {
        0x01 => 1,
        0x02 => 2,
        0x04 => 4,
        0x05 => 5,
        _ => 4,
    }
}

fn auth_from_suite(suite: &[u8]) -> u8 {
    if suite.len() < 4 || !is_suite_oui(&suite[0..3]) {
        return 7;
    }
    match suite[3] {
        0x01 | 0x03 | 0x05 => 6,
        0x02 | 0x04 | 0x06 | 0x07 => 7,
        0x08 | 0x09 => 9,
        0x12 => 1,
        _ => 7,
    }
}

fn parse_suite_body(body: &[u8]) -> Option<(u8, u8)> {
    if body.len() < 8 {
        return None;
    }
    let cipher = cipher_from_suite(&body[2..6]);
    let pw_count = u16::from_le_bytes([body[6], body[7]]) as usize;
    let akm_count_off = 8usize.checked_add(pw_count.saturating_mul(4))?;
    if body.len() < akm_count_off + 2 {
        return Some((7, cipher));
    }
    let akm_count = u16::from_le_bytes([body[akm_count_off], body[akm_count_off + 1]]) as usize;
    let akm_off = akm_count_off + 2;
    if akm_count == 0 || body.len() < akm_off + 4 {
        return Some((7, cipher));
    }
    Some((auth_from_suite(&body[akm_off..akm_off + 4]), cipher))
}

pub fn parse_rsn_ie(ie: &[u8]) -> Option<(u8, u8)> {
    parse_suite_body(ie)
}

pub fn parse_wpa_ie(ie: &[u8]) -> Option<(u8, u8)> {
    if ie.len() < 8 || ie[0..3] != OUI_MSFT || ie[3] != 0x01 {
        return None;
    }
    parse_suite_body(&ie[4..])
}

pub fn select_security(blob: &[u8]) -> (u8, u8) {
    let mut wpa: Option<(u8, u8)> = None;
    for (id, body) in ie_walk(blob) {
        if id == IE_RSN {
            if let Some(found) = parse_suite_body(body) {
                return found;
            }
        } else if id == IE_VENDOR && wpa.is_none() {
            wpa = parse_wpa_ie(body);
        }
    }
    wpa.unwrap_or((1, 4))
}

pub fn scan_bss() -> Vec<BssEntry> {
    #[cfg(windows)]
    {
        ffi::scan_bss_ffi()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(windows)]
mod ffi {
    use super::*;
    use windows::core::GUID;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WiFi::{
        dot11_BSS_type_any, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
        WlanGetNetworkBssList, WlanOpenHandle, WLAN_BSS_LIST, WLAN_INTERFACE_INFO_LIST,
    };

    struct WlanSession {
        handle: HANDLE,
    }

    impl WlanSession {
        fn open() -> Result<Self, String> {
            let mut negotiated = 0u32;
            let mut handle = HANDLE::default();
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
                std::slice::from_raw_parts(
                    list.InterfaceInfo.as_ptr(),
                    list.dwNumberOfItems as usize,
                )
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

    fn ssid_of(entry: &windows::Win32::NetworkManagement::WiFi::WLAN_BSS_ENTRY) -> String {
        let len = entry.dot11Ssid.uSSIDLength as usize;
        String::from_utf8_lossy(&entry.dot11Ssid.ucSSID[..len.min(32)])
            .trim_end_matches('\0')
            .to_string()
    }

    pub fn scan_bss_ffi() -> Vec<BssEntry> {
        let Ok(session) = WlanSession::open() else {
            return Vec::new();
        };
        let mut out: Vec<BssEntry> = Vec::new();
        for guid in session.interface_guids() {
            let mut list_ptr: *mut WLAN_BSS_LIST = std::ptr::null_mut();
            let status = unsafe {
                WlanGetNetworkBssList(
                    session.handle,
                    &guid,
                    None,
                    dot11_BSS_type_any,
                    true,
                    None,
                    &mut list_ptr,
                )
            };
            if status != 0 || list_ptr.is_null() {
                continue;
            }
            unsafe {
                let list = &*list_ptr;
                let base = list_ptr as *const u8;
                let total = list.dwTotalSize as usize;
                let entries = std::slice::from_raw_parts(
                    list.wlanBssEntries.as_ptr(),
                    list.dwNumberOfItems as usize,
                );
                for entry in entries {
                    if entry.uLinkQuality == 0 {
                        continue;
                    }
                    let ssid = ssid_of(entry);
                    if ssid.is_empty() {
                        continue;
                    }
                    let ie_start = entry.ulIeOffset as usize;
                    let ie_end = ie_start.saturating_add(entry.ulIeSize as usize);
                    let (auth, cipher) = if ie_end <= total {
                        let blob =
                            std::slice::from_raw_parts(base.add(ie_start), ie_end - ie_start);
                        select_security(blob)
                    } else {
                        (1, 4)
                    };
                    let center_freq_mhz = entry.ulChCenterFrequency / 1000;
                    out.push(BssEntry {
                        ssid,
                        bssid: bssid_to_string(&entry.dot11Bssid),
                        channel: channel_from_freq_mhz(center_freq_mhz),
                        center_freq_mhz,
                        rssi_dbm: entry.lRssi,
                        signal_percent: rssi_to_percent(entry.lRssi),
                        auth,
                        cipher,
                        phy: entry.dot11BssPhyType.0 as u32,
                    });
                }
            }
            unsafe { WlanFreeMemory(list_ptr as *const _) };
        }
        out.sort_by_key(|entry| std::cmp::Reverse(entry.rssi_dbm));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_channel_from_freq_mhz() {
        assert_eq!(channel_from_freq_mhz(2412), 1);
        assert_eq!(channel_from_freq_mhz(2437), 6);
        assert_eq!(channel_from_freq_mhz(2484), 14);
        assert_eq!(channel_from_freq_mhz(5180), 36);
        assert_eq!(channel_from_freq_mhz(5955), 1);
        assert_eq!(channel_from_freq_mhz(6115), 33);
        assert_eq!(channel_from_freq_mhz(7115), 233);
        assert_eq!(channel_from_freq_mhz(7120), 0);
        assert_eq!(channel_from_freq_mhz(100), 0);
    }

    #[test]
    fn test_freq_khz_input_is_not_mhz() {
        assert_eq!(channel_from_freq_mhz(2_412_000), 0);
        assert_eq!(channel_from_freq_mhz(2_412_000 / 1000), 1);
    }

    #[test]
    fn test_rssi_to_percent_bounds() {
        assert_eq!(rssi_to_percent(-30), 100);
        assert_eq!(rssi_to_percent(-100), 0);
        assert_eq!(rssi_to_percent(-75), 50);
        assert_eq!(rssi_to_percent(-130), 0);
    }

    #[test]
    fn test_bssid_to_string() {
        assert_eq!(
            bssid_to_string(&[0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]),
            "AA:BB:CC:11:22:33"
        );
    }

    #[test]
    fn test_bssid_to_string_pads_single_digit() {
        assert_eq!(
            bssid_to_string(&[0x00, 0x01, 0x0A, 0x0F, 0x10, 0xFF]),
            "00:01:0A:0F:10:FF"
        );
    }

    fn rsn_ie(pw: &[u8], akm: &[u8]) -> Vec<u8> {
        let mut ie = vec![0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04];
        ie.extend_from_slice(&((pw.len() as u16 / 4).to_le_bytes()));
        ie.extend_from_slice(pw);
        ie.extend_from_slice(&((akm.len() as u16 / 4).to_le_bytes()));
        ie.extend_from_slice(akm);
        ie
    }

    #[test]
    fn test_parse_rsn_ie_wpa2_psk_ccmp() {
        let ie = rsn_ie(&[0x00, 0x0F, 0xAC, 0x04], &[0x00, 0x0F, 0xAC, 0x02]);
        assert_eq!(parse_rsn_ie(&ie), Some((7, 4)));
    }

    #[test]
    fn test_parse_rsn_ie_sae_ccmp() {
        let ie = rsn_ie(&[0x00, 0x0F, 0xAC, 0x04], &[0x00, 0x0F, 0xAC, 0x08]);
        assert_eq!(parse_rsn_ie(&ie), Some((9, 4)));
    }

    #[test]
    fn test_parse_rsn_ie_enterprise_is_not_psk() {
        let ie = rsn_ie(&[0x00, 0x0F, 0xAC, 0x04], &[0x00, 0x0F, 0xAC, 0x01]);
        assert_eq!(parse_rsn_ie(&ie), Some((6, 4)));
    }

    #[test]
    fn test_parse_rsn_ie_tkip_group_picks_strongest_pairwise() {
        let ie = rsn_ie(
            &[0x00, 0x0F, 0xAC, 0x02, 0x00, 0x0F, 0xAC, 0x04],
            &[0x00, 0x0F, 0xAC, 0x02],
        );
        assert_eq!(parse_rsn_ie(&ie), Some((7, 4)));
    }

    #[test]
    fn test_parse_rsn_ie_truncated_does_not_panic() {
        assert_eq!(parse_rsn_ie(&[]), None);
        assert_eq!(parse_rsn_ie(&[0x01, 0x00, 0x00, 0x0F]), None);
        let ie = rsn_ie(&[0x00, 0x0F, 0xAC, 0x04], &[0x00, 0x0F, 0xAC, 0x02]);
        for cut in 8..ie.len() {
            let _ = parse_rsn_ie(&ie[..cut]);
        }
    }

    #[test]
    fn test_parse_wpa_ie_requires_microsoft_oui() {
        let mut body = vec![0x01, 0x00];
        body.extend_from_slice(&[0x00, 0x50, 0xF2, 0x04]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&[0x00, 0x50, 0xF2, 0x04]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&[0x00, 0x50, 0xF2, 0x02]);
        let mut ie = vec![0x00, 0x50, 0xF2, 0x01];
        ie.extend_from_slice(&body);
        assert_eq!(parse_wpa_ie(&ie), Some((7, 4)));

        let mut wrong = ie.clone();
        wrong[1] = 0x0F;
        wrong[2] = 0xAC;
        assert_eq!(parse_wpa_ie(&wrong), None);
    }

    #[test]
    fn test_select_security_prefers_rsn_then_wpa_then_open() {
        let rsn = rsn_ie(&[0x00, 0x0F, 0xAC, 0x04], &[0x00, 0x0F, 0xAC, 0x08]);
        let mut blob = vec![0u8, 0x02, b'h', b'i', IE_RSN];
        blob.push(rsn.len() as u8);
        blob.extend_from_slice(&rsn);
        assert_eq!(select_security(&blob), (9, 4));

        let mut wpa_blob = vec![0u8, 0x02, b'h', b'i'];
        let mut wpa_body = vec![0x01, 0x00];
        wpa_body.extend_from_slice(&[0x00, 0x50, 0xF2, 0x04]);
        wpa_body.extend_from_slice(&[0x01, 0x00]);
        wpa_body.extend_from_slice(&[0x00, 0x50, 0xF2, 0x04]);
        wpa_body.extend_from_slice(&[0x01, 0x00]);
        wpa_body.extend_from_slice(&[0x00, 0x50, 0xF2, 0x02]);
        let mut wpa_ie = vec![0x00, 0x50, 0xF2, 0x01];
        wpa_ie.extend_from_slice(&wpa_body);
        wpa_blob.push(IE_VENDOR);
        wpa_blob.push(wpa_ie.len() as u8);
        wpa_blob.extend_from_slice(&wpa_ie);
        assert_eq!(select_security(&wpa_blob), (7, 4));

        assert_eq!(select_security(&[]), (1, 4));
    }

    #[test]
    fn test_ie_walk_stops_on_truncated_length() {
        let blob = [0u8, 0x02, b'h', b'i', IE_RSN, 0xFF];
        let seen: Vec<u8> = ie_walk(&blob).map(|(id, _)| id).collect();
        assert_eq!(seen, vec![0u8]);
    }
}
