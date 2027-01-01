use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum RiskLevel {
    #[default]
    Safe,
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    pub fn from_legacy_str(raw: &str) -> Self {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("critical") || lower.contains("nghiêm trọng") || lower.contains("严重")
        {
            Self::Critical
        } else if lower.contains("high") || lower.contains("cao") || lower.contains("高") {
            Self::High
        } else if lower.contains("medium") || lower.contains("trung bình") || lower.contains("中")
        {
            Self::Medium
        } else if lower.contains("low") || lower.contains("thấp") || lower.contains("低") {
            Self::Low
        } else {
            Self::Safe
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Safe => "SAFE",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    #[allow(dead_code)]
    pub fn localized(self) -> String {
        match self {
            Self::Safe => {
                crate::modules::i18n::tr4("🟢 An toàn", "🟢 Safe", "🟢 安全", "🟢 Безопасно")
            }
            Self::Low => crate::modules::i18n::tr4("🟡 Thấp", "🟡 Low", "🟡 低", "🟡 Низкий"),
            Self::Medium => {
                crate::modules::i18n::tr4("🟠 Trung bình", "🟠 Medium", "🟠 中", "🟠 Средний")
            }
            Self::High => crate::modules::i18n::tr4("🔴 Cao", "🔴 High", "🔴 高", "🔴 Высокий"),
            Self::Critical => crate::modules::i18n::tr4(
                "🚨 Nghiêm trọng",
                "🚨 Critical",
                "🚨 严重",
                "🚨 Критический",
            ),
        }
        .to_string()
    }
}

impl Serialize for RiskLevel {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.code())
    }
}

impl<'de> Deserialize<'de> for RiskLevel {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(Self::from_legacy_str(&s))
    }
}

#[derive(Debug, Clone, Default)]
pub struct DeviceEvidence {
    pub has_l2_neighbor: bool,
    pub vendor_known: bool,
    pub vendor_is_virtual: bool,
    pub vendor_is_private_mac: bool,
    pub has_hostname: bool,
    pub has_mdns: bool,
    pub has_ssdp: bool,
    pub has_wsd: bool,
    pub has_llmnr: bool,
    pub has_tcp_banner: bool,
    pub oui_conflicts_with_l7: bool,
}

pub struct EvidenceFusionEngine;

impl EvidenceFusionEngine {
    pub fn score(ev: &DeviceEvidence) -> i32 {
        let mut score = 0i32;
        if ev.has_l2_neighbor {
            score += 15;
        }
        if ev.vendor_known || ev.vendor_is_virtual {
            score += 20;
        } else if ev.vendor_is_private_mac && (ev.has_mdns || ev.has_ssdp || ev.has_tcp_banner) {
            score += 10;
        }
        if ev.has_hostname {
            score += 15;
        }
        if ev.has_tcp_banner {
            score += 30;
        }
        if ev.has_mdns {
            score += 15;
        }
        if ev.has_ssdp {
            score += 15;
        }
        if ev.has_wsd || ev.has_llmnr {
            score += 10;
        }
        if ev.oui_conflicts_with_l7 {
            score -= 15;
        }
        score.clamp(0, 100)
    }

    pub fn detect_oui_l7_conflict(vendor_raw: &str, l7_hint: Option<&str>) -> bool {
        let Some(hint) = l7_hint else {
            return false;
        };
        let v = vendor_raw.to_ascii_lowercase();
        let h = hint.to_ascii_lowercase();
        (v.contains("apple") && (h.contains("android") || h.contains("hikvision")))
            || (v.contains("hikvision") && h.contains("iphone"))
            || (v.contains("cisco") && h.contains("chromecast"))
    }
}

pub fn expand_subnet_targets(
    local: Ipv4Addr,
    prefix: u8,
    max_active_probes: usize,
) -> Vec<Ipv4Addr> {
    if prefix > 32 || local.is_loopback() || local.is_link_local() || local.is_unspecified() {
        return Vec::new();
    }
    let value = u32::from(local);
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    let network = value & mask;
    let broadcast = network | !mask;
    let (first, last) = if prefix >= 31 {
        (network, broadcast)
    } else {
        (network + 1, broadcast - 1)
    };
    let count = u64::from(last) - u64::from(first) + 1;
    let cap = if prefix >= 24 {
        count.min(254) as usize
    } else {
        max_active_probes.min(1024)
    };
    if count <= cap as u64 {
        return (u64::from(first)..=u64::from(last))
            .map(|n| Ipv4Addr::from(n as u32))
            .filter(|ip| *ip != local)
            .collect();
    }
    let mut set = std::collections::BTreeSet::new();
    let half = (cap / 2) as u32;
    let center_start = value.saturating_sub(half).max(first);
    let center_end = value.saturating_add(half).min(last);
    for n in center_start..=center_end {
        if set.len() >= cap {
            break;
        }
        set.insert(n);
    }
    for n in first..=last.min(first.saturating_add(64)) {
        if set.len() >= cap {
            break;
        }
        set.insert(n);
    }
    for n in last.saturating_sub(32).max(first)..=last {
        if set.len() >= cap {
            break;
        }
        set.insert(n);
    }
    set.into_iter()
        .map(Ipv4Addr::from)
        .filter(|ip| *ip != local)
        .collect()
}

#[allow(dead_code)]
pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_link_local()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            (s0 & 0xFE00) == 0xFC00 || (s0 & 0xFFC0) == 0xFE80
        }
    }
}

#[allow(dead_code)]
pub async fn fetch_ssdp_device_xml(location_url: &str, responder_ip: IpAddr) -> Option<String> {
    let parsed = reqwest::Url::parse(location_url).ok()?;
    let host_str = parsed.host_str()?;
    let loc_ip: IpAddr = host_str.trim_matches(['[', ']']).parse().ok()?;
    if loc_ip != responder_ip || !is_lan_ip(loc_ip) {
        return None;
    }
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let client = crate::app::shared_audit_http_client();
    let resp = client
        .get(parsed)
        .timeout(Duration::from_millis(400))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    let capped = &bytes[..bytes.len().min(32 * 1024)];
    let text = String::from_utf8_lossy(capped);
    extract_xml_tag(&text, "friendlyName").or_else(|| extract_xml_tag(&text, "modelName"))
}

#[allow(dead_code)]
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fusion_randomized_mac_with_mdns_scores_well() {
        let score = EvidenceFusionEngine::score(&DeviceEvidence {
            has_l2_neighbor: true,
            vendor_known: false,
            vendor_is_virtual: false,
            vendor_is_private_mac: true,
            has_hostname: true,
            has_mdns: true,
            has_ssdp: false,
            has_wsd: false,
            has_llmnr: false,
            has_tcp_banner: true,
            oui_conflicts_with_l7: false,
        });
        assert!(score >= 80);
    }

    #[test]
    fn test_fusion_conflict_penalty_applies() {
        let base = EvidenceFusionEngine::score(&DeviceEvidence {
            has_l2_neighbor: true,
            vendor_known: true,
            has_tcp_banner: true,
            ..Default::default()
        });
        let conflicted = EvidenceFusionEngine::score(&DeviceEvidence {
            has_l2_neighbor: true,
            vendor_known: true,
            has_tcp_banner: true,
            oui_conflicts_with_l7: true,
            ..Default::default()
        });
        assert_eq!(base - conflicted, 15);
        assert!(EvidenceFusionEngine::detect_oui_l7_conflict(
            "Apple Inc.",
            Some("Hikvision Camera")
        ));
    }

    #[test]
    fn test_expand_subnet_exceeds_254_on_slash_22() {
        let targets = expand_subnet_targets(Ipv4Addr::new(10, 0, 2, 10), 22, 1024);
        assert!(targets.len() > 254);
        assert!(targets.len() <= 1024);
    }

    #[test]
    fn test_risk_level_serde_legacy_compat() {
        let parsed: RiskLevel = serde_json::from_str("\"🔴 Cao\"").unwrap();
        assert_eq!(parsed, RiskLevel::High);
        assert_eq!(
            serde_json::to_string(&RiskLevel::Critical).unwrap(),
            "\"CRITICAL\""
        );
    }

    #[tokio::test]
    async fn test_ssdp_ssrf_guard_rejects_mismatched_host() {
        let res = fetch_ssdp_device_xml(
            "http://169.254.169.254/latest/meta-data/",
            "192.168.1.20".parse().unwrap(),
        )
        .await;
        assert!(res.is_none());
    }
}
