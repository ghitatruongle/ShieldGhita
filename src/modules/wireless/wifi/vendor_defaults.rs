#![allow(dead_code)]

pub const COMMON_WEAK: &[&str] = &[
    "12345678",
    "123456789",
    "11111111",
    "88888888",
    "password",
    "1234567890",
    "qwerty123",
    "abcd1234",
    "00000000",
    "66666666",
    "1q2w3e4r",
    "iloveyou",
    "admin123",
    "welcome1",
    "P@ssw0rd",
    "8888888888",
];

pub fn defaults_for(vendor: &str) -> &'static [&'static str] {
    let lower = vendor.to_lowercase();
    if lower.contains("tp-link") || lower.contains("tplink") {
        &["admin", "12345678", "88888888"]
    } else if lower.contains("tenda") {
        &["12345678", "88888888", "00000000"]
    } else if lower.contains("totolink") {
        &["admin", "12345678", "password"]
    } else if lower.contains("viettel") {
        &["viettel", "12345678", "88888888"]
    } else if lower.contains("vnpt") {
        &["vnpt", "12345678", "88888888"]
    } else if lower.contains("fpt") {
        &["fpt", "12345678", "88888888"]
    } else if lower.contains("d-link") || lower.contains("dlink") {
        &["admin", "password", "1234"]
    } else if lower.contains("asus") {
        &["admin", "admin123", "12345678"]
    } else {
        &[]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vendor_defaults_unknown_is_empty() {
        assert!(defaults_for("khong-ro-hang").is_empty());
        assert!(defaults_for("").is_empty());
    }

    #[test]
    fn test_vendor_defaults_known_vendors_are_non_empty() {
        assert!(!defaults_for("TP-Link Archer").is_empty());
        assert!(!defaults_for("Tenda").is_empty());
        assert!(!defaults_for("Viettel").is_empty());
    }

    #[test]
    fn test_common_weak_list_is_frozen_at_sixteen() {
        assert_eq!(COMMON_WEAK.len(), 16);
        assert_eq!(COMMON_WEAK[0], "12345678");
        assert_eq!(COMMON_WEAK[15], "8888888888");
    }

    #[test]
    fn test_vendor_match_is_case_insensitive() {
        assert_eq!(defaults_for("tenda"), defaults_for("TENDA"));
        assert_eq!(defaults_for("TP-LINK"), defaults_for("tp-link"));
    }
}
