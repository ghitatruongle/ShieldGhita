#![allow(dead_code)]

use super::audit;

#[derive(Debug, Clone)]
pub struct StoredKey {
    pub ssid: String,
    pub key: Option<String>,
}

pub fn key_strength(key: &str) -> (i32, &'static str) {
    let len = key.chars().count();
    let classes = [
        key.chars().any(|c| c.is_ascii_lowercase()),
        key.chars().any(|c| c.is_ascii_uppercase()),
        key.chars().any(|c| c.is_ascii_digit()),
        key.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|present| **present)
    .count() as i32;
    let score = (len.min(20) as i32) * 3 + classes * 10;
    let label = if score < 45 {
        "yếu"
    } else if score < 70 {
        "trung bình"
    } else {
        "mạnh"
    };
    (score, label)
}

pub fn key_reuse(keys: &[StoredKey]) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for (index, left) in keys.iter().enumerate() {
        let Some(key) = left.key.as_deref() else {
            continue;
        };
        if key.chars().count() < 8 {
            continue;
        }
        let shared: Vec<String> = keys[index + 1..]
            .iter()
            .filter(|right| right.key.as_deref() == Some(key))
            .map(|right| right.ssid.clone())
            .collect();
        if !shared.is_empty() {
            out.push((left.ssid.clone(), shared));
        }
    }
    out
}

pub fn stored_keys() -> Vec<StoredKey> {
    audit::raw_profiles()
        .into_iter()
        .map(|profile| StoredKey {
            ssid: profile.ssid,
            key: profile.key,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_reuse_finds_shared_passphrase() {
        let keys = vec![
            StoredKey {
                ssid: "Nha".into(),
                key: Some("matkhauchung123".into()),
            },
            StoredKey {
                ssid: "Cafe".into(),
                key: Some("matkhauchung123".into()),
            },
            StoredKey {
                ssid: "Khac".into(),
                key: Some("khac12345".into()),
            },
        ];
        let reuse = key_reuse(&keys);
        assert_eq!(reuse.len(), 1);
        assert_eq!(reuse[0].0, "Nha");
        assert_eq!(reuse[0].1, vec!["Cafe".to_string()]);
    }

    #[test]
    fn test_key_strength_labels() {
        assert_eq!(key_strength("12345678").1, "yếu");
        assert_eq!(key_strength("MatKhauManh#2024").1, "mạnh");
    }

    #[test]
    fn test_key_strength_is_monotonic_in_length() {
        let short = key_strength("abc").0;
        let long = key_strength("abcdefghijklmnop").0;
        assert!(long > short);
    }

    #[test]
    fn test_key_reuse_ignores_short_keys() {
        let keys = vec![
            StoredKey {
                ssid: "A".into(),
                key: Some("1234".into()),
            },
            StoredKey {
                ssid: "B".into(),
                key: Some("1234".into()),
            },
        ];
        assert!(key_reuse(&keys).is_empty());
    }

    #[test]
    fn test_key_reuse_ignores_none_keys() {
        let keys = vec![
            StoredKey {
                ssid: "A".into(),
                key: None,
            },
            StoredKey {
                ssid: "B".into(),
                key: None,
            },
        ];
        assert!(key_reuse(&keys).is_empty());
    }
}
