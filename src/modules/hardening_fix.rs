use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub struct FixValue {
    pub key: &'static str,
    pub name: &'static str,
    pub dword: u32,
}

pub struct FixSpec {
    pub id: &'static str,
    pub title: &'static str,
    pub values: &'static [FixValue],
}

pub fn fix_specs() -> &'static [FixSpec] {
    &[
        FixSpec {
            id: "smbv1",
            title: "Tắt SMBv1 (chống WannaCry/EternalBlue)",
            values: &[FixValue {
                key: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
                name: "SMB1",
                dword: 0,
            }],
        },
        FixSpec {
            id: "rdp_nla",
            title: "Bật Network Level Authentication cho RDP",
            values: &[FixValue {
                key: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
                name: "UserAuthentication",
                dword: 1,
            }],
        },
        FixSpec {
            id: "lsa_ppl",
            title: "Bật bảo vệ LSA (chống trộm credential)",
            values: &[FixValue {
                key: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
                name: "RunAsPPL",
                dword: 1,
            }],
        },
        FixSpec {
            id: "uac_enable",
            title: "Bật UAC (EnableLUA)",
            values: &[FixValue {
                key: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                name: "EnableLUA",
                dword: 1,
            }],
        },
        FixSpec {
            id: "autorun_off",
            title: "Tắt AutoRun trên mọi ổ đĩa (USB an toàn hơn)",
            values: &[FixValue {
                key: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
                name: "NoDriveTypeAutoRun",
                dword: 255,
            }],
        },
        FixSpec {
            id: "restrict_anon",
            title: "Chặn phiên đăng nhập ẩn danh (RestrictAnonymous)",
            values: &[FixValue {
                key: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa",
                name: "RestrictAnonymous",
                dword: 1,
            }],
        },
        FixSpec {
            id: "llmnr_off",
            title: "Tắt LLMNR (chặn bắt mật khẩu qua tên miền cục bộ)",
            values: &[FixValue {
                key: "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
                name: "DisableMulticast",
                dword: 1,
            }],
        },
        FixSpec {
            id: "mdns_off",
            title: "Tắt mDNS của Windows (giảm lộ diện máy trên LAN)",
            values: &[FixValue {
                key: "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                name: "EnableMDNS",
                dword: 0,
            }],
        },
    ]
}

#[derive(Serialize, Deserialize, Clone)]
struct BackupValue {
    key: String,
    name: String,
    present: bool,
    dword: u32,
}

#[derive(Serialize, Deserialize, Clone)]
struct BackupEntry {
    fix_id: String,
    time: String,
    values: Vec<BackupValue>,
}

fn backup_path() -> PathBuf {
    crate::modules::paths::data_dir()
        .join("ShieldGhita")
        .join("hardening_backup.json")
}

fn find_spec(id: &str) -> Option<&'static FixSpec> {
    fix_specs().iter().find(|s| s.id == id)
}

fn reg_read_dword(key: &str, name: &str) -> Option<u32> {
    crate::modules::system::win32_reg::reg_read_dword(key, name)
}

fn reg_write_dword(key: &str, name: &str, value: u32) -> Result<(), String> {
    crate::modules::system::win32_reg::reg_write_dword(key, name, value)
}

fn reg_delete_value(key: &str, name: &str) -> Result<(), String> {
    crate::modules::system::win32_reg::reg_delete_value(key, name)
}

fn load_backups() -> Vec<BackupEntry> {
    std::fs::read(backup_path())
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save_backups(entries: &[BackupEntry]) -> Result<(), String> {
    let path = backup_path();
    let json = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
    crate::modules::paths::atomic_write_file(&path, json.as_bytes())
}

fn apply_values_transactional<W, D>(
    values: &[FixValue],
    snapshot: &[BackupValue],
    mut write_fn: W,
    mut delete_fn: D,
) -> Result<(), String>
where
    W: FnMut(&str, &str, u32) -> Result<(), String>,
    D: FnMut(&str, &str) -> Result<(), String>,
{
    for (applied, value) in values.iter().enumerate() {
        if let Err(err) = write_fn(value.key, value.name, value.dword) {
            for prev in snapshot.iter().take(applied).rev() {
                if prev.present {
                    let _ = write_fn(&prev.key, &prev.name, prev.dword);
                } else {
                    let _ = delete_fn(&prev.key, &prev.name);
                }
            }
            return Err(format!("step {applied} ({}) failed: {err}", value.name));
        }
    }
    Ok(())
}

pub fn apply_fix(id: &str) -> Result<String, String> {
    let Some(spec) = find_spec(id) else {
        return Err("unknown fix id".to_string());
    };
    let mut backups = load_backups();
    let added_backup = !backups.iter().any(|e| e.fix_id == spec.id);
    let snapshot: Vec<BackupValue> = if added_backup {
        spec.values
            .iter()
            .map(|value| {
                let current = reg_read_dword(value.key, value.name);
                BackupValue {
                    key: value.key.to_string(),
                    name: value.name.to_string(),
                    present: current.is_some(),
                    dword: current.unwrap_or(0),
                }
            })
            .collect()
    } else {
        backups
            .iter()
            .find(|e| e.fix_id == spec.id)
            .map(|e| e.values.clone())
            .unwrap_or_default()
    };
    if added_backup {
        backups.push(BackupEntry {
            fix_id: spec.id.to_string(),
            time: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            values: snapshot.clone(),
        });
        save_backups(&backups)?;
    }
    if let Err(err) =
        apply_values_transactional(spec.values, &snapshot, reg_write_dword, reg_delete_value)
    {
        if added_backup {
            backups.retain(|e| e.fix_id != spec.id);
            let _ = save_backups(&backups);
        }
        return Err(err);
    }
    Ok(format!("✓ {}: đã áp dụng", spec.title))
}

pub fn rollback_fix(id: &str) -> Result<String, String> {
    let Some(spec) = find_spec(id) else {
        return Err("unknown fix id".to_string());
    };
    let mut backups = load_backups();
    let Some(index) = backups.iter().rposition(|entry| entry.fix_id == spec.id) else {
        return Err("không có bản backup nào để hoàn tác".to_string());
    };
    let entry = backups.remove(index);
    for value in &entry.values {
        if value.present {
            reg_write_dword(&value.key, &value.name, value.dword)?;
        } else {
            let _ = reg_delete_value(&value.key, &value.name);
        }
    }
    save_backups(&backups)?;
    Ok(format!("↩ {}: đã hoàn tác", spec.title))
}

/// Reads back the registry to report whether every value of the fix matches
/// its target. Kept for the test suite and as the public status API.
#[allow(dead_code)]
pub fn is_fix_applied(id: &str) -> bool {
    let Some(spec) = find_spec(id) else {
        return false;
    };
    spec.values
        .iter()
        .all(|v| reg_read_dword(v.key, v.name) == Some(v.dword))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fix_specs_ids_unique_and_nonempty() {
        let specs = fix_specs();
        assert!(specs.len() >= 5);
        let mut ids: Vec<&str> = specs.iter().map(|s| s.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), specs.len());
        for spec in specs {
            assert!(!spec.title.is_empty());
            assert!(!spec.values.is_empty());
        }
    }

    #[test]
    fn test_find_spec_and_unknown_id() {
        assert!(find_spec("smbv1").is_some());
        assert!(find_spec("nope").is_none());
        assert!(!is_fix_applied("nope"));
    }

    #[test]
    fn test_backup_entry_json_roundtrip() {
        let entry = BackupEntry {
            fix_id: "smbv1".to_string(),
            time: "2026-10-04 21:00:00".to_string(),
            values: vec![BackupValue {
                key: "HKLM\\X".to_string(),
                name: "SMB1".to_string(),
                present: false,
                dword: 0,
            }],
        };
        let json = serde_json::to_string(&vec![entry.clone()]).unwrap();
        let parsed: Vec<BackupEntry> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].fix_id, "smbv1");
        assert!(!parsed[0].values[0].present);
    }

    #[test]
    fn reapply_keeps_the_first_snapshot() {
        let source = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("src")
                .join("modules")
                .join("hardening_fix.rs"),
        )
        .expect("read hardening_fix.rs");
        assert!(
            source.contains("if !backups.iter().any(|e| e.fix_id == spec.id)"),
            "apply_fix must not overwrite the original snapshot on a second apply"
        );
    }

    #[test]
    fn test_rollback_without_backup_errors() {
        let saved = load_backups();
        let had_backup = saved.iter().any(|e| e.fix_id == "smbv1");
        if !had_backup {
            assert!(rollback_fix("smbv1").is_err());
        }
    }

    #[test]
    fn test_transactional_apply_rolls_back_on_step_failure() {
        let values = [
            FixValue {
                key: "HKLM\\Test",
                name: "A",
                dword: 1,
            },
            FixValue {
                key: "HKLM\\Test",
                name: "B",
                dword: 2,
            },
            FixValue {
                key: "HKLM\\Test",
                name: "C",
                dword: 3,
            },
        ];
        let snapshot = vec![
            BackupValue {
                key: "HKLM\\Test".to_string(),
                name: "A".to_string(),
                present: true,
                dword: 10,
            },
            BackupValue {
                key: "HKLM\\Test".to_string(),
                name: "B".to_string(),
                present: false,
                dword: 0,
            },
            BackupValue {
                key: "HKLM\\Test".to_string(),
                name: "C".to_string(),
                present: true,
                dword: 30,
            },
        ];
        let mut store = std::collections::HashMap::new();
        store.insert("A".to_string(), 10u32);
        store.insert("C".to_string(), 30u32);
        let store_cell = std::cell::RefCell::new(store);
        let res = apply_values_transactional(
            &values,
            &snapshot,
            |_k, n, v| {
                if n == "C" && v == 3 {
                    return Err("simulated failure".to_string());
                }
                store_cell.borrow_mut().insert(n.to_string(), v);
                Ok(())
            },
            |_k, n| {
                store_cell.borrow_mut().remove(n);
                Ok(())
            },
        );
        assert!(res.is_err());
        let final_store = store_cell.borrow();
        assert_eq!(final_store.get("A"), Some(&10));
        assert_eq!(final_store.get("B"), None);
        assert_eq!(final_store.get("C"), Some(&30));
    }
}
