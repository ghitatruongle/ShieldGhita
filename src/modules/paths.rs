use std::path::{Path, PathBuf};

pub fn data_base() -> String {
    base_dir().to_string_lossy().to_string()
}

pub fn data_dir() -> PathBuf {
    base_dir().join("ShieldGhita")
}

fn base_dir() -> PathBuf {
    if let Ok(pd) = std::env::var("PROGRAMDATA") {
        let trimmed = pd.trim().to_string();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

const MIGRATION_MARKER: &str = ".migrated_programdata";
const STAY_IN_APPDATA: &[&str] = &["backups", "exports"];

pub fn migrate_legacy_appdata() {
    let new_dir = data_dir();
    let marker = new_dir.join(MIGRATION_MARKER);
    if marker.exists() {
        return;
    }
    let _ = std::fs::create_dir_all(&new_dir);
    let mut migrated = true;
    if let Ok(legacy) = std::env::var("APPDATA").map(PathBuf::from) {
        let legacy_dir = legacy.join("ShieldGhita");
        if legacy_dir != new_dir {
            migrated = migrate_children(&legacy_dir, &new_dir);
        }
    }
    if migrated {
        let stamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let _ = std::fs::write(&marker, stamp);
    }
}

fn migrate_children(legacy_dir: &Path, new_dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(legacy_dir) else {
        return true;
    };
    let mut ok = true;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if STAY_IN_APPDATA.iter().any(|skip| skip == &name) {
            continue;
        }
        let target = new_dir.join(&name);
        if target.exists() {
            continue;
        }
        if !copy_recursive(&entry.path(), &target) {
            ok = false;
        }
    }
    ok
}

fn copy_recursive(from: &Path, to: &Path) -> bool {
    // Never follow symlinks or junctions: legacy data is plain files, and a
    // cyclic reparse point would recurse without bound.
    if let Ok(meta) = std::fs::symlink_metadata(from) {
        if meta.file_type().is_symlink() {
            return true;
        }
    }
    if from.is_dir() {
        if std::fs::create_dir_all(to).is_err() {
            return false;
        }
        let mut ok = true;
        if let Ok(children) = std::fs::read_dir(from) {
            for child in children.flatten() {
                if !copy_recursive(&child.path(), &to.join(child.file_name())) {
                    ok = false;
                }
            }
        }
        return ok;
    }
    std::fs::copy(from, to).is_ok()
}

pub fn atomic_write_file(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
    }
    let mut rnd = [0u8; 4];
    let _ = getrandom::fill(&mut rnd);
    let suffix = u32::from_be_bytes(rnd);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "data".to_string());
    let tmp_path = path.with_file_name(format!(
        "{file_name}.{}.{suffix:08x}.tmp",
        std::process::id()
    ));
    let write_res = (|| -> Result<(), String> {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("open tmp: {e}"))?;
        f.write_all(data).map_err(|e| format!("write tmp: {e}"))?;
        f.sync_all().map_err(|e| format!("sync tmp: {e}"))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = replace_file_atomic(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn replace_file_atomic(tmp_path: &Path, target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src: Vec<u16> = tmp_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst: Vec<u16> = target
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            MoveFileExW(
                PCWSTR(src.as_ptr()),
                PCWSTR(dst.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
            .map_err(|e| format!("MoveFileExW: {e}"))
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(tmp_path, target).map_err(|e| format!("rename: {e}"))
    }
}

pub fn path_has_reparse_point(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let mut current = Some(path);
        while let Some(p) = current {
            if let Ok(meta) = std::fs::symlink_metadata(p) {
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return true;
                }
            }
            current = p.parent();
            if current.is_some_and(|c| c.as_os_str().is_empty()) {
                break;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_data_dir_contains_shieldghita() {
        let dir = data_dir();
        assert!(dir.ends_with("ShieldGhita"));
    }

    #[test]
    fn test_copy_recursive_files_and_dirs() {
        let root = std::env::temp_dir().join(format!("sg_paths_test_{}", std::process::id()));
        let from = root.join("from");
        let to = root.join("to");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(from.join("sub")).unwrap();
        std::fs::write(from.join("a.txt"), "A").unwrap();
        std::fs::write(from.join("sub").join("b.txt"), "B").unwrap();
        copy_recursive(&from, &to);
        assert_eq!(std::fs::read_to_string(to.join("a.txt")).unwrap(), "A");
        assert_eq!(
            std::fs::read_to_string(to.join("sub").join("b.txt")).unwrap(),
            "B"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
