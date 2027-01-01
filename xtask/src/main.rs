use std::fs;
use std::path::{Path, PathBuf};

fn find_bytes(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut pos = 0usize;
    while pos + needle.len() <= haystack.len() {
        if &haystack[pos..pos + needle.len()] == needle {
            count += 1;
            pos += needle.len();
        } else {
            pos += 1;
        }
    }
    count
}

fn marker_check(root: &Path) -> Result<(), String> {
    let public_bin = root
        .join("target")
        .join("release_std")
        .join("shield_ghita.exe");
    let admin_bin = root
        .join("target")
        .join("release_admin")
        .join("shield_ghita.exe");

    let forbidden: &[&[u8]] = &[
        b"Cross-Subnet Port Sweep",
        b"WS-Discovery UDP 3702",
        b"BehaviorProfile",
        b"sgpanel",
        b"SGPanelMemory",
    ];
    let required_public: &[&[u8]] = &[
        b"SGQ1",
        b"SGVLT1",
        b"PERSISTENCE_RUNONCE",
        b"SELF_HASH_CHANGED",
        b"canary.dat",
        b"TARGET_REJECTED",
        b"AP_TARGET_REJECTED",
        b"kill switch",
        b"WIFI_PSK_ATTEMPT",
        b"WIFI_PSK_SUCCESS",
    ];

    if !public_bin.exists() {
        return Err(format!("missing public binary: {}", public_bin.display()));
    }
    let pub_bytes = fs::read(&public_bin).map_err(|e| e.to_string())?;
    let mut ok = true;
    for marker in forbidden {
        let c = find_bytes(&pub_bytes, marker);
        if c != 0 {
            eprintln!("LEAK {} count={c}", String::from_utf8_lossy(marker));
            ok = false;
        }
    }
    for marker in required_public {
        let c = find_bytes(&pub_bytes, marker);
        if c == 0 {
            eprintln!("MISSING {} in public", String::from_utf8_lossy(marker));
            ok = false;
        }
    }
    if admin_bin.exists() {
        let adm_bytes = fs::read(&admin_bin).map_err(|e| e.to_string())?;
        for marker in forbidden {
            let c = find_bytes(&adm_bytes, marker);
            if c == 0 {
                eprintln!("MISSING {} in admin", String::from_utf8_lossy(marker));
                ok = false;
            }
        }
    }
    if ok {
        println!("marker-check OK");
        Ok(())
    } else {
        Err("marker-check failed".to_string())
    }
}

fn check_manifest(root: &Path) -> Result<(), String> {
    let cargo = fs::read_to_string(root.join("Cargo.toml")).map_err(|e| e.to_string())?;
    let iss = fs::read_to_string(root.join("installer.iss")).map_err(|e| e.to_string())?;
    let pkg_ver = cargo
        .lines()
        .find_map(|l| {
            let t = l.trim();
            if t.starts_with("version = \"") {
                t.strip_prefix("version = \"")
                    .and_then(|r| r.strip_suffix('"'))
            } else {
                None
            }
        })
        .ok_or_else(|| "missing package version in Cargo.toml".to_string())?;
    let iss_ver = iss
        .lines()
        .find_map(|l| {
            let t = l.trim();
            t.strip_prefix("#define MyAppVersion \"")
                .and_then(|r| r.strip_suffix('"'))
        })
        .ok_or_else(|| "missing MyAppVersion in installer.iss".to_string())?;
    if pkg_ver != iss_ver {
        return Err(format!(
            "version mismatch: Cargo.toml={pkg_ver} installer.iss={iss_ver}"
        ));
    }
    if let Ok(iss_admin) = fs::read_to_string(root.join("installer_admin.iss")) {
        if let Some(adm_ver) = iss_admin.lines().find_map(|l| {
            l.trim()
                .strip_prefix("#define MyAppVersion \"")
                .and_then(|r| r.strip_suffix('"'))
        }) {
            if adm_ver != pkg_ver {
                return Err(format!(
                    "version mismatch: Cargo.toml={pkg_ver} installer_admin.iss={adm_ver}"
                ));
            }
        }
    }
    let stub = root.join("ui").join("edition_stub.slint");
    if !stub.exists() {
        return Err("missing ui/edition_stub.slint".to_string());
    }
    println!("check-manifest OK ({pkg_ver})");
    Ok(())
}

fn collect_source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_source_files(&path, out);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if matches!(ext, "rs" | "slint") {
                out.push(path);
            }
        }
    }
}

fn count_comments_in_text(text: &str) -> (usize, usize, usize) {
    let mut doc = 0usize;
    let mut inline = 0usize;
    let mut block = 0usize;
    let mut in_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if in_block {
            block += 1;
            if trimmed.contains("*/") {
                in_block = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            block += 1;
            if !trimmed.contains("*/") {
                in_block = true;
            }
            continue;
        }
        if trimmed.starts_with("///") || trimmed.starts_with("//!") {
            doc += 1;
            continue;
        }
        if trimmed.starts_with("//") || trimmed.contains(" // ") || trimmed.contains("\t//") {
            inline += 1;
        }
    }
    (doc, inline, block)
}

fn check_comments(root: &Path, strict: bool) -> Result<(), String> {
    let mut files = Vec::new();
    collect_source_files(&root.join("src"), &mut files);
    collect_source_files(&root.join("ui"), &mut files);
    collect_source_files(&root.join("xtask").join("src"), &mut files);
    let mut doc = 0usize;
    let mut inline = 0usize;
    let mut block = 0usize;
    for f in files {
        if let Ok(text) = fs::read_to_string(&f) {
            let (d, i, b) = count_comments_in_text(&text);
            doc += d;
            inline += i;
            block += b;
        }
    }
    println!("comments: doc={doc} inline={inline} block={block}");
    if strict && (inline > 0 || block > 0) {
        return Err("strict comment check failed".to_string());
    }
    Ok(())
}

fn gen_logo(root: &Path) -> Result<(), String> {
    let ico = root.join("assets").join("app_icon.ico");
    let rgba = root.join("assets").join("logo_32.rgba");
    if !ico.exists() {
        return Err(format!("missing {}", ico.display()));
    }
    let meta = fs::metadata(&rgba).map_err(|e| format!("missing {}: {e}", rgba.display()))?;
    if meta.len() != 32 * 32 * 4 {
        return Err(format!("unexpected logo_32.rgba size: {}", meta.len()));
    }
    println!("gen-logo assets verified ({} bytes)", meta.len());
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    let res = match cmd {
        "marker-check" => marker_check(&root),
        "check-manifest" => check_manifest(&root),
        "check-comments" => check_comments(&root, args.iter().any(|a| a == "--strict")),
        "gen-logo" => gen_logo(&root),
        _ => Err(
            "usage: xtask <marker-check|check-manifest|check-comments [--strict]|gen-logo>"
                .to_string(),
        ),
    };
    if let Err(err) = res {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_find_bytes_counts_occurrences() {
        assert_eq!(find_bytes(b"ababa", b"ab"), 2);
        assert_eq!(find_bytes(b"hello", b"xyz"), 0);
        assert_eq!(find_bytes(b"", b"a"), 0);
    }

    #[test]
    fn test_count_comments_classifies_lines() {
        let sample = "fn a() {}\n// inline\n/// doc\n/* blk\nend */\n";
        assert_eq!(count_comments_in_text(sample), (1, 1, 2));
    }

    #[test]
    fn test_check_manifest_matches_current_repo() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .to_path_buf();
        check_manifest(&root).unwrap();
    }
}
