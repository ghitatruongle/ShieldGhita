use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::Algorithm;
use argon2::Argon2;
use argon2::Params;
use argon2::Version;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const MAGIC: &[u8; 6] = b"SGVLT1";
const MAGIC_V2: &[u8; 6] = b"SGVLT2";
const CHUNK_SIZE_V2: usize = 64 * 1024;
const BASE_NONCE_LEN: usize = 8;
const TAG_LEN: usize = 16;
const FORMAT_WITH_NAME: u8 = 2;
const FORMAT_LEGACY: u8 = 1;
const NAME_LEN_BYTES: usize = 2;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const MAX_VAULT_BYTES: u64 = 512 * 1024 * 1024;
const ARGON_M_KIB: u32 = 64 * 1024;
const ARGON_T: u32 = 3;
const ARGON_P: u32 = 1;
const VAULT_EXTENSION: &str = "sgvault";

pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN], String> {
    let params = Params::new(ARGON_M_KIB, ARGON_T, ARGON_P, Some(KEY_LEN))
        .map_err(|e| format!("argon2 params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| format!("argon2: {e}"))?;
    Ok(key)
}

pub struct VaultOutcome {
    pub input: PathBuf,
    pub output: PathBuf,
    pub bytes: u64,
}

fn vault_chunk_nonce(base: &[u8; BASE_NONCE_LEN], idx: u32) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[..BASE_NONCE_LEN].copy_from_slice(base);
    n[BASE_NONCE_LEN..].copy_from_slice(&idx.to_le_bytes());
    n
}

fn vault_chunk_aad(name: &str, idx: u32, is_last: bool) -> Vec<u8> {
    let nb = name.as_bytes();
    let mut out = Vec::with_capacity(nb.len() + 5);
    out.extend_from_slice(nb);
    out.extend_from_slice(&idx.to_le_bytes());
    out.push(u8::from(is_last));
    out
}

pub fn encrypt_file(src: &Path, password: &str) -> Result<VaultOutcome, String> {
    if password.is_empty() {
        return Err(crate::modules::i18n::tr4(
            "Mật khẩu trống",
            "Password is empty",
            "密码为空",
            "Пароль пуст",
        )
        .to_string());
    }
    let meta = fs::metadata(src).map_err(|e| format!("metadata: {e}"))?;
    if !meta.is_file() {
        return Err(crate::modules::i18n::tr4(
            "Đường dẫn không phải tệp",
            "Path is not a file",
            "路径不是文件",
            "Путь не является файлом",
        )
        .to_string());
    }
    if meta.len() > MAX_VAULT_BYTES {
        return Err(crate::modules::i18n::tr4(
            "Tệp vượt 512 MB — vượt giới hạn Vault",
            "File exceeds 512 MB — above Vault limit",
            "文件超过 512 MB — 超出 Vault 限制",
            "Файл больше 512 МБ — превышен лимит",
        )
        .to_string());
    }
    let file_name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let name_bytes = file_name.as_bytes();
    let name_len = u16::try_from(name_bytes.len()).map_err(|_| "file name too long".to_string())?;
    let mut salt = [0u8; SALT_LEN];
    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|e| format!("salt: {e}"))?;
    getrandom::fill(&mut base_nonce).map_err(|e| format!("nonce: {e}"))?;
    let mut key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher: {e}"))?;
    key.zeroize();

    let mut dest = src.to_path_buf();
    let mut new_name = file_name.clone();
    new_name.push('.');
    new_name.push_str(VAULT_EXTENSION);
    dest.set_file_name(new_name);
    let tmp_dest = dest.with_extension("sgvault.tmp");

    let write_res = (|| -> Result<(), String> {
        let mut input = fs::File::open(src).map_err(|e| format!("read: {e}"))?;
        let mut out = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_dest)
            .map_err(|e| format!("write: {e}"))?;
        out.write_all(MAGIC_V2).map_err(|e| e.to_string())?;
        out.write_all(&name_len.to_le_bytes())
            .map_err(|e| e.to_string())?;
        out.write_all(name_bytes).map_err(|e| e.to_string())?;
        out.write_all(&salt).map_err(|e| e.to_string())?;
        out.write_all(&base_nonce).map_err(|e| e.to_string())?;
        out.write_all(&(CHUNK_SIZE_V2 as u32).to_le_bytes())
            .map_err(|e| e.to_string())?;

        let mut remaining = meta.len();
        let mut buf = vec![0u8; CHUNK_SIZE_V2];
        let mut idx = 0u32;
        if remaining == 0 {
            let n = vault_chunk_nonce(&base_nonce, 0);
            let aad = vault_chunk_aad(&file_name, 0, true);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&n),
                    Payload {
                        msg: &[],
                        aad: &aad,
                    },
                )
                .map_err(|_| "encrypt failed".to_string())?;
            out.write_all(&(ct.len() as u32).to_le_bytes())
                .map_err(|e| e.to_string())?;
            out.write_all(&[1u8]).map_err(|e| e.to_string())?;
            out.write_all(&ct).map_err(|e| e.to_string())?;
        } else {
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                input
                    .read_exact(&mut buf[..want])
                    .map_err(|e| format!("read: {e}"))?;
                remaining -= want as u64;
                let is_last = remaining == 0;
                let n = vault_chunk_nonce(&base_nonce, idx);
                let aad = vault_chunk_aad(&file_name, idx, is_last);
                let ct = cipher
                    .encrypt(
                        Nonce::from_slice(&n),
                        Payload {
                            msg: &buf[..want],
                            aad: &aad,
                        },
                    )
                    .map_err(|_| "encrypt failed".to_string())?;
                out.write_all(&(ct.len() as u32).to_le_bytes())
                    .map_err(|e| e.to_string())?;
                out.write_all(&[u8::from(is_last)])
                    .map_err(|e| e.to_string())?;
                out.write_all(&ct).map_err(|e| e.to_string())?;
                idx = idx.checked_add(1).ok_or("too many chunks")?;
            }
        }
        buf.zeroize();
        out.sync_all().map_err(|e| e.to_string())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e);
    }
    if let Err(e) = crate::modules::paths::replace_file_atomic(&tmp_dest, &dest) {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e);
    }
    crate::modules::security::file_quarantine::secure_delete(src)?;
    Ok(VaultOutcome {
        input: src.to_path_buf(),
        output: dest,
        bytes: meta.len(),
    })
}

fn decrypt_sgvlt2(src: &Path, password: &str) -> Result<VaultOutcome, String> {
    let mut input = fs::File::open(src).map_err(|e| format!("read: {e}"))?;
    let mut magic = [0u8; 6];
    input
        .read_exact(&mut magic)
        .map_err(|_| "corrupt vault header".to_string())?;
    if &magic != MAGIC_V2 {
        return Err("invalid vault v2 magic".to_string());
    }
    let mut u16_buf = [0u8; 2];
    input
        .read_exact(&mut u16_buf)
        .map_err(|_| "corrupt vault header (name len)".to_string())?;
    let name_len = u16::from_le_bytes(u16_buf) as usize;
    if name_len == 0 || name_len > 1024 {
        return Err("corrupt vault header (name len)".to_string());
    }
    let mut name_buf = vec![0u8; name_len];
    input
        .read_exact(&mut name_buf)
        .map_err(|_| "corrupt vault header (name)".to_string())?;
    let stored_name = String::from_utf8(name_buf).map_err(|_| "invalid vault name".to_string())?;
    let mut salt = [0u8; SALT_LEN];
    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    input
        .read_exact(&mut salt)
        .map_err(|_| "corrupt salt".to_string())?;
    input
        .read_exact(&mut base_nonce)
        .map_err(|_| "corrupt nonce".to_string())?;
    let mut u32_buf = [0u8; 4];
    input
        .read_exact(&mut u32_buf)
        .map_err(|_| "corrupt chunk size".to_string())?;
    let chunk_size = u32::from_le_bytes(u32_buf) as usize;
    if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
        return Err("invalid chunk size".to_string());
    }
    let mut key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher: {e}"))?;
    key.zeroize();

    let safe = safe_file_name(&stored_name);
    let original_name = if safe.is_empty() {
        "unlocked_file".to_string()
    } else {
        safe
    };
    let parent = src.parent().unwrap_or(Path::new("."));
    let mut dest = parent.join(&original_name);
    if dest.exists() {
        dest = parent.join(format!(
            "unlocked_{}_{}",
            chrono::Local::now().format("%Y%m%d_%H%M%S"),
            original_name
        ));
    }
    let tmp_dest = dest.with_extension("sgvlt.tmp");
    let mut total_written = 0u64;
    let dec_res = (|| -> Result<(), String> {
        let mut out = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_dest)
            .map_err(|e| format!("write: {e}"))?;
        let mut idx = 0u32;
        let mut saw_last = false;
        let max_ct = chunk_size + TAG_LEN;
        loop {
            match input.read_exact(&mut u32_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(format!("read chunk len: {e}")),
            }
            if saw_last {
                return Err("trailing bytes after final chunk".to_string());
            }
            let ct_len = u32::from_le_bytes(u32_buf) as usize;
            if ct_len < TAG_LEN || ct_len > max_ct {
                return Err("invalid chunk length".to_string());
            }
            let mut flag = [0u8; 1];
            input
                .read_exact(&mut flag)
                .map_err(|_| "truncated chunk flag".to_string())?;
            let is_last = match flag[0] {
                0 => false,
                1 => true,
                _ => return Err("invalid chunk flag".to_string()),
            };
            let mut ct = vec![0u8; ct_len];
            input
                .read_exact(&mut ct)
                .map_err(|_| "truncated ciphertext".to_string())?;
            let n = vault_chunk_nonce(&base_nonce, idx);
            let aad = vault_chunk_aad(&stored_name, idx, is_last);
            let mut pt = cipher
                .decrypt(
                    Nonce::from_slice(&n),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| "Wrong password or file corrupted".to_string())?;
            out.write_all(&pt).map_err(|e| e.to_string())?;
            total_written += pt.len() as u64;
            pt.zeroize();
            if is_last {
                saw_last = true;
            }
            idx = idx.checked_add(1).ok_or("too many chunks")?;
        }
        if !saw_last {
            return Err("truncated vault blob".to_string());
        }
        out.sync_all().map_err(|e| e.to_string())
    })();
    if let Err(e) = dec_res {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e);
    }
    if let Err(e) = crate::modules::paths::replace_file_atomic(&tmp_dest, &dest) {
        let _ = fs::remove_file(&tmp_dest);
        return Err(e);
    }
    Ok(VaultOutcome {
        input: src.to_path_buf(),
        output: dest,
        bytes: total_written,
    })
}

pub fn decrypt_file(src: &Path, password: &str) -> Result<VaultOutcome, String> {
    if let Ok(mut f) = fs::File::open(src) {
        let mut head = [0u8; 6];
        if f.read_exact(&mut head).is_ok() && &head == MAGIC_V2 {
            return decrypt_sgvlt2(src, password);
        }
    }
    if let Ok(meta) = fs::metadata(src) {
        if meta.len() > MAX_VAULT_BYTES + 4096 {
            return Err("vault blob exceeds the size limit".to_string());
        }
    }
    let blob = fs::read(src).map_err(|e| format!("read: {e}"))?;
    if blob.len() < MAGIC.len() + 1 + SALT_LEN + NONCE_LEN || &blob[..MAGIC.len()] != MAGIC {
        return Err(crate::modules::i18n::tr4(
            "Không phải tệp .sgvault của ShieldGhita",
            "Not a ShieldGhita .sgvault file",
            "不是 ShieldGhita 的 .sgvault 文件",
            "Это не файл .sgvault от ShieldGhita",
        )
        .to_string());
    }
    let format = blob[MAGIC.len()];
    let mut cursor = &blob[MAGIC.len() + 1..];
    let stored_name = match format {
        FORMAT_WITH_NAME => {
            if cursor.len() < NAME_LEN_BYTES {
                return Err("corrupt vault header (name length)".to_string());
            }
            let name_len = u16::from_le_bytes([cursor[0], cursor[1]]) as usize;
            cursor = &cursor[NAME_LEN_BYTES..];
            if name_len == 0 || cursor.len() < name_len {
                return Err("corrupt vault header (name)".to_string());
            }
            let name = std::str::from_utf8(&cursor[..name_len])
                .map_err(|_| "corrupt vault header (name encoding)".to_string())?
                .to_string();
            cursor = &cursor[name_len..];
            Some(name)
        }
        FORMAT_LEGACY => None,
        _ => {
            return Err(crate::modules::i18n::tr4(
                "Phiên bản .sgvault không được hỗ trợ",
                "Unsupported .sgvault format version",
                "不支持该 .sgvault 版本",
                "Неподдерживаемая версия .sgvault",
            )
            .to_string())
        }
    };
    if cursor.len() < SALT_LEN + NONCE_LEN {
        return Err("corrupt vault header (truncated)".to_string());
    }
    let salt: [u8; SALT_LEN] = cursor[..SALT_LEN]
        .try_into()
        .map_err(|_| "corrupt salt".to_string())?;
    cursor = &cursor[SALT_LEN..];
    let nonce: [u8; NONCE_LEN] = cursor[..NONCE_LEN]
        .try_into()
        .map_err(|_| "corrupt nonce".to_string())?;
    let ciphertext = &cursor[NONCE_LEN..];

    let raw_name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let file_derived_name = raw_name
        .strip_suffix(VAULT_EXTENSION)
        .and_then(|s| s.strip_suffix('.'))
        .unwrap_or(&raw_name)
        .to_string();
    let (aad_name, original_name) = match stored_name {
        Some(stored) => {
            let safe = safe_file_name(&stored);
            let output = if safe.is_empty() {
                file_derived_name.clone()
            } else {
                safe
            };
            (stored, output)
        }
        None => (file_derived_name.clone(), file_derived_name),
    };
    let key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher: {e}"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: aad_name.as_bytes(),
            },
        )
        .map_err(|_| {
            crate::modules::i18n::tr4(
                "Sai mật khẩu hoặc tệp đã hỏng",
                "Wrong password or file corrupted",
                "密码错误或文件损坏",
                "Неверный пароль или файл повреждён",
            )
            .to_string()
        })?;

    let parent = src.parent().unwrap_or(Path::new("."));
    let mut dest = parent.join(&original_name);
    if dest.exists() {
        dest = parent.join(format!(
            "unlocked_{}_{}",
            chrono::Local::now().format("%Y%m%d_%H%M%S"),
            original_name
        ));
    }
    fs::write(&dest, &plaintext).map_err(|e| format!("write: {e}"))?;
    Ok(VaultOutcome {
        input: src.to_path_buf(),
        output: dest,
        bytes: plaintext.len() as u64,
    })
}

fn safe_file_name(raw: &str) -> String {
    let name = Path::new(raw)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    if name.is_empty() || name == "." || name == ".." {
        String::new()
    } else {
        name
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize, skipped: &mut usize) {
    if depth > 6 {
        *skipped = skipped.saturating_add(1);
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out, depth + 1, skipped);
        } else {
            out.push(path);
        }
    }
}

pub struct FolderOutcome {
    pub processed: usize,
    pub failed: usize,
    #[allow(dead_code)]
    pub skipped_depth_limit: usize,
}

pub fn encrypt_folder(dir: &Path, password: &str) -> Result<FolderOutcome, String> {
    if !dir.is_dir() {
        return Err(crate::modules::i18n::tr4(
            "Đường dẫn không phải thư mục",
            "Path is not a folder",
            "路径不是文件夹",
            "Путь не является папкой",
        )
        .to_string());
    }
    let mut files = Vec::new();
    let mut skipped_depth_limit = 0usize;
    collect_files(dir, &mut files, 0, &mut skipped_depth_limit);
    let files: Vec<PathBuf> = files
        .into_iter()
        .filter(|p| p.extension().map(|e| e != VAULT_EXTENSION).unwrap_or(true))
        .collect();
    let mut processed = 0usize;
    let mut failed = 0usize;
    for file in files {
        match encrypt_file(&file, password) {
            Ok(_) => processed += 1,
            Err(_) => failed += 1,
        }
    }
    Ok(FolderOutcome {
        processed,
        failed,
        skipped_depth_limit,
    })
}

pub fn decrypt_folder(dir: &Path, password: &str) -> Result<FolderOutcome, String> {
    if !dir.is_dir() {
        return Err(crate::modules::i18n::tr4(
            "Đường dẫn không phải thư mục",
            "Path is not a folder",
            "路径不是文件夹",
            "Путь не является папкой",
        )
        .to_string());
    }
    let mut files = Vec::new();
    let mut skipped_depth_limit = 0usize;
    collect_files(dir, &mut files, 0, &mut skipped_depth_limit);
    let files: Vec<PathBuf> = files
        .into_iter()
        .filter(|p| p.extension().map(|e| e == VAULT_EXTENSION).unwrap_or(false))
        .collect();
    let mut processed = 0usize;
    let mut failed = 0usize;
    for file in files {
        match decrypt_file(&file, password) {
            Ok(_) => processed += 1,
            Err(_) => failed += 1,
        }
    }
    Ok(FolderOutcome {
        processed,
        failed,
        skipped_depth_limit,
    })
}

pub fn generate_password(length: usize, include_symbols: bool) -> Result<String, String> {
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const DIGITS: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";

    let mut charset = Vec::new();
    charset.extend_from_slice(LOWER);
    charset.extend_from_slice(UPPER);
    charset.extend_from_slice(DIGITS);
    if include_symbols {
        charset.extend_from_slice(SYMBOLS);
    }
    let len = length.clamp(8, 128).max(8);
    let set_len = charset.len() as u32;
    let limit = 256 - (256 % set_len);
    let mut out = String::with_capacity(len);
    let mut rng_byte = [0u8; 1];
    while out.len() < len {
        // Track 2: a CSPRNG failure here previously panicked the whole UI
        // (called straight from a Slint callback) — propagate instead.
        getrandom::fill(&mut rng_byte).map_err(|e| format!("CSPRNG unavailable: {e}"))?;
        let value = rng_byte[0] as u32;
        if value >= limit {
            continue;
        }
        out.push(charset[(value % set_len) as usize] as char);
    }
    Ok(out)
}

pub fn password_strength(password: &str) -> (i32, &'static str) {
    let mut score: i32 = 0;
    let len = password.chars().count();
    score += (len as i32 * 4).min(40);
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_ascii_alphanumeric());
    for present in [has_lower, has_upper, has_digit, has_symbol] {
        if present {
            score += 12;
        }
    }
    if len >= 16 {
        score += 10;
    }
    if len > 0 && len < 8 {
        score -= 15;
    }
    if has_digit && !has_lower && !has_upper {
        score -= 10;
    }
    let weak_samples = [
        "123456", "password", "admin", "qwerty", "matkhau", "11022010", "888888", "iloveyou",
    ];
    let lowered = password.to_lowercase();
    if weak_samples.iter().any(|w| lowered.contains(w)) {
        score -= 25;
    }
    let score = score.clamp(0, 100);
    let label = if score >= 80 {
        "RẤT MẠNH"
    } else if score >= 55 {
        "MẠNH"
    } else if score >= 30 {
        "TRUNG BÌNH"
    } else {
        "YẾU"
    };
    (score, label)
}

/// SHA-256 hex of arbitrary bytes — used by tests; kept as public vault API.
#[allow(dead_code)]
pub fn content_digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

#[cfg(windows)]
mod clipboard {
    use windows::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    const CF_UNICODETEXT: u32 = 13u32;

    fn read_clipboard_text() -> Option<String> {
        unsafe {
            let handle: HANDLE = GetClipboardData(CF_UNICODETEXT).ok()?;
            if handle.is_invalid() {
                return None;
            }
            let hglobal = HGLOBAL(handle.0);
            let ptr = GlobalLock(hglobal) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
                if len > 1 << 20 {
                    break;
                }
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            let _ = GlobalUnlock(hglobal);
            Some(text)
        }
    }

    pub fn copy_with_autoclear(text: &str, clear_after_secs: u64) -> Result<(), String> {
        unsafe {
            OpenClipboard(None).map_err(|e| format!("open clipboard: {e}"))?;
            let inner = (|| -> Result<(), String> {
                EmptyClipboard().map_err(|e| format!("empty clipboard: {e}"))?;
                let mut units: Vec<u16> = text.encode_utf16().collect();
                units.push(0);
                let byte_len = units.len() * 2;
                let hglobal: HGLOBAL =
                    GlobalAlloc(GMEM_MOVEABLE, byte_len).map_err(|e| format!("alloc: {e}"))?;
                let dst = GlobalLock(hglobal) as *mut u16;
                if dst.is_null() {
                    return Err("lock failed".to_string());
                }
                std::ptr::copy_nonoverlapping(units.as_ptr(), dst, units.len());
                let _ = GlobalUnlock(hglobal);
                SetClipboardData(CF_UNICODETEXT, HANDLE(hglobal.0))
                    .map_err(|e| format!("set: {e}"))?;
                Ok(())
            })();
            let _ = CloseClipboard();
            inner?;
        }
        let owned = text.to_string();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(clear_after_secs));
            unsafe {
                if OpenClipboard(None).is_ok() {
                    if read_clipboard_text().as_deref() == Some(owned.as_str()) {
                        let _ = EmptyClipboard();
                    }
                    let _ = CloseClipboard();
                }
            }
        });
        Ok(())
    }
}

#[cfg(not(windows))]
mod clipboard {
    pub fn copy_with_autoclear(_text: &str, _clear_after_secs: u64) -> Result<(), String> {
        Err("clipboard is only supported on Windows".to_string())
    }
}

pub fn copy_password_to_clipboard(password: &str) -> Result<(), String> {
    clipboard::copy_with_autoclear(password, 30)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sg_vault_{}",
            chrono::Local::now()
                .timestamp_nanos_opt()
                .unwrap_or_default()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let dir = temp_dir();
        let src = dir.join("secret.txt");
        fs::write(&src, b"ShieldGhita vault payload 123").unwrap();
        let outcome = encrypt_file(&src, "Master#Pass-2026").expect("encrypt must succeed");
        assert!(!outcome.input.exists());
        assert!(outcome.output.extension().unwrap() == VAULT_EXTENSION);
        let restored =
            decrypt_file(&outcome.output, "Master#Pass-2026").expect("decrypt must succeed");
        let content = fs::read(&restored.output).unwrap();
        assert_eq!(content, b"ShieldGhita vault payload 123");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_renamed_vault_file_still_decrypts_to_stored_name() {
        let dir = temp_dir();
        let src = dir.join("report-2026.pdf");
        fs::write(&src, b"pdf body").unwrap();
        let sealed = encrypt_file(&src, "rename-pass").unwrap();
        let renamed = dir.join("renamed-elsewhere.sgvault");
        fs::rename(&sealed.output, &renamed).unwrap();
        let restored =
            decrypt_file(&renamed, "rename-pass").expect("rename must not break decrypt");
        assert_eq!(restored.output.file_name().unwrap(), "report-2026.pdf");
        assert_eq!(fs::read(&restored.output).unwrap(), b"pdf body");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_legacy_v1_container_still_decrypts() {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Nonce};
        let dir = temp_dir();
        let original_name = "legacy.txt";
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut salt).unwrap();
        getrandom::fill(&mut nonce).unwrap();
        let key = derive_key("legacy-pass", &salt).unwrap();
        let plaintext = b"legacy payload";
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: original_name.as_bytes(),
                },
            )
            .unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(MAGIC);
        blob.push(FORMAT_LEGACY);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        let path = dir.join(format!("{original_name}.{VAULT_EXTENSION}"));
        fs::write(&path, &blob).unwrap();
        let restored = decrypt_file(&path, "legacy-pass").expect("v1 container must still open");
        assert_eq!(fs::read(&restored.output).unwrap(), plaintext.to_vec());
        assert!(decrypt_file(&path, "wrong-pass").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_new_container_is_format_v2_with_stored_name() {
        let dir = temp_dir();
        let src = dir.join("named.bin");
        fs::write(&src, b"x").unwrap();
        let sealed = encrypt_file(&src, "fmt-pass").unwrap();
        let blob = fs::read(&sealed.output).unwrap();
        assert_eq!(&blob[..MAGIC_V2.len()], MAGIC_V2);
        let name_len =
            u16::from_le_bytes([blob[MAGIC_V2.len()], blob[MAGIC_V2.len() + 1]]) as usize;
        let name =
            std::str::from_utf8(&blob[MAGIC_V2.len() + 2..MAGIC_V2.len() + 2 + name_len]).unwrap();
        assert_eq!(name, "named.bin");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sgvlt2_truncation_rejected() {
        let dir = temp_dir();
        let src = dir.join("trunc.bin");
        fs::write(&src, vec![0xABu8; CHUNK_SIZE_V2 + 123]).unwrap();
        let sealed = encrypt_file(&src, "trunc-pass").unwrap();
        let blob = fs::read(&sealed.output).unwrap();
        let truncated = &blob[..blob.len() / 2];
        let trunc_path = dir.join("trunc_copy.sgvault");
        fs::write(&trunc_path, truncated).unwrap();
        assert!(decrypt_file(&trunc_path, "trunc-pass").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wrong_password_rejected() {
        let dir = temp_dir();
        let src = dir.join("doc.bin");
        fs::write(&src, b"data").unwrap();
        let sealed = encrypt_file(&src, "correct-horse").unwrap();
        assert!(decrypt_file(&sealed.output, "wrong").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_tampered_payload_rejected() {
        let dir = temp_dir();
        let src = dir.join("tamper.bin");
        fs::write(&src, b"payload").unwrap();
        let sealed = encrypt_file(&src, "pw-123456").unwrap();
        let mut blob = fs::read(&sealed.output).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xFF;
        fs::write(&sealed.output, &blob).unwrap();
        assert!(decrypt_file(&sealed.output, "pw-123456").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_folder_encrypt_decrypt_cycle() {
        let dir = temp_dir();
        let sub = dir.join("nested");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.join("a.txt"), b"AAA").unwrap();
        fs::write(sub.join("b.txt"), b"BBB").unwrap();
        let encrypted = encrypt_folder(&dir, "folder-pass").unwrap();
        assert_eq!(encrypted.processed, 2);
        assert_eq!(encrypted.failed, 0);
        let decrypted = decrypt_folder(&dir, "folder-pass").unwrap();
        assert_eq!(decrypted.processed, 2);
        assert_eq!(fs::read(dir.join("a.txt")).unwrap(), b"AAA");
        assert_eq!(fs::read(sub.join("b.txt")).unwrap(), b"BBB");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_generate_password_length_charset_and_uniqueness() {
        // Track 2: generate_password now returns Result — unwrap in tests.
        let a = generate_password(24, true).unwrap();
        let b = generate_password(24, true).unwrap();
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_graphic()));
        assert!(generate_password(4, false).unwrap().len() >= 8);
    }

    #[test]
    fn test_password_strength_orders_clearly() {
        let (weak, weak_label) = password_strength("123456");
        let (strong, strong_label) = password_strength("Tr0ng!Vault-2026#ShieldGhita");
        assert!(weak < strong);
        assert_eq!(strong_label, "RẤT MẠNH");
        assert!(matches!(weak_label, "YẾU" | "TRUNG BÌNH"));
    }

    #[test]
    fn test_derive_key_is_deterministic_and_salt_sensitive() {
        let k1 = derive_key("pw", b"0123456789abcdef").unwrap();
        let k2 = derive_key("pw", b"0123456789abcdef").unwrap();
        let k3 = derive_key("pw", b"fedcba9876543210").unwrap();
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
    }

    #[test]
    fn test_content_digest_matches_sha256() {
        assert_eq!(
            content_digest(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
