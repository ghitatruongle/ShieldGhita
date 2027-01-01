use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const MAGIC_V1: &[u8; 4] = b"SGQ1";
const MAGIC_V2: &[u8; 4] = b"SGQ2";
const NONCE_LEN: usize = 12;
const BASE_NONCE_LEN: usize = 8;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const CHUNK_SIZE_V2: usize = 1024 * 1024;
const MAX_QUARANTINE_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_name: String,
    pub original_path: String,
    pub reason: String,
    pub quarantined_at: String,
    pub size: u64,
}

fn quarantine_dir() -> PathBuf {
    let app_data = crate::modules::paths::data_base();
    PathBuf::from(app_data)
        .join("ShieldGhita")
        .join("quarantine")
}

fn index_path_in(dir: &Path) -> PathBuf {
    dir.join("index.json")
}

fn entry_path_in(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.sgq"))
}

fn read_index_in(dir: &Path) -> Vec<QuarantineEntry> {
    std::fs::read_to_string(index_path_in(dir))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn read_index() -> Vec<QuarantineEntry> {
    read_index_in(&quarantine_dir())
}

fn write_index_in(dir: &Path, entries: &[QuarantineEntry]) -> Result<(), String> {
    let payload = serde_json::to_string_pretty(entries).map_err(|e| e.to_string())?;
    crate::modules::paths::atomic_write_file(&index_path_in(dir), payload.as_bytes())
}

fn new_id() -> String {
    let mut suffix = [0u8; 4];
    let _ = getrandom::fill(&mut suffix);
    format!(
        "{}{:08x}",
        chrono::Local::now().format("%Y%m%d_%H%M%S"),
        u32::from_be_bytes(suffix)
    )
}

fn push_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_le_bytes());
}

fn read_u32(cursor: &mut &[u8]) -> Option<u32> {
    if cursor.len() < 4 {
        return None;
    }
    let (bytes, rest) = cursor.split_at(4);
    *cursor = rest;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn chunk_nonce(base_nonce: &[u8; BASE_NONCE_LEN], index: u32) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..BASE_NONCE_LEN].copy_from_slice(base_nonce);
    nonce[BASE_NONCE_LEN..].copy_from_slice(&index.to_le_bytes());
    nonce
}

fn chunk_aad(original_path: &str, index: u32, is_last: bool) -> Vec<u8> {
    let path_bytes = original_path.as_bytes();
    let mut aad = Vec::with_capacity(path_bytes.len() + 5);
    aad.extend_from_slice(path_bytes);
    aad.extend_from_slice(&index.to_le_bytes());
    aad.push(u8::from(is_last));
    aad
}

fn collision_safe_restore_path(target: &Path, fallback_dir: &Path, original_name: &str) -> PathBuf {
    if !target.exists() {
        return target.to_path_buf();
    }
    let parent = target.parent().unwrap_or(fallback_dir);
    let stem = Path::new(original_name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "restored".to_string());
    let ext = Path::new(original_name)
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    let first = parent.join(format!("restored_{stem}{ext}"));
    if !first.exists() {
        return first;
    }
    for i in 1u32..1000 {
        let candidate = parent.join(format!("restored_{stem}_{i}{ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    parent.join(format!("restored_{stem}_{:08x}{ext}", new_id_tail()))
}

pub fn secure_delete(path: &Path) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("open: {e}"))?;
    let len = file.metadata().map_err(|e| format!("metadata: {e}"))?.len();
    for pass in 0u8..3 {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("seek: {e}"))?;
        let mut remaining = len;
        while remaining > 0 {
            let chunk_len = remaining.min(65536) as usize;
            let mut chunk = vec![0u8; chunk_len];
            match pass {
                0 => chunk.fill(0x00),
                1 => chunk.fill(0xFF),
                _ => {
                    let _ = getrandom::fill(&mut chunk);
                }
            }
            file.write_all(&chunk).map_err(|e| format!("write: {e}"))?;
            remaining -= chunk_len as u64;
        }
        file.sync_all().map_err(|e| format!("sync: {e}"))?;
    }
    drop(file);
    let renamed = path.with_extension(format!("del.{:08x}", new_id_tail()));
    std::fs::rename(path, &renamed).map_err(|e| format!("rename: {e}"))?;
    std::fs::remove_file(&renamed).map_err(|e| format!("remove: {e}"))
}

fn new_id_tail() -> u32 {
    let mut buf = [0u8; 4];
    let _ = getrandom::fill(&mut buf);
    u32::from_be_bytes(buf)
}

fn write_sgq2_stream(
    src: &Path,
    tmp_blob: &Path,
    original_path: &str,
    key: &[u8; KEY_LEN],
    wrapped_key: &[u8],
    chunk_size: usize,
) -> Result<(), String> {
    let mut input = std::fs::File::open(src).map_err(|e| format!("open src: {e}"))?;
    let total_len = input
        .metadata()
        .map_err(|e| format!("metadata: {e}"))?
        .len();
    let mut output = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(tmp_blob)
        .map_err(|e| format!("create blob tmp: {e}"))?;

    let mut base_nonce = [0u8; BASE_NONCE_LEN];
    getrandom::fill(&mut base_nonce).map_err(|e| format!("nonce: {e}"))?;

    let mut header = Vec::with_capacity(4 + BASE_NONCE_LEN + 4 + 4 + wrapped_key.len());
    header.extend_from_slice(MAGIC_V2);
    header.extend_from_slice(&base_nonce);
    push_u32(&mut header, chunk_size as u32);
    push_u32(&mut header, wrapped_key.len() as u32);
    header.extend_from_slice(wrapped_key);
    output
        .write_all(&header)
        .map_err(|e| format!("write header: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher: {e}"))?;
    let mut buf = vec![0u8; chunk_size.max(1)];
    let mut remaining = total_len;
    let mut chunk_idx = 0u32;

    if total_len == 0 {
        let nonce = chunk_nonce(&base_nonce, 0);
        let aad = chunk_aad(original_path, 0, true);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &[],
                    aad: &aad,
                },
            )
            .map_err(|_| "encrypt failed".to_string())?;
        output
            .write_all(&(ct.len() as u32).to_le_bytes())
            .map_err(|e| format!("write ct len: {e}"))?;
        output
            .write_all(&[1u8])
            .map_err(|e| format!("write flag: {e}"))?;
        output
            .write_all(&ct)
            .map_err(|e| format!("write ct: {e}"))?;
    } else {
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            input
                .read_exact(&mut buf[..want])
                .map_err(|e| format!("read src: {e}"))?;
            remaining -= want as u64;
            let is_last = remaining == 0;
            let nonce = chunk_nonce(&base_nonce, chunk_idx);
            let aad = chunk_aad(original_path, chunk_idx, is_last);
            let ct = cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &buf[..want],
                        aad: &aad,
                    },
                )
                .map_err(|_| "encrypt failed".to_string())?;
            output
                .write_all(&(ct.len() as u32).to_le_bytes())
                .map_err(|e| format!("write ct len: {e}"))?;
            output
                .write_all(&[u8::from(is_last)])
                .map_err(|e| format!("write flag: {e}"))?;
            output
                .write_all(&ct)
                .map_err(|e| format!("write ct: {e}"))?;
            chunk_idx = chunk_idx.checked_add(1).ok_or("too many chunks")?;
        }
    }
    buf.zeroize();
    output.sync_all().map_err(|e| format!("sync blob: {e}"))?;
    Ok(())
}

fn decrypt_sgq2_stream(
    blob_path: &Path,
    tmp_out: &Path,
    original_path: &str,
    unwrap_key: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    let mut input = std::fs::File::open(blob_path).map_err(|e| format!("read: {e}"))?;
    let mut magic = [0u8; 4];
    input
        .read_exact(&mut magic)
        .map_err(|_| "corrupt quarantine entry".to_string())?;
    if &magic != MAGIC_V2 {
        return Err("corrupt quarantine magic".to_string());
    }
    let mut base_nonce = [0u8; BASE_NONCE_LEN];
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
    input
        .read_exact(&mut u32_buf)
        .map_err(|_| "corrupt key length".to_string())?;
    let wrapped_len = u32::from_le_bytes(u32_buf) as usize;
    if wrapped_len == 0 || wrapped_len > 65536 {
        return Err("invalid wrapped key length".to_string());
    }
    let mut wrapped = vec![0u8; wrapped_len];
    input
        .read_exact(&mut wrapped)
        .map_err(|_| "corrupt wrapped key".to_string())?;
    let mut key = unwrap_key(&wrapped)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher: {e}"))?;
    key.zeroize();

    let mut out = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(tmp_out)
        .map_err(|e| format!("create restore tmp: {e}"))?;

    let max_ct_len = chunk_size + TAG_LEN;
    let mut chunk_idx = 0u32;
    let mut saw_last = false;
    loop {
        match input.read_exact(&mut u32_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("read chunk len: {e}")),
        }
        if saw_last {
            return Err("trailing data after final chunk".to_string());
        }
        let ct_len = u32::from_le_bytes(u32_buf) as usize;
        if ct_len < TAG_LEN || ct_len > max_ct_len {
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
        let nonce = chunk_nonce(&base_nonce, chunk_idx);
        let aad = chunk_aad(original_path, chunk_idx, is_last);
        let mut pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                crate::modules::i18n::tr4(
                    "Giải mã thất bại — dữ liệu hỏng hoặc khóa không còn hợp lệ trên máy này",
                    "Decryption failed — data corrupt or key invalid on this machine",
                    "解密失败 — 数据损坏或密钥在本机无效",
                    "Не удалось расшифровать — данные повреждены или ключ недействителен",
                )
                .to_string()
            })?;
        out.write_all(&pt)
            .map_err(|e| format!("write restore: {e}"))?;
        pt.zeroize();
        if is_last {
            saw_last = true;
        }
        chunk_idx = chunk_idx.checked_add(1).ok_or("too many chunks")?;
    }
    if !saw_last {
        return Err("missing final chunk (truncated quarantine blob)".to_string());
    }
    out.sync_all().map_err(|e| format!("sync restore: {e}"))?;
    Ok(())
}

fn quarantine_file_with(
    dir: &Path,
    src: &Path,
    reason: &str,
    wrap_key: impl FnOnce(&[u8; KEY_LEN]) -> Result<Vec<u8>, String>,
    persist_index: impl FnOnce(&Path, &[QuarantineEntry]) -> Result<(), String>,
    chunk_size: usize,
) -> Result<String, String> {
    let metadata = std::fs::metadata(src).map_err(|e| format!("metadata: {e}"))?;
    if !metadata.is_file() {
        return Err(crate::modules::i18n::tr4(
            "Đường dẫn không phải tệp thông thường",
            "Path is not a regular file",
            "路径不是常规文件",
            "Путь не является обычным файлом",
        )
        .to_string());
    }
    if metadata.len() > MAX_QUARANTINE_BYTES {
        return Err(crate::modules::i18n::tr4(
            "Tệp quá lớn để cách ly (giới hạn 512 MB)",
            "File too large to quarantine (512 MB limit)",
            "文件过大，无法隔离（上限 512 MB）",
            "Файл слишком велик для карантина (лимит 512 МБ)",
        )
        .to_string());
    }

    let original_path = src.to_string_lossy().to_string();
    let original_name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    let mut key = [0u8; KEY_LEN];
    getrandom::fill(&mut key).map_err(|e| format!("keygen: {e}"))?;
    let wrapped = match wrap_key(&key) {
        Ok(w) => w,
        Err(e) => {
            key.zeroize();
            return Err(e);
        }
    };

    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let id = new_id();
    let final_blob = entry_path_in(dir, &id);
    let tmp_blob = dir.join(format!("{id}.sgq.tmp"));

    let stream_res = write_sgq2_stream(src, &tmp_blob, &original_path, &key, &wrapped, chunk_size);
    key.zeroize();
    if let Err(e) = stream_res {
        let _ = std::fs::remove_file(&tmp_blob);
        return Err(e);
    }
    if let Err(e) = crate::modules::paths::replace_file_atomic(&tmp_blob, &final_blob) {
        let _ = std::fs::remove_file(&tmp_blob);
        return Err(e);
    }

    let mut entries = read_index_in(dir);
    entries.push(QuarantineEntry {
        id: id.clone(),
        original_name,
        original_path,
        reason: reason.to_string(),
        quarantined_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        size: metadata.len(),
    });
    if let Err(e) = persist_index(dir, &entries) {
        let _ = std::fs::remove_file(&final_blob);
        return Err(format!("index persist failed: {e}"));
    }

    secure_delete(src)?;
    Ok(id)
}

pub fn quarantine_file<P: AsRef<Path>>(path: P, reason: &str) -> Result<String, String> {
    quarantine_file_with(
        &quarantine_dir(),
        path.as_ref(),
        reason,
        |key| crate::modules::security::win_dpapi::protect_bytes(key),
        write_index_in,
        CHUNK_SIZE_V2,
    )
}

fn decrypt_sgq1_to_file(
    blob: &[u8],
    tmp_out: &Path,
    original_path: &str,
    unwrap_key: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    if blob.len() < 4 + NONCE_LEN + 4 || &blob[..4] != MAGIC_V1 {
        return Err("corrupt quarantine entry".to_string());
    }
    let mut cursor: &[u8] = &blob[4..];
    let nonce: [u8; NONCE_LEN] = cursor[..NONCE_LEN]
        .try_into()
        .map_err(|_| "corrupt nonce".to_string())?;
    cursor = &cursor[NONCE_LEN..];
    let wrapped_len = read_u32(&mut cursor).ok_or("corrupt header")? as usize;
    if cursor.len() < wrapped_len {
        return Err("corrupt wrapped key".to_string());
    }
    let (wrapped, ciphertext) = cursor.split_at(wrapped_len);
    let mut key = unwrap_key(wrapped)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("cipher: {e}"))?;
    key.zeroize();
    let mut plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: ciphertext,
                aad: original_path.as_bytes(),
            },
        )
        .map_err(|_| {
            crate::modules::i18n::tr4(
                "Giải mã thất bại — dữ liệu hỏng hoặc khóa không còn hợp lệ trên máy này",
                "Decryption failed — data corrupt or key invalid on this machine",
                "解密失败 — 数据损坏或密钥在本机无效",
                "Не удалось расшифровать — данные повреждены или ключ недействителен",
            )
            .to_string()
        })?;
    let mut out = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(tmp_out)
        .map_err(|e| format!("create restore tmp: {e}"))?;
    out.write_all(&plaintext)
        .map_err(|e| format!("write restore: {e}"))?;
    plaintext.zeroize();
    out.sync_all().map_err(|e| format!("sync restore: {e}"))?;
    Ok(())
}

fn restore_with(
    dir: &Path,
    entry_id: &str,
    unwrap_key: impl FnOnce(&[u8]) -> Result<Vec<u8>, String>,
) -> Result<String, String> {
    let mut entries = read_index_in(dir);
    let pos = entries
        .iter()
        .position(|e| e.id == entry_id)
        .ok_or_else(|| "entry not found".to_string())?;
    let entry = entries[pos].clone();

    let target = PathBuf::from(&entry.original_path);
    if crate::modules::paths::path_has_reparse_point(&target) {
        return Err("refusing to restore onto reparse point or symlink path".to_string());
    }
    let restore_target = collision_safe_restore_path(&target, dir, &entry.original_name);
    if crate::modules::paths::path_has_reparse_point(&restore_target) {
        return Err("refusing to restore onto reparse point or symlink path".to_string());
    }
    if let Some(parent) = restore_target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let blob_path = entry_path_in(dir, entry_id);
    let mut magic = [0u8; 4];
    {
        let mut f = std::fs::File::open(&blob_path).map_err(|e| format!("read: {e}"))?;
        f.read_exact(&mut magic)
            .map_err(|_| "corrupt quarantine entry".to_string())?;
    }

    let tmp_out = restore_target.with_file_name(format!(
        ".sg_restore_{}.{:08x}.tmp",
        entry_id,
        new_id_tail()
    ));
    let dec_res = if &magic == MAGIC_V2 {
        decrypt_sgq2_stream(&blob_path, &tmp_out, &entry.original_path, unwrap_key)
    } else if &magic == MAGIC_V1 {
        let blob = std::fs::read(&blob_path).map_err(|e| format!("read: {e}"))?;
        decrypt_sgq1_to_file(&blob, &tmp_out, &entry.original_path, unwrap_key)
    } else {
        Err("corrupt quarantine entry".to_string())
    };
    if let Err(e) = dec_res {
        let _ = std::fs::remove_file(&tmp_out);
        return Err(e);
    }
    if let Err(e) = crate::modules::paths::replace_file_atomic(&tmp_out, &restore_target) {
        let _ = std::fs::remove_file(&tmp_out);
        return Err(e);
    }

    entries.remove(pos);
    write_index_in(dir, &entries)?;
    let _ = std::fs::remove_file(&blob_path);
    Ok(restore_target.to_string_lossy().to_string())
}

pub fn restore(entry_id: &str) -> Result<String, String> {
    restore_with(
        &quarantine_dir(),
        entry_id,
        crate::modules::security::win_dpapi::unprotect_bytes,
    )
}

pub fn delete_entry(entry_id: &str) -> Result<(), String> {
    let dir = quarantine_dir();
    let mut entries = read_index_in(&dir);
    let before = entries.len();
    entries.retain(|e| e.id != entry_id);
    if entries.len() == before {
        return Err("entry not found".to_string());
    }
    let blob_file = entry_path_in(&dir, entry_id);
    if blob_file.exists() {
        secure_delete(&blob_file)?;
    }
    write_index_in(&dir, &entries)
}

pub fn list() -> Vec<QuarantineEntry> {
    read_index()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sg_qtest_{}", new_id_tail()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_secure_delete_removes_file_content() {
        let dir = temp_dir();
        let file = dir.join("victim.txt");
        std::fs::write(&file, b"super secret bytes").unwrap();
        secure_delete(&file).expect("secure delete must succeed");
        assert!(!file.exists());
        assert!(std::fs::read_dir(&dir).unwrap().count() == 0);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn test_sgq2_streaming_roundtrip_and_collision_safe_restore() {
        let root = temp_dir();
        let qdir = root.join("q");
        let src_dir = root.join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        let src = src_dir.join("sample.bin");
        let data: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &data).unwrap();

        let id = quarantine_file_with(
            &qdir,
            &src,
            "test",
            |k| Ok(k.to_vec()),
            write_index_in,
            64 * 1024,
        )
        .unwrap();
        assert!(!src.exists());

        std::fs::write(&src, b"keep-me").unwrap();
        let restored = restore_with(&qdir, &id, |w| Ok(w.to_vec())).unwrap();
        assert_ne!(PathBuf::from(&restored), src);
        assert_eq!(std::fs::read(&src).unwrap(), b"keep-me");
        assert_eq!(std::fs::read(&restored).unwrap(), data);
        assert!(read_index_in(&qdir).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_sgq2_tamper_rejected_no_partial_file() {
        let root = temp_dir();
        let qdir = root.join("q");
        let src = root.join("victim.bin");
        let data = vec![0x5Au8; 150 * 1024];
        std::fs::write(&src, &data).unwrap();
        let id = quarantine_file_with(
            &qdir,
            &src,
            "test",
            |k| Ok(k.to_vec()),
            write_index_in,
            64 * 1024,
        )
        .unwrap();
        let blob_path = entry_path_in(&qdir, &id);
        let mut blob = std::fs::read(&blob_path).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        std::fs::write(&blob_path, &blob).unwrap();

        let res = restore_with(&qdir, &id, |w| Ok(w.to_vec()));
        assert!(res.is_err());
        assert!(!src.exists());
        assert_eq!(read_index_in(&qdir).len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_index_failure_preserves_source_file() {
        let root = temp_dir();
        let qdir = root.join("q");
        let src = root.join("preserve.txt");
        std::fs::write(&src, b"must survive").unwrap();
        let res = quarantine_file_with(
            &qdir,
            &src,
            "test",
            |k| Ok(k.to_vec()),
            |_d, _e| Err("injected disk error".to_string()),
            64 * 1024,
        );
        assert!(res.is_err());
        assert_eq!(std::fs::read(&src).unwrap(), b"must survive");
        let leftover_blobs = std::fs::read_dir(&qdir).map(|it| it.count()).unwrap_or(0);
        assert_eq!(leftover_blobs, 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_sgq1_legacy_restore_compatibility() {
        let root = temp_dir();
        let qdir = root.join("q");
        std::fs::create_dir_all(&qdir).unwrap();
        let target = root.join("missing_parent").join("legacy.txt");
        let orig_path = target.to_string_lossy().to_string();
        let key = [7u8; KEY_LEN];
        let nonce = [3u8; NONCE_LEN];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: b"legacy payload",
                    aad: orig_path.as_bytes(),
                },
            )
            .unwrap();
        let id = "legacy1".to_string();
        let mut blob = Vec::new();
        blob.extend_from_slice(MAGIC_V1);
        blob.extend_from_slice(&nonce);
        push_u32(&mut blob, key.len() as u32);
        blob.extend_from_slice(&key);
        blob.extend_from_slice(&ct);
        std::fs::write(entry_path_in(&qdir, &id), &blob).unwrap();
        write_index_in(
            &qdir,
            &[QuarantineEntry {
                id: id.clone(),
                original_name: "legacy.txt".to_string(),
                original_path: orig_path,
                reason: "legacy".to_string(),
                quarantined_at: "2026-01-01 00:00:00".to_string(),
                size: 14,
            }],
        )
        .unwrap();
        let restored = restore_with(&qdir, &id, |w| Ok(w.to_vec())).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), b"legacy payload");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_index_missing_returns_empty() {
        let root = temp_dir();
        assert!(read_index_in(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
