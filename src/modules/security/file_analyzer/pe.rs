pub struct PeSectionStats {
    pub name: String,
    pub entropy: f64,
    pub raw_size: usize,
}

pub fn calculate_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn inspect_pe_sections(bytes: &[u8]) -> Vec<PeSectionStats> {
    let read16 = |offset: usize| {
        bytes
            .get(offset..offset.checked_add(2)?)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let read32 = |offset: usize| {
        bytes
            .get(offset..offset.checked_add(4)?)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if !bytes.starts_with(b"MZ") {
        return Vec::new();
    }
    let Some(pe) = read32(0x3c).map(|v| v as usize) else {
        return Vec::new();
    };
    if pe < 64 || pe > bytes.len().saturating_sub(24) || bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Vec::new();
    }
    let Some(sections) = read16(pe + 6) else {
        return Vec::new();
    };
    let Some(optional_size) = read16(pe + 20).map(usize::from) else {
        return Vec::new();
    };
    let Some(table) = (pe + 24).checked_add(optional_size) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for idx in 0..usize::from(sections.min(96)) {
        let base = table + idx * 40;
        let Some(raw_name) = bytes.get(base..base + 8) else {
            break;
        };
        let Some(size) = read32(base + 16).map(|v| v as usize) else {
            break;
        };
        let Some(offset) = read32(base + 20).map(|v| v as usize) else {
            break;
        };
        let end = offset.saturating_add(size).min(bytes.len());
        if size == 0 || offset >= bytes.len() || offset >= end {
            continue;
        }
        let nlen = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..nlen]).to_string();
        let ent = calculate_entropy(&bytes[offset..end]);
        out.push(PeSectionStats {
            name,
            entropy: ent,
            raw_size: end - offset,
        });
    }
    out
}

pub fn scan_suspicious_iat_apis(bytes: &[u8]) -> Vec<&'static str> {
    const SUSPICIOUS_APIS: &[&str] = &[
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtUnmapViewOfSection",
        "QueueUserAPC",
        "SetWindowsHookExW",
        "RtlCreateUserThread",
        "IsDebuggerPresent",
    ];
    let mut found = Vec::new();
    for &api in SUSPICIOUS_APIS {
        let pat = api.as_bytes();
        if bytes.windows(pat.len()).any(|w| w == pat) {
            found.push(api);
        }
    }
    found
}
