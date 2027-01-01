#[cfg(windows)]
use windows::core::PCWSTR;
#[cfg(windows)]
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
    KEY_WOW64_64KEY, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_DWORD,
    RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
};

#[cfg(windows)]
fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn split_root_and_subkey(full_key: &str) -> Result<(HKEY, &str), String> {
    let (root_str, subkey) = full_key
        .split_once('\\')
        .ok_or_else(|| format!("invalid registry key: {full_key}"))?;
    let root = match root_str.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        _ => return Err(format!("unsupported registry hive: {root_str}")),
    };
    Ok((root, subkey))
}

#[cfg(windows)]
pub fn reg_read_dword(full_key: &str, name: &str) -> Option<u32> {
    let (root, subkey) = split_root_and_subkey(full_key).ok()?;
    let subkey_w = to_wide(subkey);
    let name_w = to_wide(name);
    let mut value: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(name_w.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    if status.is_ok() {
        Some(value)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn reg_read_dword(_full_key: &str, _name: &str) -> Option<u32> {
    None
}

#[cfg(windows)]
pub fn reg_write_dword(full_key: &str, name: &str, value: u32) -> Result<(), String> {
    let (root, subkey) = split_root_and_subkey(full_key)?;
    let subkey_w = to_wide(subkey);
    let name_w = to_wide(name);
    let mut hkey = HKEY::default();
    let create_status = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            None,
            &mut hkey,
            None,
        )
    };
    if create_status.is_err() {
        return Err(format!("RegCreateKeyExW failed: {:?}", create_status));
    }
    let bytes = value.to_le_bytes();
    let set_status =
        unsafe { RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_DWORD, Some(&bytes)) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_status.is_ok() {
        Ok(())
    } else {
        Err(format!("RegSetValueExW failed: {:?}", set_status))
    }
}

#[cfg(not(windows))]
pub fn reg_write_dword(_full_key: &str, _name: &str, _value: u32) -> Result<(), String> {
    Err("registry unavailable".to_string())
}

#[cfg(windows)]
pub fn reg_delete_value(full_key: &str, name: &str) -> Result<(), String> {
    let (root, subkey) = split_root_and_subkey(full_key)?;
    let subkey_w = to_wide(subkey);
    let name_w = to_wide(name);
    let mut hkey = HKEY::default();
    let open_status = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if open_status.is_err() {
        return Err(format!("RegOpenKeyExW failed: {:?}", open_status));
    }
    let del_status = unsafe { RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr())) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if del_status.is_ok() || del_status.0 == 2 {
        Ok(())
    } else {
        Err(format!("RegDeleteValueW failed: {:?}", del_status))
    }
}

#[cfg(not(windows))]
pub fn reg_delete_value(_full_key: &str, _name: &str) -> Result<(), String> {
    Err("registry unavailable".to_string())
}

#[cfg(windows)]
pub fn reg_read_string(full_key: &str, name: &str) -> Option<String> {
    let (root, subkey) = split_root_and_subkey(full_key).ok()?;
    let subkey_w = to_wide(subkey);
    let name_w = to_wide(name);
    let mut size: u32 = 0;
    let probe = unsafe {
        RegGetValueW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(name_w.as_ptr()),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            None,
            None,
            Some(&mut size),
        )
    };
    if probe.is_err() || size == 0 {
        return None;
    }
    let words = (size as usize).div_ceil(2);
    let mut buf = vec![0u16; words];
    let mut actual = (buf.len() * 2) as u32;
    let read_status = unsafe {
        RegGetValueW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(name_w.as_ptr()),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut actual),
        )
    };
    if read_status.is_err() {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(not(windows))]
pub fn reg_read_string(_full_key: &str, _name: &str) -> Option<String> {
    None
}

#[cfg(windows)]
pub fn reg_write_string(full_key: &str, name: &str, value: &str) -> Result<(), String> {
    let (root, subkey) = split_root_and_subkey(full_key)?;
    let subkey_w = to_wide(subkey);
    let name_w = to_wide(name);
    let value_w = to_wide(value);
    let mut hkey = HKEY::default();
    let create_status = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            None,
            &mut hkey,
            None,
        )
    };
    if create_status.is_err() {
        return Err(format!("RegCreateKeyExW failed: {:?}", create_status));
    }
    let bytes =
        unsafe { std::slice::from_raw_parts(value_w.as_ptr().cast::<u8>(), value_w.len() * 2) };
    let set_status =
        unsafe { RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_SZ, Some(bytes)) };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if set_status.is_ok() {
        Ok(())
    } else {
        Err(format!("RegSetValueExW failed: {:?}", set_status))
    }
}

#[cfg(not(windows))]
pub fn reg_write_string(_full_key: &str, _name: &str, _value: &str) -> Result<(), String> {
    Err("registry unavailable".to_string())
}

#[cfg(windows)]
pub fn reg_enum_subkeys(full_key: &str) -> Vec<String> {
    let Ok((root, subkey)) = split_root_and_subkey(full_key) else {
        return Vec::new();
    };
    let subkey_w = to_wide(subkey);
    let mut hkey = HKEY::default();
    let open_status = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
    };
    if open_status.is_err() {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut index = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut len = name_buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
        };
        if status.is_err() {
            break;
        }
        names.push(String::from_utf16_lossy(&name_buf[..len as usize]));
        index += 1;
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    names
}

#[cfg(not(windows))]
pub fn reg_enum_subkeys(_full_key: &str) -> Vec<String> {
    Vec::new()
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn test_reg_read_os_product_name() {
        let val = reg_read_string(
            "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
            "ProductName",
        );
        assert!(val.is_some());
    }

    #[test]
    fn test_reg_roundtrip_hkcu() {
        let key = "HKCU\\Software\\ShieldGhitaUnitTest";
        let _ = reg_delete_value(key, "TestDword");
        let _ = reg_delete_value(key, "TestStr");
        reg_write_dword(key, "TestDword", 42).unwrap();
        assert_eq!(reg_read_dword(key, "TestDword"), Some(42));
        reg_write_string(key, "TestStr", "beta2").unwrap();
        assert_eq!(reg_read_string(key, "TestStr").as_deref(), Some("beta2"));
        reg_delete_value(key, "TestDword").unwrap();
        reg_delete_value(key, "TestStr").unwrap();
        assert_eq!(reg_read_dword(key, "TestDword"), None);
    }
}
