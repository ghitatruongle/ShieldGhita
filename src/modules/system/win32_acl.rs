use std::path::Path;

pub const SDDL_SYSTEM_ADMIN_ONLY: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

#[cfg(windows)]
pub fn write_file_with_sddl(path: &Path, data: &[u8], sddl: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE,
        FILE_SHARE_NONE,
    };

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
    }

    let mut psd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    let sddl_h = HSTRING::from(sddl);
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &sddl_h,
            SDDL_REVISION_1,
            &mut psd,
            None,
        )
        .map_err(|e| format!("sddl parse: {e}"))?;
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: psd.0,
        bInheritHandle: false.into(),
    };

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let handle_res = unsafe {
        CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&sa),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };

    let write_res = match handle_res {
        Ok(handle) => {
            let mut written = 0u32;
            let res = unsafe { WriteFile(handle, Some(data), Some(&mut written), None) };
            unsafe {
                let _ = CloseHandle(handle);
            }
            match res {
                Ok(()) if written as usize == data.len() => Ok(()),
                Ok(()) => Err("short write".to_string()),
                Err(e) => Err(format!("WriteFile: {e}")),
            }
        }
        Err(e) => Err(format!("CreateFileW: {e}")),
    };

    unsafe {
        let _ = LocalFree(HLOCAL(psd.0));
    }

    write_res
}

#[cfg(not(windows))]
pub fn write_file_with_sddl(path: &Path, data: &[u8], _sddl: &str) -> Result<(), String> {
    std::fs::write(path, data).map_err(|e| e.to_string())
}

#[allow(dead_code)]
#[cfg(windows)]
pub fn apply_sddl_to_path(path: &Path, sddl: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    let mut psd = PSECURITY_DESCRIPTOR(std::ptr::null_mut());
    let sddl_h = HSTRING::from(sddl);
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &sddl_h,
            SDDL_REVISION_1,
            &mut psd,
            None,
        )
        .map_err(|e| format!("sddl parse: {e}"))?;
    }

    let mut dacl_present = windows::Win32::Foundation::BOOL(0);
    let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = windows::Win32::Foundation::BOOL(0);
    let dacl_res = unsafe {
        GetSecurityDescriptorDacl(psd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
    };
    let res = if dacl_res.is_ok() && dacl_present.as_bool() {
        let mut wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let status = unsafe {
            SetNamedSecurityInfoW(
                PWSTR(wide_path.as_mut_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(dacl_ptr),
                None,
            )
        };
        if status.is_ok() {
            Ok(())
        } else {
            Err(format!("SetNamedSecurityInfoW failed: {:?}", status))
        }
    } else {
        Err("SDDL missing DACL".to_string())
    };

    unsafe {
        let _ = LocalFree(HLOCAL(psd.0));
    }
    res
}

#[cfg(not(windows))]
pub fn apply_sddl_to_path(_path: &Path, _sddl: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub fn write_text_to_clipboard(text: &str) -> Result<(), String> {
    use windows::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    const CF_UNICODETEXT: u32 = 13;

    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        OpenClipboard(None).map_err(|e| format!("OpenClipboard: {e}"))?;
        let res = (|| -> Result<(), String> {
            EmptyClipboard().map_err(|e| format!("EmptyClipboard: {e}"))?;
            let hmem: HGLOBAL =
                GlobalAlloc(GMEM_MOVEABLE, byte_len).map_err(|e| format!("GlobalAlloc: {e}"))?;
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                return Err("GlobalLock failed".to_string());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            let _ = GlobalUnlock(hmem);
            SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0))
                .map_err(|e| format!("SetClipboardData: {e}"))?;
            Ok(())
        })();
        let _ = CloseClipboard();
        res
    }
}

#[cfg(not(windows))]
pub fn write_text_to_clipboard(_text: &str) -> Result<(), String> {
    Err("clipboard unavailable".to_string())
}
