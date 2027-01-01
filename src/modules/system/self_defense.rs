use tracing::info;

pub struct SelfDefense {
    enabled: bool,
}

impl SelfDefense {
    pub fn new() -> Self {
        Self { enabled: false }
    }

    #[cfg(windows)]
    fn harden_process_dacl() {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::LocalFree;
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1,
            SE_KERNEL_OBJECT,
        };
        use windows::Win32::Security::{
            GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        };
        use windows::Win32::System::Threading::GetCurrentProcess;

        let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00101000;;;AU)"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let mut sd_size = 0u32;
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                Some(&mut sd_size),
            )
            .is_err()
            {
                tracing::warn!("Self-defense: SDDL parse failed for process DACL");
                return;
            }
            let mut dacl_present = windows::Win32::Foundation::BOOL(0);
            let mut dacl_defaulted = windows::Win32::Foundation::BOOL(0);
            let mut dacl = std::ptr::null_mut();
            let got =
                GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted);
            if got.is_ok() && dacl_present.as_bool() {
                let status = SetSecurityInfo(
                    GetCurrentProcess(),
                    SE_KERNEL_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(dacl),
                    None,
                );
                if status.0 != 0 {
                    tracing::warn!(
                        "Self-defense: SetSecurityInfo process DACL skipped (code {})",
                        status.0
                    );
                }
            }
            if !sd.0.is_null() {
                let _ = LocalFree(windows::Win32::Foundation::HLOCAL(sd.0));
            }
        }
    }

    #[cfg(windows)]
    pub fn enable(&mut self) -> Result<(), String> {
        if self.enabled {
            return Ok(());
        }
        use windows::Win32::System::Threading::{
            GetCurrentProcess, SetPriorityClass, ABOVE_NORMAL_PRIORITY_CLASS,
        };
        unsafe {
            let handle = GetCurrentProcess();
            if SetPriorityClass(handle, ABOVE_NORMAL_PRIORITY_CLASS).is_err() {
                let err = std::io::Error::last_os_error();
                return Err(format!("SetPriorityClass(ABOVE_NORMAL) failed: {err}"));
            }
        }
        Self::harden_process_dacl();
        info!("Self-defense enabled: priority ABOVE_NORMAL + hardened process DACL");
        self.enabled = true;
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn enable(&mut self) -> Result<(), String> {
        self.enabled = true;
        Ok(())
    }

    #[cfg(windows)]
    pub fn disable(&mut self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        use windows::Win32::System::Threading::{
            GetCurrentProcess, SetPriorityClass, NORMAL_PRIORITY_CLASS,
        };
        unsafe {
            let handle = GetCurrentProcess();
            if SetPriorityClass(handle, NORMAL_PRIORITY_CLASS).is_err() {
                let err = std::io::Error::last_os_error();
                return Err(format!("SetPriorityClass(NORMAL) failed: {err}"));
            }
        }
        info!("Self-defense disabled: priority restored to NORMAL");
        self.enabled = false;
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn disable(&mut self) -> Result<(), String> {
        self.enabled = false;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }
}

impl Drop for SelfDefense {
    fn drop(&mut self) {
        let _ = self.disable();
    }
}
