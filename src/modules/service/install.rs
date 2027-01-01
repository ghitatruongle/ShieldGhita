use crate::modules::service::{SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreServiceState {
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Paused,
    Unknown,
}

#[allow(dead_code)]
pub fn state_from_sc_output(code: i32, stdout: &str) -> CoreServiceState {
    if code == 1060 {
        return CoreServiceState::NotInstalled;
    }
    if stdout.contains("START_PENDING") {
        CoreServiceState::StartPending
    } else if stdout.contains("STOP_PENDING") {
        CoreServiceState::StopPending
    } else if stdout.contains("PAUSED") {
        CoreServiceState::Paused
    } else if stdout.contains("RUNNING") {
        CoreServiceState::Running
    } else if stdout.contains("STOPPED") {
        CoreServiceState::Stopped
    } else {
        CoreServiceState::Unknown
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn state_from_dw(current_state: u32) -> CoreServiceState {
    use windows::Win32::System::Services::{
        SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOPPED,
        SERVICE_STOP_PENDING,
    };
    if current_state == SERVICE_STOPPED.0 {
        CoreServiceState::Stopped
    } else if current_state == SERVICE_START_PENDING.0 {
        CoreServiceState::StartPending
    } else if current_state == SERVICE_STOP_PENDING.0 {
        CoreServiceState::StopPending
    } else if current_state == SERVICE_RUNNING.0 {
        CoreServiceState::Running
    } else if current_state == SERVICE_PAUSED.0 {
        CoreServiceState::Paused
    } else {
        CoreServiceState::Unknown
    }
}

#[cfg(windows)]
pub fn query_state() -> CoreServiceState {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
    };
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) else {
            return CoreServiceState::Unknown;
        };
        let name_w = to_wide(SERVICE_NAME);
        let svc = match OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_QUERY_STATUS) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                if e.code().0 as u32 == ERROR_SERVICE_DOES_NOT_EXIST.0 {
                    return CoreServiceState::NotInstalled;
                }
                return CoreServiceState::Unknown;
            }
        };
        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        let bytes = std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        );
        let state = if QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed)
            .is_ok()
        {
            state_from_dw(ssp.dwCurrentState.0)
        } else {
            CoreServiceState::Unknown
        };
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        state
    }
}

#[cfg(not(windows))]
pub fn query_state() -> CoreServiceState {
    CoreServiceState::NotInstalled
}

#[cfg(windows)]
pub fn install(start_after: bool) -> Result<String, String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Services::{
        ChangeServiceConfig2W, CloseServiceHandle, CreateServiceW, OpenSCManagerW, SC_ACTION,
        SC_ACTION_RESTART, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
        SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
        SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_DESCRIPTIONW,
        SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_WIN32_OWN_PROCESS,
    };
    if query_state() != CoreServiceState::NotInstalled {
        return Err("service already installed".to_string());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bin_path = format!("\"{}\" --service", exe.display());
    let name_w = to_wide(SERVICE_NAME);
    let display_w = to_wide(SERVICE_DISPLAY_NAME);
    let bin_w = to_wide(&bin_path);
    let account_w = to_wide("LocalSystem");
    let mut desc_w = to_wide(SERVICE_DESCRIPTION);

    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CREATE_SERVICE)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
        let svc = match CreateServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            PCWSTR(display_w.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(bin_w.as_ptr()),
            None,
            None,
            None,
            PCWSTR(account_w.as_ptr()),
            None,
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(format!("CreateServiceW failed: {e}"));
            }
        };

        let desc = SERVICE_DESCRIPTIONW {
            lpDescription: PWSTR(desc_w.as_mut_ptr()),
        };
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            Some((&desc as *const SERVICE_DESCRIPTIONW).cast()),
        );

        let mut actions = [
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 5_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 10_000,
            },
            SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: 30_000,
            },
        ];
        let fa = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: PWSTR::null(),
            lpCommand: PWSTR::null(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some((&fa as *const SERVICE_FAILURE_ACTIONSW).cast()),
        );

        let delayed = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: true.into(),
        };
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            Some((&delayed as *const SERVICE_DELAYED_AUTO_START_INFO).cast()),
        );

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }

    if start_after {
        start()?;
    }
    Ok("✓ Service ShieldGhitaCore installed".to_string())
}

#[cfg(not(windows))]
pub fn install(_start_after: bool) -> Result<String, String> {
    Err("service unsupported on this OS".to_string())
}

#[cfg(windows)]
pub fn start() -> Result<String, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_MANAGER_CONNECT,
        SERVICE_START,
    };
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
        let name_w = to_wide(SERVICE_NAME);
        let svc = match OpenServiceW(scm, PCWSTR(name_w.as_ptr()), SERVICE_START) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(format!("OpenServiceW failed: {e}"));
            }
        };
        let res = StartServiceW(svc, None);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        if let Err(e) = res {
            if e.code().0 as u32 != ERROR_SERVICE_ALREADY_RUNNING.0 {
                return Err(format!("StartServiceW failed: {e}"));
            }
        }
    }
    Ok("✓ Service ShieldGhitaCore started".to_string())
}

#[cfg(not(windows))]
pub fn start() -> Result<String, String> {
    Err("service unsupported on this OS".to_string())
}

#[cfg(windows)]
pub fn stop() -> Result<String, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SERVICE_NOT_ACTIVE;
    use windows::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
        SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOP,
    };
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
        let name_w = to_wide(SERVICE_NAME);
        let svc = match OpenServiceW(
            scm,
            PCWSTR(name_w.as_ptr()),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        ) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(format!("OpenServiceW failed: {e}"));
            }
        };
        let mut status = SERVICE_STATUS::default();
        let res = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        if let Err(e) = res {
            if e.code().0 as u32 != ERROR_SERVICE_NOT_ACTIVE.0 {
                return Err(format!("ControlService stop failed: {e}"));
            }
        }
    }
    for _ in 0..20 {
        if query_state() == CoreServiceState::Stopped {
            return Ok("✓ Service ShieldGhitaCore stopped".to_string());
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    Ok("Service stop requested (still pending)".to_string())
}

#[cfg(not(windows))]
pub fn stop() -> Result<String, String> {
    Err("service unsupported on this OS".to_string())
}

#[cfg(windows)]
pub fn uninstall() -> Result<String, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::DELETE;
    use windows::Win32::System::Services::{
        CloseServiceHandle, DeleteService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    };
    match query_state() {
        CoreServiceState::NotInstalled => {
            return Ok("service already absent".to_string());
        }
        CoreServiceState::Running | CoreServiceState::StartPending | CoreServiceState::Paused => {
            let _ = stop();
        }
        _ => {}
    }
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
        let name_w = to_wide(SERVICE_NAME);
        let svc = match OpenServiceW(scm, PCWSTR(name_w.as_ptr()), DELETE.0) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(format!("OpenServiceW failed: {e}"));
            }
        };
        let res = DeleteService(svc);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res.map_err(|e| format!("DeleteService failed: {e}"))?;
    }
    Ok("✓ Service ShieldGhitaCore uninstalled".to_string())
}

#[cfg(not(windows))]
pub fn uninstall() -> Result<String, String> {
    Err("service unsupported on this OS".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_parsing_all_states() {
        assert_eq!(
            state_from_sc_output(
                0,
                "SERVICE_NAME: ShieldGhitaCore\r\n        STATE              : 4  RUNNING\r\n"
            ),
            CoreServiceState::Running
        );
        assert_eq!(
            state_from_sc_output(0, "STATE : 1  STOPPED"),
            CoreServiceState::Stopped
        );
        assert_eq!(
            state_from_sc_output(0, "STATE : 2  START_PENDING"),
            CoreServiceState::StartPending
        );
        assert_eq!(
            state_from_sc_output(0, "STATE : 3  STOP_PENDING"),
            CoreServiceState::StopPending
        );
        assert_eq!(
            state_from_sc_output(0, "STATE : 7  PAUSED"),
            CoreServiceState::Paused
        );
    }

    #[test]
    fn test_state_parsing_not_installed_and_unknown() {
        assert_eq!(
            state_from_sc_output(1060, ""),
            CoreServiceState::NotInstalled
        );
        assert_eq!(state_from_sc_output(1, "weird"), CoreServiceState::Unknown);
    }
}
