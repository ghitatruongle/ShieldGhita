use crate::modules::service::pipe::{token_path, PIPE_NAME};
use crate::modules::service::protocol::{
    encode_frame, CoreRequest, CoreResponse, CoreSnapshot, MAX_FRAME_BYTES,
};
use std::sync::Mutex;
use std::time::{Duration, Instant};

static IPC_ERRORS: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn record_error(message: String) {
    if let Ok(mut errors) = IPC_ERRORS.lock() {
        errors.push(message);
        if errors.len() > 5 {
            let excess = errors.len() - 5;
            errors.drain(..excess);
        }
    }
}

pub fn last_ipc_errors() -> Vec<String> {
    IPC_ERRORS
        .lock()
        .map(|errors| errors.clone())
        .unwrap_or_default()
}

pub struct CoreClient;

pub fn stored_token() -> String {
    std::fs::read_to_string(token_path())
        .map(|t| t.trim().to_string())
        .unwrap_or_default()
}

#[cfg(windows)]
struct OverlappedPipe {
    handle: windows::Win32::Foundation::HANDLE,
    event: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for OverlappedPipe {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.event);
            let _ = windows::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

#[cfg(windows)]
impl OverlappedPipe {
    fn open() -> Result<Self, String> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
        };
        use windows::Win32::System::Threading::CreateEventW;

        let wide: Vec<u16> = PIPE_NAME.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
        }
        .map_err(|_| "service pipe unavailable".to_string())?;
        let event = unsafe { CreateEventW(None, true, false, None) }.map_err(|e| {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(handle);
            }
            format!("CreateEventW: {e}")
        })?;
        Ok(Self { handle, event })
    }

    fn write_all(&self, data: &[u8], deadline: Instant) -> Result<(), String> {
        use windows::Win32::Foundation::{ERROR_IO_PENDING, WAIT_OBJECT_0};
        use windows::Win32::Storage::FileSystem::WriteFile;
        use windows::Win32::System::Threading::{ResetEvent, WaitForSingleObject};
        use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

        let mut offset = 0usize;
        while offset < data.len() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("ipc timeout".to_string());
            }
            let wait_ms = remaining.as_millis().min(u32::MAX as u128) as u32;
            unsafe {
                let _ = ResetEvent(self.event);
            }
            let mut ov = OVERLAPPED {
                hEvent: self.event,
                ..Default::default()
            };
            let mut written = 0u32;
            let res = unsafe {
                WriteFile(
                    self.handle,
                    Some(&data[offset..]),
                    Some(&mut written),
                    Some(&mut ov),
                )
            };
            if let Err(err) = res {
                if err.code().0 as u32 != ERROR_IO_PENDING.0 {
                    return Err(format!("pipe write: {err}"));
                }
                let wait = unsafe { WaitForSingleObject(self.event, wait_ms) };
                if wait != WAIT_OBJECT_0 {
                    unsafe {
                        let _ = CancelIoEx(self.handle, Some(&ov));
                        let mut dummy = 0u32;
                        let _ = GetOverlappedResult(self.handle, &ov, &mut dummy, true);
                    }
                    return Err("ipc timeout".to_string());
                }
                unsafe {
                    GetOverlappedResult(self.handle, &ov, &mut written, false)
                        .map_err(|e| format!("pipe write result: {e}"))?;
                }
            }
            if written == 0 {
                return Err("pipe closed".to_string());
            }
            offset += written as usize;
        }
        Ok(())
    }

    fn read_exact(&self, buf: &mut [u8], deadline: Instant) -> Result<(), String> {
        use windows::Win32::Foundation::{ERROR_IO_PENDING, WAIT_OBJECT_0};
        use windows::Win32::Storage::FileSystem::ReadFile;
        use windows::Win32::System::Threading::{ResetEvent, WaitForSingleObject};
        use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

        let mut offset = 0usize;
        while offset < buf.len() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("ipc timeout".to_string());
            }
            let wait_ms = remaining.as_millis().min(u32::MAX as u128) as u32;
            unsafe {
                let _ = ResetEvent(self.event);
            }
            let mut ov = OVERLAPPED {
                hEvent: self.event,
                ..Default::default()
            };
            let mut read = 0u32;
            let res = unsafe {
                ReadFile(
                    self.handle,
                    Some(&mut buf[offset..]),
                    Some(&mut read),
                    Some(&mut ov),
                )
            };
            if let Err(err) = res {
                if err.code().0 as u32 != ERROR_IO_PENDING.0 {
                    return Err("pipe closed".to_string());
                }
                let wait = unsafe { WaitForSingleObject(self.event, wait_ms) };
                if wait != WAIT_OBJECT_0 {
                    unsafe {
                        let _ = CancelIoEx(self.handle, Some(&ov));
                        let mut dummy = 0u32;
                        let _ = GetOverlappedResult(self.handle, &ov, &mut dummy, true);
                    }
                    return Err("ipc timeout".to_string());
                }
                unsafe {
                    GetOverlappedResult(self.handle, &ov, &mut read, false)
                        .map_err(|_| "pipe closed".to_string())?;
                }
            }
            if read == 0 {
                return Err("pipe closed".to_string());
            }
            offset += read as usize;
        }
        Ok(())
    }

    fn read_frame(&self, deadline: Instant) -> Result<CoreResponse, String> {
        let mut prefix = [0u8; 4];
        self.read_exact(&mut prefix, deadline)?;
        let len = u32::from_le_bytes(prefix);
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err("bad frame".to_string());
        }
        let mut buf = vec![0u8; len as usize];
        self.read_exact(&mut buf, deadline)?;
        serde_json::from_slice(&buf).map_err(|e| format!("decode: {e}"))
    }
}

#[cfg(windows)]
fn open_and_authenticate(deadline: Instant) -> Result<OverlappedPipe, String> {
    let pipe = OverlappedPipe::open().inspect_err(|_| {
        record_error("pipe unavailable".to_string());
    })?;
    let token = stored_token();
    if token.len() < 64 {
        record_error("no service token (app must run elevated)".to_string());
        return Err("no service token — app cần chạy với quyền Administrator".to_string());
    }
    let payload = serde_json::to_vec(&CoreRequest::Hello { token }).map_err(|e| e.to_string())?;
    let frame = encode_frame(&payload).map_err(|e| e.to_string())?;
    pipe.write_all(&frame, deadline)?;
    match pipe.read_frame(deadline)? {
        CoreResponse::Ok => Ok(pipe),
        CoreResponse::Err { code } => {
            record_error(format!("handshake rejected: {code}"));
            Err(format!("handshake rejected: {code}"))
        }
        _ => {
            record_error("unexpected handshake response".to_string());
            Err("unexpected handshake response".to_string())
        }
    }
}

#[cfg(windows)]
fn call_inner(request: CoreRequest, timeout: Duration) -> Result<CoreResponse, String> {
    let deadline = Instant::now() + timeout;
    let pipe = open_and_authenticate(deadline)?;
    let payload = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let frame = encode_frame(&payload).map_err(|e| e.to_string())?;
    pipe.write_all(&frame, deadline)?;
    pipe.read_frame(deadline).inspect_err(|e| {
        record_error(e.clone());
    })
}

#[cfg(not(windows))]
fn call_inner(_request: CoreRequest, _timeout: Duration) -> Result<CoreResponse, String> {
    Err("service pipe unavailable".to_string())
}

impl CoreClient {
    pub fn call(request: CoreRequest, timeout: Duration) -> Result<CoreResponse, String> {
        call_inner(request, timeout)
    }

    pub fn handshake(timeout: Duration) -> Result<(), String> {
        #[cfg(windows)]
        {
            open_and_authenticate(Instant::now() + timeout).map(|_| ())
        }
        #[cfg(not(windows))]
        {
            let _ = timeout;
            Err("service pipe unavailable".to_string())
        }
    }

    pub fn snapshot(tab: i32, known_hash: u64, timeout: Duration) -> Result<CoreSnapshot, String> {
        match Self::call(CoreRequest::Snapshot { tab, known_hash }, timeout)? {
            CoreResponse::Snapshot(snap) => Ok(*snap),
            CoreResponse::Err { code } => Err(code),
            _ => Err("unexpected snapshot response".to_string()),
        }
    }

    pub fn send(request: CoreRequest, timeout: Duration) -> Result<(), String> {
        match Self::call(request, timeout)? {
            CoreResponse::Ok => Ok(()),
            CoreResponse::Err { code } => Err(code),
            _ => Err("unexpected response".to_string()),
        }
    }
}
