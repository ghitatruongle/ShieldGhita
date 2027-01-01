use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::time::{Instant, SystemTime};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProcessAccess {
    #[default]
    Accessible,
    ProtectedOrSystem,
    ExitedOrUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SignerTrust {
    MicrosoftSigned,
    SignedValid,
    Unsigned,
    InvalidOrTampered,
    #[default]
    UnknownAccessDenied,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LogicalCoreMetric {
    pub core_index: usize,
    pub physical_core: usize,
    pub efficiency_class: u8,
    pub usage_pct: f32,
    pub kernel_pct: f32,
    pub user_pct: f32,
    pub current_mhz: u32,
    pub max_mhz: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CpuProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub create_time_100ns: u64,
    pub name: String,
    pub exe_path: String,
    pub access: ProcessAccess,
    pub signer: SignerTrust,
    pub has_visible_window: bool,
    pub is_foreground: bool,
    pub threads: u32,
    pub handles: u32,
    pub write_bytes: u64,
    pub cpu_pct: f32,
    pub anomaly_score: u32,
    pub anomaly_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CpuMapSnapshot {
    pub logical_cores: usize,
    pub physical_cores: usize,
    pub total_cpu_pct: f32,
    pub avg_mhz: u32,
    pub per_core: Vec<LogicalCoreMetric>,
    pub total_processes: usize,
    pub protected_or_system_count: usize,
    pub top_anomaly_score: u32,
    pub processes: Vec<CpuProcessEntry>,
}

#[cfg(windows)]
#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        system_information_class: i32,
        system_information: *mut std::ffi::c_void,
        system_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SystemProcessorPerformanceInfo {
    idle_time: i64,
    kernel_time: i64,
    user_time: i64,
    dpc_time: i64,
    interrupt_time: i64,
    interrupt_count: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessorPowerInfo {
    number: u32,
    max_mhz: u32,
    current_mhz: u32,
    mhz_limit: u32,
    max_idle_state: u32,
    current_idle_state: u32,
}

pub struct CpuMapEngine {
    logical_cores: usize,
    physical_cores: usize,
    core_topology: Vec<(usize, u8)>,
    prev_core_perf: Vec<SystemProcessorPerformanceInfo>,
    prev_proc_times: HashMap<(u32, u64), u64>,
    prev_sample_at: Option<Instant>,
    trust_cache: HashMap<(String, u64), SignerTrust>,
}

impl CpuMapEngine {
    pub fn new() -> Self {
        let (logical_cores, physical_cores, core_topology) = detect_topology();
        let prev_core_perf = query_per_core_perf(logical_cores);
        Self {
            logical_cores,
            physical_cores,
            core_topology,
            prev_core_perf,
            prev_proc_times: HashMap::new(),
            prev_sample_at: None,
            trust_cache: HashMap::new(),
        }
    }

    pub fn sample(&mut self) -> CpuMapSnapshot {
        let now = Instant::now();
        let elapsed_100ns = self
            .prev_sample_at
            .map(|t| (t.elapsed().as_nanos() / 100) as f64)
            .unwrap_or(0.0);
        let cur_perf = query_per_core_perf(self.logical_cores);
        let mhz = query_per_core_mhz(self.logical_cores);

        let mut per_core = Vec::with_capacity(self.logical_cores);
        let mut total_usage = 0.0f32;
        let mut mhz_sum = 0u64;
        let mut mhz_cnt = 0u64;

        for idx in 0..self.logical_cores {
            let (phys_core, eff_class) =
                self.core_topology.get(idx).copied().unwrap_or((idx / 2, 0));
            let (cur_mhz, max_mhz) = mhz.get(idx).copied().unwrap_or((0, 0));
            if cur_mhz > 0 {
                mhz_sum += cur_mhz as u64;
                mhz_cnt += 1;
            }
            let (mut usage, mut kpct, mut upct) = (0.0f32, 0.0f32, 0.0f32);
            if let (Some(prev), Some(cur)) = (self.prev_core_perf.get(idx), cur_perf.get(idx)) {
                let d_idle = cur.idle_time.saturating_sub(prev.idle_time).max(0) as f64;
                let d_kernel = cur.kernel_time.saturating_sub(prev.kernel_time).max(0) as f64;
                let d_user = cur.user_time.saturating_sub(prev.user_time).max(0) as f64;
                let total = d_kernel + d_user;
                if total > 0.0 {
                    let active_kernel = (d_kernel - d_idle).max(0.0);
                    let active = active_kernel + d_user;
                    usage = ((active / total) * 100.0).clamp(0.0, 100.0) as f32;
                    kpct = ((active_kernel / total) * 100.0).clamp(0.0, 100.0) as f32;
                    upct = ((d_user / total) * 100.0).clamp(0.0, 100.0) as f32;
                }
            }
            total_usage += usage;
            per_core.push(LogicalCoreMetric {
                core_index: idx,
                physical_core: phys_core,
                efficiency_class: eff_class,
                usage_pct: usage,
                kernel_pct: kpct,
                user_pct: upct,
                current_mhz: cur_mhz,
                max_mhz,
            });
        }
        self.prev_core_perf = cur_perf;

        let visible_pids = visible_window_pids();
        let fg_pid = foreground_pid();
        let raw_procs = query_system_processes();
        let total_processes = raw_procs.len();
        let mut protected_count = 0usize;
        let mut next_times = HashMap::with_capacity(raw_procs.len());
        let mut entries = Vec::with_capacity(raw_procs.len());
        let denom = elapsed_100ns * (self.logical_cores.max(1) as f64);

        for rp in raw_procs {
            let key = (rp.pid, rp.create_time_100ns);
            let cpu_pct = if denom > 0.0 {
                if let Some(prev_t) = self.prev_proc_times.get(&key) {
                    let delta = rp.cpu_time_100ns.saturating_sub(*prev_t) as f64;
                    ((delta / denom) * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                }
            } else {
                0.0
            };
            next_times.insert(key, rp.cpu_time_100ns);

            let (access, exe_path) = inspect_process_access(rp.pid);
            if access == ProcessAccess::ProtectedOrSystem {
                protected_count += 1;
            }
            if rp.pid == 0 {
                continue;
            }
            let lower_name = rp.name.to_ascii_lowercase();
            let signer = if access != ProcessAccess::Accessible || exe_path.is_empty() {
                SignerTrust::UnknownAccessDenied
            } else if cpu_pct >= 1.0
                || visible_pids.contains(&rp.pid)
                || is_known_system_name(&lower_name)
            {
                self.cached_trust(&exe_path)
            } else {
                SignerTrust::UnknownAccessDenied
            };

            entries.push(CpuProcessEntry {
                pid: rp.pid,
                ppid: rp.ppid,
                create_time_100ns: rp.create_time_100ns,
                name: rp.name,
                exe_path,
                access,
                signer,
                has_visible_window: visible_pids.contains(&rp.pid),
                is_foreground: fg_pid == Some(rp.pid),
                threads: rp.threads,
                handles: rp.handles,
                write_bytes: rp.write_bytes,
                cpu_pct,
                anomaly_score: 0,
                anomaly_reasons: Vec::new(),
            });
        }

        self.prev_proc_times = next_times;
        self.prev_sample_at = Some(now);

        entries.sort_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.threads.cmp(&a.threads))
        });

        let total_cpu_pct = if self.logical_cores > 0 {
            (total_usage / self.logical_cores as f32).clamp(0.0, 100.0)
        } else {
            0.0
        };
        let avg_mhz = mhz_sum.checked_div(mhz_cnt).unwrap_or(0) as u32;

        CpuMapSnapshot {
            logical_cores: self.logical_cores,
            physical_cores: self.physical_cores,
            total_cpu_pct,
            avg_mhz,
            per_core,
            total_processes,
            protected_or_system_count: protected_count,
            top_anomaly_score: 0,
            processes: entries,
        }
    }

    fn cached_trust(&mut self, exe_path: &str) -> SignerTrust {
        let mtime = std::fs::metadata(exe_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let key = (exe_path.to_ascii_lowercase(), mtime);
        if let Some(cached) = self.trust_cache.get(&key) {
            return *cached;
        }
        if self.trust_cache.len() > 2048 {
            self.trust_cache.clear();
        }
        let trust = verify_authenticode_trust(exe_path);
        self.trust_cache.insert(key, trust);
        trust
    }
}

struct RawProc {
    pid: u32,
    ppid: u32,
    create_time_100ns: u64,
    cpu_time_100ns: u64,
    name: String,
    threads: u32,
    handles: u32,
    write_bytes: u64,
}

#[cfg(windows)]
fn detect_topology() -> (usize, usize, Vec<(usize, u8)>) {
    use windows::Win32::System::SystemInformation::{
        GetLogicalProcessorInformationEx, GetSystemInfo, RelationProcessorCore, SYSTEM_INFO,
        SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
    };

    let mut si = SYSTEM_INFO::default();
    unsafe { GetSystemInfo(&mut si) };
    let logical = (si.dwNumberOfProcessors as usize).max(1);
    let mut map = vec![(0usize, 0u8); logical];
    let mut physical = 0usize;

    let mut len = 0u32;
    unsafe {
        let _ = GetLogicalProcessorInformationEx(RelationProcessorCore, None, &mut len);
    }
    if len > 0 {
        let mut buf = vec![0u8; len as usize];
        if unsafe {
            GetLogicalProcessorInformationEx(
                RelationProcessorCore,
                Some(buf.as_mut_ptr() as *mut SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX),
                &mut len,
            )
        }
        .is_ok()
        {
            let mut offset = 0usize;
            while offset + 8 <= len as usize {
                let info = unsafe {
                    &*(buf.as_ptr().add(offset) as *const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)
                };
                if info.Size == 0 {
                    break;
                }
                if info.Relationship == RelationProcessorCore {
                    let proc_rel = unsafe { &info.Anonymous.Processor };
                    let eff = proc_rel.EfficiencyClass;
                    let group_count = proc_rel.GroupCount as usize;
                    for g in 0..group_count {
                        let gm = unsafe { *proc_rel.GroupMask.as_ptr().add(g) };
                        let mask = gm.Mask;
                        for bit in 0..64 {
                            if (mask & (1usize << bit)) != 0 {
                                let idx = gm.Group as usize * 64 + bit;
                                if idx < map.len() {
                                    map[idx] = (physical, eff);
                                }
                            }
                        }
                    }
                    physical += 1;
                }
                offset += info.Size as usize;
            }
        }
    }
    if physical == 0 {
        physical = logical;
        for (i, slot) in map.iter_mut().enumerate() {
            *slot = (i, 0);
        }
    }
    (logical, physical, map)
}

#[cfg(not(windows))]
fn detect_topology() -> (usize, usize, Vec<(usize, u8)>) {
    (1, 1, vec![(0, 0)])
}

#[cfg(windows)]
fn query_per_core_perf(cores: usize) -> Vec<SystemProcessorPerformanceInfo> {
    let mut buf = vec![SystemProcessorPerformanceInfo::default(); cores];
    let len = (buf.len() * std::mem::size_of::<SystemProcessorPerformanceInfo>()) as u32;
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQuerySystemInformation(
            8,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            len,
            &mut ret_len,
        )
    };
    if status != 0 {
        return Vec::new();
    }
    let count = (ret_len as usize) / std::mem::size_of::<SystemProcessorPerformanceInfo>();
    buf.truncate(count);
    buf
}

#[cfg(not(windows))]
fn query_per_core_perf(_cores: usize) -> Vec<SystemProcessorPerformanceInfo> {
    Vec::new()
}

#[cfg(windows)]
fn query_per_core_mhz(cores: usize) -> Vec<(u32, u32)> {
    use windows::Win32::System::Power::{CallNtPowerInformation, ProcessorInformation};
    let mut buf = vec![ProcessorPowerInfo::default(); cores];
    let out_len = (buf.len() * std::mem::size_of::<ProcessorPowerInfo>()) as u32;
    let st = unsafe {
        CallNtPowerInformation(
            ProcessorInformation,
            None,
            0,
            Some(buf.as_mut_ptr() as *mut std::ffi::c_void),
            out_len,
        )
    };
    if st.0 != 0 {
        return vec![(0, 0); cores];
    }
    buf.into_iter()
        .map(|p| (p.current_mhz, p.max_mhz))
        .collect()
}

#[cfg(not(windows))]
fn query_per_core_mhz(_cores: usize) -> Vec<(u32, u32)> {
    Vec::new()
}

#[cfg(windows)]
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[cfg(windows)]
#[repr(C)]
struct SystemProcessInfoHeader {
    next_entry_offset: u32,
    number_of_threads: u32,
    working_set_private_size: i64,
    hard_fault_count: u32,
    number_of_threads_high_watermark: u32,
    cycle_time: u64,
    create_time: i64,
    user_time: i64,
    kernel_time: i64,
    image_name: UnicodeString,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
    handle_count: u32,
    session_id: u32,
    unique_process_key: usize,
    peak_virtual_size: usize,
    virtual_size: usize,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_page_count: usize,
    read_operation_count: i64,
    write_operation_count: i64,
    other_operation_count: i64,
    read_transfer_count: i64,
    write_transfer_count: i64,
    other_transfer_count: i64,
}

#[cfg(windows)]
fn query_system_processes() -> Vec<RawProc> {
    let mut size: usize = 512 * 1024;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let mut ret_len = 0u32;
    let mut ok = false;
    for _ in 0..5 {
        let byte_len = (buf.len() * 8) as u32;
        let status = unsafe {
            NtQuerySystemInformation(5, buf.as_mut_ptr() as *mut _, byte_len, &mut ret_len)
        };
        if status == 0 {
            ok = true;
            break;
        }
        if status as u32 == 0xC000_0004 {
            size = (ret_len as usize).saturating_add(128 * 1024);
            buf.resize(size.div_ceil(8), 0);
            continue;
        }
        break;
    }
    if !ok {
        return Vec::new();
    }
    let mut out = Vec::new();
    let base = buf.as_ptr() as *const u8;
    let mut offset = 0usize;
    let total_bytes = buf.len() * 8;
    while offset + std::mem::size_of::<SystemProcessInfoHeader>() <= total_bytes {
        let info = unsafe { &*(base.add(offset) as *const SystemProcessInfoHeader) };
        let pid = info.unique_process_id as u32;
        let name = if pid == 0 {
            "System Idle Process".to_string()
        } else if !info.image_name.buffer.is_null() && info.image_name.length > 0 {
            let chars = (info.image_name.length as usize) / 2;
            unsafe {
                String::from_utf16_lossy(std::slice::from_raw_parts(info.image_name.buffer, chars))
            }
        } else if pid == 4 {
            "System".to_string()
        } else {
            format!("PID {pid}")
        };
        let cpu_time = info.user_time.max(0) as u64 + info.kernel_time.max(0) as u64;
        out.push(RawProc {
            pid,
            ppid: info.inherited_from_unique_process_id as u32,
            create_time_100ns: info.create_time.max(0) as u64,
            cpu_time_100ns: cpu_time,
            name,
            threads: info.number_of_threads,
            handles: info.handle_count,
            write_bytes: info.write_transfer_count.max(0) as u64,
        });
        if info.next_entry_offset == 0 {
            break;
        }
        offset = offset.saturating_add(info.next_entry_offset as usize);
    }
    out
}

#[cfg(not(windows))]
fn query_system_processes() -> Vec<RawProc> {
    Vec::new()
}

#[cfg(windows)]
fn inspect_process_access(pid: u32) -> (ProcessAccess, String) {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED};
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 || pid == 4 {
        return (ProcessAccess::ProtectedOrSystem, String::new());
    }
    match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => {
            let mut pbuf = vec![0u16; 512];
            let mut plen = pbuf.len() as u32;
            let exe = if unsafe {
                QueryFullProcessImageNameW(
                    h,
                    PROCESS_NAME_WIN32,
                    PWSTR(pbuf.as_mut_ptr()),
                    &mut plen,
                )
            }
            .is_ok()
            {
                String::from_utf16_lossy(&pbuf[..plen as usize])
            } else {
                String::new()
            };
            unsafe {
                let _ = CloseHandle(h);
            }
            (ProcessAccess::Accessible, exe)
        }
        Err(e) => {
            if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                (ProcessAccess::ProtectedOrSystem, String::new())
            } else {
                (ProcessAccess::ExitedOrUnavailable, String::new())
            }
        }
    }
}

#[cfg(not(windows))]
fn inspect_process_access(_pid: u32) -> (ProcessAccess, String) {
    (ProcessAccess::ExitedOrUnavailable, String::new())
}

#[cfg(windows)]
fn visible_window_pids() -> HashSet<u32> {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
    };
    unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd).as_bool() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != 0 {
                let set = &mut *(lparam.0 as *mut HashSet<u32>);
                set.insert(pid);
            }
        }
        BOOL(1)
    }
    let mut set = HashSet::new();
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(&mut set as *mut _ as isize));
    }
    set
}

#[cfg(not(windows))]
fn visible_window_pids() -> HashSet<u32> {
    HashSet::new()
}

#[cfg(windows)]
fn foreground_pid() -> Option<u32> {
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
    let hwnd = unsafe { GetForegroundWindow() };
    if hwnd.0.is_null() {
        return None;
    }
    let mut pid = 0u32;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
    }
    (pid != 0).then_some(pid)
}

#[cfg(not(windows))]
fn foreground_pid() -> Option<u32> {
    None
}

pub fn is_known_system_name(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "svchost.exe"
            | "csrss.exe"
            | "lsass.exe"
            | "dwm.exe"
            | "services.exe"
            | "smss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "sihost.exe"
            | "fontdrvhost.exe"
            | "msmpeng.exe"
            | "nissrv.exe"
            | "securityhealthservice.exe"
    )
}

#[cfg(windows)]
fn is_microsoft_system_path(lower: &str) -> bool {
    lower.contains("\\windows\\system32\\")
        || lower.contains("\\windows\\syswow64\\")
        || lower.contains("\\windows\\explorer.exe")
        || lower.contains("\\program files\\windows defender\\")
        || lower.contains("\\programdata\\microsoft\\windows defender\\")
}

#[cfg(windows)]
#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

#[cfg(windows)]
type CryptCatAcquireCtxFn =
    unsafe extern "system" fn(*mut isize, *const std::ffi::c_void, u32) -> i32;
#[cfg(windows)]
type CryptCatReleaseCtxFn = unsafe extern "system" fn(isize, u32) -> i32;
#[cfg(windows)]
type CryptCatCalcHashFn =
    unsafe extern "system" fn(windows::Win32::Foundation::HANDLE, *mut u32, *mut u8, u32) -> i32;
#[cfg(windows)]
type CryptCatEnumFn = unsafe extern "system" fn(isize, *const u8, u32, u32, *mut isize) -> isize;
#[cfg(windows)]
type CryptCatInfoFn = unsafe extern "system" fn(isize, *mut CatalogInfo, u32) -> i32;
#[cfg(windows)]
type CryptCatReleaseCatFn = unsafe extern "system" fn(isize, isize, u32) -> i32;

#[cfg(windows)]
struct CatAdminApi {
    acquire: CryptCatAcquireCtxFn,
    release: CryptCatReleaseCtxFn,
    calc_hash: CryptCatCalcHashFn,
    enum_cat: CryptCatEnumFn,
    cat_info: CryptCatInfoFn,
    release_cat: CryptCatReleaseCatFn,
}

#[cfg(windows)]
fn cat_admin_api() -> Option<&'static CatAdminApi> {
    use std::sync::OnceLock;
    use windows::core::{PCSTR, PCWSTR};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    static API: OnceLock<Option<CatAdminApi>> = OnceLock::new();
    API.get_or_init(|| {
        let name: Vec<u16> = "wintrust.dll\0".encode_utf16().collect();
        let module = unsafe { LoadLibraryW(PCWSTR(name.as_ptr())).ok()? };
        let sym = |s: &[u8]| unsafe { GetProcAddress(module, PCSTR(s.as_ptr())) };
        Some(CatAdminApi {
            acquire: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CryptCatAcquireCtxFn>(
                    sym(b"CryptCATAdminAcquireContext\0")?,
                )
            },
            release: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CryptCatReleaseCtxFn>(
                    sym(b"CryptCATAdminReleaseContext\0")?,
                )
            },
            calc_hash: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CryptCatCalcHashFn>(
                    sym(b"CryptCATAdminCalcHashFromFileHandle\0")?,
                )
            },
            enum_cat: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CryptCatEnumFn>(sym(
                    b"CryptCATAdminEnumCatalogFromHash\0",
                )?)
            },
            cat_info: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CryptCatInfoFn>(sym(
                    b"CryptCATCatalogInfoFromContext\0",
                )?)
            },
            release_cat: unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CryptCatReleaseCatFn>(
                    sym(b"CryptCATAdminReleaseCatalogContext\0")?,
                )
            },
        })
    })
    .as_ref()
}

#[cfg(windows)]
fn verify_file_signature_only(wide_path: &[u16]) -> i32 {
    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: Default::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND(std::ptr::null_mut()),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
    }
    status
}

#[cfg(windows)]
fn verify_catalog_trust(wide_path: &[u16]) -> Option<bool> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let api = cat_admin_api()?;
    let hfile = unsafe {
        CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .ok()?
    };
    let mut cat_admin: isize = 0;
    if unsafe { (api.acquire)(&mut cat_admin, std::ptr::null(), 0) } == 0 || cat_admin == 0 {
        unsafe {
            let _ = CloseHandle(hfile);
        }
        return None;
    }
    let mut hash_len: u32 = 0;
    let _ = unsafe { (api.calc_hash)(hfile, &mut hash_len, std::ptr::null_mut(), 0) };
    let mut verified = None;
    if hash_len > 0 && hash_len <= 128 {
        let mut hash = vec![0u8; hash_len as usize];
        if unsafe { (api.calc_hash)(hfile, &mut hash_len, hash.as_mut_ptr(), 0) } != 0 {
            let mut prev: isize = 0;
            let cat_ctx =
                unsafe { (api.enum_cat)(cat_admin, hash.as_ptr(), hash_len, 0, &mut prev) };
            if cat_ctx != 0 {
                let mut info = CatalogInfo {
                    cb_struct: std::mem::size_of::<CatalogInfo>() as u32,
                    wsz_catalog_file: [0u16; 260],
                };
                if unsafe { (api.cat_info)(cat_ctx, &mut info, 0) } != 0 {
                    let st = verify_file_signature_only(&info.wsz_catalog_file);
                    verified = Some(st == 0);
                }
                unsafe {
                    let _ = (api.release_cat)(cat_admin, cat_ctx, 0);
                }
            }
        }
    }
    unsafe {
        let _ = (api.release)(cat_admin, 0);
        let _ = CloseHandle(hfile);
    }
    verified
}

#[cfg(windows)]
pub fn verify_authenticode_trust(exe_path: &str) -> SignerTrust {
    const TRUST_E_NOSIGNATURE: i32 = 0x800B_0100u32 as i32;

    if exe_path.is_empty() {
        return SignerTrust::UnknownAccessDenied;
    }
    let wide: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    let status = verify_file_signature_only(&wide);
    let lower = exe_path.to_ascii_lowercase();

    if status == 0 {
        if is_microsoft_system_path(&lower) {
            SignerTrust::MicrosoftSigned
        } else {
            SignerTrust::SignedValid
        }
    } else if status == TRUST_E_NOSIGNATURE {
        match verify_catalog_trust(&wide) {
            Some(true) => {
                if is_microsoft_system_path(&lower) {
                    SignerTrust::MicrosoftSigned
                } else {
                    SignerTrust::SignedValid
                }
            }
            Some(false) => SignerTrust::InvalidOrTampered,
            None => SignerTrust::Unsigned,
        }
    } else {
        SignerTrust::InvalidOrTampered
    }
}

#[cfg(not(windows))]
pub fn verify_authenticode_trust(_exe_path: &str) -> SignerTrust {
    SignerTrust::UnknownAccessDenied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn test_windows_system_binary_catalog_verified() {
        let path = r"C:\Windows\System32\notepad.exe";
        if std::path::Path::new(path).exists() {
            let trust = verify_authenticode_trust(path);
            assert_eq!(trust, SignerTrust::MicrosoftSigned);
        }
    }
}
