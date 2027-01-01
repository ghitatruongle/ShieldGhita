use super::cpu_map::{CpuProcessEntry, ProcessAccess, SignerTrust};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuAdapterInfo {
    pub index: usize,
    pub description: String,
    pub vendor_id: u32,
    pub vendor_name: String,
    pub device_id: u32,
    pub luid_hex: String,
    pub is_software: bool,
    pub is_discrete: bool,
    pub dedicated_vram_total_mb: f32,
    pub shared_mem_total_mb: f32,
    pub local_vram_used_mb: f32,
    pub local_vram_budget_mb: f32,
    pub shared_mem_used_mb: f32,
    pub total_util_pct: f32,
    pub compute_util_pct: f32,
    pub d3d_util_pct: f32,
    pub temp_c: Option<f32>,
    pub power_w: Option<f32>,
    pub fan_pct: Option<f32>,
    pub clock_mhz: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuProcessEntry {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub adapter_luid: String,
    pub adapter_name: String,
    pub access: ProcessAccess,
    pub signer: SignerTrust,
    pub has_visible_window: bool,
    pub is_foreground: bool,
    pub eng_3d_pct: f32,
    pub eng_compute_pct: f32,
    pub eng_copy_pct: f32,
    pub eng_video_decode_pct: f32,
    pub eng_other_pct: f32,
    pub local_vram_mb: f32,
    pub shared_mem_mb: f32,
    pub anomaly_score: u32,
    pub anomaly_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuMapSnapshot {
    pub adapters: Vec<GpuAdapterInfo>,
    pub processes: Vec<GpuProcessEntry>,
    pub top_anomaly_score: u32,
    pub nvml_available: bool,
}

#[derive(Default)]
struct PdhGpuProcStat {
    eng_3d_pct: f32,
    eng_compute_pct: f32,
    eng_copy_pct: f32,
    eng_vdec_pct: f32,
    eng_other_pct: f32,
    local_vram_mb: f32,
    shared_mem_mb: f32,
}

pub struct GpuMapEngine {
    #[cfg(windows)]
    pdh_query: isize,
    #[cfg(windows)]
    c_engine: isize,
    #[cfg(windows)]
    c_local_mem: isize,
    #[cfg(windows)]
    c_shared_mem: isize,
    #[cfg(windows)]
    c_adapter_mem: isize,
    #[cfg(windows)]
    nvml: Option<NvmlHandle>,
}

impl GpuMapEngine {
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            let (pdh_query, c_engine, c_local_mem, c_shared_mem, c_adapter_mem) = init_pdh();
            let nvml = NvmlHandle::load();
            Self {
                pdh_query,
                c_engine,
                c_local_mem,
                c_shared_mem,
                c_adapter_mem,
                nvml,
            }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }

    pub fn sample(&mut self, cpu_procs: &[CpuProcessEntry]) -> GpuMapSnapshot {
        let mut adapters = collect_dxgi_adapters();
        let mut nvml_available = false;
        let mut nvml_mem_mb: Option<f32> = None;

        #[cfg(windows)]
        if let Some(ref nvml) = self.nvml {
            let readings = nvml.read_all();
            if !readings.is_empty() {
                nvml_available = true;
                for adapter in adapters.iter_mut() {
                    if adapter.vendor_id == 0x10DE {
                        if let Some(r) = readings.first() {
                            adapter.temp_c = r.temp_c;
                            adapter.power_w = r.power_w;
                            adapter.fan_pct = r.fan_pct;
                            adapter.clock_mhz = r.clock_mhz;
                            nvml_mem_mb = r.mem_used_mb;
                        }
                    }
                }
            }
        }

        let adapter_names: HashMap<String, String> = adapters
            .iter()
            .map(|a| (a.luid_hex.clone(), a.description.clone()))
            .collect();
        let proc_map: HashMap<u32, &CpuProcessEntry> =
            cpu_procs.iter().map(|p| (p.pid, p)).collect();

        let (stats, adapter_vram_map) = self.collect_pdh();
        let mut processes = Vec::new();
        let mut adapter_totals: HashMap<String, (f32, f32, f32)> = HashMap::new();

        for ((pid, luid), st) in stats {
            let entry = adapter_totals
                .entry(luid.clone())
                .or_insert((0.0, 0.0, 0.0));
            entry.0 += st.eng_3d_pct;
            entry.1 += st.eng_compute_pct;
            entry.2 += st.local_vram_mb;

            let cpu_ref = proc_map.get(&pid).copied();
            let (name, exe_path, access, signer, has_visible_window, is_foreground) = match cpu_ref
            {
                Some(p) => (
                    p.name.clone(),
                    p.exe_path.clone(),
                    p.access,
                    p.signer,
                    p.has_visible_window,
                    p.is_foreground,
                ),
                None => (
                    format!("PID {pid}"),
                    String::new(),
                    if pid == 0 || pid == 4 {
                        ProcessAccess::ProtectedOrSystem
                    } else {
                        ProcessAccess::ExitedOrUnavailable
                    },
                    SignerTrust::UnknownAccessDenied,
                    false,
                    false,
                ),
            };
            let adapter_name = adapter_names
                .get(&luid)
                .cloned()
                .unwrap_or_else(|| luid.clone());
            processes.push(GpuProcessEntry {
                pid,
                name,
                exe_path,
                adapter_luid: luid,
                adapter_name,
                access,
                signer,
                has_visible_window,
                is_foreground,
                eng_3d_pct: st.eng_3d_pct.clamp(0.0, 100.0),
                eng_compute_pct: st.eng_compute_pct.clamp(0.0, 100.0),
                eng_copy_pct: st.eng_copy_pct.clamp(0.0, 100.0),
                eng_video_decode_pct: st.eng_vdec_pct.clamp(0.0, 100.0),
                eng_other_pct: st.eng_other_pct.clamp(0.0, 100.0),
                local_vram_mb: st.local_vram_mb,
                shared_mem_mb: st.shared_mem_mb,
                anomaly_score: 0,
                anomaly_reasons: Vec::new(),
            });
        }

        for adapter in adapters.iter_mut() {
            let proc_vram_sum =
                if let Some(&(d3d, comp, vsum)) = adapter_totals.get(&adapter.luid_hex) {
                    adapter.d3d_util_pct = d3d.clamp(0.0, 100.0);
                    adapter.compute_util_pct = comp.clamp(0.0, 100.0);
                    adapter.total_util_pct = d3d.max(comp).clamp(0.0, 100.0);
                    vsum
                } else {
                    0.0
                };
            let pdh_adapter_mb = adapter_vram_map
                .get(&adapter.luid_hex)
                .copied()
                .unwrap_or(0.0);
            let best_vram = if adapter.vendor_id == 0x10DE {
                nvml_mem_mb.unwrap_or(pdh_adapter_mb)
            } else if pdh_adapter_mb > 0.0 {
                pdh_adapter_mb
            } else {
                proc_vram_sum
            };
            adapter.local_vram_used_mb = best_vram.max(proc_vram_sum);
        }

        processes.sort_by(|a, b| {
            let ta = a.eng_compute_pct + a.eng_3d_pct + a.eng_copy_pct;
            let tb = b.eng_compute_pct + b.eng_3d_pct + b.eng_copy_pct;
            tb.partial_cmp(&ta)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    b.local_vram_mb
                        .partial_cmp(&a.local_vram_mb)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        GpuMapSnapshot {
            adapters,
            processes,
            top_anomaly_score: 0,
            nvml_available,
        }
    }

    #[cfg(windows)]
    fn collect_pdh(&self) -> (HashMap<(u32, String), PdhGpuProcStat>, HashMap<String, f32>) {
        use windows::Win32::System::Performance::PdhCollectQueryData;
        let mut map: HashMap<(u32, String), PdhGpuProcStat> = HashMap::new();
        let mut adapter_mem: HashMap<String, f32> = HashMap::new();
        if self.pdh_query == 0 {
            return (map, adapter_mem);
        }
        if unsafe { PdhCollectQueryData(self.pdh_query) } != 0 {
            return (map, adapter_mem);
        }
        for (name, val) in read_pdh_array(self.c_engine) {
            if val <= 0.05 {
                continue;
            }
            let (Some(pid), Some(luid), engtype) = parse_pdh_instance(&name) else {
                continue;
            };
            let entry = map.entry((pid, luid)).or_default();
            match engtype.as_deref().unwrap_or("Other") {
                "Compute" | "Cuda" => entry.eng_compute_pct += val as f32,
                "3D" => entry.eng_3d_pct += val as f32,
                "Copy" => entry.eng_copy_pct += val as f32,
                "VideoDecode" => entry.eng_vdec_pct += val as f32,
                _ => entry.eng_other_pct += val as f32,
            }
        }
        for (name, val) in read_pdh_array(self.c_local_mem) {
            if val <= 0.0 {
                continue;
            }
            let (Some(pid), Some(luid), _) = parse_pdh_instance(&name) else {
                continue;
            };
            let entry = map.entry((pid, luid)).or_default();
            entry.local_vram_mb += (val / (1024.0 * 1024.0)) as f32;
        }
        for (name, val) in read_pdh_array(self.c_shared_mem) {
            if val <= 0.0 {
                continue;
            }
            let (Some(pid), Some(luid), _) = parse_pdh_instance(&name) else {
                continue;
            };
            let entry = map.entry((pid, luid)).or_default();
            entry.shared_mem_mb += (val / (1024.0 * 1024.0)) as f32;
        }
        for (name, val) in read_pdh_array(self.c_adapter_mem) {
            if val <= 0.0 {
                continue;
            }
            let (_, Some(luid), _) = parse_pdh_instance(&name) else {
                continue;
            };
            *adapter_mem.entry(luid).or_insert(0.0) += (val / (1024.0 * 1024.0)) as f32;
        }
        (map, adapter_mem)
    }

    #[cfg(not(windows))]
    fn collect_pdh(&self) -> (HashMap<(u32, String), PdhGpuProcStat>, HashMap<String, f32>) {
        (HashMap::new(), HashMap::new())
    }
}

#[cfg(windows)]
impl Drop for GpuMapEngine {
    fn drop(&mut self) {
        if self.pdh_query != 0 {
            unsafe {
                let _ = windows::Win32::System::Performance::PdhCloseQuery(self.pdh_query);
            }
        }
    }
}

#[cfg(windows)]
fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn init_pdh() -> (isize, isize, isize, isize, isize) {
    use windows::core::PCWSTR;
    use windows::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCollectQueryData, PdhOpenQueryW,
    };
    let mut q: isize = 0;
    if unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut q) } != 0 {
        return (0, 0, 0, 0, 0);
    }
    let mut c_eng: isize = 0;
    let mut c_local: isize = 0;
    let mut c_shared: isize = 0;
    let mut c_adapter: isize = 0;
    let p_eng = wide_null("\\GPU Engine(*)\\Utilization Percentage");
    let p_local = wide_null("\\GPU Process Memory(*)\\Dedicated Usage");
    let p_shared = wide_null("\\GPU Process Memory(*)\\Shared Usage");
    let p_adapter = wide_null("\\GPU Adapter Memory(*)\\Dedicated Usage");
    unsafe {
        let _ = PdhAddEnglishCounterW(q, PCWSTR(p_eng.as_ptr()), 0, &mut c_eng);
        let _ = PdhAddEnglishCounterW(q, PCWSTR(p_local.as_ptr()), 0, &mut c_local);
        let _ = PdhAddEnglishCounterW(q, PCWSTR(p_shared.as_ptr()), 0, &mut c_shared);
        let _ = PdhAddEnglishCounterW(q, PCWSTR(p_adapter.as_ptr()), 0, &mut c_adapter);
        let _ = PdhCollectQueryData(q);
    }
    (q, c_eng, c_local, c_shared, c_adapter)
}

#[cfg(windows)]
fn read_pdh_array(counter: isize) -> Vec<(String, f64)> {
    use windows::Win32::System::Performance::{
        PdhGetFormattedCounterArrayW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE,
    };
    const PDH_MORE_DATA: u32 = 0x8000_07D2;
    if counter == 0 {
        return Vec::new();
    }
    let mut buf_size = 0u32;
    let mut item_count = 0u32;
    let st = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut buf_size,
            &mut item_count,
            None,
        )
    };
    if st != PDH_MORE_DATA || buf_size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; buf_size as usize];
    let st2 = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut buf_size,
            &mut item_count,
            Some(buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W),
        )
    };
    if st2 != 0 {
        return Vec::new();
    }
    let items = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr() as *const PDH_FMT_COUNTERVALUE_ITEM_W,
            item_count as usize,
        )
    };
    let mut out = Vec::with_capacity(items.len());
    for it in items {
        if !it.szName.is_null() {
            let name = unsafe { it.szName.to_string().unwrap_or_default() };
            let val = unsafe { it.FmtValue.Anonymous.doubleValue };
            out.push((name, val));
        }
    }
    out
}

pub fn parse_pdh_instance(inst: &str) -> (Option<u32>, Option<String>, Option<String>) {
    let mut pid = None;
    let mut luid = None;
    let mut engtype = None;
    if let Some(rest) = inst.strip_prefix("pid_") {
        if let Some((p, _)) = rest.split_once('_') {
            pid = p.parse::<u32>().ok();
        }
    }
    if let Some(idx) = inst.find("luid_") {
        let after = &inst[idx + 5..];
        let parts: Vec<&str> = after.split('_').collect();
        if parts.len() >= 2 {
            luid = Some(format!(
                "{}_{}",
                parts[0].to_uppercase().replace("0X", "0x"),
                parts[1].to_uppercase().replace("0X", "0x")
            ));
        }
    }
    if let Some(idx) = inst.find("engtype_") {
        engtype = Some(inst[idx + 8..].to_string());
    }
    (pid, luid, engtype)
}

#[cfg(windows)]
fn collect_dxgi_adapters() -> Vec<GpuAdapterInfo> {
    use windows::core::Interface;
    use windows::Win32::Graphics::Dxgi::{
        CreateDXGIFactory1, IDXGIAdapter3, IDXGIFactory1, DXGI_ADAPTER_FLAG_SOFTWARE,
        DXGI_MEMORY_SEGMENT_GROUP_LOCAL, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL,
        DXGI_QUERY_VIDEO_MEMORY_INFO,
    };
    let mut out = Vec::new();
    let Ok(factory) = (unsafe { CreateDXGIFactory1::<IDXGIFactory1>() }) else {
        return out;
    };
    let mut idx = 0u32;
    while let Ok(adapter) = unsafe { factory.EnumAdapters1(idx) } {
        if let Ok(desc) = unsafe { adapter.GetDesc1() } {
            let nlen = desc
                .Description
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(desc.Description.len());
            let name = String::from_utf16_lossy(&desc.Description[..nlen]);
            let is_sw = (desc.Flags & (DXGI_ADAPTER_FLAG_SOFTWARE.0 as u32)) != 0;
            let (mut local_used, mut local_budget, mut shared_used) = (0.0f32, 0.0f32, 0.0f32);
            if let Ok(a3) = adapter.cast::<IDXGIAdapter3>() {
                let mut info_l = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                if unsafe {
                    a3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_LOCAL, &mut info_l)
                }
                .is_ok()
                {
                    local_used = info_l.CurrentUsage as f32 / (1024.0 * 1024.0);
                    local_budget = info_l.Budget as f32 / (1024.0 * 1024.0);
                }
                let mut info_nl = DXGI_QUERY_VIDEO_MEMORY_INFO::default();
                if unsafe {
                    a3.QueryVideoMemoryInfo(0, DXGI_MEMORY_SEGMENT_GROUP_NON_LOCAL, &mut info_nl)
                }
                .is_ok()
                {
                    shared_used = info_nl.CurrentUsage as f32 / (1024.0 * 1024.0);
                }
            }
            let ded_mb = desc.DedicatedVideoMemory as f32 / (1024.0 * 1024.0);
            let vendor_name = match desc.VendorId {
                0x10DE => "NVIDIA",
                0x1002 => "AMD",
                0x8086 => "Intel",
                0x1414 => "Microsoft",
                _ => "Unknown",
            }
            .to_string();
            let luid_hex = format!(
                "0x{:08X}_0x{:08X}",
                desc.AdapterLuid.HighPart as u32, desc.AdapterLuid.LowPart
            );
            out.push(GpuAdapterInfo {
                index: idx as usize,
                description: name,
                vendor_id: desc.VendorId,
                vendor_name,
                device_id: desc.DeviceId,
                luid_hex,
                is_software: is_sw,
                is_discrete: !is_sw && ded_mb >= 2048.0,
                dedicated_vram_total_mb: ded_mb,
                shared_mem_total_mb: desc.SharedSystemMemory as f32 / (1024.0 * 1024.0),
                local_vram_used_mb: local_used,
                local_vram_budget_mb: local_budget,
                shared_mem_used_mb: shared_used,
                ..Default::default()
            });
        }
        idx += 1;
    }
    out
}

#[cfg(not(windows))]
fn collect_dxgi_adapters() -> Vec<GpuAdapterInfo> {
    Vec::new()
}

#[cfg(windows)]
#[repr(C)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

#[cfg(windows)]
struct NvmlReading {
    temp_c: Option<f32>,
    power_w: Option<f32>,
    fan_pct: Option<f32>,
    clock_mhz: Option<u32>,
    mem_used_mb: Option<f32>,
}

#[cfg(windows)]
type NvmlInitFn = unsafe extern "C" fn() -> i32;
#[cfg(windows)]
type NvmlShutdownFn = unsafe extern "C" fn() -> i32;
#[cfg(windows)]
type NvmlGetCountFn = unsafe extern "C" fn(*mut u32) -> i32;
#[cfg(windows)]
type NvmlGetHandleFn = unsafe extern "C" fn(u32, *mut *mut std::ffi::c_void) -> i32;
#[cfg(windows)]
type NvmlGetTempFn = unsafe extern "C" fn(*mut std::ffi::c_void, u32, *mut u32) -> i32;
#[cfg(windows)]
type NvmlGetPowerFn = unsafe extern "C" fn(*mut std::ffi::c_void, *mut u32) -> i32;
#[cfg(windows)]
type NvmlGetFanFn = unsafe extern "C" fn(*mut std::ffi::c_void, *mut u32) -> i32;
#[cfg(windows)]
type NvmlGetClockFn = unsafe extern "C" fn(*mut std::ffi::c_void, u32, *mut u32) -> i32;
#[cfg(windows)]
type NvmlGetMemFn = unsafe extern "C" fn(*mut std::ffi::c_void, *mut NvmlMemory) -> i32;

#[cfg(windows)]
struct NvmlHandle {
    module: windows::Win32::Foundation::HMODULE,
    shutdown: Option<NvmlShutdownFn>,
    get_count: NvmlGetCountFn,
    get_handle: NvmlGetHandleFn,
    get_temp: Option<NvmlGetTempFn>,
    get_power: Option<NvmlGetPowerFn>,
    get_fan: Option<NvmlGetFanFn>,
    get_clock: Option<NvmlGetClockFn>,
    get_mem: Option<NvmlGetMemFn>,
}

#[cfg(windows)]
unsafe impl Send for NvmlHandle {}

#[cfg(windows)]
impl NvmlHandle {
    fn load() -> Option<Self> {
        use windows::core::{PCSTR, PCWSTR};
        use windows::Win32::Foundation::FreeLibrary;
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
        let lib_name = wide_null("nvml.dll");
        let module = unsafe { LoadLibraryW(PCWSTR(lib_name.as_ptr())).ok()? };
        let sym = |name: &[u8]| unsafe { GetProcAddress(module, PCSTR(name.as_ptr())) };
        let init: NvmlInitFn = unsafe { std::mem::transmute(sym(b"nvmlInit_v2\0")?) };
        if unsafe { init() } != 0 {
            unsafe {
                let _ = FreeLibrary(module);
            }
            return None;
        }
        let get_count: NvmlGetCountFn =
            unsafe { std::mem::transmute(sym(b"nvmlDeviceGetCount_v2\0")?) };
        let get_handle: NvmlGetHandleFn =
            unsafe { std::mem::transmute(sym(b"nvmlDeviceGetHandleByIndex_v2\0")?) };
        let shutdown = sym(b"nvmlShutdown\0").map(|f| unsafe { std::mem::transmute(f) });
        let get_temp =
            sym(b"nvmlDeviceGetTemperature\0").map(|f| unsafe { std::mem::transmute(f) });
        let get_power =
            sym(b"nvmlDeviceGetPowerUsage\0").map(|f| unsafe { std::mem::transmute(f) });
        let get_fan = sym(b"nvmlDeviceGetFanSpeed\0").map(|f| unsafe { std::mem::transmute(f) });
        let get_clock = sym(b"nvmlDeviceGetClockInfo\0").map(|f| unsafe { std::mem::transmute(f) });
        let get_mem = sym(b"nvmlDeviceGetMemoryInfo\0").map(|f| unsafe { std::mem::transmute(f) });
        Some(Self {
            module,
            shutdown,
            get_count,
            get_handle,
            get_temp,
            get_power,
            get_fan,
            get_clock,
            get_mem,
        })
    }

    fn read_all(&self) -> Vec<NvmlReading> {
        let mut count = 0u32;
        if unsafe { (self.get_count)(&mut count) } != 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(count as usize);
        for idx in 0..count {
            let mut dev: *mut std::ffi::c_void = std::ptr::null_mut();
            if unsafe { (self.get_handle)(idx, &mut dev) } != 0 || dev.is_null() {
                continue;
            }
            let temp_c = self.get_temp.and_then(|f| {
                let mut t = 0u32;
                (unsafe { f(dev, 0, &mut t) } == 0).then_some(t as f32)
            });
            let power_w = self.get_power.and_then(|f| {
                let mut mw = 0u32;
                (unsafe { f(dev, &mut mw) } == 0).then_some(mw as f32 / 1000.0)
            });
            let fan_pct = self.get_fan.and_then(|f| {
                let mut pct = 0u32;
                (unsafe { f(dev, &mut pct) } == 0).then_some(pct as f32)
            });
            let clock_mhz = self.get_clock.and_then(|f| {
                let mut mhz = 0u32;
                (unsafe { f(dev, 0, &mut mhz) } == 0).then_some(mhz)
            });
            let mem_used_mb = self.get_mem.and_then(|f| {
                let mut m = NvmlMemory {
                    total: 0,
                    free: 0,
                    used: 0,
                };
                (unsafe { f(dev, &mut m) } == 0).then_some(m.used as f32 / (1024.0 * 1024.0))
            });
            out.push(NvmlReading {
                temp_c,
                power_w,
                fan_pct,
                clock_mhz,
                mem_used_mb,
            });
        }
        out
    }
}

#[cfg(windows)]
impl Drop for NvmlHandle {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown {
            unsafe {
                let _ = shutdown();
            }
        }
        unsafe {
            let _ = windows::Win32::Foundation::FreeLibrary(self.module);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pdh_instance_format() {
        let inst = "pid_1234_luid_0x00000000_0x00014F9A_phys_0_eng_0_engtype_3D";
        let (pid, luid, eng) = parse_pdh_instance(inst);
        assert_eq!(pid, Some(1234));
        assert_eq!(luid.as_deref(), Some("0x00000000_0x00014F9A"));
        assert_eq!(eng.as_deref(), Some("3D"));
    }
}
