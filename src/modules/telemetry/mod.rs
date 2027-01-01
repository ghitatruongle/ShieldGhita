pub mod anomaly;
pub mod cpu_map;
pub mod gpu_map;

use self::anomaly::HardwareAnomalyEngine;
use self::cpu_map::{CpuMapEngine, CpuMapSnapshot};
use self::gpu_map::{GpuMapEngine, GpuMapSnapshot};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use sysinfo::{Networks, ProcessRefreshKind, RefreshKind, System, UpdateKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryProcessRow {
    pub pid: u32,
    pub name: String,
    pub working_set_mb: f64,
    pub percent_ram: f64,
    pub exe_path: String,
    pub cpu_pct: f32,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetrySnapshot {
    pub cpu_usage_pct: f32,
    pub used_memory_gb: f32,
    pub total_memory_bytes: u64,
    pub best_if_name: String,
    pub best_down_mbps: f32,
    pub best_up_mbps: f32,
    pub live_traffic_rate: String,
    pub processes: Vec<TelemetryProcessRow>,
    pub cpu_map: Option<CpuMapSnapshot>,
    pub gpu_map: Option<GpuMapSnapshot>,
}

struct NetBaseline {
    prev_per_if: HashMap<String, (u64, u64)>,
    prev_total: u64,
    prev_at: Option<Instant>,
}

pub struct TelemetryHub {
    system: Mutex<System>,
    networks: Mutex<Networks>,
    net_baseline: Mutex<NetBaseline>,
    last_sys_refresh: Mutex<Option<Instant>>,
    last_proc_refresh: Mutex<Option<Instant>>,
    last_hw_refresh: Mutex<Option<Instant>>,
    cpu_engine: Mutex<CpuMapEngine>,
    gpu_engine: Mutex<GpuMapEngine>,
    anomaly_engine: Mutex<HardwareAnomalyEngine>,
    latest: RwLock<Arc<TelemetrySnapshot>>,
}

static GLOBAL_HUB: OnceLock<Arc<TelemetryHub>> = OnceLock::new();

pub fn global_hub() -> Arc<TelemetryHub> {
    GLOBAL_HUB
        .get_or_init(|| Arc::new(TelemetryHub::new()))
        .clone()
}

impl TelemetryHub {
    pub fn new() -> Self {
        let sys = System::new_with_specifics(
            RefreshKind::new()
                .with_cpu(sysinfo::CpuRefreshKind::everything())
                .with_memory(sysinfo::MemoryRefreshKind::everything())
                .with_processes(
                    ProcessRefreshKind::new()
                        .with_memory()
                        .with_cpu()
                        .with_exe(UpdateKind::OnlyIfNotSet),
                ),
        );
        let networks = Networks::new_with_refreshed_list();
        Self {
            system: Mutex::new(sys),
            networks: Mutex::new(networks),
            net_baseline: Mutex::new(NetBaseline {
                prev_per_if: HashMap::new(),
                prev_total: 0,
                prev_at: None,
            }),
            last_sys_refresh: Mutex::new(None),
            last_proc_refresh: Mutex::new(None),
            last_hw_refresh: Mutex::new(None),
            cpu_engine: Mutex::new(CpuMapEngine::new()),
            gpu_engine: Mutex::new(GpuMapEngine::new()),
            anomaly_engine: Mutex::new(HardwareAnomalyEngine::new()),
            latest: RwLock::new(Arc::new(TelemetrySnapshot::default())),
        }
    }

    pub fn system_metrics(&self) -> (f32, f32) {
        let min_interval = Duration::from_millis(500);
        let should_refresh = self
            .last_sys_refresh
            .lock()
            .ok()
            .map(|g| g.is_none_or(|t| t.elapsed() >= min_interval))
            .unwrap_or(true);
        if should_refresh {
            if let Ok(mut sys) = self.system.lock() {
                sys.refresh_cpu();
                sys.refresh_memory();
                let cpu = sys.global_cpu_info().cpu_usage();
                let used_gb = sys.used_memory() as f64 / (1024.0 * 1024.0 * 1024.0);
                let total_bytes = sys.total_memory();
                if let Ok(mut last) = self.last_sys_refresh.lock() {
                    *last = Some(Instant::now());
                }
                let prev = self.latest.read().map(|s| s.clone()).unwrap_or_default();
                let mut next = (*prev).clone();
                next.cpu_usage_pct = cpu;
                next.used_memory_gb = used_gb as f32;
                next.total_memory_bytes = total_bytes;
                if let Ok(mut w) = self.latest.write() {
                    *w = Arc::new(next);
                }
                return (cpu, used_gb as f32);
            }
        }
        let cur = self.latest.read().map(|s| s.clone()).unwrap_or_default();
        (cur.cpu_usage_pct, cur.used_memory_gb)
    }

    pub fn refresh_networks(&self) -> (String, f32, f32, String) {
        let Ok(mut nets) = self.networks.lock() else {
            return (String::new(), 0.0, 0.0, "0 KB/s".to_string());
        };
        nets.refresh();
        let now = Instant::now();
        let mut total_all = 0u64;
        let mut best_name = String::new();
        let mut best_down = 0.0f64;
        let mut best_up = 0.0f64;
        let mut next_per_if = HashMap::new();

        let Ok(mut base) = self.net_baseline.lock() else {
            return (String::new(), 0.0, 0.0, "0 KB/s".to_string());
        };
        let elapsed = base
            .prev_at
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0);
        let is_first = base.prev_at.is_none() || elapsed < 0.1;

        for (if_name, data) in nets.iter() {
            let rx = data.total_received();
            let tx = data.total_transmitted();
            next_per_if.insert(if_name.clone(), (rx, tx));
            let lower = if_name.to_lowercase();
            if lower.contains("loopback") || lower.contains("pseudo") {
                continue;
            }
            total_all = total_all.saturating_add(rx.saturating_add(tx));
            if !is_first {
                let (prx, ptx) = base.prev_per_if.get(if_name).copied().unwrap_or((rx, tx));
                let drx = rx.saturating_sub(prx);
                let dtx = tx.saturating_sub(ptx);
                let down_mbps = (drx as f64 * 8.0) / (elapsed * 1_000_000.0);
                let up_mbps = (dtx as f64 * 8.0) / (elapsed * 1_000_000.0);
                if down_mbps + up_mbps >= best_down + best_up {
                    best_down = down_mbps;
                    best_up = up_mbps;
                    best_name = if_name.clone();
                }
            }
        }

        let rate_str = if is_first || base.prev_total == 0 {
            "0 KB/s".to_string()
        } else {
            let bps = total_all.saturating_sub(base.prev_total) as f64 / elapsed;
            if bps > 1024.0 * 1024.0 {
                format!("{:.1} MB/s", bps / (1024.0 * 1024.0))
            } else if bps > 1024.0 {
                format!("{:.0} KB/s", bps / 1024.0)
            } else if bps > 0.0 {
                format!("{:.0} B/s", bps)
            } else {
                "0 KB/s".to_string()
            }
        };

        if !is_first || base.prev_at.is_none() {
            base.prev_per_if = next_per_if;
            base.prev_total = total_all;
            base.prev_at = Some(now);
        }

        let prev = self.latest.read().map(|s| s.clone()).unwrap_or_default();
        let mut next = (*prev).clone();
        next.best_if_name = best_name.clone();
        next.best_down_mbps = best_down as f32;
        next.best_up_mbps = best_up as f32;
        next.live_traffic_rate = rate_str.clone();
        if let Ok(mut w) = self.latest.write() {
            *w = Arc::new(next);
        }
        (best_name, best_down as f32, best_up as f32, rate_str)
    }

    pub fn refresh_processes(&self, min_age: Duration) -> Vec<TelemetryProcessRow> {
        let should_refresh = self
            .last_proc_refresh
            .lock()
            .ok()
            .map(|g| g.is_none_or(|t| t.elapsed() >= min_age))
            .unwrap_or(true);
        if !should_refresh {
            return self
                .latest
                .read()
                .map(|s| s.processes.clone())
                .unwrap_or_default();
        }
        let Ok(mut sys) = self.system.lock() else {
            return Vec::new();
        };
        sys.refresh_processes_specifics(
            ProcessRefreshKind::new()
                .with_memory()
                .with_cpu()
                .with_exe(UpdateKind::OnlyIfNotSet),
        );
        let total_ram = sys.total_memory() as f64;
        let mb = 1024.0 * 1024.0;
        let mut rows: Vec<TelemetryProcessRow> = sys
            .processes()
            .iter()
            .map(|(pid, p)| {
                let ws = p.memory() as f64 / mb;
                let pct = if total_ram > 0.0 {
                    ((p.memory() as f64 / total_ram) * 100.0).clamp(0.0, 100.0)
                } else {
                    0.0
                };
                TelemetryProcessRow {
                    pid: pid.as_u32(),
                    name: p.name().to_string(),
                    working_set_mb: ws,
                    percent_ram: pct,
                    exe_path: p
                        .exe()
                        .and_then(|path| path.to_str())
                        .unwrap_or("")
                        .to_string(),
                    cpu_pct: p.cpu_usage(),
                }
            })
            .collect();
        rows.sort_by(|a, b| {
            b.working_set_mb
                .partial_cmp(&a.working_set_mb)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        if let Ok(mut last) = self.last_proc_refresh.lock() {
            *last = Some(Instant::now());
        }
        let prev = self.latest.read().map(|s| s.clone()).unwrap_or_default();
        let mut next = (*prev).clone();
        next.processes = rows.clone();
        if let Ok(mut w) = self.latest.write() {
            *w = Arc::new(next);
        }
        rows
    }

    pub fn refresh_hw_maps(&self) -> (CpuMapSnapshot, GpuMapSnapshot) {
        let should_refresh = self
            .last_hw_refresh
            .lock()
            .ok()
            .map(|g| g.is_none_or(|t| t.elapsed() >= Duration::from_millis(850)))
            .unwrap_or(true);
        if !should_refresh {
            if let Ok(snap) = self.latest.read() {
                if let (Some(c), Some(g)) = (&snap.cpu_map, &snap.gpu_map) {
                    return (c.clone(), g.clone());
                }
            }
        }

        let mut cpu_snap = self
            .cpu_engine
            .lock()
            .map(|mut e| e.sample())
            .unwrap_or_default();
        let mut gpu_snap = self
            .gpu_engine
            .lock()
            .map(|mut e| e.sample(&cpu_snap.processes))
            .unwrap_or_default();

        if let Ok(mut scorer) = self.anomaly_engine.lock() {
            scorer.evaluate(&mut cpu_snap, &mut gpu_snap);
        }

        if let Ok(mut last) = self.last_hw_refresh.lock() {
            *last = Some(Instant::now());
        }
        let prev = self.latest.read().map(|s| s.clone()).unwrap_or_default();
        let mut next = (*prev).clone();
        next.cpu_map = Some(cpu_snap.clone());
        next.gpu_map = Some(gpu_snap.clone());
        if let Ok(mut w) = self.latest.write() {
            *w = Arc::new(next);
        }
        (cpu_snap, gpu_snap)
    }

    pub fn snapshot(&self) -> Arc<TelemetrySnapshot> {
        self.latest.read().map(|s| s.clone()).unwrap_or_default()
    }
}
