use super::cpu_map::{CpuMapSnapshot, ProcessAccess, SignerTrust};
use super::gpu_map::GpuMapSnapshot;
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Default)]
struct ProcHistory {
    cpu_ewma: f32,
    gpu_compute_ewma: f32,
    gpu_3d_ewma: f32,
    high_cpu_since: Option<Instant>,
    high_gpu_since: Option<Instant>,
    last_peak_before_taskmgr: f32,
    evasion_flagged_until: Option<Instant>,
}

pub struct HardwareAnomalyEngine {
    history: HashMap<(u32, u64), ProcHistory>,
    taskmgr_seen_at: Option<Instant>,
}

impl HardwareAnomalyEngine {
    pub fn new() -> Self {
        Self {
            history: HashMap::new(),
            taskmgr_seen_at: None,
        }
    }

    pub fn evaluate(&mut self, cpu: &mut CpuMapSnapshot, gpu: &mut GpuMapSnapshot) {
        let now = Instant::now();
        let idle_secs = user_idle_secs();
        let fullscreen_d3d = is_fullscreen_d3d();
        let taskmgr_active = cpu.processes.iter().any(|p| {
            let l = p.name.to_ascii_lowercase();
            l == "taskmgr.exe" || l == "procexp.exe" || l == "procexp64.exe"
        });
        if taskmgr_active {
            self.taskmgr_seen_at = Some(now);
        }
        let taskmgr_recent = self
            .taskmgr_seen_at
            .is_some_and(|t| now.duration_since(t) <= Duration::from_secs(5));

        let mut max_cpu_score = 0u32;
        let mut proc_gpu_peak: HashMap<u32, (f32, f32, f32)> = HashMap::new();
        for gp in &gpu.processes {
            let entry = proc_gpu_peak.entry(gp.pid).or_insert((0.0, 0.0, 0.0));
            entry.0 = entry.0.max(gp.eng_compute_pct);
            entry.1 = entry.1.max(gp.eng_3d_pct);
            entry.2 = entry.2.max(gp.local_vram_mb);
        }

        let mut live_keys = HashMap::new();
        for p in cpu.processes.iter_mut() {
            let key = (p.pid, p.create_time_100ns);
            live_keys.insert(key, ());
            let (gpu_comp, gpu_3d, vram_mb) = proc_gpu_peak
                .get(&p.pid)
                .copied()
                .unwrap_or((0.0, 0.0, 0.0));
            let hist = self.history.entry(key).or_default();
            let alpha = 0.4f32;
            hist.cpu_ewma = hist.cpu_ewma * (1.0 - alpha) + p.cpu_pct * alpha;
            hist.gpu_compute_ewma = hist.gpu_compute_ewma * (1.0 - alpha) + gpu_comp * alpha;
            hist.gpu_3d_ewma = hist.gpu_3d_ewma * (1.0 - alpha) + gpu_3d * alpha;

            if hist.cpu_ewma >= 45.0 {
                hist.high_cpu_since.get_or_insert(now);
            } else {
                hist.high_cpu_since = None;
            }
            let effective_gpu = if !p.has_visible_window && !p.is_foreground {
                hist.gpu_compute_ewma.max(hist.gpu_3d_ewma)
            } else {
                hist.gpu_compute_ewma
            };
            if effective_gpu >= 25.0 {
                hist.high_gpu_since.get_or_insert(now);
            } else {
                hist.high_gpu_since = None;
            }

            if !taskmgr_recent {
                hist.last_peak_before_taskmgr = hist
                    .last_peak_before_taskmgr
                    .max(p.cpu_pct.max(effective_gpu));
            } else if hist.last_peak_before_taskmgr >= 45.0
                && p.cpu_pct.max(effective_gpu) + 40.0 <= hist.last_peak_before_taskmgr
            {
                hist.evasion_flagged_until = Some(now + Duration::from_secs(60));
            }

            let evasion_hit = hist.evasion_flagged_until.is_some_and(|until| now < until);
            let cpu_sustained_secs = hist
                .high_cpu_since
                .map(|t| now.duration_since(t).as_secs())
                .unwrap_or(0);
            let gpu_sustained_secs = hist
                .high_gpu_since
                .map(|t| now.duration_since(t).as_secs())
                .unwrap_or(0);

            let (score, reasons) = score_process(&ScoreInput {
                name: &p.name,
                exe_path: &p.exe_path,
                access: p.access,
                signer: p.signer,
                has_visible_window: p.has_visible_window,
                is_foreground: p.is_foreground,
                cpu_pct: p.cpu_pct,
                gpu_compute_pct: gpu_comp,
                gpu_3d_pct: gpu_3d,
                vram_mb,
                cpu_sustained_secs,
                gpu_sustained_secs,
                user_idle_secs: idle_secs,
                fullscreen_d3d,
                evasion_pause_detected: evasion_hit,
            });
            p.anomaly_score = score;
            p.anomaly_reasons = reasons;
            if score > max_cpu_score {
                max_cpu_score = score;
            }
        }
        cpu.top_anomaly_score = max_cpu_score;

        let cpu_scores: HashMap<u32, (u32, Vec<String>)> = cpu
            .processes
            .iter()
            .map(|p| (p.pid, (p.anomaly_score, p.anomaly_reasons.clone())))
            .collect();
        let mut max_gpu_score = 0u32;
        for gp in gpu.processes.iter_mut() {
            if let Some((score, reasons)) = cpu_scores.get(&gp.pid) {
                gp.anomaly_score = *score;
                gp.anomaly_reasons = reasons.clone();
            } else {
                let (score, reasons) = score_process(&ScoreInput {
                    name: &gp.name,
                    exe_path: &gp.exe_path,
                    access: gp.access,
                    signer: gp.signer,
                    has_visible_window: gp.has_visible_window,
                    is_foreground: gp.is_foreground,
                    cpu_pct: 0.0,
                    gpu_compute_pct: gp.eng_compute_pct,
                    gpu_3d_pct: gp.eng_3d_pct,
                    vram_mb: gp.local_vram_mb,
                    cpu_sustained_secs: 0,
                    gpu_sustained_secs: 0,
                    user_idle_secs: idle_secs,
                    fullscreen_d3d,
                    evasion_pause_detected: false,
                });
                gp.anomaly_score = score;
                gp.anomaly_reasons = reasons;
            }
            if gp.anomaly_score > max_gpu_score {
                max_gpu_score = gp.anomaly_score;
            }
        }
        gpu.top_anomaly_score = max_gpu_score;

        self.history.retain(|k, _| live_keys.contains_key(k));
    }
}

pub struct ScoreInput<'a> {
    pub name: &'a str,
    pub exe_path: &'a str,
    pub access: ProcessAccess,
    pub signer: SignerTrust,
    pub has_visible_window: bool,
    pub is_foreground: bool,
    pub cpu_pct: f32,
    pub gpu_compute_pct: f32,
    pub gpu_3d_pct: f32,
    pub vram_mb: f32,
    pub cpu_sustained_secs: u64,
    pub gpu_sustained_secs: u64,
    pub user_idle_secs: u64,
    pub fullscreen_d3d: bool,
    pub evasion_pause_detected: bool,
}

pub fn score_process(input: &ScoreInput<'_>) -> (u32, Vec<String>) {
    if input.access == ProcessAccess::ProtectedOrSystem {
        return (0, Vec::new());
    }
    if input.fullscreen_d3d && input.is_foreground {
        return (0, Vec::new());
    }
    if input.is_foreground && input.signer == SignerTrust::SignedValid {
        return (0, Vec::new());
    }

    let lower_name = input.name.to_ascii_lowercase();
    let lower_path = input.exe_path.to_ascii_lowercase();
    let is_lolbin = matches!(
        lower_name.as_str(),
        "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
    );
    if input.signer == SignerTrust::MicrosoftSigned && !is_lolbin {
        return (0, Vec::new());
    }
    if is_legitimate_core_os_process(&lower_name, &lower_path, input.signer) {
        return (0, Vec::new());
    }

    let mut score = 0u32;
    let mut reasons = Vec::new();
    let headless = !input.has_visible_window && !input.is_foreground;

    let high_cpu = input.cpu_sustained_secs >= 15 || input.cpu_pct >= 50.0;
    let high_gpu_compute = input.gpu_compute_pct >= 25.0;
    let high_headless_3d = headless
        && (input.gpu_3d_pct >= 35.0 || (input.gpu_sustained_secs >= 10 && !high_gpu_compute));
    let suspicious_vram =
        headless && input.vram_mb >= 256.0 && input.signer == SignerTrust::Unsigned;

    if high_cpu {
        score += 30;
        reasons.push(format!(
            "{} {:.1}%",
            crate::modules::i18n::tr4("CPU cao", "High CPU", "CPU 偏高", "Высокий CPU"),
            input.cpu_pct
        ));
    }
    if high_gpu_compute {
        score += 30;
        reasons.push(format!(
            "{} {:.1}%",
            crate::modules::i18n::tr4(
                "GPU Compute cao",
                "High GPU Compute",
                "GPU 计算偏高",
                "Высокий GPU Compute"
            ),
            input.gpu_compute_pct
        ));
    } else if high_headless_3d {
        score += 30;
        reasons.push(format!(
            "{} {:.1}%",
            crate::modules::i18n::tr4(
                "GPU 3D/DirectCompute ẩn",
                "Headless GPU 3D/DirectCompute",
                "无窗口 GPU 3D/DirectCompute",
                "Скрытый GPU 3D/DirectCompute"
            ),
            input.gpu_3d_pct
        ));
    } else if suspicious_vram {
        score += 20;
        reasons.push(format!(
            "{} {:.0} MB",
            crate::modules::i18n::tr4(
                "VRAM ẩn cao",
                "Headless VRAM",
                "无窗口 VRAM",
                "Скрытый VRAM"
            ),
            input.vram_mb
        ));
    }

    if score == 0 && !input.evasion_pause_detected {
        let is_masquerade = is_masqueraded_system_name(&lower_name, &lower_path, input.signer);
        if !is_masquerade {
            return (0, Vec::new());
        }
    }

    if input.user_idle_secs >= 120 && (high_cpu || high_gpu_compute || high_headless_3d) {
        score += 20;
        reasons.push(format!(
            "{} ({}s)",
            crate::modules::i18n::tr4(
                "Chạy khi người dùng rảnh",
                "Active during user idle",
                "用户空闲时运行",
                "Активен при простое"
            ),
            input.user_idle_secs
        ));
    }

    match input.signer {
        SignerTrust::InvalidOrTampered => {
            score += 25;
            reasons.push(
                crate::modules::i18n::tr4(
                    "Chữ ký lỗi hoặc bị sửa",
                    "Invalid or tampered signature",
                    "签名无效或被篡改",
                    "Недействительная подпись",
                )
                .to_string(),
            );
        }
        SignerTrust::Unsigned => {
            score += 15;
            reasons.push(
                crate::modules::i18n::tr4(
                    "Không có chữ ký số",
                    "Unsigned binary",
                    "未签名程序",
                    "Без подписи",
                )
                .to_string(),
            );
            if is_temp_or_public_path(&lower_path) {
                score += 10;
                reasons.push(
                    crate::modules::i18n::tr4(
                        "Chạy từ thư mục Temp/Public",
                        "Temp/Public staging path",
                        "位于 Temp/Public 目录",
                        "Запуск из Temp/Public",
                    )
                    .to_string(),
                );
            }
        }
        _ => {}
    }

    if headless {
        score += 15;
        reasons.push(
            crate::modules::i18n::tr4(
                "Tiến trình nền không cửa sổ",
                "Headless background process",
                "无窗口后台进程",
                "Фоновый процесс без окна",
            )
            .to_string(),
        );
    }

    if is_masqueraded_system_name(&lower_name, &lower_path, input.signer) {
        score += 35;
        reasons.push(
            crate::modules::i18n::tr4(
                "Giả mạo tên tiến trình hệ thống",
                "System process name masquerade",
                "伪装系统进程名",
                "Маскировка под системный процесс",
            )
            .to_string(),
        );
    } else if is_lolbin && headless && (high_cpu || high_gpu_compute || high_headless_3d) {
        score += 25;
        reasons.push(
            crate::modules::i18n::tr4(
                "LOLBin chạy tải nền ẩn",
                "Headless LOLBin compute load",
                "LOLBin 后台高负载",
                "Скрытая нагрузка LOLBin",
            )
            .to_string(),
        );
    }

    if input.evasion_pause_detected {
        score += 25;
        reasons.push(
            crate::modules::i18n::tr4(
                "Nghi né Task Manager",
                "Pause-on-TaskMgr evasion pattern",
                "疑似避开任务管理器",
                "Уклонение от диспетчера задач",
            )
            .to_string(),
        );
    }

    (score.min(100), reasons)
}

fn is_temp_or_public_path(lower_path: &str) -> bool {
    lower_path.contains("\\temp\\")
        || lower_path.contains("\\appdata\\local\\temp\\")
        || lower_path.contains("\\users\\public\\")
        || lower_path.contains("\\programdata\\")
}

fn is_system_binary_dir(lower_path: &str) -> bool {
    lower_path.contains("\\windows\\system32\\")
        || lower_path.contains("\\windows\\syswow64\\")
        || lower_path.contains("\\program files\\windows defender\\")
        || lower_path.contains("\\programdata\\microsoft\\windows defender\\")
}

fn is_legitimate_core_os_process(lower_name: &str, lower_path: &str, signer: SignerTrust) -> bool {
    if lower_path.is_empty()
        || matches!(
            signer,
            SignerTrust::Unsigned | SignerTrust::InvalidOrTampered
        )
    {
        return false;
    }
    super::cpu_map::is_known_system_name(lower_name) && is_system_binary_dir(lower_path)
}

fn is_masqueraded_system_name(lower_name: &str, lower_path: &str, signer: SignerTrust) -> bool {
    if lower_path.is_empty() {
        return false;
    }
    let is_sys_name = matches!(
        lower_name,
        "svchost.exe" | "csrss.exe" | "lsass.exe" | "dwm.exe" | "services.exe" | "smss.exe"
    );
    if !is_sys_name {
        return false;
    }
    !is_system_binary_dir(lower_path)
        || matches!(
            signer,
            SignerTrust::Unsigned | SignerTrust::InvalidOrTampered
        )
}

#[cfg(windows)]
fn user_idle_secs() -> u64 {
    use windows::Win32::System::SystemInformation::GetTickCount;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut lii = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    if unsafe { GetLastInputInfo(&mut lii) }.as_bool() {
        let now = unsafe { GetTickCount() };
        (now.wrapping_sub(lii.dwTime) / 1000) as u64
    } else {
        0
    }
}

#[cfg(not(windows))]
fn user_idle_secs() -> u64 {
    0
}

#[cfg(windows)]
fn is_fullscreen_d3d() -> bool {
    use windows::Win32::UI::Shell::{SHQueryUserNotificationState, QUNS_RUNNING_D3D_FULL_SCREEN};
    unsafe { SHQueryUserNotificationState().is_ok_and(|s| s == QUNS_RUNNING_D3D_FULL_SCREEN) }
}

#[cfg(not(windows))]
fn is_fullscreen_d3d() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protected_or_system_never_flagged() {
        let (score, reasons) = score_process(&ScoreInput {
            name: "csrss.exe",
            exe_path: "",
            access: ProcessAccess::ProtectedOrSystem,
            signer: SignerTrust::UnknownAccessDenied,
            has_visible_window: false,
            is_foreground: false,
            cpu_pct: 95.0,
            gpu_compute_pct: 90.0,
            gpu_3d_pct: 95.0,
            vram_mb: 1024.0,
            cpu_sustained_secs: 120,
            gpu_sustained_secs: 120,
            user_idle_secs: 300,
            fullscreen_d3d: false,
            evasion_pause_detected: false,
        });
        assert_eq!(score, 0);
        assert!(reasons.is_empty());
    }

    #[test]
    fn test_wddm_headless_3d_compute_detected() {
        let (score, reasons) = score_process(&ScoreInput {
            name: "worker.exe",
            exe_path: "C:\\Temp\\worker.exe",
            access: ProcessAccess::Accessible,
            signer: SignerTrust::Unsigned,
            has_visible_window: false,
            is_foreground: false,
            cpu_pct: 4.5,
            gpu_compute_pct: 0.0,
            gpu_3d_pct: 96.4,
            vram_mb: 128.0,
            cpu_sustained_secs: 0,
            gpu_sustained_secs: 12,
            user_idle_secs: 0,
            fullscreen_d3d: false,
            evasion_pause_detected: false,
        });
        assert!(score >= 70);
        assert!(reasons
            .iter()
            .any(|r| r.contains("DirectCompute") || r.contains("3D")));
    }

    #[test]
    fn test_masquerade_and_taskmgr_evasion() {
        let (score, reasons) = score_process(&ScoreInput {
            name: "svchost.exe",
            exe_path: "C:\\ProgramData\\svchost.exe",
            access: ProcessAccess::Accessible,
            signer: SignerTrust::Unsigned,
            has_visible_window: false,
            is_foreground: false,
            cpu_pct: 10.0,
            gpu_compute_pct: 0.0,
            gpu_3d_pct: 0.0,
            vram_mb: 0.0,
            cpu_sustained_secs: 0,
            gpu_sustained_secs: 0,
            user_idle_secs: 0,
            fullscreen_d3d: false,
            evasion_pause_detected: true,
        });
        assert!(score >= 80);
        assert!(reasons
            .iter()
            .any(|r| r.contains("masquerade") || r.contains("Giả mạo")));
        assert!(reasons
            .iter()
            .any(|r| r.contains("TaskMgr") || r.contains("Task Manager")));
    }

    #[test]
    fn test_legitimate_dwm_csrss_unknown_signer_not_flagged() {
        for (name, path) in [
            ("dwm.exe", r"C:\Windows\System32\dwm.exe"),
            ("csrss.exe", r"C:\Windows\System32\csrss.exe"),
        ] {
            let (score, reasons) = score_process(&ScoreInput {
                name,
                exe_path: path,
                access: ProcessAccess::Accessible,
                signer: SignerTrust::UnknownAccessDenied,
                has_visible_window: false,
                is_foreground: false,
                cpu_pct: 0.2,
                gpu_compute_pct: 0.0,
                gpu_3d_pct: 2.0,
                vram_mb: 326.0,
                cpu_sustained_secs: 0,
                gpu_sustained_secs: 0,
                user_idle_secs: 0,
                fullscreen_d3d: false,
                evasion_pause_detected: false,
            });
            assert_eq!(score, 0, "{name} should not be flagged");
            assert!(reasons.is_empty(), "{name} should have no reasons");
        }
    }

    #[test]
    fn test_masquerade_outside_system32_still_flagged() {
        let (score, _) = score_process(&ScoreInput {
            name: "svchost.exe",
            exe_path: r"C:\ProgramData\svchost.exe",
            access: ProcessAccess::Accessible,
            signer: SignerTrust::UnknownAccessDenied,
            has_visible_window: false,
            is_foreground: false,
            cpu_pct: 0.1,
            gpu_compute_pct: 0.0,
            gpu_3d_pct: 0.0,
            vram_mb: 0.0,
            cpu_sustained_secs: 0,
            gpu_sustained_secs: 0,
            user_idle_secs: 0,
            fullscreen_d3d: false,
            evasion_pause_detected: false,
        });
        assert!(score >= 50);
    }

    #[test]
    fn test_fullscreen_game_guard_exempts() {
        let (score, _) = score_process(&ScoreInput {
            name: "game.exe",
            exe_path: "D:\\Games\\game.exe",
            access: ProcessAccess::Accessible,
            signer: SignerTrust::SignedValid,
            has_visible_window: true,
            is_foreground: true,
            cpu_pct: 80.0,
            gpu_compute_pct: 0.0,
            gpu_3d_pct: 99.0,
            vram_mb: 3500.0,
            cpu_sustained_secs: 600,
            gpu_sustained_secs: 600,
            user_idle_secs: 0,
            fullscreen_d3d: true,
            evasion_pause_detected: false,
        });
        assert_eq!(score, 0);
    }
}
