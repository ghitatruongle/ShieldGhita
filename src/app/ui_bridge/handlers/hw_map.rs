use crate::app::AppState;
use crate::modules::i18n::tr4;
use crate::modules::telemetry::cpu_map::{ProcessAccess, SignerTrust};
use slint::{ComponentHandle, ModelRc, VecModel};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

static HW_REFRESH_BUSY: AtomicBool = AtomicBool::new(false);

fn access_label(access: ProcessAccess) -> &'static str {
    match access {
        ProcessAccess::Accessible => tr4("Truy cập được", "Accessible", "可访问", "Доступен"),
        ProcessAccess::ProtectedOrSystem => {
            tr4("Hệ thống/Bảo vệ", "Protected", "受保护", "Защищён")
        }
        ProcessAccess::ExitedOrUnavailable => {
            tr4("Không khả dụng", "Unavailable", "不可用", "Недоступен")
        }
    }
}

fn signer_label(signer: SignerTrust) -> &'static str {
    match signer {
        SignerTrust::MicrosoftSigned => "Microsoft",
        SignerTrust::SignedValid => tr4("Đã ký", "Signed", "已签名", "Подписан"),
        SignerTrust::Unsigned => tr4("Chưa ký", "Unsigned", "未签名", "Без подписи"),
        SignerTrust::InvalidOrTampered => {
            tr4("Lỗi chữ ký", "Tampered", "签名无效", "Ошибка подписи")
        }
        SignerTrust::UnknownAccessDenied => tr4("Chưa rõ", "Unknown", "未知", "Неизвестно"),
    }
}

pub fn trigger_refresh(ui_weak: slint::Weak<crate::AppWindow>, state: Arc<AppState>) {
    if HW_REFRESH_BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let wfp = state.wfp_blocker.clone();
    state.runtime.spawn(async move {
        let (cpu, gpu) = tokio::task::spawn_blocking(|| {
            crate::modules::telemetry::global_hub().refresh_hw_maps()
        })
        .await
        .unwrap_or_default();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(u) = ui_weak.upgrade() {
                apply_hw_maps(&u, &cpu, &gpu, &wfp);
            }
            HW_REFRESH_BUSY.store(false, Ordering::SeqCst);
        });
    });
}

pub fn apply_hw_maps(
    ui: &crate::AppWindow,
    cpu: &crate::modules::telemetry::cpu_map::CpuMapSnapshot,
    gpu: &crate::modules::telemetry::gpu_map::GpuMapSnapshot,
    wfp: &crate::modules::blocker::WfpBlocker,
) {
    ui.set_cpu_map_logical_cores(cpu.logical_cores as i32);
    ui.set_cpu_map_physical_cores(cpu.physical_cores as i32);
    ui.set_cpu_map_total_pct(cpu.total_cpu_pct);
    ui.set_cpu_map_avg_mhz(cpu.avg_mhz as i32);
    ui.set_cpu_map_total_procs(cpu.total_processes as i32);
    ui.set_cpu_map_protected_count(cpu.protected_or_system_count as i32);
    ui.set_cpu_map_top_anomaly(cpu.top_anomaly_score as i32);

    let cores: Vec<crate::CpuCoreItem> = cpu
        .per_core
        .iter()
        .map(|c| crate::CpuCoreItem {
            index: c.core_index as i32,
            physical_core: c.physical_core as i32,
            efficiency_class: c.efficiency_class as i32,
            usage_pct: c.usage_pct,
            current_mhz: c.current_mhz as i32,
            max_mhz: c.max_mhz as i32,
        })
        .collect();
    ui.set_cpu_map_cores(ModelRc::new(VecModel::from(cores)));

    let cprocs: Vec<crate::CpuProcessItem> = cpu
        .processes
        .iter()
        .take(64)
        .map(|p| crate::CpuProcessItem {
            pid: p.pid as i32,
            name: p.name.as_str().into(),
            exe_path: p.exe_path.as_str().into(),
            access_label: access_label(p.access).into(),
            signer_label: signer_label(p.signer).into(),
            cpu_pct: p.cpu_pct,
            threads: p.threads as i32,
            anomaly_score: p.anomaly_score as i32,
            reasons: p.anomaly_reasons.join(" · ").into(),
            can_mitigate: p.access == ProcessAccess::Accessible
                && p.signer != SignerTrust::MicrosoftSigned
                && !crate::modules::rammap::is_critical_process(p.pid, &p.name),
            is_isolated: wfp.is_app_isolated(&p.exe_path),
        })
        .collect();
    ui.set_cpu_map_processes(ModelRc::new(VecModel::from(cprocs)));

    ui.set_gpu_map_nvml_available(gpu.nvml_available);
    ui.set_gpu_map_top_anomaly(gpu.top_anomaly_score as i32);
    let adapters: Vec<crate::GpuAdapterItem> = gpu
        .adapters
        .iter()
        .map(|a| {
            let mut extra = Vec::new();
            if let Some(t) = a.temp_c {
                extra.push(format!("{t:.0}°C"));
            }
            if let Some(w) = a.power_w {
                extra.push(format!("{w:.1}W"));
            }
            if let Some(clk) = a.clock_mhz {
                extra.push(format!("{clk}MHz"));
            }
            crate::GpuAdapterItem {
                index: a.index as i32,
                description: a.description.as_str().into(),
                vendor_name: a.vendor_name.as_str().into(),
                luid_hex: a.luid_hex.as_str().into(),
                is_software: a.is_software,
                is_discrete: a.is_discrete,
                vram_used_mb: a.local_vram_used_mb,
                vram_total_mb: a.dedicated_vram_total_mb,
                d3d_util_pct: a.d3d_util_pct,
                compute_util_pct: a.compute_util_pct,
                telemetry_extra: extra.join(" · ").into(),
            }
        })
        .collect();
    ui.set_gpu_map_adapters(ModelRc::new(VecModel::from(adapters)));

    let gprocs: Vec<crate::GpuProcessItem> = gpu
        .processes
        .iter()
        .take(64)
        .map(|p| crate::GpuProcessItem {
            pid: p.pid as i32,
            name: p.name.as_str().into(),
            exe_path: p.exe_path.as_str().into(),
            adapter_name: p.adapter_name.as_str().into(),
            access_label: access_label(p.access).into(),
            eng_3d_pct: p.eng_3d_pct,
            eng_compute_pct: p.eng_compute_pct,
            vram_mb: p.local_vram_mb,
            anomaly_score: p.anomaly_score as i32,
            reasons: p.anomaly_reasons.join(" · ").into(),
            can_mitigate: p.access == ProcessAccess::Accessible
                && p.signer != SignerTrust::MicrosoftSigned
                && !crate::modules::rammap::is_critical_process(p.pid, &p.name),
            is_isolated: wfp.is_app_isolated(&p.exe_path),
        })
        .collect();
    ui.set_gpu_map_processes(ModelRc::new(VecModel::from(gprocs)));
}

#[cfg(windows)]
pub fn suspend_process_pid(pid: u32) -> Result<(), String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};
    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(process_handle: windows::Win32::Foundation::HANDLE) -> i32;
    }
    crate::modules::rammap::check_live_pid_critical(pid)?;
    unsafe {
        let h = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid)
            .map_err(|e| format!("OpenProcess failed: {e}"))?;
        let st = NtSuspendProcess(h);
        let _ = CloseHandle(h);
        if st == 0 {
            Ok(())
        } else {
            Err(format!("NtSuspendProcess status {st:#x}"))
        }
    }
}

#[cfg(not(windows))]
pub fn suspend_process_pid(_pid: u32) -> Result<(), String> {
    Err("Unsupported OS".to_string())
}

pub(super) fn register(ui: &crate::AppWindow, state: &Arc<AppState>) {
    ui.set_service_linked(crate::modules::service::remote_mode());

    let ui_req = ui.as_weak();
    let s_req = state.clone();
    ui.on_request_service_attach(move || {
        let ui_bg = ui_req.clone();
        s_req.runtime.spawn(async move {
            let msg =
                tokio::task::spawn_blocking(
                    || match crate::modules::service::install::query_state() {
                        crate::modules::service::install::CoreServiceState::NotInstalled => {
                            crate::modules::service::install::install(true)
                        }
                        crate::modules::service::install::CoreServiceState::Stopped => {
                            crate::modules::service::install::start()
                        }
                        crate::modules::service::install::CoreServiceState::Running => {
                            crate::modules::service::set_remote_mode(true);
                            Ok("Attached to ShieldGhitaCore".to_string())
                        }
                        other => Ok(format!("Service state: {other:?}")),
                    },
                )
                .await
                .unwrap_or_else(|e| Err(format!("task: {e}")));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_bg.upgrade() {
                    let linked = crate::modules::service::remote_mode();
                    u.set_service_linked(linked);
                    if let Ok(m) = msg {
                        u.set_hw_map_status(m.into());
                    }
                }
            });
        });
    });

    let ui_r = ui.as_weak();
    let s_r = state.clone();
    ui.on_hw_map_refresh(move || {
        trigger_refresh(ui_r.clone(), s_r.clone());
    });

    let ui_s = ui.as_weak();
    let s_s = state.clone();
    ui.on_hw_suspend_process(move |pid| {
        if pid <= 0 {
            return;
        }
        let pid_u = pid as u32;
        if crate::modules::service::remote_mode() {
            let ui_bg = ui_s.clone();
            s_s.runtime.spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    crate::app::control_plane::CoreClient::send(
                        crate::modules::service::protocol::CoreRequest::SuspendProcess {
                            pid: pid_u,
                        },
                        std::time::Duration::from_secs(5),
                    )
                })
                .await
                .unwrap_or_else(|e| Err(format!("task: {e}")));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_bg.upgrade() {
                        u.set_hw_map_status(
                            match res {
                                Ok(()) => format!(
                                    "{} PID {pid_u}",
                                    tr4("Đã tạm dừng", "Suspended", "已暂停", "Приостановлен")
                                ),
                                Err(e) => format!(
                                    "{}: {e}",
                                    tr4(
                                        "Tạm dừng thất bại",
                                        "Suspend failed",
                                        "暂停失败",
                                        "Ошибка паузы"
                                    )
                                ),
                            }
                            .into(),
                        );
                    }
                });
            });
            return;
        }
        let res = suspend_process_pid(pid_u);
        if let Some(u) = ui_s.upgrade() {
            u.set_hw_map_status(
                match res {
                    Ok(()) => format!(
                        "{} PID {pid_u}",
                        tr4("Đã tạm dừng", "Suspended", "已暂停", "Приостановлен")
                    ),
                    Err(e) => format!(
                        "{}: {e}",
                        tr4(
                            "Tạm dừng thất bại",
                            "Suspend failed",
                            "暂停失败",
                            "Ошибка паузы"
                        )
                    ),
                }
                .into(),
            );
        }
        trigger_refresh(ui_s.clone(), s_s.clone());
    });

    let ui_k = ui.as_weak();
    let s_k = state.clone();
    ui.on_hw_terminate_process(move |pid| {
        if pid <= 0 {
            return;
        }
        let pid_u = pid as u32;
        if crate::modules::service::remote_mode() {
            let ui_bg = ui_k.clone();
            s_k.runtime.spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    crate::app::control_plane::CoreClient::send(
                        crate::modules::service::protocol::CoreRequest::TerminateProcess {
                            pid: pid_u,
                        },
                        std::time::Duration::from_secs(5),
                    )
                })
                .await
                .unwrap_or_else(|e| Err(format!("task: {e}")));
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(u) = ui_bg.upgrade() {
                        u.set_hw_map_status(
                            match res {
                                Ok(()) => format!(
                                    "{} PID {pid_u}",
                                    tr4("Đã dừng", "Terminated", "已结束", "Завершён")
                                ),
                                Err(e) => format!(
                                    "{}: {e}",
                                    tr4(
                                        "Dừng thất bại",
                                        "Terminate failed",
                                        "结束失败",
                                        "Ошибка завершения"
                                    )
                                ),
                            }
                            .into(),
                        );
                    }
                });
            });
            return;
        }
        let res = crate::modules::rammap::terminate_process_by_pid(pid_u);
        if let Some(u) = ui_k.upgrade() {
            u.set_hw_map_status(
                match res {
                    Ok(()) => format!(
                        "{} PID {pid_u}",
                        tr4("Đã dừng", "Terminated", "已结束", "Завершён")
                    ),
                    Err(e) => format!(
                        "{}: {e}",
                        tr4(
                            "Dừng thất bại",
                            "Terminate failed",
                            "结束失败",
                            "Ошибка завершения"
                        )
                    ),
                }
                .into(),
            );
        }
        trigger_refresh(ui_k.clone(), s_k.clone());
    });

    let ui_i = ui.as_weak();
    let s_i = state.clone();
    ui.on_hw_isolate_process_net(move |pid| {
        if pid <= 0 {
            return;
        }
        let pid_u = pid as u32;
        let wfp = s_i.wfp_blocker.clone();
        let ui_bg = ui_i.clone();
        let s_after = s_i.clone();
        s_i.runtime.spawn(async move {
            let res = if crate::modules::service::remote_mode() {
                tokio::task::spawn_blocking(move || {
                    crate::app::control_plane::CoreClient::send(
                        crate::modules::service::protocol::CoreRequest::IsolateProcessNet {
                            pid: pid_u,
                        },
                        std::time::Duration::from_secs(5),
                    )
                })
                .await
                .unwrap_or_else(|e| Err(format!("task: {e}")))
            } else {
                tokio::task::spawn_blocking(move || {
                    match crate::modules::rammap::check_live_pid_critical(pid_u)? {
                        Some((_, exe)) if !exe.is_empty() => wfp.isolate_app_path(&exe),
                        _ => Err(tr4(
                            "Không đọc được đường dẫn tệp thực thi của tiến trình",
                            "Could not resolve process executable path",
                            "无法获取进程可执行文件路径",
                            "Не удалось определить путь процесса",
                        )
                        .to_string()),
                    }
                })
                .await
                .unwrap_or_else(|e| Err(format!("task: {e}")))
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_bg.upgrade() {
                    u.set_hw_map_status(
                        match res {
                            Ok(()) => format!(
                                "{} PID {pid_u}",
                                tr4(
                                    "Đã cô lập mạng",
                                    "Isolated network for",
                                    "已隔离网络",
                                    "Сеть изолирована для"
                                )
                            ),
                            Err(e) => format!(
                                "{}: {e}",
                                tr4(
                                    "Cô lập thất bại",
                                    "Isolate failed",
                                    "隔离失败",
                                    "Ошибка изоляции"
                                )
                            ),
                        }
                        .into(),
                    );
                    trigger_refresh(ui_bg.clone(), s_after.clone());
                }
            });
        });
    });

    let ui_u = ui.as_weak();
    let s_u = state.clone();
    ui.on_hw_unisolate_process_net(move |pid| {
        if pid <= 0 {
            return;
        }
        let pid_u = pid as u32;
        let wfp = s_u.wfp_blocker.clone();
        let ui_bg = ui_u.clone();
        let s_after = s_u.clone();
        s_u.runtime.spawn(async move {
            let res = if crate::modules::service::remote_mode() {
                tokio::task::spawn_blocking(move || {
                    crate::app::control_plane::CoreClient::send(
                        crate::modules::service::protocol::CoreRequest::UnisolateProcessNet {
                            pid: pid_u,
                        },
                        std::time::Duration::from_secs(5),
                    )
                })
                .await
                .unwrap_or_else(|e| Err(format!("task: {e}")))
            } else {
                tokio::task::spawn_blocking(move || {
                    match crate::modules::rammap::check_live_pid_critical(pid_u)? {
                        Some((_, exe)) if !exe.is_empty() => wfp.unisolate_app_path(&exe),
                        _ => Err(tr4(
                            "Không đọc được đường dẫn tệp thực thi của tiến trình",
                            "Could not resolve process executable path",
                            "无法获取进程可执行文件路径",
                            "Не удалось определить путь процесса",
                        )
                        .to_string()),
                    }
                })
                .await
                .unwrap_or_else(|e| Err(format!("task: {e}")))
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_bg.upgrade() {
                    u.set_hw_map_status(
                        match res {
                            Ok(()) => format!(
                                "{} PID {pid_u}",
                                tr4(
                                    "Đã bỏ cô lập mạng",
                                    "Unisolated network for",
                                    "已解除网络隔离",
                                    "Изоляция снята для"
                                )
                            ),
                            Err(e) => format!(
                                "{}: {e}",
                                tr4(
                                    "Bỏ cô lập thất bại",
                                    "Unisolate failed",
                                    "解除隔离失败",
                                    "Ошибка снятия изоляции"
                                )
                            ),
                        }
                        .into(),
                    );
                    trigger_refresh(ui_bg.clone(), s_after.clone());
                }
            });
        });
    });
}
