use crate::app::AppState;
use slint::ComponentHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, UNIX_EPOCH};

static WIFI_PROBE_ABORT: AtomicBool = AtomicBool::new(false);

static LAST_SCAN: RwLock<Vec<crate::modules::wireless::wifi::bss::BssEntry>> =
    RwLock::new(Vec::new());

#[cfg(feature = "admin")]
fn camera_report_rows() -> Vec<(String, String, String)> {
    crate::modules::local::discovery::unlock_dict::last_results()
        .iter()
        .map(|o| {
            let severity = if o.success { "CRITICAL" } else { "LOW" };
            let detail = if o.success {
                format!(
                    "OK qua {} — {}:{} ({} attempts) — {}",
                    o.vector, o.username, o.password, o.attempts, o.detail
                )
            } else {
                format!("✗ {} — {} attempts", o.vendor, o.attempts)
            };
            (
                severity.to_string(),
                format!("{} {}", o.vendor, o.ip),
                detail,
            )
        })
        .collect()
}

#[cfg(not(feature = "admin"))]
fn camera_report_rows() -> Vec<(String, String, String)> {
    Vec::new()
}

pub fn register(ui: &crate::AppWindow, state: &Arc<AppState>) {
    register_kill_switch(ui);
    register_tls_audit(ui, state);
    register_password_audit(ui, state);
    register_export(ui);
    register_wifi_scan(ui, state);
    register_wifi_psk(ui, state);
    register_wifi_recon(ui, state);
    register_wifi_probe(ui, state);
    register_wifi_allow_unknown(ui, state);
    register_radio(ui, state);
}

fn register_kill_switch(ui: &crate::AppWindow) {
    let ui_kill = ui.as_weak();
    ui.on_pentest_kill_switch(move || {
        WIFI_PROBE_ABORT.store(true, Ordering::SeqCst);
        crate::modules::pentest::authz().kill();
        crate::modules::wireless::wifi::audit::abort_weak_psk();
        if let Some(u) = ui_kill.upgrade() {
            u.set_pentest_status(
                crate::modules::i18n::tr4(
                    "⛔ Đã dừng toàn bộ kiểm tra đang chạy.",
                    "⛔ All running checks stopped.",
                    "⛔ 已停止所有正在运行的检查。",
                    "⛔ Все запущенные проверки остановлены.",
                )
                .into(),
            );
        }
    });
}

fn register_tls_audit(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s_pt = state.clone();
    let ui_pt = ui.as_weak();
    ui.on_pentest_scan_tls(move || {
        let target = match ui_pt.upgrade() {
            Some(u) => u.get_pentest_ip().to_string(),
            None => return,
        };
        let Ok(ip) = target.trim().parse::<std::net::IpAddr>() else {
            if let Some(u) = ui_pt.upgrade() {
                u.set_pentest_status("❌ invalid IP".into());
            }
            return;
        };
        if let Some(u) = ui_pt.upgrade() {
            u.set_pentest_busy(true);
        }
        let ui_weak = ui_pt.clone();
        crate::modules::pentest::authz().rearm();
        s_pt.runtime.spawn(async move {
            let authz_result = crate::modules::pentest::authz().check_target(ip);
            let mut rows: Vec<crate::PentestFindingItem> = Vec::new();
            let status;
            match authz_result {
                Err(e) => status = format!("❌ {e}"),
                Ok(()) => match crate::modules::pentest::tls_audit::audit(ip, 443).await {
                    Ok(report) => {
                        let days = report.days_until_expiry;
                        let (severity, note) = if days < 0 || !report.chain_trusted || !report.hostname_matched {
                            (
                                if days < 0 { "CRITICAL" } else { "HIGH" },
                                if days < 0 {
                                    crate::modules::i18n::tr4("ĐÃ HẾT HẠN", "EXPIRED", "已过期", "ИСТЁК")
                                        .to_string()
                                } else {
                                    report.issues.join("; ")
                                },
                            )
                        } else if days < 14 || report.weak_signature || report.weak_key {
                            (
                                "HIGH",
                                if days < 14 {
                                    format!(
                                        "{} {} {}",
                                        crate::modules::i18n::tr4(
                                            "sắp hết hạn:",
                                            "expiring soon:",
                                            "即将过期:",
                                            "скоро истечёт:"
                                        ),
                                        days,
                                        crate::modules::i18n::tr4("ngày", "days", "天", "дн.")
                                    )
                                } else {
                                    report.issues.join("; ")
                                },
                            )
                        } else {
                            (
                                "LOW",
                                format!(
                                    "{} {} {}",
                                    crate::modules::i18n::tr4("còn", "valid for", "剩余", "осталось"),
                                    days,
                                    crate::modules::i18n::tr4("ngày", "days", "天", "дн.")
                                ),
                            )
                        };
                        let extra = if report.issues.is_empty() {
                            String::new()
                        } else {
                            format!(" [{}]", report.issues.join(", "))
                        };
                        rows.push(crate::PentestFindingItem {
                            target: format!("{ip}:443").into(),
                            category: "TLS certificate".into(),
                            severity: severity.into(),
                            detail: format!(
                                "{} ({}) {}{} — {}",
                                report.protocol_version,
                                report.cipher_suite,
                                note,
                                extra,
                                report.fingerprint_sha256
                            )
                            .into(),
                            recommendation: crate::modules::i18n::tr4(
                                "Thay chứng chỉ trước khi hết hạn; tắt TLS 1.0/1.1 nếu thiết bị hỗ trợ.",
                                "Renew the certificate before expiry; disable TLS 1.0/1.1 if supported.",
                                "在到期前更换证书；若设备支持请禁用 TLS 1.0/1.1。",
                                "Обновите сертификат до истечения; отключите TLS 1.0/1.1.",
                            )
                            .into(),
                        });
                        status = format!("✔ TLS {} — {}", report.protocol_version, note);
                    }
                    Err(e) => status = format!("❌ {e}"),
                },
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    u.set_pentest_findings(slint::ModelRc::new(slint::VecModel::from(rows)));
                    u.set_pentest_status(status.into());
                    u.set_pentest_busy(false);
                }
            });
        });
    });
}

fn register_password_audit(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s_pt = state.clone();
    let ui_pt = ui.as_weak();
    ui.on_pentest_password_audit(move || {
        let target = match ui_pt.upgrade() {
            Some(u) => u.get_pentest_ip().to_string(),
            None => return,
        };
        let parts: Vec<&str> = target.split(':').collect();
        let Ok(ip) = parts[0].trim().parse::<std::net::IpAddr>() else {
            if let Some(u) = ui_pt.upgrade() {
                u.set_pentest_status("❌ invalid IP".into());
            }
            return;
        };
        let port: u16 = parts.get(1).and_then(|p| p.parse().ok()).unwrap_or(80);
        if let Some(u) = ui_pt.upgrade() {
            u.set_pentest_busy(true);
            u.set_pentest_status(
                crate::modules::i18n::tr4(
                    "⏳ Đang thử lần lượt mật khẩu mặc định (1 lần/giây)...",
                    "⏳ Trying default passwords one by one (1/s)...",
                    "⏳ 正在逐个尝试默认密码（每秒 1 次）...",
                    "⏳ Перебор заводских паролей (1/с)...",
                )
                .into(),
            );
        }
        let ui_weak = ui_pt.clone();
        crate::modules::pentest::authz().rearm();
        s_pt.runtime.spawn(async move {
            let authz_result = crate::modules::pentest::authz().check_target(ip);
            let mut rows: Vec<crate::PentestFindingItem> = Vec::new();
            let status;
            match authz_result {
                Err(e) => status = format!("❌ {e}"),
                Ok(()) => {
                    let outcome = crate::modules::pentest::password_audit_http(ip, port).await;
                    match outcome {
                        Ok(summary) => {
                            let success = summary.contains("PHẢI ĐỔI")
                                || summary.contains("CHANGE IT")
                                || summary.contains("立即")
                                || summary.contains("СРОЧНО");
                            rows.push(crate::PentestFindingItem {
                                target: format!("{ip}:{port}").into(),
                                category: "HTTP Basic default-cred audit".into(),
                                severity: if success { "CRITICAL".into() } else { "LOW".into() },
                                detail: summary.clone().into(),
                                recommendation: if success {
                                    crate::modules::i18n::tr4(
                                        "Đổi mật khẩu ngay, tắt tài khoản mặc định, bật HTTPS nếu thiết bị hỗ trợ.",
                                        "Change the password now, disable the default account, enable HTTPS if supported.",
                                        "立即更改密码，禁用默认账户，若支持请启用 HTTPS。",
                                        "Смените пароль, отключите аккаунт по умолчанию, включите HTTPS.",
                                    )
                                } else {
                                    crate::modules::i18n::tr4(
                                        "Thiết bị cứng đầu với mật khẩu mặc định — vẫn nên đổi mật khẩu định kỳ.",
                                        "Device resisted default passwords — still rotate passwords periodically.",
                                        "设备抵御了默认密码 — 仍应定期更换密码。",
                                        "Устройство устояло — всё равно меняйте пароли периодически.",
                                    )
                                }
                                .to_string()
                                .into(),
                            });
                            status = format!("✔ {summary}");
                        }
                        Err(e) => status = format!("❌ {e}"),
                    }
                }
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    u.set_pentest_findings(slint::ModelRc::new(slint::VecModel::from(rows)));
                    u.set_pentest_status(status.into());
                    u.set_pentest_busy(false);
                }
            });
        });
    });
}

fn register_export(ui: &crate::AppWindow) {
    let ui_pt = ui.as_weak();
    ui.on_pentest_export_report(move || {
        let Some(u) = ui_pt.upgrade() else { return };
        use slint::Model as _;
        let model = u.get_pentest_findings();
        let mut sections: Vec<crate::modules::pentest::ReportSection<'_>> = Vec::new();
        let mut rows: Vec<(String, String, String)> = Vec::new();
        for index in 0..model.row_count() {
            if let Some(item) = model.row_data(index) {
                rows.push((
                    item.severity.to_string(),
                    item.target.to_string(),
                    format!("{} — {}", item.detail, item.recommendation),
                ));
            }
        }
        if rows.is_empty() {
            return;
        }
        sections.push(("Findings", rows));
        let cam_rows = camera_report_rows();
        if !cam_rows.is_empty() {
            sections.push(("Camera Unlock Advanced", cam_rows));
        }
        let target = u.get_pentest_ip().to_string();
        match crate::modules::pentest::export_pentest_report_html(&target, &sections) {
            Ok(path) => u.set_pentest_status(
                format!(
                    "💾 {}: {}",
                    crate::modules::i18n::tr4(
                        "Đã xuất báo cáo",
                        "Report exported",
                        "已导出报告",
                        "Отчёт сохранён"
                    ),
                    path
                )
                .into(),
            ),
            Err(e) => u.set_pentest_status(format!("❌ {e}").into()),
        }
    });
}

fn register_wifi_scan(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s_wf = state.clone();
    let ui_wf = ui.as_weak();
    ui.on_wifi_audit_scan(move || {
        if let Some(u) = ui_wf.upgrade() {
            u.set_pentest_busy(true);
        }
        let ui_weak = ui_wf.clone();
        s_wf.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let visible = crate::modules::wireless::wifi::audit::survey_visible_networks();
                let profiles = crate::modules::wireless::wifi::audit::stored_profiles();
                (visible, profiles)
            })
            .await
            .unwrap_or_default();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    let (visible, profiles) = result;
                    let mut wifi_rows: Vec<crate::WifiNetworkItem> = visible
                        .iter()
                        .map(|entry| crate::WifiNetworkItem {
                            ssid: entry.ssid.clone().into(),
                            auth: entry.auth.clone().into(),
                            cipher: entry.cipher.clone().into(),
                            signal: entry.signal_percent as i32,
                            is_weak: entry.is_weak,
                            note: entry.note.clone().into(),
                        })
                        .collect();
                    for profile in &profiles {
                        wifi_rows.push(crate::WifiNetworkItem {
                            ssid: profile.ssid.clone().into(),
                            auth: profile.auth.clone().into(),
                            cipher: profile.cipher.clone().into(),
                            signal: profile.strength_score,
                            is_weak: profile.is_weak,
                            note: format!(
                                "{} {} ({}: {})",
                                crate::modules::i18n::tr4(
                                    "đã lưu, điểm",
                                    "stored, score",
                                    "已存，得分",
                                    "сохранён, баллы"
                                ),
                                profile.strength_score,
                                crate::modules::i18n::tr4("khóa", "key", "密钥", "ключ"),
                                profile.key_preview
                            )
                            .into(),
                        });
                    }
                    let weak = wifi_rows.iter().filter(|r| r.is_weak).count();
                    u.set_pentest_wifi(slint::ModelRc::new(slint::VecModel::from(wifi_rows)));
                    u.set_pentest_status(
                        format!(
                            "✔ {} {} · {} {}",
                            visible.len(),
                            crate::modules::i18n::tr4(
                                "AP thấy được",
                                "APs visible",
                                "可见 AP",
                                "видимых AP"
                            ),
                            weak,
                            crate::modules::i18n::tr4(
                                "mạng yếu",
                                "weak networks",
                                "弱网络",
                                "слабых сетей"
                            )
                        )
                        .into(),
                    );
                    u.set_pentest_busy(false);
                }
            });
        });
    });
}

fn register_wifi_psk(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s_wf = state.clone();
    let ui_wf = ui.as_weak();
    ui.on_wifi_audit_weak_psk(move || {
        let ssid = match ui_wf.upgrade() {
            Some(u) => u.get_pentest_ssid().to_string(),
            None => return,
        };
        if let Some(u) = ui_wf.upgrade() {
            u.set_pentest_busy(true);
            u.set_pentest_status(
                crate::modules::i18n::tr4(
                    "⏳ Đang thử PSK yếu (mỗi lần ~6 giây, Wi-Fi có thể ngắt tạm)...",
                    "⏳ Trying weak PSKs (~6s each, Wi-Fi may briefly drop)...",
                    "⏳ 正在尝试弱 PSK（每次约 6 秒，Wi-Fi 可能短暂断开）...",
                    "⏳ Перебор слабых PSK (~6 с каждый, Wi-Fi может кратко отпасть)...",
                )
                .into(),
            );
        }
        let ui_weak = ui_wf.clone();
        crate::modules::pentest::authz().rearm();
        s_wf.runtime.spawn(async move {
            let outcome = tokio::task::spawn_blocking(move || {
                crate::modules::wireless::wifi::audit::attempt_weak_psk(&ssid)
            })
            .await
            .unwrap_or_else(|e| Err(format!("task: {e}")));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    match outcome {
                        Ok(result) => {
                            let mut rows: Vec<crate::PentestFindingItem> = Vec::new();
                            rows.push(crate::PentestFindingItem {
                                target: result
                                    .cracked_password
                                    .clone()
                                    .unwrap_or_else(|| "-".into())
                                    .into(),
                                category: format!(
                                    "{} {}",
                                    crate::modules::i18n::tr4(
                                        "Wi-Fi PSK,",
                                        "Wi-Fi PSK,",
                                        "Wi-Fi PSK,",
                                        "Wi-Fi PSK,"
                                    ),
                                    result.attempts
                                )
                                .into(),
                                severity: if result.cracked_password.is_some() {
                                    "CRITICAL".into()
                                } else {
                                    "LOW".into()
                                },
                                detail: result.summary.clone().into(),
                                recommendation: if result.cracked_password.is_some() {
                                    crate::modules::i18n::tr4(
                                        "Đổi mật khẩu Wi-Fi sang WPA2/WPA3 với mật khẩu mạnh ngay.",
                                        "Switch the Wi-Fi to WPA2/WPA3 with a strong passphrase now.",
                                        "立即将 Wi-Fi 改为 WPA2/WPA3 并使用强密码。",
                                        "Смените Wi-Fi на WPA2/WPA3 с надёжным паролем.",
                                    )
                                } else {
                                    crate::modules::i18n::tr4(
                                        "Không lộ mật khẩu yếu — vẫn nên kiểm tra định kỳ.",
                                        "No weak password found — still re-check periodically.",
                                        "未发现弱密码 — 仍应定期复查。",
                                        "Слабый пароль не найден — проверяйте периодически.",
                                    )
                                }
                                .into(),
                            });
                            u.set_pentest_findings(slint::ModelRc::new(slint::VecModel::from(rows)));
                            u.set_pentest_status(format!("✔ {}", result.summary).into());
                        }
                        Err(e) => u.set_pentest_status(format!("❌ {e}").into()),
                    }
                    u.set_pentest_busy(false);
                }
            });
        });
    });
}

fn register_wifi_recon(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    let ui_w = ui.as_weak();
    ui.on_wifi_recon_scan(move || {
        if let Some(u) = ui_w.upgrade() {
            u.set_wifi_probe_status(
                crate::modules::i18n::tr4(
                    "⏳ Đang quét AP…",
                    "⏳ Scanning APs…",
                    "⏳ 正在扫描 AP…",
                    "⏳ Сканирование AP…",
                )
                .into(),
            );
        }
        let retention = s
            .config
            .read()
            .map(|c| c.wifi_known_retention_hours)
            .unwrap_or(168);
        let ui_weak = ui_w.clone();
        s.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let bss = crate::modules::wireless::wifi::bss::scan_bss();
                let now = chrono::Local::now().timestamp();
                let mut known = crate::modules::wireless::wifi::known::KnownDb::load();
                let known_before = known.clone();
                let findings =
                    crate::modules::wireless::wifi::recon::analyze(&bss, &known_before, now);
                known.merge(&bss, now);
                known.prune(retention, now);
                known.save();
                if let Ok(mut guard) = LAST_SCAN.write() {
                    *guard = bss.clone();
                }
                (bss.len(), findings)
            })
            .await
            .unwrap_or((0, Vec::new()));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    let (count, findings) = result;
                    let rows: Vec<crate::WifiFindingItem> = findings
                        .iter()
                        .map(|f| crate::WifiFindingItem {
                            severity: f.severity.as_str().into(),
                            kind: f.kind.into(),
                            ssid: f.ssid.clone().into(),
                            bssid: f.bssid.clone().into(),
                            detail: f.detail.clone().into(),
                        })
                        .collect();
                    u.set_wifi_findings(slint::ModelRc::new(slint::VecModel::from(rows)));
                    let new_aps = findings.iter().filter(|f| f.kind == "new-ap").count();
                    let high = findings
                        .iter()
                        .filter(|f| {
                            f.severity == crate::modules::wireless::wifi::recon::Severity::High
                        })
                        .count();
                    u.set_wifi_probe_status(
                        format!(
                            "✔ {count} AP · {new_aps} {} · {high} {}",
                            crate::modules::i18n::tr4("mới", "new", "新", "новых"),
                            crate::modules::i18n::tr4(
                                "cảnh báo cao",
                                "high alerts",
                                "高警报",
                                "высоких тревог"
                            ),
                        )
                        .into(),
                    );
                }
            });
        });
    });
}

fn register_wifi_probe(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    let ui_w = ui.as_weak();
    ui.on_wifi_probe_run(move || {
        let (enabled, allow_unknown, interval_ms, max_attempts) = match s.config.read() {
            Ok(c) => (
                c.wifi_probe_enabled,
                c.wifi_probe_allow_unknown,
                c.wifi_probe_interval_ms,
                c.wifi_probe_max_attempts,
            ),
            Err(_) => (false, false, 6000, 8),
        };
        if !enabled {
            if let Some(u) = ui_w.upgrade() {
                u.set_wifi_probe_status(
                    crate::modules::i18n::tr4(
                        "⛔ Tính năng thử PSK đang tắt trong config.toml (wifi_probe_enabled).",
                        "⛔ PSK probing is disabled in config.toml (wifi_probe_enabled).",
                        "⛔ config.toml 中已禁用 PSK 探测（wifi_probe_enabled）。",
                        "⛔ Перебор PSK отключён в config.toml (wifi_probe_enabled).",
                    )
                    .into(),
                );
            }
            return;
        }
        let ssid = match ui_w.upgrade() {
            Some(u) => u.get_wifi_probe_ssid().to_string(),
            None => return,
        };
        let ssid = ssid.trim().to_string();
        if ssid.is_empty() {
            return;
        }
        let now = chrono::Local::now().timestamp();
        if !crate::modules::wireless::wifi::probe::allowed_now(now, 600) {
            if let Some(u) = ui_w.upgrade() {
                u.set_wifi_probe_status(
                    crate::modules::i18n::tr4(
                        "⏳ Còn trong cooldown 10 phút — thử lại sau.",
                        "⏳ Still in the 10-minute cooldown — retry later.",
                        "⏳ 仍在 10 分钟冷却中 — 请稍后重试。",
                        "⏳ Ещё в 10-минутном кулдауне — повторите позже.",
                    )
                    .into(),
                );
            }
            return;
        }
        if let Err(e) = crate::modules::pentest::authz().check_ap_target(&ssid, allow_unknown) {
            if let Some(u) = ui_w.upgrade() {
                u.set_wifi_probe_status(format!("❌ {e}").into());
            }
            return;
        }
        let vendor = LAST_SCAN
            .read()
            .ok()
            .and_then(|g| {
                g.iter()
                    .find(|e| e.ssid == ssid)
                    .map(|e| crate::modules::monitor::oui_db::lookup_vendor(&e.bssid))
            })
            .unwrap_or_default();
        let nonce = UNIX_EPOCH
            .elapsed()
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let plan = match crate::modules::wireless::wifi::probe::plan(&ssid, &vendor, nonce) {
            Ok(p) => p,
            Err(e) => {
                if let Some(u) = ui_w.upgrade() {
                    u.set_wifi_probe_status(format!("❌ {e}").into());
                }
                return;
            }
        };
        if let Some(u) = ui_w.upgrade() {
            u.set_wifi_probe_busy(true);
            u.set_wifi_probe_status(
                crate::modules::i18n::tr4(
                    "⏳ Đang thử mật khẩu (mỗi lần ~6s, Wi-Fi có thể ngắt tạm)…",
                    "⏳ Trying passwords (~6s each, Wi-Fi may briefly drop)…",
                    "⏳ 正在尝试密码（每次约 6 秒，Wi-Fi 可能短暂断开）…",
                    "⏳ Перебор паролей (~6 с каждый, Wi-Fi может кратко отпасть)…",
                )
                .into(),
            );
        }
        WIFI_PROBE_ABORT.store(false, Ordering::SeqCst);
        crate::modules::pentest::authz().rearm();
        let interval = Duration::from_millis(interval_ms.clamp(3000, 30000));
        let max = max_attempts.clamp(4, 32);
        let ui_weak = ui_w.clone();
        s.runtime.spawn(async move {
            let outcome = tokio::task::spawn_blocking(move || {
                crate::modules::wireless::wifi::probe::mark_attempt(
                    chrono::Local::now().timestamp(),
                );
                crate::modules::wireless::wifi::probe::run(&plan, interval, max, &WIFI_PROBE_ABORT)
            })
            .await
            .unwrap_or_else(|e| {
                crate::modules::wireless::wifi::probe::AttemptResult::Error(format!("task: {e}"))
            });
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    u.set_wifi_probe_busy(false);
                    let msg = match outcome {
                        crate::modules::wireless::wifi::probe::AttemptResult::Success(p) => {
                            format!(
                                "✔ {} — {}",
                                p,
                                crate::modules::i18n::tr4(
                                    "đổi mật khẩu ngay",
                                    "change the password now",
                                    "立即更改密码",
                                    "смените пароль сейчас"
                                )
                            )
                        }
                        crate::modules::wireless::wifi::probe::AttemptResult::Exhausted => {
                            crate::modules::i18n::tr4(
                                "Không có mật khẩu mặc định/yếu nào khớp.",
                                "No default/weak password matched.",
                                "没有匹配的默认/弱密码。",
                                "Совпадений нет.",
                            )
                            .to_string()
                        }
                        crate::modules::wireless::wifi::probe::AttemptResult::Aborted => {
                            crate::modules::i18n::tr4(
                                "⛔ Đã dừng.",
                                "⛔ Stopped.",
                                "⛔ 已停止。",
                                "⛔ Остановлено.",
                            )
                            .to_string()
                        }
                        crate::modules::wireless::wifi::probe::AttemptResult::Error(e) => {
                            format!("❌ {e}")
                        }
                    };
                    u.set_wifi_probe_status(msg.into());
                }
            });
        });
    });

    let ui_c = ui.as_weak();
    ui.on_wifi_probe_cancel(move || {
        WIFI_PROBE_ABORT.store(true, Ordering::SeqCst);
        if let Some(u) = ui_c.upgrade() {
            u.set_wifi_probe_status(
                crate::modules::i18n::tr4(
                    "⛔ Đã gửi lệnh dừng…",
                    "⛔ Stop requested…",
                    "⛔ 已请求停止…",
                    "⛔ Остановка запрошена…",
                )
                .into(),
            );
        }
    });
}

fn register_wifi_allow_unknown(ui: &crate::AppWindow, state: &Arc<AppState>) {
    if let Ok(cfg) = state.config.read() {
        ui.set_wifi_probe_allow_unknown(cfg.wifi_probe_allow_unknown);
    }

    let s = state.clone();
    let ui_t = ui.as_weak();
    ui.on_wifi_probe_allow_unknown_toggled(move |new_value| {
        if new_value {
            if let Some(u) = ui_t.upgrade() {
                u.set_wifi_allow_modal_open(true);
            }
        } else {
            if let Some(u) = ui_t.upgrade() {
                u.set_wifi_allow_modal_open(false);
            }
            if let Ok(mut cfg) = s.config.write() {
                cfg.wifi_probe_allow_unknown = false;
                let _ = cfg.save();
            }
            crate::modules::pentest::authz().audit(
                "PROBE_ALLOW_UNKNOWN_DISABLED",
                "-",
                "toggled off",
            );
        }
    });

    let s2 = state.clone();
    let ui_cf = ui.as_weak();
    ui.on_wifi_probe_allow_unknown_confirm(move |confirmed| {
        if let Some(u) = ui_cf.upgrade() {
            u.set_wifi_allow_modal_open(false);
            if !confirmed {
                u.set_wifi_probe_allow_unknown(false);
            }
        }
        if confirmed {
            if let Ok(mut cfg) = s2.config.write() {
                cfg.wifi_probe_allow_unknown = true;
                let _ = cfg.save();
            }
            crate::modules::pentest::authz().audit(
                "PROBE_ALLOW_UNKNOWN_ENABLED",
                "-",
                "user confirmed two-step",
            );
        }
    });
}

fn radio_status(ui: &slint::Weak<crate::AppWindow>, text: String) {
    let ui = ui.clone();
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(u) = ui.upgrade() {
            u.set_radio_status(text.into());
        }
    });
}

fn register_radio(ui: &crate::AppWindow, state: &Arc<AppState>) {
    if let Ok(cfg) = state.config.read() {
        ui.set_radio_host(cfg.radio_rtl_tcp_host.clone().into());
        ui.set_radio_port(cfg.radio_rtl_tcp_port as i32);
        ui.set_radio_volume_value(cfg.radio_volume.min(100) as i32);
        ui.set_radio_country(cfg.radio_country.clone().into());
    }
    register_radio_detect(ui);
    register_radio_connect(ui, state);
    register_radio_scan_band(ui, state);
    register_radio_tune(ui, state);
    register_radio_stop(ui, state);
    register_radio_search(ui, state);
    register_radio_play(ui, state);
    register_radio_volume(ui, state);
}

fn register_radio_detect(ui: &crate::AppWindow) {
    let ui_d = ui.as_weak();
    ui.on_radio_detect(move || {
        if let Some(u) = ui_d.upgrade() {
            u.set_radio_busy(true);
        }
        let ui_weak = ui_d.clone();
        std::thread::spawn(move || {
            let devices = crate::modules::radio::sdr::detect();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    let rows: Vec<crate::RadioDeviceItem> = devices
                        .iter()
                        .map(|device| crate::RadioDeviceItem {
                            name: device.name.clone().into(),
                            instance_id: device.instance_id.clone().into(),
                            status: device.status.clone().into(),
                        })
                        .collect();
                    let count = rows.len();
                    u.set_radio_devices(slint::ModelRc::new(slint::VecModel::from(rows)));
                    u.set_radio_busy(false);
                    u.set_radio_status(
                        if count == 0 {
                            crate::modules::i18n::tr4(
                                "❌ Không thấy RTL-SDR nào được cắm.",
                                "❌ No RTL-SDR plugged in.",
                                "❌ 未检测到 RTL-SDR。",
                                "❌ RTL-SDR не найден.",
                            )
                            .to_string()
                        } else {
                            format!(
                                "✔ {count} {}",
                                crate::modules::i18n::tr4(
                                    "thiết bị SDR",
                                    "SDR device(s)",
                                    "个 SDR 设备",
                                    "устройств(а) SDR"
                                )
                            )
                        }
                        .into(),
                    );
                }
            });
        });
    });
}

fn register_radio_connect(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    let ui_c = ui.as_weak();
    ui.on_radio_connect(move |host, port| {
        let host = host.trim().to_string();
        if host.is_empty() {
            radio_status(&ui_c, "❌ host".to_string());
            return;
        }
        let port = port.clamp(1, 65_535) as u16;
        if let Some(u) = ui_c.upgrade() {
            u.set_radio_busy(true);
        }
        let session = s.radio.clone();
        let ui_weak = ui_c.clone();
        s.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let stream = crate::modules::radio::rtl_tcp::RtlStream::connect(
                    &host,
                    port,
                    crate::modules::radio::demod::SAMPLE_RATE,
                    100_000_000,
                )?;
                let header = stream.header();
                let mut guard = session.lock().map_err(|_| "session lock".to_string())?;
                guard.stream = Some(stream);
                Ok::<_, String>(header)
            })
            .await
            .unwrap_or_else(|error| Err(format!("join: {error}")));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    u.set_radio_busy(false);
                    u.set_radio_status(
                        match result {
                            Ok(header) => format!(
                                "✔ rtl_tcp connected — tuner {} · {} {}",
                                header.tuner_type,
                                header.gain_count,
                                crate::modules::i18n::tr4(
                                    "mức khuếch đại",
                                    "gain steps",
                                    "增益级",
                                    "ступеней усиления"
                                )
                            ),
                            Err(error) => format!("❌ {error}"),
                        }
                        .into(),
                    );
                }
            });
        });
    });
}

fn register_radio_scan_band(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    let ui_s = ui.as_weak();
    ui.on_radio_scan_band(move || {
        if let Some(u) = ui_s.upgrade() {
            u.set_radio_busy(true);
            u.set_radio_status(
                crate::modules::i18n::tr4(
                    "⏳ Đang quét 87.5–108 MHz…",
                    "⏳ Scanning 87.5–108 MHz…",
                    "⏳ 正在扫描 87.5–108 MHz…",
                    "⏳ Сканирование 87,5–108 МГц…",
                )
                .into(),
            );
        }
        let session = s.radio.clone();
        let ui_weak = ui_s.clone();
        s.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let mut guard = session.lock().map_err(|_| "session lock".to_string())?;
                let stream = guard
                    .stream
                    .as_mut()
                    .ok_or_else(|| "chưa kết nối rtl_tcp".to_string())?;
                crate::modules::radio::scan::scan_band(stream)
            })
            .await
            .unwrap_or_else(|error| Err(format!("join: {error}")));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    u.set_radio_busy(false);
                    match result {
                        Ok(peaks) => {
                            let rows: Vec<crate::RadioStationItem> = peaks
                                .iter()
                                .map(|peak| crate::RadioStationItem {
                                    label: format!("{:.1} MHz", peak.freq_hz as f32 / 1_000_000.0)
                                        .into(),
                                    detail: format!("{:.1} dB", peak.power_db).into(),
                                    url: String::new().into(),
                                    freq: peak.freq_hz as i32,
                                })
                                .collect();
                            let count = rows.len();
                            u.set_radio_peaks(slint::ModelRc::new(slint::VecModel::from(rows)));
                            u.set_radio_status(
                                format!(
                                    "✔ {count} {}",
                                    crate::modules::i18n::tr4(
                                        "đài tìm thấy",
                                        "station(s) found",
                                        "个电台",
                                        "станций найдено"
                                    )
                                )
                                .into(),
                            );
                        }
                        Err(error) => u.set_radio_status(format!("❌ {error}").into()),
                    }
                }
            });
        });
    });
}

fn register_radio_tune(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    let ui_t = ui.as_weak();
    ui.on_radio_tune(move |freq| {
        let freq = freq.max(1) as u32;
        let session = s.radio.clone();
        let audio = s.audio.clone();
        let ui_weak = ui_t.clone();
        s.runtime.spawn(async move {
            let prepared = tokio::task::spawn_blocking(move || {
                let mut guard = session.lock().map_err(|_| "session lock".to_string())?;
                let stream = guard
                    .stream
                    .as_mut()
                    .ok_or_else(|| "chưa kết nối rtl_tcp".to_string())?;
                stream.retune(freq)?;
                let start = !guard.running.swap(true, Ordering::SeqCst);
                guard.stop.store(false, Ordering::SeqCst);
                if start {
                    guard.queue = crate::modules::radio::output::PcmQueue::new();
                } else {
                    guard.queue.clear();
                }
                let queue = guard.queue.clone();
                let stop = guard.stop.clone();
                let running = guard.running.clone();
                if start {
                    let shared = session.clone();
                    let feed = queue.clone();
                    std::thread::Builder::new()
                        .name("sg-radio-dsp".to_string())
                        .spawn(move || {
                            let mut decimator = crate::modules::radio::demod::FirDecimator::new(
                                crate::modules::radio::demod::TAP_COUNT,
                                0.02,
                                crate::modules::radio::demod::DECIMATION,
                            );
                            let mut raw = vec![0u8; 32_768];
                            loop {
                                if stop.load(Ordering::SeqCst) {
                                    break;
                                }
                                let read = match shared.lock() {
                                    Ok(mut inner) => match inner.stream.as_mut() {
                                        Some(stream) => stream.read_block(&mut raw),
                                        None => break,
                                    },
                                    Err(_) => break,
                                };
                                match read {
                                    Ok(size) => {
                                        let mut audio = Vec::new();
                                        crate::modules::radio::demod::process_block(
                                            &raw[..size],
                                            &mut decimator,
                                            &mut audio,
                                        );
                                        feed.push(&audio);
                                    }
                                    Err(_) => break,
                                }
                            }
                            running.store(false, Ordering::SeqCst);
                        })
                        .map_err(|error| format!("dsp thread: {error}"))?;
                }
                Ok::<_, String>((start, queue))
            })
            .await
            .unwrap_or_else(|error| Err(format!("join: {error}")));
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    match prepared {
                        Ok((start, queue)) => {
                            if start {
                                audio
                                    .send(crate::modules::radio::output::AudioCmd::PlayFeed(queue));
                            }
                            u.set_radio_playing(true);
                            u.set_radio_status(
                                format!("▶ {:.1} MHz", freq as f32 / 1_000_000.0).into(),
                            );
                        }
                        Err(error) => {
                            u.set_radio_playing(false);
                            u.set_radio_status(format!("❌ {error}").into());
                        }
                    }
                }
            });
        });
    });
}

fn register_radio_stop(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    let ui_s = ui.as_weak();
    ui.on_radio_stop(move || {
        let session = s.radio.clone();
        s.audio.send(crate::modules::radio::output::AudioCmd::Stop);
        if let Ok(guard) = session.lock() {
            guard.stop.store(true, Ordering::SeqCst);
            guard.queue.close();
        }
        if let Some(u) = ui_s.upgrade() {
            u.set_radio_playing(false);
            u.set_radio_status(
                crate::modules::i18n::tr4(
                    "⛔ Đã dừng phát.",
                    "⛔ Playback stopped.",
                    "⛔ 已停止播放。",
                    "⛔ Воспроизведение остановлено.",
                )
                .into(),
            );
        }
    });
}

fn register_radio_search(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    let ui_s = ui.as_weak();
    ui.on_radio_internet_search(move |country| {
        let country = country.trim().to_string();
        let country = if country.is_empty() {
            s.config
                .read()
                .map(|cfg| cfg.radio_country.clone())
                .unwrap_or_else(|_| "VN".to_string())
        } else {
            country
        };
        if let Some(u) = ui_s.upgrade() {
            u.set_radio_busy(true);
            u.set_radio_status(
                crate::modules::i18n::tr4(
                    "⏳ Đang tìm đài…",
                    "⏳ Searching stations…",
                    "⏳ 正在查找电台…",
                    "⏳ Поиск станций…",
                )
                .into(),
            );
        }
        let ui_weak = ui_s.clone();
        s.runtime.spawn(async move {
            let result = crate::modules::radio::internet::search_stations(&country, 30).await;
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(u) = ui_weak.upgrade() {
                    u.set_radio_busy(false);
                    match result {
                        Ok(stations) => {
                            let rows: Vec<crate::RadioStationItem> = stations
                                .iter()
                                .map(|station| crate::RadioStationItem {
                                    label: station.name.clone().into(),
                                    detail: format!(
                                        "{} · {} · {} kbps",
                                        station.country, station.codec, station.bitrate
                                    )
                                    .into(),
                                    url: station.url_resolved.clone().into(),
                                    freq: 0,
                                })
                                .collect();
                            let count = rows.len();
                            u.set_radio_stations(slint::ModelRc::new(slint::VecModel::from(rows)));
                            u.set_radio_status(
                                format!(
                                    "✔ {count} {}",
                                    crate::modules::i18n::tr4(
                                        "đài Internet",
                                        "internet station(s)",
                                        "个网络电台",
                                        "интернет-станций"
                                    )
                                )
                                .into(),
                            );
                        }
                        Err(error) => u.set_radio_status(format!("❌ {error}").into()),
                    }
                }
            });
        });
    });
}

fn register_radio_play(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    let ui_p = ui.as_weak();
    ui.on_radio_internet_play(move |url| {
        let url = url.to_string();
        if url.is_empty() {
            return;
        }
        let audio = s.audio.clone();
        audio.send(crate::modules::radio::output::AudioCmd::Stop);
        let ui_weak = ui_p.clone();
        match crate::modules::radio::internet::LiveStream::spawn(url.clone(), &s.runtime) {
            Ok(live) => {
                if let Ok(mut guard) = s.radio.lock() {
                    guard.stop.store(true, Ordering::SeqCst);
                    guard.live = Some(live.clone());
                }
                audio.send(crate::modules::radio::output::AudioCmd::PlayStream(
                    Box::new(live),
                ));
                if let Ok(mut cfg) = s.config.write() {
                    cfg.radio_last_station = url.clone();
                    let _ = cfg.save();
                }
                if let Some(u) = ui_weak.upgrade() {
                    u.set_radio_playing(true);
                    u.set_radio_status(
                        crate::modules::i18n::tr4(
                            "▶ Đang phát luồng Internet…",
                            "▶ Streaming internet station…",
                            "▶ 正在播放网络电台…",
                            "▶ Потоковая передача…",
                        )
                        .into(),
                    );
                }
            }
            Err(error) => {
                if let Some(u) = ui_weak.upgrade() {
                    u.set_radio_playing(false);
                    u.set_radio_status(format!("❌ {error}").into());
                }
            }
        }
    });
}

fn register_radio_volume(ui: &crate::AppWindow, state: &Arc<AppState>) {
    let s = state.clone();
    ui.on_radio_volume_set(move |value| {
        let clamped = value.clamp(0, 100) as u8;
        s.audio
            .send(crate::modules::radio::output::AudioCmd::Volume(
                clamped as f32 / 100.0,
            ));
        if let Ok(mut cfg) = s.config.write() {
            cfg.radio_volume = clamped;
            let _ = cfg.save();
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_wireless_callbacks_are_wired_in_rust() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let slint = root.join("ui").join("pentest.slint");
        let source = std::fs::read_to_string(&slint)
            .unwrap_or_else(|e| panic!("read {}: {e}", slint.display()));
        for callback in [
            "callback wifi-recon-scan();",
            "callback wifi-probe-run();",
            "callback wifi-probe-cancel();",
            "callback wifi-probe-allow-unknown-toggled(bool);",
            "callback wifi-probe-allow-unknown-confirm(bool);",
        ] {
            assert!(
                source.contains(callback),
                "pentest.slint must declare {callback}"
            );
        }

        let handler = root
            .join("src")
            .join("app")
            .join("ui_bridge")
            .join("handlers")
            .join("wireless.rs");
        let text = std::fs::read_to_string(&handler)
            .unwrap_or_else(|e| panic!("read {}: {e}", handler.display()));
        for registration in [
            "on_wifi_recon_scan",
            "on_wifi_probe_run",
            "on_wifi_probe_cancel",
            "on_wifi_probe_allow_unknown_toggled",
            "on_wifi_probe_allow_unknown_confirm",
        ] {
            assert!(
                text.contains(registration),
                "wireless.rs must register {registration} — an unwired callback compiles but the button does nothing"
            );
        }
    }

    #[test]
    fn test_radio_callbacks_are_wired_in_rust() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let slint = root.join("ui").join("radio.slint");
        let source = std::fs::read_to_string(&slint)
            .unwrap_or_else(|e| panic!("read {}: {e}", slint.display()));
        for callback in [
            "callback radio-detect();",
            "callback radio-connect(string, int);",
            "callback radio-scan-band();",
            "callback radio-tune(int);",
            "callback radio-stop();",
            "callback radio-internet-search(string);",
            "callback radio-internet-play(string);",
            "callback radio-volume-set(int);",
        ] {
            assert!(
                source.contains(callback),
                "radio.slint must declare {callback}"
            );
        }

        let handler = root
            .join("src")
            .join("app")
            .join("ui_bridge")
            .join("handlers")
            .join("wireless.rs");
        let text = std::fs::read_to_string(&handler)
            .unwrap_or_else(|e| panic!("read {}: {e}", handler.display()));
        for registration in [
            "on_radio_detect",
            "on_radio_connect",
            "on_radio_scan_band",
            "on_radio_tune",
            "on_radio_stop",
            "on_radio_internet_search",
            "on_radio_internet_play",
            "on_radio_volume_set",
        ] {
            assert!(
                text.contains(registration),
                "wireless.rs must register {registration}"
            );
        }
    }

    #[test]
    fn test_radio_struct_fields_match_slint() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let common = root.join("ui").join("common.slint");
        let source = std::fs::read_to_string(&common)
            .unwrap_or_else(|e| panic!("read {}: {e}", common.display()));
        assert!(source.contains("export struct RadioDeviceItem {"));
        assert!(source.contains("export struct RadioStationItem {"));
        for field in [
            "label: string,",
            "detail: string,",
            "url: string,",
            "freq: int,",
        ] {
            assert!(
                source.contains(field),
                "RadioStationItem must expose {field}"
            );
        }
    }

    #[test]
    fn test_wifi_finding_struct_fields_match_slint() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let common = root.join("ui").join("common.slint");
        let source = std::fs::read_to_string(&common)
            .unwrap_or_else(|e| panic!("read {}: {e}", common.display()));
        assert!(source.contains("export struct WifiFindingItem {"));
        for field in ["severity", "kind", "ssid", "bssid", "detail"] {
            assert!(
                source.contains(&format!("{field}: string,")),
                "WifiFindingItem must expose {field}"
            );
        }
    }
}
