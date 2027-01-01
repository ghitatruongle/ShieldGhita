use crate::app::AppState;
use crate::modules::logger::AppLogBuffer;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use tracing::{error, info};

fn wait_for_dns_port_handoff(max_wait: Duration) -> bool {
    let start = std::time::Instant::now();
    loop {
        if std::net::UdpSocket::bind("0.0.0.0:53").is_ok() {
            return true;
        }
        if start.elapsed() >= max_wait {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(windows)]
pub fn dispatch_and_run() -> Result<(), Box<dyn std::error::Error>> {
    windows_service::service_dispatcher::start(
        crate::modules::service::SERVICE_NAME,
        ffi_service_main,
    )?;
    Ok(())
}

#[cfg(not(windows))]
pub fn dispatch_and_run() -> Result<(), Box<dyn std::error::Error>> {
    let signal = Arc::new((Mutex::new(false), Condvar::new()));
    let log_buffer = Arc::new(AppLogBuffer::new(500));
    run_worker(&signal, log_buffer);
    Ok(())
}

#[cfg(windows)]
windows_service::define_windows_service!(ffi_service_main, service_main);

#[cfg(windows)]
fn service_main(_args: Vec<std::ffi::OsString>) {
    let _ = run_as_service();
}

#[cfg(windows)]
fn run_as_service() -> windows_service::Result<()> {
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

    let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
    let handler_sig = stop_signal.clone();
    let event_handler = move |control: ServiceControl| -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                if let Ok(mut stopped) = handler_sig.0.lock() {
                    *stopped = true;
                    handler_sig.1.notify_all();
                }
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    let status_handle =
        service_control_handler::register(crate::modules::service::SERVICE_NAME, event_handler)?;
    let report = |state: ServiceState, wait_hint: Option<Duration>| {
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: wait_hint.unwrap_or(Duration::ZERO),
            process_id: None,
        });
    };
    report(ServiceState::StartPending, Some(Duration::from_secs(30)));

    if !wait_for_dns_port_handoff(Duration::from_secs(5)) {
        error!("Shield Ghita Core: UDP port 53 remained occupied after handoff wait.");
        report(ServiceState::Stopped, None);
        return Ok(());
    }

    let log_buffer = Arc::new(AppLogBuffer::new(500));
    let state = match AppState::new(log_buffer) {
        Ok(state) => state,
        Err(e) => {
            error!("Shield Ghita Core service worker failed to start: {}", e);
            report(ServiceState::Stopped, None);
            return Ok(());
        }
    };
    info!("Shield Ghita Core service running (protection owned by service, session 0)");
    report(ServiceState::Running, None);

    #[cfg(feature = "admin")]
    {
        let panel_enabled = state
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .admin_panel_enabled;
        if panel_enabled {
            let panel_state = state.clone();
            state
                .runtime
                .spawn(async move { crate::modules::panel::PanelServer::serve(panel_state).await });
            info!("Admin panel 2525 started inside service");
        }
    }

    let ipc_state = state.clone();
    state
        .runtime
        .spawn(async move { crate::modules::service::pipe::serve(ipc_state).await });

    let (lock, cvar) = &*stop_signal;
    if let Ok(mut stopped) = lock.lock() {
        while !*stopped {
            stopped = match cvar.wait(stopped) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
    }
    info!("Service stop requested — restoring DNS and disabling WFP before exit");
    report(ServiceState::StopPending, Some(Duration::from_secs(15)));
    #[cfg(feature = "admin")]
    crate::modules::panel::request_shutdown();
    crate::app::ui_bridge::handlers::apply_protection(&state, false);
    let _ = crate::modules::system::dns_manager::restore_system_dns();
    info!("Shield Ghita Core service stopped cleanly");
    report(ServiceState::Stopped, None);
    Ok(())
}

#[cfg(not(windows))]
fn run_worker(stop_signal: &Arc<(Mutex<bool>, Condvar)>, log_buffer: Arc<AppLogBuffer>) {
    if !wait_for_dns_port_handoff(Duration::from_secs(3)) {
        error!("Shield Ghita Core: UDP port 53 occupied.");
        return;
    }
    let state = match AppState::new(log_buffer) {
        Ok(state) => state,
        Err(e) => {
            error!("Shield Ghita Core service worker failed to start: {}", e);
            return;
        }
    };
    info!("Shield Ghita Core worker running (non-Windows dev mode)");
    let ipc_state = state.clone();
    state
        .runtime
        .spawn(async move { crate::modules::service::pipe::serve(ipc_state).await });
    let (lock, cvar) = &**stop_signal;
    if let Ok(mut stopped) = lock.lock() {
        while !*stopped {
            stopped = match cvar.wait(stopped) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
    }
    crate::app::ui_bridge::handlers::apply_protection(&state, false);
    let _ = crate::modules::system::dns_manager::restore_system_dns();
}
