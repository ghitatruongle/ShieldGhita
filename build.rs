use std::collections::HashMap;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_ADMIN");
    for file in [
        "ui/app_window.slint",
        "ui/common.slint",
        "ui/widgets.slint",
        "ui/rammap.slint",
        "ui/cpu_map.slint",
        "ui/gpu_map.slint",
        "ui/file_analyzer.slint",
        "ui/adblock_stats.slint",
        "ui/antivirus.slint",
        "ui/vulnscan.slint",
        "ui/vault.slint",
        "ui/pentest.slint",
        "ui/radio.slint",
        "ui/hardening.slint",
        "ui/chrome.slint",
        "ui/edition_stub.slint",
        "ui/tabs/diagnostics.slint",
        "ui/tabs/filter_rules.slint",
        "ui/tabs/modals.slint",
        "ui/tabs/monitor.slint",
        "ui/tabs/overlays.slint",
        "ui/tabs/overview.slint",
        "ui/tabs/security.slint",
        "ui/tabs/settings.slint",
    ] {
        println!("cargo:rerun-if-changed={file}");
    }

    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let admin_enabled = std::env::var_os("CARGO_FEATURE_ADMIN").is_some();
    let admin_bridge = manifest_dir.join("ui/admin_bridge.slint");
    let edition_ui = if admin_enabled && admin_bridge.exists() {
        for admin_file in [
            "ui/admin_bridge.slint",
            "ui/admin_suite.slint",
            "ui/admin_modals.slint",
        ] {
            println!("cargo:rerun-if-changed={admin_file}");
        }
        admin_bridge
    } else {
        manifest_dir.join("ui/edition_stub.slint")
    };

    let library_paths = HashMap::from([("edition-ui".to_string(), edition_ui)]);
    let config = slint_build::CompilerConfiguration::new().with_library_paths(library_paths);
    slint_build::compile_with_config("ui/app_window.slint", config).expect("Slint build failed");
}
