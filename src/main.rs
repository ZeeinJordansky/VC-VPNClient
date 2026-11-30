//! VC — VPNClient: точка входа приложения для Windows.
#![windows_subsystem = "windows"]

mod gui;

use eframe::egui;
use std::time::{Duration, Instant};
use vc::storage::{Paths, default_bootstrap_dir};

const RENDERER_FALLBACK_ARG: &str = "--renderer=wgpu";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let elevated_restart = args.iter().any(|a| a == "--elevated");
    let use_wgpu = args.iter().any(|a| a == RENDERER_FALLBACK_ARG);
    let updated_restart = args.iter().any(|a| a == "--updated");

    // Единственный экземпляр. После перезапуска (права администратора,
    // другой рендерер, обновление) ждём, пока старый процесс освободит мьютекс.
    let deadline = Instant::now() + Duration::from_secs(if elevated_restart || use_wgpu || updated_restart { 6 } else { 0 });
    let guard = loop {
        match vc::platform::acquire_single_instance() {
            Some(g) => break g,
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(200)),
            None => {
                vc::platform::message_box("VC — VPNClient", "VC уже запущен. Найдите его окно на панели задач.");
                return;
            }
        }
    };

    let (paths, warning) = Paths::resolve(default_bootstrap_dir());
    let settings = paths.load_settings();
    if let Err(e) = paths.ensure_dirs() {
        vc::platform::message_box("VC — VPNClient", &format!("Не удалось создать папку данных {}: {e}", paths.data_dir.display()));
    }
    vc::logger::init(&paths.app_log());
    let backup = paths.proxy_backup_file();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("?");
        log::error!("Аварийная ошибка в потоке {name}: {info}");
        // Падение главного потока завершает программу — не оставляем систему
        // с прокси на мёртвый порт. Сбой рабочего потока на сеанс не влияет.
        if name == "main" {
            let _ = vc::sysproxy::restore(&backup);
        }
        default_hook(info);
    }));

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("VC — VPNClient")
        .with_app_id("VC-VPNClient")
        .with_inner_size([1000.0, 680.0])
        .with_min_inner_size([860.0, 580.0])
        .with_decorations(!settings.custom_window_frame);
    if let Some(icon) = gui::app::window_icon() {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        renderer: if use_wgpu { eframe::Renderer::Wgpu } else { eframe::Renderer::Glow },
        ..Default::default()
    };

    let mut guard = Some(guard);
    let result = eframe::run_native(
        "VC-VPNClient",
        options,
        Box::new(move |cc| Ok(Box::new(gui::app::VcApp::new(cc, paths, warning, guard.take())))),
    );
    if let Err(e) = result {
        log::error!("Ошибка графической подсистемы ({}): {e}", if use_wgpu { "wgpu" } else { "OpenGL" });
        if !use_wgpu && relaunch_with_wgpu() {
            return;
        }
        vc::platform::message_box("VC — VPNClient", &format!("Не удалось открыть окно: {e}"));
    }
}

/// OpenGL может быть недоступен (виртуальные машины, RDP без драйвера) —
/// тогда перезапускаемся с рендерером wgpu (DirectX 12 / WARP).
fn relaunch_with_wgpu() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    std::process::Command::new(exe).arg(RENDERER_FALLBACK_ARG).spawn().is_ok()
}
