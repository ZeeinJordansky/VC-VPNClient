//! Ручная проверка и установка обновления VC.

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

fn main() {
    if let Err(error) = run() {
        vc::platform::message_box("VCupdater", &error);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let updater = std::env::current_exe().map_err(|e| e.to_string())?;
    let directory = updater.parent().ok_or("Не удалось определить папку приложения")?;
    let app = directory.join("VC.exe");
    if !app.is_file() {
        return Err("VC.exe не найден. Поместите VCupdater.exe рядом с VC.exe.".into());
    }

    vc::platform::message_box("VCupdater", "Проверяю наличие новой версии VC.");
    let release = vc::self_update::check(None)?.ok_or_else(|| {
        format!("Новых версий нет. Установлена версия {}.", vc::self_update::current_version())
    })?;

    let progress = Arc::new(vc::core_install::Progress::default());
    vc::self_update::download(&release, &app, progress, None)?;
    vc::platform::message_box(
        "VCupdater",
        &format!(
            "Версия {} загружена и проверена по SHA-256.\n\nЗакройте окно VC, затем нажмите OK для установки.",
            release.version
        ),
    );

    vc::self_update::apply(&app)?;
    Command::new(&app)
        .spawn()
        .map_err(|e| format!("Обновление установлено, но VC не удалось запустить: {e}"))?;
    vc::platform::message_box("VCupdater", &format!("VC успешно обновлён до версии {}.", release.version));
    Ok(())
}
