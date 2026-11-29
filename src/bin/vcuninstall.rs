//! Удаление программы VC. Пользовательские данные сохраняются по умолчанию.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    if let Err(error) = run() {
        vc::platform::message_box("VCuninstall", &error);
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let install_dir = executable.parent().ok_or("Не удалось определить папку приложения")?.to_path_buf();
    let (paths, _) = vc::storage::Paths::resolve(vc::storage::default_bootstrap_dir());

    print!("Закройте VC, если приложение запущено, затем нажмите Enter: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut closed = String::new();
    io::stdin().read_line(&mut closed).map_err(|e| e.to_string())?;

    let keep_data = !std::env::args().any(|arg| arg == "--remove-data");
    let data_inside_install = is_inside(&paths.data_dir, &install_dir);
    if data_inside_install {
        return Err(format!(
            "Пользовательские данные находятся внутри папки установки:\n{}\n\nПеренесите их в отдельную папку через Настройки → Хранение данных, затем запустите VCuninstall.exe ещё раз.",
            paths.data_dir.display()
        ));
    }

    if !keep_data {
        let prompt = format!(
            "Будут удалены настройки, серверы, подписки и журналы:\n{}\n\nПродолжить? Введите DELETE для подтверждения: ",
            paths.data_dir.display()
        );
        print!("{prompt}");
        io::stdout().flush().map_err(|e| e.to_string())?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
        if answer.trim() != "DELETE" {
            return Err("Удаление данных отменено.".into());
        }
        std::fs::remove_dir_all(&paths.data_dir).map_err(|e| format!("Не удалось удалить данные: {e}"))?;
        if paths.bootstrap_dir != paths.data_dir && paths.bootstrap_dir.is_dir() {
            std::fs::remove_dir_all(&paths.bootstrap_dir).map_err(|e| format!("Не удалось удалить служебные данные: {e}"))?;
        }
    }

    schedule_install_folder_removal(&install_dir)?;
    vc::platform::message_box(
        "VCuninstall",
        if keep_data {
            "VC удаляется. Настройки, серверы, подписки и журналы сохранены."
        } else {
            "VC и пользовательские данные удаляются."
        },
    );
    Ok(())
}

fn is_inside(candidate: &Path, parent: &Path) -> bool {
    let candidate = candidate.canonicalize().unwrap_or_else(|_| candidate.to_path_buf());
    let parent = parent.canonicalize().unwrap_or_else(|_| parent.to_path_buf());
    candidate == parent || candidate.starts_with(parent)
}

#[cfg(windows)]
fn schedule_install_folder_removal(directory: &PathBuf) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let quoted = directory.to_string_lossy().replace('"', "");
    let script = format!("ping 127.0.0.1 -n 3 > nul & rmdir /s /q \"{quoted}\"");
    Command::new("cmd")
        .args(["/C", &script])
        .current_dir(std::env::temp_dir())
        .creation_flags(0x0800_0000)
        .spawn()
        .map_err(|e| format!("Не удалось запланировать удаление папки приложения: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
fn schedule_install_folder_removal(_directory: &PathBuf) -> Result<(), String> {
    Err("Удаление поддерживается в Windows.".into())
}
