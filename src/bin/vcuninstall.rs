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

    let _instance_guard = vc::platform::acquire_single_instance()
        .ok_or("VC всё ещё запущен. Закройте приложение и повторите удаление.")?;

    let keep_data = !std::env::args().any(|arg| arg == "--remove-data");
    let data_overlaps_install =
        is_inside(&paths.data_dir, &install_dir) || is_inside(&install_dir, &paths.data_dir);
    if data_overlaps_install {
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
fn schedule_install_folder_removal(directory: &Path) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;

    // Путь кодируется как UTF-16LE + Base64, чтобы специальные символы
    // в имени каталога не могли изменить PowerShell-команду.
    let bytes: Vec<u8> = directory
        .as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect();
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
    let installer_pid = std::process::id();
    let script_path = std::env::temp_dir().join(format!(
        "vc-uninstall-{}-{}.ps1",
        installer_pid,
        crate::model::new_id()
    ));
    let script = format!(
        "$ErrorActionPreference = 'Stop'\n\
         $target = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{encoded}'))\n\
         $installerPid = {installer_pid}\n\
         $scriptPath = $MyInvocation.MyCommand.Path\n\
         while (Get-Process -Id $installerPid -ErrorAction SilentlyContinue) {{ Start-Sleep -Milliseconds 250 }}\n\
         Start-Sleep -Milliseconds 500\n\
         try {{ Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction Stop }}\n\
         finally {{ Remove-Item -LiteralPath $scriptPath -Force -ErrorAction SilentlyContinue }}\n"
    );
    std::fs::write(&script_path, script.as_bytes())
        .map_err(|e| format!("Не удалось подготовить безопасное удаление папки приложения: {e}"))?;

    if let Err(error) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"])
        .arg(&script_path)
        .creation_flags(0x0800_0000)
        .spawn()
    {
        let _ = std::fs::remove_file(&script_path);
        return Err(format!("Не удалось запланировать удаление папки приложения: {error}"));
    }
    Ok(())
}

#[cfg(not(windows))]
fn schedule_install_folder_removal(_directory: &Path) -> Result<(), String> {
    Err("Удаление поддерживается в Windows.".into())
}
