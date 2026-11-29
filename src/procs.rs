//! Поиск и завершение процессов ядра xray.
//!
//! Нужен, когда ядро осталось работать без VC (например, после принудительного
//! завершения клиента или сбоя) и держит локальные порты. По умолчанию
//! завершаются только «свои» процессы — запущенные из папок ядра VC;
//! чужие xray.exe (другие клиенты) трогаются только по явному выбору.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XrayProc {
    pub pid: u32,
    /// Полный путь к исполняемому файлу; `None`, если ОС не дала его прочитать.
    pub path: Option<PathBuf>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KillReport {
    pub killed: usize,
    pub failed: usize,
    /// Найдены, но не тронуты: чужие или с неизвестным путём.
    pub skipped: usize,
}

/// Процесс считается «своим», если его файл лежит в одной из папок ядра VC.
pub fn is_ours(p: &XrayProc, core_dirs: &[PathBuf]) -> bool {
    let Some(path) = &p.path else { return false };
    let Some(dir) = path.parent() else { return false };
    core_dirs.iter().any(|d| same_dir(d, dir))
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| {
        let p = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let s = p.to_string_lossy().replace('/', "\\");
        let s = s.strip_prefix(r"\\?\").unwrap_or(&s).trim_end_matches('\\').to_string();
        if cfg!(windows) { s.to_lowercase() } else { s }
    };
    norm(a) == norm(b)
}

/// Завершает процессы xray. `all = false` — только процессы из `core_dirs`.
/// `except` — PID, которые трогать нельзя (ядро текущего сеанса).
pub fn kill_xray(core_dirs: &[PathBuf], all: bool, except: &[u32]) -> Result<KillReport, String> {
    let mut report = KillReport::default();
    for p in imp::list_xray()? {
        if except.contains(&p.pid) {
            continue;
        }
        if !all && !is_ours(&p, core_dirs) {
            report.skipped += 1;
            continue;
        }
        match imp::terminate(p.pid) {
            Ok(()) => {
                log::info!("Завершён процесс xray PID {} ({})", p.pid, p.path.as_deref().map(|x| x.display().to_string()).unwrap_or_else(|| "путь неизвестен".into()));
                report.killed += 1;
            }
            Err(e) => {
                log::warn!("Не удалось завершить xray PID {}: {e}", p.pid);
                report.failed += 1;
            }
        }
    }
    Ok(report)
}

pub fn list_xray() -> Result<Vec<XrayProc>, String> {
    imp::list_xray()
}

#[cfg(windows)]
mod imp {
    use super::XrayProc;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess};

    fn utf16_until_nul(buf: &[u16]) -> OsString {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        OsString::from_wide(&buf[..len])
    }

    fn image_path(pid: u32) -> Option<PathBuf> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 32768];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut size);
            CloseHandle(h);
            (ok != 0).then(|| PathBuf::from(OsString::from_wide(&buf[..size as usize])))
        }
    }

    pub fn list_xray() -> Result<Vec<XrayProc>, String> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return Err("Не удалось получить список процессов Windows".into());
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut entry);
            while ok != 0 {
                let name = utf16_until_nul(&entry.szExeFile).to_string_lossy().to_lowercase();
                if name == "xray.exe" {
                    out.push(XrayProc { pid: entry.th32ProcessID, path: image_path(entry.th32ProcessID) });
                }
                ok = Process32NextW(snap, &mut entry);
            }
            CloseHandle(snap);
        }
        Ok(out)
    }

    pub fn terminate(pid: u32) -> Result<(), String> {
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                return Err("нет доступа (процесс запущен от имени администратора?)".into());
            }
            let ok = TerminateProcess(h, 1);
            CloseHandle(h);
            if ok == 0 { Err("TerminateProcess вернул ошибку".into()) } else { Ok(()) }
        }
    }
}

/// Linux-реализация нужна для разработки и тестов: /proc/<pid>/exe.
#[cfg(not(windows))]
mod imp {
    use super::XrayProc;

    pub fn list_xray() -> Result<Vec<XrayProc>, String> {
        let dir = std::fs::read_dir("/proc").map_err(|e| format!("Нет доступа к /proc: {e}"))?;
        let mut out = Vec::new();
        for entry in dir.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
            let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
            if comm.trim() == "xray" || comm.trim() == "xray.exe" {
                out.push(XrayProc { pid, path: std::fs::read_link(entry.path().join("exe")).ok() });
            }
        }
        Ok(out)
    }

    pub fn terminate(pid: u32) -> Result<(), String> {
        let status = std::process::Command::new("kill").arg("-9").arg(pid.to_string()).status().map_err(|e| e.to_string())?;
        if status.success() { Ok(()) } else { Err(format!("kill завершился с кодом {status}")) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ours_only_inside_core_dirs() {
        let core = std::env::temp_dir().join(format!("vc-procs-{}", crate::model::new_id()));
        std::fs::create_dir_all(&core).unwrap();
        let mine = XrayProc { pid: 1, path: Some(core.join("xray")) };
        let other = XrayProc { pid: 2, path: Some(std::env::temp_dir().join("other").join("xray")) };
        let unknown = XrayProc { pid: 3, path: None };
        let dirs = vec![core.clone()];
        assert!(is_ours(&mine, &dirs));
        assert!(!is_ours(&other, &dirs));
        assert!(!is_ours(&unknown, &dirs));
        let _ = std::fs::remove_dir_all(&core);
    }

    /// Реальное завершение «зависшего» ядра (`XRAY_TEST_BIN`): копия xray в
    /// отдельной папке запускается, находится и завершается; чужие не трогаются.
    #[test]
    fn kills_stale_real_xray() {
        let Ok(bin) = std::env::var("XRAY_TEST_BIN") else { return };
        let core = std::env::temp_dir().join(format!("vc-stale-{}", crate::model::new_id()));
        std::fs::create_dir_all(&core).unwrap();
        let exe = core.join(crate::xray_process::XRAY_EXE);
        std::fs::copy(&bin, &exe).unwrap();
        let cfg = core.join("c.json");
        std::fs::write(&cfg, r#"{"inbounds":[],"outbounds":[{"protocol":"freedom"}]}"#).unwrap();
        let mut child = std::process::Command::new(&exe).arg("run").arg("-c").arg(&cfg).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        let found = list_xray().unwrap();
        assert!(found.iter().any(|p| p.pid == child.id()), "процесс должен находиться");
        let r = kill_xray(std::slice::from_ref(&core), false, &[]).unwrap();
        assert!(r.killed >= 1);
        let status = child.wait().unwrap();
        assert!(!status.success());
        let _ = std::fs::remove_dir_all(&core);
    }
}
