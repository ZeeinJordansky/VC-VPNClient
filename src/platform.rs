//! Обёртки над Windows API: единственный экземпляр, права администратора,
//! Job Object для дочернего процесса, открытие папок. На других ОС — заглушки
//! с честным отказом (приложение предназначено для Windows; сборка под Linux
//! нужна только для модульных тестов логики).

#[cfg(windows)]
mod imp {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW, SW_SHOWNORMAL};

    pub fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Job Object, убивающий привязанные процессы при закрытии дескриптора.
    pub struct Job(HANDLE);
    // Дескриптор ядра ОС можно безопасно передавать между потоками.
    unsafe impl Send for Job {}

    impl Job {
        pub fn kill_on_close_for(process: std::os::windows::io::RawHandle) -> Option<Job> {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() {
                    log::warn!("CreateJobObjectW не удался");
                    return None;
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 || AssignProcessToJobObject(job, process as HANDLE) == 0 {
                    log::warn!("Не удалось привязать xray к Job Object");
                    CloseHandle(job);
                    return None;
                }
                Some(Job(job))
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub struct InstanceGuard(HANDLE);

    impl Drop for InstanceGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// `None`, если приложение уже запущено.
    pub fn acquire_single_instance() -> Option<InstanceGuard> {
        let name = wide("Local\\VC-VPNClient-SingleInstance");
        unsafe {
            let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
            if h.is_null() {
                // Не смогли создать мьютекс — не блокируем запуск.
                return Some(InstanceGuard(std::ptr::null_mut()));
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(h);
                return None;
            }
            Some(InstanceGuard(h))
        }
    }

    pub fn is_elevated() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    /// Перезапуск текущего exe с запросом UAC. `Err` — пользователь отказался или ошибка.
    pub fn restart_elevated(args: &str) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = wide(&exe.to_string_lossy());
        let verb = wide("runas");
        let params = wide(args);
        let r = unsafe {
            ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), exe.as_ptr(), params.as_ptr(), std::ptr::null(), SW_SHOWNORMAL)
        };
        if (r as isize) > 32 { Ok(()) } else { Err("Запуск от имени администратора отменён".into()) }
    }

    pub fn message_box(title: &str, text: &str) {
        let t = wide(title);
        let m = wide(text);
        unsafe {
            MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_OK | MB_ICONINFORMATION);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub struct InstanceGuard;
    pub fn acquire_single_instance() -> Option<InstanceGuard> {
        Some(InstanceGuard)
    }
    pub fn is_elevated() -> bool {
        false
    }
    pub fn restart_elevated(_args: &str) -> Result<(), String> {
        Err("Доступно только в Windows".into())
    }
    pub fn message_box(title: &str, text: &str) {
        eprintln!("{title}: {text}");
    }
}

pub use imp::*;

/// Открывает папку в Проводнике.
pub fn open_folder(path: &std::path::Path) {
    let _ = std::fs::create_dir_all(path);
    #[cfg(windows)]
    let r = std::process::Command::new("explorer").arg(path).spawn();
    #[cfg(not(windows))]
    let r = std::process::Command::new("xdg-open").arg(path).spawn();
    if let Err(e) = r {
        log::warn!("Не удалось открыть папку {}: {e}", path.display());
    }
}

/// Открывает локальный адрес панели управления в браузере.
pub fn open_local_url(url: &str) {
    if !(url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:")) {
        return;
    }
    #[cfg(windows)]
    let r = std::process::Command::new("explorer").arg(url).spawn();
    #[cfg(not(windows))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    if let Err(e) = r {
        log::warn!("Не удалось открыть локальную веб-панель: {e}");
    }
}

/// Открывает https-ссылку в браузере по умолчанию.
pub fn open_url(url: &str) {
    if !url.starts_with("https://") {
        return;
    }
    #[cfg(windows)]
    let r = std::process::Command::new("explorer").arg(url).spawn();
    #[cfg(not(windows))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    if let Err(e) = r {
        log::warn!("Не удалось открыть ссылку: {e}");
    }
}
