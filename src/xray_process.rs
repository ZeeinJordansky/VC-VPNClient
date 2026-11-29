//! Запуск и остановка процесса xray-core.
//!
//! Вывод ядра пишется напрямую в файл журнала (без потоков-читателей в нашем
//! процессе), а сам процесс привязывается к Job Object Windows с флагом
//! KILL_ON_JOB_CLOSE: если VC аварийно завершится, ядро не останется «висеть».

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
pub const XRAY_EXE: &str = "xray.exe";
#[cfg(not(windows))]
pub const XRAY_EXE: &str = "xray";

fn hidden(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Папки, где VC ищет ядро: папка данных, затем core рядом с VC.exe и сама папка VC.exe.
pub fn core_dirs(core_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![core_dir.to_path_buf()];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        dirs.push(dir.join("core"));
        dirs.push(dir.to_path_buf());
    }
    dirs
}

/// Ищет ядро: сначала в папке данных, затем рядом с VC.exe (поставка в архиве).
pub fn locate(core_dir: &Path) -> Option<PathBuf> {
    core_dirs(core_dir).into_iter().map(|d| d.join(XRAY_EXE)).find(|p| p.is_file())
}

/// `Xray 26.11.9 (...)` → `26.11.9`.
pub fn version(xray: &Path) -> Option<String> {
    let out = hidden(Command::new(xray).arg("version")).stdin(Stdio::null()).output().ok()?;
    parse_version(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_version(text: &str) -> Option<String> {
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    (parts.next()? == "Xray").then(|| parts.next().map(str::to_string)).flatten()
}

/// Проверяет конфигурацию (`xray run -test`) и возвращает понятную ошибку.
/// Ограничена по времени (`TEST_TIMEOUT`) и прерывается флагом `cancel`.
pub fn test_config(xray: &Path, config: &Path, cancel: &std::sync::atomic::AtomicBool) -> Result<(), String> {
    const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
    // Вывод пишем во временный файл, а не в канал: так не нужны потоки-читатели,
    // и процесс не зависнет на переполненном буфере канала.
    let out_path = config.with_extension("test.log");
    let out_file = std::fs::File::create(&out_path).map_err(|e| format!("Не удалось создать файл проверки: {e}"))?;
    let err_file = out_file.try_clone().map_err(|e| format!("Не удалось создать файл проверки: {e}"))?;
    let mut child = hidden(Command::new(xray).args(["run", "-test", "-c"]).arg(config))
        .current_dir(xray.parent().unwrap_or(Path::new(".")))
        .stdin(Stdio::null())
        .stdout(out_file)
        .stderr(err_file)
        .spawn()
        .map_err(|e| format!("Не удалось запустить ядро xray: {e}"))?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if cancel.load(std::sync::atomic::Ordering::SeqCst) => break Err("Подключение отменено".to_string()),
            Ok(None) if started.elapsed() > TEST_TIMEOUT => break Err("Ядро xray не ответило при проверке конфигурации".to_string()),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => break Err(format!("Ошибка ожидания xray: {e}")),
        }
    };
    let status = match status {
        Ok(s) => s,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&out_path);
            return Err(e);
        }
    };
    let text = std::fs::read(&out_path).map(|b| String::from_utf8_lossy(&b[..b.len().min(64 * 1024)]).into_owned()).unwrap_or_default();
    let _ = std::fs::remove_file(&out_path);
    if status.success() && text.contains("Configuration OK") {
        Ok(())
    } else {
        Err(format!("Ядро отклонило конфигурацию: {}", last_error_line(&text)))
    }
}

fn last_error_line(text: &str) -> String {
    let line = text
        .lines()
        .rev()
        .find(|l| l.contains("Failed") || l.contains("failed") || l.contains("[Error]"))
        .or_else(|| text.lines().rev().find(|l| !l.trim().is_empty()))
        .unwrap_or("неизвестная ошибка");
    // Отрезаем повторяющуюся цепочку «a > b > c», оставляя суть.
    let core = line.rsplit(" > ").next().unwrap_or(line).trim();
    core.chars().take(400).collect()
}

pub struct XrayProcess {
    child: Child,
    pub started: Instant,
    #[cfg(windows)]
    _job: Option<crate::platform::Job>,
}

impl XrayProcess {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Запускает ядро. Предыдущий журнал сохраняется как `xray.prev.log`.
    pub fn start(xray: &Path, config: &Path, log_path: &Path) -> Result<XrayProcess, String> {
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Нет доступа к папке журналов: {e}"))?;
        }
        if log_path.exists() {
            let _ = fs::rename(log_path, log_path.with_extension("prev.log"));
        }
        let log = fs::File::create(log_path).map_err(|e| format!("Не удалось создать журнал xray: {e}"))?;
        let log_err = log.try_clone().map_err(|e| e.to_string())?;
        let core_dir = xray.parent().unwrap_or(Path::new("."));
        let child = hidden(Command::new(xray).args(["run", "-c"]).arg(config))
            .current_dir(core_dir)
            .env("XRAY_LOCATION_ASSET", core_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("Не удалось запустить ядро xray: {e}"))?;

        #[cfg(windows)]
        let job = {
            use std::os::windows::io::AsRawHandle;
            crate::platform::Job::kill_on_close_for(child.as_raw_handle())
        };
        let mut proc = XrayProcess {
            child,
            started: Instant::now(),
            #[cfg(windows)]
            _job: job,
        };

        // Ошибки вроде занятого порта или отсутствия прав видны в первые сотни миллисекунд.
        let deadline = Instant::now() + Duration::from_millis(1200);
        while Instant::now() < deadline {
            if let Some(status) = proc.poll_exit() {
                let tail = crate::storage::tail_file(log_path, 8 * 1024).unwrap_or_default();
                return Err(format!("Ядро xray завершилось (код {}): {}", code(status), last_error_line(&tail)));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(proc)
    }

    /// Не блокирует: `Some`, если процесс уже завершился.
    pub fn poll_exit(&mut self) -> Option<ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    pub fn stop(&mut self) {
        if self.poll_exit().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }

    pub fn exit_reason(log_path: &Path, status: ExitStatus) -> String {
        let tail = crate::storage::tail_file(log_path, 8 * 1024).unwrap_or_default();
        format!("Ядро xray остановилось (код {}): {}", code(status), last_error_line(&tail))
    }
}

fn code(status: ExitStatus) -> String {
    status.code().map(|c| c.to_string()).unwrap_or_else(|| "—".into())
}

impl Drop for XrayProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_parse() {
        assert_eq!(parse_version("Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6"), Some("26.11.9".into()));
        assert_eq!(parse_version("garbage"), None);
    }

    #[test]
    fn error_line_extraction() {
        let t = "Info line\nFailed to start: main: failed to load > infra/conf: Failed to build TLS config. > common/errors: The feature \"allowInsecure\" has been removed";
        assert!(last_error_line(t).starts_with("common/errors: The feature"));
    }

    /// XRAY_TEST_BIN — реальный запуск, проверка ошибки при занятом порте.
    #[test]
    fn real_start_reports_busy_port() {
        let Ok(bin) = std::env::var("XRAY_TEST_BIN") else { return };
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("vc-proc-{}", crate::model::new_id()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("c.json");
        fs::write(&cfg, format!(r#"{{"inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"socks"}}],"outbounds":[{{"protocol":"freedom"}}]}}"#)).unwrap();
        let err = XrayProcess::start(Path::new(&bin), &cfg, &dir.join("x.log")).err().expect("must fail");
        assert!(err.contains("xray"), "{err}");

        // Свободный порт — ядро работает и корректно останавливается.
        drop(busy);
        let mut p = XrayProcess::start(Path::new(&bin), &cfg, &dir.join("x.log")).unwrap();
        assert!(p.poll_exit().is_none());
        p.stop();
        assert!(p.poll_exit().is_some());
        assert_eq!(version(Path::new(&bin)).as_deref(), Some("26.11.9"));
        let _ = fs::remove_dir_all(&dir);
    }
}
