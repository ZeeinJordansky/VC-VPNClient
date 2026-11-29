//! Запуск и остановка процесса ядра (Xray, sing-box или mihomo).
//!
//! Вывод ядра пишется напрямую в файл журнала (без потоков-читателей в нашем
//! процессе), а сам процесс привязывается к Job Object Windows с флагом
//! KILL_ON_JOB_CLOSE: если VC аварийно завершится, ядро не останется «висеть».

use crate::model::CoreKind;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn hidden(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Путь к ядру и его тип.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreBin {
    pub kind: CoreKind,
    pub path: PathBuf,
}

impl CoreBin {
    pub fn locate(kind: CoreKind, core_dir: &Path) -> Option<CoreBin> {
        crate::cores::locate(kind, core_dir).map(|path| CoreBin { kind, path })
    }

    fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.path);
        hidden(&mut cmd);
        cmd.current_dir(self.dir()).stdin(Stdio::null());
        if self.kind == CoreKind::Xray {
            cmd.env("XRAY_LOCATION_ASSET", self.dir());
        }
        cmd
    }

    fn run_args(&self, config: &Path) -> Vec<std::ffi::OsString> {
        let dir = self.dir().as_os_str().to_owned();
        let cfg = config.as_os_str().to_owned();
        match self.kind {
            CoreKind::Xray => vec!["run".into(), "-c".into(), cfg],
            CoreKind::SingBox => vec!["run".into(), "--disable-color".into(), "-D".into(), dir, "-c".into(), cfg],
            CoreKind::Mihomo => vec!["-d".into(), dir, "-f".into(), cfg],
        }
    }

    fn test_args(&self, config: &Path) -> Vec<std::ffi::OsString> {
        let dir = self.dir().as_os_str().to_owned();
        let cfg = config.as_os_str().to_owned();
        match self.kind {
            CoreKind::Xray => vec!["run".into(), "-test".into(), "-c".into(), cfg],
            CoreKind::SingBox => vec!["check".into(), "--disable-color".into(), "-D".into(), dir, "-c".into(), cfg],
            CoreKind::Mihomo => vec!["-t".into(), "-d".into(), dir, "-f".into(), cfg],
        }
    }

    /// Версия ядра из `version` / `-v`.
    pub fn version(&self) -> Option<String> {
        let arg = if self.kind == CoreKind::Mihomo { "-v" } else { "version" };
        // Вывод — в файл и с таймаутом: зависшее ядро не должно держать поток навсегда.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let out_path = std::env::temp_dir().join(format!("vc-{}-version-{}-{seq}.txt", self.kind.subdir().unwrap_or("xray"), std::process::id()));
        let out_file = fs::File::create(&out_path).ok()?;
        let mut child = self.command().arg(arg).stdout(out_file).stderr(Stdio::null()).spawn().ok()?;
        let started = Instant::now();
        let ok = loop {
            match child.try_wait() {
                Ok(Some(_)) => break true,
                Ok(None) if started.elapsed() < Duration::from_secs(10) => std::thread::sleep(Duration::from_millis(30)),
                _ => break false,
            }
        };
        if !ok {
            let _ = child.kill();
            let _ = child.wait();
        }
        let text = fs::read(&out_path).map(|b| String::from_utf8_lossy(&b[..b.len().min(4096)]).into_owned()).unwrap_or_default();
        let _ = fs::remove_file(&out_path);
        if !ok {
            return None;
        }
        crate::cores::parse_version(self.kind, &text)
    }

    /// Проверяет конфигурацию и возвращает понятную ошибку.
    /// Ограничена по времени (`TEST_TIMEOUT`) и прерывается флагом `cancel`.
    pub fn test_config(&self, config: &Path, cancel: &std::sync::atomic::AtomicBool) -> Result<(), String> {
        const TEST_TIMEOUT: Duration = Duration::from_secs(15);
        let name = self.kind.label();
        // Вывод пишем во временный файл, а не в канал: так не нужны потоки-читатели,
        // и процесс не зависнет на переполненном буфере канала.
        let out_path = config.with_extension("test.log");
        let out_file = fs::File::create(&out_path).map_err(|e| format!("Не удалось создать файл проверки: {e}"))?;
        let err_file = out_file.try_clone().map_err(|e| format!("Не удалось создать файл проверки: {e}"))?;
        let mut child = self
            .command()
            .args(self.test_args(config))
            .stdout(out_file)
            .stderr(err_file)
            .spawn()
            .map_err(|e| format!("Не удалось запустить ядро {name}: {e}"))?;
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if cancel.load(std::sync::atomic::Ordering::SeqCst) => break Err("Подключение отменено".to_string()),
                Ok(None) if started.elapsed() > TEST_TIMEOUT => break Err(format!("Ядро {name} не ответило при проверке конфигурации")),
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => break Err(format!("Ошибка ожидания {name}: {e}")),
            }
        };
        let status = match status {
            Ok(s) => s,
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&out_path);
                return Err(e);
            }
        };
        let text = fs::read(&out_path).map(|b| String::from_utf8_lossy(&b[..b.len().min(64 * 1024)]).into_owned()).unwrap_or_default();
        let _ = fs::remove_file(&out_path);
        let ok = status.success()
            && match self.kind {
                CoreKind::Xray => text.contains("Configuration OK"),
                CoreKind::SingBox => true,
                CoreKind::Mihomo => text.contains("test is successful"),
            };
        if ok { Ok(()) } else { Err(format!("Ядро {name} отклонило конфигурацию: {}", last_error_line(&text))) }
    }
}

fn last_error_line(text: &str) -> String {
    let is_err = |l: &str| {
        let low = l.to_ascii_lowercase();
        low.contains("failed") || low.contains("[error]") || low.contains("fatal") || low.contains("level=error") || low.contains("error ")
    };
    let line = text
        .lines()
        .rev()
        .find(|l| is_err(l))
        .or_else(|| text.lines().rev().find(|l| !l.trim().is_empty()))
        .unwrap_or("неизвестная ошибка");
    // Отрезаем повторяющуюся цепочку «a > b > c», оставляя суть.
    let core = line.rsplit(" > ").next().unwrap_or(line).trim();
    core.chars().take(400).collect()
}

pub struct CoreProcess {
    pub kind: CoreKind,
    child: Child,
    pub started: Instant,
    #[cfg(windows)]
    _job: Option<crate::platform::Job>,
}

impl CoreProcess {
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Запускает ядро. Предыдущий журнал сохраняется как `*.prev.log`.
    pub fn start(core: &CoreBin, config: &Path, log_path: &Path) -> Result<CoreProcess, String> {
        let name = core.kind.label();
        if let Some(parent) = log_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("Нет доступа к папке журналов: {e}"))?;
        }
        if log_path.exists() {
            let _ = fs::rename(log_path, log_path.with_extension("prev.log"));
        }
        let log = fs::File::create(log_path).map_err(|e| format!("Не удалось создать журнал ядра: {e}"))?;
        let log_err = log.try_clone().map_err(|e| e.to_string())?;
        let child = core
            .command()
            .args(core.run_args(config))
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("Не удалось запустить ядро {name}: {e}"))?;

        #[cfg(windows)]
        let job = {
            use std::os::windows::io::AsRawHandle;
            crate::platform::Job::kill_on_close_for(child.as_raw_handle())
        };
        let mut proc = CoreProcess {
            kind: core.kind,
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
                return Err(format!("Ядро {name} завершилось (код {}): {}", code(status), last_error_line(&tail)));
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

    pub fn exit_reason(&self, log_path: &Path, status: ExitStatus) -> String {
        let tail = crate::storage::tail_file(log_path, 8 * 1024).unwrap_or_default();
        format!("Ядро {} остановилось (код {}): {}", self.kind.label(), code(status), last_error_line(&tail))
    }
}

fn code(status: ExitStatus) -> String {
    status.code().map(|c| c.to_string()).unwrap_or_else(|| "—".into())
}

impl Drop for CoreProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_line_extraction() {
        let t = "Info line\nFailed to start: main: failed to load > infra/conf: Failed to build TLS config. > common/errors: The feature \"allowInsecure\" has been removed";
        assert!(last_error_line(t).starts_with("common/errors: The feature"));
        let t = "INFO[0000] x\nFATAL[0000] decode config at c.json: outbounds[0].server_port: invalid\n";
        assert!(last_error_line(t).starts_with("FATAL"));
    }

    /// XRAY_TEST_BIN — реальный запуск, проверка ошибки при занятом порте.
    #[test]
    fn real_start_reports_busy_port() {
        let Ok(bin) = std::env::var("XRAY_TEST_BIN") else { return };
        let core = CoreBin { kind: CoreKind::Xray, path: PathBuf::from(bin) };
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = busy.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("vc-proc-{}", crate::model::new_id()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = dir.join("c.json");
        fs::write(&cfg, format!(r#"{{"inbounds":[{{"listen":"127.0.0.1","port":{port},"protocol":"socks"}}],"outbounds":[{{"protocol":"freedom"}}]}}"#)).unwrap();
        let err = CoreProcess::start(&core, &cfg, &dir.join("x.log")).err().expect("must fail");
        assert!(err.contains("Xray"), "{err}");

        // Свободный порт — ядро работает и корректно останавливается.
        drop(busy);
        let mut p = CoreProcess::start(&core, &cfg, &dir.join("x.log")).unwrap();
        assert!(p.poll_exit().is_none());
        p.stop();
        assert!(p.poll_exit().is_some());
        assert_eq!(core.version().as_deref(), Some("26.11.9"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// SINGBOX_TEST_BIN / MIHOMO_TEST_BIN — версия и проверка конфигурации.
    #[test]
    fn real_other_cores_version_and_check() {
        for (var, kind, cfg, bad) in [
            ("SINGBOX_TEST_BIN", CoreKind::SingBox, r#"{"outbounds":[{"type":"direct"}]}"#, r#"{"outbounds":[{"type":"bogus"}]}"#),
            ("MIHOMO_TEST_BIN", CoreKind::Mihomo, r#"{"mode":"rule","proxies":[],"rules":["MATCH,DIRECT"]}"#, r#"{"proxies":[{"name":"x","type":"bogus"}]}"#),
        ] {
            let Ok(bin) = std::env::var(var) else { continue };
            let core = CoreBin { kind, path: PathBuf::from(bin) };
            assert!(core.version().is_some(), "{kind:?} version");
            let dir = std::env::temp_dir().join(format!("vc-chk-{}", crate::model::new_id()));
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join(format!("c.{}", kind.config_ext()));
            let cancel = std::sync::atomic::AtomicBool::new(false);
            fs::write(&path, cfg).unwrap();
            core.test_config(&path, &cancel).unwrap_or_else(|e| panic!("{kind:?}: {e}"));
            fs::write(&path, bad).unwrap();
            assert!(core.test_config(&path, &cancel).is_err(), "{kind:?} must reject");
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
