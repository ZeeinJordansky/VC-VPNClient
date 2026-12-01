//! Управление официальной службой AmneziaWG для Windows.

use crate::model::Server;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

const SERVICE_PREFIX: &str = "AmneziaWGTunnel$";

pub struct AwgProcess {
    service_name: String,
    config_path: PathBuf,
    started_at: Instant,
    stopped: bool,
    next_check: Instant,
    check_rx: Option<Receiver<Result<ServiceState, String>>>,
}

impl AwgProcess {
    pub fn start(server: &Server, cancel: &std::sync::atomic::AtomicBool) -> Result<Self, String> {
        if !cfg!(windows) {
            return Err("AmneziaWG доступен только в Windows.".into());
        }
        if !crate::platform::is_elevated() {
            return Err("Для запуска AmneziaWG нужны права администратора.".into());
        }
        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            return Err("Подключение отменено.".into());
        }
        let config = server.opts.awg_config.trim();
        if config.is_empty() || config.len() > 256 * 1024 {
            return Err("Файл конфигурации AmneziaWG пуст или превышает 256 КБ.".into());
        }
        let helper = helper_path()?;
        let root = program_data_root()?;
        let directory = root.join("Configurations");
        std::fs::create_dir_all(&directory)
            .map_err(|error| format!("Не удалось создать защищённую папку AmneziaWG: {error}"))?;
        restrict_directory(&directory)?;

        let id = safe_tunnel_name(&server.id);
        let tunnel_name = format!("vc-{id}");
        let service_name = format!("{SERVICE_PREFIX}{tunnel_name}");
        let config_path = directory.join(format!("{tunnel_name}.conf"));
        crate::storage::write_atomic(&config_path, config.as_bytes())
            .map_err(|error| format!("Не удалось записать конфигурацию AmneziaWG: {error}"))?;

        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            let _ = std::fs::remove_file(&config_path);
            return Err("Подключение отменено.".into());
        }

        let binary_path = format!("\"{}\" --service \"{}\"", helper.display(), config_path.display());
        let _ = run_sc(&["stop", &service_name]);
        wait_for_state(&service_name, ServiceState::Stopped, Duration::from_secs(8)).ok();
        let _ = run_sc(&["delete", &service_name]);
        std::thread::sleep(Duration::from_millis(250));

        let create = run_sc(&[
            "create",
            &service_name,
            "binPath=",
            &binary_path,
            "start=",
            "demand",
            "DisplayName=",
            "VC AmneziaWG",
        ])?;
        if !create.status.success() {
            let _ = std::fs::remove_file(&config_path);
            return Err(format!("Windows не смогла создать службу AmneziaWG: {}", output_text(&create)));
        }

        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            let _ = run_sc(&["delete", &service_name]);
            let _ = std::fs::remove_file(&config_path);
            return Err("Подключение отменено.".into());
        }

        let start = run_sc(&["start", &service_name])?;
        if !start.status.success() {
            let status = query_state(&service_name);
            let _ = run_sc(&["delete", &service_name]);
            let _ = std::fs::remove_file(&config_path);
            return Err(format!(
                "Не удалось запустить службу AmneziaWG: {}",
                status.err().unwrap_or_else(|| output_text(&start))
            ));
        }

        if let Err(error) = wait_for_state(&service_name, ServiceState::Running, Duration::from_secs(45)) {
            let _ = run_sc(&["stop", &service_name]);
            let _ = wait_for_state(&service_name, ServiceState::Stopped, Duration::from_secs(8));
            let _ = run_sc(&["delete", &service_name]);
            let _ = std::fs::remove_file(&config_path);
            return Err(format!("Служба AmneziaWG не запустилась: {error}"));
        }

        if cancel.load(std::sync::atomic::Ordering::Acquire) {
            let mut session = Self {
                service_name,
                config_path,
                started_at: Instant::now(),
                stopped: false,
                next_check: Instant::now() + Duration::from_secs(2),
                check_rx: None,
            };
            session.stop();
            return Err("Подключение отменено.".into());
        }

        log::info!("Служба AmneziaWG запущена для сервера «{}»", server.name);
        Ok(Self {
            service_name,
            config_path,
            started_at: Instant::now(),
            stopped: false,
            next_check: Instant::now() + Duration::from_secs(2),
            check_rx: None,
        })
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Проверка состояния службы выполняется в рабочем потоке, не блокируя UI.
    pub fn check(&mut self) -> Option<String> {
        if self.stopped {
            return Some("Служба AmneziaWG остановлена".into());
        }

        if let Some(receiver) = &self.check_rx {
            match receiver.try_recv() {
                Ok(Ok(ServiceState::Running | ServiceState::Pending)) => {
                    self.check_rx = None;
                }
                Ok(Ok(ServiceState::Stopped)) => {
                    self.check_rx = None;
                    return Some("Служба AmneziaWG неожиданно остановилась".into());
                }
                Ok(Err(error)) => {
                    self.check_rx = None;
                    return Some(format!("Не удалось проверить службу AmneziaWG: {error}"));
                }
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => self.check_rx = None,
            }
        }

        if self.check_rx.is_none() && Instant::now() >= self.next_check {
            self.next_check = Instant::now() + Duration::from_secs(2);
            let service_name = self.service_name.clone();
            let (sender, receiver) = mpsc::channel();
            self.check_rx = Some(receiver);
            if let Err(error) = std::thread::Builder::new()
                .name("vc-awg-check".into())
                .stack_size(64 * 1024)
                .spawn(move || {
                    let _ = sender.send(query_state(&service_name));
                })
            {
                self.check_rx = None;
                log::warn!("Не удалось запустить фоновую проверку службы AmneziaWG: {error}");
            }
        }

        None
    }

    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        let _ = run_sc(&["stop", &self.service_name]);
        if let Err(error) = wait_for_state(&self.service_name, ServiceState::Stopped, Duration::from_secs(30)) {
            log::error!("Не удалось штатно остановить AmneziaWG: {error}");
            return;
        }
        let _ = run_sc(&["delete", &self.service_name]);
        let _ = std::fs::remove_file(&self.config_path);
        log::info!("Служба AmneziaWG остановлена");
    }
}

impl Drop for AwgProcess {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServiceState {
    Running,
    Stopped,
    Pending,
}

fn helper_path() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    let directory = exe.parent().ok_or("Не удалось определить папку VC")?;
    let bundled = directory.join("core").join("amneziawg").join("awg-helper.exe");
    if bundled.is_file() {
        return Ok(bundled);
    }
    Err("Не найден модуль AmneziaWG. Переустановите VC из полного установочного комплекта.".into())
}

fn program_data_root() -> Result<PathBuf, String> {
    let root = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    Ok(root.join("VC-VPNClient").join("AmneziaWG"))
}

fn safe_tunnel_name(value: &str) -> String {
    let filtered: String = value.chars()
        .filter(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.'))
        .take(24)
        .collect();
    if filtered.is_empty() { crate::model::new_id() } else { filtered }
}

#[cfg(windows)]
fn restrict_directory(directory: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let output = Command::new("icacls.exe")
        .arg(directory)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
        ])
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|error| format!("Не удалось настроить права доступа к конфигурации AmneziaWG: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!("Не удалось ограничить доступ к ключам AmneziaWG: {}", output_text(&output)))
    }
}

#[cfg(not(windows))]
fn restrict_directory(_directory: &Path) -> Result<(), String> {
    Err("AmneziaWG доступен только в Windows.".into())
}

#[cfg(windows)]
fn run_sc(args: &[&str]) -> Result<Output, String> {
    use std::os::windows::process::CommandExt;
    Command::new("sc.exe")
        .args(args)
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|error| format!("Не удалось запустить диспетчер служб Windows: {error}"))
}

#[cfg(not(windows))]
fn run_sc(_args: &[&str]) -> Result<Output, String> {
    Err("AmneziaWG доступен только в Windows.".into())
}

fn output_text(output: &Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = format!("{stdout} {stderr}").trim().to_string();
    if detail.is_empty() { "нет подробностей от Windows".into() } else { detail }
}

fn query_state(service: &str) -> Result<ServiceState, String> {
    let output = run_sc(&["query", service])?;
    if !output.status.success() {
        return Err(output_text(&output));
    }
    let text = output_text(&output);
    if text.contains("RUNNING") {
        Ok(ServiceState::Running)
    } else if text.contains("STOPPED") {
        Ok(ServiceState::Stopped)
    } else if text.contains("START_PENDING") || text.contains("STOP_PENDING") {
        Ok(ServiceState::Pending)
    } else {
        Err(format!("Неизвестное состояние службы: {text}"))
    }
}

fn wait_for_state(service: &str, expected: ServiceState, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if query_state(service).is_ok_and(|state| state == expected) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Истекло время ожидания службы Windows".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Останавливает службы VC AmneziaWG, оставшиеся после аварийного завершения приложения.
pub fn cleanup_stale() {
    let Ok(entries) = std::fs::read_dir(program_data_root().unwrap_or_default().join("Configurations")) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|extension| extension == "conf")
            && let Some(name) = path.file_stem().and_then(|value| value.to_str())
        {
            let service = format!("{SERVICE_PREFIX}{name}");
            let _ = run_sc(&["stop", &service]);
            if wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(5)).is_ok() {
                let _ = run_sc(&["delete", &service]);
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn cleanup_stale() {}
