//! Сеанс VPN: подготовка конфигурации, запуск ядра, системный прокси и откат.

use crate::model::{Server, Settings, VpnMode};
use crate::storage::Paths;
use crate::xray_config::{self, BuildOptions};
use crate::xray_process::XrayProcess;
use std::net::{IpAddr, TcpListener, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

const CANCELLED: &str = "Подключение отменено";

pub struct Session {
    process: XrayProcess,
    pub mode: VpnMode,
    pub server_id: String,
    pub server_name: String,
    pub subscription_id: Option<String>,
    pub socks_port: u16,
    pub http_port: u16,
    pub proxy_applied: bool,
    pub notes: Vec<String>,
    log_path: PathBuf,
    backup_path: PathBuf,
    config_path: PathBuf,
    closed: bool,
}

fn port_free(port: u16) -> bool {
    TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn resolve_server(server: &Server) -> Result<Option<IpAddr>, String> {
    if server.address.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    let addrs: Vec<IpAddr> = (server.address.as_str(), server.port)
        .to_socket_addrs()
        .map_err(|_| format!("Не удалось найти адрес сервера {} (DNS)", server.address))?
        .map(|a| a.ip())
        .collect();
    let ip = addrs.iter().find(|ip| ip.is_ipv4()).or(addrs.first()).copied();
    ip.map(Some).ok_or_else(|| format!("Не удалось найти адрес сервера {}", server.address))
}

/// Выполняется в рабочем потоке: может занять до нескольких секунд.
///
/// `cancel` проверяется между шагами: после отмены системный прокси не
/// включается, а запущенное ядро сразу останавливается.
pub fn connect(server: Server, settings: Settings, paths: Paths, cancel: &AtomicBool) -> Result<Session, String> {
    paths.ensure_dirs().map_err(|e| format!("Папка данных недоступна: {e}"))?;
    let xray = crate::xray_process::locate(&paths.core_dir())
        .ok_or("Ядро xray не установлено. Откройте «Настройки», раздел «Ядро Xray», и нажмите «Скачать ядро Xray».")?;

    let mut resolved_ip = None;
    match settings.mode {
        VpnMode::Tun => {
            if !crate::platform::is_elevated() {
                return Err("Режим «Весь трафик» требует прав администратора. Перезапустите VC от имени администратора.".into());
            }
            let wintun = xray.with_file_name("wintun.dll");
            if cfg!(windows) && !wintun.is_file() {
                return Err("Рядом с xray.exe нет wintun.dll — переустановите ядро в настройках.".into());
            }
            resolved_ip = resolve_server(&server)?;
        }
        VpnMode::Proxy => {
            for port in [settings.socks_port, settings.http_port] {
                if !port_free(port) {
                    return Err(format!("Порт {port} уже занят другой программой. Измените порт в настройках."));
                }
            }
        }
    }

    let opts = BuildOptions {
        mode: settings.mode,
        socks_port: settings.socks_port,
        http_port: settings.http_port,
        bypass_lan: settings.bypass_lan,
        log_level: settings.xray_log_level.clone(),
        tun_dns: settings.tun_dns.clone(),
        resolved_ip,
    };
    let config = xray_config::build(&server, &opts);
    let config_path = paths.runtime_dir().join("config.json");
    crate::storage::write_json_atomic(&config_path, &config).map_err(|e| format!("Не удалось записать конфигурацию: {e}"))?;

    let cleanup_config = || {
        let _ = std::fs::remove_file(&config_path);
    };
    if let Err(e) = crate::xray_process::test_config(&xray, &config_path, cancel) {
        cleanup_config();
        return Err(e);
    }
    if cancel.load(Ordering::SeqCst) {
        cleanup_config();
        return Err(CANCELLED.into());
    }
    let process = match XrayProcess::start(&xray, &config_path, &paths.xray_log()) {
        Ok(p) => p,
        Err(e) => {
            cleanup_config();
            return Err(e);
        }
    };

    let mut session = Session {
        process,
        mode: settings.mode,
        server_id: server.id.clone(),
        server_name: server.name.clone(),
        subscription_id: server.subscription_id.clone(),
        socks_port: settings.socks_port,
        http_port: settings.http_port,
        proxy_applied: false,
        notes: xray_config::compatibility_notes(&server),
        log_path: paths.xray_log(),
        backup_path: paths.proxy_backup_file(),
        config_path: config_path.clone(),
        closed: false,
    };

    if cancel.load(Ordering::SeqCst) {
        session.shutdown();
        return Err(CANCELLED.into());
    }
    if settings.mode == VpnMode::Proxy && settings.set_system_proxy {
        match crate::sysproxy::apply(settings.http_port, settings.bypass_lan, &session.backup_path) {
            Ok(()) => session.proxy_applied = true,
            Err(e) => {
                // Без системного прокси VPN всё ещё доступен через локальные порты — не обрываем сеанс.
                log::warn!("Системный прокси не установлен: {e}");
                session.notes.push(format!("Системный прокси не установлен: {e}"));
            }
        }
    }
    log::info!("Подключено: сервер «{}», режим {:?}", session.server_name, session.mode);
    Ok(session)
}

impl Session {
    pub fn pid(&self) -> u32 {
        self.process.pid()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.process.started.elapsed().as_secs()
    }

    /// Проверяет, жив ли процесс ядра. `Some(причина)` — ядро завершилось само.
    pub fn check(&mut self) -> Option<String> {
        let status = self.process.poll_exit()?;
        Some(XrayProcess::exit_reason(&self.log_path, status))
    }

    /// Останавливает ядро и возвращает системный прокси. Идемпотентно.
    pub fn shutdown(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.process.stop();
        if self.proxy_applied {
            match crate::sysproxy::restore(&self.backup_path) {
                Ok(_) => self.proxy_applied = false,
                Err(e) => log::error!("Не удалось восстановить системный прокси: {e}"),
            }
        }
        let _ = std::fs::remove_file(&self.config_path);
        log::info!("Отключено");
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Settings;

    /// Полный цикл с реальным ядром (`XRAY_TEST_BIN`): проверка конфигурации,
    /// запуск, локальный SOCKS-порт открыт, отключение освобождает порт; отмена работает.
    #[test]
    fn real_connect_and_cancel() {
        let Ok(bin) = std::env::var("XRAY_TEST_BIN") else { return };
        let boot = std::env::temp_dir().join(format!("vc-conn-{}", crate::model::new_id()));
        let (paths, _) = Paths::resolve(boot.clone());
        paths.ensure_dirs().unwrap();
        std::fs::copy(&bin, paths.core_dir().join(crate::xray_process::XRAY_EXE)).unwrap();
        let server = crate::uri::parse_link("trojan://pw@127.0.0.1:9#t").unwrap();
        let free = |_: ()| TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let settings = Settings { socks_port: free(()), http_port: free(()), set_system_proxy: false, ..Default::default() };

        let cancelled = AtomicBool::new(true);
        let r = connect(server.clone(), settings.clone(), paths.clone(), &cancelled);
        assert_eq!(r.err().as_deref(), Some(CANCELLED));
        assert!(port_free(settings.socks_port));

        let go = AtomicBool::new(false);
        let mut s = connect(server, settings.clone(), paths.clone(), &go).expect("connect");
        assert!(!port_free(settings.socks_port), "SOCKS-порт должен слушать xray");
        assert!(s.check().is_none());
        s.shutdown();
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(port_free(settings.socks_port));
        assert!(!paths.runtime_dir().join("config.json").exists());
        let _ = std::fs::remove_dir_all(&boot);
    }
}
