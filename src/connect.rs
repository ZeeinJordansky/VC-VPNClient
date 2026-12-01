//! Сеанс VPN: подготовка конфигурации, запуск ядра, системный прокси и откат.

use crate::core_process::{CoreBin, CoreProcess};
use crate::cores::Choice;
use crate::model::{CoreKind, Server, Settings, VpnMode};
use crate::storage::Paths;
use crate::xray_config::{self, BuildOptions};
use std::net::{IpAddr, TcpListener, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

const CANCELLED: &str = "Подключение отменено";

pub struct Session {
    process: Option<CoreProcess>,
    awg: Option<crate::amneziawg::AwgProcess>,
    pub core: CoreKind,
    pub engine_label: String,
    pub external_engine: bool,
    started_at: Instant,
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
    if settings.mode == VpnMode::Tun
        && matches!(
            server.protocol,
            crate::model::Protocol::ShadowTls | crate::model::Protocol::Ssh | crate::model::Protocol::Tor
        )
    {
        return Err(format!(
            "{} использует TCP-транспорт. Выберите режим «Прокси» вместо TUN.",
            server.protocol.label()
        ));
    }
    if server.protocol == crate::model::Protocol::AmneziaWg {
        if settings.mode != VpnMode::Tun {
            return Err("AmneziaWG работает в режиме «Весь трафик» (TUN). Переключите режим в настройках.".into());
        }
        if !cfg!(windows) {
            return Err("AmneziaWG доступен только в Windows 10/11 x64.".into());
        }
        if !crate::platform::is_elevated() {
            return Err("Для запуска AmneziaWG нужны права администратора.".into());
        }
        if cancel.load(Ordering::Acquire) {
            return Err(CANCELLED.into());
        }
        let awg = crate::amneziawg::AwgProcess::start(&server, cancel)?;
        let mut session = Session {
            process: None,
            awg: Some(awg),
            core: CoreKind::Mihomo,
            engine_label: "AmneziaWG".into(),
            external_engine: true,
            started_at: Instant::now(),
            mode: VpnMode::Tun,
            server_id: server.id.clone(),
            server_name: server.name.clone(),
            subscription_id: server.subscription_id.clone(),
            socks_port: settings.socks_port,
            http_port: settings.http_port,
            proxy_applied: false,
            notes: vec!["AmneziaWG использует отдельный системный туннель Wintun.".into()],
            log_path: paths.core_log(),
            backup_path: paths.proxy_backup_file(),
            config_path: PathBuf::new(),
            closed: false,
        };
        if cancel.load(Ordering::Acquire) {
            session.shutdown();
            return Err(CANCELLED.into());
        }
        log::info!("Подключено: сервер «{}», режим TUN, движок AmneziaWG", session.server_name);
        return Ok(session);
    }
    let (core, partial) = match crate::cores::choose_installed(&server, &settings, &paths.core_dir()) {
        Choice::Use { core, note } => (core, note),
        Choice::Need(kind) => return Err(need_core_message(kind)),
        Choice::Unsupported(reason) => return Err(reason),
    };
    let bin = CoreBin::locate(core, &paths.core_dir()).ok_or_else(|| need_core_message(core))?;

    let mut resolved_ip = None;
    match settings.mode {
        VpnMode::Tun => {
            if !crate::platform::is_elevated() {
                return Err("Режим «Весь трафик» требует прав администратора. Перезапустите VC от имени администратора.".into());
            }
            // sing-box и mihomo содержат Wintun внутри, Xray нужен wintun.dll рядом.
            let wintun = bin.path.with_file_name("wintun.dll");
            if cfg!(windows) && core == CoreKind::Xray && !wintun.is_file() {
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
        bypass_domains: settings.bypass_domains.clone(),
        bypass_apps: settings.bypass_apps.clone(),
        log_level: settings.xray_log_level.clone(),
        tun_dns: settings.tun_dns.clone(),
        resolved_ip,
    };
    let config = crate::cores::build_config(core, &server, &opts);
    let config_path = paths.runtime_dir().join(format!("config.{}", core.config_ext()));
    crate::storage::write_atomic(&config_path, config.as_bytes()).map_err(|e| format!("Не удалось записать конфигурацию: {e}"))?;

    let cleanup_config = || {
        let _ = std::fs::remove_file(&config_path);
    };
    if let Err(e) = bin.test_config(&config_path, cancel) {
        cleanup_config();
        return Err(e);
    }
    if cancel.load(Ordering::SeqCst) {
        cleanup_config();
        return Err(CANCELLED.into());
    }
    let process = match CoreProcess::start(&bin, &config_path, &paths.core_log()) {
        Ok(p) => p,
        Err(e) => {
            cleanup_config();
            return Err(e);
        }
    };

    let mut notes = Vec::new();
    if core == CoreKind::Xray {
        notes.extend(xray_config::compatibility_notes(&server));
    } else if let Some(n) = partial {
        notes.push(n);
    }
    if core != settings.core {
        notes.push(format!("{} не поддерживает этот сервер — подключено через {}.", settings.core.label(), core.label()));
    }
    let mut session = Session {
        process: Some(process),
        awg: None,
        core,
        engine_label: core.label().to_string(),
        external_engine: false,
        started_at: Instant::now(),
        mode: settings.mode,
        server_id: server.id.clone(),
        server_name: server.name.clone(),
        subscription_id: server.subscription_id.clone(),
        socks_port: settings.socks_port,
        http_port: settings.http_port,
        proxy_applied: false,
        notes,
        log_path: paths.core_log(),
        backup_path: paths.proxy_backup_file(),
        config_path: config_path.clone(),
        closed: false,
    };

    if cancel.load(Ordering::SeqCst) {
        session.shutdown();
        return Err(CANCELLED.into());
    }
    if settings.mode == VpnMode::Proxy && settings.set_system_proxy {
        match crate::sysproxy::apply(settings.http_port, settings.bypass_lan, &settings.bypass_domains, &session.backup_path) {
            Ok(()) => session.proxy_applied = true,
            Err(e) => {
                // Без системного прокси VPN всё ещё доступен через локальные порты — не обрываем сеанс.
                log::warn!("Системный прокси не установлен: {e}");
                session.notes.push(format!("Системный прокси не установлен: {e}"));
            }
        }
    }
    log::info!("Подключено: сервер «{}», режим {:?}, ядро {}", session.server_name, session.mode, core.label());
    Ok(session)
}

/// Удаляет остатки конфигураций после сбоя: в них ключи серверов.
pub fn remove_runtime_leftovers(runtime_dir: &std::path::Path) {
    crate::amneziawg::cleanup_stale();
    let Ok(dir) = std::fs::read_dir(runtime_dir) else { return };
    for e in dir.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let leftover = name.starts_with("config.") || name.starts_with("probe-") || name.ends_with(".test.log");
        if leftover && e.path().is_file() {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

pub fn need_core_message(kind: CoreKind) -> String {
    format!("Для этого сервера нужно ядро {0}. Откройте «Настройки», раздел «Ядро», и нажмите «Скачать {0}».", kind.label())
}

impl Session {
    pub fn pid(&self) -> u32 {
        self.process.as_ref().map(CoreProcess::pid).unwrap_or_default()
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Проверяет состояние активного ядра или системной службы AmneziaWG.
    pub fn check(&mut self) -> Option<String> {
        if let Some(process) = &mut self.process {
            let status = process.poll_exit()?;
            return Some(process.exit_reason(&self.log_path, status));
        }
        self.awg.as_ref().and_then(crate::amneziawg::AwgProcess::check)
    }

    /// Останавливает ядро/службу и возвращает системный прокси. Идемпотентно.
    pub fn shutdown(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        if let Some(process) = &mut self.process {
            process.stop();
        }
        if let Some(awg) = &mut self.awg {
            awg.stop();
        }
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
        std::fs::copy(&bin, paths.core_dir().join(CoreKind::Xray.exe_name())).unwrap();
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

        // Сервер, который Xray не умеет (TUIC), без sing-box — понятная ошибка.
        let tuic = crate::uri::parse_link("tuic://b831381d-6324-4d53-ad4f-8cda48b30811:p@127.0.0.1:9#t").unwrap();
        let err = connect(tuic, settings.clone(), paths.clone(), &go).err().unwrap();
        assert!(err.contains("sing-box"), "{err}");
        let _ = std::fs::remove_dir_all(&boot);
    }
}
