//! Состояние приложения и обработка событий от рабочих потоков.
//!
//! Все долгие операции (подключение, подписки, пинг, загрузка ядра) выполняются
//! в коротких потоках, которые завершаются сразу после работы и присылают
//! результат через канал. Постоянных фоновых задач нет: автообновление —
//! это проверка расписания при перерисовке окна плюс отложенная перерисовка
//! к ближайшему сроку (`request_repaint_after`), без отдельного потока-таймера.

use super::netmap;
use super::theme;
use super::web::{WebCommand, WebServer};
use eframe::egui;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};
use vc::connect::Session;
use vc::core_install::Progress;
use vc::geoip::IpInfo;
use vc::cores::Choice;
use vc::model::{CoreKind, EngineProfile, Profiles, Server, Settings, Subscription, VpnMode, new_id, unix_now};
use vc::procs::KillReport;
use vc::self_update::Release;
use vc::storage::Paths;
use vc::subscription::FetchResult;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Home,
    Servers,
    Subscriptions,
    Logs,
    Settings,
}

#[derive(Clone, PartialEq, Eq)]
pub enum PingState {
    Pending,
    Ok(u32),
    Err(String),
}

pub enum Event {
    Ping(String, Result<u32, String>),
    ServerCountry(String, Result<(String, String, Option<Vec<u8>>), String>),
    Connected(Result<Box<Session>, String>),
    Subscription(String, Result<FetchResult, String>),
    CoreInstalled(CoreKind, Result<String, String>),
    CoreVersion(CoreKind, Option<String>),
    /// `via_vpn`, номер сеанса IP-запроса (устаревшие ответы отбрасываются), результат.
    Ip { via_vpn: bool, token: u64, result: Result<IpInfo, String> },
    UpdateChecked { manual: bool, result: Result<Option<Release>, String> },
    UpdateDownloaded(Release, Result<PathBuf, String>),
    CoresKilled { auto: bool, result: Result<KillReport, String> },
    WebControl { command: WebCommand, reply: Sender<Result<String, String>> },
}

/// Сведения об установленном ядре.
#[derive(Default)]
pub struct CoreInfo {
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    pub progress: Option<Arc<Progress>>,
}

/// Состояние обновления самого клиента.
pub enum AppUpdate {
    Idle,
    Checking,
    /// Найдена новая версия, но установить её автоматически нельзя (не Windows
    /// или загрузка не удалась) — показывается ссылка на страницу релиза.
    Available(Release, Option<String>),
    Downloading(Release, Arc<Progress>),
    /// Файл скачан и проверен; заменится при перезапуске или выходе.
    Ready(Release),
    UpToDate,
    Failed(String),
}

/// Сведения об IP: прямой адрес и адрес выхода VPN.
#[derive(Default)]
pub struct IpState {
    pub direct: Option<Result<IpInfo, String>>,
    pub vpn: Option<Result<IpInfo, String>>,
    pub direct_loading: bool,
    pub vpn_loading: bool,
    /// Увеличивается при каждом подключении/отключении.
    pub token: u64,
}

/// Через сколько после запуска выполняются первые автоматические задачи.
const AUTO_START_DELAY: Duration = Duration::from_secs(5);
/// Не чаще одного раза в столько времени проверяется расписание.
const AUTO_EVAL_EVERY: Duration = Duration::from_secs(60);
/// Проверка новой версии VC — раз в сутки.
const APP_UPDATE_EVERY_SECS: u64 = 24 * 3600;
const MAX_COUNTRY_LOOKUPS_IN_FLIGHT: usize = 2;
const MAX_COUNTRY_LOOKUP_QUEUE: usize = 48;

fn build_server_search_index(profiles: &Profiles) -> HashMap<String, (String, String)> {
    profiles.servers.iter().map(|server| {
        (
            server.id.clone(),
            (server.name.to_lowercase(), server.address.to_lowercase()),
        )
    }).collect()
}

pub enum Conn {
    Idle,
    Connecting { cancel: Arc<AtomicBool> },
    Connected(Box<Session>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Error,
}

pub struct Toast {
    pub text: String,
    pub kind: ToastKind,
    pub until: Instant,
}

pub enum Dialog {
    None,
    AddServers { text: String },
    EditServer { id: String, name: String, link: String, error: Option<String> },
    ConfirmDeleteServer(String),
    ConfirmDeleteSubscription(String),
    SubscriptionDetails(String),
    ConfirmKillAllCores,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    App,
    Xray,
}

#[derive(Clone)]
pub struct Notifier {
    tx: Sender<Event>,
    ctx: egui::Context,
}

impl Notifier {
    pub fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        self.ctx.request_repaint();
    }
}

pub struct VcApp {
    pub paths: Paths,
    pub settings: Settings,
    saved_settings: Settings,
    pub profiles: Profiles,
    pub page: Page,
    pub conn: Conn,
    pub last_error: Option<String>,
    pub pings: HashMap<String, PingState>,
    pub toasts: Vec<Toast>,
    pub dialog: Dialog,
    pub updating_subs: HashSet<String>,
    pub new_sub_name: String,
    pub new_sub_url: String,
    pub new_sub_error: Option<String>,
    pub server_filter: String,
    pub bypass_domain_input: String,
    pub bypass_app_input: String,
    pub traffic: vc::traffic::TrafficMeter,
    next_traffic_sample: Instant,
    pub source_filter: Option<Option<String>>,
    pub sort_by_ping: bool,
    pub server_countries: HashMap<String, (String, String)>,
    pub server_flags: HashMap<String, egui::TextureHandle>,
    pub auto_select_pending: bool,
    server_country_requested: HashSet<String>,
    server_country_queue: VecDeque<String>,
    server_country_active: usize,
    pub server_search_index: HashMap<String, (String, String)>,
    pub tray_controller: Option<vc::platform::TrayController>,
    /// Xray, sing-box, mihomo — в порядке `CoreKind::ALL`.
    pub cores: [CoreInfo; 3],
    /// Ядро, которого не хватило для подключения, — баннер с кнопкой загрузки.
    pub need_core: Option<CoreKind>,
    pub log_kind: LogKind,
    pub log_text: String,
    pub log_loaded_for: Option<LogKind>,
    pub is_admin: bool,
    pub tun_dns_edit: String,
    pub instance_guard: Option<vc::platform::InstanceGuard>,
    pub logo: Option<egui::TextureHandle>,
    pub banner: Option<egui::TextureHandle>,
    pub world_map: egui::TextureHandle,
    pub reconnect_pending: bool,
    pub close_requested: bool,
    pub web_server: Option<WebServer>,
    pub frame_applied: Option<bool>,
    pub border_applied: bool,
    pub ip: IpState,
    pub app_update: AppUpdate,
    /// Подписки, обновляемые по расписанию (без всплывающих уведомлений об успехе).
    auto_subs: HashSet<String>,
    next_auto_eval: Instant,
    startup_tasks_done: bool,
    pub killing_cores: bool,
    notifier: Notifier,
    rx: Receiver<Event>,
}

impl VcApp {
    pub fn new(cc: &eframe::CreationContext<'_>, paths: Paths, warning: Option<String>, guard: Option<vc::platform::InstanceGuard>) -> Self {
        let mut settings = paths.load_settings();
        if std::env::args().any(|arg| arg == "--start-web") {
            settings.web_enabled = true;
            if let Err(error) = paths.save_settings(&settings) {
                log::error!("Не удалось сохранить состояние веб-панели: {error}");
            }
        }
        let profiles = paths.load_profiles();
        let server_search_index = build_server_search_index(&profiles);
        let custom_window_frame = settings.custom_window_frame;
        let ui_scale_percent = settings.ui_scale_percent;
        theme::install_fonts(&cc.egui_ctx);
        theme::apply_with_background(
            &cc.egui_ctx,
            settings.theme,
            settings.accent_color,
            settings.custom_accent_color,
            settings.use_custom_background.then_some(settings.custom_background),
        );
        cc.egui_ctx.set_zoom_factor(f32::from(ui_scale_percent) / 100.0);
        let (tx, rx) = channel();
        let notifier = Notifier { tx, ctx: cc.egui_ctx.clone() };
        let logo = load_logo(&cc.egui_ctx);
        let banner = load_banner(&cc.egui_ctx);
        let world_map = netmap::load_texture(&cc.egui_ctx);
        let mut app = VcApp {
            tun_dns_edit: settings.tun_dns.clone(),
            saved_settings: settings.clone(),
            settings,
            profiles,
            page: Page::Home,
            conn: Conn::Idle,
            last_error: None,
            pings: HashMap::new(),
            toasts: Vec::new(),
            dialog: Dialog::None,
            updating_subs: HashSet::new(),
            new_sub_name: String::new(),
            new_sub_url: String::new(),
            new_sub_error: None,
            server_filter: String::new(),
            bypass_domain_input: String::new(),
            bypass_app_input: String::new(),
            traffic: vc::traffic::TrafficMeter::default(),
            next_traffic_sample: Instant::now() + Duration::from_secs(1),
            source_filter: None,
            sort_by_ping: false,
            server_countries: HashMap::new(),
            server_flags: HashMap::new(),
            auto_select_pending: false,
            server_country_requested: HashSet::new(),
            server_country_queue: VecDeque::new(),
            server_country_active: 0,
            server_search_index,
            tray_controller: None,
            cores: Default::default(),
            need_core: None,
            log_kind: LogKind::App,
            log_text: String::new(),
            log_loaded_for: None,
            is_admin: vc::platform::is_elevated(),
            instance_guard: guard,
            logo,
            banner,
            world_map,
            reconnect_pending: false,
            close_requested: false,
            web_server: None,
            frame_applied: Some(custom_window_frame),
            border_applied: false,
            ip: IpState::default(),
            app_update: AppUpdate::Idle,
            auto_subs: HashSet::new(),
            next_auto_eval: Instant::now() + AUTO_START_DELAY,
            startup_tasks_done: false,
            killing_cores: false,
            notifier,
            rx,
            paths,
        };
        if let Some(w) = warning {
            app.last_error = Some(w);
        }
        match WebServer::start(app.paths.bootstrap_dir.clone(), app.notifier.clone(), app.settings.web_enabled) {
            Ok(server) => {
                if app.settings.web_enabled {
                    app.toast("Локальная веб-панель включена", ToastKind::Success);
                }
                app.web_server = Some(server);
            }
            Err(error) => {
                log::error!("Не удалось запустить локальную веб-панель: {error}");
                if app.settings.web_enabled {
                    app.toast("Не удалось запустить локальную веб-панель. Проверьте журнал VC.", ToastKind::Error);
                    app.settings.web_enabled = false;
                    app.save_settings_if_changed();
                }
            }
        }
        // Восстановление системного прокси после аварийного завершения прошлого сеанса.
        match vc::sysproxy::restore(&app.paths.proxy_backup_file()) {
            Ok(true) => app.toast("Системный прокси восстановлен после прошлого сеанса", ToastKind::Info),
            Ok(false) => {}
            Err(e) => log::error!("Не удалось восстановить прокси: {e}"),
        }
        // Конфигурация прошлого сеанса содержит ключи сервера — удаляем остатки после сбоя.
        vc::connect::remove_runtime_leftovers(&app.paths.runtime_dir());
        app.refresh_core_info();
        log::info!("VC {} запущен, данные: {}", env!("CARGO_PKG_VERSION"), app.paths.data_dir.display());
        if app.settings.kill_stale_xray {
            // Синхронно и до возможного автоподключения ниже: фоновая версия
            // могла бы завершить уже новое ядро. Операция занимает миллисекунды.
            let dirs = vc::cores::own_dirs(&app.paths.core_dir());
            match vc::procs::kill_cores(&dirs, false, &[]) {
                Ok(r) if r.killed > 0 => app.toast(format!("Завершено оставшихся без VC процессов ядра: {}", r.killed), ToastKind::Info),
                Ok(_) => {}
                Err(e) => log::warn!("Проверка оставшихся процессов ядра: {e}"),
            }
        }
        if app.settings.show_ip_info {
            app.lookup_ip(false);
        }
        cc.egui_ctx.request_repaint_after(AUTO_START_DELAY);
        if std::env::args().any(|a| a == "--reconnect") {
            // Перезапуск после обновления: VPN был включён — включаем снова.
            app.connect();
        }
        app
    }

    pub fn palette(&self) -> theme::Palette {
        theme::palette_with_background(
            self.settings.theme,
            self.settings.accent_color,
            self.settings.custom_accent_color,
            self.settings.use_custom_background.then_some(self.settings.custom_background),
        )
    }

    pub fn notifier(&self) -> Notifier {
        self.notifier.clone()
    }

    pub fn toast(&mut self, text: impl Into<String>, kind: ToastKind) {
        let secs = if kind == ToastKind::Error { 7 } else { 4 };
        self.toasts.push(Toast { text: text.into(), kind, until: Instant::now() + Duration::from_secs(secs) });
        if self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
    }

    pub fn save_profiles(&mut self) {
        self.server_search_index = build_server_search_index(&self.profiles);
        if let Err(e) = self.paths.save_profiles(&self.profiles) {
            log::error!("Не удалось сохранить серверы: {e}");
            self.toast(format!("Не удалось сохранить серверы: {e}"), ToastKind::Error);
        }
    }

    /// Сохраняет настройки, только если они изменились.
    pub fn save_settings_if_changed(&mut self) {
        if self.settings == self.saved_settings {
            return;
        }
        self.settings.sanitize();
        match self.paths.save_settings(&self.settings) {
            Ok(()) => self.saved_settings = self.settings.clone(),
            Err(e) => {
                log::error!("Не удалось сохранить настройки: {e}");
                self.toast(format!("Не удалось сохранить настройки: {e}"), ToastKind::Error);
                self.saved_settings = self.settings.clone();
            }
        }
    }

    pub fn is_connected(&self) -> bool {
        matches!(self.conn, Conn::Connected(_))
    }

    pub fn is_busy(&self) -> bool {
        matches!(self.conn, Conn::Connecting { .. })
    }

    // ---------- Подключение ----------

    pub fn toggle_connection(&mut self) {
        match &mut self.conn {
            Conn::Idle => self.connect(),
            Conn::Connecting { cancel } => cancel.store(true, Ordering::SeqCst),
            Conn::Connected(_) => self.disconnect(),
        }
    }

    pub fn connect(&mut self) {
        if !matches!(self.conn, Conn::Idle) {
            return;
        }
        if self.killing_cores {
            self.toast("Подождите: завершаются процессы ядра", ToastKind::Info);
            return;
        }
        let Some(server) = self.profiles.selected_server().cloned() else {
            self.toast("Сначала добавьте и выберите сервер", ToastKind::Error);
            self.page = Page::Servers;
            return;
        };
        if self.settings.engine_profile == EngineProfile::AmneziaWg
            && server.protocol != vc::model::Protocol::AmneziaWg
        {
            self.last_error = Some("Профиль AmneziaWG предназначен для импортированных конфигураций AmneziaWG.".into());
            return;
        }
        if server.protocol == vc::model::Protocol::AmneziaWg {
            self.need_core = None;
            if self.settings.mode != VpnMode::Tun {
                self.last_error = Some("AmneziaWG работает в режиме «Весь трафик» (TUN). Переключите режим в настройках.".into());
                return;
            }
            if !self.is_admin {
                self.last_error = Some("Для AmneziaWG нужны права администратора.".into());
                return;
            }
        } else {
            match vc::cores::choose_installed(&server, &self.settings, &self.paths.core_dir()) {
                Choice::Use { .. } => self.need_core = None,
                Choice::Need(kind) => {
                    self.need_core = Some(kind);
                    self.toast(format!("Для этого сервера нужно ядро {} — скачайте его кнопкой на главной", kind.label()), ToastKind::Error);
                    return;
                }
                Choice::Unsupported(reason) => {
                    self.need_core = None;
                    self.last_error = Some(reason);
                    return;
                }
            }
        }
        if self.settings.mode == VpnMode::Tun && !self.is_admin {
            self.last_error = Some("Режим «Весь трафик» требует прав администратора. Нажмите «Перезапустить от имени администратора».".into());
            return;
        }
        self.save_settings_if_changed();
        self.last_error = None;
        let cancel = Arc::new(AtomicBool::new(false));
        self.conn = Conn::Connecting { cancel: Arc::clone(&cancel) };
        let settings = self.settings.clone();
        let paths = self.paths.clone();
        let n = self.notifier();
        spawn("vc-connect", move || {
            let result = vc::connect::connect(server, settings, paths, &cancel).map(Box::new);
            n.send(Event::Connected(result));
        });
    }

    pub fn disconnect(&mut self) {
        self.traffic.stop();
        if let Conn::Connected(mut s) = std::mem::replace(&mut self.conn, Conn::Idle) {
            s.shutdown();
            self.ip.token += 1;
            self.ip.vpn = None;
            self.ip.vpn_loading = false;
        }
    }

    /// Применяет новый режим/сервер: при активном подключении — переподключение.
    pub fn reconnect_if_connected(&mut self) {
        if self.is_connected() {
            self.disconnect();
            self.connect();
        } else if self.is_busy() {
            self.reconnect_pending = true;
        }
    }

    pub fn select_server(&mut self, id: &str) {
        if self.profiles.selected.as_deref() == Some(id) {
            return;
        }
        self.profiles.selected = Some(id.to_string());
        self.save_profiles();
        self.reconnect_if_connected();
    }

    // ---------- Импорт ----------

    pub fn paste_from_clipboard(&mut self) {
        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            Ok(text) => {
                self.import_text(&text);
            }
            Err(_) => self.toast("Буфер обмена пуст или не содержит текста", ToastKind::Error),
        }
    }

    pub fn clipboard_text() -> Option<String> {
        arboard::Clipboard::new().and_then(|mut c| c.get_text()).ok()
    }

    /// Импортирует локальный файл со ссылками или WireGuard .conf.
    pub fn import_subscription_file(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .add_filter("Конфигурации и списки серверов", &["conf", "wg", "txt", "list"])
            .pick_file()
        else {
            return;
        };

        let size = match std::fs::metadata(&path) {
            Ok(metadata) => metadata.len(),
            Err(error) => {
                self.toast(format!("Не удалось открыть файл: {error}"), ToastKind::Error);
                return;
            }
        };
        if size > 4 * 1024 * 1024 {
            self.toast("Файл слишком большой (максимум 4 МБ)", ToastKind::Error);
            return;
        }
        let content = match std::fs::read_to_string(&path) {
            Ok(content) => content,
            Err(_) => {
                self.toast("Файл должен содержать текст в UTF-8", ToastKind::Error);
                return;
            }
        };
        self.import_text(content.trim_start_matches('\u{feff}'));
    }

    /// Открывает встроенный QR-сканер локальной веб-панели (камера или файл изображения).
    pub fn open_qr_import(&mut self) {
        let Some(url) = self.web_server.as_ref().map(|server| {
            server.set_enabled(true);
            server.url()
        }) else {
            self.toast("Веб-панель недоступна", ToastKind::Error);
            return;
        };
        self.settings.web_enabled = true;
        self.save_settings_if_changed();
        vc::platform::open_local_url(&url);
    }

    pub fn copy_to_clipboard(&mut self, text: &str, what: &str) {
        match arboard::Clipboard::new().and_then(|mut c| c.set_text(text.to_string())) {
            Ok(()) => self.toast(format!("{what} скопирован(а) в буфер обмена"), ToastKind::Success),
            Err(e) => self.toast(format!("Не удалось скопировать: {e}"), ToastKind::Error),
        }
    }

    /// Импортирует ссылки серверов и адреса подписок из произвольного текста.
    /// Возвращает `true`, если что-то добавлено.
    pub fn import_text(&mut self, text: &str) -> bool {
        if text.len() > 4 * 1024 * 1024 {
            self.toast("Слишком большой текст для импорта", ToastKind::Error);
            return false;
        }
        let batch = vc::uri::import_text(text);
        let mut added = 0;
        let mut duplicates = 0;
        for s in batch.servers {
            if self.profiles.add_manual_server(s) { added += 1 } else { duplicates += 1 }
        }
        let mut subs_added = 0;
        for url in batch.subscription_urls {
            if self.add_subscription(String::new(), url).is_ok() {
                subs_added += 1;
            }
        }
        if added > 0 {
            self.save_profiles();
        }
        let mut parts = Vec::new();
        if added > 0 {
            parts.push(format!("серверов: {added}"));
        }
        if subs_added > 0 {
            parts.push(format!("подписок: {subs_added}"));
        }
        if parts.is_empty() {
            let reason = if duplicates > 0 { "Эти серверы уже есть в списке".to_string() } else { batch.errors.first().cloned().unwrap_or_else(|| "Не найдено ссылок".into()) };
            self.toast(reason, ToastKind::Error);
            false
        } else {
            let mut msg = format!("Добавлено — {}", parts.join(", "));
            if batch.failed > 0 {
                msg.push_str(&format!(". Пропущено строк: {}", batch.failed));
            }
            self.toast(msg, ToastKind::Success);
            true
        }
    }

    pub fn update_server(&mut self, id: &str, name: &str, link: &str) -> Result<(), String> {
        let idx = self.profiles.servers.iter().position(|s| s.id == id).ok_or("Сервер не найден")?;
        let current = &self.profiles.servers[idx];
        let mut updated: Server = if link.trim() != current.share_link {
            let mut s = vc::uri::parse_link(link)?;
            s.id = current.id.clone();
            s.subscription_id = current.subscription_id.clone();
            s
        } else {
            current.clone()
        };
        let name = name.trim();
        if !name.is_empty() {
            updated.name = name.chars().take(120).collect();
        }
        self.profiles.servers[idx] = updated;
        self.server_countries.remove(id);
        self.server_flags.remove(id);
        self.server_country_requested.remove(id);
        self.save_profiles();
        if self.profiles.selected.as_deref() == Some(id) {
            self.reconnect_if_connected();
        }
        Ok(())
    }

    pub fn delete_server(&mut self, id: &str) {
        let was_active = matches!(&self.conn, Conn::Connected(s) if s.server_id == id);
        if was_active {
            self.disconnect();
        }
        self.profiles.remove_server(id);
        self.pings.remove(id);
        self.server_countries.remove(id);
        self.server_flags.remove(id);
        self.server_country_requested.remove(id);
        self.save_profiles();
    }

    // ---------- Подписки ----------

    pub fn add_subscription(&mut self, name: String, url: String) -> Result<(), String> {
        let url = vc::subscription::validate_url(&url)?;
        if self.profiles.subscriptions.iter().any(|s| s.url == url) {
            return Err("Такая подписка уже добавлена".into());
        }
        let name = name.trim().to_string();
        let sub = Subscription {
            id: new_id(),
            name: if name.is_empty() { url::Url::parse(&url).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_else(|| "Подписка".into()) } else { name },
            url,
            ..Default::default()
        };
        let id = sub.id.clone();
        if sub.url.to_ascii_lowercase().starts_with("http://") {
            self.toast("Подписка по http:// не шифруется: её могут подменить по пути. По возможности используйте https://", ToastKind::Info);
        }
        self.profiles.subscriptions.push(sub);
        self.save_profiles();
        self.update_subscription(&id);
        Ok(())
    }

    fn proxy_for_requests(&self) -> Option<String> {
        match &self.conn {
            Conn::Connected(s) if s.mode == VpnMode::Proxy => Some(format!("http://127.0.0.1:{}", s.http_port)),
            _ => None,
        }
    }

    pub fn update_subscription(&mut self, id: &str) {
        self.start_subscription_update(id, false);
    }

    fn start_subscription_update(&mut self, id: &str, auto: bool) {
        if self.updating_subs.contains(id) {
            return;
        }
        let Some(sub) = self.profiles.subscriptions.iter_mut().find(|s| s.id == id) else { return };
        sub.attempted_at = Some(unix_now());
        let url = sub.url.clone();
        let id = id.to_string();
        self.updating_subs.insert(id.clone());
        if auto {
            self.auto_subs.insert(id.clone());
        } else {
            self.auto_subs.remove(&id);
        }
        let proxy = self.proxy_for_requests();
        let n = self.notifier();
        spawn("vc-sub", move || {
            let r = vc::subscription::fetch(&url, proxy.as_deref());
            n.send(Event::Subscription(id, r));
        });
    }

    pub fn update_all_subscriptions(&mut self) {
        let ids: Vec<String> = self.profiles.subscriptions.iter().map(|s| s.id.clone()).collect();
        for id in ids {
            self.update_subscription(&id);
        }
    }

    pub fn delete_subscription(&mut self, id: &str) {
        let active_from_sub = matches!(&self.conn, Conn::Connected(s) if s.subscription_id.as_deref() == Some(id));
        if active_from_sub {
            self.disconnect();
        }
        self.profiles.remove_subscription(id);
        self.prune_pings();
        self.save_profiles();
    }

    // ---------- Пинг ----------

    fn prune_pings(&mut self) {
        let profiles = &self.profiles;
        self.pings.retain(|id, _| profiles.server(id).is_some());
        self.server_countries.retain(|id, _| profiles.server(id).is_some());
        self.server_flags.retain(|id, _| profiles.server(id).is_some());
        self.server_country_requested.retain(|id| profiles.server(id).is_some());
    }

    pub fn ping_servers(&mut self, ids: Vec<String>) {
        // Пока ядро скачивается и заменяется, временные ядра замера не запускаем.
        if self.cores.iter().any(|c| c.progress.is_some()) {
            self.toast("Дождитесь окончания загрузки ядра", ToastKind::Info);
            return;
        }
        let servers: Vec<Server> = ids
            .into_iter()
            .filter(|id| self.pings.get(id) != Some(&PingState::Pending))
            .filter_map(|id| self.profiles.server(&id).cloned())
            .collect();
        if servers.is_empty() {
            return;
        }
        for s in &servers {
            self.pings.insert(s.id.clone(), PingState::Pending);
        }
        let n = self.notifier();
        // TCP-пинг или реальная задержка через ядро — решает модуль probe; он сам
        // запускает короткоживущие потоки и останавливает временное ядро.
        vc::probe::ping_servers(
            servers,
            self.settings.clone(),
            self.paths.core_dir(),
            self.paths.runtime_dir(),
            Arc::new(move |id, r| n.send(Event::Ping(id, r))),
        );
    }

    pub fn ping_all(&mut self) {
        let ids = self.profiles.servers.iter().map(|s| s.id.clone()).collect();
        self.ping_servers(ids);
    }

    /// Проверяет все серверы и выбирает ответивший с наименьшей задержкой.
    pub fn auto_select_best(&mut self) {
        if self.profiles.servers.is_empty() {
            self.toast("Сначала добавьте серверы", ToastKind::Info);
            return;
        }
        if self.pinging() || self.is_busy() {
            self.toast("Дождитесь окончания текущей проверки или подключения", ToastKind::Info);
            return;
        }
        if self.cores.iter().any(|core| core.progress.is_some()) {
            self.toast("Дождитесь окончания загрузки ядра", ToastKind::Info);
            return;
        }
        self.auto_select_pending = true;
        let ids = self.profiles.servers.iter().map(|server| server.id.clone()).collect();
        self.ping_servers(ids);
        if !self.pinging() {
            self.finish_auto_select();
        }
    }

    fn finish_auto_select(&mut self) {
        self.auto_select_pending = false;
        let best = self.profiles.servers.iter()
            .filter_map(|server| match self.pings.get(&server.id) {
                Some(PingState::Ok(ms)) => Some((server.id.clone(), server.name.clone(), *ms)),
                _ => None,
            })
            .min_by_key(|(_, _, ms)| *ms);

        match best {
            Some((id, name, ms)) => {
                self.select_server(&id);
                self.toast(format!("Выбран сервер «{name}» — {ms} мс"), ToastKind::Success);
            }
            None => self.toast("Ни один сервер не ответил. Выбор не изменён.", ToastKind::Error),
        }
    }

    pub fn request_server_country(&mut self, id: &str) {
        if self.server_country_requested.contains(id)
            || self.server_countries.contains_key(id)
            || self.server_country_queue.len() >= MAX_COUNTRY_LOOKUP_QUEUE
        {
            return;
        }
        if self.profiles.server(id).is_none() {
            return;
        }
        self.server_country_requested.insert(id.to_string());
        self.server_country_queue.push_back(id.to_string());
        self.start_country_lookup_workers();
    }

    /// Прокрутка большого списка не должна запускать десятки DNS/HTTP-потоков.
    fn start_country_lookup_workers(&mut self) {
        while self.server_country_active < MAX_COUNTRY_LOOKUPS_IN_FLIGHT {
            let Some(id) = self.server_country_queue.pop_front() else {
                break;
            };
            let Some(address) = self.profiles.server(&id).map(|server| server.address.clone()) else {
                self.server_country_requested.remove(&id);
                continue;
            };
            self.server_country_active += 1;
            let notifier = self.notifier();
            spawn("vc-country", move || {
                let result = vc::geoip::lookup_server(&address).map(|(code, name)| {
                    let image = vc::geoip::download_country_flag(&code).ok();
                    (code, name, image)
                });
                notifier.send(Event::ServerCountry(id, result));
            });
        }
    }

    // ---------- Ядро ----------

    pub fn core(&self, kind: CoreKind) -> &CoreInfo {
        &self.cores[kind as usize]
    }

    pub fn refresh_core_info(&mut self) {
        let dir = self.paths.core_dir();
        let mut found = Vec::new();
        for kind in CoreKind::ALL {
            let bin = vc::core_process::CoreBin::locate(kind, &dir);
            let info = &mut self.cores[kind as usize];
            info.path = bin.as_ref().map(|b| b.path.clone());
            if bin.is_none() {
                info.version = None;
            }
            found.extend(bin);
        }
        if !found.is_empty() {
            let n = self.notifier();
            spawn("vc-core-ver", move || {
                for bin in found {
                    n.send(Event::CoreVersion(bin.kind, bin.version()));
                }
            });
        }
    }

    /// Идёт ли пинг (в режиме реальной задержки он запускает временные ядра).
    pub fn pinging(&self) -> bool {
        self.pings.values().any(|p| *p == PingState::Pending)
    }

    pub fn install_core(&mut self, kind: CoreKind) {
        if self.pinging() {
            self.toast("Дождитесь окончания пинга", ToastKind::Info);
            return;
        }
        if self.cores.iter().any(|c| c.progress.is_some()) {
            self.toast("Дождитесь окончания текущей загрузки ядра", ToastKind::Info);
            return;
        }
        // Обновлять работающее ядро нельзя (файл занят); другое — можно.
        if let Conn::Connected(s) = &self.conn
            && !s.external_engine
            && s.core == kind
        {
            self.toast("Отключите VPN перед обновлением этого ядра", ToastKind::Error);
            return;
        }
        if self.is_busy() {
            self.toast("Дождитесь окончания подключения", ToastKind::Error);
            return;
        }
        let progress = Arc::new(Progress::default());
        self.cores[kind as usize].progress = Some(Arc::clone(&progress));
        let dir = self.paths.core_dir();
        let n = self.notifier();
        let ctx = self.notifier.ctx.clone();
        spawn("vc-core-dl", move || {
            // Перерисовка прогресса — раз в 300 мс, только пока идёт загрузка.
            let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let done2 = Arc::clone(&done);
            let ticker = std::thread::Builder::new().stack_size(64 * 1024).spawn(move || {
                while !done2.load(std::sync::atomic::Ordering::Relaxed) {
                    ctx.request_repaint();
                    std::thread::sleep(Duration::from_millis(300));
                }
            });
            let r = vc::core_install::install(kind, &dir, progress, None);
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Ok(t) = ticker {
                let _ = t.join();
            }
            n.send(Event::CoreInstalled(kind, r));
        });
    }

    // ---------- Папка данных ----------

    pub fn change_data_dir(&mut self) {
        if !matches!(self.conn, Conn::Idle) {
            self.toast("Отключите VPN перед сменой папки", ToastKind::Error);
            return;
        }
        let Some(dir) = rfd::FileDialog::new().set_title("Папка для данных VC").set_directory(&self.paths.data_dir).pick_folder() else {
            return;
        };
        let mut keep_existing = false;
        if dir != self.paths.data_dir && vc::storage::has_vc_data(&dir) {
            let use_label = "Использовать их".to_string();
            let replace_label = "Заменить текущими".to_string();
            let answer = rfd::MessageDialog::new()
                .set_title("VC — VPNClient")
                .set_description("В выбранной папке уже есть данные VC (настройки и серверы). Использовать их или заменить текущими?")
                .set_buttons(rfd::MessageButtons::YesNoCancelCustom(use_label.clone(), replace_label.clone(), "Отмена".into()))
                .show();
            match answer {
                rfd::MessageDialogResult::Custom(c) if c == use_label => keep_existing = true,
                rfd::MessageDialogResult::Custom(c) if c == replace_label => {}
                rfd::MessageDialogResult::Yes => keep_existing = true,
                rfd::MessageDialogResult::No => {}
                _ => return,
            }
        }
        self.save_settings_if_changed();
        match self.paths.relocate(&dir, keep_existing) {
            Ok(new_paths) => {
                if keep_existing {
                    self.disconnect();
                    self.settings = new_paths.load_settings();
                    self.saved_settings = self.settings.clone();
                    self.tun_dns_edit = self.settings.tun_dns.clone();
                    self.profiles = new_paths.load_profiles();
                    self.pings.clear();
                    super::theme::apply_with_background(
                        &self.notifier.ctx,
                        self.settings.theme,
                        self.settings.accent_color,
                        self.settings.custom_accent_color,
                        self.settings.use_custom_background.then_some(self.settings.custom_background),
                    );
                    self.notifier.ctx.set_zoom_factor(f32::from(self.settings.ui_scale_percent) / 100.0);
                }
                log::info!("Папка данных изменена: {}", new_paths.data_dir.display());
                self.paths = new_paths;
                vc::logger::init(&self.paths.app_log());
                log::info!("Журнал продолжен в новой папке");
                self.log_loaded_for = None;
                self.refresh_core_info();
                self.toast(format!("Данные теперь хранятся в {}", self.paths.data_dir.display()), ToastKind::Success);
            }
            Err(e) => self.toast(e, ToastKind::Error),
        }
    }

    pub fn restart_as_admin(&mut self) {
        if self.is_busy() {
            self.toast("Дождитесь окончания подключения", ToastKind::Error);
            return;
        }
        self.disconnect();
        self.save_settings_if_changed();
        // Освобождаем мьютекс единственного экземпляра, чтобы новый процесс смог стартовать.
        self.instance_guard = None;
        let args = if std::env::args().any(|a| a == "--renderer=wgpu") { "--elevated --renderer=wgpu" } else { "--elevated" };
        match vc::platform::restart_elevated(args) {
            Ok(()) => self.close_requested = true,
            Err(e) => {
                self.instance_guard = vc::platform::acquire_single_instance();
                self.toast(e, ToastKind::Error);
            }
        }
    }

    pub fn load_log(&mut self) {
        let path = match self.log_kind {
            LogKind::App => self.paths.app_log(),
            LogKind::Xray => self.paths.core_log(),
        };
        self.log_text = match vc::storage::tail_file(&path, 256 * 1024) {
            Ok(t) if t.trim().is_empty() => "Журнал пуст.".into(),
            Ok(t) => t,
            Err(_) => "Журнал ещё не создан.".into(),
        };
        self.log_loaded_for = Some(self.log_kind);
    }

    // ---------- События ----------

    pub fn process_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Event::Ping(id, r) => {
                    if self.profiles.server(&id).is_none() {
                        continue; // сервер удалён, пока шёл пинг
                    }
                    let state = match r {
                        Ok(ms) => PingState::Ok(ms),
                        Err(e) => PingState::Err(e),
                    };
                    self.pings.insert(id, state);
                }
                Event::ServerCountry(id, result) => {
                    self.server_country_active = self.server_country_active.saturating_sub(1);
                    if self.profiles.server(&id).is_some() {
                        match result {
                            Ok((code, name, bytes)) => {
                                self.server_countries.insert(id.clone(), (code, name));
                                if let Some(bytes) = bytes {
                                    match image::load_from_memory(&bytes) {
                                        Ok(decoded) => {
                                            let rgba = decoded.to_rgba8();
                                            let dimensions = [rgba.width() as usize, rgba.height() as usize];
                                            let image = egui::ColorImage::from_rgba_unmultiplied(dimensions, rgba.as_raw());
                                            let texture = self.notifier.ctx.load_texture(
                                                format!("country-flag-{id}"),
                                                image,
                                                egui::TextureOptions::LINEAR,
                                            );
                                            self.server_flags.insert(id, texture);
                                        }
                                        Err(error) => log::debug!("Не удалось декодировать флаг сервера: {error}"),
                                    }
                                }
                            }
                            Err(error) => log::debug!("Не удалось определить страну VPN-сервера: {error}"),
                        }
                    }
                }
                Event::Connected(result) => {
                    let cancel = matches!(&self.conn, Conn::Connecting { cancel } if cancel.load(Ordering::SeqCst));
                    self.conn = Conn::Idle;
                    self.traffic.stop();
                    match result {
                        Ok(mut s) => {
                            if cancel || self.close_requested {
                                s.shutdown();
                            } else {
                                for note in std::mem::take(&mut s.notes) {
                                    self.toast(note, ToastKind::Info);
                                }
                                self.conn = Conn::Connected(s);
                                if let Err(error) = self.traffic.start() {
                                    log::debug!("Счётчики сетевых адаптеров недоступны: {error}");
                                }
                                self.next_traffic_sample = Instant::now() + Duration::from_secs(1);
                                self.ip.token += 1;
                                self.ip.vpn = None;
                                if self.settings.show_ip_info {
                                    self.lookup_ip(true);
                                }
                            }
                        }
                        Err(e) => {
                            log::error!("Подключение не удалось: {e}");
                            if !cancel {
                                self.last_error = Some(e);
                            }
                        }
                    }
                    if self.reconnect_pending {
                        self.reconnect_pending = false;
                        self.disconnect();
                        if !cancel {
                            self.connect();
                        }
                    }
                }
                Event::Subscription(id, result) => {
                    self.updating_subs.remove(&id);
                    let auto = self.auto_subs.remove(&id);
                    if !self.profiles.subscriptions.iter().any(|s| s.id == id) {
                        continue; // удалили, пока шло обновление
                    }
                    match result {
                        Ok(fetch) => {
                            let count = fetch.servers.len();
                            let skipped = fetch.skipped;
                            let description = fetch.description.clone();
                            let parse_errors = fetch.parse_errors.clone();
                            self.profiles.replace_subscription_servers(&id, fetch.servers);
                            self.prune_pings();
                            if let Conn::Connected(s) = &self.conn
                                && self.profiles.server(&s.server_id).is_none()
                            {
                                self.toast("Текущего сервера больше нет в подписке. VPN работает до отключения.", ToastKind::Info);
                            }
                            if let Some(sub) = self.profiles.subscriptions.iter_mut().find(|s| s.id == id) {
                                sub.updated_at = Some(unix_now());
                                sub.user_info = fetch.user_info;
                                sub.description = description;
                                sub.parse_errors = parse_errors;
                                sub.last_error = None;
                                let default_name = url::Url::parse(&sub.url).ok().and_then(|u| u.host_str().map(str::to_string));
                                if let Some(t) = fetch.title
                                    && (sub.name.is_empty() || Some(&sub.name) == default_name.as_ref())
                                {
                                    sub.name = t;
                                }
                                let mut msg = format!("«{}»: серверов {count}", sub.name);
                                if skipped > 0 {
                                    msg.push_str(&format!(", пропущено {skipped}"));
                                }
                                if auto {
                                    log::info!("Автообновление подписки: {msg}");
                                } else {
                                    self.toast(msg, ToastKind::Success);
                                }
                            }
                            self.save_profiles();
                            if auto && self.settings.auto_ping {
                                let ids = self.profiles.servers.iter().filter(|s| s.subscription_id.as_deref() == Some(id.as_str())).map(|s| s.id.clone()).collect();
                                self.ping_servers(ids);
                            }
                        }
                        Err(e) => {
                            if let Some(sub) = self.profiles.subscriptions.iter_mut().find(|s| s.id == id) {
                                log::warn!("Подписка «{}» не обновлена: {e}", sub.name);
                                let msg = format!("«{}»: {e}", sub.name);
                                sub.last_error = Some(e);
                                // Ошибка автообновления видна на странице «Подписки»; всплывающее
                                // окно не показываем, чтобы не мешать (повтор — через 30 минут).
                                if !auto {
                                    self.toast(msg, ToastKind::Error);
                                }
                            }
                            self.save_profiles();
                        }
                    }
                }
                Event::CoreInstalled(kind, r) => {
                    self.cores[kind as usize].progress = None;
                    match r {
                        Ok(v) => {
                            log::info!("Ядро {} {v} установлено", kind.label());
                            self.toast(format!("Ядро {} {v} установлено", kind.label()), ToastKind::Success);
                            if self.need_core == Some(kind) {
                                self.need_core = None;
                            }
                        }
                        Err(e) => {
                            log::error!("Установка ядра: {e}");
                            self.toast(e, ToastKind::Error);
                        }
                    }
                    self.refresh_core_info();
                }
                Event::CoreVersion(kind, v) => self.cores[kind as usize].version = v,
                Event::Ip { via_vpn, token, result } => {
                    if let Err(e) = &result {
                        log::warn!("{e}");
                    }
                    if via_vpn {
                        if token == self.ip.token && self.is_connected() {
                            self.ip.vpn_loading = false;
                            self.ip.vpn = Some(result);
                        }
                    } else {
                        self.ip.direct_loading = false;
                        // Прямой запрос в режиме TUN ушёл бы через VPN — такой ответ не сохраняем.
                        let through_tun = matches!(&self.conn, Conn::Connected(s) if s.mode == VpnMode::Tun);
                        if !through_tun {
                            self.ip.direct = Some(result);
                        }
                    }
                }
                Event::UpdateChecked { manual, result } => match result {
                    Ok(Some(rel)) => {
                        log::info!("Доступна новая версия VC {}", rel.version);
                        if cfg!(windows) {
                            self.download_update(rel);
                        } else {
                            self.app_update = AppUpdate::Available(rel, None);
                        }
                    }
                    Ok(None) => {
                        self.app_update = AppUpdate::UpToDate;
                        if manual {
                            self.toast("Установлена последняя версия VC", ToastKind::Success);
                        }
                    }
                    Err(e) => {
                        log::warn!("Проверка обновлений VC: {e}");
                        if manual {
                            self.toast(e.clone(), ToastKind::Error);
                        }
                        self.app_update = AppUpdate::Failed(e);
                    }
                },
                Event::UpdateDownloaded(rel, result) => match result {
                    Ok(path) => {
                        log::info!("Обновление VC {} загружено: {}", rel.version, path.display());
                        self.toast(format!("Версия VC {} загружена. Она установится при перезапуске.", rel.version), ToastKind::Success);
                        self.app_update = AppUpdate::Ready(rel);
                    }
                    Err(e) => {
                        log::error!("Загрузка обновления VC: {e}");
                        self.app_update = AppUpdate::Available(rel, Some(e));
                    }
                },
                Event::WebControl { command, reply } => {
                    let result = match command {
                        WebCommand::State => Ok(self.web_state_json()),
                        WebCommand::Connect => {
                            if self.is_busy() {
                                Err("Подключение уже выполняется".to_string())
                            } else if self.is_connected() {
                                Ok(serde_json::json!({"ok": true, "state": "connected"}).to_string())
                            } else if self.profiles.selected_server().is_none() {
                                Err("Сначала добавьте и выберите сервер".to_string())
                            } else {
                                self.connect();
                                Ok(serde_json::json!({"ok": true, "state": "connecting"}).to_string())
                            }
                        }
                        WebCommand::Disconnect => {
                            match &self.conn {
                                Conn::Connected(_) => self.disconnect(),
                                Conn::Connecting { cancel } => cancel.store(true, Ordering::SeqCst),
                                Conn::Idle => {}
                            }
                            Ok(serde_json::json!({"ok": true, "state": "disconnecting"}).to_string())
                        }
                        WebCommand::Ping => {
                            if self.pinging() {
                                Err("Проверка задержки уже выполняется".to_string())
                            } else if self.profiles.servers.is_empty() {
                                Err("Список серверов пуст".to_string())
                            } else {
                                let ids = self.profiles.servers.iter().map(|server| server.id.clone()).collect();
                                self.ping_servers(ids);
                                Ok(serde_json::json!({"ok": true}).to_string())
                            }
                        }
                        WebCommand::Import(text) => {
                            if text.trim().is_empty() {
                                Err("QR-код пуст".to_string())
                            } else if self.import_text(&text) {
                                Ok(serde_json::json!({"ok": true, "message": "Данные QR-кода импортированы"}).to_string())
                            } else {
                                Err("В QR-коде не найдены подходящие ссылки".to_string())
                            }
                        }
                        WebCommand::Select(id) => {
                            if !self.profiles.servers.iter().any(|server| server.id == id) {
                                Err("Сервер не найден".to_string())
                            } else if self.is_busy() {
                                Err("Дождитесь окончания подключения".to_string())
                            } else {
                                self.select_server(&id);
                                Ok(serde_json::json!({"ok": true}).to_string())
                            }
                        }
                        WebCommand::Enable => {
                            if let Some(server) = &self.web_server {
                                server.set_enabled(true);
                                self.settings.web_enabled = true;
                                self.save_settings_if_changed();
                                Ok(serde_json::json!({"ok": true, "message": "Веб-панель включена"}).to_string())
                            } else {
                                Err("Локальная веб-панель не запущена".to_string())
                            }
                        }
                        WebCommand::Disable => {
                            if let Some(server) = &self.web_server {
                                server.set_enabled(false);
                                self.settings.web_enabled = false;
                                self.save_settings_if_changed();
                                Ok(serde_json::json!({"ok": true, "message": "Веб-панель выключена"}).to_string())
                            } else {
                                Err("Локальная веб-панель не запущена".to_string())
                            }
                        }
                    };
                    let _ = reply.send(result);
                }
                Event::CoresKilled { auto, result } => {
                    self.killing_cores = false;
                    match result {
                        Ok(r) => {
                            let mut msg = match r.killed {
                                0 if !auto => "Зависших процессов ядра не найдено".to_string(),
                                0 => String::new(),
                                n => format!("Завершено процессов ядра: {n}"),
                            };
                            if r.failed > 0 {
                                msg.push_str(&format!("{}не удалось завершить: {} (нужны права администратора?)", if msg.is_empty() { "" } else { ". " }, r.failed));
                            }
                            if !auto && r.skipped > 0 {
                                msg.push_str(&format!(". Процессов других программ не тронуто: {}", r.skipped));
                            }
                            if !msg.is_empty() {
                                let kind = if r.failed > 0 { ToastKind::Error } else if r.killed > 0 { ToastKind::Success } else { ToastKind::Info };
                                self.toast(msg, kind);
                            }
                        }
                        Err(e) => {
                            log::error!("Завершение процессов ядра: {e}");
                            if !auto {
                                self.toast(e, ToastKind::Error);
                            }
                        }
                    }
                }
            }
        }
        self.start_country_lookup_workers();
        if self.auto_select_pending && !self.pinging() {
            self.finish_auto_select();
        }

    }

    fn web_state_json(&self) -> String {
        let connection = match &self.conn {
            Conn::Idle => ("disconnected", "Отключено"),
            Conn::Connecting { .. } => ("connecting", "Подключение…"),
            Conn::Connected(_) => ("connected", "Подключено"),
        };
        let current_server = match &self.conn {
            Conn::Connected(session) => Some(session.server_name.clone()),
            _ => self.profiles.selected_server().map(|server| server.name.clone()),
        };
        let servers: Vec<serde_json::Value> = self.profiles.servers.iter().map(|server| {
            let ping = match self.pings.get(&server.id) {
                Some(PingState::Pending) => "Проверяется".to_string(),
                Some(PingState::Ok(ms)) => format!("{ms} мс"),
                Some(PingState::Err(_)) => "Нет связи".to_string(),
                None => "—".to_string(),
            };
            serde_json::json!({
                "id": server.id,
                "name": server.name,
                "protocol": server.summary(),
                "endpoint": server.endpoint(),
                "selected": self.profiles.selected.as_deref() == Some(server.id.as_str()),
                "ping": ping
            })
        }).collect();
        let mode = match self.settings.mode {
            VpnMode::Proxy => "Прокси",
            VpnMode::Tun => "Весь трафик",
        };
        serde_json::json!({
            "connection": connection.0,
            "connection_label": connection.1,
            "current_server": current_server,
            "mode": mode,
            "servers": servers
        }).to_string()
    }

    // ---------- IP и сетевая карта ----------

    /// `via_vpn = true` — адрес выхода VPN (через локальный HTTP-порт xray или,
    /// в режиме TUN, напрямую — трафик и так идёт через адаптер).
    pub fn lookup_ip(&mut self, via_vpn: bool) {
        let proxy = if via_vpn {
            match &self.conn {
                Conn::Connected(s) if s.mode == VpnMode::Proxy => Some(format!("http://127.0.0.1:{}", s.http_port)),
                Conn::Connected(_) => None,
                _ => return,
            }
        } else {
            if matches!(&self.conn, Conn::Connected(s) if s.mode == VpnMode::Tun) || self.ip.direct_loading {
                return;
            }
            None
        };
        if via_vpn {
            if self.ip.vpn_loading {
                return;
            }
            self.ip.vpn_loading = true;
        } else {
            self.ip.direct_loading = true;
        }
        let token = self.ip.token;
        let n = self.notifier();
        spawn("vc-ip", move || n.send(Event::Ip { via_vpn, token, result: vc::geoip::lookup(proxy.as_deref()) }));
    }

    pub fn refresh_ip(&mut self) {
        if self.is_connected() {
            self.lookup_ip(true);
        }
        self.lookup_ip(false);
    }

    // ---------- Автообновление ----------

    /// Проверяет расписание автоматических задач. Вызывается при каждой
    /// перерисовке, но реально работает не чаще раза в минуту.
    pub fn auto_tasks(&mut self, ctx: &egui::Context) {
        let now_i = Instant::now();
        if now_i < self.next_auto_eval {
            ctx.request_repaint_after(self.next_auto_eval - now_i);
            return;
        }
        self.next_auto_eval = now_i + AUTO_EVAL_EVERY;
        let now = unix_now();
        let mut next_due = u64::MAX;

        if !self.startup_tasks_done {
            self.startup_tasks_done = true;
            if let Ok(exe) = std::env::current_exe() {
                vc::self_update::cleanup(&exe);
            }
            if self.settings.auto_ping && !self.profiles.servers.is_empty() {
                self.ping_all();
            }
        }

        if self.settings.auto_update_subs {
            let interval = u64::from(self.settings.sub_update_hours) * 3600;
            let due: Vec<String> = self
                .profiles
                .subscriptions
                .iter()
                .filter(|s| !self.updating_subs.contains(&s.id))
                .filter(|s| {
                    let d = vc::subscription::next_due(s, interval);
                    next_due = next_due.min(d);
                    d <= now
                })
                .map(|s| s.id.clone())
                .collect();
            if !due.is_empty() {
                log::info!("Автообновление подписок: {}", due.len());
                for id in due {
                    self.start_subscription_update(&id, true);
                }
                self.save_profiles();
            }
        }

        if self.settings.auto_update_app {
            let d = self.settings.app_update_checked_at.map_or(0, |t| t.saturating_add(APP_UPDATE_EVERY_SECS));
            let idle = matches!(self.app_update, AppUpdate::Idle | AppUpdate::UpToDate | AppUpdate::Failed(_));
            if d <= now && idle {
                self.check_app_update(false);
            } else if idle {
                next_due = next_due.min(d);
            }
        }

        // Следующее пробуждение — к ближайшему сроку, но не раньше чем через минуту.
        if next_due != u64::MAX {
            let wait = Duration::from_secs(next_due.saturating_sub(now)).max(AUTO_EVAL_EVERY);
            ctx.request_repaint_after(wait);
        }
    }

    pub fn check_app_update(&mut self, manual: bool) {
        if matches!(self.app_update, AppUpdate::Checking | AppUpdate::Downloading(..) | AppUpdate::Ready(_)) {
            return;
        }
        self.app_update = AppUpdate::Checking;
        self.settings.app_update_checked_at = Some(unix_now());
        self.save_settings_if_changed();
        let proxy = self.proxy_for_requests();
        let n = self.notifier();
        spawn("vc-upd-check", move || n.send(Event::UpdateChecked { manual, result: vc::self_update::check(proxy.as_deref()) }));
    }

    pub fn download_update(&mut self, rel: Release) {
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(e) => {
                self.app_update = AppUpdate::Available(rel, Some(format!("Не удалось определить путь к VC.exe: {e}")));
                return;
            }
        };
        let progress = Arc::new(Progress::default());
        self.app_update = AppUpdate::Downloading(rel.clone(), Arc::clone(&progress));
        let proxy = self.proxy_for_requests();
        let n = self.notifier();
        let ctx = self.notifier.ctx.clone();
        spawn("vc-upd-dl", move || {
            let done = Arc::new(AtomicBool::new(false));
            let done2 = Arc::clone(&done);
            // Перерисовка прогресса — только на время загрузки.
            let ticker = std::thread::Builder::new().stack_size(64 * 1024).spawn(move || {
                while !done2.load(Ordering::Relaxed) {
                    ctx.request_repaint();
                    std::thread::sleep(Duration::from_millis(500));
                }
            });
            let r = vc::self_update::download(&rel, &exe, progress, proxy.as_deref());
            done.store(true, Ordering::Relaxed);
            if let Ok(t) = ticker {
                let _ = t.join();
            }
            n.send(Event::UpdateDownloaded(rel, r));
        });
    }

    /// Ставит скачанную версию и перезапускает VC. Если VPN был включён,
    /// новая версия подключится снова.
    pub fn restart_to_update(&mut self) {
        if self.is_busy() {
            self.toast("Дождитесь окончания подключения", ToastKind::Error);
            return;
        }
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(e) => {
                self.toast(format!("Не удалось определить путь к VC.exe: {e}"), ToastKind::Error);
                return;
            }
        };
        let was_connected = self.is_connected();
        self.disconnect();
        self.save_settings_if_changed();
        if let Err(e) = vc::self_update::apply(&exe) {
            self.toast(e, ToastKind::Error);
            return;
        }
        self.app_update = AppUpdate::Idle;
        self.instance_guard = None;
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("--updated");
        if was_connected {
            cmd.arg("--reconnect");
        }
        if std::env::args().any(|a| a == "--renderer=wgpu") {
            cmd.arg("--renderer=wgpu");
        }
        match cmd.spawn() {
            Ok(_) => {
                log::info!("Перезапуск для обновления");
                self.close_requested = true;
            }
            Err(e) => {
                // Файл уже заменён: новая версия запустится при следующем открытии VC.
                self.instance_guard = vc::platform::acquire_single_instance();
                self.toast(format!("Обновление установлено, но перезапуск не удался ({e}). Откройте VC заново."), ToastKind::Error);
            }
        }
    }

    // ---------- Процессы ядра ----------

    /// Завершает процессы ядер, оставшиеся без VC. `all` — включая сторонние.
    /// Ядро текущего сеанса не трогается; при ручном вызове VPN сначала отключается.
    pub fn kill_cores(&mut self, all: bool, auto: bool) {
        if self.killing_cores {
            return;
        }
        if self.is_busy() {
            self.toast("Дождитесь окончания подключения", ToastKind::Error);
            return;
        }
        // Временные ядра замера задержки тоже лежат в папках VC — не обрываем их.
        if self.pinging() {
            if !auto {
                self.toast("Дождитесь окончания пинга", ToastKind::Info);
            }
            return;
        }
        if !auto && self.is_connected() {
            self.disconnect();
        }
        // Вместе с ядром возвращаем системный прокси, если он остался от сбоя.
        if !self.is_connected() {
            match vc::sysproxy::restore(&self.paths.proxy_backup_file()) {
                Ok(true) => self.toast("Системный прокси восстановлен", ToastKind::Info),
                Ok(false) => {}
                Err(e) => log::error!("Не удалось восстановить прокси: {e}"),
            }
        }
        let except: Vec<u32> = match &self.conn {
            Conn::Connected(s) => vec![s.pid()],
            _ => Vec::new(),
        };
        self.killing_cores = true;
        let dirs = vc::cores::all_search_dirs(&self.paths.core_dir());
        let n = self.notifier();
        spawn("vc-kill", move || n.send(Event::CoresKilled { auto, result: vc::procs::kill_cores(&dirs, all, &except) }));
    }

    /// Проверка состояния ядра; вызывается каждый кадр, сама операция — неблокирующая.
    pub fn watch_session(&mut self, ctx: &egui::Context) {
        if let Conn::Connected(s) = &mut self.conn {
            if let Some(reason) = s.check() {
                log::error!("{reason}");
                s.shutdown();
                self.conn = Conn::Idle;
                self.traffic.stop();
                self.last_error = Some(reason);
                self.ip.token += 1;
                self.ip.vpn = None;
                self.ip.vpn_loading = false;
            } else {
                // Таймер на главной обновляется раз в секунду; в остальных случаях
                // (свёрнуто, другая страница) хватает редкой проверки, жив ли xray.
                let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
                let secs = if self.page == Page::Home && !minimized { 1 } else { 5 };
                ctx.request_repaint_after(Duration::from_secs(secs));
            }
        }
        let now = Instant::now();
        if self.is_connected() && self.traffic.is_active() && now >= self.next_traffic_sample {
            let _ = self.traffic.sample();
            let interval = if self.page == Page::Home { 1 } else { 5 };
            self.next_traffic_sample = now + Duration::from_secs(interval);
        }
        self.toasts.retain(|t| t.until > now);
        if let Some(next) = self.toasts.iter().map(|t| t.until).min() {
            ctx.request_repaint_after(next.saturating_duration_since(now));
        }
    }

    pub fn shutdown(&mut self) {
        self.disconnect();
        self.finish_pending_connect();
        self.save_settings_if_changed();
        // Скачанное обновление ставится при выходе — следующий запуск будет новой версией.
        if matches!(self.app_update, AppUpdate::Ready(_))
            && let Ok(exe) = std::env::current_exe()
        {
            match vc::self_update::apply(&exe) {
                Ok(()) => log::info!("Обновление VC установлено при выходе"),
                Err(e) => log::error!("Обновление VC не установлено: {e}"),
            }
        }
        self.web_server.take();
        log::info!("VC завершает работу");
    }
}

impl VcApp {
    /// Если подключение ещё идёт — отменяет его и ждёт результат рабочего потока,
    /// чтобы не оставить запущенное ядро или включённый системный прокси.
    fn finish_pending_connect(&mut self) {
        let Conn::Connecting { cancel } = &self.conn else { return };
        cancel.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(20);
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.rx.recv_timeout(left) {
                Ok(Event::Connected(r)) => {
                    if let Ok(mut s) = r {
                        s.shutdown();
                    }
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        self.conn = Conn::Idle;
    }
}

pub fn spawn(name: &str, f: impl FnOnce() + Send + 'static) {
    if let Err(e) = std::thread::Builder::new().name(name.into()).stack_size(512 * 1024).spawn(f) {
        log::error!("Не удалось запустить поток {name}: {e}");
    }
}

fn load_logo(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory(include_bytes!("../../assets/logo_128.jpg")).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    let color = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture("vc-logo", color, egui::TextureOptions::LINEAR))
}

fn load_banner(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory(include_bytes!("../../assets/banner.jpg")).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    let color = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture("vc-banner", color, egui::TextureOptions::LINEAR))
}

pub fn window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(include_bytes!("../../assets/logo_128.jpg")).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    Some(egui::IconData { rgba: img.into_raw(), width: w, height: h })
}
