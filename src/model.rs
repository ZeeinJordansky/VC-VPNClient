//! Модель данных: серверы, подписки, настройки.
//!
//! Все структуры помечены `#[serde(default)]`, чтобы старые файлы конфигурации
//! продолжали читаться после добавления новых полей.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Протокол исходящего соединения.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Socks,
    Hysteria,
    Hysteria2,
    Tuic,
    #[serde(rename = "wireguard")]
    WireGuard,
    #[serde(rename = "anytls")]
    AnyTls,
    Naive,
    /// ShadowsocksR (устаревший, есть только в mihomo).
    Ssr,
    #[serde(rename = "shadowtls")]
    ShadowTls,
    Mieru,
    Ssh,
    Tor,
    #[serde(rename = "amneziawg")]
    AmneziaWg,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Vless => "VLESS",
            Protocol::Vmess => "VMess",
            Protocol::Trojan => "Trojan",
            Protocol::Shadowsocks => "Shadowsocks",
            Protocol::Socks => "SOCKS5",
            Protocol::Hysteria => "Hysteria",
            Protocol::Hysteria2 => "Hysteria2",
            Protocol::Tuic => "TUIC",
            Protocol::WireGuard => "WireGuard",
            Protocol::AnyTls => "AnyTLS",
            Protocol::Naive => "NaiveProxy",
            Protocol::Ssr => "ShadowsocksR",
            Protocol::ShadowTls => "ShadowTLS v3",
            Protocol::Mieru => "Mieru",
            Protocol::Ssh => "SSH-туннель",
            Protocol::Tor => "Tor",
            Protocol::AmneziaWg => "AmneziaWG",
        }
    }

    /// Протоколы поверх UDP/QUIC: TCP-пинг до них ничего не говорит.
    pub fn is_udp_based(self) -> bool {
        matches!(self, Protocol::Hysteria | Protocol::Hysteria2 | Protocol::Tuic | Protocol::WireGuard | Protocol::AmneziaWg)
    }
}

/// Параметры, специфичные для протоколов помимо VLESS/VMess/Trojan.
/// Пустые значения означают «по умолчанию ядра».
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ProtoOpts {
    /// Имя пользователя: SOCKS5, NaiveProxy.
    pub username: String,
    /// Второй секрет: пароль TUIC.
    pub password: String,
    /// Shadowsocks SIP003: `obfs-local` | `v2ray-plugin`.
    pub plugin: String,
    /// Строка опций плагина в формате SIP003 (`obfs=http;obfs-host=...`).
    pub plugin_opts: String,
    /// Отключить проверку TLS-сертификата (insecure=1 в ссылке).
    pub insecure: bool,
    /// Hysteria2: `salamander`; Hysteria v1: `xplus`; SSR: obfs.
    pub obfs: String,
    /// Пароль/параметр обфускации.
    pub obfs_password: String,
    /// Перескок портов Hysteria/Hysteria2: `443,20000-30000`.
    pub server_ports: String,
    pub up_mbps: u32,
    pub down_mbps: u32,
    /// TUIC: cubic | new_reno | bbr.
    pub congestion: String,
    /// TUIC: native | quic.
    pub udp_relay_mode: String,
    /// WireGuard: адреса интерфейса клиента (CIDR).
    pub local_address: Vec<String>,
    /// WireGuard: публичный ключ сервера.
    pub peer_public_key: String,
    pub preshared_key: String,
    /// WireGuard: 3 байта reserved (Cloudflare WARP).
    pub reserved: Vec<u8>,
    pub mtu: u16,
    /// NaiveProxy поверх QUIC (`naive+quic://`).
    pub quic: bool,
    /// SSR: протокол и его параметр.
    pub ssr_protocol: String,
    pub ssr_protocol_param: String,
    pub mieru_transport: String,
    pub mieru_port_range: String,
    pub mieru_multiplexing: String,
    pub mieru_handshake_mode: String,
    pub mieru_traffic_pattern: String,
    pub ssh_private_key: String,
    pub ssh_private_key_path: String,
    pub ssh_private_key_passphrase: String,
    pub ssh_host_key: String,
    pub tor_transport: String,
    pub tor_bridge: String,
    pub awg_config: String,
}

/// Параметры транспорта и шифрования (streamSettings в терминах xray).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Transport {
    /// tcp | ws | grpc | xhttp | httpupgrade | kcp | h2 | quic
    pub network: String,
    /// none | tls | reality
    pub security: String,
    pub sni: String,
    pub fingerprint: String,
    pub alpn: Vec<String>,
    /// REALITY: публичный ключ сервера (pbk).
    pub public_key: String,
    /// REALITY: short id (sid).
    pub short_id: String,
    /// REALITY: spiderX (spx).
    pub spider_x: String,
    /// TLS: закреплённый SHA-256 сертификата (pcs) — замена удалённого allowInsecure.
    pub pinned_cert_sha256: String,
    /// TLS: имя для проверки сертификата (vcn).
    pub verify_cert_by_name: String,
    pub host: String,
    pub path: String,
    pub service_name: String,
    /// tcp: none | http; kcp: none | srtp | utp | wechat-video | dtls | wireguard
    pub header_type: String,
    /// xhttp mode / grpc mode ("multi").
    pub mode: String,
    /// kcp seed.
    pub seed: String,
    /// xhttp extra (JSON-строка из ссылки).
    pub extra: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Server {
    pub id: String,
    pub name: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,
    /// UUID для VLESS/VMess/TUIC, пароль для Trojan/Shadowsocks/Hysteria/AnyTLS/SOCKS/Naive,
    /// приватный ключ для WireGuard.
    pub secret: String,
    /// Шифр Shadowsocks, security VMess, encryption VLESS.
    pub method: String,
    pub flow: String,
    pub transport: Transport,
    /// Параметры остальных протоколов (hysteria2, TUIC, WireGuard, плагины SS…).
    pub opts: ProtoOpts,
    /// Подписка, из которой пришёл сервер; `None` — добавлен вручную.
    pub subscription_id: Option<String>,
    /// Исходная ссылка — для копирования и повторного разбора.
    pub share_link: String,
}

impl Server {
    /// Работает поверх UDP/QUIC (TCP-пинг до такого сервера ничего не говорит).
    pub fn is_udp_based(&self) -> bool {
        self.protocol.is_udp_based()
            || matches!(self.transport.network.as_str(), "quic" | "kcp")
            || (self.protocol == Protocol::Naive && self.opts.quic)
            || (self.protocol == Protocol::Mieru && self.opts.mieru_transport.eq_ignore_ascii_case("UDP"))
            || self.opts.plugin_opts.split(';').any(|kv| kv.trim() == "mode=quic")
    }

    pub fn summary(&self) -> String {
        let mut parts = vec![self.protocol.label().to_string()];
        if !self.transport.network.is_empty() && self.transport.network != "tcp" {
            parts.push(self.transport.network.clone());
        }
        if !self.transport.security.is_empty() && self.transport.security != "none" && !self.protocol.is_udp_based() {
            parts.push(self.transport.security.clone());
        }
        if !self.opts.plugin.is_empty() {
            parts.push(self.opts.plugin.clone());
        }
        match self.protocol {
            Protocol::Mieru if !self.opts.mieru_transport.is_empty() => parts.push(self.opts.mieru_transport.clone()),
            Protocol::Tor if !self.opts.tor_transport.is_empty() => parts.push(self.opts.tor_transport.to_ascii_uppercase()),
            _ => {}
        }
        parts.join(" · ")
    }

    pub fn endpoint(&self) -> String {
        if self.address.contains(':') {
            format!("[{}]:{}", self.address, self.port)
        } else {
            format!("{}:{}", self.address, self.port)
        }
    }
}

/// Данные заголовка `subscription-userinfo`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct UserInfo {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    /// Unix-время окончания подписки.
    pub expire: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub updated_at: Option<u64>,
    pub user_info: Option<UserInfo>,
    pub last_error: Option<String>,
    /// Описание из profile-description заголовка провайдера.
    pub description: Option<String>,
    /// Несколько причин, по которым отдельные записи подписки были пропущены.
    pub parse_errors: Vec<String>,
    /// Время последней попытки обновления (в том числе неудачной) — чтобы
    /// автообновление не повторяло запрос к недоступному серверу каждую минуту.
    pub attempted_at: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Profiles {
    pub servers: Vec<Server>,
    pub subscriptions: Vec<Subscription>,
    pub selected: Option<String>,
}

impl Profiles {
    pub fn server(&self, id: &str) -> Option<&Server> {
        self.servers.iter().find(|s| s.id == id)
    }

    pub fn selected_server(&self) -> Option<&Server> {
        self.selected.as_deref().and_then(|id| self.server(id))
    }

    /// Добавляет сервер, пропуская точные дубликаты ссылок среди ручных серверов.
    /// Возвращает `true`, если сервер добавлен.
    pub fn add_manual_server(&mut self, mut server: Server) -> bool {
        let duplicate = self
            .servers
            .iter()
            .any(|s| s.subscription_id.is_none() && s.share_link == server.share_link);
        if duplicate {
            return false;
        }
        server.subscription_id = None;
        if server.id.is_empty() {
            server.id = new_id();
        }
        if self.selected.is_none() {
            self.selected = Some(server.id.clone());
        }
        self.servers.push(server);
        true
    }

    /// Заменяет серверы подписки новым списком. Для серверов с той же ссылкой
    /// сохраняется прежний id, чтобы выбранный сервер не «терялся» при обновлении.
    pub fn replace_subscription_servers(&mut self, sub_id: &str, fresh: Vec<Server>) {
        let old: Vec<(String, String)> = self
            .servers
            .iter()
            .filter(|s| s.subscription_id.as_deref() == Some(sub_id))
            .map(|s| (s.share_link.clone(), s.id.clone()))
            .collect();
        // Позиция первого сервера подписки — чтобы порядок списка не прыгал.
        let insert_at = self
            .servers
            .iter()
            .position(|s| s.subscription_id.as_deref() == Some(sub_id))
            .unwrap_or(self.servers.len());
        self.servers.retain(|s| s.subscription_id.as_deref() != Some(sub_id));
        let insert_at = insert_at.min(self.servers.len());

        let mut used_old = std::collections::HashSet::new();
        let fresh: Vec<Server> = fresh
            .into_iter()
            .map(|mut s| {
                s.subscription_id = Some(sub_id.to_string());
                let reuse = old
                    .iter()
                    .find(|(link, id)| *link == s.share_link && !used_old.contains(id))
                    .map(|(_, id)| id.clone());
                s.id = match reuse {
                    Some(id) => {
                        used_old.insert(id.clone());
                        id
                    }
                    None => new_id(),
                };
                s
            })
            .collect();
        for (offset, s) in fresh.into_iter().enumerate() {
            self.servers.insert(insert_at + offset, s);
        }
        self.fix_selection();
    }

    pub fn remove_subscription(&mut self, sub_id: &str) {
        self.subscriptions.retain(|s| s.id != sub_id);
        self.servers.retain(|s| s.subscription_id.as_deref() != Some(sub_id));
        self.fix_selection();
    }

    pub fn remove_server(&mut self, id: &str) {
        self.servers.retain(|s| s.id != id);
        self.fix_selection();
    }

    fn fix_selection(&mut self) {
        let valid = self
            .selected
            .as_deref()
            .is_some_and(|id| self.servers.iter().any(|s| s.id == id));
        if !valid {
            self.selected = self.servers.first().map(|s| s.id.clone());
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum VpnMode {
    /// Локальные SOCKS/HTTP-порты + системный прокси Windows.
    #[default]
    Proxy,
    /// TUN-адаптер (Wintun): весь трафик системы.
    Tun,
}

/// Ядро, через которое работает подключение.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum CoreKind {
    #[default]
    Xray,
    SingBox,
    Mihomo,
}

/// Выбор универсального или специализированного движка подключения.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EngineProfile {
    #[default]
    Automatic,
    Xray,
    SingBox,
    Mihomo,
    AmneziaWg,
    ShadowTls,
    Mieru,
    Ssh,
    Tor,
}

impl EngineProfile {
    pub const ALL: [EngineProfile; 9] = [
        EngineProfile::Automatic,
        EngineProfile::Xray,
        EngineProfile::SingBox,
        EngineProfile::Mihomo,
        EngineProfile::AmneziaWg,
        EngineProfile::ShadowTls,
        EngineProfile::Mieru,
        EngineProfile::Ssh,
        EngineProfile::Tor,
    ];

    pub fn label(self) -> &'static str {
        match self {
            EngineProfile::Automatic => "Автоматически по протоколу",
            EngineProfile::Xray => "Xray Core",
            EngineProfile::SingBox => "sing-box",
            EngineProfile::Mihomo => "Mihomo",
            EngineProfile::AmneziaWg => "AmneziaWG Windows service",
            EngineProfile::ShadowTls => "ShadowTLS v3 · sing-box",
            EngineProfile::Mieru => "Mieru · mihomo",
            EngineProfile::Ssh => "SSH-туннели · sing-box",
            EngineProfile::Tor => "Tor / Snowflake / Meek · sing-box",
        }
    }

    /// Специализированные профили направляют подключение в фактическое ядро.
    /// AmneziaWG использует отдельную службу и не является CoreKind.
    pub fn core(self) -> Option<CoreKind> {
        match self {
            EngineProfile::Automatic | EngineProfile::AmneziaWg => None,
            EngineProfile::Xray => Some(CoreKind::Xray),
            EngineProfile::SingBox | EngineProfile::ShadowTls | EngineProfile::Ssh | EngineProfile::Tor => Some(CoreKind::SingBox),
            EngineProfile::Mihomo | EngineProfile::Mieru => Some(CoreKind::Mihomo),
        }
    }
}

impl CoreKind {
    pub const ALL: [CoreKind; 3] = [CoreKind::Xray, CoreKind::SingBox, CoreKind::Mihomo];

    pub fn label(self) -> &'static str {
        match self {
            CoreKind::Xray => "Xray",
            CoreKind::SingBox => "sing-box",
            CoreKind::Mihomo => "mihomo",
        }
    }
}

/// Как измерять пинг серверов.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PingMode {
    /// Время TCP-соединения до сервера; для UDP-протоколов — реальная задержка.
    #[default]
    Tcp,
    /// HTTP-запрос через ядро ко всем серверам.
    Real,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AccentColor {
    #[default]
    Mint,
    Blue,
    Amber,
    Coral,
    Custom,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum CloseBehavior {
    #[default]
    Exit,
    Tray,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    pub mode: VpnMode,
    pub socks_port: u16,
    pub http_port: u16,
    pub set_system_proxy: bool,
    pub bypass_lan: bool,
    /// Домены, которые должны открываться напрямую, минуя VPN.
    pub bypass_domains: Vec<String>,
    /// Имена процессов или абсолютные пути к EXE для прямого подключения в TUN.
    pub bypass_apps: Vec<String>,
    pub tun_dns: String,
    pub xray_log_level: String,
    pub ping_timeout_ms: u64,
    pub theme: Theme,
    /// Автообновление подписок (и их серверов) по расписанию.
    pub auto_update_subs: bool,
    pub sub_update_hours: u32,
    /// Пинг серверов после автообновления подписок и при запуске.
    pub auto_ping: bool,
    /// Автоматическая проверка и загрузка новых версий VC.
    pub auto_update_app: bool,
    pub app_update_checked_at: Option<u64>,
    /// Определять внешний IP и местоположение.
    pub show_ip_info: bool,
    /// Завершать оставшийся без VC процесс xray при запуске.
    pub kill_stale_xray: bool,
    /// Предпочитаемое универсальное или специализированное ядро.
    pub core: CoreKind,
    /// Профиль движка; старые конфигурации автоматически получают Automatic.
    pub engine_profile: EngineProfile,
    /// Брать другое установленное ядро, если выбранное не поддерживает сервер.
    pub core_fallback: bool,
    pub ping_mode: PingMode,
    /// TCP-режим остаётся доступен как диагностика; новые и старые установки
    /// по умолчанию используют проверку через реальный VPN-туннель.
    pub ping_mode_manual: bool,
    /// Доступ к локальной веб-панели управления.
    pub web_enabled: bool,
    /// Цвет акцентных элементов интерфейса.
    pub accent_color: AccentColor,
    /// Пользовательский RGB-цвет акцента.
    pub custom_accent_color: [u8; 3],
    /// Включить собственный цвет фона.
    pub use_custom_background: bool,
    /// Пользовательский цвет основного фона RGB.
    pub custom_background: [u8; 3],
    /// Масштаб интерфейса в процентах.
    pub ui_scale_percent: u8,
    /// Использовать собственную строку заголовка окна с кнопками управления.
    pub custom_window_frame: bool,
    /// Действие при нажатии на кнопку закрытия окна.
    pub close_behavior: CloseBehavior,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: VpnMode::Proxy,
            socks_port: 10808,
            http_port: 10809,
            set_system_proxy: true,
            bypass_lan: true,
            bypass_domains: Vec::new(),
            bypass_apps: Vec::new(),
            tun_dns: "1.1.1.1".into(),
            xray_log_level: "warning".into(),
            ping_timeout_ms: 3000,
            theme: Theme::Dark,
            auto_update_subs: true,
            sub_update_hours: 12,
            auto_ping: true,
            auto_update_app: true,
            app_update_checked_at: None,
            show_ip_info: true,
            kill_stale_xray: true,
            core: CoreKind::Xray,
            engine_profile: EngineProfile::Automatic,
            core_fallback: true,
            ping_mode: PingMode::Real,
            ping_mode_manual: false,
            web_enabled: false,
            accent_color: AccentColor::Mint,
            custom_accent_color: [0x25, 0xB8, 0x94],
            use_custom_background: false,
            custom_background: [0x12, 0x17, 0x1A],
            ui_scale_percent: 100,
            custom_window_frame: true,
            close_behavior: CloseBehavior::Exit,
        }
    }
}

pub const SUB_UPDATE_MAX_HOURS: u32 = 168;
pub const MAX_BYPASS_DOMAINS: usize = 64;
pub const MAX_BYPASS_APPS: usize = 32;

/// Приводит введённый адрес или URL к доменному имени для правил маршрутизации.
pub fn normalize_bypass_domain(input: &str) -> Option<String> {
    let value = input.trim();
    if value.is_empty() || value.len() > 1024 {
        return None;
    }

    let value = value.strip_prefix("*.").unwrap_or(value).trim_start_matches('.');
    let value = value.replace("://*.", "://");
    let candidate = if value.contains("://") {
        value
    } else {
        format!("https://{value}")
    };
    let parsed = url::Url::parse(&candidate).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }

    let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<std::net::IpAddr>().is_ok() || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if host.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    }) {
        return None;
    }
    Some(host)
}

/// Разрешает только имя EXE или абсолютный Windows-путь к исполняемому файлу.
pub fn normalize_bypass_app(input: &str) -> Option<String> {
    let value = input.trim();
    if value.is_empty()
        || value.len() > 512
        || value.contains(',')
        || value.chars().any(char::is_control)
    {
        return None;
    }

    let normalized = value.replace('\\', "/");
    let bytes = normalized.as_bytes();
    let absolute_windows_path = (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/')
        || normalized.starts_with("//");

    if absolute_windows_path {
        if !normalized.to_ascii_lowercase().ends_with(".exe")
            || normalized.split('/').any(|part| matches!(part, "" | "." | ".."))
        {
            return None;
        }
        return Some(value.to_string());
    }

    if value.contains('/') || value.contains('\\') || !value.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    if !value.chars().all(|character| {
        character.is_alphanumeric() || matches!(character, '.' | '_' | '-' | ' ')
    }) {
        return None;
    }
    Some(value.to_string())
}

fn normalize_unique_list(
    values: &[String],
    limit: usize,
    normalize: fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();
    for value in values {
        let Some(value) = normalize(value) else {
            continue;
        };
        if seen.insert(value.to_ascii_lowercase()) {
            result.push(value);
            if result.len() == limit {
                break;
            }
        }
    }
    result
}

pub const LOG_LEVELS: [&str; 5] = ["debug", "info", "warning", "error", "none"];

impl Settings {
    /// Приводит значения из файла к допустимым диапазонам.
    pub fn sanitize(&mut self) {
        if self.socks_port == 0 {
            self.socks_port = 10808;
        }
        if self.http_port == 0 {
            self.http_port = 10809;
        }
        if self.http_port == self.socks_port {
            self.http_port = self.socks_port.wrapping_add(1).max(1);
        }
        if !LOG_LEVELS.contains(&self.xray_log_level.as_str()) {
            self.xray_log_level = "warning".into();
        }
        self.ping_timeout_ms = self.ping_timeout_ms.clamp(500, 10_000);
        self.sub_update_hours = self.sub_update_hours.clamp(1, SUB_UPDATE_MAX_HOURS);
        self.ui_scale_percent = self.ui_scale_percent.clamp(85, 125);
        if !self.ping_mode_manual {
            self.ping_mode = PingMode::Real;
        }
        if self.tun_dns.trim().parse::<std::net::IpAddr>().is_err() {
            self.tun_dns = "1.1.1.1".into();
        }
        self.bypass_domains = normalize_unique_list(&self.bypass_domains, MAX_BYPASS_DOMAINS, normalize_bypass_domain);
        self.bypass_apps = normalize_unique_list(&self.bypass_apps, MAX_BYPASS_APPS, normalize_bypass_app);
    }
}

static ID_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Уникальный в пределах установки идентификатор (время + счётчик).
pub fn new_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let n = ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:x}{n:04x}")
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn srv(link: &str) -> Server {
        Server { share_link: link.into(), name: link.into(), ..Default::default() }
    }

    #[test]
    fn ids_are_unique() {
        let a = new_id();
        let b = new_id();
        assert_ne!(a, b);
    }

    #[test]
    fn manual_duplicates_are_skipped_and_first_is_selected() {
        let mut p = Profiles::default();
        assert!(p.add_manual_server(srv("a")));
        assert!(!p.add_manual_server(srv("a")));
        assert!(p.add_manual_server(srv("b")));
        assert_eq!(p.servers.len(), 2);
        assert_eq!(p.selected.as_deref(), Some(p.servers[0].id.as_str()));
    }

    #[test]
    fn subscription_refresh_keeps_ids_and_selection() {
        let mut p = Profiles::default();
        p.add_manual_server(srv("manual"));
        p.replace_subscription_servers("s1", vec![srv("x"), srv("y")]);
        let y_id = p.servers.iter().find(|s| s.share_link == "y").unwrap().id.clone();
        p.selected = Some(y_id.clone());
        p.replace_subscription_servers("s1", vec![srv("y"), srv("z")]);
        assert_eq!(p.servers.len(), 3);
        assert_eq!(p.selected.as_deref(), Some(y_id.as_str()));
        assert!(p.servers.iter().all(|s| s.share_link != "x"));
        // ручной сервер не тронут
        assert!(p.servers.iter().any(|s| s.share_link == "manual" && s.subscription_id.is_none()));
    }

    #[test]
    fn removing_selected_falls_back() {
        let mut p = Profiles::default();
        p.replace_subscription_servers("s1", vec![srv("x")]);
        p.subscriptions.push(Subscription { id: "s1".into(), ..Default::default() });
        assert!(p.selected.is_some());
        p.remove_subscription("s1");
        assert!(p.selected.is_none());
        assert!(p.servers.is_empty());
    }

    #[test]
    fn settings_sanitize() {
        let mut s = Settings { socks_port: 0, http_port: 10808, xray_log_level: "bogus".into(), ping_timeout_ms: 1, tun_dns: "x".into(), ui_scale_percent: 200, ..Default::default() };
        s.sanitize();
        assert_eq!(s.socks_port, 10808);
        assert_eq!(s.http_port, 10809);
        assert_eq!(s.xray_log_level, "warning");
        assert_eq!(s.ping_timeout_ms, 500);
        assert_eq!(s.tun_dns, "1.1.1.1");
        assert_eq!(s.ui_scale_percent, 125);
        let mut s = Settings { sub_update_hours: 0, ui_scale_percent: 70, ..Default::default() };
        s.sanitize();
        assert_eq!(s.sub_update_hours, 1);
        assert_eq!(s.ui_scale_percent, 85);
    }

    #[test]
    fn legacy_ping_mode_migrates_but_explicit_choice_is_kept() {
        let mut legacy: Settings = serde_json::from_str(r#"{"ping_mode":"tcp"}"#).unwrap();
        legacy.sanitize();
        assert_eq!(legacy.ping_mode, PingMode::Real);

        let mut manual = Settings { ping_mode: PingMode::Tcp, ping_mode_manual: true, ..Default::default() };
        manual.sanitize();
        assert_eq!(manual.ping_mode, PingMode::Tcp);
    }

    #[test]
    fn old_settings_file_still_loads() {
        let s: Settings = serde_json::from_str(r#"{"mode":"tun"}"#).unwrap();
        assert_eq!(s.mode, VpnMode::Tun);
        assert_eq!(s.socks_port, 10808);
        // новые поля версии 0.2 получают значения по умолчанию
        assert!(s.auto_update_subs && s.auto_update_app && s.show_ip_info && s.kill_stale_xray);
        assert_eq!(s.core, CoreKind::Xray);
        assert_eq!(s.engine_profile, EngineProfile::Automatic);
        assert!(s.core_fallback);
        assert_eq!(s.sub_update_hours, 12);
        assert_eq!(s.custom_accent_color, [0x25, 0xB8, 0x94]);
        assert_eq!(s.ui_scale_percent, 100);
        assert_eq!(s.close_behavior, CloseBehavior::Exit);
    }

    #[test]
    fn engine_profiles_resolve_to_the_real_runtime() {
        assert_eq!(EngineProfile::Xray.core(), Some(CoreKind::Xray));
        assert_eq!(EngineProfile::ShadowTls.core(), Some(CoreKind::SingBox));
        assert_eq!(EngineProfile::Ssh.core(), Some(CoreKind::SingBox));
        assert_eq!(EngineProfile::Tor.core(), Some(CoreKind::SingBox));
        assert_eq!(EngineProfile::Mieru.core(), Some(CoreKind::Mihomo));
        assert_eq!(EngineProfile::AmneziaWg.core(), None);
        assert_eq!(EngineProfile::Automatic.core(), None);
    }

    #[test]
    fn close_behavior_is_persisted() {
        let settings = Settings { close_behavior: CloseBehavior::Tray, ..Default::default() };
        let json = serde_json::to_string(&settings).unwrap();
        let loaded: Settings = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.close_behavior, CloseBehavior::Tray);
    }

    #[test]
    fn bypass_domains_are_normalized_and_validated() {
        assert_eq!(
            normalize_bypass_domain(" https://*.Example.com/path "),
            Some("example.com".into())
        );
        assert_eq!(normalize_bypass_domain("192.168.1.1"), None);
        assert_eq!(normalize_bypass_domain("ftp://example.com"), None);
        assert_eq!(normalize_bypass_domain("https://user:pass@example.com"), None);
    }

    #[test]
    fn bypass_apps_accept_exe_names_and_absolute_windows_paths() {
        assert_eq!(normalize_bypass_app("chrome.exe"), Some("chrome.exe".into()));
        assert_eq!(
            normalize_bypass_app(r"C:\Program Files\Browser\browser.exe"),
            Some(r"C:\Program Files\Browser\browser.exe".into())
        );
        assert_eq!(normalize_bypass_app("../browser.exe"), None);
        assert_eq!(normalize_bypass_app("browser.exe,other.exe"), None);
    }

    #[test]
    fn settings_sanitize_bypass_lists_and_remove_duplicates() {
        let mut settings = Settings {
            bypass_domains: vec![
                "EXAMPLE.com".into(),
                "https://example.com/path".into(),
                "invalid".into(),
            ],
            bypass_apps: vec![
                "chrome.exe".into(),
                "chrome.exe".into(),
                "relative\\browser.exe".into(),
            ],
            ..Default::default()
        };
        settings.sanitize();
        assert_eq!(settings.bypass_domains, vec!["example.com"]);
        assert_eq!(settings.bypass_apps, vec!["chrome.exe"]);
    }

}
