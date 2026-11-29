//! Модель данных: серверы, подписки, настройки.
//!
//! Все структуры помечены `#[serde(default)]`, чтобы старые файлы конфигурации
//! продолжали читаться после добавления новых полей.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Протокол исходящего соединения xray.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Vless => "VLESS",
            Protocol::Vmess => "VMess",
            Protocol::Trojan => "Trojan",
            Protocol::Shadowsocks => "Shadowsocks",
        }
    }
}

/// Параметры транспорта и шифрования (streamSettings в терминах xray).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(default)]
pub struct Transport {
    /// tcp | ws | grpc | xhttp | httpupgrade | kcp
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
    /// UUID для VLESS/VMess, пароль для Trojan/Shadowsocks.
    pub secret: String,
    /// Шифр Shadowsocks, security VMess, encryption VLESS.
    pub method: String,
    pub flow: String,
    pub transport: Transport,
    /// Подписка, из которой пришёл сервер; `None` — добавлен вручную.
    pub subscription_id: Option<String>,
    /// Исходная ссылка — для копирования и повторного разбора.
    pub share_link: String,
}

impl Server {
    pub fn summary(&self) -> String {
        let mut parts = vec![self.protocol.label().to_string()];
        if !self.transport.network.is_empty() && self.transport.network != "tcp" {
            parts.push(self.transport.network.clone());
        }
        if !self.transport.security.is_empty() && self.transport.security != "none" {
            parts.push(self.transport.security.clone());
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

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Settings {
    pub mode: VpnMode,
    pub socks_port: u16,
    pub http_port: u16,
    pub set_system_proxy: bool,
    pub bypass_lan: bool,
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
    /// Определять IP и местоположение для сетевой карты.
    pub show_ip_info: bool,
    /// Завершать оставшийся без VC процесс xray при запуске.
    pub kill_stale_xray: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: VpnMode::Proxy,
            socks_port: 10808,
            http_port: 10809,
            set_system_proxy: true,
            bypass_lan: true,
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
        }
    }
}

pub const SUB_UPDATE_MAX_HOURS: u32 = 168;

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
        if self.tun_dns.trim().parse::<std::net::IpAddr>().is_err() {
            self.tun_dns = "1.1.1.1".into();
        }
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
        let mut s = Settings { socks_port: 0, http_port: 10808, xray_log_level: "bogus".into(), ping_timeout_ms: 1, tun_dns: "x".into(), ..Default::default() };
        s.sanitize();
        assert_eq!(s.socks_port, 10808);
        assert_eq!(s.http_port, 10809);
        assert_eq!(s.xray_log_level, "warning");
        assert_eq!(s.ping_timeout_ms, 500);
        assert_eq!(s.tun_dns, "1.1.1.1");
        let mut s = Settings { sub_update_hours: 0, ..Default::default() };
        s.sanitize();
        assert_eq!(s.sub_update_hours, 1);
    }

    #[test]
    fn old_settings_file_still_loads() {
        let s: Settings = serde_json::from_str(r#"{"mode":"tun"}"#).unwrap();
        assert_eq!(s.mode, VpnMode::Tun);
        assert_eq!(s.socks_port, 10808);
        // новые поля версии 0.2 получают значения по умолчанию
        assert!(s.auto_update_subs && s.auto_update_app && s.show_ip_info && s.kill_stale_xray);
        assert_eq!(s.sub_update_hours, 12);
    }
}
