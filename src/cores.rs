//! Ядра подключения: Xray (по умолчанию), sing-box и mihomo.
//!
//! Здесь описано, какие протоколы и транспорты умеет каждое ядро (сверено с
//! Xray 26.11.9, sing-box 1.14.6 и mihomo 1.19.34), где ядра лежат и какое
//! ядро взять для конкретного сервера.

use crate::model::{CoreKind, Protocol, Server, Settings};
use std::path::{Path, PathBuf};

/// Насколько ядро подходит для сервера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Support {
    Full,
    /// Работает, но часть параметров ссылки будет проигнорирована.
    Partial(String),
    No(String),
}

/// Решение, каким ядром подключаться.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    Use { core: CoreKind, note: Option<String> },
    /// Подходящее ядро известно, но не установлено.
    Need(CoreKind),
    Unsupported(String),
}

impl CoreKind {
    pub fn exe_name(self) -> &'static str {
        match (self, cfg!(windows)) {
            (CoreKind::Xray, true) => "xray.exe",
            (CoreKind::Xray, false) => "xray",
            (CoreKind::SingBox, true) => "sing-box.exe",
            (CoreKind::SingBox, false) => "sing-box",
            (CoreKind::Mihomo, true) => "mihomo.exe",
            (CoreKind::Mihomo, false) => "mihomo",
        }
    }

    /// Подпапка внутри папки ядра. Xray лежит в её корне (как в версии 0.1).
    pub fn subdir(self) -> Option<&'static str> {
        match self {
            CoreKind::Xray => None,
            CoreKind::SingBox => Some("sing-box"),
            CoreKind::Mihomo => Some("mihomo"),
        }
    }

    /// Расширение файла конфигурации (mihomo читает YAML; JSON — его подмножество).
    pub fn config_ext(self) -> &'static str {
        match self {
            CoreKind::Mihomo => "yaml",
            _ => "json",
        }
    }

    pub fn license(self) -> &'static str {
        match self {
            CoreKind::Xray => "MPL-2.0",
            CoreKind::SingBox => "GPL-3.0-or-later",
            CoreKind::Mihomo => "MIT",
        }
    }

    pub fn homepage(self) -> &'static str {
        match self {
            CoreKind::Xray => "https://github.com/XTLS/Xray-core",
            CoreKind::SingBox => "https://github.com/SagerNet/sing-box",
            CoreKind::Mihomo => "https://github.com/MetaCubeX/mihomo",
        }
    }
}

/// Папка установки ядра внутри папки данных.
pub fn install_dir(kind: CoreKind, core_dir: &Path) -> PathBuf {
    match kind.subdir() {
        Some(sub) => core_dir.join(sub),
        None => core_dir.to_path_buf(),
    }
}

/// Где искать ядро: папка данных, затем `core` рядом с VC.exe (поставка в архиве).
pub fn search_dirs(kind: CoreKind, core_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![install_dir(kind, core_dir)];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let bundled = dir.join("core");
        dirs.push(install_dir(kind, &bundled));
        if kind == CoreKind::Xray {
            dirs.push(dir.to_path_buf());
        }
    }
    dirs
}

/// Все папки, из которых VC запускает ядра, — для поиска «своих» зависших процессов.
pub fn all_search_dirs(core_dir: &Path) -> Vec<PathBuf> {
    CoreKind::ALL.iter().flat_map(|k| search_dirs(*k, core_dir)).collect()
}

/// Папки, ядра из которых точно запускал VC: папка данных и `core\` рядом с VC.exe
/// (без самой папки VC.exe — туда мог попасть `xray.exe` другого клиента).
/// Используется для автоматического завершения при запуске.
pub fn own_dirs(core_dir: &Path) -> Vec<PathBuf> {
    let exe_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(Path::to_path_buf));
    all_search_dirs(core_dir).into_iter().filter(|d| Some(d) != exe_dir.as_ref()).collect()
}

pub fn locate(kind: CoreKind, core_dir: &Path) -> Option<PathBuf> {
    search_dirs(kind, core_dir).into_iter().map(|d| d.join(kind.exe_name())).find(|p| p.is_file())
}

/// Шифры Shadowsocks в Xray 26.
const XRAY_SS: [&str; 8] = [
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
];
/// sing-box и mihomo дополнительно поддерживают устаревшие потоковые шифры.
const LEGACY_SS: [&str; 10] = [
    "aes-192-gcm",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
];

fn network(s: &Server) -> &str {
    if s.transport.network.is_empty() { "tcp" } else { s.transport.network.as_str() }
}

fn plugin_mode_quic(s: &Server) -> bool {
    s.opts.plugin == "v2ray-plugin" && s.opts.plugin_opts.split(';').any(|kv| kv.trim() == "mode=quic")
}

fn no(kind: CoreKind, what: impl AsRef<str>) -> Support {
    Support::No(format!("{} не поддерживает {}", kind.label(), what.as_ref()))
}

pub fn support(kind: CoreKind, s: &Server) -> Support {
    let net = network(s);
    let insecure_unpinned = s.opts.insecure && s.transport.pinned_cert_sha256.is_empty();
    match kind {
        CoreKind::Xray => match s.protocol {
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan => match net {
                "h2" | "quic" => no(kind, format!("транспорт {net} (удалён в пользу XHTTP)")),
                _ if insecure_unpinned => Support::Partial(
                    "Xray 26 не умеет отключать проверку сертификата (allowInsecure) — параметр проигнорирован.".into(),
                ),
                _ => Support::Full,
            },
            Protocol::Shadowsocks if !s.opts.plugin.is_empty() => no(kind, "плагины Shadowsocks"),
            Protocol::Shadowsocks if !XRAY_SS.contains(&s.method.as_str()) => no(kind, format!("шифр {}", s.method)),
            Protocol::Shadowsocks | Protocol::Socks | Protocol::WireGuard => Support::Full,
            Protocol::AmneziaWg => no(kind, "AmneziaWG — отдельный Windows-служебный движок"),
            Protocol::Hysteria2 if insecure_unpinned => no(kind, "Hysteria2 без проверки сертификата (insecure)"),
            // Проверено на Xray 26.11.9: «PSK must be at least 4 bytes».
            Protocol::Hysteria2 if s.opts.obfs == "salamander" && s.opts.obfs_password.len() < 4 => {
                no(kind, "пароль salamander короче 4 байт")
            }
            Protocol::Hysteria2 if !s.opts.server_ports.is_empty() => {
                Support::Partial("Перескок портов в Xray не настраивается — используется основной порт.".into())
            }
            Protocol::Hysteria2 => Support::Full,
            p => no(kind, p.label()),
        },
        CoreKind::SingBox => match s.protocol {
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan => {
                if matches!(net, "xhttp" | "kcp") {
                    no(kind, format!("транспорт {net}"))
                } else if net == "tcp" && s.transport.header_type == "http" {
                    no(kind, "HTTP-маскировку TCP")
                } else if s.protocol == Protocol::Vless && !matches!(s.method.as_str(), "" | "none") {
                    no(kind, "VLESS Encryption")
                } else if !s.flow.is_empty() && s.flow != "xtls-rprx-vision" {
                    no(kind, format!("flow {}", s.flow))
                } else if !s.transport.pinned_cert_sha256.is_empty() && !s.opts.insecure {
                    no(kind, "закрепление сертификата по SHA-256")
                } else {
                    Support::Full
                }
            }
            Protocol::Shadowsocks if !XRAY_SS.contains(&s.method.as_str()) && !LEGACY_SS.contains(&s.method.as_str()) => {
                no(kind, format!("шифр {}", s.method))
            }
            Protocol::Shadowsocks if plugin_mode_quic(s) => no(kind, "v2ray-plugin в режиме QUIC"),
            Protocol::Hysteria if !s.transport.mode.is_empty() => no(kind, format!("режим Hysteria {}", s.transport.mode)),
            Protocol::Hysteria | Protocol::Hysteria2 | Protocol::Tuic | Protocol::AnyTls | Protocol::Naive
                if !s.transport.pinned_cert_sha256.is_empty() && !s.opts.insecure =>
            {
                no(kind, "закрепление сертификата по SHA-256")
            }
            Protocol::Naive if s.opts.insecure => no(kind, "NaiveProxy без проверки сертификата (insecure)"),
            Protocol::Ssr => no(kind, "ShadowsocksR"),
            Protocol::AmneziaWg | Protocol::Mieru => no(kind, "нужен другой движок"),
            _ => Support::Full,
        },
        CoreKind::Mihomo => match s.protocol {
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan => match net {
                "quic" => no(kind, "транспорт QUIC"),
                "xhttp" if !s.transport.extra.is_empty() => {
                    Support::Partial("Дополнительные параметры XHTTP (extra) не переносятся в mihomo.".into())
                }
                _ => Support::Full,
            },
            Protocol::Shadowsocks if !XRAY_SS.contains(&s.method.as_str()) && !LEGACY_SS.contains(&s.method.as_str()) => {
                no(kind, format!("шифр {}", s.method))
            }
            Protocol::Shadowsocks if plugin_mode_quic(s) => no(kind, "v2ray-plugin в режиме QUIC"),
            Protocol::Naive | Protocol::ShadowTls | Protocol::Ssh | Protocol::Tor => no(kind, "не поддерживается Mihomo"),
            Protocol::AmneziaWg => no(kind, "AmneziaWG — отдельный Windows-служебный движок"),
            _ => Support::Full,
        },
    }
}

/// Порядок перебора: сначала выбранное ядро, затем остальные.
pub fn order(preferred: CoreKind) -> Vec<CoreKind> {
    let mut v = vec![preferred];
    v.extend(CoreKind::ALL.iter().copied().filter(|k| *k != preferred));
    v
}

/// Выбирает ядро для сервера. `installed` сообщает, установлено ли ядро.
pub fn choose(server: &Server, settings: &Settings, installed: &dyn Fn(CoreKind) -> bool) -> Choice {
    let pref = settings.engine_profile.core().unwrap_or(settings.core);
    if !settings.core_fallback {
        return match support(pref, server) {
            Support::No(reason) => Choice::Unsupported(format!(
                "{reason}. Включите в настройках «Автовыбор ядра» или выберите другое ядро."
            )),
            sup if installed(pref) => Choice::Use { core: pref, note: partial_note(sup) },
            _ => Choice::Need(pref),
        };
    }
    let cores = order(pref);
    let sup: Vec<(CoreKind, Support)> = cores.iter().map(|k| (*k, support(*k, server))).collect();
    if let Some((k, _)) = sup.iter().find(|(k, s)| *s == Support::Full && installed(*k)) {
        return Choice::Use { core: *k, note: None };
    }
    if let Some((k, s)) = sup.iter().find(|(k, s)| matches!(s, Support::Partial(_)) && installed(*k)) {
        return Choice::Use { core: *k, note: partial_note(s.clone()) };
    }
    if let Some((k, _)) = sup.iter().find(|(_, s)| *s == Support::Full) {
        return Choice::Need(*k);
    }
    if let Some((k, _)) = sup.iter().find(|(_, s)| matches!(s, Support::Partial(_))) {
        return Choice::Need(*k);
    }
    Choice::Unsupported(format!("Ни одно из ядер не поддерживает этот сервер ({})", server.protocol.label()))
}

fn partial_note(s: Support) -> Option<String> {
    match s {
        Support::Partial(n) => Some(n),
        _ => None,
    }
}

/// Выбор с проверкой наличия ядер на диске.
pub fn choose_installed(server: &Server, settings: &Settings, core_dir: &Path) -> Choice {
    choose(server, settings, &|k| locate(k, core_dir).is_some())
}

/// `Xray 26.11.9 (...)`, `sing-box version 1.14.6`, `Mihomo Meta v1.19.34 ...` → номер версии.
pub fn parse_version(kind: CoreKind, text: &str) -> Option<String> {
    let line = text.lines().find(|l| !l.trim().is_empty())?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let v = match kind {
        CoreKind::Xray => (words.first() == Some(&"Xray")).then(|| words.get(1)).flatten()?,
        CoreKind::SingBox => (words.first() == Some(&"sing-box") && words.get(1) == Some(&"version")).then(|| words.get(2)).flatten()?,
        CoreKind::Mihomo => (words.first() == Some(&"Mihomo")).then(|| words.iter().find(|w| w.starts_with('v') && w[1..].starts_with(|c: char| c.is_ascii_digit()))).flatten()?,
    };
    Some(v.trim_start_matches('v').to_string())
}

/// Конфигурация подключения для выбранного ядра (текст файла).
pub fn build_config(kind: CoreKind, server: &Server, opts: &crate::xray_config::BuildOptions) -> String {
    let v = match kind {
        CoreKind::Xray => crate::xray_config::build(server, opts),
        CoreKind::SingBox => crate::singbox_config::build(server, opts),
        CoreKind::Mihomo => crate::mihomo_config::build(server, opts),
    };
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// Конфигурация для замера реальной задержки: по SOCKS-порту на сервер.
pub fn build_probe(kind: CoreKind, items: &[(&Server, u16)]) -> String {
    let v = match kind {
        CoreKind::Xray => crate::xray_config::build_probe(items),
        CoreKind::SingBox => crate::singbox_config::build_probe(items),
        CoreKind::Mihomo => crate::mihomo_config::build_probe(items),
    };
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uri::parse_link;

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn settings(core: CoreKind, fallback: bool) -> Settings {
        Settings { core, core_fallback: fallback, ..Default::default() }
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version(CoreKind::Xray, "Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6").as_deref(), Some("26.11.9"));
        assert_eq!(parse_version(CoreKind::SingBox, "sing-box version 1.14.6\n\nEnvironment: go1.26").as_deref(), Some("1.14.6"));
        assert_eq!(parse_version(CoreKind::Mihomo, "Mihomo Meta v1.19.34 linux amd64 with go1.26.11").as_deref(), Some("1.19.34"));
        assert_eq!(parse_version(CoreKind::Mihomo, "garbage"), None);
    }

    #[test]
    fn capability_matrix() {
        let vless_ws = parse_link(&format!("vless://{UUID}@a.com:443?type=ws&security=tls#a")).unwrap();
        let vless_h2 = parse_link(&format!("vless://{UUID}@a.com:443?type=h2&security=tls#a")).unwrap();
        let vless_quic = parse_link(&format!("vless://{UUID}@a.com:443?type=quic&security=tls#a")).unwrap();
        let xhttp = parse_link(&format!("vless://{UUID}@a.com:443?type=xhttp&security=tls#a")).unwrap();
        let tuic = parse_link(&format!("tuic://{UUID}:p@a.com:443#t")).unwrap();
        let hy2 = parse_link("hy2://pw@a.com:443#h").unwrap();
        let hy2_insecure = parse_link("hy2://pw@a.com:443?insecure=1#h").unwrap();
        let ssr = parse_link(&format!("ssr://{}", base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, "a.com:1:origin:aes-256-cfb:plain:cHc/"))).unwrap();
        let naive = parse_link("naive+https://u:p@a.com:443#n").unwrap();

        use CoreKind::*;
        assert_eq!(support(Xray, &vless_ws), Support::Full);
        assert!(matches!(support(Xray, &vless_h2), Support::No(_)));
        assert_eq!(support(SingBox, &vless_h2), Support::Full);
        assert_eq!(support(Mihomo, &vless_h2), Support::Full);
        assert_eq!(support(SingBox, &vless_quic), Support::Full);
        assert!(matches!(support(Mihomo, &vless_quic), Support::No(_)));
        assert!(matches!(support(SingBox, &xhttp), Support::No(_)));
        assert_eq!(support(Mihomo, &xhttp), Support::Full);
        assert!(matches!(support(Xray, &tuic), Support::No(_)));
        assert_eq!(support(Xray, &hy2), Support::Full);
        assert!(matches!(support(Xray, &hy2_insecure), Support::No(_)));
        assert_eq!(support(SingBox, &hy2_insecure), Support::Full);
        assert!(matches!(support(SingBox, &ssr), Support::No(_)));
        assert_eq!(support(Mihomo, &ssr), Support::Full);
        assert!(matches!(support(Mihomo, &naive), Support::No(_)));
        assert_eq!(support(SingBox, &naive), Support::Full);
        let naive_insecure = parse_link("naive+https://u:p@a.com:443?insecure=1#n").unwrap();
        assert!(matches!(support(SingBox, &naive_insecure), Support::No(_)));
        let short_obfs = parse_link("hy2://pw@a.com:443?obfs=salamander&obfs-password=ob#h").unwrap();
        assert!(matches!(support(Xray, &short_obfs), Support::No(_)));
        assert_eq!(support(SingBox, &short_obfs), Support::Full);
    }

    #[test]
    fn choice_prefers_selected_then_falls_back() {
        let tuic = parse_link(&format!("tuic://{UUID}:p@a.com:443#t")).unwrap();
        let ws = parse_link(&format!("vless://{UUID}@a.com:443?type=ws&security=tls#a")).unwrap();
        let all = |_: CoreKind| true;
        let only_xray = |k: CoreKind| k == CoreKind::Xray;

        assert_eq!(choose(&ws, &settings(CoreKind::Xray, true), &all), Choice::Use { core: CoreKind::Xray, note: None });
        assert_eq!(choose(&ws, &settings(CoreKind::Mihomo, true), &all), Choice::Use { core: CoreKind::Mihomo, note: None });
        assert_eq!(choose(&tuic, &settings(CoreKind::Xray, true), &all), Choice::Use { core: CoreKind::SingBox, note: None });
        assert_eq!(choose(&tuic, &settings(CoreKind::Xray, true), &only_xray), Choice::Need(CoreKind::SingBox));
        assert!(matches!(choose(&tuic, &settings(CoreKind::Xray, false), &all), Choice::Unsupported(_)));
        assert_eq!(choose(&ws, &settings(CoreKind::SingBox, false), &only_xray), Choice::Need(CoreKind::SingBox));

        // allowInsecure: Xray проигнорирует параметр, поэтому при наличии sing-box берётся он.
        let insecure = parse_link("trojan://pw@a.com:443?allowInsecure=1#t").unwrap();
        assert_eq!(choose(&insecure, &settings(CoreKind::Xray, true), &all), Choice::Use { core: CoreKind::SingBox, note: None });
        assert!(matches!(choose(&insecure, &settings(CoreKind::Xray, true), &only_xray), Choice::Use { core: CoreKind::Xray, note: Some(_) }));
    }

    /// Все виды ссылок, которые разбирает VC.
    fn all_links() -> Vec<String> {
        let b64 = |t: &str| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, t);
        let wg = "cH8Ff5lLXhl9VtHx6SPBxPCpkoe5yBdrzGJvjwwsuEY%3D";
        let pbk = "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0";
        vec![
            format!("vless://{UUID}@example.com:443?type=tcp&security=reality&pbk={pbk}&sid=6ba85179e30d4fc2&sni=www.microsoft.com&fp=chrome&flow=xtls-rprx-vision#r"),
            format!("vless://{UUID}@example.com:443?type=ws&security=tls&host=cdn.com&path=%2Fws%3Fed%3D2048&sni=cdn.com#ws"),
            format!("vless://{UUID}@example.com:443?type=grpc&security=tls&serviceName=svc&sni=a.com#g"),
            format!("vless://{UUID}@example.com:443?type=httpupgrade&security=tls&host=a.com&path=%2Fup#hu"),
            format!("vless://{UUID}@example.com:443?type=xhttp&security=tls&path=%2Fx&mode=auto#x"),
            format!("vless://{UUID}@example.com:443?type=h2&security=tls&host=a.com&path=%2Fh2#h2"),
            format!("vless://{UUID}@example.com:443?type=quic&security=tls&sni=a.com#q"),
            format!("vmess://{}", b64(&format!(r#"{{"add":"example.com","port":"443","id":"{UUID}","net":"ws","tls":"tls","host":"a.com","path":"/v"}}"#))),
            format!("vmess://{}", b64(&format!(r#"{{"add":"example.com","port":"80","id":"{UUID}","net":"tcp","type":"http","host":"a.com","path":"/"}}"#))),
            format!("vmess://{}", b64(&format!(r#"{{"add":"example.com","port":"80","id":"{UUID}","net":"kcp","type":"wechat-video","seed":"abc"}}"#))),
            "trojan://pw@example.com:443?sni=a.com&allowInsecure=1#t".to_string(),
            "trojan://pw@example.com:443?type=grpc&serviceName=s&sni=a.com#tg".to_string(),
            format!("ss://{}@example.com:8388#ss", b64("chacha20-ietf-poly1305:pw")),
            format!("ss://{}@example.com:8388#ss2022", b64("2022-blake3-aes-128-gcm:YWFhYWFhYWFhYWFhYWFhYQ==")),
            format!("ss://{}@example.com:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#obfs", b64("aes-256-gcm:pw")),
            format!("ss://{}@example.com:443?plugin=v2ray-plugin%3Btls%3Bhost%3Da.com%3Bpath%3D%2Fws#v2p", b64("aes-128-gcm:pw")),
            format!("ss://{}@example.com:8388#cfb", b64("aes-256-cfb:pw")),
            "socks5://user:pass@example.com:1080#s".to_string(),
            "hysteria2://pw@example.com:443?sni=real.com&obfs=salamander&obfs-password=ob#h2".to_string(),
            "hy2://pw@example.com:443?insecure=1&mport=20000-30000#hop".to_string(),
            "hysteria://example.com:443?auth=a&peer=a.com&upmbps=10&downmbps=50&obfs=xplus&obfsParam=o#h1".to_string(),
            format!("tuic://{UUID}:pw@example.com:443?congestion_control=bbr&udp_relay_mode=native&sni=a.com#tu"),
            format!("wireguard://{wg}@162.159.192.1:2408?publickey={wg}&address=172.16.0.2/32,fd01::2/128&reserved=1,2,3&mtu=1280#w"),
            "anytls://pw@example.com:443?sni=a.com#a".to_string(),
            "naive+https://u:p@example.com:443#n".to_string(),
            format!("ssr://{}", base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, format!("example.com:443:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:{}/?obfsparam=", base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, "pw")))),
        ]
    }

    fn check(kind: CoreKind, bin: &Path, cfg: &str, what: &str) {
        let dir = std::env::temp_dir().join(format!("vc-cfg-{}", crate::model::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("c.{}", kind.config_ext()));
        std::fs::write(&path, cfg).unwrap();
        let core = crate::core_process::CoreBin { kind, path: bin.to_path_buf() };
        let cancel = std::sync::atomic::AtomicBool::new(false);
        if let Err(e) = core.test_config(&path, &cancel) {
            panic!("{kind:?} {what}: {e}\n{cfg}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Каждое ядро проверяет (`run -test` / `check` / `-t`) конфигурации для всех
    /// поддерживаемых им серверов в режимах прокси и TUN, а также общий конфиг пинга.
    #[test]
    fn real_cores_accept_generated_configs() {
        use crate::model::VpnMode;
        use crate::xray_config::BuildOptions;
        let servers: Vec<Server> = all_links().iter().map(|l| parse_link(l).unwrap_or_else(|e| panic!("{l}: {e}"))).collect();
        let mut checked = 0;
        for (var, kind) in [("XRAY_TEST_BIN", CoreKind::Xray), ("SINGBOX_TEST_BIN", CoreKind::SingBox), ("MIHOMO_TEST_BIN", CoreKind::Mihomo)] {
            let Ok(bin) = std::env::var(var) else { continue };
            let bin = PathBuf::from(bin);
            let supported: Vec<&Server> = servers.iter().filter(|s| !matches!(support(kind, s), Support::No(_))).collect();
            assert!(supported.len() >= 10, "{kind:?}: {}", supported.len());
            for s in &supported {
                for (mode, ip) in [(VpnMode::Proxy, None), (VpnMode::Tun, Some("93.184.216.34".parse().unwrap()))] {
                    let opts = BuildOptions {
                        mode,
                        socks_port: 10808,
                        http_port: 10809,
                        bypass_lan: true,
                        bypass_domains: Vec::new(),
                        bypass_apps: Vec::new(),
                        log_level: "warning".into(),
                        tun_dns: "1.1.1.1".into(),
                        resolved_ip: ip,
                    };
                    check(kind, &bin, &build_config(kind, s, &opts), &format!("{} {mode:?}", s.name));
                    checked += 1;
                }
            }
            let items: Vec<(&Server, u16)> = supported.iter().enumerate().map(|(i, s)| (*s, 21000 + i as u16)).collect();
            check(kind, &bin, &build_probe(kind, &items), "probe");
        }
        eprintln!("проверено конфигураций: {checked}");
    }
}
