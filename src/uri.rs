//! Разбор ссылок-приглашений: vless://, vmess://, trojan://, ss:// (с плагинами
//! SIP003), hysteria2:// (hy2://), hysteria://, tuic://, wireguard:// (wg://),
//! anytls://, naive+https:// (naive+quic://), socks:// (socks5://), ssr://,
//! shadowtls://, mieru://, ssh:// и tor://.
//!
//! Ввод недоверенный (буфер обмена, подписки), поэтому длина ограничена,
//! а все ошибки возвращаются понятным текстом, а не паникой.

use crate::model::{ProtoOpts, Protocol, Server, Transport, new_id};
use std::collections::HashMap;
use base64::Engine;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use percent_encoding::percent_decode_str;
use serde_json::Value;

/// Ссылки длиннее этого предела отбрасываются: реальные укладываются в 2–3 КБ.
pub const MAX_LINK_LEN: usize = 16 * 1024;

const B64_CFG: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const B64_STD: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, B64_CFG);
const B64_URL: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, B64_CFG);

/// Декодирует base64 в обоих алфавитах, с паддингом и без, игнорируя пробелы и переводы строк.
pub fn decode_base64_lenient(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    B64_STD.decode(&cleaned).or_else(|_| B64_URL.decode(&cleaned)).ok()
}

fn decode_base64_text(input: &str) -> Option<String> {
    decode_base64_lenient(input).and_then(|b| String::from_utf8(b).ok())
}

fn pct(s: &str) -> String {
    percent_decode_str(s).decode_utf8_lossy().into_owned()
}

/// Результат импорта произвольного текста.
#[derive(Debug, Default)]
pub struct ImportBatch {
    pub servers: Vec<Server>,
    pub subscription_urls: Vec<String>,
    /// Первые `MAX_ERRORS` сообщений об ошибках (без секретов из ссылок).
    pub errors: Vec<String>,
    /// Сколько всего строк не удалось разобрать или пришлось отбросить.
    pub failed: usize,
}

/// Больше серверов из одного текста не принимаем — защита памяти от огромных подписок.
pub const MAX_IMPORT_SERVERS: usize = 2000;
const MAX_ERRORS: usize = 20;
const MAX_SUBSCRIPTION_URLS: usize = 20;

impl ImportBatch {
    fn fail(&mut self, msg: impl FnOnce() -> String) {
        self.failed += 1;
        if self.errors.len() < MAX_ERRORS {
            self.errors.push(msg());
        }
    }
}

/// Разбирает текст из буфера обмена / поля ввода / тела подписки.
/// Поддерживает список ссылок построчно и целиком закодированный base64-блок.
pub fn import_text(text: &str) -> ImportBatch {
    let mut batch = ImportBatch::default();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return batch;
    }
    let first_content_line = trimmed.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'));
    if first_content_line.is_some_and(|line| line.eq_ignore_ascii_case("[Interface]")) {
        match parse_wireguard_config(text) {
            Ok(servers) => batch.servers = servers,
            Err(error) => batch.fail(|| error),
        }
        return batch;
    }

    let decoded;
    let body = if trimmed.contains("://") {
        trimmed
    } else if let Some(d) = decode_base64_text(trimmed) {
        decoded = d;
        decoded.as_str()
    } else {
        batch.fail(|| "Текст не похож на ссылку или подписку".into());
        return batch;
    };

    for (n, line) in body.lines().map(str::trim).enumerate().filter(|(_, l)| !l.is_empty()) {
        let line_no = n + 1;
        // Провайдеры нередко отдают несколько ссылок в одной строке, а
        // некоторые форматы оборачивают URI в кавычки или YAML-список.
        let mut found_link = false;
        for raw in line.split_whitespace() {
            let token = raw
                .trim_start_matches(['"', '\'', '[', '{', '(', '-', '*'])
                .trim_end_matches(['"', '\'', ',', ';', ']', '}', ')']);
            if token.is_empty() || !token.contains("://") {
                continue;
            }

            found_link = true;
            let lower = token.to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("https://") {
                if url::Url::parse(token).is_ok() && token.len() <= 4096 && batch.subscription_urls.len() < MAX_SUBSCRIPTION_URLS {
                    batch.subscription_urls.push(token.to_string());
                } else {
                    batch.fail(|| format!("Строка {line_no}: некорректный адрес подписки"));
                }
                continue;
            }
            if batch.servers.len() >= MAX_IMPORT_SERVERS {
                batch.failed += 1;
                continue;
            }
            match parse_link(token) {
                Ok(s) => batch.servers.push(s),
                // В сообщение не попадает сама ссылка: в ней UUID/пароль.
                Err(e) => batch.fail(|| format!("Строка {line_no} ({}): {e}", scheme_of(token))),
            }
        }
        if !found_link {
            batch.fail(|| format!("Строка {line_no}: не найдены ссылки"));
        }
    }
    batch
}

/// Разбирает стандартный WireGuard INI-файл и создаёт сервер для каждого peer.
pub fn parse_wireguard_config(text: &str) -> Result<Vec<Server>, String> {
    const MAX_CONFIG_BYTES: usize = 256 * 1024;
    if text.len() > MAX_CONFIG_BYTES {
        return Err("Файл WireGuard слишком большой".into());
    }

    let mut interface = HashMap::<String, String>::new();
    let mut peers = Vec::<HashMap<String, String>>::new();
    let mut section = 0_u8;

    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            match line[1..line.len() - 1].trim().to_ascii_lowercase().as_str() {
                "interface" => section = 1,
                "peer" => {
                    peers.push(HashMap::new());
                    section = 2;
                }
                _ => return Err(format!("Строка {}: неизвестная секция WireGuard", index + 1)),
            }
            continue;
        }

        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("Строка {}: ожидался параметр key = value", index + 1));
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if key.is_empty() || value.is_empty() {
            continue;
        }
        match section {
            1 => { interface.insert(key, value); }
            2 => {
                if let Some(peer) = peers.last_mut() {
                    peer.insert(key, value);
                }
            }
            _ => return Err(format!("Строка {}: параметр находится вне секции", index + 1)),
        }
    }

    let private_key = interface.get("privatekey")
        .filter(|value| !value.trim().is_empty())
        .ok_or("В [Interface] не указан PrivateKey")?;
    let is_amnezia = [
        "jc", "jmin", "jmax", "s1", "s2", "s3", "s4",
        "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5",
        "j1", "j2", "j3", "itime", "headerprotectionkey",
        "contentpaddingaddition", "rekeyaftertime", "rekeytimeout",
        "rejectaftertime", "keepalivetimeout", "maxhandshakeattempts",
        "randomtrailers", "disablecookies",
    ].iter().any(|key| interface.contains_key(*key));

    let addresses: Vec<String> = interface.get("address").map(String::as_str).unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(normalize_cidr)
        .collect::<Result<_, _>>()?;
    if addresses.is_empty() {
        return Err("В [Interface] не указан Address".into());
    }

    let mtu = interface.get("mtu").map(String::as_str).unwrap_or("").trim();
    let mtu: u16 = if mtu.is_empty() { 0 } else {
        mtu.parse().map_err(|_| "Некорректный MTU WireGuard".to_string())?
    };
    if mtu != 0 && !(576..=9000).contains(&mtu) {
        return Err("MTU WireGuard должен быть от 576 до 9000".into());
    }

    let mut servers = Vec::new();
    if is_amnezia && peers.len() != 1 {
        return Err("В текущей версии AmneziaWG один .conf должен содержать одну секцию [Peer]. Разделите конфигурации по файлам.".into());
    }
    for (index, peer) in peers.iter().enumerate() {
        let public_key = peer.get("publickey")
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| format!("В [Peer] №{} не указан PublicKey", index + 1))?;
        let endpoint = peer.get("endpoint")
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| format!("В [Peer] №{} не указан Endpoint", index + 1))?;
        let (host, port) = parse_wireguard_endpoint(endpoint)?;
        let endpoint = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        let name = peer.get("name")
            .filter(|value| !value.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| endpoint.clone());

        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair("publickey", public_key);
        query.append_pair("address", &addresses.join(","));
        if let Some(psk) = peer.get("presharedkey").filter(|value| !value.trim().is_empty()) {
            query.append_pair("presharedkey", psk);
        }
        if mtu > 0 {
            query.append_pair("mtu", &mtu.to_string());
        }
        if let Some(reserved) = peer.get("reserved").filter(|value| !value.trim().is_empty()) {
            query.append_pair("reserved", reserved);
        }

        let private_key: String = url::form_urlencoded::byte_serialize(private_key.as_bytes()).collect();
        let name: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
        let link = format!("wireguard://{private_key}@{endpoint}?{}#{name}", query.finish());
        let mut server = parse_link(&link)?;
        if is_amnezia {
            server.protocol = Protocol::AmneziaWg;
            server.opts.awg_config = text.to_string();
            server.share_link = text.to_string();
        }
        servers.push(server);
    }

    if servers.is_empty() {
        return Err("В файле нет ни одной секции [Peer]".into());
    }
    Ok(servers)
}

fn parse_wireguard_endpoint(endpoint: &str) -> Result<(String, u16), String> {
    let endpoint = endpoint.trim();
    let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or("Некорректный IPv6 Endpoint WireGuard")?;
        let port = suffix.strip_prefix(':').ok_or("В Endpoint WireGuard не указан порт")?;
        (host, port)
    } else {
        let (host, port) = endpoint.rsplit_once(':').ok_or("В Endpoint WireGuard не указан порт")?;
        if host.contains(':') {
            return Err("IPv6 Endpoint WireGuard должен быть заключён в квадратные скобки".into());
        }
        (host, port)
    };
    let host = host.trim();
    if host.is_empty() || host.chars().any(|character| character.is_whitespace() || character == '@' || character == '/') {
        return Err("Некорректный адрес Endpoint WireGuard".into());
    }
    let port: u16 = port.trim().parse().map_err(|_| "Некорректный порт Endpoint WireGuard".to_string())?;
    if port == 0 {
        return Err("Порт Endpoint WireGuard не может быть нулевым".into());
    }
    Ok((host.to_string(), port))
}

fn scheme_of(line: &str) -> String {
    match line.split_once("://") {
        Some((scheme, _)) if !scheme.is_empty() && scheme.len() <= 16 && scheme.chars().all(|c| c.is_ascii_alphanumeric()) => scheme.to_ascii_lowercase(),
        _ => "не ссылка".into(),
    }
}

/// Разбирает одну ссылку сервера.
pub fn parse_link(link: &str) -> Result<Server, String> {
    let link = link.trim();
    if link.len() > MAX_LINK_LEN {
        return Err("Ссылка слишком длинная".into());
    }
    let (scheme, _) = link.split_once("://").ok_or("Нет схемы ссылки")?;
    let mut server = match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_url_style(link, Protocol::Vless)?,
        "trojan" => parse_url_style(link, Protocol::Trojan)?,
        "vmess" => parse_vmess(link)?,
        "ss" => parse_ss(link)?,
        "hysteria2" | "hy2" => parse_hysteria2(link)?,
        "hysteria" => parse_hysteria(link)?,
        "tuic" => parse_tuic(link)?,
        "wireguard" | "wg" => parse_wireguard(link)?,
        "anytls" => parse_anytls(link)?,
        "naive+https" | "naive+quic" => parse_naive(link)?,
        "socks" | "socks5" => parse_socks(link)?,
        "ssr" => parse_ssr(link)?,
        "shadowtls" => parse_shadowtls(link)?,
        "mieru" => parse_mieru(link)?,
        "ssh" => parse_ssh(link)?,
        "tor" => parse_tor(link)?,
        _ => return Err(format!("Неизвестная схема {scheme}")),
    };
    validate(&mut server)?;
    server.id = new_id();
    server.share_link = link.to_string();
    if server.name.trim().is_empty() {
        server.name = server.endpoint();
    }
    Ok(server)
}

fn validate(s: &mut Server) -> Result<(), String> {
    if s.address.is_empty() {
        return Err("Не указан адрес сервера".into());
    }
    if s.address.chars().any(|c| c.is_whitespace() || c == '/' || c == '@') {
        return Err("Некорректный адрес сервера".into());
    }
    if s.port == 0 {
        return Err("Не указан порт".into());
    }
    let secret_optional = matches!(s.protocol, Protocol::Socks | Protocol::Hysteria | Protocol::Tor | Protocol::Ssh);
    if s.secret.is_empty() && !secret_optional {
        return Err("Нет ключа/пароля пользователя".into());
    }
    if matches!(s.protocol, Protocol::WireGuard | Protocol::AmneziaWg) {
        if s.protocol == Protocol::AmneziaWg && s.opts.awg_config.trim().is_empty() {
            return Err("Для AmneziaWG нужен полный конфигурационный файл .conf".into());
        }
        if s.opts.peer_public_key.is_empty() && s.protocol == Protocol::WireGuard {
            return Err("Для WireGuard нужен публичный ключ сервера (publickey)".into());
        }
        if s.opts.local_address.is_empty() && s.protocol == Protocol::WireGuard {
            return Err("Для WireGuard нужен адрес интерфейса (address)".into());
        }
        if s.protocol == Protocol::WireGuard {
            for key in [&s.secret, &s.opts.peer_public_key] {
                if decode_base64_lenient(key).map(|k| k.len()) != Some(32) {
                    return Err("Некорректный ключ WireGuard".into());
                }
            }
        }
    }
    if s.protocol == Protocol::Mieru {
        if s.opts.username.trim().is_empty() || s.secret.is_empty() {
            return Err("Для Mieru нужны имя пользователя и пароль".into());
        }
        if !matches!(s.opts.mieru_transport.to_ascii_uppercase().as_str(), "TCP" | "UDP") {
            return Err("Mieru поддерживает транспорт TCP или UDP".into());
        }
        if !s.opts.mieru_port_range.is_empty() {
            validate_port_spec(&s.opts.mieru_port_range)?;
            if s.opts.mieru_port_range.contains(',') {
                return Err("Mieru поддерживает один диапазон портов, например 3000-3010".into());
            }
        }
    }
    if s.protocol == Protocol::Ssh {
        if s.opts.username.trim().is_empty() {
            return Err("Для SSH-туннеля нужно имя пользователя".into());
        }
        if s.secret.is_empty() && s.opts.ssh_private_key.is_empty() && s.opts.ssh_private_key_path.is_empty() {
            return Err("Для SSH укажите пароль или приватный ключ".into());
        }
    }
    if s.protocol == Protocol::AmneziaWg && s.opts.awg_config.len() > 256 * 1024 {
        return Err("Файл AmneziaWG слишком большой".into());
    }
    let t = &mut s.transport;
    if !matches!(s.protocol, Protocol::Vless | Protocol::Vmess | Protocol::Trojan) {
        // У остальных протоколов свой транспорт; поле нужно только для отображения.
        if t.security.is_empty() {
            t.security = "none".into();
        }
        return Ok(());
    }
    t.network = normalize_network(&t.network)?;
    t.security = match t.security.to_ascii_lowercase().as_str() {
        "" | "none" => "none".into(),
        "tls" | "xtls" => "tls".into(),
        "reality" => "reality".into(),
        other => return Err(format!("Неизвестный тип защиты {other}")),
    };
    if t.security == "reality" && t.public_key.is_empty() {
        return Err("Для REALITY нужен публичный ключ (pbk)".into());
    }
    if !t.extra.is_empty() && serde_json::from_str::<Value>(&t.extra).map(|v| !v.is_object()).unwrap_or(true) {
        // Некорректный extra не должен ломать запуск ядра — отбрасываем.
        t.extra.clear();
    }
    Ok(())
}

fn normalize_network(n: &str) -> Result<String, String> {
    Ok(match n.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "ws",
        "grpc" | "gun" => "grpc",
        "xhttp" | "splithttp" => "xhttp",
        "httpupgrade" => "httpupgrade",
        "kcp" | "mkcp" => "kcp",
        // В Xray эти транспорты удалены; их обслуживают sing-box и mihomo.
        "h2" | "http" => "h2",
        "quic" => "quic",
        other => return Err(format!("Неизвестный транспорт {other}")),
    }
    .to_string())
}

fn split_host_port(hostport: &str) -> Result<(String, u16), String> {
    let hostport = hostport.trim().trim_end_matches('/');
    let (host, port) = if let Some(rest) = hostport.strip_prefix('[') {
        let (h, p) = rest.split_once(']').ok_or("Некорректный IPv6-адрес")?;
        (h.to_string(), p.strip_prefix(':').ok_or("Не указан порт")?)
    } else {
        let (h, p) = hostport.rsplit_once(':').ok_or("Не указан порт")?;
        (h.to_string(), p)
    };
    let port: u16 = port.trim().parse().map_err(|_| "Некорректный порт".to_string())?;
    Ok((host, port))
}

/// vless:// и trojan:// — стандартная форма `scheme://secret@host:port?params#name`.
fn parse_url_style(link: &str, protocol: Protocol) -> Result<Server, String> {
    let url = url::Url::parse(link).map_err(|_| "Некорректная ссылка".to_string())?;
    let host = url.host_str().ok_or("Не указан адрес сервера")?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = url.port().ok_or("Не указан порт")?;
    let secret = pct(url.username());
    let name = url.fragment().map(pct).unwrap_or_default();
    let q: Vec<(String, String)> = url.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let get = |key: &str| q.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()).unwrap_or_default();

    let default_security = if protocol == Protocol::Trojan { "tls" } else { "none" };
    let mut security = get("security");
    if security.is_empty() {
        security = default_security.into();
    }
    let network = get("type");
    let mut transport = transport_from(&get, &network, &security);
    if transport.network.is_empty() {
        transport.network = "tcp".into();
    }
    let method = match protocol {
        Protocol::Vless => {
            let e = get("encryption");
            if e.is_empty() { "none".into() } else { e }
        }
        _ => String::new(),
    };
    let insecure = is_true(&get("allowInsecure")) || is_true(&get("insecure"));
    Ok(Server {
        name,
        protocol,
        address: host,
        port,
        secret,
        method,
        flow: get("flow"),
        transport,
        opts: ProtoOpts { insecure, ..Default::default() },
        ..Default::default()
    })
}

fn is_true(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn transport_from(get: &dyn Fn(&str) -> String, network: &str, security: &str) -> Transport {
    let mut sni = get("sni");
    if sni.is_empty() {
        sni = get("peer");
    }
    let mut service_name = get("serviceName");
    let mut path = get("path");
    if network.eq_ignore_ascii_case("grpc") && service_name.is_empty() {
        service_name = std::mem::take(&mut path);
    }
    Transport {
        network: network.to_string(),
        security: security.to_string(),
        sni,
        fingerprint: get("fp"),
        alpn: split_list(&get("alpn")),
        public_key: get("pbk"),
        short_id: get("sid"),
        spider_x: get("spx"),
        pinned_cert_sha256: get("pcs"),
        verify_cert_by_name: get("vcn"),
        host: get("host"),
        path,
        service_name,
        header_type: get("headerType"),
        mode: get("mode"),
        seed: get("seed"),
        extra: get("extra"),
    }
}

fn split_list(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|x| !x.is_empty()).map(String::from).collect()
}

fn json_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// vmess:// — base64(JSON) в формате v2rayN; запасной вариант — URL-форма.
fn parse_vmess(link: &str) -> Result<Server, String> {
    let body = &link["vmess://".len()..];
    let body_no_frag = body.split('#').next().unwrap_or(body);
    let Some(text) = decode_base64_text(body_no_frag) else {
        return parse_url_style(link, Protocol::Vmess).map(|mut s| {
            if s.method.is_empty() {
                s.method = "auto".into();
            }
            s
        });
    };
    let v: Value = serde_json::from_str(&text).map_err(|_| "Некорректный JSON в vmess-ссылке".to_string())?;
    let port: u16 = json_str(&v, "port").parse().map_err(|_| "Некорректный порт".to_string())?;
    let mut security = json_str(&v, "tls");
    if security.is_empty() {
        security = "none".into();
    }
    let network = json_str(&v, "net");
    let get = |key: &str| -> String {
        let mapped = match key {
            "sni" => "sni",
            "fp" => "fp",
            "alpn" => "alpn",
            "pbk" => "pbk",
            "sid" => "sid",
            "spx" => "spx",
            "host" => "host",
            "path" => "path",
            "headerType" => "type",
            "mode" => "mode",
            "serviceName" => "serviceName",
            "seed" => "seed",
            "pcs" => "pcs",
            "vcn" => "vcn",
            _ => return String::new(),
        };
        json_str(&v, mapped)
    };
    let mut transport = transport_from(&get, &network, &security);
    if transport.network.is_empty() {
        transport.network = "tcp".into();
    }
    // В v2rayN поле "type" значит headerType; для grpc там бывает "gun"/"multi".
    if transport.network.eq_ignore_ascii_case("grpc") {
        if transport.header_type == "multi" {
            transport.mode = "multi".into();
        }
        transport.header_type.clear();
    }
    if transport.header_type == "none" {
        transport.header_type.clear();
    }
    let mut method = json_str(&v, "scy");
    if method.is_empty() {
        method = "auto".into();
    }
    Ok(Server {
        name: json_str(&v, "ps"),
        protocol: Protocol::Vmess,
        address: json_str(&v, "add"),
        port,
        secret: json_str(&v, "id"),
        method,
        transport,
        ..Default::default()
    })
}

/// Шифры, которые понимает хотя бы одно из ядер. Какие из них поддерживает
/// конкретное ядро, решает `cores::support`.
pub const SS_METHODS: [&str; 18] = [
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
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

/// Плагины SIP003, встроенные в sing-box и mihomo.
pub const SS_PLUGINS: [&str; 2] = ["obfs-local", "v2ray-plugin"];

fn normalize_ss_method(m: &str) -> String {
    match m.trim().to_ascii_lowercase().as_str() {
        "chacha20-poly1305" => "chacha20-ietf-poly1305".into(),
        "xchacha20-poly1305" => "xchacha20-ietf-poly1305".into(),
        "plain" => "none".into(),
        other => other.into(),
    }
}

/// `plugin=obfs-local;obfs=http;obfs-host=a.com` → (`obfs-local`, `obfs=http;obfs-host=a.com`).
fn parse_ss_plugin(raw: &str) -> Result<(String, String), String> {
    let raw = pct(raw);
    let (name, opts) = raw.split_once(';').unwrap_or((raw.as_str(), ""));
    let name = match name.trim() {
        "simple-obfs" | "obfs-local" | "obfs" => "obfs-local",
        "v2ray-plugin" | "v2ray" => "v2ray-plugin",
        "" => return Ok((String::new(), String::new())),
        other => return Err(format!("Плагин Shadowsocks {other} не поддерживается (доступны obfs-local и v2ray-plugin)")),
    };
    Ok((name.to_string(), opts.trim().to_string()))
}

/// ss:// — SIP002 (`ss://base64(method:pass)@host:port/?plugin=...#name`, в т.ч. с
/// percent-encoded userinfo для 2022-шифров) и старый формат `ss://base64(method:pass@host:port)`.
fn parse_ss(link: &str) -> Result<Server, String> {
    let body = &link["ss://".len()..];
    let (body, name) = match body.split_once('#') {
        Some((b, n)) => (b, pct(n)),
        None => (body, String::new()),
    };
    let (body, query) = match body.split_once('?') {
        Some((b, q)) => (b.trim_end_matches('/'), q),
        None => (body.trim_end_matches('/'), ""),
    };
    let mut opts = ProtoOpts::default();
    if let Some(raw) = query.split('&').find_map(|kv| kv.strip_prefix("plugin=")) {
        let (plugin, plugin_opts) = parse_ss_plugin(raw)?;
        opts.plugin = plugin;
        opts.plugin_opts = plugin_opts;
    }
    let (userinfo, hostport) = match body.rsplit_once('@') {
        Some((u, h)) => {
            let u = pct(u);
            let creds = if u.contains(':') { u } else { decode_base64_text(&u).ok_or("Некорректные данные пользователя")? };
            (creds, h.to_string())
        }
        None => {
            let decoded = decode_base64_text(body).ok_or("Некорректная ss-ссылка")?;
            let (u, h) = decoded.rsplit_once('@').ok_or("Некорректная ss-ссылка")?;
            (u.to_string(), h.to_string())
        }
    };
    let (method, password) = userinfo.split_once(':').ok_or("Нет метода шифрования")?;
    let method = normalize_ss_method(method);
    if !SS_METHODS.contains(&method.as_str()) {
        return Err(format!("Шифр {method} не поддерживается"));
    }
    let (address, port) = split_host_port(&hostport)?;
    Ok(Server {
        name,
        protocol: Protocol::Shadowsocks,
        address,
        port,
        secret: password.to_string(),
        method,
        transport: Transport { network: "tcp".into(), security: "none".into(), ..Default::default() },
        opts,
        ..Default::default()
    })
}

/// Части ссылки вида `scheme://[userinfo@]host:port[/][?query][#name]`, разобранные
/// вручную: у hysteria2 в порте бывает список (`443,20000-30000`), который не
/// принимает URL-парсер.
struct RawLink {
    userinfo: Option<String>,
    host: String,
    /// Порт как есть (может быть списком для перескока портов).
    port_spec: String,
    query: Vec<(String, String)>,
    name: String,
}

impl RawLink {
    fn parse(link: &str) -> Result<RawLink, String> {
        let (_, rest) = link.split_once("://").ok_or("Нет схемы ссылки")?;
        let (rest, name) = match rest.split_once('#') {
            Some((r, n)) => (r, pct(n)),
            None => (rest, String::new()),
        };
        let (rest, query) = match rest.split_once('?') {
            Some((r, q)) => (r, q),
            None => (rest, ""),
        };
        let rest = rest.trim_end_matches('/');
        let (userinfo, hostport) = match rest.rsplit_once('@') {
            Some((u, h)) => (Some(u.to_string()), h),
            None => (None, rest),
        };
        let (host, port_spec) = if let Some(r) = hostport.strip_prefix('[') {
            let (h, p) = r.split_once(']').ok_or("Некорректный IPv6-адрес")?;
            (h.to_string(), p.strip_prefix(':').unwrap_or("").to_string())
        } else {
            match hostport.split_once(':') {
                Some((h, p)) => (h.to_string(), p.to_string()),
                None => (hostport.to_string(), String::new()),
            }
        };
        let query = url::form_urlencoded::parse(query.as_bytes()).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
        Ok(RawLink { userinfo, host: pct(&host), port_spec, query, name })
    }

    fn get(&self, key: &str) -> String {
        self.query.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.trim().to_string()).unwrap_or_default()
    }

    fn get_any(&self, keys: &[&str]) -> String {
        keys.iter().map(|k| self.get(k)).find(|v| !v.is_empty()).unwrap_or_default()
    }

    fn flag(&self, keys: &[&str]) -> bool {
        keys.iter().any(|k| is_true(&self.get(k)))
    }

    /// Первый порт из спецификации; полная спецификация — если это список/диапазон.
    fn ports(&self, default: Option<u16>) -> Result<(u16, String), String> {
        let spec = self.port_spec.trim();
        if spec.is_empty() {
            return default.map(|p| (p, String::new())).ok_or_else(|| "Не указан порт".to_string());
        }
        let first = spec.split([',', '-']).next().unwrap_or("");
        let port: u16 = first.trim().parse().map_err(|_| "Некорректный порт".to_string())?;
        if spec.contains([',', '-']) {
            validate_port_spec(spec)?;
            Ok((port, spec.to_string()))
        } else {
            Ok((port, String::new()))
        }
    }

    fn user(&self) -> String {
        self.userinfo.as_deref().map(pct).unwrap_or_default()
    }

    /// `user:pass` → (user, pass) с percent-декодированием каждой части.
    fn user_pass(&self) -> (String, String) {
        let raw = self.userinfo.clone().unwrap_or_default();
        match raw.split_once(':') {
            Some((u, p)) => (pct(u), pct(p)),
            None => (pct(&raw), String::new()),
        }
    }
}

/// `443,20000-30000` — список портов и диапазонов.
fn validate_port_spec(spec: &str) -> Result<(), String> {
    for part in spec.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let a: u16 = a.trim().parse().map_err(|_| "Некорректный список портов".to_string())?;
        let b: u16 = b.trim().parse().map_err(|_| "Некорректный список портов".to_string())?;
        if a == 0 || b < a {
            return Err("Некорректный диапазон портов".into());
        }
    }
    Ok(())
}

fn tls_transport(l: &RawLink, sni_keys: &[&str]) -> Transport {
    Transport {
        network: String::new(),
        security: "tls".into(),
        sni: l.get_any(sni_keys),
        alpn: split_list(&l.get("alpn")),
        fingerprint: l.get("fp"),
        ..Default::default()
    }
}

/// SHA-256 сертификата в hex: допускаем двоеточия и любой регистр.
fn normalize_pin(pin: &str) -> String {
    let hex: String = pin.chars().filter(|c| *c != ':').collect::<String>().to_ascii_lowercase();
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) { hex } else { String::new() }
}

fn mbps(v: &str) -> u32 {
    v.trim().trim_end_matches(|c: char| !c.is_ascii_digit()).parse().unwrap_or(0)
}

/// hysteria2://auth@host:port/?sni=&insecure=1&obfs=salamander&obfs-password=&pinSHA256=&mport=#name
fn parse_hysteria2(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, mut ports) = l.ports(Some(443))?;
    let mport = l.get("mport");
    if ports.is_empty() && !mport.is_empty() {
        validate_port_spec(&mport)?;
        ports = mport;
    }
    let mut transport = tls_transport(&l, &["sni", "peer"]);
    transport.pinned_cert_sha256 = normalize_pin(&l.get("pinSHA256"));
    let obfs = l.get("obfs").to_ascii_lowercase();
    if !obfs.is_empty() && obfs != "none" && obfs != "salamander" {
        return Err(format!("Обфускация {obfs} для Hysteria2 не поддерживается"));
    }
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::Hysteria2,
        address: l.host.clone(),
        port,
        // Официальный клиент склеивает user:pass в одну строку авторизации.
        secret: l.user(),
        transport,
        opts: ProtoOpts {
            insecure: l.flag(&["insecure", "allowInsecure"]),
            obfs: if obfs == "salamander" { obfs } else { String::new() },
            obfs_password: l.get_any(&["obfs-password", "obfs_password"]),
            server_ports: ports,
            up_mbps: mbps(&l.get_any(&["upmbps", "up"])),
            down_mbps: mbps(&l.get_any(&["downmbps", "down"])),
            ..Default::default()
        },
        ..Default::default()
    })
}

/// hysteria://host:port?protocol=udp&auth=&peer=&insecure=1&upmbps=&downmbps=&alpn=&obfs=xplus&obfsParam=#name
fn parse_hysteria(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, mut ports) = l.ports(None)?;
    let mport = l.get("mport");
    if ports.is_empty() && !mport.is_empty() {
        validate_port_spec(&mport)?;
        ports = mport;
    }
    let mut transport = tls_transport(&l, &["peer", "sni"]);
    if transport.alpn.is_empty() {
        transport.alpn = vec!["hysteria".into()];
    }
    let protocol = l.get("protocol").to_ascii_lowercase();
    transport.mode = match protocol.as_str() {
        "" | "udp" => String::new(),
        "wechat-video" | "faketcp" => protocol,
        other => return Err(format!("Режим Hysteria {other} не поддерживается")),
    };
    let up = mbps(&l.get_any(&["upmbps", "up"]));
    let down = mbps(&l.get_any(&["downmbps", "down"]));
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::Hysteria,
        address: l.host.clone(),
        port,
        secret: l.get_any(&["auth", "auth_str"]),
        transport,
        opts: ProtoOpts {
            insecure: l.flag(&["insecure", "allowInsecure"]),
            // obfs=xplus — тип, а пароль в obfsParam; встречается и форма obfs=<пароль>.
            obfs_password: {
                let p = l.get_any(&["obfsParam", "obfs-password"]);
                let o = l.get("obfs");
                if p.is_empty() && !o.eq_ignore_ascii_case("xplus") { o } else { p }
            },
            server_ports: ports,
            // Hysteria v1 требует указать полосу; без неё берём умеренные значения.
            up_mbps: if up == 0 { 50 } else { up },
            down_mbps: if down == 0 { 100 } else { down },
            ..Default::default()
        },
        ..Default::default()
    })
}

/// tuic://uuid:password@host:port?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=&allow_insecure=1#name
fn parse_tuic(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, _) = l.ports(None)?;
    let (uuid, password) = l.user_pass();
    let uuid = if uuid.is_empty() { l.get("uuid") } else { uuid };
    let password = if password.is_empty() { l.get("password") } else { password };
    let mut transport = tls_transport(&l, &["sni", "peer"]);
    if transport.alpn.is_empty() {
        transport.alpn = vec!["h3".into()];
    }
    let cc = l.get_any(&["congestion_control", "congestion-controller", "congestion"]).to_ascii_lowercase();
    let cc = match cc.as_str() {
        "" => String::new(),
        "cubic" | "new_reno" | "bbr" => cc,
        "newreno" | "new-reno" => "new_reno".into(),
        other => return Err(format!("Алгоритм перегрузки {other} для TUIC не поддерживается")),
    };
    let relay = l.get_any(&["udp_relay_mode", "udp-relay-mode"]).to_ascii_lowercase();
    let relay = match relay.as_str() {
        "" | "native" | "quic" => relay,
        other => return Err(format!("Режим UDP {other} для TUIC не поддерживается")),
    };
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::Tuic,
        address: l.host.clone(),
        port,
        secret: uuid,
        transport,
        opts: ProtoOpts {
            password,
            insecure: l.flag(&["allow_insecure", "insecure", "allowInsecure", "skip-cert-verify"]),
            congestion: cc,
            udp_relay_mode: relay,
            ..Default::default()
        },
        ..Default::default()
    })
}

/// `1,2,3` или base64 (`U4An`) → 3 байта.
fn parse_reserved(v: &str) -> Result<Vec<u8>, String> {
    let v = v.trim();
    if v.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = if v.contains(',') || v.chars().all(|c| c.is_ascii_digit()) {
        v.split(',').map(|x| x.trim().parse::<u8>()).collect::<Result<Vec<u8>, _>>().map_err(|_| "Некорректный reserved".to_string())?
    } else {
        decode_base64_lenient(v).ok_or("Некорректный reserved")?
    };
    if bytes.len() != 3 {
        return Err("reserved должен содержать 3 байта".into());
    }
    Ok(bytes)
}

fn normalize_cidr(a: &str) -> Result<String, String> {
    let a = a.trim();
    let (ip, prefix) = a.split_once('/').unwrap_or((a, ""));
    let ip: std::net::IpAddr = ip.trim().parse().map_err(|_| format!("Некорректный адрес WireGuard {a}"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix: u8 = if prefix.is_empty() { max } else { prefix.parse().map_err(|_| format!("Некорректный адрес WireGuard {a}"))? };
    if prefix > max {
        return Err(format!("Некорректный адрес WireGuard {a}"));
    }
    Ok(format!("{ip}/{prefix}"))
}

/// wireguard://privatekey@host:port?publickey=&address=10.0.0.2/32,fd00::2/128&reserved=1,2,3&mtu=1280&presharedkey=#name
fn parse_wireguard(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, _) = l.ports(Some(51820))?;
    let private_key = {
        let u = l.user();
        if u.is_empty() { l.get_any(&["privatekey", "private_key", "secretKey"]) } else { u }
    };
    let address: Vec<String> = split_list(&l.get_any(&["address", "ip", "local_address"]))
        .iter()
        .map(|a| normalize_cidr(a))
        .collect::<Result<_, _>>()?;
    let mtu = l.get("mtu");
    let mtu: u16 = if mtu.is_empty() { 0 } else { mtu.parse().map_err(|_| "Некорректный MTU".to_string())? };
    if mtu != 0 && !(576..=9000).contains(&mtu) {
        return Err("MTU WireGuard должен быть от 576 до 9000".into());
    }
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::WireGuard,
        address: l.host.clone(),
        port,
        secret: private_key,
        transport: Transport { security: "none".into(), ..Default::default() },
        opts: ProtoOpts {
            peer_public_key: l.get_any(&["publickey", "public_key", "peer_public_key", "peer"]),
            preshared_key: l.get_any(&["presharedkey", "pre_shared_key", "psk"]),
            local_address: address,
            reserved: parse_reserved(&l.get("reserved"))?,
            mtu,
            ..Default::default()
        },
        ..Default::default()
    })
}

/// anytls://password@host:port?sni=&insecure=1#name
fn parse_anytls(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, _) = l.ports(Some(443))?;
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::AnyTls,
        address: l.host.clone(),
        port,
        secret: l.user(),
        transport: tls_transport(&l, &["sni", "peer"]),
        opts: ProtoOpts { insecure: l.flag(&["insecure", "allowInsecure"]), ..Default::default() },
        ..Default::default()
    })
}

/// naive+https://user:pass@host:port#name (и naive+quic://).
fn parse_naive(link: &str) -> Result<Server, String> {
    let quic = link.to_ascii_lowercase().starts_with("naive+quic");
    let l = RawLink::parse(link)?;
    let (port, _) = l.ports(Some(443))?;
    let (user, pass) = l.user_pass();
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::Naive,
        address: l.host.clone(),
        port,
        secret: pass,
        transport: tls_transport(&l, &["sni", "peer"]),
        opts: ProtoOpts { username: user, quic, insecure: l.flag(&["insecure", "allowInsecure"]), ..Default::default() },
        ..Default::default()
    })
}

/// socks://base64(user:pass)@host:port#name (v2rayN) или socks5://user:pass@host:port.
fn parse_socks(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, _) = l.ports(Some(1080))?;
    let (user, pass) = match l.userinfo.as_deref() {
        None | Some("") => (String::new(), String::new()),
        Some(raw) if raw.contains(':') => l.user_pass(),
        Some(raw) => match decode_base64_text(&pct(raw)) {
            Some(d) => match d.split_once(':') {
                Some((u, p)) => (u.to_string(), p.to_string()),
                None => (d, String::new()),
            },
            None => (pct(raw), String::new()),
        },
    };
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::Socks,
        address: l.host.clone(),
        port,
        secret: pass,
        transport: Transport { security: "none".into(), ..Default::default() },
        opts: ProtoOpts { username: user, ..Default::default() },
        ..Default::default()
    })
}

/// shadowtls://password@host:port?sni=example.com#name
fn parse_shadowtls(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, _) = l.ports(Some(443))?;
    let mut transport = tls_transport(&l, &["sni", "peer"]);
    if transport.sni.is_empty() {
        return Err("Для ShadowTLS v3 нужно имя TLS-сервера в параметре sni".into());
    }
    transport.security = "tls".into();
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::ShadowTls,
        address: l.host.clone(),
        port,
        secret: l.user(),
        transport,
        ..Default::default()
    })
}

/// mieru://username:password@host:port?transport=TCP&multiplexing=MULTIPLEXING_LOW#name
fn parse_mieru(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, authority_port_spec) = l.ports(Some(2999))?;
    let port_spec = l.get_any(&["port-range", "portrange"]);
    let port_spec = if port_spec.is_empty() { authority_port_spec } else { port_spec };
    if !port_spec.is_empty() {
        validate_port_spec(&port_spec)?;
        if port_spec.contains(',') {
            return Err("Mieru поддерживает один диапазон портов, например 3000-3010".into());
        }
    }
    let (username, password) = l.user_pass();
    let transport = l.get_any(&["transport", "network"]).to_ascii_uppercase();
    let transport = if transport.is_empty() { "TCP".to_string() } else { transport };
    let multiplexing = l.get("multiplexing").to_ascii_uppercase();
    let multiplexing = if multiplexing.is_empty() { "MULTIPLEXING_LOW".to_string() } else { multiplexing };
    if !matches!(multiplexing.as_str(), "MULTIPLEXING_OFF" | "MULTIPLEXING_LOW" | "MULTIPLEXING_MIDDLE" | "MULTIPLEXING_HIGH") {
        return Err("Некорректный режим Mieru multiplexing".into());
    }
    let handshake = l.get_any(&["handshake-mode", "handshake_mode"]).to_ascii_uppercase();
    let handshake = if handshake.is_empty() { "HANDSHAKE_STANDARD".to_string() } else { handshake };
    if !matches!(handshake.as_str(), "HANDSHAKE_STANDARD" | "HANDSHAKE_NO_WAIT") {
        return Err("Некорректный handshake-mode Mieru".into());
    }
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::Mieru,
        address: l.host.clone(),
        port,
        secret: password,
        transport: Transport { security: "none".into(), ..Default::default() },
        opts: ProtoOpts {
            username,
            mieru_transport: transport,
            mieru_port_range: port_spec,
            mieru_multiplexing: multiplexing,
            mieru_handshake_mode: handshake,
            mieru_traffic_pattern: l.get("traffic-pattern"),
            ..Default::default()
        },
        ..Default::default()
    })
}

/// ssh://username:password@host:22?privatekey=...&passphrase=...#name
fn parse_ssh(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, _) = l.ports(Some(22))?;
    let (username, password) = l.user_pass();
    let username = if username.is_empty() { l.get("user") } else { username };
    let password = if password.is_empty() { l.get("password") } else { password };
    let private_key = l.get_any(&["privatekey", "private_key"]);
    let private_key_path = l.get_any(&["privatekeypath", "private_key_path"]);
    if password.is_empty() && private_key.is_empty() && private_key_path.is_empty() {
        return Err("Для SSH укажите пароль, privatekey или privatekeypath".into());
    }
    Ok(Server {
        name: l.name.clone(),
        protocol: Protocol::Ssh,
        address: l.host.clone(),
        port,
        secret: password,
        transport: Transport { security: "none".into(), ..Default::default() },
        opts: ProtoOpts {
            username,
            ssh_private_key: private_key,
            ssh_private_key_path: private_key_path,
            ssh_private_key_passphrase: l.get_any(&["passphrase", "private_key_passphrase"]),
            ssh_host_key: l.get("hostkey"),
            ..Default::default()
        },
        ..Default::default()
    })
}

/// tor://tor:9050?transport=snowflake&bridge=...#name
fn parse_tor(link: &str) -> Result<Server, String> {
    let l = RawLink::parse(link)?;
    let (port, _) = l.ports(Some(9050))?;
    let transport = l.get("transport").to_ascii_lowercase();
    if !matches!(transport.as_str(), "" | "snowflake" | "meek") {
        return Err("Tor поддерживает transport=snowflake, transport=meek или обычную сеть".into());
    }
    let bridge = l.get("bridge");
    if !transport.is_empty() && bridge.is_empty() {
        return Err("Для Tor Snowflake или Meek укажите bridge-строку из Tor Project.".into());
    }
    if !bridge.is_empty() && transport.is_empty() {
        return Err("Bridge можно использовать только вместе со Snowflake или Meek".into());
    }
    Ok(Server {
        name: if l.name.is_empty() { "Tor".into() } else { l.name.clone() },
        protocol: Protocol::Tor,
        address: if l.host.is_empty() { "127.0.0.1".into() } else { l.host.clone() },
        port,
        transport: Transport { security: "none".into(), mode: transport.clone(), ..Default::default() },
        opts: ProtoOpts { tor_transport: transport, tor_bridge: bridge, ..Default::default() },
        ..Default::default()
    })
}

/// ssr://base64(host:port:protocol:method:obfs:base64(pass)/?obfsparam=&protoparam=&remarks=)
fn parse_ssr(link: &str) -> Result<Server, String> {
    let text = decode_base64_text(&link["ssr://".len()..]).ok_or("Некорректная ssr-ссылка")?;
    let (main, query) = text.split_once("/?").or_else(|| text.split_once('?')).unwrap_or((text.as_str(), ""));
    let mut parts = main.rsplitn(6, ':');
    let pass_b64 = parts.next().ok_or("Некорректная ssr-ссылка")?;
    let obfs = parts.next().ok_or("Некорректная ssr-ссылка")?;
    let method = parts.next().ok_or("Некорректная ssr-ссылка")?;
    let protocol = parts.next().ok_or("Некорректная ssr-ссылка")?;
    let port: u16 = parts.next().ok_or("Некорректная ssr-ссылка")?.parse().map_err(|_| "Некорректный порт".to_string())?;
    let host = parts.next().ok_or("Некорректная ssr-ссылка")?.trim_start_matches('[').trim_end_matches(']');
    let b64 = |v: &str| decode_base64_text(v).unwrap_or_default();
    // Значения — base64 (часто стандартный алфавит с `+`), поэтому не
    // form-urlencoded: `+` нельзя превращать в пробел.
    let q: Vec<(String, String)> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), pct(v)))
        .collect();
    let get = |k: &str| q.iter().find(|(key, _)| key == k).map(|(_, v)| b64(v)).unwrap_or_default();
    Ok(Server {
        name: get("remarks"),
        protocol: Protocol::Ssr,
        address: host.to_string(),
        port,
        secret: b64(pass_b64),
        method: method.to_ascii_lowercase(),
        transport: Transport { security: "none".into(), ..Default::default() },
        opts: ProtoOpts {
            obfs: obfs.to_string(),
            obfs_password: get("obfsparam"),
            ssr_protocol: protocol.to_string(),
            ssr_protocol_param: get("protoparam"),
            ..Default::default()
        },
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn imports_wireguard_conf_with_multiple_peers() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let text = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32, fd00::2/128\nMTU = 1380\n\n[Peer]\nPublicKey = {key}\nPresharedKey = {key}\nEndpoint = nl.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n\n[Peer]\nPublicKey = {key}\nEndpoint = [2001:db8::1]:51821\nAllowedIPs = 0.0.0.0/0\n"
        );
        let batch = super::import_text(&text);
        assert_eq!(batch.servers.len(), 2, "{:?}", batch.errors);
        assert_eq!(batch.servers[0].address, "nl.example.com");
        assert_eq!(batch.servers[0].port, 51820);
        assert_eq!(batch.servers[0].opts.local_address, vec!["10.0.0.2/32", "fd00::2/128"]);
        assert_eq!(batch.servers[0].opts.peer_public_key, key);
        assert_eq!(batch.servers[0].opts.preshared_key, key);
        assert_eq!(batch.servers[0].opts.mtu, 1380);
        assert_eq!(batch.servers[1].address, "2001:db8::1");
        assert_eq!(batch.servers[1].port, 51821);
    }

    #[test]
    fn rejects_wireguard_conf_without_peer_endpoint() {
        let text = "[Interface]\nPrivateKey = key\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = peer";
        assert!(super::parse_wireguard_config(text).unwrap_err().contains("Endpoint"));
    }
    use super::*;

    #[test]
    fn import_accepts_wrapped_multiple_links_on_one_line() {
        let a = format!("vless://{UUID}@one.example:443?security=tls#one");
        let b = "trojan://secret@two.example:443#two";
        let input = format!("- \"{a}\" {b},");
        let batch = import_text(&input);
        assert_eq!(batch.servers.len(), 2, "{:?}", batch.errors);
        assert_eq!(batch.servers[0].name, "one");
        assert_eq!(batch.servers[1].name, "two");
    }

    #[test]
    fn import_is_bounded_and_hides_secrets() {
        let link = "trojan://secretpass@example.com:443#a";
        let many: String = std::iter::repeat_n(format!("{link}\n"), MAX_IMPORT_SERVERS + 50).collect();
        let b = import_text(&many);
        assert_eq!(b.servers.len(), MAX_IMPORT_SERVERS);
        assert_eq!(b.failed, 50);
        let junk: String = std::iter::repeat_n("vless://broken-uuid-secret\n", 500).collect();
        let b = import_text(&junk);
        assert_eq!(b.failed, 500);
        assert!(b.errors.len() <= 20);
        assert!(b.errors.iter().all(|e| !e.contains("broken-uuid-secret")), "{:?}", b.errors);
    }

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    #[test]
    fn vless_reality() {
        let l = format!("vless://{UUID}@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=Z84J2IelR9ch3k8VtlVhhs5ycBUlXA7wHBWcBrjqnAw&sid=6ba8&spx=%2F&type=tcp#My%20Server");
        let s = parse_link(&l).unwrap();
        assert_eq!(s.protocol, Protocol::Vless);
        assert_eq!(s.address, "example.com");
        assert_eq!(s.port, 443);
        assert_eq!(s.secret, UUID);
        assert_eq!(s.flow, "xtls-rprx-vision");
        assert_eq!(s.name, "My Server");
        assert_eq!(s.transport.security, "reality");
        assert_eq!(s.transport.spider_x, "/");
        assert_eq!(s.transport.network, "tcp");
    }

    #[test]
    fn vless_ipv6_and_grpc_path_as_service() {
        let l = format!("vless://{UUID}@[2001:db8::1]:8443?type=grpc&security=tls&path=svc#v6");
        let s = parse_link(&l).unwrap();
        assert_eq!(s.address, "2001:db8::1");
        assert_eq!(s.transport.service_name, "svc");
        assert_eq!(s.endpoint(), "[2001:db8::1]:8443");
    }

    #[test]
    fn reality_without_key_is_rejected() {
        let l = format!("vless://{UUID}@a.com:443?security=reality");
        assert!(parse_link(&l).is_err());
    }

    #[test]
    fn trojan_defaults_to_tls() {
        let s = parse_link("trojan://p%40ss@a.com:443?type=ws&path=%2Fws&host=a.com#t").unwrap();
        assert_eq!(s.secret, "p@ss");
        assert_eq!(s.transport.security, "tls");
        assert_eq!(s.transport.network, "ws");
        assert_eq!(s.transport.path, "/ws");
    }

    #[test]
    fn vmess_json() {
        let json = format!(r#"{{"v":"2","ps":"Тест","add":"1.2.3.4","port":"443","id":"{UUID}","aid":"0","scy":"auto","net":"ws","type":"none","host":"h.com","path":"/p","tls":"tls","sni":"h.com"}}"#);
        let l = format!("vmess://{}", base64::engine::general_purpose::STANDARD.encode(json));
        let s = parse_link(&l).unwrap();
        assert_eq!(s.name, "Тест");
        assert_eq!(s.port, 443);
        assert_eq!(s.transport.network, "ws");
        assert_eq!(s.transport.host, "h.com");
        assert_eq!(s.transport.header_type, "");
    }

    #[test]
    fn vmess_numeric_port_unpadded_base64() {
        let json = format!(r#"{{"add":"a.com","port":8080,"id":"{UUID}","net":"tcp"}}"#);
        let enc = base64::engine::general_purpose::STANDARD_NO_PAD.encode(json);
        let s = parse_link(&format!("vmess://{enc}")).unwrap();
        assert_eq!(s.port, 8080);
        assert_eq!(s.name, "a.com:8080");
        assert_eq!(s.method, "auto");
    }

    #[test]
    fn ss_sip002_and_legacy_and_2022() {
        let ui = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:secret");
        let s = parse_link(&format!("ss://{ui}@1.2.3.4:8388#ss1")).unwrap();
        assert_eq!(s.method, "aes-256-gcm");
        assert_eq!(s.secret, "secret");
        assert_eq!(s.port, 8388);

        let legacy = base64::engine::general_purpose::STANDARD.encode("chacha20-ietf-poly1305:pw@host.org:443");
        let s = parse_link(&format!("ss://{legacy}#old")).unwrap();
        assert_eq!(s.address, "host.org");
        assert_eq!(s.name, "old");

        let s = parse_link("ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@1.2.3.4:443/?#n").unwrap();
        assert_eq!(s.secret, "AAAAAAAAAAAAAAAAAAAAAA==");
    }

    #[test]
    fn ss_plugins() {
        let ui = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:x");
        let s = parse_link(&format!("ss://{ui}@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#p")).unwrap();
        assert_eq!(s.opts.plugin, "obfs-local");
        assert_eq!(s.opts.plugin_opts, "obfs=http;obfs-host=bing.com");
        let s = parse_link(&format!("ss://{ui}@1.2.3.4:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Da.com%3Bpath%3D%2Fws#v")).unwrap();
        assert_eq!(s.opts.plugin, "v2ray-plugin");
        let s = parse_link(&format!("ss://{ui}@1.2.3.4:443?plugin=simple-obfs%3Bobfs%3Dtls#v")).unwrap();
        assert_eq!(s.opts.plugin, "obfs-local");
        assert!(parse_link(&format!("ss://{ui}@1.2.3.4:8388/?plugin=kcptun#p")).is_err());
    }

    #[test]
    fn hysteria2_links() {
        let s = parse_link("hysteria2://user:p%40ss@example.com:443,20000-30000/?sni=real.com&insecure=1&obfs=salamander&obfs-password=ob&pinSHA256=AB:CD#Hy").unwrap();
        assert_eq!(s.protocol, Protocol::Hysteria2);
        assert_eq!(s.secret, "user:p@ss");
        assert_eq!(s.port, 443);
        assert_eq!(s.opts.server_ports, "443,20000-30000");
        assert_eq!(s.transport.sni, "real.com");
        assert!(s.opts.insecure);
        assert_eq!(s.opts.obfs, "salamander");
        assert_eq!(s.opts.obfs_password, "ob");
        assert_eq!(s.transport.pinned_cert_sha256, "", "короткий pin отбрасывается");
        let s = parse_link("hy2://pw@1.2.3.4?mport=1000-2000#x").unwrap();
        assert_eq!(s.port, 443);
        assert_eq!(s.opts.server_ports, "1000-2000");
        assert!(parse_link("hy2://pw@1.2.3.4:443?obfs=gecko").is_err());
        assert!(parse_link("hy2://pw@1.2.3.4:443,9-1").is_err());
    }

    #[test]
    fn hysteria_tuic_anytls_naive_socks() {
        let s = parse_link("hysteria://a.com:443?protocol=udp&auth=secret&peer=b.com&insecure=1&upmbps=10&downmbps=50&obfsParam=xyz#h1").unwrap();
        assert_eq!((s.protocol, s.secret.as_str(), s.opts.up_mbps, s.opts.down_mbps), (Protocol::Hysteria, "secret", 10, 50));
        assert_eq!(s.transport.sni, "b.com");
        assert_eq!(s.opts.obfs_password, "xyz");

        let s = parse_link(&format!("tuic://{UUID}:pa%3Ass@t.com:8443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3&sni=t.com&allow_insecure=1#t")).unwrap();
        assert_eq!(s.secret, UUID);
        assert_eq!(s.opts.password, "pa:ss");
        assert_eq!(s.opts.congestion, "bbr");
        assert_eq!(s.opts.udp_relay_mode, "quic");
        assert!(s.opts.insecure);

        let s = parse_link("anytls://pw@a.com:443?sni=a.com#any").unwrap();
        assert_eq!((s.protocol, s.secret.as_str()), (Protocol::AnyTls, "pw"));

        let s = parse_link("naive+quic://us:pw@n.com:443#n").unwrap();
        assert_eq!((s.protocol, s.opts.username.as_str(), s.secret.as_str(), s.opts.quic), (Protocol::Naive, "us", "pw", true));

        let ui = base64::engine::general_purpose::STANDARD.encode("u:p");
        let s = parse_link(&format!("socks://{ui}@1.2.3.4:1080#s")).unwrap();
        assert_eq!((s.opts.username.as_str(), s.secret.as_str()), ("u", "p"));
        let s = parse_link("socks5://1.2.3.4:1080").unwrap();
        assert!(s.secret.is_empty());
    }

    #[test]
    fn wireguard_links() {
        let k = "cH8Ff5lLXhl9VtHx6SPBxPCpkoe5yBdrzGJvjwwsuEY=";
        let l = format!("wireguard://{}@162.159.192.1:2408?publickey={}&address=172.16.0.2,fd01::2/128&reserved=1,2,3&mtu=1280#warp", url::form_urlencoded::byte_serialize(k.as_bytes()).collect::<String>(), url::form_urlencoded::byte_serialize(k.as_bytes()).collect::<String>());
        let s = parse_link(&l).unwrap();
        assert_eq!(s.protocol, Protocol::WireGuard);
        assert_eq!(s.secret, k);
        assert_eq!(s.opts.local_address, vec!["172.16.0.2/32", "fd01::2/128"]);
        assert_eq!(s.opts.reserved, vec![1, 2, 3]);
        assert_eq!(s.opts.mtu, 1280);
        let s = parse_link(&format!("wg://{k}@1.2.3.4:51820?publickey={k}&address=10.0.0.2/32&reserved=U4An")).unwrap();
        assert_eq!(s.opts.reserved.len(), 3);
        assert!(parse_link(&format!("wg://{k}@1.2.3.4:51820?address=10.0.0.2")).is_err(), "без publickey");
        assert!(parse_link(&format!("wg://short@1.2.3.4:51820?publickey={k}&address=10.0.0.2")).is_err());
    }

    #[test]
    fn ssr_link() {
        let b = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let body = format!("1.2.3.4:8388:auth_aes128_md5:aes-256-cfb:tls1.2_ticket_auth:{}/?obfsparam={}&remarks={}", b("pw"), b("a.com"), b("Имя"));
        let s = parse_link(&format!("ssr://{}", b(&body))).unwrap();
        assert_eq!((s.protocol, s.port, s.secret.as_str(), s.name.as_str()), (Protocol::Ssr, 8388, "pw", "Имя"));
        assert_eq!(s.opts.ssr_protocol, "auth_aes128_md5");
        assert_eq!(s.opts.obfs_password, "a.com");
        // Стандартный base64 с `+` в параметрах не должен портиться.
        let body = format!("1.2.3.4:8388:origin:aes-256-cfb:plain:{}/?remarks=YWI+Pj4", b("pw"));
        assert_eq!(parse_link(&format!("ssr://{}", b(&body))).unwrap().name, "ab>>>");
    }

    #[test]
    fn garbage_is_rejected_without_panic() {
        for bad in ["", "vless://", "vless://@:0", "vmess://!!!", "ss://", "ss://@", "trojan://x@host", "foo://a", "vless://u@h:99999", "ss://YWVzLTI1Ni1nY206eA@[::1", "hy2://", "tuic://@:1", "wg://", "ssr://!!", "ssr://YQ", "anytls://@a.com:443", "naive+https://a.com"] {
            assert!(parse_link(bad).is_err(), "{bad}");
        }
        let long = format!("vless://{}@a.com:1", "a".repeat(MAX_LINK_LEN));
        assert!(parse_link(&long).is_err());
    }

    #[test]
    fn h2_and_quic_transports_parse() {
        assert_eq!(parse_link(&format!("vless://{UUID}@a.com:443?type=h2&security=tls")).unwrap().transport.network, "h2");
        assert_eq!(parse_link(&format!("vless://{UUID}@a.com:443?type=http&security=tls")).unwrap().transport.network, "h2");
        assert_eq!(parse_link(&format!("vless://{UUID}@a.com:443?type=quic&security=tls")).unwrap().transport.network, "quic");
        assert!(parse_link(&format!("vless://{UUID}@a.com:443?type=bogus")).is_err());
    }

    #[test]
    fn parses_shadowtls_mieru_ssh_and_tor_links() {
        let shadowtls = parse_link("shadowtls://secret@st.example.com:443?sni=www.example.com#st").unwrap();
        assert_eq!(shadowtls.protocol, Protocol::ShadowTls);
        assert_eq!(shadowtls.secret, "secret");
        assert_eq!(shadowtls.transport.sni, "www.example.com");

        let mieru = parse_link("mieru://alice:pw@mieru.example.com:2999?port-range=3000-3010&transport=UDP&multiplexing=MULTIPLEXING_HIGH#mi").unwrap();
        assert_eq!(mieru.protocol, Protocol::Mieru);
        assert_eq!(mieru.opts.username, "alice");
        assert_eq!(mieru.secret, "pw");
        assert_eq!(mieru.opts.mieru_port_range, "3000-3010");
        assert!(mieru.is_udp_based());

        let ssh = parse_link("ssh://alice:pw@ssh.example.com:22#ssh").unwrap();
        assert_eq!(ssh.protocol, Protocol::Ssh);
        assert_eq!(ssh.opts.username, "alice");
        assert_eq!(ssh.secret, "pw");
        let ssh_key = parse_link("ssh://alice@ssh.example.com:22?privatekey=ZmFrZS1rZXk%3D#ssh-key").unwrap();
        assert_eq!(ssh_key.opts.username, "alice");
        assert_eq!(ssh_key.opts.ssh_private_key, "ZmFrZS1rZXk=");
        assert!(parse_link("ssh://alice@ssh.example.com:22").is_err());

        let tor = parse_link("tor://127.0.0.1:9050?transport=snowflake&bridge=snowflake%20192.0.2.3%3A80%20fingerprint#tor").unwrap();
        assert_eq!(tor.protocol, Protocol::Tor);
        assert_eq!(tor.opts.tor_transport, "snowflake");
        assert!(tor.opts.tor_bridge.starts_with("snowflake "));
        assert!(parse_link("tor://127.0.0.1:9050?transport=meek").is_err());
    }

    #[test]
    fn imports_amneziawg_conf_without_treating_it_as_wireguard() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let config = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\nJc = 4\nJmin = 40\nJmax = 80\nS1 = 64\n\n[Peer]\nPublicKey = {key}\nEndpoint = awg.example.com:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        );
        let batch = import_text(&config);
        assert_eq!(batch.servers.len(), 1, "{:?}", batch.errors);
        assert_eq!(batch.servers[0].protocol, Protocol::AmneziaWg);
        assert_eq!(batch.servers[0].opts.awg_config, config);
        assert!(batch.servers[0].is_udp_based());
    }

    #[test]
    fn import_mixed_text_and_base64_blob() {
        let links = format!("vless://{UUID}@a.com:443#a\nhttps://sub.example.com/abc\n\ntrojan://pw@b.com:443#b\nnot a link");
        let b = import_text(&links);
        assert_eq!(b.servers.len(), 2);
        assert_eq!(b.subscription_urls, vec!["https://sub.example.com/abc"]);
        assert_eq!(b.errors.len(), 1);

        let blob = base64::engine::general_purpose::STANDARD.encode(format!("vless://{UUID}@a.com:443#a\r\ntrojan://pw@b.com:443#b\r\n"));
        let wrapped: String = blob.as_bytes().chunks(20).map(|c| std::str::from_utf8(c).unwrap().to_string() + "\n").collect();
        let b = import_text(&wrapped);
        assert_eq!(b.servers.len(), 2);
        assert!(b.errors.is_empty());
    }
}
