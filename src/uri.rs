//! Разбор ссылок-приглашений: vless://, vmess://, trojan://, ss://.
//!
//! Ввод недоверенный (буфер обмена, подписки), поэтому длина ограничена,
//! а все ошибки возвращаются понятным текстом, а не паникой.

use crate::model::{Protocol, Server, Transport, new_id};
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
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            if url::Url::parse(line).is_ok() && line.len() <= 4096 && batch.subscription_urls.len() < MAX_SUBSCRIPTION_URLS {
                batch.subscription_urls.push(line.to_string());
            } else {
                batch.fail(|| format!("Строка {line_no}: некорректный адрес подписки"));
            }
            continue;
        }
        if batch.servers.len() >= MAX_IMPORT_SERVERS {
            batch.failed += 1;
            continue;
        }
        match parse_link(line) {
            Ok(s) => batch.servers.push(s),
            // В сообщение не попадает сама ссылка: в ней UUID/пароль.
            Err(e) => batch.fail(|| format!("Строка {line_no} ({}): {e}", scheme_of(line))),
        }
    }
    batch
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
        "hysteria2" | "hy2" | "hysteria" | "tuic" | "wireguard" | "wg" => {
            return Err(format!("Протокол {scheme} пока не поддерживается"));
        }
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
    if s.secret.is_empty() {
        return Err("Нет ключа/пароля пользователя".into());
    }
    let t = &mut s.transport;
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
        "h2" | "http" | "quic" => {
            return Err(format!("Транспорт {n} удалён из современных версий xray"));
        }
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
    Ok(Server {
        name,
        protocol,
        address: host,
        port,
        secret,
        method,
        flow: get("flow"),
        transport,
        ..Default::default()
    })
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

const SS_METHODS: [&str; 10] = [
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-poly1305",
    "chacha20-ietf-poly1305",
    "xchacha20-poly1305",
    "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "none",
];

/// ss:// — SIP002 (`ss://base64(method:pass)@host:port#name`, в т.ч. с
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
    if query.split('&').any(|kv| kv.starts_with("plugin=") && kv.len() > "plugin=".len()) {
        return Err("Плагины Shadowsocks (SIP003) не поддерживаются xray".into());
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
    let method = method.trim().to_ascii_lowercase();
    if !SS_METHODS.contains(&method.as_str()) {
        return Err(format!("Шифр {method} не поддерживается xray"));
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
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn ss_plugin_rejected() {
        let ui = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("aes-256-gcm:x");
        assert!(parse_link(&format!("ss://{ui}@1.2.3.4:8388/?plugin=obfs-local%3Bobfs%3Dhttp#p")).is_err());
    }

    #[test]
    fn garbage_is_rejected_without_panic() {
        for bad in ["", "vless://", "vless://@:0", "vmess://!!!", "ss://", "ss://@", "trojan://x@host", "foo://a", "vless://u@h:99999", "ss://YWVzLTI1Ni1nY206eA@[::1"] {
            assert!(parse_link(bad).is_err(), "{bad}");
        }
        let long = format!("vless://{}@a.com:1", "a".repeat(MAX_LINK_LEN));
        assert!(parse_link(&long).is_err());
    }

    #[test]
    fn removed_transport_rejected() {
        assert!(parse_link(&format!("vless://{UUID}@a.com:443?type=h2")).is_err());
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
