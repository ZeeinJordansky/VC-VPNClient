//! Определение внешнего IP-адреса и его примерного местоположения.
//!
//! Запрос через локальный HTTP-порт xray показывает адрес выхода VPN, прямой
//! запрос — адрес провайдера пользователя. Используются публичные сервисы без
//! ключей; при отказе одного пробуется следующий. Только https.

use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct IpInfo {
    pub ip: IpAddr,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub region: String,
    pub isp: String,
    /// Широта и долгота; `None`, если сервис их не вернул.
    pub coords: Option<(f64, f64)>,
    /// Какой сервис ответил — показывается в интерфейсе.
    pub provider: &'static str,
}

impl IpInfo {
    /// «Германия, Франкфурт-на-Майне» — для строки статуса.
    pub fn place(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if !self.country.is_empty() {
            parts.push(&self.country);
        }
        if !self.city.is_empty() && self.city != self.country {
            parts.push(&self.city);
        }
        if parts.is_empty() { "местоположение неизвестно".into() } else { parts.join(", ") }
    }
}

#[derive(Clone, Copy)]
#[allow(clippy::enum_variant_names)] // имена сервисов: ipwho.is, ip.sb, ipinfo.io
enum Format {
    IpWhoIs,
    IpSb,
    IpInfo,
}

const PROVIDERS: [(&str, &str, Format); 3] = [
    ("ipwho.is", "https://ipwho.is/?lang=ru", Format::IpWhoIs),
    ("ip.sb", "https://api.ip.sb/geoip", Format::IpSb),
    ("ipinfo.io", "https://ipinfo.io/json", Format::IpInfo),
];

const MAX_BODY: u64 = 64 * 1024;

/// Выполняется в рабочем потоке (сетевые запросы, до ~30 секунд в худшем случае).
pub fn lookup(via_proxy: Option<&str>) -> Result<IpInfo, String> {
    let agent = crate::net::agent(Duration::from_secs(10), via_proxy)?;
    let mut last_err = String::from("нет ответа");
    for (name, url, format) in PROVIDERS {
        let body = agent
            .get(url)
            .header("Accept", "application/json")
            .call()
            .map_err(|e| crate::net::describe_error(&e))
            .and_then(|mut r| r.body_mut().with_config().limit(MAX_BODY).read_to_string().map_err(|e| crate::net::describe_error(&e)));
        match body.and_then(|b| parse(&b, format, name)) {
            Ok(info) => return Ok(info),
            Err(e) => {
                log::warn!("Определение IP через {name}: {e}");
                last_err = format!("{name}: {e}");
            }
        }
    }
    Err(format!("Не удалось определить IP ({last_err})"))
}

/// Определяет страну VPN-сервера по его IP или доменному имени.
pub fn lookup_server(address: &str) -> Result<(String, String), String> {
    let address = address.trim();
    if address.is_empty() {
        return Err("пустой адрес сервера".into());
    }
    let ip = match address.parse::<IpAddr>() {
        Ok(ip) => ip,
        Err(_) => {
            (address, 0).to_socket_addrs()
                .map_err(|_| "не удалось определить IP сервера".to_string())?
                .map(|socket| socket.ip())
                .find(|ip| is_public_ip(*ip))
                .ok_or_else(|| "публичный IP сервера не найден".to_string())?
        }
    };
    if !is_public_ip(ip) {
        return Err("адрес сервера не является публичным IP".into());
    }

    let agent = crate::net::agent(Duration::from_secs(8), None)?;
    let urls = [
        ("ipwho.is", format!("https://ipwho.is/{ip}?lang=ru"), Format::IpWhoIs),
        ("ip.sb", format!("https://api.ip.sb/geoip/{ip}"), Format::IpSb),
        ("ipinfo.io", format!("https://ipinfo.io/{ip}/json"), Format::IpInfo),
    ];
    let mut last_error = "сервисы геолокации не ответили".to_string();

    for (provider, url, format) in urls {
        let body = agent.get(&url)
            .header("Accept", "application/json")
            .call()
            .map_err(|error| crate::net::describe_error(&error))
            .and_then(|mut response| response.body_mut().with_config().limit(MAX_BODY).read_to_string()
                .map_err(|error| crate::net::describe_error(&error)));

        match body.and_then(|body| parse(&body, format, provider)) {
            Ok(info) => {
                let code = info.country_code.trim().to_ascii_uppercase();
                if code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_uppercase()) && !info.country.trim().is_empty() {
                    return Ok((code, info.country));
                }
                last_error = format!("{provider}: страна не указана");
            }
            Err(error) => {
                log::debug!("Геолокация сервера через {provider}: {error}");
                last_error = format!("{provider}: {error}");
            }
        }
    }
    Err(last_error)
}

/// Загружает настоящий PNG-флаг страны по коду ISO 3166-1 alpha-2.
pub fn download_country_flag(country_code: &str) -> Result<Vec<u8>, String> {
    if country_code.len() != 2 || !country_code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err("Некорректный код страны".into());
    }
    let code = country_code.to_ascii_lowercase();
    let url = format!("https://flagcdn.com/w40/{code}.png");
    let agent = crate::net::agent(Duration::from_secs(8), None)?;
    let mut response = agent.get(&url)
        .header("Accept", "image/png")
        .call()
        .map_err(|error| crate::net::describe_error(&error))?;
    let mut reader = response.body_mut().with_config().limit(64 * 1024).reader();
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).map_err(|error| error.to_string())?;
    if bytes.len() < 32 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("Сервис флагов вернул некорректное изображение".into());
    }
    Ok(bytes)
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && a != 0
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && c == 0)
                && !(a == 192 && b == 0 && c == 2)
                && !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                && !(a == 203 && b == 0 && c == 113)
                && a < 240
        }
        IpAddr::V6(ip) => {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
        }
    }
}

fn text(v: &serde_json::Value, key: &str) -> String {
    let s: String = v.get(key).and_then(|x| x.as_str()).unwrap_or_default().chars().filter(|c| !c.is_control()).take(80).collect();
    s.trim().to_string()
}

fn coords(lat: Option<f64>, lon: Option<f64>) -> Option<(f64, f64)> {
    let (lat, lon) = (lat?, lon?);
    let valid = lat.is_finite() && lon.is_finite() && (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon);
    // (0, 0) — типичное «значение по умолчанию» у сервисов, когда точка неизвестна.
    (valid && !(lat == 0.0 && lon == 0.0)).then_some((lat, lon))
}

fn parse(body: &str, format: Format, provider: &'static str) -> Result<IpInfo, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|_| "ответ не в формате JSON".to_string())?;
    if v.get("success").and_then(|s| s.as_bool()) == Some(false) {
        let msg = text(&v, "message");
        return Err(if msg.is_empty() { "сервис вернул ошибку".into() } else { format!("сервис вернул ошибку: {msg}") });
    }
    let ip: IpAddr = text(&v, "ip").parse().map_err(|_| "в ответе нет IP-адреса".to_string())?;
    let f = |k: &str| v.get(k).and_then(|x| x.as_f64());
    let info = match format {
        Format::IpWhoIs => IpInfo {
            ip,
            country: text(&v, "country"),
            country_code: text(&v, "country_code"),
            city: text(&v, "city"),
            region: text(&v, "region"),
            isp: v.get("connection").map(|c| text(c, "isp")).filter(|s| !s.is_empty()).or_else(|| v.get("connection").map(|c| text(c, "org"))).unwrap_or_default(),
            coords: coords(f("latitude"), f("longitude")),
            provider,
        },
        Format::IpSb => IpInfo {
            ip,
            country: text(&v, "country"),
            country_code: text(&v, "country_code"),
            city: text(&v, "city"),
            region: text(&v, "region"),
            isp: { let isp = text(&v, "isp"); if isp.is_empty() { text(&v, "organization") } else { isp } },
            coords: coords(f("latitude"), f("longitude")),
            provider,
        },
        Format::IpInfo => {
            let loc = text(&v, "loc");
            let mut it = loc.split(',').map(|x| x.trim().parse::<f64>().ok());
            let (lat, lon) = (it.next().flatten(), it.next().flatten());
            // org: «AS14618 Amazon.com, Inc.» — номер AS пользователю не нужен.
            let org = text(&v, "org");
            let isp = match org.split_once(' ') {
                Some((asn, rest)) if asn.starts_with("AS") => rest.to_string(),
                _ => org,
            };
            let code = text(&v, "country");
            IpInfo { ip, country: code.clone(), country_code: code, city: text(&v, "city"), region: text(&v, "region"), isp, coords: coords(lat, lon), provider }
        }
    };
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_geolocation_rejects_non_public_addresses() {
        for address in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "::1", "fc00::1"] {
            assert!(!is_public_ip(address.parse().unwrap()), "{address}");
        }
        for address in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(is_public_ip(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn parses_ipwhois() {
        let b = r#"{"ip":"54.237.68.156","success":true,"country":"США","country_code":"US","region":"Округ Колумбия","city":"Вашингтон","latitude":38.89,"longitude":-77.03,"connection":{"asn":14618,"org":"Amazon.com, Inc.","isp":"Amazon.com, Inc."}}"#;
        let i = parse(b, Format::IpWhoIs, "ipwho.is").unwrap();
        assert_eq!(i.ip.to_string(), "54.237.68.156");
        assert_eq!(i.place(), "США, Вашингтон");
        assert_eq!(i.isp, "Amazon.com, Inc.");
        assert_eq!(i.coords, Some((38.89, -77.03)));
    }

    #[test]
    fn parses_ipinfo_and_ipsb() {
        let b = r#"{"ip":"2001:db8::1","city":"Ashburn","region":"Virginia","country":"US","loc":"39.0437,-77.4875","org":"AS14618 Amazon.com, Inc."}"#;
        let i = parse(b, Format::IpInfo, "ipinfo.io").unwrap();
        assert!(i.ip.is_ipv6());
        assert_eq!(i.isp, "Amazon.com, Inc.");
        assert_eq!(i.coords, Some((39.0437, -77.4875)));
        let b = r#"{"ip":"1.2.3.4","country":"Germany","country_code":"DE","city":"Frankfurt","isp":"","organization":"Hetzner","latitude":50.1,"longitude":8.6}"#;
        let i = parse(b, Format::IpSb, "ip.sb").unwrap();
        assert_eq!(i.isp, "Hetzner");
        assert_eq!(i.place(), "Germany, Frankfurt");
    }

    #[test]
    fn rejects_garbage_and_bad_coords() {
        assert!(parse("<html>", Format::IpWhoIs, "x").is_err());
        assert!(parse(r#"{"success":false,"message":"limit"}"#, Format::IpWhoIs, "x").is_err());
        assert!(parse(r#"{"ip":"not-ip"}"#, Format::IpSb, "x").is_err());
        let i = parse(r#"{"ip":"1.1.1.1","latitude":200,"longitude":8}"#, Format::IpSb, "x").unwrap();
        assert_eq!(i.coords, None);
        let i = parse(r#"{"ip":"1.1.1.1","latitude":0,"longitude":0}"#, Format::IpSb, "x").unwrap();
        assert_eq!(i.coords, None);
        assert_eq!(i.place(), "местоположение неизвестно");
    }

    /// Живой запрос (VC_TEST_NET=1): сервис отвечает и разбирается.
    #[test]
    fn live_lookup() {
        if std::env::var("VC_TEST_NET").is_err() {
            return;
        }
        let i = lookup(None).expect("lookup");
        assert!(i.coords.is_some());
    }
}
