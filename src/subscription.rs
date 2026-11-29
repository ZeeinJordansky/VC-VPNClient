//! Загрузка и разбор подписок.

use crate::model::{Server, UserInfo};
use crate::uri;
use std::time::Duration;

pub const MAX_BODY: u64 = 8 * 1024 * 1024;
pub const MAX_SERVERS: usize = 2000;
/// После неудачной попытки автообновление повторяется не раньше чем через 30 минут.
pub const RETRY_SECS: u64 = 30 * 60;

/// Пора ли обновлять подписку автоматически.
pub fn is_due(sub: &crate::model::Subscription, now: u64, interval_secs: u64) -> bool {
    next_due(sub, interval_secs) <= now
}

/// Момент (unix-время), когда подписку пора обновить.
pub fn next_due(sub: &crate::model::Subscription, interval_secs: u64) -> u64 {
    let by_success = sub.updated_at.map_or(0, |t| t.saturating_add(interval_secs));
    let by_attempt = sub.attempted_at.map_or(0, |t| t.saturating_add(RETRY_SECS.min(interval_secs)));
    by_success.max(by_attempt)
}

#[derive(Debug)]
pub struct FetchResult {
    pub servers: Vec<Server>,
    pub skipped: usize,
    pub title: Option<String>,
    pub description: Option<String>,
    pub parse_errors: Vec<String>,
    pub user_info: Option<UserInfo>,
}

pub fn validate_url(url: &str) -> Result<String, String> {
    let url = url.trim();
    let parsed = url::Url::parse(url).map_err(|_| "Некорректный адрес подписки".to_string())?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err("Адрес подписки должен начинаться с http:// или https://".into());
    }
    if parsed.host_str().is_none() {
        return Err("В адресе подписки нет домена".into());
    }
    Ok(url.to_string())
}

pub fn fetch(url: &str, via_proxy: Option<&str>) -> Result<FetchResult, String> {
    let url = validate_url(url)?;
    let https = url::Url::parse(&url).is_ok_and(|u| u.scheme() == "https");
    let agent = crate::net::agent_with(Duration::from_secs(30), via_proxy, https)?;
    let mut resp = agent.get(&url).call().map_err(|e| crate::net::describe_error(&e))?;
    let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
    let user_info = header("subscription-userinfo").map(|h| parse_user_info(&h));
    let title = header("profile-title").and_then(|t| decode_title(&t));
    let description = header("profile-description").and_then(|t| decode_description(&t));
    let body = resp
        .body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .map_err(|e| crate::net::describe_error(&e))?;
    let mut result = parse_body(&body)?;
    result.user_info = user_info;
    result.title = title;
    result.description = description;
    Ok(result)
}

pub fn parse_body(body: &str) -> Result<FetchResult, String> {
    let batch = uri::import_text(body);
    let mut servers = batch.servers;
    let mut skipped = batch.failed + batch.subscription_urls.len();
    let parse_errors = batch.errors.into_iter().take(5).collect();
    if servers.len() > MAX_SERVERS {
        skipped += servers.len() - MAX_SERVERS;
        servers.truncate(MAX_SERVERS);
    }
    if servers.is_empty() {
        let hint = if body.trim_start().starts_with('<') {
            "сервер вернул веб-страницу, а не список серверов"
        } else if body.trim_start().starts_with('{') || body.trim_start().starts_with('[') {
            "формат JSON-конфигурации не поддерживается, нужна подписка со ссылками"
        } else {
            "в подписке нет поддерживаемых серверов"
        };
        return Err(hint.to_string());
    }
    Ok(FetchResult { servers, skipped, title: None, description: None, parse_errors, user_info: None })
}

/// `upload=1; download=2; total=3; expire=1700000000`
pub fn parse_user_info(h: &str) -> UserInfo {
    let mut info = UserInfo::default();
    for part in h.split(';') {
        let Some((k, v)) = part.split_once('=') else { continue };
        let v: Option<u64> = v.trim().parse::<f64>().ok().filter(|x| x.is_finite() && *x >= 0.0).map(|x| x as u64);
        match k.trim().to_ascii_lowercase().as_str() {
            "upload" => info.upload = v,
            "download" => info.download = v,
            "total" => info.total = v.filter(|x| *x > 0),
            "expire" => info.expire = v.filter(|x| *x > 0),
            _ => {}
        }
    }
    info
}

/// `profile-title` бывает обычной строкой или `base64:...`.
fn decode_title(t: &str) -> Option<String> {
    decode_profile_text(t, 64, false)
}

fn decode_description(t: &str) -> Option<String> {
    decode_profile_text(t, 512, true)
}

fn decode_profile_text(t: &str, max_chars: usize, allow_newlines: bool) -> Option<String> {
    let t = t.trim();
    let text = match t.strip_prefix("base64:") {
        Some(b) => String::from_utf8(uri::decode_base64_lenient(b)?).ok()?,
        None => t.to_string(),
    };
    let text: String = text
        .chars()
        .filter(|c| !c.is_control() || (allow_newlines && matches!(*c, '\n' | '\t')))
        .take(max_chars)
        .collect();
    (!text.trim().is_empty()).then(|| text.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_info_parsing() {
        let i = parse_user_info("upload=100; download=2.5e3; total=10737418240; expire=0");
        assert_eq!(i.upload, Some(100));
        assert_eq!(i.download, Some(2500));
        assert_eq!(i.total, Some(10_737_418_240));
        assert_eq!(i.expire, None);
    }

    #[test]
    fn titles() {
        assert_eq!(decode_title("base64:0JzQvtGPINC/0L7QtNC/0LjRgdC60LA="), Some("Моя подписка".into()));
        assert_eq!(decode_title("  Plain "), Some("Plain".into()));
        assert_eq!(decode_title(""), None);
    }

    #[test]
    fn profile_description_is_decoded_and_bounded() {
        assert_eq!(decode_description("Политика провайдера"), Some("Политика провайдера".into()));
        assert_eq!(decode_description("base64:0J/RgNC40LLQtdGC"), Some("Привет".into()));
        assert!(decode_description("  ").is_none());
    }

    #[test]
    fn body_errors_are_explained() {
        assert!(parse_body("<html></html>").unwrap_err().contains("веб-страницу"));
        assert!(parse_body("{\"outbounds\":[]}").unwrap_err().contains("JSON"));
    }

    #[test]
    fn auto_update_schedule() {
        use crate::model::Subscription;
        let h = 3600;
        let fresh = Subscription::default();
        assert!(is_due(&fresh, 1_000_000, 12 * h), "новая подписка обновляется сразу");
        let ok = Subscription { updated_at: Some(1_000_000), attempted_at: Some(1_000_000), ..Default::default() };
        assert!(!is_due(&ok, 1_000_000 + 11 * h, 12 * h));
        assert!(is_due(&ok, 1_000_000 + 12 * h, 12 * h));
        // ошибка: успешное обновление давно, но последняя попытка только что
        let failed = Subscription { updated_at: Some(0), attempted_at: Some(2_000_000), ..Default::default() };
        assert!(!is_due(&failed, 2_000_000 + 60, 12 * h));
        assert!(is_due(&failed, 2_000_000 + RETRY_SECS, 12 * h));
    }

    #[test]
    fn url_validation() {
        assert!(validate_url("https://a.com/sub").is_ok());
        assert!(validate_url("ftp://a.com").is_err());
        assert!(validate_url("garbage").is_err());
    }
}
