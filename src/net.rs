//! HTTP-клиент для подписок и загрузки ядра.
//!
//! Таймауты обязательны: без них зависший сервер подписки «подвесил» бы операцию навсегда.

use std::time::Duration;

/// Создаёт агент. Если VPN уже работает в режиме прокси, запросы можно пустить
/// через локальный HTTP-порт xray — это помогает, когда адрес подписки заблокирован.
pub fn agent(total_timeout: Duration, via_proxy: Option<&str>) -> Result<ureq::Agent, String> {
    agent_with(total_timeout, via_proxy, true)
}

/// `https_only` запрещает переход на http:// (в том числе через редирект).
pub fn agent_with(total_timeout: Duration, via_proxy: Option<&str>, https_only: bool) -> Result<ureq::Agent, String> {
    let proxy = match via_proxy {
        Some(p) => Some(ureq::Proxy::new(p).map_err(|e| format!("Некорректный прокси: {e}"))?),
        None => None,
    };
    let cfg = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(total_timeout))
        .max_redirects(5)
        .https_only(https_only)
        // Многие панели (Marzban, 3x-ui, Remnawave) отдают список ссылок только
        // клиентам с совместимым User-Agent.
        .user_agent(concat!("v2rayN/7.0 VC-VPNClient/", env!("CARGO_PKG_VERSION")))
        .proxy(proxy)
        // Корневые сертификаты берутся из хранилища Windows, а не из встроенного
        // списка: антивирусы с проверкой HTTPS и корпоративные прокси добавляют
        // туда свой сертификат, и без этого подписки и обновления не работали бы.
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
        .build();
    Ok(cfg.new_agent())
}

/// Ссылка ведёт ровно на файл релиза репозитория `repo`:
/// `https://github.com/{repo}/releases/download/<тег>/<файл>`. Сегменты `.`/`..`,
/// percent-кодирование, query и лишние уровни отклоняются, чтобы после
/// нормализации URL не увёл в другой репозиторий.
pub fn is_release_download_url(url: &str, repo: &str) -> bool {
    let Some(rest) = url.strip_prefix(&format!("https://github.com/{repo}/releases/download/")) else {
        return false;
    };
    let segs: Vec<&str> = rest.split('/').collect();
    segs.len() == 2
        && segs.iter().all(|s| {
            !s.is_empty() && *s != "." && *s != ".." && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        })
}

pub fn describe_error(e: &ureq::Error) -> String {
    match e {
        ureq::Error::StatusCode(code) => format!("сервер ответил кодом {code}"),
        ureq::Error::Timeout(_) => "превышено время ожидания".into(),
        ureq::Error::BodyExceedsLimit(_) => "ответ слишком большой".into(),
        ureq::Error::HostNotFound => "адрес не найден (DNS)".into(),
        ureq::Error::ConnectionFailed => "не удалось подключиться".into(),
        ureq::Error::Io(io) => format!("ошибка сети: {io}"),
        ureq::Error::RequireHttpsOnly(_) => "переадресация на незащищённый http:// запрещена".into(),
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "ошибка TLS-сертификата сервера".into(),
        ureq::Error::TooManyRedirects => "слишком много переадресаций".into(),
        // Текст прочих ошибок может содержать адрес с токеном — не показываем его.
        _ => "ошибка запроса".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_urls() {
        let r = "SagerNet/sing-box";
        assert!(is_release_download_url("https://github.com/SagerNet/sing-box/releases/download/v1.14.6/sing-box-1.14.6-windows-amd64.zip", r));
        assert!(!is_release_download_url("https://github.com/SagerNet/sing-box/releases/download/../../../evil/x/releases/download/v1/a.zip", r));
        assert!(!is_release_download_url("https://github.com/SagerNet/sing-box/releases/download/v1/%2e%2e/a.zip", r));
        assert!(!is_release_download_url("https://github.com/SagerNet/sing-box/releases/download/v1/a.zip?x=1", r));
        assert!(!is_release_download_url("https://github.com/SagerNet/sing-box/releases/download/v1/a/b.zip", r));
        assert!(!is_release_download_url("https://github.com/Other/sing-box/releases/download/v1/a.zip", r));
    }
}
