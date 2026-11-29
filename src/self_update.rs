//! Обновление самого VC из GitHub Releases.
//!
//! Порядок: проверка последнего релиза → загрузка `VC.exe` рядом с текущим
//! файлом под именем `VC.exe.new` с проверкой SHA-256 из `SHA256SUMS.txt` того же
//! релиза → замена при перезапуске или выходе. Работающий exe в Windows нельзя
//! перезаписать, но можно переименовать: текущий файл становится `VC.exe.old`
//! и удаляется при следующем запуске.

use crate::core_update::Progress;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub const REPO: &str = "ZeeinJordansky/VC-VPNClient";
pub const EXE_ASSET: &str = "VC.exe";
pub const SUMS_ASSET: &str = "SHA256SUMS.txt";
const MAX_EXE: u64 = 200 * 1024 * 1024;
const MAX_JSON: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub page_url: String,
    pub notes: String,
    exe_url: String,
    sums_url: String,
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// `v1.2.3` / `1.2.3` → (1, 2, 3). Пре-релизы (`-beta`) не считаются версиями.
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    let mut it = s.split('.');
    let v = (it.next()?.parse().ok()?, it.next()?.parse().ok()?, it.next()?.parse().ok()?);
    it.next().is_none().then_some(v)
}

pub fn is_newer(remote: &str, current: &str) -> bool {
    matches!((parse_version(remote), parse_version(current)), (Some(r), Some(c)) if r > c)
}

fn download_prefix() -> String {
    format!("https://github.com/{REPO}/releases/download/")
}

/// Разбирает ответ `GET /repos/{REPO}/releases/latest`.
pub fn parse_release(json: &str) -> Result<Release, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "GitHub вернул некорректный ответ".to_string())?;
    let tag = v.get("tag_name").and_then(|t| t.as_str()).ok_or("В ответе GitHub нет версии")?;
    if parse_version(tag).is_none() {
        return Err(format!("Непонятный номер версии в релизе: {}", tag.chars().take(40).collect::<String>()));
    }
    let assets = v.get("assets").and_then(|a| a.as_array()).cloned().unwrap_or_default();
    let url_of = |name: &str| -> Option<String> {
        assets.iter().find(|a| a.get("name").and_then(|n| n.as_str()) == Some(name)).and_then(|a| a.get("browser_download_url")?.as_str().map(str::to_string))
    };
    let exe_url = url_of(EXE_ASSET).ok_or("В релизе нет файла VC.exe")?;
    let sums_url = url_of(SUMS_ASSET).ok_or("В релизе нет SHA256SUMS.txt — обновление без проверки не устанавливается")?;
    // Скачиваем только из релизов этого репозитория: подменённый ответ не уведёт на чужой сервер.
    for u in [&exe_url, &sums_url] {
        if !u.starts_with(&download_prefix()) {
            return Err("Ссылка на файл обновления ведёт не на GitHub-репозиторий VC".into());
        }
    }
    let notes: String = v.get("body").and_then(|b| b.as_str()).unwrap_or_default().chars().take(2000).collect();
    let page_url = v
        .get("html_url")
        .and_then(|u| u.as_str())
        .filter(|u| u.starts_with(&format!("https://github.com/{REPO}/")))
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://github.com/{REPO}/releases/latest"));
    Ok(Release { version: tag.trim_start_matches('v').to_string(), page_url, notes, exe_url, sums_url })
}

/// Проверяет последний релиз. `Ok(None)` — установлена актуальная версия.
pub fn check(via_proxy: Option<&str>) -> Result<Option<Release>, String> {
    let agent = crate::net::agent(Duration::from_secs(30), via_proxy)?;
    let url = format!("https://api.github.com/repos/{REPO}/releases/latest");
    let mut resp = agent
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .call()
        .map_err(|e| match e {
            ureq::Error::StatusCode(404) => "Релизы VC недоступны (репозиторий приватный или релизов ещё нет)".to_string(),
            ureq::Error::StatusCode(403) | ureq::Error::StatusCode(429) => "GitHub временно ограничил запросы, попробуйте позже".to_string(),
            e => format!("Не удалось проверить обновления: {}", crate::net::describe_error(&e)),
        })?;
    let body = resp.body_mut().with_config().limit(MAX_JSON).read_to_string().map_err(|e| crate::net::describe_error(&e))?;
    let release = parse_release(&body)?;
    Ok(is_newer(&release.version, current_version()).then_some(release))
}

/// Строка `<sha256>  VC.exe` из файла контрольных сумм (формат sha256sum).
pub fn sha_for(sums: &str, file: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let hash = it.next()?;
        let name = it.next()?.trim_start_matches('*');
        (name == file && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit())).then(|| hash.to_ascii_lowercase())
    })
}

pub fn staged_path(exe: &Path) -> PathBuf {
    sibling(exe, "new")
}

pub fn old_path(exe: &Path) -> PathBuf {
    sibling(exe, "old")
}

fn sibling(exe: &Path, ext: &str) -> PathBuf {
    let name = exe.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| EXE_ASSET.into());
    exe.with_file_name(format!("{name}.{ext}"))
}

/// Скачивает новую версию рядом с `exe`. Возвращает путь к проверенному файлу.
pub fn download(release: &Release, exe: &Path, progress: Arc<Progress>, via_proxy: Option<&str>) -> Result<PathBuf, String> {
    let agent = crate::net::agent(Duration::from_secs(900), via_proxy)?;
    let sums = agent
        .get(&release.sums_url)
        .call()
        .map_err(|e| format!("Не удалось получить контрольные суммы: {}", crate::net::describe_error(&e)))?
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_string()
        .map_err(|e| crate::net::describe_error(&e))?;
    let expected = sha_for(&sums, EXE_ASSET).ok_or("В SHA256SUMS.txt нет суммы для VC.exe")?;

    let staged = staged_path(exe);
    let mut resp = agent.get(&release.exe_url).call().map_err(|e| format!("Не удалось скачать обновление: {}", crate::net::describe_error(&e)))?;
    let total = resp.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    progress.total.store(total, Ordering::Relaxed);
    progress.downloaded.store(0, Ordering::Relaxed);

    let result = (|| {
        let mut reader = resp.body_mut().with_config().limit(MAX_EXE).reader();
        let mut file = fs::File::create(&staged).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                "Нет прав на запись в папку VC. Перезапустите VC от имени администратора или скачайте новую версию вручную.".to_string()
            } else {
                format!("Не удалось записать файл обновления: {e}")
            }
        })?;
        let mut hasher = Sha256::new();
        let mut head: Vec<u8> = Vec::with_capacity(2);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("Обрыв загрузки: {e}"))?;
            if n == 0 {
                break;
            }
            if head.len() < 2 {
                head.extend(buf[..n].iter().take(2 - head.len()));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n]).map_err(|e| format!("Не удалось записать файл обновления: {e}"))?;
            progress.downloaded.fetch_add(n as u64, Ordering::Relaxed);
        }
        file.sync_all().map_err(|e| format!("Не удалось записать файл обновления: {e}"))?;
        let actual: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if actual != expected {
            return Err("Контрольная сумма обновления не совпала — файл повреждён или подменён. Установка отменена.".to_string());
        }
        if head.as_slice() != b"MZ" {
            return Err("Скачанный файл не является программой Windows".to_string());
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&staged);
        return Err(e);
    }
    Ok(staged)
}

/// Подменяет `exe` скачанным файлом. Старая версия остаётся как `.old`
/// до следующего запуска; при ошибке второго шага всё возвращается назад.
pub fn apply(exe: &Path) -> Result<(), String> {
    let staged = staged_path(exe);
    if !staged.is_file() {
        return Err("Файл обновления не найден".into());
    }
    let old = old_path(exe);
    if old.exists() {
        fs::remove_file(&old).map_err(|e| format!("Не удалось удалить прежнюю резервную копию: {e}"))?;
    }
    fs::rename(exe, &old).map_err(|e| format!("Не удалось переименовать текущую версию: {e}"))?;
    if let Err(e) = fs::rename(&staged, exe) {
        let _ = fs::rename(&old, exe);
        return Err(format!("Не удалось установить новую версию: {e}"));
    }
    Ok(())
}

/// Удаляет остатки прошлого обновления. Ошибки не критичны: например, `.old`
/// ещё занят завершающимся старым процессом — удалится в следующий раз.
pub fn cleanup(exe: &Path) {
    for p in [old_path(exe), staged_path(exe)] {
        if p.exists() {
            match fs::remove_file(&p) {
                Ok(()) => log::info!("Удалён остаток обновления {}", p.display()),
                Err(e) => log::warn!("Не удалось удалить {}: {e}", p.display()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert_eq!(parse_version("v0.2.0"), Some((0, 2, 0)));
        assert_eq!(parse_version("1.10.3"), Some((1, 10, 3)));
        assert_eq!(parse_version("1.0.0-beta"), None);
        assert_eq!(parse_version("1.0"), None);
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("garbage", "0.1.0"));
    }

    fn release_json(exe_url: &str) -> String {
        format!(
            r#"{{"tag_name":"v0.2.0","html_url":"https://github.com/{REPO}/releases/tag/v0.2.0","body":"notes",
            "assets":[{{"name":"VC.exe","browser_download_url":"{exe_url}"}},
                      {{"name":"SHA256SUMS.txt","browser_download_url":"https://github.com/{REPO}/releases/download/v0.2.0/SHA256SUMS.txt"}}]}}"#
        )
    }

    #[test]
    fn release_parsing_and_url_pinning() {
        let ok = release_json(&format!("https://github.com/{REPO}/releases/download/v0.2.0/VC.exe"));
        let r = parse_release(&ok).unwrap();
        assert_eq!(r.version, "0.2.0");
        assert!(r.page_url.ends_with("/tag/v0.2.0"));
        let evil = release_json("https://evil.example/VC.exe");
        assert!(parse_release(&evil).is_err());
        assert!(parse_release(r#"{"tag_name":"v0.2.0","assets":[]}"#).is_err());
    }

    #[test]
    fn sums_parsing() {
        let h = "dfa018a0c89ec7d785544a94777579d87544b2086b2887ca7dfc8f64e57ffc95";
        let sums = format!("{h}  VC.exe\nef9d8b4cea6fe4292da32ce72f82162e2703a707795d144cd6687bfe8646b5c4  VC-VPNClient-v0.1.0-windows-x64.zip\n");
        assert_eq!(sha_for(&sums, "VC.exe").as_deref(), Some(h));
        assert_eq!(sha_for(&format!("{h} *VC.exe"), "VC.exe").as_deref(), Some(h));
        assert!(sha_for(&sums, "VC.exe.zip").is_none());
    }

    #[test]
    fn apply_swaps_and_cleanup_removes_old() {
        let dir = std::env::temp_dir().join(format!("vc-upd-{}", crate::model::new_id()));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("VC.exe");
        fs::write(&exe, b"old").unwrap();
        assert!(apply(&exe).is_err(), "без скачанного файла замена не выполняется");
        assert_eq!(fs::read(&exe).unwrap(), b"old");
        fs::write(staged_path(&exe), b"MZnew").unwrap();
        apply(&exe).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"MZnew");
        assert_eq!(fs::read(old_path(&exe)).unwrap(), b"old");
        cleanup(&exe);
        assert!(!old_path(&exe).exists());
        assert!(exe.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod live {
    /// Живая проверка (VC_TEST_NET=1): запрос к GitHub выполняется и разбирается.
    #[test]
    fn live_check() {
        if std::env::var("VC_TEST_NET").is_err() {
            return;
        }
        // Пока репозиторий приватный, GitHub отвечает 404 — это ожидаемая и понятная ошибка.
        match super::check(None) {
            Ok(r) => eprintln!("live_check: {r:?}"),
            Err(e) => assert!(e.contains("приватный"), "неожиданная ошибка: {e}"),
        }
    }
}
