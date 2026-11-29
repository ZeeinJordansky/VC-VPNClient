//! Загрузка ядер с официальных релизов GitHub с проверкой SHA-256.
//!
//! - Xray: архив `Xray-windows-64.zip` и файл `.dgst` с контрольными суммами;
//! - sing-box и mihomo: последний релиз через GitHub API, SHA-256 берётся из
//!   поля `digest` файла релиза (GitHub считает его сам при загрузке).
//!
//! Ядра скачиваются только по запросу пользователя и в состав VC не входят.

use sha2::{Digest, Sha256};
use std::fs;
use crate::model::CoreKind;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const ZIP_URL: &str = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip";
pub const DGST_URL: &str = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip.dgst";

/// Файлы, которые извлекаются из архива (имя в архиве, имя на диске, обязателен).
/// wintun.dll нужен Xray для режима TUN.
const XRAY_FILES: [(&str, &str, bool); 6] = [
    ("xray.exe", "xray.exe", true),
    ("wintun.dll", "wintun.dll", true),
    ("geoip.dat", "geoip.dat", true),
    ("geosite.dat", "geosite.dat", true),
    ("LICENSE", "LICENSE-xray.txt", false),
    ("LICENSE-Wintun", "LICENSE-wintun.txt", false),
];
/// sing-box: файлы лежат в папке `sing-box-<версия>-windows-amd64/`;
/// libcronet.dll нужен для NaiveProxy.
const SINGBOX_FILES: [(&str, &str, bool); 3] =
    [("sing-box.exe", "sing-box.exe", true), ("libcronet.dll", "libcronet.dll", false), ("LICENSE", "LICENSE-sing-box.txt", false)];
const MIHOMO_FILES: [(&str, &str, bool); 1] = [("mihomo-windows-amd64-compatible.exe", "mihomo.exe", true)];
const MAX_JSON: u64 = 2 * 1024 * 1024;
const MAX_ZIP: u64 = 150 * 1024 * 1024;
const MAX_ENTRY: u64 = 200 * 1024 * 1024;

#[derive(Default)]
pub struct Progress {
    pub downloaded: AtomicU64,
    pub total: AtomicU64,
}

impl Progress {
    pub fn fraction(&self) -> Option<f32> {
        let total = self.total.load(Ordering::Relaxed);
        (total > 0).then(|| self.downloaded.load(Ordering::Relaxed) as f32 / total as f32)
    }
}

/// Откуда скачивать ядро: GitHub-репозиторий и имя файла релиза.
/// Проверка имени файла релиза.
type AssetMatcher = fn(&str) -> bool;

fn github_repo(kind: CoreKind) -> Option<(&'static str, AssetMatcher)> {
    match kind {
        CoreKind::Xray => None,
        CoreKind::SingBox => Some(("SagerNet/sing-box", |n| n.starts_with("sing-box-") && n.ends_with("-windows-amd64.zip"))),
        CoreKind::Mihomo => {
            Some(("MetaCubeX/mihomo", |n| n.starts_with("mihomo-windows-amd64-compatible-v") && n.ends_with(".zip")))
        }
    }
}

fn files(kind: CoreKind) -> &'static [(&'static str, &'static str, bool)] {
    match kind {
        CoreKind::Xray => &XRAY_FILES,
        CoreKind::SingBox => &SINGBOX_FILES,
        CoreKind::Mihomo => &MIHOMO_FILES,
    }
}

/// Файл релиза: ссылка и ожидаемый SHA-256.
#[derive(Debug, PartialEq, Eq)]
pub struct Asset {
    pub url: String,
    pub sha256: String,
}

/// Разбирает ответ `GET /repos/{repo}/releases/latest` и находит архив для Windows x64.
pub fn parse_release_asset(json: &str, repo: &str, matches: fn(&str) -> bool) -> Result<Asset, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| "GitHub вернул некорректный ответ".to_string())?;
    let assets = v.get("assets").and_then(|a| a.as_array()).ok_or("В ответе GitHub нет файлов релиза")?;
    let asset = assets
        .iter()
        .find(|a| a.get("name").and_then(|n| n.as_str()).is_some_and(matches))
        .ok_or("В последнем релизе нет сборки для Windows x64")?;
    let url = asset.get("browser_download_url").and_then(|u| u.as_str()).ok_or("В ответе GitHub нет ссылки на файл")?;
    // Скачиваем только из релизов официального репозитория.
    if !crate::net::is_release_download_url(url, repo) {
        return Err("Ссылка на ядро ведёт не на официальный репозиторий".into());
    }
    let sha = asset
        .get("digest")
        .and_then(|d| d.as_str())
        .and_then(|d| d.strip_prefix("sha256:"))
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or("GitHub не сообщил контрольную сумму файла — установка без проверки отменена")?;
    Ok(Asset { url: url.to_string(), sha256: sha.to_ascii_lowercase() })
}

fn latest_asset(agent: &ureq::Agent, kind: CoreKind) -> Result<Asset, String> {
    let Some((repo, matches)) = github_repo(kind) else {
        let dgst = agent
            .get(DGST_URL)
            .call()
            .map_err(|e| format!("Не удалось получить контрольную сумму: {}", crate::net::describe_error(&e)))?
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()
            .map_err(|e| crate::net::describe_error(&e))?;
        let sha256 = parse_sha256_digest(&dgst).ok_or("В файле контрольной суммы нет SHA2-256")?;
        return Ok(Asset { url: ZIP_URL.to_string(), sha256 });
    };
    let body = agent
        .get(&format!("https://api.github.com/repos/{repo}/releases/latest"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .call()
        .map_err(|e| match e {
            ureq::Error::StatusCode(403) | ureq::Error::StatusCode(429) => "GitHub временно ограничил запросы, попробуйте позже".to_string(),
            e => format!("Не удалось узнать последнюю версию {}: {}", kind.label(), crate::net::describe_error(&e)),
        })?
        .body_mut()
        .with_config()
        .limit(MAX_JSON)
        .read_to_string()
        .map_err(|e| crate::net::describe_error(&e))?;
    parse_release_asset(&body, repo, matches)
}

/// Скачивает и устанавливает ядро в его папку внутри `core_dir`. Возвращает строку версии.
pub fn install(kind: CoreKind, core_dir: &Path, progress: Arc<Progress>, via_proxy: Option<&str>) -> Result<String, String> {
    let dir = crate::cores::install_dir(kind, core_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку ядра: {e}"))?;
    let agent = crate::net::agent(Duration::from_secs(900), via_proxy)?;
    let asset = latest_asset(&agent, kind)?;

    let part = dir.join("download.part");
    let mut resp = agent.get(&asset.url).call().map_err(|e| format!("Не удалось скачать ядро: {}", crate::net::describe_error(&e)))?;
    let total = resp
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    progress.total.store(total, Ordering::Relaxed);
    progress.downloaded.store(0, Ordering::Relaxed);

    let result = (|| {
        let mut reader = resp.body_mut().with_config().limit(MAX_ZIP).reader();
        let mut file = fs::File::create(&part).map_err(|e| format!("Не удалось записать файл: {e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("Обрыв загрузки: {e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n]).map_err(|e| format!("Не удалось записать файл: {e}"))?;
            progress.downloaded.fetch_add(n as u64, Ordering::Relaxed);
        }
        file.sync_all().map_err(|e| format!("Не удалось записать файл: {e}"))?;
        let actual = hex(&hasher.finalize());
        if !actual.eq_ignore_ascii_case(&asset.sha256) {
            return Err("Контрольная сумма не совпала — файл повреждён или подменён. Установка отменена.".to_string());
        }
        extract(&part, &dir, files(kind))
    })();
    let _ = fs::remove_file(&part);
    result?;
    let bin = crate::core_process::CoreBin { kind, path: dir.join(kind.exe_name()) };
    bin.version().ok_or_else(|| format!("Ядро {} установлено, но не запускается", kind.label()))
}

/// Распаковывает нужные файлы, сравнивая только имя файла (без папок внутри архива).
/// Сначала всё пишется во временные `*.new`; старые файлы заменяются только после
/// успешной распаковки, а при сбое замены возвращаются на место.
fn extract(zip_path: &Path, core_dir: &Path, wanted: &[(&str, &str, bool)]) -> Result<(), String> {
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    let result = stage(zip_path, core_dir, wanted, &mut staged).and_then(|()| swap_in(&staged));
    for (tmp, _) in &staged {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn stage(zip_path: &Path, core_dir: &Path, wanted: &[(&str, &str, bool)], staged: &mut Vec<(PathBuf, PathBuf)>) -> Result<(), String> {
    let file = fs::File::open(zip_path).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("Архив повреждён: {e}"))?;
    let names: Vec<String> = archive.file_names().filter_map(|n| n.ok().map(|c| c.into_owned())).collect();
    for &(entry_name, target_name, required) in wanted {
        let found = names.iter().find(|n| n.rsplit(['/', '\\']).next() == Some(entry_name));
        let Some(full) = found else {
            if required {
                return Err(format!("В архиве нет файла {entry_name}"));
            }
            continue;
        };
        let mut entry = archive.by_name(full).map_err(|e| format!("Архив повреждён: {e}"))?;
        let tmp = core_dir.join(format!("{target_name}.new"));
        staged.push((tmp.clone(), core_dir.join(target_name)));
        let mut out = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        let copied = std::io::copy(&mut (&mut entry).take(MAX_ENTRY + 1), &mut out).map_err(|e| e.to_string())?;
        if copied > MAX_ENTRY {
            return Err(format!("Файл {entry_name} в архиве слишком большой"));
        }
        out.sync_all().map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Заменяет файлы: старые → `*.bak`, новые на их место; при ошибке всё откатывается.
fn swap_in(staged: &[(PathBuf, PathBuf)]) -> Result<(), String> {
    let bak = |dst: &Path| dst.with_file_name(format!("{}.bak", dst.file_name().unwrap_or_default().to_string_lossy()));
    let mut done: Vec<(&PathBuf, bool)> = Vec::new();
    let mut failure = None;
    for (tmp, dst) in staged {
        let had_old = dst.exists();
        if had_old && let Err(e) = fs::rename(dst, bak(dst)) {
            failure = Some(format!("Не удалось заменить {} (ядро запущено?): {e}", dst.display()));
            break;
        }
        if let Err(e) = fs::rename(tmp, dst) {
            if had_old {
                let _ = fs::rename(bak(dst), dst);
            }
            failure = Some(format!("Не удалось заменить {}: {e}", dst.display()));
            break;
        }
        done.push((dst, had_old));
    }
    for (dst, had_old) in &done {
        if failure.is_some() {
            let _ = fs::remove_file(dst);
            if *had_old {
                let _ = fs::rename(bak(dst), dst);
            }
        } else if *had_old {
            // Старый exe может быть ещё занят — тогда .bak удалится при следующей установке.
            let _ = fs::remove_file(bak(dst));
        }
    }
    failure.map_or(Ok(()), Err)
}

/// Строка вида `SHA2-256= 1262...`.
pub fn parse_sha256_digest(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        let v = v.trim();
        (k.trim() == "SHA2-256" && v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit())).then(|| v.to_ascii_lowercase())
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swap_rolls_back_on_failure() {
        let d = std::env::temp_dir().join(format!("vc-swap-{}", crate::model::new_id()));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("a"), "old-a").unwrap();
        fs::write(d.join("b"), "old-b").unwrap();
        fs::write(d.join("a.new"), "new-a").unwrap();
        // b.new отсутствует — замена второго файла упадёт.
        let staged = vec![(d.join("a.new"), d.join("a")), (d.join("b.new"), d.join("b"))];
        assert!(swap_in(&staged).is_err());
        assert_eq!(fs::read_to_string(d.join("a")).unwrap(), "old-a");
        assert_eq!(fs::read_to_string(d.join("b")).unwrap(), "old-b");
        assert!(!d.join("a.bak").exists() && !d.join("b.bak").exists());
        fs::write(d.join("b.new"), "new-b").unwrap();
        fs::write(d.join("a.new"), "new-a").unwrap();
        swap_in(&staged).unwrap();
        assert_eq!(fs::read_to_string(d.join("a")).unwrap(), "new-a");
        assert_eq!(fs::read_to_string(d.join("b")).unwrap(), "new-b");
        assert!(!d.join("a.bak").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn digest_parsing() {
        let d = "MD5= 5d41\nSHA1= 6994\nSHA2-256= 1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d\nSHA2-512= bd07\n";
        assert_eq!(parse_sha256_digest(d).unwrap(), "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d");
        assert!(parse_sha256_digest("SHA2-256= xyz").is_none());
    }

    #[test]
    fn sha_hex() {
        assert_eq!(hex(&Sha256::digest(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn extract_real_release_zip() {
        // XRAY_TEST_ZIP=/path/Xray-windows-64.zip — проверка распаковки реального архива.
        let Ok(zip) = std::env::var("XRAY_TEST_ZIP") else { return };
        let dir = std::env::temp_dir().join(format!("vc-extract-{}", crate::model::new_id()));
        fs::create_dir_all(&dir).unwrap();
        extract(Path::new(&zip), &dir, &XRAY_FILES).unwrap();
        for f in ["xray.exe", "wintun.dll", "geoip.dat", "geosite.dat", "LICENSE-xray.txt"] {
            assert!(dir.join(f).exists(), "{f}");
        }
        assert!(!dir.join("xray.exe.new").exists());
        // В архиве Xray нет sing-box.exe — ошибка, ничего не заменено.
        assert!(extract(Path::new(&zip), &dir, &SINGBOX_FILES).is_err());
        assert!(!dir.join("sing-box.exe").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// SINGBOX_TEST_ZIP / MIHOMO_TEST_ZIP — распаковка реальных архивов для Windows.
    #[test]
    fn extract_other_cores() {
        for (var, kind, expect) in [
            ("SINGBOX_TEST_ZIP", CoreKind::SingBox, &["sing-box.exe", "libcronet.dll", "LICENSE-sing-box.txt"][..]),
            ("MIHOMO_TEST_ZIP", CoreKind::Mihomo, &["mihomo.exe"][..]),
        ] {
            let Ok(zip) = std::env::var(var) else { continue };
            let dir = std::env::temp_dir().join(format!("vc-extract-{}", crate::model::new_id()));
            fs::create_dir_all(&dir).unwrap();
            extract(Path::new(&zip), &dir, files(kind)).unwrap();
            for f in expect {
                assert!(dir.join(f).metadata().unwrap().len() > 0, "{f}");
            }
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn release_asset_parsing() {
        let (repo, m) = github_repo(CoreKind::SingBox).unwrap();
        let good = r#"{"tag_name":"v1.14.6","assets":[
            {"name":"sing-box-1.14.6-windows-amd64-legacy-windows-7.zip","browser_download_url":"https://github.com/SagerNet/sing-box/releases/download/v1.14.6/x.zip","digest":"sha256:00"},
            {"name":"sing-box-1.14.6-windows-amd64.zip","browser_download_url":"https://github.com/SagerNet/sing-box/releases/download/v1.14.6/sing-box-1.14.6-windows-amd64.zip","digest":"sha256:C298C9C295D320AC838AA284A36121CD6F1450FEB6768B56FA4ED59F0D24517B"}]}"#;
        let a = parse_release_asset(good, repo, m).unwrap();
        assert_eq!(a.sha256, "c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b");
        assert!(a.url.ends_with("sing-box-1.14.6-windows-amd64.zip"));
        let evil = good.replace("https://github.com/SagerNet/sing-box/releases/download/v1.14.6/sing-box", "https://evil.example/sing-box");
        assert!(parse_release_asset(&evil, repo, m).is_err());
        let no_digest = good.replace(r#","digest":"sha256:C298C9C295D320AC838AA284A36121CD6F1450FEB6768B56FA4ED59F0D24517B""#, "");
        assert!(parse_release_asset(&no_digest, repo, m).is_err());

        let (repo, m) = github_repo(CoreKind::Mihomo).unwrap();
        assert!(m("mihomo-windows-amd64-compatible-v1.19.34.zip"));
        assert!(!m("mihomo-windows-amd64-v1.19.34.zip"));
        assert!(!m("mihomo-windows-arm64-v1.19.34.zip"));
        assert_eq!(repo, "MetaCubeX/mihomo");
    }
}
