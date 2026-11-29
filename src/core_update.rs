//! Загрузка ядра xray-core с официальных релизов GitHub с проверкой SHA-256.

use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const ZIP_URL: &str = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip";
pub const DGST_URL: &str = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip.dgst";

/// Файлы, которые извлекаются из архива. wintun.dll нужен для режима TUN.
const FILES: [(&str, &str); 6] = [
    ("xray.exe", "xray.exe"),
    ("wintun.dll", "wintun.dll"),
    ("geoip.dat", "geoip.dat"),
    ("geosite.dat", "geosite.dat"),
    ("LICENSE", "LICENSE-xray.txt"),
    ("LICENSE-Wintun", "LICENSE-wintun.txt"),
];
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

/// Скачивает и устанавливает ядро в `core_dir`. Возвращает строку версии.
pub fn install(core_dir: &Path, progress: Arc<Progress>, via_proxy: Option<&str>) -> Result<String, String> {
    fs::create_dir_all(core_dir).map_err(|e| format!("Не удалось создать папку ядра: {e}"))?;
    let agent = crate::net::agent(Duration::from_secs(900), via_proxy)?;

    let dgst = agent
        .get(DGST_URL)
        .call()
        .map_err(|e| format!("Не удалось получить контрольную сумму: {}", crate::net::describe_error(&e)))?
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_string()
        .map_err(|e| crate::net::describe_error(&e))?;
    let expected = parse_sha256_digest(&dgst).ok_or("В файле контрольной суммы нет SHA2-256")?;

    let part = core_dir.join("download.part");
    let mut resp = agent.get(ZIP_URL).call().map_err(|e| format!("Не удалось скачать ядро: {}", crate::net::describe_error(&e)))?;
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
        if !actual.eq_ignore_ascii_case(&expected) {
            return Err("Контрольная сумма не совпала — файл повреждён или подменён. Установка отменена.".to_string());
        }
        extract(&part, core_dir)
    })();
    let _ = fs::remove_file(&part);
    result?;
    let xray = core_dir.join("xray.exe");
    crate::xray_process::version(&xray).ok_or_else(|| "Ядро установлено, но не запускается".to_string())
}

fn extract(zip_path: &Path, core_dir: &Path) -> Result<(), String> {
    let file = fs::File::open(zip_path).map_err(|e| e.to_string())?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("Архив повреждён: {e}"))?;
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
    for (entry_name, target_name) in FILES {
        let mut entry = match archive.by_name(entry_name) {
            Ok(e) => e,
            Err(_) if entry_name.starts_with("LICENSE") => continue,
            Err(_) => return Err(format!("В архиве нет файла {entry_name}")),
        };
        let tmp = core_dir.join(format!("{target_name}.new"));
        let mut out = fs::File::create(&tmp).map_err(|e| e.to_string())?;
        let copied = std::io::copy(&mut (&mut entry).take(MAX_ENTRY + 1), &mut out).map_err(|e| e.to_string())?;
        if copied > MAX_ENTRY {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Файл {entry_name} в архиве слишком большой"));
        }
        out.sync_all().map_err(|e| e.to_string())?;
        staged.push((tmp, core_dir.join(target_name)));
    }
    // Все файлы распакованы — только теперь заменяем старые.
    for (tmp, dst) in staged {
        if let Err(e) = fs::rename(&tmp, &dst) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("Не удалось заменить {} (ядро запущено?): {e}", dst.display()));
        }
    }
    Ok(())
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
        extract(Path::new(&zip), &dir).unwrap();
        for f in ["xray.exe", "wintun.dll", "geoip.dat", "geosite.dat", "LICENSE-xray.txt"] {
            assert!(dir.join(f).exists(), "{f}");
        }
        assert!(!dir.join("xray.exe.new").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
