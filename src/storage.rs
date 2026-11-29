//! Расположение и сохранение данных.
//!
//! Схема: в `%APPDATA%\VC-VPNClient\location.json` хранится только путь к папке
//! данных, выбранной пользователем (например `D:\VC`). Всё остальное — настройки,
//! серверы, журналы ошибок, ядро xray — лежит в этой папке.

use crate::model::{Profiles, Settings};
use serde::{Deserialize, Serialize};
use std::fs;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
static WINDOWS_FILE_REPLACE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub const APP_DIR_NAME: &str = "VC-VPNClient";

#[derive(Clone, Debug)]
pub struct Paths {
    /// Постоянная служебная папка (%APPDATA%\VC-VPNClient).
    pub bootstrap_dir: PathBuf,
    /// Папка данных, выбранная пользователем.
    pub data_dir: PathBuf,
}

#[derive(Serialize, Deserialize, Default)]
struct Location {
    data_dir: Option<PathBuf>,
}

pub fn default_bootstrap_dir() -> PathBuf {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join(APP_DIR_NAME);
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".config").join(APP_DIR_NAME);
    }
    std::env::temp_dir().join(APP_DIR_NAME)
}

impl Paths {
    /// Определяет папку данных. Если сохранённая папка недоступна (например,
    /// отключён диск D:), используется служебная папка и возвращается предупреждение.
    pub fn resolve(bootstrap_dir: PathBuf) -> (Paths, Option<String>) {
        let loc: Location = read_json(&bootstrap_dir.join("location.json")).unwrap_or_default();
        let mut warning = None;
        let data_dir = match loc.data_dir {
            Some(dir) => match fs::create_dir_all(&dir) {
                Ok(()) => dir,
                Err(e) => {
                    warning = Some(format!(
                        "Папка данных {} недоступна ({e}). Временно используется {}.",
                        dir.display(),
                        bootstrap_dir.display()
                    ));
                    bootstrap_dir.clone()
                }
            },
            None => bootstrap_dir.clone(),
        };
        (Paths { bootstrap_dir, data_dir }, warning)
    }

    pub fn settings_file(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }
    pub fn profiles_file(&self) -> PathBuf {
        self.data_dir.join("profiles.json")
    }
    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }
    pub fn app_log(&self) -> PathBuf {
        self.logs_dir().join("vc.log")
    }
    pub fn core_log(&self) -> PathBuf {
        self.logs_dir().join("core.log")
    }
    pub fn core_dir(&self) -> PathBuf {
        self.data_dir.join("core")
    }
    pub fn runtime_dir(&self) -> PathBuf {
        self.data_dir.join("runtime")
    }
    /// Резервная копия системного прокси хранится в служебной папке, а не в папке
    /// данных: она должна найтись даже если диск с данными отключили.
    pub fn proxy_backup_file(&self) -> PathBuf {
        self.bootstrap_dir.join("proxy_backup.json")
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.bootstrap_dir)?;
        fs::create_dir_all(self.logs_dir())?;
        fs::create_dir_all(self.core_dir())?;
        fs::create_dir_all(self.runtime_dir())?;
        Ok(())
    }

    pub fn load_settings(&self) -> Settings {
        let mut s: Settings = read_json(&self.settings_file()).unwrap_or_default();
        s.sanitize();
        s
    }

    pub fn save_settings(&self, s: &Settings) -> std::io::Result<()> {
        write_json_atomic(&self.settings_file(), s)
    }

    pub fn load_profiles(&self) -> Profiles {
        read_json(&self.profiles_file()).unwrap_or_default()
    }

    pub fn save_profiles(&self, p: &Profiles) -> std::io::Result<()> {
        write_json_atomic(&self.profiles_file(), p)
    }

    /// Переносит данные в новую папку: копирует настройки, серверы и ядро,
    /// затем записывает новый путь. Старые файлы не удаляются — это безопасно
    /// при ошибке на середине и позволяет пользователю вернуться.
    ///
    /// `keep_existing`: если в новой папке уже есть данные VC, они используются
    /// как есть (настройки и серверы не перезаписываются).
    pub fn relocate(&self, new_dir: &Path, keep_existing: bool) -> Result<Paths, String> {
        if same_path(new_dir, &self.data_dir) {
            return Ok(self.clone());
        }
        let inside = |p: PathBuf| path_key(new_dir).starts_with(&path_key(&p));
        if inside(self.core_dir()) || inside(self.logs_dir()) || inside(self.runtime_dir()) {
            return Err("Нельзя выбрать служебную подпапку текущей папки данных".into());
        }
        let target = Paths { bootstrap_dir: self.bootstrap_dir.clone(), data_dir: new_dir.to_path_buf() };
        target.ensure_dirs().map_err(|e| format!("Не удалось создать папку: {e}"))?;
        // Проверяем право записи заранее, чтобы не записать путь к папке «только для чтения».
        let probe = new_dir.join(".vc-write-test");
        fs::write(&probe, b"ok").map_err(|e| format!("Нет доступа на запись в папку: {e}"))?;
        let _ = fs::remove_file(&probe);

        for file in ["settings.json", "profiles.json"] {
            let src = self.data_dir.join(file);
            if keep_existing && new_dir.join(file).exists() {
                continue;
            }
            if src.exists() {
                fs::copy(&src, new_dir.join(file)).map_err(|e| format!("Не удалось скопировать {file}: {e}"))?;
            }
        }
        copy_dir_files(&self.core_dir(), &target.core_dir()).map_err(|e| format!("Не удалось скопировать ядро xray: {e}"))?;
        write_json_atomic(&self.bootstrap_dir.join("location.json"), &Location { data_dir: Some(new_dir.to_path_buf()) })
            .map_err(|e| format!("Не удалось сохранить путь: {e}"))?;
        Ok(target)
    }
}

/// Есть ли в папке данные VC (настройки или список серверов).
pub fn has_vc_data(dir: &Path) -> bool {
    dir.join("profiles.json").is_file() || dir.join("settings.json").is_file()
}

/// Ключ для сравнения путей: в Windows регистр букв и вид разделителей не важны.
fn path_key(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let s = s.trim_end_matches('\\').to_string();
    if cfg!(windows) { s.to_lowercase() + "\\" } else { p.to_string_lossy().trim_end_matches('/').to_string() + "/" }
}

fn same_path(a: &Path, b: &Path) -> bool {
    path_key(a) == path_key(b)
}

fn copy_dir_files(src: &Path, dst: &Path) -> std::io::Result<()> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            fs::copy(entry.path(), dst.join(entry.file_name()))?;
        }
    }
    Ok(())
}

pub fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let bytes = fs::read(path).ok()?;
    match serde_json::from_slice(&bytes) {
        Ok(v) => Some(v),
        Err(e) => {
            // Повреждённый файл не перезаписываем молча — сохраняем копию для восстановления.
            let backup = path.with_extension("json.broken");
            let _ = fs::copy(path, &backup);
            log::error!("Файл {} повреждён ({e}); копия сохранена в {}", path.display(), backup.display());
            None
        }
    }
}

/// Атомарная запись: временный файл + fsync + rename. При сбое питания
/// остаётся либо старая, либо новая версия, но не обрезанный файл.
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let data = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    write_atomic(path, &data)
}

pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }

    // Уникальное имя исключает гонку двух одновременных сохранений одного файла.
    let file_name = path.file_name().unwrap_or(std::ffi::OsStr::new("data")).to_string_lossy();
    let mut temporary = None;
    for _ in 0..64 {
        let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!(".{file_name}.{}.{sequence}.tmp", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(file) => {
                temporary = Some((candidate, file));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }

    let (temporary_path, mut file) = temporary.ok_or_else(|| {
        io::Error::new(io::ErrorKind::AlreadyExists, "Не удалось создать уникальный временный файл")
    })?;

    let write_result = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temporary_path);
        return Err(error);
    }

    if let Err(error) = replace_file_atomically(&temporary_path, path) {
        let _ = fs::remove_file(&temporary_path);
        return Err(error);
    }

    Ok(())
}

#[cfg(windows)]
fn replace_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    // Windows может вернуть ERROR_ACCESS_DENIED, если параллельные потоки
    // одновременно заменяют один и тот же целевой файл.
    let _replace_guard = WINDOWS_FILE_REPLACE_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let source: Vec<u16> = source.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let destination: Vec<u16> = destination.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    let succeeded = unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), flags) };
    if succeeded == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    fs::rename(source, destination)
}

/// Последние `max_bytes` байт текстового файла (для просмотра журналов).
pub fn tail_file(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.read_to_end(&mut buf)?;
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        // Отрезаем неполную первую строку.
        if let Some(pos) = text.find('\n') {
            text.drain(..=pos);
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Server, Settings};

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vc-test-{tag}-{}", crate::model::new_id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn atomic_write_replaces_existing_file() {
        let directory = tmpdir("atomic-replace");
        let path = directory.join("settings.json");

        write_atomic(&path, br#"{"version":1}"#).unwrap();
        write_atomic(&path, br#"{"version":2}"#).unwrap();

        assert_eq!(fs::read(&path).unwrap(), br#"{"version":2}"#);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn concurrent_atomic_writes_use_independent_temporary_files() {
        let directory = tmpdir("atomic-concurrent");
        let path = directory.join("profiles.json");
        let workers: Vec<_> = (0..8)
            .map(|index| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let content = format!("worker-{index}-{}", "x".repeat(4096));
                    write_atomic(&path, content.as_bytes()).unwrap();
                    content
                })
            })
            .collect();

        let results: Vec<_> = workers.into_iter().map(|worker| worker.join().unwrap()).collect();
        let actual = fs::read_to_string(&path).unwrap();
        assert!(results.iter().any(|expected| expected == &actual));
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn roundtrip_and_relocate() {
        let boot = tmpdir("boot");
        let (paths, warn) = Paths::resolve(boot.clone());
        assert!(warn.is_none());
        paths.ensure_dirs().unwrap();
        let mut p = Profiles::default();
        p.add_manual_server(Server { share_link: "x".into(), ..Default::default() });
        paths.save_profiles(&p).unwrap();
        let s = Settings { socks_port: 2000, ..Default::default() };
        paths.save_settings(&s).unwrap();
        fs::write(paths.core_dir().join("xray.exe"), b"bin").unwrap();

        let newdir = tmpdir("data");
        let moved = paths.relocate(&newdir, false).unwrap();
        assert_eq!(moved.load_profiles().servers.len(), 1);
        assert_eq!(moved.load_settings().socks_port, 2000);
        assert!(moved.core_dir().join("xray.exe").exists());
        let (again, _) = Paths::resolve(boot.clone());
        assert_eq!(again.data_dir, newdir);
        // старые данные не удалены
        assert!(paths.profiles_file().exists());
        let _ = fs::remove_dir_all(&boot);
        let _ = fs::remove_dir_all(&newdir);
    }

    #[test]
    fn relocate_keeps_existing_data_when_asked() {
        let boot = tmpdir("boot2");
        let (paths, _) = Paths::resolve(boot.clone());
        paths.ensure_dirs().unwrap();
        paths.save_settings(&Settings { socks_port: 2000, ..Default::default() }).unwrap();
        let other = tmpdir("other");
        let existing = Paths { bootstrap_dir: boot.clone(), data_dir: other.clone() };
        existing.save_settings(&Settings { socks_port: 3000, ..Default::default() }).unwrap();
        assert!(has_vc_data(&other));
        let moved = paths.relocate(&other, true).unwrap();
        assert_eq!(moved.load_settings().socks_port, 3000);
        let moved = paths.relocate(&other, false).unwrap();
        assert_eq!(moved.load_settings().socks_port, 2000);
        // Служебная подпапка текущих данных недопустима.
        assert!(paths.relocate(&paths.logs_dir(), false).is_err());
        let _ = fs::remove_dir_all(&boot);
        let _ = fs::remove_dir_all(&other);
    }

    #[test]
    fn broken_file_is_backed_up_not_lost() {
        let d = tmpdir("broken");
        let f = d.join("profiles.json");
        fs::write(&f, b"{not json").unwrap();
        let v: Option<Profiles> = read_json(&f);
        assert!(v.is_none());
        assert!(d.join("profiles.json.broken").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn tail_cuts_partial_line() {
        let d = tmpdir("tail");
        let f = d.join("a.log");
        fs::write(&f, "line1\nline2\nline3\n").unwrap();
        assert_eq!(tail_file(&f, 8).unwrap(), "line3\n");
        assert_eq!(tail_file(&f, 1000).unwrap(), "line1\nline2\nline3\n");
        let _ = fs::remove_dir_all(&d);
    }
}
