//! Файловый журнал приложения с ротацией по размеру.
//!
//! Без фоновых потоков и буферов в памяти: каждая запись сразу уходит в файл.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const MAX_LOG_SIZE: u64 = 2 * 1024 * 1024;

struct Inner {
    path: PathBuf,
    file: Option<File>,
    size: u64,
}

pub struct FileLogger {
    inner: Mutex<Inner>,
}

static LOGGER: OnceLock<FileLogger> = OnceLock::new();

/// Инициализирует журнал (один раз за процесс) или переключает его на новый файл.
pub fn init(path: &Path) {
    if let Some(l) = LOGGER.get() {
        l.switch(path);
        return;
    }
    let logger = LOGGER.get_or_init(|| FileLogger { inner: Mutex::new(Inner { path: path.to_path_buf(), file: None, size: 0 }) });
    logger.switch(path);
    let _ = log::set_logger(logger);
    log::set_max_level(log::LevelFilter::Info);
}

impl FileLogger {
    fn switch(&self, path: &Path) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.path = path.to_path_buf();
        g.file = None;
        open(&mut g);
    }
}

fn open(g: &mut Inner) {
    if let Some(parent) = g.path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match OpenOptions::new().create(true).append(true).open(&g.path) {
        Ok(f) => {
            g.size = f.metadata().map(|m| m.len()).unwrap_or(0);
            g.file = Some(f);
        }
        Err(_) => g.file = None,
    }
}

fn rotate(g: &mut Inner) {
    g.file = None;
    let old = g.path.with_extension("log.1");
    let _ = fs::remove_file(&old);
    let _ = fs::rename(&g.path, &old);
    open(g);
}

impl log::Log for FileLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        // Свои записи (библиотека `vc` и программа `VC`) — от Info; логи зависимостей
        // (winit, wgpu, ureq…) — только ошибки, чтобы журнал не засорялся.
        let t = metadata.target();
        let own = ["vc", "VC"].iter().any(|p| t == *p || t.strip_prefix(p).is_some_and(|r| r.starts_with("::")));
        if own { metadata.level() <= log::Level::Info } else { metadata.level() <= log::Level::Error }
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let line = format!("{} [{}] {}\n", timestamp(), record.level(), record.args());
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.size > MAX_LOG_SIZE {
            rotate(&mut g);
        }
        if let Some(f) = g.file.as_mut()
            && f.write_all(line.as_bytes()).is_ok()
        {
            g.size += line.len() as u64;
        }
    }

    fn flush(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(f) = g.file.as_mut() {
            let _ = f.flush();
        }
    }
}

/// UTC-время без внешних зависимостей: `2026-11-29 06:30:00Z`.
pub fn timestamp() -> String {
    let secs = crate::model::unix_now();
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z", rem / 3600, (rem / 60) % 60, rem % 60)
}

/// Дата по числу дней от 1970-01-01 (алгоритм Howard Hinnant).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_421), (2025, 11, 29));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }
}
