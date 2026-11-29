//! Системный прокси Windows (WinINet, HKCU\...\Internet Settings).
//!
//! Перед изменением исходные значения сохраняются в файл. Если VC аварийно
//! завершится, при следующем запуске настройки будут восстановлены из файла —
//! пользователь не останется без интернета из-за «мёртвого» прокси.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct ProxyBackup {
    pub enable: u32,
    pub server: Option<String>,
    pub override_list: Option<String>,
    pub auto_config_url: Option<String>,
}

pub fn bypass_list(bypass_lan: bool, bypass_domains: &[String]) -> String {
    let mut list = vec!["localhost".to_string(), "127.*".to_string(), "[::1]".to_string()];
    if bypass_lan {
        list.extend(["10.*", "192.168.*", "169.254.*"].into_iter().map(str::to_string));
        list.extend([
            "172.16.*", "172.17.*", "172.18.*", "172.19.*", "172.20.*", "172.21.*", "172.22.*", "172.23.*",
            "172.24.*", "172.25.*", "172.26.*", "172.27.*", "172.28.*", "172.29.*", "172.30.*", "172.31.*",
        ].into_iter().map(str::to_string));
    }
    for domain in bypass_domains {
        if let Some(domain) = crate::model::normalize_bypass_domain(domain) {
            list.push(domain.clone());
            list.push(format!("*.{domain}"));
        }
    }
    list.push("<local>".into());
    list.join(";")
}

#[cfg(windows)]
mod imp {
    use super::ProxyBackup;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use windows_sys::Win32::Networking::WinInet::{INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW};

    const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    fn key() -> Result<RegKey, String> {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(KEY, KEY_READ | KEY_WRITE)
            .map_err(|e| format!("Нет доступа к настройкам прокси: {e}"))
    }

    pub fn read() -> Result<ProxyBackup, String> {
        let k = key()?;
        Ok(ProxyBackup {
            enable: k.get_value::<u32, _>("ProxyEnable").unwrap_or(0),
            server: k.get_value::<String, _>("ProxyServer").ok(),
            override_list: k.get_value::<String, _>("ProxyOverride").ok(),
            auto_config_url: k.get_value::<String, _>("AutoConfigURL").ok(),
        })
    }

    fn set_opt(k: &RegKey, name: &str, v: &Option<String>) -> Result<(), String> {
        match v {
            Some(s) => k.set_value(name, s).map_err(|e| e.to_string()),
            None => match k.delete_value(name) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            },
        }
    }

    pub fn write(b: &ProxyBackup) -> Result<(), String> {
        let k = key()?;
        k.set_value("ProxyEnable", &b.enable).map_err(|e| e.to_string())?;
        set_opt(&k, "ProxyServer", &b.server)?;
        set_opt(&k, "ProxyOverride", &b.override_list)?;
        set_opt(&k, "AutoConfigURL", &b.auto_config_url)?;
        notify();
        Ok(())
    }

    /// Сообщает браузерам и WinINet, что настройки изменились.
    fn notify() {
        unsafe {
            InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null(), 0);
            InternetSetOptionW(std::ptr::null(), INTERNET_OPTION_REFRESH, std::ptr::null(), 0);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::ProxyBackup;
    pub fn read() -> Result<ProxyBackup, String> {
        Err("Системный прокси настраивается только в Windows".into())
    }
    pub fn write(_b: &ProxyBackup) -> Result<(), String> {
        Err("Системный прокси настраивается только в Windows".into())
    }
}

/// Включает системный прокси на `127.0.0.1:http_port`.
pub fn apply(http_port: u16, bypass_lan: bool, bypass_domains: &[String], backup_path: &Path) -> Result<(), String> {
    // Если резервная копия уже есть (прошлый сеанс не успел восстановить), не
    // перезаписываем её нашими же значениями — иначе исходные настройки потеряются.
    if !backup_path.exists() {
        let current = imp::read()?;
        crate::storage::write_json_atomic(backup_path, &current).map_err(|e| format!("Не удалось сохранить резервную копию прокси: {e}"))?;
    }
    imp::write(&ProxyBackup {
        enable: 1,
        server: Some(format!("127.0.0.1:{http_port}")),
        override_list: Some(bypass_list(bypass_lan, bypass_domains)),
        auto_config_url: None,
    })
}

/// Возвращает исходные настройки прокси. Ничего не делает, если копии нет.
pub fn restore(backup_path: &Path) -> Result<bool, String> {
    let Some(backup) = crate::storage::read_json::<ProxyBackup>(backup_path) else {
        return Ok(false);
    };
    imp::write(&backup)?;
    let _ = std::fs::remove_file(backup_path);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypass_contains_local() {
        assert!(bypass_list(false, &[]).ends_with("<local>"));
        assert!(bypass_list(true, &[]).contains("192.168.*"));
        assert!(!bypass_list(false, &[]).contains("192.168.*"));
        assert!(bypass_list(false, &["example.com".into()]).contains("example.com;*.example.com"));
        assert!(!bypass_list(false, &["example.com;evil.org".into()]).contains("evil.org"));
    }

    #[test]
    fn restore_without_backup_is_noop() {
        let p = std::env::temp_dir().join(format!("vc-nobackup-{}.json", crate::model::new_id()));
        assert_eq!(restore(&p), Ok(false));
    }
}
