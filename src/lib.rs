//! VC — VPNClient: логика клиента без графического интерфейса.
//!
//! Интерфейс (egui) живёт в `src/main.rs` и модулях `src/gui/`; всё, что можно
//! проверить автоматически, вынесено сюда и покрыто модульными тестами.

pub mod amneziawg;
pub mod connect;
pub mod core_install;
pub mod core_process;
pub mod cores;
pub mod geoip;
pub mod logger;
pub mod mihomo_config;
pub mod model;
pub mod net;
pub mod ping;
pub mod platform;
pub mod probe;
pub mod procs;
pub mod self_update;
pub mod singbox_config;
pub mod storage;
pub mod subscription;
pub mod traffic;
pub mod sysproxy;
pub mod uri;
pub mod worldmap;
pub mod xray_config;
