//! VC — VPNClient: логика клиента без графического интерфейса.
//!
//! Интерфейс (egui) живёт в `src/main.rs` и модулях `src/gui/`; всё, что можно
//! проверить автоматически, вынесено сюда и покрыто модульными тестами.

pub mod connect;
pub mod core_update;
pub mod geoip;
pub mod logger;
pub mod model;
pub mod net;
pub mod ping;
pub mod platform;
pub mod procs;
pub mod self_update;
pub mod storage;
pub mod subscription;
pub mod sysproxy;
pub mod uri;
pub mod worldmap;
pub mod xray_config;
pub mod xray_process;
