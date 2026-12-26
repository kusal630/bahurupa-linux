//! Core building blocks of Bahurupa (Rust edition).
//!
//! Everything in this crate is synchronous, std-thread based and dependency-light
//! so the daemon stays small in memory while still offering encrypted DNS,
//! per-app firewalling, a transparent proxy and a Fortinet-bypass profile.

pub mod activity;
pub mod blocklists;
pub mod bypass;
pub mod client;
pub mod config;
pub mod dns;
pub mod firewall;
pub mod geo;
pub mod http_client;
pub mod procfs;
pub mod proxy;
pub mod util;
pub mod wireguard;

pub use activity::Activity;
pub use bypass::BypassManager;
pub use config::{ConfigData, ConfigStore};
pub use geo::Geo;
