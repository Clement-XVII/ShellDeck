//! Cœur métier de ShellDeck.
//!
//! Ce crate ne dépend d'aucune technologie d'interface (ni Tauri, ni API Windows) afin
//! de rester portable Linux/macOS. L'application de bureau (`src-tauri`) n'est qu'une
//! fine couche d'adaptation au-dessus.

pub mod ad;
pub mod anchor;
pub mod agent;
pub mod agentlink;
pub mod audit;
pub mod backup;
pub mod cli;
pub mod configs;
pub mod csv_import;
pub mod drift;
pub mod error;
pub mod factors;
pub mod facts;
pub mod fsutil;
pub mod history;
pub mod importers;
pub mod inventory;
pub mod keydeploy;
pub mod known_hosts;
pub mod local_fs;
pub mod livestats;
pub mod localshell;
pub mod mass;
pub mod laps;
pub mod remote;
pub mod remotefs;
pub mod model;
pub mod monitor;
pub mod netscan;
pub mod rawterm;
pub mod recording;
pub mod redact;
pub mod session;

pub mod sftp;
pub mod ssh;
pub mod templates;
pub mod textdec;
pub mod unlock;
pub mod vault;
pub mod wol;
pub mod winrm;
pub mod wu;

pub use error::{CoreError, Result};
