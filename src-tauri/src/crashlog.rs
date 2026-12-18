//! Journal de l'application sur disque et capture des plantages.
//!
//! - Tout ce qui passe par `tracing` est écrit dans `shelldeck.log` (en plus de la sortie
//!   d'erreur), avec rotation (3 fichiers de 5 Mo).
//! - Une panique Rust est consignée avec son message, son emplacement et la pile d'appels.
//! - Sous Windows, une exception native non gérée (violation d'accès, dépassement de pile…)
//!   est consignée avec son code, son adresse et le module fautif, avant que Windows ne ferme
//!   le programme.
//!
//! Emplacement : `data\logs\` à côté de l'exécutable en mode portable ; sinon
//! `%LOCALAPPDATA%\local.shelldeck.app\logs\` (Windows) ou `~/.local/state/shelldeck/logs/`.
//! Le journal ne contient aucun secret : les messages `tracing` de ShellDeck n'en écrivent pas.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const FILE_NAME: &str = "shelldeck.log";
const MAX_BYTES: u64 = 5 * 1024 * 1024;
const KEEP: usize = 3;

static LOG_DIR: OnceLock<PathBuf> = OnceLock::new();
static CRASH_FILE: OnceLock<Mutex<Option<File>>> = OnceLock::new();

/// Dossier des journaux (créé au besoin).
pub fn log_dir() -> PathBuf {
    LOG_DIR
        .get_or_init(|| {
            let exe_dir = std::env::current_exe().ok().and_then(|e| e.parent().map(PathBuf::from));
            let dir = match exe_dir {
                Some(d) if d.join("shelldeck.portable").exists() => d.join("data").join("logs"),
                _ => platform_log_dir(),
            };
            let _ = std::fs::create_dir_all(&dir);
            dir
        })
        .clone()
}

fn platform_log_dir() -> PathBuf {
    if cfg!(windows) {
        if let Ok(a) = std::env::var("LOCALAPPDATA") {
            return PathBuf::from(a).join("local.shelldeck.app").join("logs");
        }
    }
    if let Ok(x) = std::env::var("XDG_STATE_HOME") {
        return PathBuf::from(x).join("shelldeck").join("logs");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/state/shelldeck/logs")
}

/// Fait tourner les fichiers si le journal courant dépasse la taille maximale.
fn rotate(dir: &Path) {
    let cur = dir.join(FILE_NAME);
    if std::fs::metadata(&cur).map(|m| m.len() < MAX_BYTES).unwrap_or(true) {
        return;
    }
    for i in (1..KEEP).rev() {
        let from = dir.join(format!("{FILE_NAME}.{i}"));
        let to = dir.join(format!("{FILE_NAME}.{}", i + 1));
        let _ = std::fs::rename(&from, &to);
    }
    let _ = std::fs::rename(&cur, dir.join(format!("{FILE_NAME}.1")));
}

fn open_log() -> Option<File> {
    let dir = log_dir();
    rotate(&dir);
    OpenOptions::new().create(true).append(true).open(dir.join(FILE_NAME)).ok()
}

/// Écrit directement une ligne dans le journal (sans passer par `tracing`) : utilisé par les
/// gestionnaires de plantage, quand l'état du programme n'est plus fiable.
fn crash_write(text: &str) {
    let cell = CRASH_FILE.get_or_init(|| Mutex::new(open_log()));
    // Verrou empoisonné : on écrit quand même (c'est justement le cas d'un plantage).
    let mut guard = match cell.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if let Some(f) = guard.as_mut() {
        let _ = writeln!(f, "{} {text}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"));
        let _ = f.flush();
    }
}

/// Initialise `tracing` (sortie d'erreur + fichier) et les gestionnaires de plantage.
/// À appeler en tout premier dans `run()`.
pub fn init() {
    start_watchdog();
    use tracing_subscriber::fmt::writer::MakeWriterExt;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,russh=warn".into());
    match open_log() {
        Some(file) => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(std::io::stderr.and(Mutex::new(file)))
                .init();
        }
        None => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
    }
    install_panic_hook();
    #[cfg(windows)]
    win::install();
    tracing::info!(
        "ShellDeck {} démarré ({} {}, {}) — journal : {}",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        if crate::is_portable() { "portable" } else { "installé" },
        log_dir().join(FILE_NAME).display()
    );
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<sans nom>");
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "?".into());
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "(message non textuel)".into());
        let bt = std::backtrace::Backtrace::force_capture();
        crash_write(&format!(
            "PANIQUE dans le fil « {name} » à {location} : {msg}\nPile d'appels :\n{bt}"
        ));
        previous(info);
    }));
}

#[cfg(windows)]
mod win {
    use super::crash_write;
    use windows_sys::Win32::Foundation::{EXCEPTION_ACCESS_VIOLATION, EXCEPTION_STACK_OVERFLOW, HMODULE};
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetUnhandledExceptionFilter, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    };

    pub fn install() {
        // SAFETY : enregistrement d'une fonction `extern "system"` de durée de vie statique.
        unsafe {
            SetUnhandledExceptionFilter(Some(filter));
        }
    }

    fn module_of(addr: usize) -> String {
        let mut module: HMODULE = std::ptr::null_mut();
        // SAFETY : l'adresse n'est pas déréférencée ; on demande seulement quel module la contient.
        let ok = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                addr as *const u16,
                &mut module,
            )
        };
        if ok == 0 || module.is_null() {
            return "module inconnu".into();
        }
        let mut buf = [0u16; 520];
        // SAFETY : tampon local de taille connue.
        let n = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) } as usize;
        let path = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
        format!("{path} + 0x{:x}", addr.wrapping_sub(module as usize))
    }

    unsafe extern "system" fn filter(info: *const EXCEPTION_POINTERS) -> i32 {
        // SAFETY : pointeur fourni par Windows pour la durée de l'appel.
        let (code, addr) = unsafe {
            match info.as_ref().and_then(|p| p.ExceptionRecord.as_ref()) {
                Some(r) => (r.ExceptionCode, r.ExceptionAddress as usize),
                None => (0, 0),
            }
        };
        let kind = match code {
            EXCEPTION_ACCESS_VIOLATION => " (violation d'accès)",
            EXCEPTION_STACK_OVERFLOW => " (dépassement de pile)",
            _ => "",
        };
        crash_write(&format!(
            "PLANTAGE NATIF : exception 0x{:08X}{kind} à 0x{addr:x} dans {} (fil {:?})",
            code as u32,
            module_of(addr),
            std::thread::current().name()
        ));
        EXCEPTION_CONTINUE_SEARCH
    }
}

/// Ouvre le dossier des journaux dans l'explorateur de fichiers.
#[tauri::command]
pub fn logs_open_dir() -> Result<String, String> {
    let dir = log_dir();
    let opener = if cfg!(windows) { "explorer" } else { "xdg-open" };
    std::process::Command::new(opener)
        .arg(&dir)
        .spawn()
        .map_err(|e| format!("ouverture du dossier impossible : {e}"))?;
    Ok(dir.display().to_string())
}

// ───────────────────────── Commandes lentes ou bloquées ─────────────────────────

/// Commandes de l'interface en cours d'exécution (nom, début, déjà signalée).
type Inflight = Mutex<std::collections::HashMap<u64, (String, std::time::Instant, bool)>>;
static INFLIGHT: OnceLock<Inflight> = OnceLock::new();
static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
const SLOW: std::time::Duration = std::time::Duration::from_secs(2);
const STUCK: std::time::Duration = std::time::Duration::from_secs(10);

fn inflight() -> &'static Inflight {
    INFLIGHT.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// Suivi d'une commande pendant sa partie synchrone (celle qui occupe le fil principal pour une
/// commande non asynchrone). Une commande lente est consignée à sa fin ; une commande bloquée l'est
/// par le chien de garde, même si elle ne se termine jamais.
pub struct Tracked(u64);

pub fn track(cmd: &str) -> Tracked {
    let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if let Ok(mut m) = inflight().lock() {
        m.insert(id, (cmd.to_string(), std::time::Instant::now(), false));
    }
    Tracked(id)
}

impl Drop for Tracked {
    fn drop(&mut self) {
        let Some((cmd, start, _)) = inflight().lock().ok().and_then(|mut m| m.remove(&self.0)) else { return };
        let d = start.elapsed();
        if d >= SLOW {
            tracing::warn!("commande « {cmd} » lente : {} ms", d.as_millis());
        }
    }
}

fn start_watchdog() {
    let _ = std::thread::Builder::new().name("chien-de-garde".into()).spawn(|| loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        let Ok(mut m) = inflight().lock() else { continue };
        for (cmd, start, reported) in m.values_mut() {
            if !*reported && start.elapsed() >= STUCK {
                *reported = true;
                tracing::error!("commande « {cmd} » bloquée depuis {} s : l'interface ne répond plus", start.elapsed().as_secs());
            }
        }
    });
}
