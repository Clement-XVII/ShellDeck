//! `shelldeck-cli` : ShellDeck sans interface (F17).
//!
//! Lance une action de masse ou une sauvegarde de configuration depuis le Planificateur de tâches
//! (ou cron), en réutilisant l'inventaire, le coffre, les clés d'hôte et le journal de l'application.
//!
//! Déverrouillage du coffre, du plus sûr au plus pratique :
//! 1. `--vault-prompt` : saisie masquée à l'invite (exécution manuelle) ;
//! 2. mot de passe mémorisé par `unlock-setup`, chiffré DPAPI (même compte Windows, même poste) ;
//!    refusé quand l'application exige la double authentification au déverrouillage : il faut alors
//!    `--vault-prompt`, qui demande ensuite un code TOTP ou de secours ;
//! 3. aucun : seuls les hôtes sans secret du coffre (agent SSH…) sont joignables.
//!
//! Le mot de passe maître n'est jamais lu depuis la ligne de commande ni une variable
//! d'environnement (visibles par d'autres processus) et n'est jamais écrit en clair.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand, ValueEnum};
use shelldeck_core::audit::AuditLog;
use shelldeck_core::history::History;
use shelldeck_core::inventory::Inventory;
use shelldeck_core::known_hosts::KnownHosts;
use shelldeck_core::mass::{self, MassAction, MassContext, MassEvent};
use shelldeck_core::ssh::exec::Interpreter;
use shelldeck_core::vault::Vault;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "shelldeck-cli", version, about = "ShellDeck sans interface : actions de masse et sauvegardes planifiées")]
struct Cli {
    /// Dossier de données (par défaut : celui de l'application, mode portable compris).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Page de code des sorties Windows non UTF-8 (437, 850, 852, 866…). Par défaut : celle de ce poste.
    #[arg(long, global = true)]
    oem_codepage: Option<u16>,
    /// Demander le mot de passe maître à l'invite (saisie masquée).
    #[arg(long, global = true)]
    vault_prompt: bool,
    /// Sortie JSON (un événement par ligne) pour les outils de supervision.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum Interp {
    Raw,
    Pwsh,
    Powershell,
}

#[derive(Subcommand)]
enum Cmd {
    /// Liste les hôtes (filtrés par --select).
    Hosts {
        #[arg(long, default_value = "all")]
        select: String,
    },
    /// Exécute une commande ou un script sur les hôtes sélectionnés.
    Run {
        /// Sélection : all, folder:Nom, tag:x, nom ou adresse (séparés par des virgules).
        #[arg(long)]
        select: String,
        /// Commande à exécuter.
        #[arg(long, conflicts_with = "script_file")]
        command: Option<String>,
        /// Fichier de script à exécuter (lu localement, transmis via l'entrée standard SSH).
        #[arg(long)]
        script_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "pwsh")]
        interp: Interp,
        /// Délai maximum par hôte (secondes).
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Simulation PowerShell (-WhatIf).
        #[arg(long)]
        what_if: bool,
        #[command(flatten)]
        common: Common,
    },
    /// Sauvegarde la configuration des équipements réseau sélectionnés (historique versionné).
    ConfigBackup {
        #[arg(long)]
        select: String,
        #[command(flatten)]
        common: Common,
    },
    /// Collecte l'inventaire matériel / logiciel (faits) des hôtes sélectionnés.
    Collect {
        #[arg(long)]
        select: String,
        #[command(flatten)]
        common: Common,
    },
    /// Mémorise le mot de passe maître chiffré par DPAPI (Windows, compte courant uniquement).
    UnlockSetup,
    /// Supprime le mot de passe mémorisé.
    UnlockRemove,
    /// Vérifie l'intégrité du journal d'audit.
    AuditVerify,
}

#[derive(clap::Args)]
struct Common {
    /// Connexions simultanées maximum.
    #[arg(long, default_value_t = 8)]
    parallel: usize,
    /// Arrêt après N échecs d'authentification consécutifs (0 = jamais).
    #[arg(long, default_value_t = 3)]
    max_auth_failures: usize,
    /// Accepter (et mémoriser) les clés d'hôte inconnues. Déconseillé : préférez une première
    /// connexion depuis l'application.
    #[arg(long)]
    trust_unknown: bool,
}

/// Même logique que l'application : `shelldeck.portable` à côté de l'exécutable → `data\`,
/// sinon le dossier de données de l'application.
fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::current_exe().ok().and_then(|e| e.parent().map(PathBuf::from)) {
        if dir.join("shelldeck.portable").exists() {
            return dir.join("data");
        }
    }
    const ID: &str = "local.shelldeck.app";
    if cfg!(windows) {
        if let Ok(a) = std::env::var("APPDATA") {
            return PathBuf::from(a).join(ID);
        }
    }
    if let Ok(x) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(x).join(ID);
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".local/share").join(ID)
}

/// C6 : tant que le pont agent est actif dans l'application (témoin `agent-bridge.enabled`), la CLI
/// refuse de mémoriser le mot de passe maître et d'ouvrir le coffre pour une action de masse.
/// Garde indicative (le témoin peut être supprimé par un processus du même compte) : elle évite
/// qu'un agent connecté au pont obtienne par la CLI ce que le pont lui refuse.
fn agent_bridge_guard(dir: &std::path::Path, cmd: &Cmd) -> Result<(), String> {
    let uses_vault = matches!(cmd, Cmd::UnlockSetup | Cmd::Run { .. } | Cmd::ConfigBackup { .. } | Cmd::Collect { .. });
    if uses_vault && shelldeck_core::agent::bridge_marker_present(dir) {
        return Err("le pont « Agent IA » est actif dans ShellDeck : unlock-setup et les actions de masse de la CLI sont \
                    refusés tant qu'il l'est (coupez le pont dans l'onglet Agent, ou utilisez un compte de service et un \
                    --data-dir dédié, voir packaging/CLI.md)"
            .into());
    }
    Ok(())
}

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("Erreur : {msg}");
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(cp) = cli.oem_codepage {
        if let Err(e) = shelldeck_core::textdec::set_oem_codepage(cp) {
            return fail(e);
        }
    }
    let dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
    if !dir.join("inventory.json").exists() && !matches!(cli.cmd, Cmd::UnlockRemove) {
        return fail(format!("aucun inventaire dans {} (utilisez --data-dir)", dir.display()));
    }
    let inv = match Inventory::load(dir.join("inventory.json")) {
        Ok(i) => i,
        Err(e) => return fail(e),
    };
    let audit = AuditLog::open(&dir);
    if let Err(msg) = agent_bridge_guard(&dir, &cli.cmd) {
        audit.log_as("cli", "cli", "pont agent", "commande refusée : pont agent actif");
        return fail(msg);
    }

    match &cli.cmd {
        Cmd::Hosts { select } => {
            let ids = match mass::select_hosts(&inv, select) {
                Ok(v) => v,
                Err(e) => return fail(e),
            };
            for id in ids {
                if let Ok(h) = inv.host(id) {
                    println!("{}\t{}\t{:?}", h.name, h.address, h.protocol);
                }
            }
            return ExitCode::SUCCESS;
        }
        Cmd::UnlockSetup => {
            if shelldeck_core::unlock::second_factor_required(&dir) {
                return fail(
                    "la double authentification est exigée au déverrouillage du coffre (réglage de l'application) : \
                     un mot de passe mémorisé la contournerait, la mémorisation est donc refusée. \
                     Utilisez --vault-prompt (mot de passe puis code TOTP ou de secours à l'invite), \
                     ou désactivez « A2F au déverrouillage » dans Réglages.",
                );
            }
            let pw = match rpassword::prompt_password("Mot de passe maître : ") {
                Ok(p) => zeroize::Zeroizing::new(p),
                Err(e) => return fail(e),
            };
            let mut vault = Vault::new(dir.join("vault.json"));
            if let Err(e) = vault.unlock(&pw) {
                return fail(e);
            }
            if let Err(e) = shelldeck_core::unlock::store(&dir, &pw) {
                return fail(e);
            }
            audit.log("cli", "coffre", "mot de passe mémorisé (DPAPI)");
            println!("Mot de passe mémorisé, chiffré par DPAPI pour ce compte Windows sur ce poste.");
            println!("Toute tâche exécutée sous ce compte pourra ouvrir le coffre : utilisez de préférence un compte de service");
            println!("et un dossier de données dédié (--data-dir) ne contenant que les identifiants nécessaires.");
            return ExitCode::SUCCESS;
        }
        Cmd::UnlockRemove => {
            return match shelldeck_core::unlock::remove(&dir) {
                Ok(true) => {
                    println!("Mot de passe mémorisé supprimé.");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    println!("Aucun mot de passe mémorisé.");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            };
        }
        Cmd::AuditVerify => {
            let v = audit.verify();
            if v.ok {
                println!("Journal d'audit intact : {} entrée(s), dernière empreinte {}", v.entries, v.last_hash);
                return ExitCode::SUCCESS;
            }
            println!("Journal d'audit ROMPU à l'entrée n° {} ({} entrée(s))", v.broken_at.unwrap_or(0), v.entries);
            return ExitCode::from(1);
        }
        _ => {}
    }

    // Actions de masse.
    let (select, action, common) = match cli.cmd {
        Cmd::Run { select, command, script_file, interp, timeout, what_if, common } => {
            let script = match (command, script_file) {
                (Some(c), _) => c,
                (None, Some(f)) => match std::fs::read(&f) {
                    Ok(b) => shelldeck_core::importers::decode_text(b),
                    Err(e) => return fail(format!("{} : {e}", f.display())),
                },
                (None, None) => return fail("--command ou --script-file obligatoire"),
            };
            if script.trim().is_empty() {
                return fail("commande vide");
            }
            let interpreter = match interp {
                Interp::Raw => Interpreter::Raw,
                Interp::Pwsh => Interpreter::Pwsh,
                Interp::Powershell => Interpreter::Powershell,
            };
            (select, MassAction::Command { interpreter, script, timeout_secs: timeout.max(5), what_if }, common)
        }
        Cmd::ConfigBackup { select, common } => (select, MassAction::ConfigBackup, common),
        Cmd::Collect { select, common } => (select, MassAction::Collect, common),
        _ => unreachable!(),
    };
    let ids = match mass::select_hosts(&inv, &select) {
        Ok(v) if v.is_empty() => return fail("aucun hôte sélectionné"),
        Ok(v) => v,
        Err(e) => return fail(e),
    };

    let mut vault = Vault::new(dir.join("vault.json"));
    let second_factor = shelldeck_core::unlock::second_factor_required(&dir);
    let password = if cli.vault_prompt {
        match rpassword::prompt_password("Mot de passe maître : ") {
            Ok(p) => Some(zeroize::Zeroizing::new(p)),
            Err(e) => return fail(e),
        }
    } else if second_factor {
        // Le mot de passe mémorisé ne suffit plus : il contournerait le second facteur.
        if shelldeck_core::unlock::blob_path(&dir).exists() {
            eprintln!("Mot de passe mémorisé ignoré : la double authentification est exigée au déverrouillage (utilisez --vault-prompt).");
        }
        None
    } else {
        match shelldeck_core::unlock::load(&dir) {
            Ok(p) => p,
            Err(e) => return fail(e),
        }
    };
    match &password {
        Some(pw) if vault.exists() => {
            if let Err(e) = vault.unlock(pw) {
                return fail(format!("coffre : {e}"));
            }
            if second_factor {
                // FIDO2 / Windows Hello ne sont pas proposés à l'invite : code TOTP ou de secours.
                let code = match rpassword::prompt_password("Code A2F (application TOTP ou code de secours) : ") {
                    Ok(c) => zeroize::Zeroizing::new(c),
                    Err(e) => return fail(e),
                };
                if let Err(e) = shelldeck_core::unlock::verify_unlock_code(&mut vault, &dir, &code) {
                    vault.lock();
                    audit.log("cli", "coffre", "déverrouillage refusé : second facteur incorrect");
                    return fail(format!("double authentification : {e}"));
                }
                audit.log("cli", "coffre", "déverrouillé avec second facteur");
            }
        }
        _ => eprintln!("Coffre non déverrouillé : seuls les hôtes sans secret du coffre seront joignables."),
    }
    drop(password);

    let targets = mass::prepare_targets(&inv, &vault, &ids, &action, common.trust_unknown);
    // Masquage par valeur des secrets du coffre dans le journal des actions et l'audit (C4).
    let masker = Arc::new(std::sync::RwLock::new(shelldeck_core::redact::SecretMasker::from_values(vault.secret_values())));
    audit.set_masker(masker.clone());
    vault.lock();
    let names: Arc<std::collections::HashMap<Uuid, String>> = Arc::new(targets.iter().map(|t| (t.host_id, t.host_name.clone())).collect());
    let known = match KnownHosts::load(dir.join("known_hosts.json")) {
        Ok(k) => Arc::new(Mutex::new(k)),
        Err(e) => return fail(e),
    };
    let ctx = MassContext {
        known,
        history: {
            let h = History::new(dir.join("history.jsonl"));
            h.set_masker(masker);
            Arc::new(h)
        },
        limit: common.parallel.clamp(1, 64),
        max_auth_failures: common.max_auth_failures,
        configs_dir: Some(dir.join("configs")),
        verify_key: None,
        vault_fingerprints: vec![],
        facts_dir: Some(dir.clone()),
        waves: None,
        wave_gate: None,
    };
    audit.log("cli : action de masse", &format!("{} hôte(s)", targets.len()), &format!("{} ({select})", action.kind()));

    let failed = Arc::new(AtomicUsize::new(0));
    let json = cli.json;
    let f2 = failed.clone();
    let sink: mass::MassSink = Arc::new(move |e: MassEvent| {
        if json {
            if let Ok(l) = serde_json::to_string(&e) {
                println!("{l}");
            }
            if let MassEvent::Done { failed, .. } = e {
                f2.store(failed, Ordering::SeqCst);
            }
            return;
        }
        let name = |id: &Uuid| names.get(id).cloned().unwrap_or_else(|| id.to_string());
        match e {
            MassEvent::Output { host_id, text, stderr } => {
                for line in text.lines() {
                    if stderr {
                        eprintln!("[{}] {line}", name(&host_id));
                    } else {
                        println!("[{}] {line}", name(&host_id));
                    }
                }
            }
            MassEvent::Warning { host_id, text } => eprintln!("[{}] ⚠ {text}", name(&host_id)),
            MassEvent::Finished { host_id, ok, exit_code, error, duration_ms } => {
                let what = match (ok, error) {
                    (true, _) => "OK".to_string(),
                    (false, Some(err)) => format!("ÉCHEC : {err}"),
                    (false, None) => format!("ÉCHEC (code {})", exit_code.map(|c| c.to_string()).unwrap_or_else(|| "?".into())),
                };
                println!("[{}] {what} ({:.1} s)", name(&host_id), duration_ms as f64 / 1000.0);
            }
            MassEvent::Done { ok, failed } => {
                f2.store(failed, Ordering::SeqCst);
                println!("Terminé : {ok} réussi(s), {failed} échec(s).");
            }
            _ => {}
        }
    });
    mass::run(Uuid::new_v4(), targets, action, ctx, sink).await;
    if failed.load(Ordering::SeqCst) > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_bridge_marker_blocks_vault_commands() {
        let dir = std::env::temp_dir().join(format!("shelldeck-cli-guard-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = || Cli::parse_from(["shelldeck-cli", "run", "--select", "all", "--command", "hostname"]).cmd;
        let setup = || Cli::parse_from(["shelldeck-cli", "unlock-setup"]).cmd;
        let hosts = || Cli::parse_from(["shelldeck-cli", "hosts"]).cmd;
        assert!(agent_bridge_guard(&dir, &run()).is_ok());
        std::fs::write(dir.join(shelldeck_core::agent::BRIDGE_MARKER), "actif").unwrap();
        let msg = agent_bridge_guard(&dir, &run()).unwrap_err();
        assert!(msg.contains("pont « Agent IA » est actif"), "{msg}");
        assert!(agent_bridge_guard(&dir, &setup()).is_err());
        assert!(agent_bridge_guard(&dir, &Cli::parse_from(["shelldeck-cli", "collect", "--select", "all"]).cmd).is_err());
        assert!(agent_bridge_guard(&dir, &hosts()).is_ok(), "lecture de l'inventaire seule : permise");
        shelldeck_core::agent::remove_marker(&dir);
        assert!(agent_bridge_guard(&dir, &setup()).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
