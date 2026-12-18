//! `shelldeck-mcp` : serveur MCP stdio relayant les appels d'outils de l'agent vers ShellDeck.
//!
//! Lancé par le client MCP (Hermes Agent, Claude Code, Codex…). La sortie standard est réservée
//! aux messages MCP ; diagnostics sur la sortie d'erreur. Le jeton n'est jamais affiché.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use shelldeck_mcp::{read_token_file, resolve_endpoint, McpServer, TOKEN_ENV};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "shelldeck-mcp",
    version,
    about = "Pont MCP (stdio) entre un agent IA et ShellDeck",
    after_help = "Jeton : variable SHELLDECK_AGENT_TOKEN ou --token-file (jamais en argument : visible des autres processus)."
)]
struct Args {
    /// Point d'écoute de ShellDeck (pipe nommé ou socket). Par défaut : déduit du dossier de données.
    #[arg(long)]
    endpoint: Option<String>,
    /// Dossier de données de ShellDeck (sert uniquement à calculer le point d'écoute ; rien n'y est lu).
    #[arg(long)]
    data_dir: Option<PathBuf>,
    /// Fichier contenant le jeton de l'agent (prioritaire sur la variable d'environnement).
    #[arg(long)]
    token_file: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let token = match &args.token_file {
        Some(p) => match read_token_file(p) {
            Ok(t) => Some(t),
            Err(e) => {
                eprintln!("shelldeck-mcp : lecture du jeton ({}) impossible : {e}", p.display());
                return ExitCode::from(2);
            }
        },
        None => std::env::var(TOKEN_ENV).ok().map(Zeroizing::new),
    };
    if token.as_ref().is_none_or(|t| t.trim().is_empty()) {
        eprintln!("shelldeck-mcp : aucun jeton ({TOKEN_ENV} ou --token-file) : les appels d'outils seront refusés");
    }
    let endpoint = resolve_endpoint(args.endpoint, args.data_dir);
    let server = Arc::new(McpServer::new(endpoint, token));
    match server.run(tokio::io::stdin(), tokio::io::stdout()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("shelldeck-mcp : {e}");
            ExitCode::FAILURE
        }
    }
}
