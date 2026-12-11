//! Client SSH (russh) : vérification de clé d'hôte, authentification clé → mot de passe,
//! chaîne de rebond (jump host), ouverture de shell / commande / subsystem.

pub mod detect;
pub mod exec;
pub mod forward;
pub mod kexprobe;
pub mod keys;
pub mod options;
pub mod shell;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::inventory::Inventory;
use crate::known_hosts::{Check, KnownHosts};
use crate::model::{Host, Protocol};
use crate::vault::{CredentialSecret, Vault};

/// Empreinte acceptée explicitement par l'utilisateur pour un hôte encore inconnu.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcceptKey {
    pub host: String,
    pub fingerprint: String,
}

pub struct AuthMaterial {
    pub username: String,
    pub key: Option<Arc<PrivateKey>>,
    pub password: Option<Zeroizing<String>>,
}

pub struct Target {
    pub host_id: Uuid,
    pub known_hosts_key: String,
    pub address: String,
    pub port: u16,
    pub keepalive_secs: Option<u32>,
    pub auth: AuthMaterial,
    pub accept: Option<AcceptKey>,
    /// Actions de masse uniquement, sur option explicite : enregistre automatiquement une clé
    /// d'hôte *inconnue* (TOFU). Une clé *changée* reste toujours bloquante.
    pub trust_unknown: bool,
    /// Algorithmes surchargés par les options SSH de l'hôte.
    pub preferred: Option<russh::Preferred>,
    pub policy: TargetPolicy,
}

/// Règles de connexion propres à l'hôte (options de sécurité).
#[derive(Debug, Clone, Copy, Default)]
pub struct TargetPolicy {
    /// Repli sur les algorithmes anciens autorisé pour cet hôte.
    pub allow_legacy: bool,
    /// … y compris les très anciens (group1-sha1, 3DES).
    pub very_old: bool,
    /// Connexion ouverte pour une action de masse (règles plus strictes).
    pub for_mass: bool,
    /// Action de masse autorisée sans authentification SSH (méthode « none »).
    pub allow_unauthenticated_exec: bool,
    /// Action de masse : keyboard-interactive autorisé.
    pub mass_keyboard_interactive: bool,
}

/// Construit la chaîne de connexion [rebond…, cible] en résolvant les secrets du coffre.
/// `password_override` (saisi à la volée) ne s'applique qu'à l'hôte final.
pub fn build_chain(
    inv: &Inventory,
    vault: &Vault,
    host_id: Uuid,
    password_override: Option<Zeroizing<String>>,
    accept: Option<AcceptKey>,
) -> Result<Vec<Target>> {
    let mut chain = Vec::new();
    let mut current = Some(host_id);
    let mut pw = password_override;
    while let Some(id) = current {
        if chain.len() >= 5 {
            return Err(CoreError::Invalid("chaîne de rebonds trop longue ou cyclique".into()));
        }
        let host = inv.host(id)?;
        if host.protocol != Protocol::Ssh {
            return Err(CoreError::Invalid(format!("{} n'est pas un hôte SSH", host.name)));
        }
        chain.push(resolve_target(host, vault, pw.take(), accept.clone())?);
        current = host.ssh.jump_host_id;
    }
    chain.reverse();
    Ok(chain)
}

fn resolve_target(
    host: &Host,
    vault: &Vault,
    password_override: Option<Zeroizing<String>>,
    accept: Option<AcceptKey>,
) -> Result<Target> {
    let mut username = host.username.clone().filter(|u| !u.trim().is_empty());
    let mut key = None;
    let mut password = password_override;

    if let Some(kid) = host.key_id {
        match &vault.get(kid)?.secret {
            CredentialSecret::SshKey {
                private_key,
                passphrase,
                ..
            } => key = Some(Arc::new(keys::decode(private_key.expose(), passphrase.as_ref())?)),
            CredentialSecret::Password { .. } => {
                return Err(CoreError::Invalid("l'entrée « clé » référencée est un mot de passe".into()))
            }
        }
    }
    if password.is_none() {
        if let Some(pid) = host.password_id {
            if let CredentialSecret::Password {
                username: u,
                password: p,
            } = &vault.get(pid)?.secret
            {
                password = Some(Zeroizing::new(p.expose().to_string()));
                if username.is_none() {
                    username = u.clone();
                }
            }
        }
    }
    let username = username.ok_or_else(|| {
        CoreError::Invalid(format!("aucun utilisateur défini pour {}", host.name))
    })?;
    let overrides = options::parse(&host.ssh.extra_options)
        .map_err(|e| CoreError::Invalid(format!("{} : {e}", host.name)))?;
    let khk = host.known_hosts_key();
    Ok(Target {
        host_id: host.id,
        accept: accept.filter(|a| a.host == khk),
        known_hosts_key: khk,
        address: host.address.trim().to_string(),
        port: host.effective_port(),
        keepalive_secs: overrides.keepalive_secs.or(host.ssh.keepalive_secs).filter(|s| *s > 0),
        auth: AuthMaterial {
            username,
            key,
            password,
        },
        trust_unknown: false,
        preferred: overrides.preferred,
        policy: TargetPolicy {
            allow_legacy: host.ssh.allow_legacy_fallback,
            very_old: host.ssh.allow_very_old_algorithms,
            for_mass: false,
            allow_unauthenticated_exec: host.ssh.allow_unauthenticated_exec,
            mass_keyboard_interactive: host.ssh.mass_keyboard_interactive,
        },
    })
}

pub struct ClientHandler {
    known_hosts_key: String,
    known: Arc<Mutex<KnownHosts>>,
    accept: Option<AcceptKey>,
    trust_unknown: bool,
    issue: Arc<Mutex<Option<CoreError>>>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        presented: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // Certificat d'hôte : on épingle la clé sous-jacente (pas de confiance d'AC gérée ici).
        let key: PublicKey = presented.public_key();
        let algorithm = key.algorithm().as_str().to_string();
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let openssh = key.to_openssh().unwrap_or_default();
        let mut kh = self.known.lock().unwrap();
        let issue = match kh.check(&self.known_hosts_key, &openssh) {
            Check::Match => return Ok(true),
            Check::Unknown => match &self.accept {
                _ if self.trust_unknown => {
                    if let Err(e) = kh.add(&self.known_hosts_key, &algorithm, &fingerprint, &openssh) {
                        tracing::warn!("enregistrement known_hosts impossible : {e}");
                    }
                    tracing::info!("clé d'hôte enregistrée (TOFU) pour {} : {fingerprint}", self.known_hosts_key);
                    return Ok(true);
                }
                Some(a) if a.fingerprint == fingerprint => {
                    if let Err(e) = kh.add(&self.known_hosts_key, &algorithm, &fingerprint, &openssh) {
                        tracing::warn!("enregistrement known_hosts impossible : {e}");
                    }
                    return Ok(true);
                }
                _ => CoreError::UnknownHostKey {
                    host: self.known_hosts_key.clone(),
                    algorithm,
                    fingerprint,
                },
            },
            Check::Changed(old) => CoreError::HostKeyChanged {
                host: self.known_hosts_key.clone(),
                algorithm,
                old_fingerprint: old.fingerprint,
                new_fingerprint: fingerprint,
            },
        };
        *self.issue.lock().unwrap() = Some(issue);
        Ok(false)
    }
}

/// Connexion SSH authentifiée. Les connexions de rebond sont conservées vivantes
/// tant que la connexion finale existe.
pub struct Connection {
    pub handle: Handle<ClientHandler>,
    pub host_id: Uuid,
    /// Le serveur final a accepté la méthode « none » : aucune authentification SSH,
    /// l'identification se fait dans la console de l'équipement.
    pub auth_none: bool,
    /// Algorithmes anciens utilisés (repli autorisé) sur au moins un saut de la chaîne.
    pub legacy_used: Option<String>,
    /// Règles de l'hôte final.
    pub policy: TargetPolicy,
    _jumps: Vec<Handle<ClientHandler>>,
}

impl Connection {
    pub async fn disconnect(&self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "", "fr")
            .await;
        for j in &self._jumps {
            let _ = j.disconnect(russh::Disconnect::ByApplication, "", "fr").await;
        }
    }

    /// Refuse l'action de masse quand le serveur n'a demandé aucune authentification SSH
    /// (sauf option explicite de l'hôte).
    pub fn check_mass_allowed(&self) -> Result<()> {
        if self.auth_none && !self.policy.allow_unauthenticated_exec {
            return Err(CoreError::Invalid(
                "le serveur accepte la connexion sans authentification SSH (identification dans la console) : \
                 action de masse refusée. Autorisez-la explicitement dans les paramètres avancés de l'hôte si c'est voulu."
                    .into(),
            ));
        }
        Ok(())
    }
}

fn config_for(t: &Target) -> Arc<client::Config> {
    Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: t.keepalive_secs.map(|s| Duration::from_secs(s as u64)),
        keepalive_max: 3,
        preferred: t.preferred.clone().unwrap_or_else(options::base_preferred),
        ..Default::default()
    })
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Échec de négociation : message lisible avec les propositions des deux côtés.
async fn negotiation_error(t: &Target, raw: &str, direct: bool) -> CoreError {
    let ours = options::describe(&t.preferred.clone().unwrap_or_else(options::base_preferred));
    let theirs = if direct { kexprobe::server_proposal(&t.address, t.port).await.ok() } else { None };
    let what = if raw.contains("No common Kex") {
        "aucun algorithme d'échange de clés commun"
    } else if raw.contains("No common Key") {
        "aucun algorithme de clé d'hôte commun"
    } else if raw.contains("No common Cipher") {
        "aucun chiffrement commun"
    } else if raw.contains("No common Mac") {
        "aucun algorithme d'intégrité (MAC) commun"
    } else {
        "échange de clés refusé (Key exchange init failed)"
    };
    tracing::debug!("{} : négociation : {raw}", t.known_hosts_key);
    let mut msg = format!("{} : échec de la négociation SSH, {what}.", t.known_hosts_key);
    if let Some(p) = &theirs {
        msg.push_str(&format!("\nServeur ({}) :", p.banner));
        for (k, v) in p.describe() {
            msg.push_str(&format!("\n  {k} : {v}"));
        }
    }
    msg.push_str("\nShellDeck propose :");
    for (k, v) in ours {
        msg.push_str(&format!("\n  {k} : {v}"));
    }
    if t.policy.allow_legacy {
        msg.push_str("\nAucun algorithme commun, même avec le préréglage « équipement ancien ». Essayez « très ancien » ou des options SSH adaptées.");
    } else {
        msg.push_str("\nSi c'est un équipement ancien (Cisco, Stormshield…), activez « Autoriser les algorithmes anciens » dans les paramètres avancés de l'hôte.");
    }
    CoreError::Connect(msg)
}

pub async fn connect(chain: Vec<Target>, known: Arc<Mutex<KnownHosts>>) -> Result<Connection> {
    let mut handles: Vec<Handle<ClientHandler>> = Vec::new();
    let n = chain.len();
    let mut legacy_used: Option<String> = None;
    for (i, mut t) in chain.into_iter().enumerate() {
        let mut legacy_retry = false;
        let mut gex_retry = false;
        let mut handle = loop {
            let issue = Arc::new(Mutex::new(None));
            let handler = ClientHandler {
                known_hosts_key: t.known_hosts_key.clone(),
                known: known.clone(),
                accept: t.accept.clone(),
                trust_unknown: t.trust_unknown,
                issue: issue.clone(),
            };
            let config = config_for(&t);
            let fut = async {
                match handles.last() {
                    None => client::connect(config, (t.address.as_str(), t.port), handler).await,
                    Some(prev) => {
                        let ch = prev
                            .channel_open_direct_tcpip(t.address.clone(), t.port as u32, "127.0.0.1", 0)
                            .await?;
                        client::connect_stream(config, ch.into_stream(), handler).await
                    }
                }
            };
            let res = tokio::time::timeout(CONNECT_TIMEOUT, fut)
                .await
                .map_err(|_| CoreError::Connect(format!("délai dépassé vers {}", t.known_hosts_key)))?;
            match res {
                Ok(h) => break h,
                Err(e) => {
                    if let Some(issue) = issue.lock().unwrap().take() {
                        return Err(issue);
                    }
                    let msg = e.to_string();
                    let kex_init = matches!(e, russh::Error::KexInit);
                    // Groupe DH refusé par russh (< 2048 bits) : nouvel essai sans échange de groupe.
                    if !gex_retry && kex_init {
                        let cur = t.preferred.clone().unwrap_or_else(options::base_preferred);
                        if let Some(q) = options::without_gex(&cur) {
                            tracing::info!("{} : échec de l'échange de clés, nouvel essai sans group-exchange", t.known_hosts_key);
                            t.preferred = Some(q);
                            gex_retry = true;
                            continue;
                        }
                    }
                    let negotiation = msg.contains("No common") || kex_init;
                    if negotiation && t.policy.allow_legacy && !legacy_retry {
                        tracing::warn!("{} : repli sur les algorithmes anciens ({msg})", t.known_hosts_key);
                        t.preferred = Some(options::with_legacy(t.preferred.take(), t.policy.very_old));
                        legacy_retry = true;
                        continue;
                    }
                    if negotiation {
                        return Err(negotiation_error(&t, &msg, handles.is_empty()).await);
                    }
                    return Err(CoreError::Connect(format!("{} : {msg}", t.known_hosts_key)));
                }
            }
        };
        if legacy_retry {
            let preset = if t.policy.very_old { "très ancien" } else { "ancien" };
            legacy_used = Some(format!("{} (préréglage « {preset} »)", t.known_hosts_key));
        }
        let auth_none = authenticate(&mut handle, &t).await?;
        if i + 1 == n {
            return Ok(Connection {
                handle,
                host_id: t.host_id,
                auth_none,
                legacy_used,
                policy: t.policy,
                _jumps: handles,
            });
        }
        handles.push(handle);
    }
    Err(CoreError::Invalid("chaîne de connexion vide".into()))
}

async fn keyboard_interactive(handle: &mut Handle<ClientHandler>, user: &str, password: &str) -> Result<bool> {
    use russh::client::KeyboardInteractiveAuthResponse as R;
    let mut res = handle.authenticate_keyboard_interactive_start(user, None::<String>).await?;
    for _ in 0..6 {
        match res {
            R::Success => return Ok(true),
            R::Failure { .. } => return Ok(false),
            R::InfoRequest { prompts, .. } => {
                let answers = prompts
                    .iter()
                    .map(|p| if p.echo { user.to_string() } else { password.to_string() })
                    .collect();
                res = handle.authenticate_keyboard_interactive_respond(answers).await?;
            }
        }
    }
    Ok(false)
}

/// Authentification : méthode « none » d'abord (comme OpenSSH), puis uniquement les méthodes
/// annoncées par le serveur, chacune une seule fois. Renvoie `true` si « none » a suffi.
async fn authenticate(handle: &mut Handle<ClientHandler>, t: &Target) -> Result<bool> {
    use russh::client::AuthResult;
    use russh::MethodKind;
    let user = t.auth.username.clone();
    let mut remaining = match handle.authenticate_none(user.clone()).await? {
        AuthResult::Success => return Ok(true),
        AuthResult::Failure { remaining_methods, .. } => remaining_methods,
    };
    let mut tried = Vec::new();

    if let Some(key) = &t.auth.key {
        if remaining.contains(&MethodKind::PublicKey) {
            tried.push("publickey".to_string());
            let hash = if key.algorithm().is_rsa() {
                handle.best_supported_rsa_hash().await?.flatten()
            } else {
                None
            };
            match handle
                .authenticate_publickey(user.clone(), PrivateKeyWithHashAlg::new(key.clone(), hash))
                .await?
            {
                AuthResult::Success => return Ok(false),
                AuthResult::Failure { remaining_methods, .. } => remaining = remaining_methods,
            }
        }
    }
    if let Some(pw) = &t.auth.password {
        if remaining.contains(&MethodKind::Password) {
            tried.push("password".to_string());
            match handle.authenticate_password(user.clone(), pw.as_str()).await? {
                AuthResult::Success => return Ok(false),
                AuthResult::Failure { remaining_methods, .. } => remaining = remaining_methods,
            }
        }
        // Clavier interactif (Cisco avec AAA/TACACS/RADIUS, PAM…) : seulement s'il est annoncé,
        // une seule fois, et pas en action de masse sauf option de l'hôte (verrouillages).
        let kbd_allowed = !t.policy.for_mass || t.policy.mass_keyboard_interactive;
        if !kbd_allowed && remaining.contains(&MethodKind::KeyboardInteractive) {
            tried.push("keyboard-interactive non essayé en action de masse (option « keyboard-interactive en masse » de l'hôte)".to_string());
        }
        if kbd_allowed && remaining.contains(&MethodKind::KeyboardInteractive) {
            tried.push("keyboard-interactive".to_string());
            if keyboard_interactive(handle, &user, pw.as_str()).await? {
                return Ok(false);
            }
        }
    }
    let offered: Vec<&str> = remaining.iter().map(<&str>::from).collect();
    tracing::info!("{} : méthodes proposées par le serveur : {offered:?}, essayées : {tried:?}", t.known_hosts_key);
    Err(CoreError::AuthFailed {
        host: t.known_hosts_key.clone(),
        tried,
    })
}
