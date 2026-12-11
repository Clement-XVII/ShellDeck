//! Options SSH par hôte au format OpenSSH (`-o Clé=Valeur`), pour les équipements anciens
//! (Cisco, Stormshield…) qui exigent des algorithmes désactivés par défaut.
//!
//! Formats acceptés, une ou plusieurs options par ligne :
//! `-o HostKeyAlgorithms=+ssh-rsa`, `HostKeyAlgorithms +ssh-rsa`, `KexAlgorithms=+diffie-hellman-group14-sha1`.
//! Comme OpenSSH : `+liste` ajoute, `-liste` retire, `^liste` place en tête, sinon remplace.

use std::borrow::Cow;

use russh::keys::Algorithm;
use russh::{cipher, kex, mac, Preferred};

use crate::error::{CoreError, Result};

/// Préréglage « équipement ancien » (Cisco, Stormshield…) : SHA-1, CBC, `ssh-rsa`.
pub const LEGACY_PRESET: &str = "KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1
HostKeyAlgorithms +ssh-rsa
Ciphers +aes128-cbc,aes256-cbc
MACs +hmac-sha1";

/// Préréglage « très ancien » : ajoute DH group1 (1024 bits) et 3DES, à n'activer qu'en dernier recours.
pub const VERY_OLD_PRESET: &str = "KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1
HostKeyAlgorithms +ssh-rsa
Ciphers +aes128-cbc,aes256-cbc,3des-cbc
MACs +hmac-sha1";

/// Algorithmes par défaut de ShellDeck : ceux de russh, avec l'ECDH NIST placé avant l'échange
/// de groupe DH. Les équipements embarqués (OpenSSH 6.x des Cisco SG…) renvoient des groupes DH
/// de 1024 bits que russh refuse (« Key exchange init failed ») ; s'ils proposent ECDH, celui-ci
/// est choisi en premier, sans recourir aux algorithmes anciens.
pub fn base_preferred() -> Preferred {
    let mut p = Preferred::default();
    let mut kex_list: Vec<kex::Name> = p.kex.to_vec();
    let ecdh = [kex::ECDH_SHA2_NISTP256, kex::ECDH_SHA2_NISTP384, kex::ECDH_SHA2_NISTP521];
    kex_list.retain(|k| !ecdh.contains(k));
    let pos = kex_list
        .iter()
        .position(|k| *k == kex::DH_GEX_SHA256 || *k == kex::DH_GEX_SHA1)
        .unwrap_or(kex_list.len());
    for (i, k) in ecdh.into_iter().enumerate() {
        kex_list.insert(pos + i, k);
    }
    p.kex = Cow::Owned(kex_list);
    p
}

/// Liste sans échange de groupe DH (pour réessayer après un groupe refusé par russh).
pub fn without_gex(p: &Preferred) -> Option<Preferred> {
    let gex = [kex::DH_GEX_SHA256, kex::DH_GEX_SHA1];
    if !p.kex.iter().any(|k| gex.contains(k)) {
        return None;
    }
    let mut q = p.clone();
    q.kex = Cow::Owned(p.kex.iter().filter(|k| !gex.contains(k)).cloned().collect());
    // Il doit rester au moins un vrai algorithme d'échange de clés.
    q.kex.iter().any(|k| !k.as_ref().starts_with("ext-info") && !k.as_ref().starts_with("kex-strict")).then_some(q)
}

/// Noms lisibles d'une configuration (messages d'erreur, journal).
pub fn describe(p: &Preferred) -> [(&'static str, String); 4] {
    let j = |v: Vec<&str>| v.join(", ");
    [
        ("KexAlgorithms", j(p.kex.iter().map(|k| k.as_ref()).filter(|n| !n.starts_with("ext-info") && !n.starts_with("kex-strict")).collect())),
        ("HostKeyAlgorithms", j(p.key.iter().map(|k| k.as_str()).collect())),
        ("Ciphers", j(p.cipher.iter().map(|c| c.as_ref()).collect())),
        ("MACs", j(p.mac.iter().map(|m| m.as_ref()).collect())),
    ]
}

const KEY_ALGOS: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-rsa",
];

#[derive(Debug, Clone, Default)]
pub struct SshOverrides {
    pub preferred: Option<Preferred>,
    pub keepalive_secs: Option<u32>,
}

fn names<T>(all: &[&T]) -> String
where
    T: AsRef<str> + ?Sized,
{
    all.iter().map(|n| n.as_ref()).collect::<Vec<_>>().join(", ")
}

/// Applique `+`, `-`, `^` ou remplacement à une liste d'algorithmes.
fn edit<T: Clone + PartialEq>(
    current: &[T],
    value: &str,
    option: &str,
    parse: impl Fn(&str) -> Option<T>,
    supported: &str,
) -> Result<Vec<T>> {
    let (op, list) = match value.chars().next() {
        Some(c @ ('+' | '-' | '^')) => (c, &value[1..]),
        _ => ('=', value),
    };
    let mut items = Vec::new();
    for name in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        items.push(parse(name).ok_or_else(|| {
            CoreError::Invalid(format!("{option} : algorithme « {name} » non pris en charge (disponibles : {supported})"))
        })?);
    }
    if items.is_empty() {
        return Err(CoreError::Invalid(format!("{option} : liste d'algorithmes vide")));
    }
    let mut out: Vec<T> = current.to_vec();
    match op {
        '+' => items.into_iter().for_each(|i| {
            if !out.contains(&i) {
                out.push(i)
            }
        }),
        '-' => out.retain(|x| !items.contains(x)),
        '^' => {
            out.retain(|x| !items.contains(x));
            items.extend(out);
            out = items;
        }
        _ => out = items,
    }
    if out.is_empty() {
        return Err(CoreError::Invalid(format!("{option} : plus aucun algorithme autorisé")));
    }
    Ok(out)
}

/// Découpe le texte en paires (clé, valeur).
fn pairs(text: &str) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        // Découpe sur le jeton « -o » isolé (ou collé à la clé : « -oKex=… »), jamais au milieu
        // d'un nom d'algorithme contenant « -o ».
        let mut segments: Vec<String> = Vec::new();
        let mut cur: Vec<&str> = Vec::new();
        for tok in line.split_whitespace() {
            let opt = if tok == "-o" { Some("") } else { tok.strip_prefix("-o").filter(|r| r.chars().next().is_some_and(|c| c.is_ascii_alphabetic())) };
            match opt {
                Some(rest) => {
                    if !cur.is_empty() {
                        segments.push(cur.join(" "));
                        cur.clear();
                    }
                    if !rest.is_empty() {
                        cur.push(rest);
                    }
                }
                None => cur.push(tok),
            }
        }
        if !cur.is_empty() {
            segments.push(cur.join(" "));
        }
        for part in segments.iter().map(|s| s.trim()).filter(|p| !p.is_empty()) {
            let (k, val) = match part.split_once('=') {
                Some((k, v)) if !k.trim().contains(' ') => (k.trim(), v.trim()),
                _ => match part.split_once(char::is_whitespace) {
                    Some((k, v)) => (k.trim(), v.trim()),
                    None => (part, ""),
                },
            };
            v.push((k.to_string(), val.trim_matches('"').to_string()));
        }
    }
    v
}

/// Options validées (mêmes règles que [`parse`]), sous forme `Clé=Valeur` pour `ssh.exe -o`.
/// Toute option non gérée (ProxyCommand, LocalCommand, Include…) est refusée.
pub fn openssh_args(text: &str) -> Result<Vec<String>> {
    parse(text)?;
    Ok(pairs(text).into_iter().map(|(k, v)| format!("{k}={v}")).collect())
}

pub fn parse(text: &str) -> Result<SshOverrides> {
    parse_onto(text, base_preferred())
}

/// Algorithmes de l'hôte complétés par le préréglage « équipement ancien » : utilisé
/// automatiquement quand la négociation échoue faute d'algorithme commun.
pub fn with_legacy(base: Option<Preferred>, very_old: bool) -> Preferred {
    parse_onto(if very_old { VERY_OLD_PRESET } else { LEGACY_PRESET }, base.unwrap_or_else(base_preferred))
        .ok()
        .and_then(|o| o.preferred)
        .unwrap_or_else(base_preferred)
}

fn parse_onto(text: &str, base: Preferred) -> Result<SshOverrides> {
    let mut o = SshOverrides::default();
    let entries = pairs(text);
    if entries.is_empty() {
        return Ok(o);
    }
    let mut p = base;
    let mut touched = false;
    for (key, value) in entries {
        if value.is_empty() {
            return Err(CoreError::Invalid(format!("option « {key} » sans valeur")));
        }
        match key.to_ascii_lowercase().as_str() {
            "hostkeyalgorithms" | "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
                p.key = Cow::Owned(edit(&p.key, &value, &key, |s| Algorithm::new(s).ok(), &KEY_ALGOS.join(", "))?);
                touched = true;
            }
            "kexalgorithms" => {
                let mut list = edit(
                    &p.kex,
                    &value,
                    &key,
                    |s| kex::Name::try_from(s).ok(),
                    &names(kex::ALL_KEX_ALGORITHMS),
                )?;
                // Les pseudo-algorithmes d'extension doivent rester annoncés.
                for ext in [
                    kex::EXTENSION_SUPPORT_AS_CLIENT,
                    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
                ] {
                    if !list.contains(&ext) {
                        list.push(ext);
                    }
                }
                p.kex = Cow::Owned(list);
                touched = true;
            }
            "ciphers" => {
                p.cipher = Cow::Owned(edit(&p.cipher, &value, &key, |s| cipher::Name::try_from(s).ok(), &names(cipher::ALL_CIPHERS))?);
                touched = true;
            }
            "macs" => {
                p.mac = Cow::Owned(edit(&p.mac, &value, &key, |s| mac::Name::try_from(s).ok(), &names(mac::ALL_MAC_ALGORITHMS))?);
                touched = true;
            }
            "serveraliveinterval" => {
                o.keepalive_secs = Some(
                    value
                        .parse()
                        .map_err(|_| CoreError::Invalid(format!("ServerAliveInterval : « {value} » n'est pas un nombre")))?,
                );
            }
            "compression" => {} // négociée automatiquement (none, zlib)
            other => {
                return Err(CoreError::Invalid(format!(
                    "option SSH « {other} » non gérée (gérées : HostKeyAlgorithms, PubkeyAcceptedAlgorithms, KexAlgorithms, Ciphers, MACs, ServerAliveInterval, Compression)"
                )))
            }
        }
    }
    if touched {
        o.preferred = Some(p);
    }
    Ok(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openssh_style_options() {
        let o = parse("-o HostKeyAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group14-sha1\nCiphers +aes128-cbc # vieux Cisco\nServerAliveInterval 20").unwrap();
        let p = o.preferred.unwrap();
        assert!(p.kex.contains(&kex::DH_G14_SHA1));
        assert!(p.kex.contains(&kex::CURVE25519), "les algorithmes par défaut sont conservés avec +");
        assert!(p.cipher.contains(&cipher::AES_128_CBC));
        assert!(p.key.contains(&Algorithm::Rsa { hash: None }));
        assert_eq!(o.keepalive_secs, Some(20));
    }

    #[test]
    fn replace_remove_and_errors() {
        let p = parse("KexAlgorithms diffie-hellman-group1-sha1").unwrap().preferred.unwrap();
        assert_eq!(p.kex[0], kex::DH_G1_SHA1);
        assert!(p.kex.contains(&kex::EXTENSION_SUPPORT_AS_CLIENT));
        assert!(!p.kex.contains(&kex::CURVE25519));
        let p = parse("MACs -hmac-sha2-512").unwrap().preferred.unwrap();
        assert!(!p.mac.contains(&mac::HMAC_SHA512));
        assert!(parse("Ciphers +rot13").is_err());
        assert!(parse("ProxyCommand nc %h %p").is_err());
        assert!(parse(LEGACY_PRESET).is_ok());
        assert!(parse(VERY_OLD_PRESET).is_ok());
        assert!(parse("  \n# rien\n").unwrap().preferred.is_none());
    }

    #[test]
    fn tokenizes_only_on_isolated_dash_o() {
        // « -o » au milieu d'un nom (…-openssh.com, hmac-sha2-256-etm@openssh.com) ne coupe rien.
        let o = parse("-o MACs=hmac-sha2-256-etm@openssh.com -oCiphers=aes256-gcm@openssh.com").unwrap();
        let p = o.preferred.unwrap();
        assert_eq!(p.mac.len(), 1);
        assert_eq!(p.mac[0].as_ref(), "hmac-sha2-256-etm@openssh.com");
        assert_eq!(p.cipher[0].as_ref(), "aes256-gcm@openssh.com");
        let p = parse("KexAlgorithms=curve25519-sha256,ecdh-sha2-nistp256 -o HostKeyAlgorithms +ssh-rsa")
            .unwrap()
            .preferred
            .unwrap();
        assert!(p.kex.contains(&kex::ECDH_SHA2_NISTP256));
        assert!(p.key.contains(&Algorithm::Rsa { hash: None }));
    }

    #[test]
    fn base_prefers_ecdh_before_group_exchange() {
        let p = base_preferred();
        let pos = |n: kex::Name| p.kex.iter().position(|k| *k == n).unwrap();
        assert!(pos(kex::ECDH_SHA2_NISTP256) < pos(kex::DH_GEX_SHA256));
        assert!(pos(kex::CURVE25519) < pos(kex::ECDH_SHA2_NISTP256));
        let q = without_gex(&p).unwrap();
        assert!(!q.kex.contains(&kex::DH_GEX_SHA256));
        // Les algorithmes anciens ne sont jamais dans la liste par défaut.
        assert!(!p.kex.contains(&kex::DH_G14_SHA1) && !p.kex.contains(&kex::DH_G1_SHA1));
        let l = with_legacy(None, false);
        assert!(l.kex.contains(&kex::DH_G14_SHA1) && !l.kex.contains(&kex::DH_G1_SHA1));
        assert!(!l.cipher.contains(&cipher::TRIPLE_DES_CBC));
        let v = with_legacy(None, true);
        assert!(v.kex.contains(&kex::DH_G1_SHA1) && v.cipher.contains(&cipher::TRIPLE_DES_CBC));
    }
}
