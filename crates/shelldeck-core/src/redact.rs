//! Masquage par valeur exacte (C4) : toute occurrence d'un secret connu du coffre (mot de passe,
//! passphrase, clé privée) est remplacée par `***` dans les textes qui quittent le cœur
//! (sorties d'actions de masse, journal des actions, `detail` de l'audit, messages d'erreur).
//!
//! Variantes recherchées pour chaque valeur : brute, base64 (standard et URL, avec et sans
//! bourrage), hexadécimale (minuscules et majuscules), URL-encodée, avec retours à la ligne
//! échappés (`\n`, style JSON), et chaque ligne du corps d'une clé PEM (une clé affichée avec
//! d'autres fins de ligne ou partiellement reste masquée). Les blocs
//! `-----BEGIN … PRIVATE KEY----- … -----END … PRIVATE KEY-----` sont masqués même inconnus, puis
//! le masquage par motifs [`crate::history::redact`] s'applique en complément.
//!
//! Limites (documentées) :
//! - valeurs de moins de [`MIN_SECRET_CHARS`] caractères ignorées : les masquer remplacerait des
//!   fragments de texte ordinaires partout (« 1234 », « root »…) ;
//! - un secret coupé entre deux fragments de sortie, ou encodé autrement (base64 non aligné au
//!   début de la valeur, compression, chiffrement), n'est pas reconnu ;
//! - le dictionnaire vit en mémoire en `Zeroizing` et n'est jamais journalisé (`Debug` n'affiche
//!   que le nombre de valeurs).

use std::sync::LazyLock;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::Regex;
use zeroize::Zeroizing;

/// Longueur minimale (en caractères) d'une valeur masquée.
pub const MIN_SECRET_CHARS: usize = 4;
/// Longueur minimale d'une ligne de corps PEM masquée isolément.
const MIN_PEM_LINE: usize = 16;
/// Remplacement d'un secret.
pub const MASK: &str = "***";

/// Blocs de clé privée PEM / OpenSSH, connus ou non (fin absente : masqué jusqu'à la fin du texte).
static PEM_BLOCK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)")
        .expect("motif PEM")
});

/// Dictionnaire des valeurs secrètes et de leurs variantes encodées.
pub struct SecretMasker {
    /// Aiguilles triées de la plus longue à la plus courte (une variante longue est masquée avant
    /// un fragment plus court qu'elle contiendrait).
    needles: Vec<Zeroizing<String>>,
    /// Nombre de valeurs sources retenues.
    values: usize,
}

impl std::fmt::Debug for SecretMasker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretMasker({} valeur(s))", self.values)
    }
}

impl Default for SecretMasker {
    fn default() -> Self {
        Self::empty()
    }
}

fn hex(bytes: &[u8], upper: bool) -> String {
    let digits: &[u8; 16] = if upper { b"0123456789ABCDEF" } else { b"0123456789abcdef" };
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(digits[(b >> 4) as usize] as char);
        s.push(digits[(b & 15) as usize] as char);
    }
    s
}

/// Encodage « pourcent » (RFC 3986 : seuls les caractères non réservés restent tels quels).
fn url_encode(s: &str, upper: bool, plus_for_space: bool) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            b' ' if plus_for_space => out.push('+'),
            _ => {
                out.push('%');
                out.push_str(&hex(&[b], upper));
            }
        }
    }
    out
}

/// Table du chiffrement Cisco « type 7 » (`service password-encryption`).
const TYPE7_XLAT: &[u8] = b"dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87";
/// Longueur maximale d'une valeur encodée en type 7 (au-delà : ce n'est pas un mot de passe
/// d'équipement, inutile de multiplier les aiguilles).
const TYPE7_MAX_LEN: usize = 128;

/// Encodage Cisco type 7 de `v` avec la graine `seed` (0 à 15) : deux chiffres décimaux puis,
/// pour chaque octet, `octet XOR table[(graine + i) mod 53]` en hexadécimal.
pub(crate) fn type7(v: &str, seed: usize, upper: bool) -> String {
    let mut s = format!("{seed:02}");
    for (i, b) in v.bytes().enumerate() {
        s.push_str(&hex(&[b ^ TYPE7_XLAT[(seed + i) % TYPE7_XLAT.len()]], upper));
    }
    s
}

/// Variantes d'une valeur (la valeur brute comprise).
fn variants(v: &str, out: &mut Vec<Zeroizing<String>>) {
    let push = |out: &mut Vec<Zeroizing<String>>, s: String| out.push(Zeroizing::new(s));
    let bytes = v.as_bytes();
    push(out, v.to_string());
    let trimmed = v.trim();
    if trimmed != v && trimmed.chars().count() >= MIN_SECRET_CHARS {
        push(out, trimmed.to_string());
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        push(out, engine.encode(bytes));
    }
    push(out, hex(bytes, false));
    push(out, hex(bytes, true));
    for (upper, plus) in [(true, false), (false, false), (true, true)] {
        push(out, url_encode(v, upper, plus));
    }
    // Retours à la ligne et caractères spéciaux échappés (JSON, journaux).
    if let Ok(json) = serde_json::to_string(v) {
        let inner = Zeroizing::new(json);
        push(out, inner[1..inner.len() - 1].to_string());
    }
    if v.contains('\n') {
        push(out, v.replace("\r\n", "\n").replace('\n', "\\n"));
        push(out, v.replace("\r\n", "\n").replace('\n', "\\r\\n"));
        push(out, v.replace("\r\n", "\n").replace('\n', "\r\n"));
        push(out, v.replace("\r\n", "\n"));
    }
    // Chiffrement Cisco « type 7 » (réversible) : un mot de passe du coffre configuré sur un
    // équipement réseau ressort sous cette forme dans `show running-config`. Les 16 graines
    // possibles (00 à 15), en hexadécimal majuscules et minuscules.
    if !v.contains('\n') && v.len() <= TYPE7_MAX_LEN {
        for seed in 0..16 {
            for upper in [true, false] {
                push(out, type7(v, seed, upper));
            }
        }
    }
    // Lignes du corps d'une clé PEM / OpenSSH : masquées même affichées isolément.
    if v.contains("-----BEGIN") {
        for line in v.lines().map(str::trim) {
            if line.len() >= MIN_PEM_LINE && !line.starts_with("-----") && !line.contains(':') {
                push(out, line.to_string());
            }
        }
    }
}

impl SecretMasker {
    /// Masqueur vide (coffre verrouillé) : seuls les blocs PEM et les motifs courants sont masqués.
    pub fn empty() -> Self {
        SecretMasker { needles: Vec::new(), values: 0 }
    }

    /// Construit le dictionnaire. Les valeurs de moins de [`MIN_SECRET_CHARS`] caractères
    /// (après suppression des espaces de bord) sont ignorées.
    pub fn from_values(values: Vec<Zeroizing<String>>) -> Self {
        let mut needles = Vec::new();
        let mut kept = 0;
        for v in &values {
            if v.trim().chars().count() < MIN_SECRET_CHARS {
                continue;
            }
            kept += 1;
            variants(v, &mut needles);
        }
        needles.retain(|n| n.chars().count() >= MIN_SECRET_CHARS);
        needles.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.as_str().cmp(b.as_str())));
        needles.dedup_by(|a, b| a.as_str() == b.as_str());
        SecretMasker { needles, values: kept }
    }

    /// Masquage par valeur exacte et des blocs de clé privée, sans les motifs génériques.
    pub fn mask_exact(&self, s: &str) -> String {
        let mut out = if s.contains("PRIVATE KEY-----") { PEM_BLOCK.replace_all(s, MASK).into_owned() } else { s.to_string() };
        for n in &self.needles {
            if out.contains(n.as_str()) {
                out = out.replace(n.as_str(), MASK);
            }
        }
        out
    }

    /// Masquage complet : valeurs connues et leurs variantes, blocs de clé privée, puis motifs
    /// courants ([`crate::history::redact`]).
    pub fn mask(&self, s: &str) -> String {
        crate::history::redact(&self.mask_exact(s))
    }

    /// Masquage de tout texte destiné à l'agent IA (sorties, erreurs, informations collectées) :
    /// [`SecretMasker::mask`] puis les secrets d'équipements réseau
    /// ([`crate::configs::mask_secrets`] : `enable secret`, `username … password 7 …`,
    /// communautés SNMP, clés TACACS / RADIUS / IKE…), quel que soit le type d'hôte.
    pub fn mask_for_agent(&self, s: &str) -> String {
        crate::configs::mask_secrets(&self.mask(s))
    }

    /// Nombre de valeurs secrètes retenues.
    pub fn len(&self) -> usize {
        self.values
    }

    pub fn is_empty(&self) -> bool {
        self.values == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "Sup3r-S3cret/pa ss+é";

    fn masker(vals: &[&str]) -> SecretMasker {
        SecretMasker::from_values(vals.iter().map(|v| Zeroizing::new(v.to_string())).collect())
    }

    fn assert_masked(m: &SecretMasker, text: &str, secret: &str) {
        let r = m.mask(text);
        assert!(!r.contains(secret), "« {secret} » non masqué dans : {r}");
        assert!(r.contains(MASK), "aucun *** dans : {r}");
    }

    #[test]
    fn raw_value_in_output() {
        let m = masker(&[PW]);
        assert_eq!(m.len(), 1);
        assert_eq!(m.mask(&format!("mot de passe : {PW} fin")), "mot de passe : *** fin");
    }

    #[test]
    fn base64_variants() {
        let m = masker(&[PW]);
        for e in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
            let enc = e.encode(PW.as_bytes());
            assert_masked(&m, &format!("data={enc};"), &enc);
        }
        // Valeur dont l'encodage contient du bourrage et des caractères + / (versions std et URL).
        let v = "??>>??>>";
        let m = masker(&[v]);
        let (std, url) = (STANDARD.encode(v), URL_SAFE.encode(v));
        assert_eq!(std, "Pz8+Pj8/Pj4=");
        assert_eq!(url, "Pz8-Pj8_Pj4=");
        assert_masked(&m, &format!("x {std} y"), &std);
        assert_masked(&m, &format!("x {url} y"), &url);
        assert_masked(&m, &format!("x {} y", URL_SAFE_NO_PAD.encode(v)), &URL_SAFE_NO_PAD.encode(v));
    }

    #[test]
    fn hex_variants() {
        let m = masker(&[PW]);
        for upper in [false, true] {
            let h = hex(PW.as_bytes(), upper);
            assert_masked(&m, &format!("0x{h}"), &h);
        }
    }

    #[test]
    fn url_encoded_variants() {
        let m = masker(&[PW]);
        let enc = url_encode(PW, true, false);
        assert!(enc.contains("%2F") && enc.contains("%20"));
        assert_masked(&m, &format!("https://x/login?u=a&p={enc}&z=1"), &enc);
        let lower = url_encode(PW, false, false);
        assert_masked(&m, &format!("p={lower}"), &lower);
        let form = url_encode(PW, true, true);
        assert!(form.contains('+'));
        assert_masked(&m, &format!("p={form}"), &form);
    }

    #[test]
    fn escaped_newlines_and_json() {
        let v = "ligne1-secrete\nligne2-secrete";
        let m = masker(&[v]);
        assert_masked(&m, r#"{"value":"ligne1-secrete\nligne2-secrete"}"#, "ligne1-secrete\\nligne2");
        assert_masked(&m, "a ligne1-secrete\\r\\nligne2-secrete b", "ligne1-secrete\\r\\nligne2");
        assert_masked(&m, "a ligne1-secrete\r\nligne2-secrete b", "ligne1-secrete\r\nligne2");
        let q = "pa\"ss\\word";
        let m = masker(&[q]);
        assert_masked(&m, r#"{"p":"pa\"ss\\word"}"#, r#"pa\"ss\\word"#);
    }

    #[test]
    fn pem_blocks_and_lines() {
        let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACDqXlTbIM3wq4pHtDw1xK9Pq0pq7sL8m1Qq2PqkX7n2pQAAAJgAAAAA\n-----END OPENSSH PRIVATE KEY-----\n";
        let m = masker(&[key]);
        // Bloc complet (connu) et bloc inconnu.
        assert_eq!(m.mask(&format!("avant\n{key}après")), "avant\n***\naprès");
        let other = "-----BEGIN RSA PRIVATE KEY-----\r\nMIIEowIBAAKCAQEA\r\n-----END RSA PRIVATE KEY-----";
        assert_eq!(masker(&[]).mask(&format!("x {other} y")), "x *** y");
        // Bloc tronqué (sans fin) : masqué jusqu'au bout.
        assert_eq!(masker(&[]).mask("x -----BEGIN EC PRIVATE KEY-----\nMHcCAQEE"), "x ***");
        // Ligne du corps affichée seule.
        let line = "QyNTUxOQAAACDqXlTbIM3wq4pHtDw1xK9Pq0pq7sL8m1Qq2PqkX7n2pQAAAJgAAAAA";
        assert_masked(&m, &format!("grep: {line}"), line);
        // Clé JSON-échappée.
        let escaped = serde_json::to_string(key).unwrap();
        assert!(!m.mask(&escaped).contains("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ"));
    }

    #[test]
    fn short_values_ignored_and_regex_fallback() {
        let m = masker(&["abc", "  x ", ""]);
        assert!(m.is_empty());
        assert_eq!(m.mask("abc def"), "abc def");
        // Repli sur les motifs génériques.
        assert!(!m.mask("password=Hunter2").contains("Hunter2"));
        // mask_exact n'applique pas les motifs.
        assert_eq!(m.mask_exact("password=Hunter2"), "password=Hunter2");
    }

    #[test]
    fn longest_variant_first_and_debug_hides_values() {
        let m = masker(&["secret-long-value", "long"]);
        assert_eq!(m.mask("x secret-long-value y long"), "x *** y ***");
        let dbg = format!("{m:?}");
        assert!(!dbg.contains("secret"), "{dbg}");
        assert_eq!(m.len(), 2);
        assert_eq!(SecretMasker::empty().mask_exact("rien"), "rien");
    }

    #[test]
    fn cisco_type7_encodings_of_vault_values_are_masked() {
        // Exemple de référence : « cisco » avec la graine 08 donne 0822455D0A16.
        assert_eq!(type7("cisco", 8, true), "0822455D0A16");
        let pw = "Rout3r-Pass!";
        let m = masker(&[pw]);
        for seed in 0..16 {
            for upper in [true, false] {
                let enc = type7(pw, seed, upper);
                let line = format!("username admin privilege 15 password 7 {enc}");
                let r = m.mask_exact(&line);
                assert!(!r.contains(&enc), "graine {seed} : {r}");
            }
        }
        // Valeur avec saut de ligne (clé) : pas de variante type 7.
        assert!(masker(&["a\nbcdef"]).needles.iter().all(|n| !n.starts_with("00")));
    }

    #[test]
    fn device_secrets_are_masked_for_the_agent() {
        let m = SecretMasker::empty();
        let text = "username admin privilege 15 password 7 0822455D0A16\n\
                    enable password 7 094F471A1A0A\n\
                    enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0\n\
                    snmp-server community Publ1cRO RO\n\
                    tacacs-server key 7 02050D480809\n\
                    radius-server key RadKey99\n\
                    crypto isakmp key IkeSecret123 address 10.0.0.1\n\
                    tunnel-group X ipsec-attributes\n ikev1 pre-shared-key PskValue42\n\
                    sw01#show run | i secret\n";
        let r = m.mask_for_agent(text);
        for leak in ["0822455D0A16", "094F471A1A0A", "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "Publ1cRO", "02050D480809", "RadKey99", "IkeSecret123", "PskValue42"] {
            assert!(!r.contains(leak), "« {leak} » visible : {r}");
        }
        // Les motifs génériques (journal des actions) couvrent aussi la forme « mot-clé chiffre valeur ».
        for s in ["password 7 0822455D0A16", "secret 5 $1$abc", "key 7 02050D480809", "snmp-server community Publ1cRO RO"] {
            let r = crate::history::redact(&format!("x {s}"));
            assert!(r.contains("***"), "{s} → {r}");
        }
        assert!(!crate::history::redact("enable password Clair99").contains("Clair99"));
        assert!(!crate::history::redact("crypto isakmp key IkeSecret123 address 1.2.3.4").contains("IkeSecret123"));
    }

    #[test]
    fn host_password_from_vault_is_masked() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = crate::vault::Vault::new(dir.path().join("vault.json"));
        v.create("Mot-de-passe-maitre-tres-long-42").unwrap();
        v.add_password("srv".into(), Some("root".into()), crate::vault::Secret::new("Tr0ub4dor&3".into())).unwrap();
        let m = SecretMasker::from_values(v.secret_values());
        assert_eq!(m.mask("echo Tr0ub4dor&3 | sudo -S id"), "echo *** | sudo -S id");
        assert!(!m.mask("Mot-de-passe-maitre-tres-long-42").contains(MASK), "le mot de passe maître n'est pas dans le dictionnaire");
    }
}
