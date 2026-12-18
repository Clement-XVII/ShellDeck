//! Codes de secours : 10 codes à usage unique, montrés une seule fois, stockés hachés (Argon2id).

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

/// Nombre de codes générés.
pub const COUNT: usize = 10;
/// Alphabet sans caractères ambigus (0/O, 1/I/L) : 31 symboles.
const ALPHABET: &[u8; 31] = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ";
/// 10 symboles ≈ 49 bits d'entropie par code (attaque en ligne bornée par le verrou d'essais ;
/// hors ligne, il faut d'abord ouvrir le fichier scellé).
const LEN: usize = 10;

fn hasher() -> Argon2<'static> {
    // Paramètres modérés : jusqu'à 10 vérifications par saisie.
    let params = Params::new(8 * 1024, 2, 1, None).expect("paramètres Argon2 valides");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Génère `COUNT` codes au format `XXXXX-XXXXX`.
pub fn generate() -> Vec<Zeroizing<String>> {
    (0..COUNT)
        .map(|_| {
            let mut s = Zeroizing::new(String::with_capacity(LEN + 1));
            let mut i = 0;
            while i < LEN {
                let mut b = [0u8; 1];
                rand::rngs::OsRng.fill_bytes(&mut b);
                // Rejet pour une distribution uniforme sur 31 symboles.
                if b[0] >= 31 * 8 {
                    continue;
                }
                if i == LEN / 2 {
                    s.push('-');
                }
                s.push(ALPHABET[(b[0] % 31) as usize] as char);
                i += 1;
            }
            s
        })
        .collect()
}

/// Forme canonique d'une saisie : majuscules, sans espaces ni tirets.
pub fn normalize(input: &str) -> Zeroizing<String> {
    Zeroizing::new(input.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect())
}

/// Empreinte Argon2id (format PHC, sel aléatoire) d'un code.
pub fn hash(code: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let salt = SaltString::encode_b64(&salt).map_err(|_| CoreError::Other("sel invalide".into()))?;
    let n = normalize(code);
    Ok(hasher()
        .hash_password(n.as_bytes(), &salt)
        .map_err(|_| CoreError::Other("hachage impossible".into()))?
        .to_string())
}

/// Vrai si `input` correspond à l'empreinte.
pub fn matches(input: &str, phc: &str) -> bool {
    let n = normalize(input);
    if n.len() != LEN {
        return false;
    }
    match PasswordHash::new(phc) {
        Ok(h) => hasher().verify_password(n.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_et_verification() {
        let codes = generate();
        assert_eq!(codes.len(), COUNT);
        for c in &codes {
            assert_eq!(c.len(), LEN + 1);
            assert_eq!(&c[5..6], "-");
            assert!(c.chars().all(|ch| ch == '-' || ALPHABET.contains(&(ch as u8))));
        }
        let uniq: std::collections::HashSet<_> = codes.iter().map(|c| c.as_str().to_string()).collect();
        assert_eq!(uniq.len(), COUNT);
        let h = hash(&codes[0]).unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(matches(&codes[0], &h));
        // Saisie tolérante : minuscules, sans tiret, espaces.
        assert!(matches(&codes[0].to_lowercase().replace('-', " "), &h));
        assert!(!matches(&codes[1], &h));
        assert!(!matches("", &h));
        assert!(!matches(&codes[0], "pas-une-empreinte"));
    }
}
