//! Partie vérifiable sans matériel de FIDO2 / WebAuthn et de Windows Hello : données client,
//! données d'authentificateur, clés COSE, vérification des signatures (ring).

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use super::cbor;
use crate::error::{CoreError, Result};

/// Identifiant de « partie de confiance » (RP) des credentials ShellDeck.
pub const RP_ID: &str = "shelldeck.local";
/// Origine déclarée dans les données client.
pub const ORIGIN: &str = "https://shelldeck.local";

/// Indicateurs des données d'authentificateur.
pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_AT: u8 = 0x40;

/// Algorithmes COSE pris en charge.
pub const COSE_ES256: i32 = -7;
pub const COSE_EDDSA: i32 = -8;

/// `clientDataJSON` construit côté Rust : le défi est l'empreinte de la demande à approuver.
pub fn client_data_json(kind: &str, challenge: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#,
        B64URL.encode(challenge)
    )
    .into_bytes()
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Clé publique d'un credential FIDO2 (ES256 : point P-256 non compressé de 65 octets ;
/// EdDSA : clé Ed25519 de 32 octets). Stockée en base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKey {
    pub alg: i32,
    pub key: String,
}

impl PublicKey {
    pub fn es256(point: &[u8]) -> Result<Self> {
        if point.len() != 65 || point[0] != 0x04 {
            return Err(CoreError::Invalid("clé publique P-256 invalide".into()));
        }
        Ok(PublicKey { alg: COSE_ES256, key: B64.encode(point) })
    }
    pub fn ed25519(key: &[u8]) -> Result<Self> {
        if key.len() != 32 {
            return Err(CoreError::Invalid("clé publique Ed25519 invalide".into()));
        }
        Ok(PublicKey { alg: COSE_EDDSA, key: B64.encode(key) })
    }

    /// Clé publique d'une structure COSE_Key (RFC 9053).
    pub fn from_cose(v: &cbor::Value) -> Result<Self> {
        let unsupported = || CoreError::Invalid("algorithme de clé non pris en charge (ES256 ou EdDSA attendu)".into());
        let kty = v.get_int(1).and_then(cbor::Value::as_int).ok_or_else(unsupported)?;
        let alg = v.get_int(3).and_then(cbor::Value::as_int).ok_or_else(unsupported)?;
        let crv = v.get_int(-1).and_then(cbor::Value::as_int).ok_or_else(unsupported)?;
        let x = v.get_int(-2).and_then(cbor::Value::as_bytes).ok_or_else(unsupported)?;
        match (kty, alg, crv) {
            (2, -7, 1) => {
                let y = v.get_int(-3).and_then(cbor::Value::as_bytes).ok_or_else(unsupported)?;
                if x.len() != 32 || y.len() != 32 {
                    return Err(unsupported());
                }
                let mut p = Vec::with_capacity(65);
                p.push(0x04);
                p.extend_from_slice(x);
                p.extend_from_slice(y);
                Self::es256(&p)
            }
            (1, -8, 6) => Self::ed25519(x),
            _ => Err(unsupported()),
        }
    }

    /// Vérifie une signature (ES256 : DER/ASN.1 ; EdDSA : 64 octets).
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(key) = B64.decode(&self.key) else { return false };
        let alg: &dyn signature::VerificationAlgorithm = match self.alg {
            COSE_ES256 => &signature::ECDSA_P256_SHA256_ASN1,
            COSE_EDDSA => &signature::ED25519,
            _ => return false,
        };
        UnparsedPublicKey::new(alg, key).verify(msg, sig).is_ok()
    }
}

/// Résultat d'un enrôlement, quel que soit le transport (webauthn.dll, U2F/hidraw…).
#[derive(Debug, Clone)]
pub struct Registration {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub credential_id: Vec<u8>,
    pub public_key: PublicKey,
    /// Périphérique qui a répondu, si le transport le sait.
    pub device: Option<super::KeyPresence>,
}

/// Lit des données d'authentificateur d'enrôlement (avec « attested credential data »).
pub fn parse_registration(auth_data: &[u8]) -> Result<Registration> {
    let bad = || CoreError::Invalid("données d'authentificateur invalides".into());
    if auth_data.len() < 37 + 18 {
        return Err(bad());
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&auth_data[..32]);
    let flags = auth_data[32];
    if flags & FLAG_AT == 0 {
        return Err(bad());
    }
    let sign_count = u32::from_be_bytes(auth_data[33..37].try_into().map_err(|_| bad())?);
    // AAGUID (16) puis longueur de l'identifiant (2, gros-boutiste).
    let len = u16::from_be_bytes(auth_data[53..55].try_into().map_err(|_| bad())?) as usize;
    let start = 55;
    let cred = auth_data.get(start..start + len).ok_or_else(bad)?.to_vec();
    if cred.is_empty() {
        return Err(bad());
    }
    let (cose, _) = cbor::decode(&auth_data[start + len..])?;
    Ok(Registration { rp_id_hash, flags, sign_count, credential_id: cred, public_key: PublicKey::from_cose(&cose)?, device: None })
}

/// Contrôles communs d'un enrôlement : RP attendue, présence de l'utilisateur.
pub fn check_registration(reg: &Registration, rp_id: &str) -> Result<()> {
    if reg.rp_id_hash != sha256(rp_id.as_bytes()) {
        return Err(CoreError::Invalid("réponse de la clé pour une autre partie de confiance".into()));
    }
    if reg.flags & FLAG_UP == 0 {
        return Err(CoreError::Invalid("présence de l'utilisateur non confirmée par la clé".into()));
    }
    Ok(())
}

/// Vérifie une assertion : RP, présence (toucher), compteur strictement croissant (clone),
/// signature sur `authData || SHA-256(clientDataJSON)`. Renvoie le nouveau compteur.
pub fn verify_assertion(
    pk: &PublicKey,
    rp_id: &str,
    auth_data: &[u8],
    client_data_json: &[u8],
    sig: &[u8],
    prev_count: u32,
) -> Result<u32> {
    let refused = |why: &str| CoreError::Invalid(format!("assertion FIDO2 refusée : {why}"));
    if auth_data.len() < 37 {
        return Err(refused("données d'authentificateur tronquées"));
    }
    if auth_data[..32] != sha256(rp_id.as_bytes()) {
        return Err(refused("autre partie de confiance"));
    }
    if auth_data[32] & FLAG_UP == 0 {
        return Err(refused("présence de l'utilisateur non confirmée"));
    }
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(&sha256(client_data_json));
    if !pk.verify(&signed, sig) {
        return Err(refused("signature invalide"));
    }
    let count = u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    // Compteur nul des deux côtés : authentificateur sans compteur (autorisé par WebAuthn).
    if (count != 0 || prev_count != 0) && count <= prev_count {
        return Err(refused("compteur de signatures non croissant (clé clonée ?)"));
    }
    Ok(count)
}

/// Vérifie une signature avec une clé publique X.509 SubjectPublicKeyInfo (DER) : clé Windows
/// Hello (RSA PKCS#1 v1.5 ou PSS, SHA-256) ou ECDSA P-256 (DER).
pub fn verify_spki(spki_der: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use x509_parser::prelude::FromDer;
    let Ok((_, spki)) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki_der) else { return false };
    let key: &[u8] = &spki.subject_public_key.data;
    match spki.algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.1" => [&signature::RSA_PKCS1_2048_8192_SHA256, &signature::RSA_PSS_2048_8192_SHA256]
            .iter()
            .any(|alg| UnparsedPublicKey::new(*alg, key).verify(msg, sig).is_ok()),
        "1.2.840.10045.2.1" => UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, key).verify(msg, sig).is_ok(),
        _ => false,
    }
}

/// Vrai si la clé SPKI est d'un type vérifiable (contrôle à l'enrôlement).
pub fn spki_supported(spki_der: &[u8]) -> bool {
    use x509_parser::prelude::FromDer;
    x509_parser::x509::SubjectPublicKeyInfo::from_der(spki_der)
        .map(|(_, s)| matches!(s.algorithm.algorithm.to_id_string().as_str(), "1.2.840.113549.1.1.1" | "1.2.840.10045.2.1"))
        .unwrap_or(false)
}

#[cfg(test)]
pub(crate) mod testkeys {
    //! Authentificateur logiciel pour les tests (clés ring générées à la volée).
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    pub enum SoftKey {
        P256(EcdsaKeyPair),
        Ed(Ed25519KeyPair),
    }

    impl SoftKey {
        pub fn p256() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            SoftKey::P256(EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap())
        }
        pub fn ed25519() -> Self {
            let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
            SoftKey::Ed(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap())
        }
        pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
            match self {
                SoftKey::P256(k) => k.sign(&SystemRandom::new(), msg).unwrap().as_ref().to_vec(),
                SoftKey::Ed(k) => k.sign(msg).as_ref().to_vec(),
            }
        }
        pub fn cose(&self) -> cbor::Value {
            use cbor::{int, Value};
            match self {
                SoftKey::P256(k) => {
                    let p = k.public_key().as_ref();
                    Value::Map(vec![
                        (int(1), int(2)),
                        (int(3), int(-7)),
                        (int(-1), int(1)),
                        (int(-2), Value::Bytes(p[1..33].to_vec())),
                        (int(-3), Value::Bytes(p[33..65].to_vec())),
                    ])
                }
                SoftKey::Ed(k) => Value::Map(vec![
                    (int(1), int(1)),
                    (int(3), int(-8)),
                    (int(-1), int(6)),
                    (int(-2), Value::Bytes(k.public_key().as_ref().to_vec())),
                ]),
            }
        }
        /// SubjectPublicKeyInfo DER d'une clé P-256 (préfixe fixe + point).
        pub fn spki(&self) -> Vec<u8> {
            let SoftKey::P256(k) = self else { panic!("P-256 seulement") };
            let mut der = vec![
                0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
                0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
            ];
            der.extend_from_slice(k.public_key().as_ref());
            der
        }
    }

    /// Données d'authentificateur d'enrôlement.
    pub fn reg_auth_data(rp_id: &str, flags: u8, cred: &[u8], key: &SoftKey) -> Vec<u8> {
        let mut a = sha256(rp_id.as_bytes()).to_vec();
        a.push(flags | FLAG_AT);
        a.extend(0u32.to_be_bytes());
        a.extend([0u8; 16]);
        a.extend((cred.len() as u16).to_be_bytes());
        a.extend(cred);
        a.extend(cbor::encode(&key.cose()));
        a
    }

    /// Données d'authentificateur d'assertion.
    pub fn assert_auth_data(rp_id: &str, flags: u8, count: u32) -> Vec<u8> {
        let mut a = sha256(rp_id.as_bytes()).to_vec();
        a.push(flags);
        a.extend(count.to_be_bytes());
        a
    }
}

#[cfg(test)]
mod tests {
    use super::testkeys::*;
    use super::*;

    #[test]
    fn enrolement_et_assertion_es256_et_eddsa() {
        for key in [SoftKey::p256(), SoftKey::ed25519()] {
            let ad = reg_auth_data(RP_ID, FLAG_UP, b"cred-1", &key);
            let reg = parse_registration(&ad).unwrap();
            check_registration(&reg, RP_ID).unwrap();
            assert_eq!(reg.credential_id, b"cred-1");
            assert!(check_registration(&reg, "autre.example").is_err());

            let cdj = client_data_json("webauthn.get", &[9u8; 32]);
            let ad = assert_auth_data(RP_ID, FLAG_UP, 5);
            let mut signed = ad.clone();
            signed.extend(sha256(&cdj));
            let sig = key.sign(&signed);
            assert_eq!(verify_assertion(&reg.public_key, RP_ID, &ad, &cdj, &sig, 4).unwrap(), 5);
            // Compteur non croissant : refus (clonage).
            assert!(verify_assertion(&reg.public_key, RP_ID, &ad, &cdj, &sig, 5).is_err());
            // Données client différentes (autre demande) : signature invalide.
            let other = client_data_json("webauthn.get", &[8u8; 32]);
            assert!(verify_assertion(&reg.public_key, RP_ID, &ad, &other, &sig, 0).is_err());
            // Autre RP.
            assert!(verify_assertion(&reg.public_key, "x.example", &ad, &cdj, &sig, 0).is_err());
            // Sans présence (UP) : refus même avec une signature valide.
            let ad0 = assert_auth_data(RP_ID, 0, 6);
            let mut s0 = ad0.clone();
            s0.extend(sha256(&cdj));
            assert!(verify_assertion(&reg.public_key, RP_ID, &ad0, &cdj, &key.sign(&s0), 0).is_err());
        }
    }

    #[test]
    fn compteur_nul_autorise() {
        let key = SoftKey::p256();
        let pk = PublicKey::from_cose(&key.cose()).unwrap();
        let cdj = client_data_json("webauthn.get", b"x");
        let ad = assert_auth_data(RP_ID, FLAG_UP, 0);
        let mut m = ad.clone();
        m.extend(sha256(&cdj));
        assert_eq!(verify_assertion(&pk, RP_ID, &ad, &cdj, &key.sign(&m), 0).unwrap(), 0);
    }

    #[test]
    fn cose_non_pris_en_charge() {
        use cbor::{int, Value};
        let rsa = Value::Map(vec![(int(1), int(3)), (int(3), int(-257)), (int(-1), Value::Bytes(vec![1; 256]))]);
        assert!(PublicKey::from_cose(&rsa).is_err());
        assert!(parse_registration(&[0u8; 40]).is_err());
    }

    /// Clé RSA 2048 de test (générée pour ces tests uniquement) : format des clés Windows Hello.
    const RSA_PKCS1: &str = "MIIEowIBAAKCAQEAoI02o+lc8eMpaZkVx4hsA9nFcD9vqemisHen9VRZO9EtEDAyAiHiGSoK5SFhWVpMPhjbkRHpNTx+ZxcFvCcU/OuDIzocFnJWPw4467GWOIg4sgJZboZNx3Eig+4wsbzxjCRpD/ePQFP8303xg8VwKUq7/AjYXl2zXeP7By6R13c/l3GLSEF4nR40hTz7t0Snookh+KMBY7+PBAT7s1uF6h2bTPBWcB6uMme2313h0pkSckHN3D3HD+7i9NZAhPt54eFSoPmfkJTMrFHn2f7YaKG6kv36HhoacVNi6sQK5qK5BH1+0NxZXJuXePbzZOaYvAH+OhXX21k2lTIukElYswIDAQABAoIBACavP94oyYNi98SA5VWJknUvELqmHlKzf8bDXg3nwASAtznyUupenarwjWV+MIWmEz7XIHiI90cjh1Vxn6khRZZXbOadBs2FyTAyThbEWGzQrdB+bmwKIk2O/gEJ8GOzIgRhdYsqXDLkycZIcowMk6TvY/Irc27xZtmVqBOn7e4bZNqL37x/SEnnCnqI05ZMMiW2mxYI8FaEq4g5qUqrbuAcpw8RNiCBUVITgDXDPc8myjux+L+LsbH4KUe8hzM8dsVOIeiCx+oI7E5ChHarDW/nlnkUj3esL1zpbbH2lGrB+WRMjQuscfHk55hEHcbAtyAPyCWhzGabOA3aASZnqIECgYEAzdGTW0U6Z7949qgqlOGPD+ur89sTAfIitKs61C+VMZs3oMPVIhUAC69F3c3gDQZkUa6A2OMI3amD9cZ+VKG3VrKQ1hAfhnD+3cVZMGvpM8Br1zO6+/6yY/WPq9Mbw+uLcbcvuvtSjcrpAXMTBPr9QIaPBe37Te5xtWrLc6xUu3MCgYEAx7I9aS9JEUSiK+Q/rd9seGkuY1xZqokOBsTONxKa1y1MjDgTUov9rdqlbycP49X42CJYmDeyJMoKk28xkL/Aaq61QWYO0//YfkKJ2Ub1CiS3agAANSAbnT17dzpYlxwwY1wv5baMtApU8F5QYygh5KepmaVylZdgkDWBYdUkHcECgYAcc/CPGY7tcMbkMnNQia4hYU8wMwT5q+OoXlOPqdRSO0cBbpE0WPrcoqph82gZ5NxRfnJJiXlcS2b2vy4PvRt/XMgxD6GMEGrrdbDSxNhEU0GVSo168Mbwkq397v1TpGhunAh5LO1ItNhpXuMuORRxqyhyhWfMaj5F+jGOGDDOiQKBgC86zKNv94wJ+4D9/sGUsgbYeYwub1aSC6s2KL+FuvFhWVVgfdFsIpdXuwDK8EsmdDBKD0IRCiUBU/cCuWpOr6eLonrRNHiXbhCOlCO7UIERpf9/+IyYB2/s9qKAPiufEyKszvc5cZWzS9t9su2AtGNr9ATOyIbwwnnY7bzBuEUBAoGBAMjQsyqZ5nrq0UT8WYJfk7rNMPUolydp9G4jvuLB2n9ltTvK/SbJcUX4uuJ/tWIpGTBorWQoyqa0P0biWUVWg+aAPZonbDtwDdnH3QIBizOhSrG+AF/ZPW45M8CBfB341VBkGrlxFFFEMio7lWjxiYvwQQ7RML7386aCYS1wQ8e1";
    const RSA_SPKI: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoI02o+lc8eMpaZkVx4hsA9nFcD9vqemisHen9VRZO9EtEDAyAiHiGSoK5SFhWVpMPhjbkRHpNTx+ZxcFvCcU/OuDIzocFnJWPw4467GWOIg4sgJZboZNx3Eig+4wsbzxjCRpD/ePQFP8303xg8VwKUq7/AjYXl2zXeP7By6R13c/l3GLSEF4nR40hTz7t0Snookh+KMBY7+PBAT7s1uF6h2bTPBWcB6uMme2313h0pkSckHN3D3HD+7i9NZAhPt54eFSoPmfkJTMrFHn2f7YaKG6kv36HhoacVNi6sQK5qK5BH1+0NxZXJuXePbzZOaYvAH+OhXX21k2lTIukElYswIDAQAB";

    #[test]
    fn spki_rsa_hello_pkcs1_et_pss() {
        use ring::rand::SystemRandom;
        use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256, RSA_PSS_SHA256};
        let k = RsaKeyPair::from_der(&B64.decode(RSA_PKCS1).unwrap()).unwrap();
        let spki = B64.decode(RSA_SPKI).unwrap();
        assert!(spki_supported(&spki));
        for pad in [&RSA_PKCS1_SHA256 as &dyn ring::signature::RsaEncoding, &RSA_PSS_SHA256] {
            let mut sig = vec![0u8; k.public().modulus_len()];
            k.sign(pad, &SystemRandom::new(), b"defi", &mut sig).unwrap();
            assert!(verify_spki(&spki, b"defi", &sig));
            assert!(!verify_spki(&spki, b"autre", &sig));
        }
    }

    #[test]
    fn spki_p256() {
        let key = SoftKey::p256();
        let spki = key.spki();
        assert!(spki_supported(&spki));
        let sig = key.sign(b"demande");
        assert!(verify_spki(&spki, b"demande", &sig));
        assert!(!verify_spki(&spki, b"autre", &sig));
        assert!(!verify_spki(b"pas du DER", b"demande", &sig));
    }
}
