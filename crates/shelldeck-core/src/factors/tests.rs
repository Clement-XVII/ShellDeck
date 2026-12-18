//! Tests sans matériel : authentificateur logiciel (clés ring) à la place des dialogues système.

use std::collections::HashMap;
use std::sync::Mutex;

use super::webauthn::testkeys::{assert_auth_data, SoftKey};
use super::webauthn::{sha256, Registration, FLAG_UP, FLAG_UV};
use crate::anchor::MemoryAnchors;
use super::*;
use platform::Assertion;

#[derive(Default)]
struct SoftAuth {
    fido: Mutex<HashMap<Vec<u8>, (SoftKey, u32)>>,
    hello: Mutex<HashMap<String, SoftKey>>,
    devices: Vec<KeyPresence>,
    /// Signe un autre défi que celui demandé (preuve détournée).
    sign_wrong: bool,
    ed25519: bool,
    /// La clé vérifie son PIN quand on le lui demande (drapeau UV).
    pin: bool,
}

impl SoftAuth {
    fn flags(&self, uv: bool) -> u8 {
        if uv && self.pin {
            FLAG_UP | FLAG_UV
        } else {
            FLAG_UP
        }
    }
}

impl PlatformAuth for SoftAuth {
    fn fido2_available(&self) -> bool {
        true
    }
    fn fido2_make_credential(&self, req: &MakeCredentialRequest) -> Result<Registration> {
        let key = if self.ed25519 { SoftKey::ed25519() } else { SoftKey::p256() };
        let mut id = vec![0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let ad = webauthn::testkeys::reg_auth_data(&req.rp_id, self.flags(req.user_verification), &id, &key);
        self.fido.lock().unwrap().insert(id, (key, 0));
        webauthn::parse_registration(&ad)
    }
    fn fido2_get_assertion(&self, req: &GetAssertionRequest) -> Result<Assertion> {
        let mut m = self.fido.lock().unwrap();
        let (key, count) = m.get_mut(&req.allow[0]).ok_or_else(|| CoreError::Other("clé inconnue".into()))?;
        *count += 1;
        let ad = assert_auth_data(&req.rp_id, self.flags(req.user_verification), *count);
        let mut signed = ad.clone();
        let cdj = if self.sign_wrong { webauthn::client_data_json("webauthn.get", b"autre") } else { req.client_data_json.clone() };
        signed.extend(sha256(&cdj));
        Ok(Assertion { authenticator_data: ad, signature: key.sign(&signed), device: None })
    }
    fn hello_available(&self) -> bool {
        true
    }
    fn hello_create(&self, name: &str) -> Result<Vec<u8>> {
        let k = SoftKey::p256();
        let spki = k.spki();
        self.hello.lock().unwrap().insert(name.into(), k);
        Ok(spki)
    }
    fn hello_sign(&self, name: &str, data: &[u8]) -> Result<Vec<u8>> {
        let m = self.hello.lock().unwrap();
        let k = m.get(name).ok_or_else(|| CoreError::Other("absente".into()))?;
        Ok(k.sign(if self.sign_wrong { b"autre" } else { data }))
    }
    fn hello_delete(&self, name: &str) {
        self.hello.lock().unwrap().remove(name);
    }
    fn fido_devices(&self) -> Vec<KeyPresence> {
        self.devices.clone()
    }
}

fn anchors() -> Arc<dyn Anchors> {
    Arc::new(MemoryAnchors::new())
}

fn store(dir: &Path, auth: SoftAuth) -> FactorStore {
    FactorStore::open_with(dir, &[7u8; 32], Arc::new(auth), anchors()).unwrap()
}

fn code_at(e_secret: &str, st: &FactorStore, step_delta: i64) -> String {
    let raw = totp::base32_decode(e_secret).unwrap();
    let step = totp::step_at(st.now().timestamp() as u64) as i64 + step_delta;
    totp::code_for_step(&raw, step as u64)
}

fn ch() -> Challenge {
    Challenge::new("test", b"commande", 60)
}

/// Enrôle un TOTP ; renvoie le secret base32.
fn enroll_totp(st: &mut FactorStore) -> String {
    let e = st.totp_begin("téléphone").unwrap();
    assert!(e.otpauth_uri.starts_with("otpauth://totp/ShellDeck:"));
    assert!(!e.qr.is_empty());
    let secret = e.secret_base32.clone();
    st.totp_confirm(e.id, &code_at(&secret, st, 0)).unwrap();
    secret
}

#[test]
fn magasin_scelle_vide_rechargement_et_alteration() {
    let dir = tempfile::tempdir().unwrap();
    let mut st = store(dir.path(), SoftAuth::default());
    assert!(st.list().is_empty() && !st.has_any() && !st.has_strong());
    enroll_totp(&mut st);
    let path = dir.path().join(FACTORS_FILE);
    let raw = std::fs::read_to_string(&path).unwrap();
    // Rien en clair dans le fichier.
    assert!(raw.contains("shelldeck-factors") && !raw.contains("téléphone") && !raw.contains("totp"));

    let again = FactorStore::open(dir.path(), &[7u8; 32], anchors()).unwrap();
    assert_eq!(again.list().len(), 1);
    assert_eq!(again.list()[0].kind, FactorKind::Totp);
    assert_eq!(again.list()[0].label, "téléphone");

    // Mauvaise clé : erreur, jamais une liste vide.
    assert!(FactorStore::open(dir.path(), &[8u8; 32], anchors()).is_err());
    // Fichier altéré.
    let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let mut ct = B64.decode(v["ciphertext"].as_str().unwrap()).unwrap();
    ct[3] ^= 1;
    v["ciphertext"] = B64.encode(ct).into();
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(FactorStore::open(dir.path(), &[7u8; 32], anchors()).is_err());
    // Version inconnue.
    std::fs::write(&path, raw.replace("\"version\": 1", "\"version\": 2")).unwrap();
    assert!(FactorStore::open(dir.path(), &[7u8; 32], anchors()).is_err());
    // Illisible.
    std::fs::write(&path, b"{").unwrap();
    assert!(FactorStore::open(dir.path(), &[7u8; 32], anchors()).is_err());
}

#[test]
fn totp_confirmation_rejeu_et_defis() {
    let dir = tempfile::tempdir().unwrap();
    let mut st = store(dir.path(), SoftAuth::default());
    let e = st.totp_begin("").unwrap();
    let secret = e.secret_base32.clone();
    // Mauvais code (hors fenêtre) : refusé, enrôlement conservé.
    assert!(st.totp_confirm(e.id, &code_at(&secret, &st, 5)).is_err());
    let info = st.totp_confirm(e.id, &code_at(&secret, &st, 0)).unwrap();
    assert_eq!(info.label, "Application TOTP");
    assert!(!info.strong);
    // Le code de confirmation ne peut pas resservir (anti-rejeu du pas).
    let r = FactorResponse::Totp { code: code_at(&secret, &st, 0) };
    assert!(st.verify(&r, &ch()).is_err());
    // Pas suivant (dérive d'horloge) : accepté.
    let c = ch();
    let r = FactorResponse::Totp { code: code_at(&secret, &st, 1) };
    let v = st.verify(&r, &c).unwrap();
    assert_eq!((v.kind, v.factor_id, v.strong), (FactorKind::Totp, info.id, false));
    // Même défi réutilisé : refusé même avec un code neuf.
    st.now_offset = Duration::seconds(30);
    let r2 = FactorResponse::Totp { code: code_at(&secret, &st, 1) };
    assert!(st.verify(&r2, &c).is_err());
    // Défi expiré.
    let mut old = ch();
    old.expires = Utc::now() - Duration::seconds(1);
    assert!(st.verify(&r2, &old).is_err());
    // Nouveau défi : accepté.
    assert!(st.verify(&r2, &ch()).is_ok());
    // Enrôlement en attente expiré.
    let e = st.totp_begin("x").unwrap();
    st.now_offset = Duration::minutes(11);
    let code = code_at(&e.secret_base32, &st, 0);
    assert!(st.totp_confirm(e.id, &code).is_err());
}

#[test]
fn verrou_apres_cinq_echecs_persistant() {
    let dir = tempfile::tempdir().unwrap();
    let mut st = store(dir.path(), SoftAuth::default());
    let secret = enroll_totp(&mut st);
    let good = code_at(&secret, &st, 1);
    let bad = if good == "123456" { "654321" } else { "123456" };
    for _ in 0..MAX_FAILURES {
        assert!(st.verify(&FactorResponse::Totp { code: bad.into() }, &ch()).is_err());
    }
    assert!(st.locked_until().is_some());
    // Bon code refusé pendant le verrou.
    assert!(st.verify(&FactorResponse::Totp { code: good.clone() }, &ch()).is_err());
    // Persistant : rechargement du fichier.
    let mut st2 = store(dir.path(), SoftAuth::default());
    assert!(st2.locked_until().is_some());
    assert!(st2.verify(&FactorResponse::Totp { code: good }, &ch()).is_err());
    // Les codes de secours sont aussi bloqués.
    let codes = st2.backup_generate().unwrap();
    assert!(st2.verify(&FactorResponse::Backup { code: codes[0].clone() }, &ch()).is_err());
    // Après 5 minutes : de nouveau accepté.
    st2.now_offset = Duration::seconds(LOCKOUT_SECS + 31);
    assert!(st2.locked_until().is_none());
    let good = code_at(&secret, &st2, 0);
    let mut c = ch();
    c.expires = st2.now() + Duration::seconds(60); // horloge du magasin avancée
    assert!(st2.verify(&FactorResponse::Totp { code: good }, &c).is_ok());
}

#[test]
fn codes_de_secours_usage_unique() {
    let dir = tempfile::tempdir().unwrap();
    let mut st = store(dir.path(), SoftAuth::default());
    assert!(st.verify(&FactorResponse::Backup { code: "AAAAA-AAAAA".into() }, &ch()).is_err());
    let codes = st.backup_generate().unwrap();
    assert_eq!(codes.len(), 10);
    // Les codes de secours seuls ne comptent pas comme facteur.
    assert!(!st.has_any());
    let v = st.verify(&FactorResponse::Backup { code: codes[3].to_lowercase() }, &ch()).unwrap();
    assert_eq!(v.kind, FactorKind::Backup);
    assert_eq!(st.list()[0].remaining, Some(9));
    // Déjà utilisé.
    assert!(st.verify(&FactorResponse::Backup { code: codes[3].clone() }, &ch()).is_err());
    // Régénération : les anciens codes ne valent plus rien.
    let fresh = st.backup_generate().unwrap();
    assert_eq!(st.list().len(), 1);
    assert_eq!(st.list()[0].remaining, Some(10));
    assert!(st.verify(&FactorResponse::Backup { code: codes[4].clone() }, &ch()).is_err());
    assert!(st.verify(&FactorResponse::Backup { code: fresh[0].clone() }, &ch()).is_ok());
}

#[test]
fn fido2_enrolement_et_verification() {
    for ed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let dev = KeyPresence { vid: 0x1050, pid: 0x0407, serial: None, product: Some("YubiKey".into()), path: String::new() };
        let mut st = store(dir.path(), SoftAuth { devices: vec![dev.clone()], ed25519: ed, ..Default::default() });
        let info = st.fido2_enroll("clé bleue", false).unwrap();
        assert_eq!(info.user_verification, Some(false));
        assert!(info.strong && st.has_strong() && st.has_any());
        assert_eq!(info.device.as_ref(), Some(&dev));
        assert_eq!(st.enrolled_devices(), vec![dev.clone()]);
        let resp = FactorResponse::Fido2 { factor_id: info.id };
        let v = st.verify(&resp, &ch()).unwrap();
        assert!(v.strong);
        assert_eq!(v.kind, FactorKind::Fido2);
        // Compteur mémorisé et croissant.
        assert!(st.verify(&resp, &ch()).is_ok());
        // Mauvais identifiant de facteur.
        assert!(st.verify(&FactorResponse::Fido2 { factor_id: Uuid::new_v4() }, &ch()).is_err());
        // Réassociation du périphérique.
        let i2 = st.fido2_bind_device(info.id, None).unwrap();
        assert!(i2.device.is_none());
    }
}

#[test]
fn fido2_preuve_pour_un_autre_defi_refusee() {
    let dir = tempfile::tempdir().unwrap();
    let mut st = store(dir.path(), SoftAuth { sign_wrong: true, ..Default::default() });
    let info = st.fido2_enroll("", false).unwrap();
    assert_eq!(info.label, "Clé FIDO2");
    // Plusieurs (ici zéro) clés présentes : pas d'association automatique.
    assert!(info.device.is_none());
    assert!(st.verify(&FactorResponse::Fido2 { factor_id: info.id }, &ch()).is_err());
}

#[test]
fn hello_enrolement_verification_et_retrait() {
    let dir = tempfile::tempdir().unwrap();
    let auth = Arc::new(SoftAuth::default());
    let mut st = FactorStore::open_with(dir.path(), &[7u8; 32], auth.clone(), anchors()).unwrap();
    let info = st.hello_enroll("").unwrap();
    assert!(info.strong);
    let v = st.verify(&FactorResponse::Hello { factor_id: info.id }, &ch()).unwrap();
    assert_eq!(v.kind, FactorKind::Hello);
    // Un défi déjà approuvé ne se rejoue pas.
    let c = ch();
    st.verify(&FactorResponse::Hello { factor_id: info.id }, &c).unwrap();
    assert!(st.verify(&FactorResponse::Hello { factor_id: info.id }, &c).is_err());
    // Retrait : la clé Hello du système est supprimée.
    assert_eq!(auth.hello.lock().unwrap().len(), 1);
    st.remove(info.id).unwrap();
    assert!(auth.hello.lock().unwrap().is_empty());
    assert!(st.remove(info.id).is_err());
    assert!(st.list().is_empty());

    let mut bad = store(dir.path(), SoftAuth { sign_wrong: true, ..Default::default() });
    let info = bad.hello_enroll("pc").unwrap();
    assert!(bad.verify(&FactorResponse::Hello { factor_id: info.id }, &ch()).is_err());
}

#[test]
fn defi_lie_au_contenu() {
    let a = Challenge::new("agent-approve", b"rm -rf /tmp/x", 60);
    let b = Challenge::new("agent-approve", b"rm -rf /tmp/x", 60);
    assert_eq!(a.digest, b.digest);
    assert_ne!(a.signing_bytes(), b.signing_bytes()); // nonce et identifiant différents
    let mut c = a.clone();
    c.digest = webauthn::sha256(b"autre commande");
    assert_ne!(a.signing_bytes(), c.signing_bytes());
    let mut d = a.clone();
    d.purpose = "policy".into();
    assert_ne!(a.signing_bytes(), d.signing_bytes());
}

#[test]
fn reponse_json_et_debug() {
    let r: FactorResponse = serde_json::from_str(r#"{"kind":"totp","code":"123456"}"#).unwrap();
    assert_eq!(format!("{r:?}"), "Totp(***)");
    let id = Uuid::new_v4();
    let r: FactorResponse = serde_json::from_str(&format!(r#"{{"kind":"fido2","factorId":"{id}"}}"#)).unwrap();
    assert!(matches!(r, FactorResponse::Fido2 { factor_id } if factor_id == id));
    let info = serde_json::to_value(FactorInfo {
        id,
        kind: FactorKind::Hello,
        label: "x".into(),
        created: Utc::now(),
        strong: true,
        device: None,
        remaining: None,
        user_verification: None,
    })
    .unwrap();
    assert_eq!(info["kind"], "hello");
}

#[test]
fn fido2_pin_exige_controle_le_drapeau_uv() {
    // Clé qui vérifie son PIN : enrôlement et vérification acceptés, drapeau UV exigé.
    let dir = tempfile::tempdir().unwrap();
    let auth = Arc::new(SoftAuth { pin: true, ..Default::default() });
    let mut st = FactorStore::open_with(dir.path(), &[7u8; 32], auth.clone(), anchors()).unwrap();
    let info = st.fido2_enroll("clé avec PIN", true).unwrap();
    assert_eq!(info.user_verification, Some(true));
    assert!(st.verify(&FactorResponse::Fido2 { factor_id: info.id }, &ch()).is_ok());
    // Clé qui ne vérifie pas le PIN (toucher seul) : enrôlement refusé…
    let dir2 = tempfile::tempdir().unwrap();
    let mut st2 = store(dir2.path(), SoftAuth::default());
    assert!(st2.fido2_enroll("sans PIN", true).is_err());
    // … et une assertion sans UV pour un facteur « PIN exigé » est refusée.
    let creds = std::mem::take(&mut *auth.fido.lock().unwrap());
    let nopin = Arc::new(SoftAuth::default());
    *nopin.fido.lock().unwrap() = creds;
    let path = dir.path();
    let mut st3 = FactorStore::open_with(path, &[7u8; 32], nopin, anchors()).unwrap();
    let e = st3.verify(&FactorResponse::Fido2 { factor_id: info.id }, &ch()).unwrap_err();
    assert!(e.to_string().contains("PIN"), "{e}");
}

#[test]
fn copie_ancienne_du_fichier_refusee() {
    // Ancres partagées (le coffre en pratique) : une copie plus ancienne de factors.json ne
    // peut pas effacer le verrou après 5 échecs ni ramener un facteur retiré.
    let dir = tempfile::tempdir().unwrap();
    let a: Arc<dyn Anchors> = Arc::new(MemoryAnchors::new());
    let mut st = FactorStore::open_with(dir.path(), &[7u8; 32], Arc::new(SoftAuth::default()), a.clone()).unwrap();
    let secret = enroll_totp(&mut st);
    let path = dir.path().join(FACTORS_FILE);
    let before = std::fs::read(&path).unwrap();
    let good = code_at(&secret, &st, 1);
    let bad = if good == "123456" { "654321" } else { "123456" };
    for _ in 0..MAX_FAILURES {
        let _ = st.verify(&FactorResponse::Totp { code: bad.into() }, &ch());
    }
    assert!(st.locked_until().is_some());
    drop(st);
    std::fs::write(&path, &before).unwrap();
    let e = FactorStore::open_with(dir.path(), &[7u8; 32], Arc::new(SoftAuth::default()), a.clone()).err().expect("copie ancienne refusée");
    assert!(e.to_string().contains("version antérieure"), "{e}");
    // Fichier supprimé : refusé aussi (sinon : plus aucun facteur exigé).
    std::fs::remove_file(&path).unwrap();
    assert!(FactorStore::open_with(dir.path(), &[7u8; 32], Arc::new(SoftAuth::default()), a).is_err());
}
