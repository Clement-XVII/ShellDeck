//! FIDO sous Linux : protocole U2F (CTAP1) sur CTAPHID, directement sur `/dev/hidrawN`, sans
//! bibliothèque externe. U2F est pris en charge par la quasi-totalité des clés FIDO2 et ne
//! demande jamais le PIN de la clé : seule la présence (toucher) est exigée.
//!
//! Droits : les distributions récentes (systemd ≥ 244, règle `60-fido-id.rules`) donnent l'accès
//! aux clés de sécurité à l'utilisateur de la session ; sinon une règle udev est nécessaire.
//!
//! Les signatures U2F portent sur `SHA-256(rp) || indicateurs || compteur || SHA-256(clientData)`,
//! c'est-à-dire exactement le format WebAuthn : la vérification est commune (`webauthn`).
//!
//! Non testé sur matériel dans l'intégration continue : le découpage des trames et la lecture des
//! réponses sont couverts par des tests unitaires.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

use super::platform::{Assertion, GetAssertionRequest, MakeCredentialRequest};
use super::webauthn::{sha256, PublicKey, Registration, FLAG_UP};
use super::KeyPresence;
use crate::error::{CoreError, Result};

const PACKET: usize = 64;
const BROADCAST: [u8; 4] = [0xff; 4];
const CMD_MSG: u8 = 0x83;
const CMD_INIT: u8 = 0x86;
const CMD_KEEPALIVE: u8 = 0xbb;
const CMD_ERROR: u8 = 0xbf;

const SW_OK: u16 = 0x9000;
const SW_CONDITIONS: u16 = 0x6985; // en attente du toucher
const SW_WRONG_DATA: u16 = 0x6a80; // identifiant de clé inconnu de ce périphérique

/// Délai laissé à l'utilisateur pour toucher la clé.
const TOUCH_TIMEOUT: Duration = Duration::from_secs(30);

pub fn available() -> bool {
    true
}

fn err(msg: &str) -> CoreError {
    CoreError::Other(format!("Clé FIDO : {msg}"))
}

/// Découpe un message CTAPHID en trames de 64 octets.
fn frames(cid: [u8; 4], cmd: u8, data: &[u8]) -> Vec<[u8; PACKET]> {
    let mut out = Vec::new();
    let mut first = [0u8; PACKET];
    first[..4].copy_from_slice(&cid);
    first[4] = cmd;
    first[5] = (data.len() >> 8) as u8;
    first[6] = data.len() as u8;
    let n = data.len().min(PACKET - 7);
    first[7..7 + n].copy_from_slice(&data[..n]);
    out.push(first);
    let mut rest = &data[n..];
    let mut seq = 0u8;
    while !rest.is_empty() {
        let mut p = [0u8; PACKET];
        p[..4].copy_from_slice(&cid);
        p[4] = seq;
        let n = rest.len().min(PACKET - 5);
        p[5..5 + n].copy_from_slice(&rest[..n]);
        out.push(p);
        rest = &rest[n..];
        seq = seq.wrapping_add(1);
    }
    out
}

/// APDU U2F en longueur étendue.
fn apdu(ins: u8, p1: u8, data: &[u8]) -> Vec<u8> {
    let mut a = vec![0x00, ins, p1, 0x00, 0x00, (data.len() >> 8) as u8, data.len() as u8];
    a.extend_from_slice(data);
    a.extend([0x00, 0x00]);
    a
}

struct Dev {
    file: File,
    cid: [u8; 4],
    info: KeyPresence,
}

impl Dev {
    fn open(info: &KeyPresence) -> std::io::Result<Dev> {
        let file = OpenOptions::new().read(true).write(true).open(&info.path)?;
        let mut d = Dev { file, cid: BROADCAST, info: info.clone() };
        let mut nonce = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
        let resp = d.transact(CMD_INIT, &nonce).map_err(|_| std::io::Error::other("init"))?;
        if resp.len() < 12 || resp[..8] != nonce {
            return Err(std::io::Error::other("init"));
        }
        d.cid.copy_from_slice(&resp[8..12]);
        Ok(d)
    }

    fn write_packet(&mut self, p: &[u8; PACKET]) -> Result<()> {
        // Octet 0 : numéro de rapport (aucun pour les clés FIDO).
        let mut buf = [0u8; PACKET + 1];
        buf[1..].copy_from_slice(p);
        self.file.write_all(&buf).map_err(|_| err("écriture impossible"))
    }

    fn read_packet(&mut self, timeout: Duration) -> Result<Option<[u8; PACKET]>> {
        let mut pfd = libc::pollfd { fd: self.file.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY : un seul descripteur valide, durée bornée.
        let r = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis().min(i32::MAX as u128) as i32) };
        if r < 0 {
            return Err(err("lecture impossible"));
        }
        if r == 0 {
            return Ok(None);
        }
        let mut buf = [0u8; PACKET];
        let n = self.file.read(&mut buf).map_err(|_| err("clé retirée ?"))?;
        if n < 7 {
            return Err(err("trame trop courte"));
        }
        Ok(Some(buf))
    }

    /// Envoie un message et lit la réponse complète (trames de continuation comprises).
    fn transact(&mut self, cmd: u8, data: &[u8]) -> Result<Vec<u8>> {
        for f in frames(self.cid, cmd, data) {
            self.write_packet(&f)?;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(err("la clé ne répond pas"));
            }
            let Some(p) = self.read_packet(left)? else { continue };
            if p[..4] != self.cid || p[4] & 0x80 == 0 {
                continue; // autre canal, ou continuation orpheline
            }
            match p[4] {
                CMD_KEEPALIVE => continue,
                CMD_ERROR => return Err(err(&format!("erreur CTAPHID 0x{:02x}", p[7]))),
                c if c == cmd => {}
                _ => continue,
            }
            let total = (usize::from(p[5]) << 8) | usize::from(p[6]);
            if total > 7609 {
                return Err(err("réponse trop longue"));
            }
            let mut out = p[7..PACKET.min(7 + total)].to_vec();
            let mut seq = 0u8;
            while out.len() < total {
                let Some(c) = self.read_packet(deadline.saturating_duration_since(Instant::now()))? else {
                    return Err(err("réponse incomplète"));
                };
                if c[..4] != self.cid {
                    continue;
                }
                if c[4] != seq {
                    return Err(err("trame hors séquence"));
                }
                seq = seq.wrapping_add(1);
                let n = (total - out.len()).min(PACKET - 5);
                out.extend_from_slice(&c[5..5 + n]);
            }
            return Ok(out);
        }
    }

    /// APDU U2F : (données, mot d'état).
    fn u2f(&mut self, ins: u8, p1: u8, data: &[u8]) -> Result<(Vec<u8>, u16)> {
        let mut r = self.transact(CMD_MSG, &apdu(ins, p1, data))?;
        if r.len() < 2 {
            return Err(err("réponse U2F invalide"));
        }
        let sw = u16::from_be_bytes([r[r.len() - 2], r[r.len() - 1]]);
        r.truncate(r.len() - 2);
        Ok((r, sw))
    }
}

fn open_all() -> Result<Vec<Dev>> {
    let keys = super::presence::try_fido_devices()?;
    if keys.is_empty() {
        return Err(err("aucune clé détectée : branchez la clé USB"));
    }
    let mut denied = false;
    let devs: Vec<Dev> = keys
        .iter()
        .filter_map(|k| match Dev::open(k) {
            Ok(d) => Some(d),
            Err(e) => {
                denied |= e.kind() == std::io::ErrorKind::PermissionDenied;
                None
            }
        })
        .collect();
    if devs.is_empty() {
        return Err(err(if denied {
            "accès refusé à /dev/hidraw* (règle udev « uaccess » requise pour les clés de sécurité)"
        } else {
            "aucune clé utilisable"
        }));
    }
    Ok(devs)
}

/// Interroge toutes les clés tour à tour jusqu'au toucher de l'une d'elles.
fn until_touch(mut devs: Vec<Dev>, ins: u8, p1: u8, data: &[u8]) -> Result<(Vec<u8>, KeyPresence)> {
    let deadline = Instant::now() + TOUCH_TIMEOUT;
    while Instant::now() < deadline {
        let mut i = 0;
        while i < devs.len() {
            match devs[i].u2f(ins, p1, data) {
                Ok((r, SW_OK)) => return Ok((r, devs[i].info.clone())),
                Ok((_, SW_CONDITIONS)) => i += 1,
                Ok((_, SW_WRONG_DATA)) | Ok(_) | Err(_) => {
                    devs.remove(i);
                }
            }
        }
        if devs.is_empty() {
            return Err(err("aucune clé présente ne correspond à la clé enrôlée"));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Err(err("délai dépassé (touchez la clé quand elle clignote)"))
}

/// Le protocole U2F (CTAP1) utilisé sous Linux ne sait pas vérifier l'utilisateur (PIN).
const NO_UV: &str = "PIN de la clé (vérification de l'utilisateur) indisponible sous Linux : le transport U2F ne la prend pas en charge";

pub fn make_credential(req: &MakeCredentialRequest) -> Result<Registration> {
    if req.user_verification {
        return Err(err(NO_UV));
    }
    let app = sha256(req.rp_id.as_bytes());
    let mut data = sha256(&req.client_data_json).to_vec();
    data.extend_from_slice(&app);
    let (r, device) = until_touch(open_all()?, 0x01, 0x00, &data)?;
    let (public_key, handle) = parse_register(&r)?;
    if req.exclude.contains(&handle) {
        return Err(err("cette clé est déjà enrôlée"));
    }
    Ok(Registration { rp_id_hash: app, flags: FLAG_UP, sign_count: 0, credential_id: handle, public_key, device: Some(device) })
}

/// Réponse d'enregistrement U2F : 0x05 | point P-256 (65) | longueur | identifiant | …
fn parse_register(r: &[u8]) -> Result<(PublicKey, Vec<u8>)> {
    if r.len() < 67 || r[0] != 0x05 {
        return Err(err("réponse d'enregistrement invalide"));
    }
    let pk = PublicKey::es256(&r[1..66])?;
    let len = usize::from(r[66]);
    let handle = r.get(67..67 + len).ok_or_else(|| err("réponse d'enregistrement tronquée"))?.to_vec();
    if handle.is_empty() {
        return Err(err("identifiant de clé vide"));
    }
    Ok((pk, handle))
}

pub fn get_assertion(req: &GetAssertionRequest) -> Result<Assertion> {
    if req.user_verification {
        return Err(err(NO_UV));
    }
    let app = sha256(req.rp_id.as_bytes());
    let challenge = sha256(&req.client_data_json);
    let Some(handle) = req.allow.first() else { return Err(err("aucune clé enrôlée")) };
    if handle.len() > 255 {
        return Err(err("identifiant de clé invalide"));
    }
    let mut data = challenge.to_vec();
    data.extend_from_slice(&app);
    data.push(handle.len() as u8);
    data.extend_from_slice(handle);
    // P1 = 0x03 : présence de l'utilisateur exigée.
    let (r, device) = until_touch(open_all()?, 0x02, 0x03, &data)?;
    let (authenticator_data, signature) = parse_authenticate(&app, &r)?;
    Ok(Assertion { authenticator_data, signature, device: Some(device) })
}

/// Réponse d'authentification U2F : présence (1) | compteur (4) | signature DER. Renvoie des
/// données d'authentificateur au format WebAuthn (`rpIdHash || flags || compteur`).
fn parse_authenticate(app: &[u8; 32], r: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if r.len() < 5 + 8 {
        return Err(err("réponse d'authentification invalide"));
    }
    let mut ad = app.to_vec();
    ad.extend_from_slice(&r[..5]);
    Ok((ad, r[5..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoupage_des_trames() {
        let data: Vec<u8> = (0..200u16).map(|i| i as u8).collect();
        let f = frames([1, 2, 3, 4], CMD_MSG, &data);
        assert_eq!(f.len(), 1 + (200 - 57usize).div_ceil(59));
        assert_eq!(&f[0][..7], &[1, 2, 3, 4, CMD_MSG, 0, 200]);
        assert_eq!(f[1][4], 0);
        assert_eq!(f[2][4], 1);
        let mut back = f[0][7..].to_vec();
        for c in &f[1..] {
            back.extend_from_slice(&c[5..]);
        }
        assert_eq!(&back[..200], &data[..]);
    }

    #[test]
    fn apdu_et_reponses() {
        let a = apdu(0x02, 0x03, &[9; 65]);
        assert_eq!(&a[..7], &[0, 2, 3, 0, 0, 0, 65]);
        assert_eq!(a.len(), 7 + 65 + 2);
        let mut reg = vec![0x05, 0x04];
        reg.extend([7u8; 64]);
        reg.push(3);
        reg.extend([1, 2, 3]);
        reg.extend([0x30, 0x00]); // certificat / signature (ignorés)
        let (pk, h) = parse_register(&reg).unwrap();
        assert_eq!(h, vec![1, 2, 3]);
        assert_eq!(pk.alg, super::super::webauthn::COSE_ES256);
        assert!(parse_register(&reg[..60]).is_err());
        let app = [5u8; 32];
        let (ad, sig) = parse_authenticate(&app, &[1, 0, 0, 0, 9, 0x30, 6, 1, 1, 1, 1, 1, 1]).unwrap();
        assert_eq!(ad.len(), 37);
        assert_eq!(ad[32], 1);
        assert_eq!(&ad[33..37], &[0, 0, 0, 9]);
        assert_eq!(sig[0], 0x30);
    }
}
