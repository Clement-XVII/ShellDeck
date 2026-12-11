//! Décodage au fil de l'eau des sorties distantes.
//!
//! - Un caractère UTF-8 coupé entre deux paquets SSH est recomposé (au lieu de deux `�`).
//! - Une sortie qui n'est pas de l'UTF-8 valide (cmd.exe et la plupart des outils console
//!   Windows écrivent dans la page de code OEM, 850 en français) est décodée dans la page de
//!   code OEM choisie dans les paramètres (automatique : celle de ce poste).

use std::sync::atomic::{AtomicU16, Ordering};

/// Page de code OEM choisie (0 = automatique : celle de ce poste, 850 à défaut).
static OEM_CP: AtomicU16 = AtomicU16::new(0);

/// Pages de code OEM proposées (DOS/console) en plus des pages asiatiques multi-octets.
pub const SUPPORTED: &[u16] = &[437, 720, 737, 775, 850, 852, 855, 857, 858, 860, 861, 862, 863, 864, 865, 866, 869, 874, 932, 936, 949, 950];

/// Choisit la page de code utilisée pour les sorties qui ne sont pas de l'UTF-8 (0 = automatique).
pub fn set_oem_codepage(cp: u16) -> crate::error::Result<()> {
    if cp != 0 && !SUPPORTED.contains(&cp) {
        return Err(crate::error::CoreError::Invalid(format!("page de code {cp} non prise en charge")));
    }
    OEM_CP.store(cp, Ordering::Relaxed);
    Ok(())
}

/// Page de code effectivement utilisée.
pub fn oem_codepage() -> u16 {
    match OEM_CP.load(Ordering::Relaxed) {
        0 => local_oem_codepage(),
        cp => cp,
    }
}

#[cfg(windows)]
fn local_oem_codepage() -> u16 {
    // SAFETY : fonction sans paramètre ni effet de bord.
    let cp = unsafe { windows_sys::Win32::Globalization::GetOEMCP() } as u16;
    if SUPPORTED.contains(&cp) { cp } else { 850 }
}
#[cfg(not(windows))]
fn local_oem_codepage() -> u16 {
    850
}

/// Décodage dans la page de code OEM courante.
pub fn oem(bytes: &[u8]) -> String {
    decode_cp(oem_codepage(), bytes)
}

/// Décodage dans une page de code donnée (repli CP850).
pub fn decode_cp(cp: u16, bytes: &[u8]) -> String {
    let multi = match cp {
        932 => Some(encoding_rs::SHIFT_JIS),
        936 => Some(encoding_rs::GBK),
        949 => Some(encoding_rs::EUC_KR),
        950 => Some(encoding_rs::BIG5),
        _ => None,
    };
    if let Some(enc) = multi {
        return enc.decode_without_bom_handling(bytes).0.into_owned();
    }
    match oem_cp::code_table::DECODING_TABLE_CP_MAP.get(&cp).or_else(|| oem_cp::code_table::DECODING_TABLE_CP_MAP.get(&850)) {
        Some(t) => t.decode_string_lossy(bytes),
        None => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Décodage CP850 (compatibilité).
pub fn cp850(bytes: &[u8]) -> String {
    decode_cp(850, bytes)
}

/// Décodeur d'un flux (stdout ou stderr) : UTF-8 tant que possible, page de code OEM ensuite.
#[derive(Default)]
pub struct StreamDecoder {
    pending: Vec<u8>,
    oem: bool,
}

impl StreamDecoder {
    pub fn push(&mut self, chunk: &[u8]) -> String {
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(chunk);
        if self.oem {
            return oem(&data);
        }
        match std::str::from_utf8(&data) {
            Ok(s) => s.to_string(),
            Err(e) => {
                let ok = e.valid_up_to();
                let mut out = std::str::from_utf8(&data[..ok]).unwrap_or_default().to_string();
                match e.error_len() {
                    // Séquence incomplète en fin de paquet : complétée par le suivant.
                    None if data.len() - ok < 4 => self.pending = data[ok..].to_vec(),
                    // Octets invalides en UTF-8 : sortie en page de code OEM.
                    _ => {
                        self.oem = true;
                        out.push_str(&oem(&data[ok..]));
                    }
                }
                out
            }
        }
    }

    /// Fin du flux : octets restants (séquence tronquée) décodés en page de code OEM.
    pub fn finish(&mut self) -> String {
        let rest = std::mem::take(&mut self.pending);
        if rest.is_empty() { String::new() } else { oem(&rest) }
    }
}

/// Décodage d'un tampon complet (UTF-8, sinon page de code OEM).
pub fn decode(bytes: &[u8]) -> String {
    let mut d = StreamDecoder::default();
    let mut s = d.push(bytes);
    s.push_str(&d.finish());
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_split_across_chunks() {
        let b = "Accès refusé".as_bytes();
        let mut d = StreamDecoder::default();
        let mut s = String::new();
        for c in b.chunks(1) {
            s.push_str(&d.push(c));
        }
        s.push_str(&d.finish());
        assert_eq!(s, "Accès refusé");
    }

    #[test]
    fn other_code_pages() {
        // CP437 (États-Unis) : 0x9B = ¢ ; CP866 (russe) : 0x8F 0xE0 0xA8 = « При ».
        assert_eq!(decode_cp(437, &[0x9B]), "¢");
        assert_eq!(decode_cp(866, &[0x8F, 0xE0, 0xA8]), "При");
        assert_eq!(decode_cp(852, &[0xA5]), "ą");
        assert_eq!(decode_cp(932, &[0x82, 0xA0]), "あ");
        assert!(set_oem_codepage(1234).is_err());
        assert_eq!(cp850(&[0x8A, 0x82]), "èé");
    }

    #[test]
    fn oem_output_is_decoded() {
        if oem_codepage() != 850 {
            return; // poste dans une autre page de code
        }
        // « Accès refusé. » écrit par cmd.exe en CP850.
        let b = [b'A', b'c', b'c', 0x8A, b's', b' ', b'r', b'e', b'f', b'u', b's', 0x82, b'.'];
        assert_eq!(decode(&b), "Accès refusé.");
        let mut d = StreamDecoder::default();
        assert_eq!(d.push(&b[..4]), "Accè");
        assert_eq!(d.push("é".as_bytes()), "├®", "reste en CP850 une fois détecté");
    }
}
