//! TOTP (RFC 6238) : HMAC-SHA1, 6 chiffres, pas de 30 s. Implémentation minimale sur `ring`
//! (déjà présent via rustls), vérifiée par les vecteurs de test de la RFC.

use ring::hmac;
use zeroize::Zeroizing;

/// Durée d'un pas (secondes).
pub const STEP: u64 = 30;
/// Nombre de chiffres d'un code.
pub const DIGITS: u32 = 6;
/// Taille du secret généré (160 bits, recommandation de la RFC 4226).
pub const SECRET_LEN: usize = 20;

/// Secret aléatoire neuf.
pub fn generate_secret() -> Zeroizing<Vec<u8>> {
    use rand::RngCore;
    let mut s = Zeroizing::new(vec![0u8; SECRET_LEN]);
    rand::rngs::OsRng.fill_bytes(&mut s);
    s
}

/// Base32 sans bourrage (format des applications d'authentification).
pub fn base32_encode(secret: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(secret)
}

/// Décodage base32 tolérant (minuscules, espaces, bourrage).
pub fn base32_decode(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let clean: Zeroizing<String> =
        Zeroizing::new(s.chars().filter(|c| !c.is_whitespace() && *c != '=').collect::<String>().to_ascii_uppercase());
    data_encoding::BASE32_NOPAD.decode(clean.as_bytes()).ok().map(Zeroizing::new)
}

/// HOTP (RFC 4226) avec un nombre de chiffres donné.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let h = tag.as_ref();
    let off = (h[h.len() - 1] & 0x0f) as usize;
    let bin = (u32::from(h[off] & 0x7f) << 24) | (u32::from(h[off + 1]) << 16) | (u32::from(h[off + 2]) << 8) | u32::from(h[off + 3]);
    bin % 10u32.pow(digits)
}

/// Code (6 chiffres, zéros de tête conservés) d'un pas donné.
pub fn code_for_step(secret: &[u8], step: u64) -> String {
    format!("{:0width$}", hotp(secret, step, DIGITS), width = DIGITS as usize)
}

/// Pas courant pour un horodatage Unix (secondes).
pub fn step_at(unix_secs: u64) -> u64 {
    unix_secs / STEP
}

/// Vérifie un code dans la fenêtre ±1 pas, en refusant tout pas déjà accepté (`last_step`,
/// anti-rejeu) ou antérieur. Renvoie le pas reconnu.
pub fn verify(secret: &[u8], code: &str, unix_secs: u64, last_step: Option<u64>) -> Option<u64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = step_at(unix_secs);
    let mut found = None;
    // Toujours les trois calculs (pas de sortie anticipée) : temps constant à l'échelle du code.
    for step in [now.saturating_sub(1), now, now + 1] {
        let ok = ct_eq(code_for_step(secret, step).as_bytes(), code.as_bytes());
        if ok && last_step.is_none_or(|l| step > l) && found.is_none() {
            found = Some(step);
        }
    }
    found
}

/// Comparaison sans fuite par temps de réponse.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// URI `otpauth://` lue par les applications (Aegis, Google Authenticator, FreeOTP…).
pub fn otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        pct(issuer),
        pct(account),
        secret_b32,
        pct(issuer),
        DIGITS,
        STEP
    )
}

fn pct(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Matrice du QR code de l'URI (`true` = module sombre), sans marge : l'interface la dessine en
/// `<rect>` SVG (jamais en HTML).
pub fn qr_matrix(data: &str) -> crate::Result<Vec<Vec<bool>>> {
    let code = qrcode::QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::M)
        .map_err(|_| crate::CoreError::Other("QR code impossible à produire".into()))?;
    let w = code.width();
    let colors = code.to_colors();
    Ok(colors.chunks(w).map(|row| row.iter().map(|c| *c == qrcode::Color::Dark).collect()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_vecteurs_sha1() {
        // Annexe B de la RFC 6238 (8 chiffres, SHA-1).
        for (t, expected) in [
            (59u64, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ] {
            assert_eq!(hotp(RFC_SECRET, step_at(t), 8), expected, "t = {t}");
        }
        // Version 6 chiffres = 6 derniers chiffres.
        assert_eq!(code_for_step(RFC_SECRET, step_at(59)), "287082");
        assert_eq!(code_for_step(RFC_SECRET, step_at(1111111109)), "081804");
    }

    #[test]
    fn rfc4226_vecteurs_hotp() {
        let expected = [755224, 287082, 359152, 969429, 338314, 254676, 287922, 162583, 399871, 520489];
        for (i, e) in expected.iter().enumerate() {
            assert_eq!(hotp(RFC_SECRET, i as u64, 6), *e);
        }
    }

    #[test]
    fn fenetre_et_anti_rejeu() {
        let t = 1_700_000_000u64;
        let s = step_at(t);
        let code = code_for_step(RFC_SECRET, s);
        assert_eq!(verify(RFC_SECRET, &code, t, None), Some(s));
        // Rejeu du même pas refusé.
        assert_eq!(verify(RFC_SECRET, &code, t, Some(s)), None);
        // Pas précédent / suivant acceptés (dérive d'horloge).
        assert_eq!(verify(RFC_SECRET, &code_for_step(RFC_SECRET, s - 1), t, None), Some(s - 1));
        assert_eq!(verify(RFC_SECRET, &code_for_step(RFC_SECRET, s + 1), t, None), Some(s + 1));
        // Hors fenêtre.
        assert_eq!(verify(RFC_SECRET, &code_for_step(RFC_SECRET, s + 2), t, None), None);
        assert_eq!(verify(RFC_SECRET, &code_for_step(RFC_SECRET, s - 2), t, None), None);
        // Un pas antérieur au dernier accepté est refusé même dans la fenêtre.
        assert_eq!(verify(RFC_SECRET, &code_for_step(RFC_SECRET, s - 1), t, Some(s)), None);
        // Formats invalides.
        assert_eq!(verify(RFC_SECRET, "12345", t, None), None);
        assert_eq!(verify(RFC_SECRET, "abcdef", t, None), None);
        // Espaces tolérés (« 123 456 »).
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert_eq!(verify(RFC_SECRET, &spaced, t, None), Some(s));
    }

    #[test]
    fn base32_et_uri() {
        let b = base32_encode(RFC_SECRET);
        assert_eq!(b, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(base32_decode(&b.to_lowercase()).unwrap().as_slice(), RFC_SECRET);
        let uri = otpauth_uri("ShellDeck", "poste 1", &b);
        assert!(uri.starts_with("otpauth://totp/ShellDeck:poste%201?secret=GEZD"));
        let qr = qr_matrix(&uri).unwrap();
        assert!(qr.len() >= 21 && qr.iter().all(|r| r.len() == qr.len()));
        // Motif de repérage en haut à gauche : coin sombre.
        assert!(qr[0][0] && qr[0][6] && !qr[1][1]);
    }
}
