//! Décodeur CBOR minimal (RFC 8949), juste ce qu'il faut pour lire les clés publiques COSE des
//! données d'authentificateur WebAuthn. Longueurs indéfinies refusées (CTAP impose la forme
//! canonique), profondeur et tailles bornées : l'entrée vient d'un périphérique externe.

use crate::error::{CoreError, Result};

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Uint(u64),
    /// Entier négatif : valeur = -1 - n.
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
    Tag(u64, Box<Value>),
    Float,
}

impl Value {
    /// Entier signé si représentable.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Uint(n) => i64::try_from(*n).ok(),
            Value::Nint(n) => i64::try_from(*n).ok().map(|n| -1 - n),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }
    /// Valeur d'une table pour une clé entière (clés COSE).
    pub fn get_int(&self, key: i64) -> Option<&Value> {
        match self {
            Value::Map(m) => m.iter().find(|(k, _)| k.as_int() == Some(key)).map(|(_, v)| v),
            _ => None,
        }
    }
}

const MAX_DEPTH: usize = 16;

fn bad() -> CoreError {
    CoreError::Invalid("données CBOR invalides".into())
}

/// Décode une valeur ; renvoie aussi le nombre d'octets consommés (des données peuvent suivre).
pub fn decode(bytes: &[u8]) -> Result<(Value, usize)> {
    let mut pos = 0;
    let v = item(bytes, &mut pos, 0)?;
    Ok((v, pos))
}

fn take<'a>(b: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = pos.checked_add(n).ok_or_else(bad)?;
    let s = b.get(*pos..end).ok_or_else(bad)?;
    *pos = end;
    Ok(s)
}

fn arg(b: &[u8], pos: &mut usize, info: u8) -> Result<u64> {
    Ok(match info {
        0..=23 => u64::from(info),
        24 => u64::from(take(b, pos, 1)?[0]),
        25 => u64::from(u16::from_be_bytes(take(b, pos, 2)?.try_into().map_err(|_| bad())?)),
        26 => u64::from(u32::from_be_bytes(take(b, pos, 4)?.try_into().map_err(|_| bad())?)),
        27 => u64::from_be_bytes(take(b, pos, 8)?.try_into().map_err(|_| bad())?),
        _ => return Err(bad()), // 28-30 réservés, 31 = longueur indéfinie
    })
}

fn item(b: &[u8], pos: &mut usize, depth: usize) -> Result<Value> {
    if depth > MAX_DEPTH {
        return Err(bad());
    }
    let first = take(b, pos, 1)?[0];
    let (major, info) = (first >> 5, first & 0x1f);
    if major == 7 {
        return Ok(match info {
            20 => Value::Bool(false),
            21 => Value::Bool(true),
            22 | 23 => Value::Null,
            25 => {
                take(b, pos, 2)?;
                Value::Float
            }
            26 => {
                take(b, pos, 4)?;
                Value::Float
            }
            27 => {
                take(b, pos, 8)?;
                Value::Float
            }
            _ => return Err(bad()),
        });
    }
    let n = arg(b, pos, info)?;
    // Chaque élément occupe au moins un octet : une longueur supérieure au reste est fausse.
    let remaining = (b.len() - *pos) as u64;
    Ok(match major {
        0 => Value::Uint(n),
        1 => Value::Nint(n),
        2 | 3 => {
            if n > remaining {
                return Err(bad());
            }
            let s = take(b, pos, n as usize)?.to_vec();
            if major == 2 {
                Value::Bytes(s)
            } else {
                Value::Text(String::from_utf8(s).map_err(|_| bad())?)
            }
        }
        4 => {
            if n > remaining {
                return Err(bad());
            }
            let mut v = Vec::with_capacity(n as usize);
            for _ in 0..n {
                v.push(item(b, pos, depth + 1)?);
            }
            Value::Array(v)
        }
        5 => {
            if n.saturating_mul(2) > remaining {
                return Err(bad());
            }
            let mut m = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let k = item(b, pos, depth + 1)?;
                let v = item(b, pos, depth + 1)?;
                m.push((k, v));
            }
            Value::Map(m)
        }
        6 => Value::Tag(n, Box::new(item(b, pos, depth + 1)?)),
        _ => return Err(bad()),
    })
}

/// Encodeur minimal (tests : fabrication de données d'authentificateur).
#[cfg(test)]
pub fn encode(v: &Value) -> Vec<u8> {
    fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        if n < 24 {
            out.push(m | n as u8);
        } else if n <= 0xff {
            out.extend([m | 24, n as u8]);
        } else if n <= 0xffff {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        } else if n <= 0xffff_ffff {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        } else {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
    fn go(out: &mut Vec<u8>, v: &Value) {
        match v {
            Value::Uint(n) => head(out, 0, *n),
            Value::Nint(n) => head(out, 1, *n),
            Value::Bytes(b) => {
                head(out, 2, b.len() as u64);
                out.extend(b);
            }
            Value::Text(s) => {
                head(out, 3, s.len() as u64);
                out.extend(s.as_bytes());
            }
            Value::Array(a) => {
                head(out, 4, a.len() as u64);
                a.iter().for_each(|x| go(out, x));
            }
            Value::Map(m) => {
                head(out, 5, m.len() as u64);
                for (k, x) in m {
                    go(out, k);
                    go(out, x);
                }
            }
            Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
            Value::Null => out.push(0xf6),
            Value::Tag(t, x) => {
                head(out, 6, *t);
                go(out, x);
            }
            Value::Float => out.extend([0xf9, 0, 0]),
        }
    }
    let mut out = Vec::new();
    go(&mut out, v);
    out
}

#[cfg(test)]
pub fn int(n: i64) -> Value {
    if n >= 0 {
        Value::Uint(n as u64)
    } else {
        Value::Nint((-1 - n) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour() {
        let v = Value::Map(vec![
            (int(1), int(2)),
            (int(3), int(-7)),
            (int(-1), int(1)),
            (int(-2), Value::Bytes(vec![7; 32])),
            (Value::Text("fmt".into()), Value::Array(vec![Value::Bool(true), Value::Null, Value::Tag(24, Box::new(int(300)))])),
        ]);
        let mut enc = encode(&v);
        enc.extend([0xde, 0xad]); // données qui suivent
        let (d, used) = decode(&enc).unwrap();
        assert_eq!(d, v);
        assert_eq!(used, enc.len() - 2);
        assert_eq!(d.get_int(3).and_then(Value::as_int), Some(-7));
        assert_eq!(d.get_int(-2).and_then(Value::as_bytes).map(<[u8]>::len), Some(32));
    }

    #[test]
    fn entrees_malformees() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[0x5f]).is_err()); // longueur indéfinie
        assert!(decode(&[0x58, 0x10, 1, 2]).is_err()); // octets manquants
        assert!(decode(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err()); // tableau géant
        let mut deep = vec![0x81; 40];
        deep.push(0x00);
        assert!(decode(&deep).is_err()); // trop profond
        assert!(decode(&[0x62, 0xff, 0xfe]).is_err()); // UTF-8 invalide
    }
}
