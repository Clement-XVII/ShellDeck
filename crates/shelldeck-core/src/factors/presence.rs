//! Présence des clés FIDO (USB/HID) : énumération des périphériques HID de la page d'usage
//! FIDO (0xF1D0), pour le verrouillage au retrait de la clé.
//!
//! * Windows : SetupAPI + `hid.dll`. Le périphérique est ouvert **sans droit d'accès** (lecture des
//!   attributs seulement), ce que Windows autorise sans élévation même pour les clés FIDO.
//! * Linux : `/sys/class/hidraw/*/device/{report_descriptor,uevent}`, sans ouvrir le périphérique.

use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Usage page HID de l'alliance FIDO.
pub const FIDO_USAGE_PAGE: u16 = 0xF1D0;

/// Clé FIDO présente (ou enregistrée à l'enrôlement).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyPresence {
    pub vid: u16,
    pub pid: u16,
    /// Numéro de série, si le matériel l'expose (beaucoup de clés ne l'exposent pas : deux clés
    /// du même modèle sont alors indiscernables).
    pub serial: Option<String>,
    /// Nom du produit (affichage).
    pub product: Option<String>,
    /// Chemin système du périphérique (non persistant).
    #[serde(skip)]
    pub path: String,
}

impl KeyPresence {
    /// Même clé : VID:PID identiques et, si les deux numéros de série sont connus, égaux.
    pub fn matches(&self, other: &KeyPresence) -> bool {
        self.vid == other.vid
            && self.pid == other.pid
            && match (&self.serial, &other.serial) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }

    /// Libellé lisible : « Yubico YubiKey (1050:0407, n° 123) ».
    pub fn label(&self) -> String {
        let id = format!("{:04x}:{:04x}", self.vid, self.pid);
        let name = self.product.clone().unwrap_or_else(|| "Clé FIDO".into());
        match &self.serial {
            Some(s) => format!("{name} ({id}, n° {s})"),
            None => format!("{name} ({id})"),
        }
    }
}

/// Clés FIDO présentes ; liste vide si l'énumération échoue (voir [`try_fido_devices`] pour un
/// échec fermé).
pub fn fido_devices() -> Vec<KeyPresence> {
    try_fido_devices().unwrap_or_default()
}

/// Énumération avec erreur explicite : le verrouillage au retrait doit traiter un échec
/// d'énumération comme une absence (échec fermé).
pub fn try_fido_devices() -> Result<Vec<KeyPresence>> {
    imp::enumerate()
}

/// Vrai si un descripteur de rapport HID déclare la page d'usage FIDO.
pub fn descriptor_is_fido(desc: &[u8]) -> bool {
    let mut i = 0;
    while i < desc.len() {
        let prefix = desc[i];
        if prefix == 0xFE {
            // Élément long : taille dans l'octet suivant.
            let Some(&n) = desc.get(i + 1) else { return false };
            i += 3 + n as usize;
            continue;
        }
        let size = match prefix & 0x03 {
            3 => 4,
            n => n as usize,
        };
        // Élément global « Usage Page » : tag 0, type 1 → 0x04.
        if prefix & 0xFC == 0x04 {
            let Some(data) = desc.get(i + 1..i + 1 + size) else { return false };
            let mut v = 0u32;
            for (k, b) in data.iter().enumerate() {
                v |= u32::from(*b) << (8 * k);
            }
            if v == u32::from(FIDO_USAGE_PAGE) {
                return true;
            }
        }
        i += 1 + size;
    }
    false
}

#[cfg(windows)]
mod imp {
    use super::{KeyPresence, FIDO_USAGE_PAGE};
    use crate::error::{CoreError, Result};
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
        SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW, SetupDiGetDeviceInterfaceDetailW,
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, SP_DEVICE_INTERFACE_DATA, SP_DEVICE_INTERFACE_DETAIL_DATA_W,
    };
    use windows_sys::Win32::Devices::HumanInterfaceDevice::{
        HidD_FreePreparsedData, HidD_GetAttributes, HidD_GetHidGuid, HidD_GetPreparsedData, HidD_GetProductString,
        HidD_GetSerialNumberString, HidP_GetCaps, HIDD_ATTRIBUTES, HIDP_CAPS, HIDP_STATUS_SUCCESS,
    };
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};

    fn wide_string(buf: &[u16]) -> Option<String> {
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        let s = String::from_utf16_lossy(&buf[..end]).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    pub fn enumerate() -> Result<Vec<KeyPresence>> {
        let mut out = Vec::new();
        // SAFETY : appels SetupAPI/HID classiques ; tampons dimensionnés selon les tailles
        // renvoyées, poignées fermées sur tous les chemins.
        unsafe {
            let mut guid = std::mem::zeroed();
            HidD_GetHidGuid(&mut guid);
            let set = SetupDiGetClassDevsW(&guid, std::ptr::null(), std::ptr::null_mut(), DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
            if set == INVALID_HANDLE_VALUE as isize {
                return Err(CoreError::Io("énumération des périphériques HID impossible".into()));
            }
            let mut index = 0u32;
            loop {
                let mut data: SP_DEVICE_INTERFACE_DATA = std::mem::zeroed();
                data.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
                if SetupDiEnumDeviceInterfaces(set, std::ptr::null(), &guid, index, &mut data) == 0 {
                    break;
                }
                index += 1;
                let mut required = 0u32;
                SetupDiGetDeviceInterfaceDetailW(set, &data, std::ptr::null_mut(), 0, &mut required, std::ptr::null_mut());
                if required == 0 || required > 64 * 1024 {
                    continue;
                }
                // Tampon aligné (u32) pour la structure de détail.
                let mut buf = vec![0u32; (required as usize).div_ceil(4)];
                let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
                (*detail).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
                if SetupDiGetDeviceInterfaceDetailW(set, &data, detail, required, std::ptr::null_mut(), std::ptr::null_mut()) == 0 {
                    continue;
                }
                let path_ptr = std::ptr::addr_of!((*detail).DevicePath) as *const u16;
                let max = (required as usize - std::mem::size_of::<u32>()) / 2;
                let path_slice = std::slice::from_raw_parts(path_ptr, max);
                let len = path_slice.iter().position(|c| *c == 0).unwrap_or(max);
                let mut path_w: Vec<u16> = path_slice[..len].to_vec();
                path_w.push(0);
                let h = CreateFileW(
                    path_w.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                );
                if h == INVALID_HANDLE_VALUE {
                    continue;
                }
                let mut usage_page = 0u16;
                let mut pre = 0isize;
                if HidD_GetPreparsedData(h, &mut pre) {
                    let mut caps: HIDP_CAPS = std::mem::zeroed();
                    if HidP_GetCaps(pre, &mut caps) == HIDP_STATUS_SUCCESS {
                        usage_page = caps.UsagePage;
                    }
                    HidD_FreePreparsedData(pre);
                }
                if usage_page == FIDO_USAGE_PAGE {
                    let mut attr: HIDD_ATTRIBUTES = std::mem::zeroed();
                    attr.Size = std::mem::size_of::<HIDD_ATTRIBUTES>() as u32;
                    if HidD_GetAttributes(h, &mut attr) {
                        let mut sbuf = [0u16; 128];
                        let serial = if HidD_GetSerialNumberString(h, sbuf.as_mut_ptr().cast(), (sbuf.len() * 2) as u32) {
                            wide_string(&sbuf)
                        } else {
                            None
                        };
                        let mut pbuf = [0u16; 128];
                        let product = if HidD_GetProductString(h, pbuf.as_mut_ptr().cast(), (pbuf.len() * 2) as u32) {
                            wide_string(&pbuf)
                        } else {
                            None
                        };
                        out.push(KeyPresence {
                            vid: attr.VendorID,
                            pid: attr.ProductID,
                            serial,
                            product,
                            path: String::from_utf16_lossy(&path_w[..len]),
                        });
                    }
                }
                CloseHandle(h);
            }
            SetupDiDestroyDeviceInfoList(set);
        }
        Ok(out)
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{descriptor_is_fido, KeyPresence};
    use crate::error::{CoreError, Result};

    pub fn enumerate() -> Result<Vec<KeyPresence>> {
        let dir = std::path::Path::new("/sys/class/hidraw");
        let rd = match std::fs::read_dir(dir) {
            Ok(r) => r,
            // Pas de pilote hidraw du tout (conteneur, WSL) : aucune clé.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(CoreError::Io(format!("énumération hidraw impossible : {e}"))),
        };
        let mut out = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let dev = e.path().join("device");
            let Ok(desc) = std::fs::read(dev.join("report_descriptor")) else { continue };
            if !descriptor_is_fido(&desc) {
                continue;
            }
            let uevent = std::fs::read_to_string(dev.join("uevent")).unwrap_or_default();
            if let Some(mut k) = parse_uevent(&uevent) {
                k.path = format!("/dev/{name}");
                out.push(k);
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// `HID_ID=0003:00001050:00000407`, `HID_NAME=…`, `HID_UNIQ=…`.
    pub(super) fn parse_uevent(s: &str) -> Option<KeyPresence> {
        let get = |k: &str| s.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
        let id = get("HID_ID=")?;
        let mut parts = id.split(':');
        let _bus = parts.next()?;
        let vid = u16::try_from(u32::from_str_radix(parts.next()?, 16).ok()?).ok()?;
        let pid = u16::try_from(u32::from_str_radix(parts.next()?, 16).ok()?).ok()?;
        let nonempty = |v: Option<&str>| v.filter(|x| !x.is_empty()).map(str::to_string);
        Some(KeyPresence { vid, pid, serial: nonempty(get("HID_UNIQ=")), product: nonempty(get("HID_NAME=")), path: String::new() })
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod imp {
    use super::KeyPresence;
    use crate::error::Result;
    pub fn enumerate() -> Result<Vec<KeyPresence>> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descripteur_fido() {
        // Début du descripteur d'une YubiKey (interface FIDO).
        let fido = [0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0xC0];
        assert!(descriptor_is_fido(&fido));
        // Clavier (usage page 0x01) : non.
        let kbd = [0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0xC0];
        assert!(!descriptor_is_fido(&kbd));
        assert!(!descriptor_is_fido(&[0x06, 0xD0]));
    }

    #[test]
    fn correspondance() {
        let a = KeyPresence { vid: 0x1050, pid: 0x0407, serial: Some("1".into()), product: None, path: "x".into() };
        let mut b = a.clone();
        b.path = "y".into();
        assert!(a.matches(&b));
        b.serial = Some("2".into());
        assert!(!a.matches(&b));
        b.serial = None;
        assert!(a.matches(&b));
        b.pid = 1;
        assert!(!a.matches(&b));
        assert_eq!(a.label(), "Clé FIDO (1050:0407, n° 1)");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uevent() {
        let k = imp::parse_uevent("DRIVER=hid-generic\nHID_ID=0003:00001050:00000407\nHID_NAME=Yubico YubiKey OTP+FIDO+CCID\nHID_UNIQ=\n").unwrap();
        assert_eq!((k.vid, k.pid), (0x1050, 0x0407));
        assert_eq!(k.serial, None);
        assert_eq!(k.product.as_deref(), Some("Yubico YubiKey OTP+FIDO+CCID"));
    }
}
