//! Transport Windows : pipe nommé limité au compte courant.
//!
//! - ACL `D:P(A;;GA;;;<SID courant>)` : DACL protégée (pas d'héritage), seul le compte courant
//!   peut ouvrir le pipe (ni Administrateurs, ni SYSTEM, ni conteneurs d'applications) ;
//! - `PIPE_REJECT_REMOTE_CLIENTS` : pas d'accès par le réseau (SMB) ;
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE` : échec si le nom existe déjà (usurpation du pipe par un
//!   autre processus lancé avant ShellDeck) ;
//! - identité du client : PID du client du pipe, SID du jeton de son processus (doit être le
//!   nôtre, en plus de l'ACL), chemin de son exécutable. Côté client, le SID du processus
//!   serveur est vérifié de la même façon.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::{wait_shutdown, Connections, LinkHandler, LinkLimits, LinkStream, PeerInfo};
use crate::{CoreError, Result};

/// Handle fermé à la destruction.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY : handle valide obtenu d'OpenProcess / OpenProcessToken, fermé une seule fois.
        unsafe { CloseHandle(self.0) };
    }
}

/// SID (forme texte) de l'utilisateur du jeton d'un processus.
fn process_user_sid(process: HANDLE) -> io::Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY : `process` est un handle de processus valide ; `token` reçoit un handle à fermer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle(token);
    let mut len = 0u32;
    // SAFETY : premier appel pour connaître la taille nécessaire.
    unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // Tampon aligné sur 8 octets (TOKEN_USER contient des pointeurs).
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY : `buf` fait au moins `len` octets.
    if unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY : GetTokenInformation(TokenUser) a écrit une structure TOKEN_USER en tête de `buf`.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut wide: *mut u16 = std::ptr::null_mut();
    // SAFETY : `sid` pointe dans `buf`, encore vivant ; `wide` est alloué par le système (LocalFree).
    if unsafe { ConvertSidToStringSidW(sid, &mut wide) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY : chaîne terminée par un zéro, libérée juste après la copie.
    let s = unsafe {
        let mut n = 0usize;
        while *wide.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
        LocalFree(wide.cast());
        s
    };
    Ok(s)
}

/// SID du compte courant (forme texte, ex. `S-1-5-21-…`).
pub(super) fn current_user_sid() -> io::Result<String> {
    // SAFETY : pseudo-handle du processus courant, pas à fermer.
    process_user_sid(unsafe { GetCurrentProcess() })
}

fn process_exe(process: HANDLE) -> Option<PathBuf> {
    let mut buf = vec![0u16; 32 * 1024];
    let mut len = buf.len() as u32;
    // SAFETY : `buf` contient `len` u16 ; `len` reçoit la longueur écrite (sans zéro final).
    if unsafe { QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) } == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

/// Identité d'un processus par son PID (SID et exécutable si accessibles).
fn peer_from_pid(pid: u32) -> PeerInfo {
    // SAFETY : ouverture en lecture limitée ; handle fermé par OwnedHandle.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return PeerInfo { pid: Some(pid), user: None, exe: None };
    }
    let h = OwnedHandle(h);
    PeerInfo { pid: Some(pid), user: process_user_sid(h.0).ok(), exe: process_exe(h.0) }
}

/// Identité du processus à l'autre bout du pipe (`server_side` : on est le serveur).
fn pipe_peer(pipe: HANDLE, server_side: bool) -> io::Result<PeerInfo> {
    let mut pid = 0u32;
    // SAFETY : `pipe` est un handle de pipe nommé valide, emprunté pendant l'appel.
    let ok = unsafe {
        if server_side {
            GetNamedPipeClientProcessId(pipe, &mut pid)
        } else {
            GetNamedPipeServerProcessId(pipe, &mut pid)
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(peer_from_pid(pid))
}

/// Vérifie que le pair tourne sous notre compte (en échec fermé : SID illisible = refus).
fn check_same_user(peer: PeerInfo, me: &str) -> std::result::Result<PeerInfo, String> {
    match peer.user.as_deref() {
        Some(sid) if sid.eq_ignore_ascii_case(me) => Ok(peer),
        Some(sid) => Err(format!("pid {:?} sous un autre compte ({sid})", peer.pid)),
        None => Err(format!("pid {:?} : compte du processus illisible", peer.pid)),
    }
}

/// Descripteur de sécurité alloué par le système (LocalFree à la destruction).
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// SAFETY : bloc mémoire immuable après création, utilisé en lecture seule par CreateNamedPipeW.
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// DACL protégée n'autorisant que `sid` (accès complet).
    fn only(sid: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{sid})").encode_utf16().chain(Some(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY : `sddl` terminé par un zéro ; `sd` reçoit un bloc à libérer par LocalFree.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY : bloc alloué par ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0) };
    }
}

fn create_instance(endpoint: &str, first: bool, sd: &SecurityDescriptor) -> io::Result<NamedPipeServer> {
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY : `sa` est une SECURITY_ATTRIBUTES valide pendant l'appel ; `sd` vit plus longtemps.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(endpoint, (&mut sa as *mut SECURITY_ATTRIBUTES).cast::<c_void>())
    }
}

pub(super) async fn serve(
    endpoint: &str,
    handler: Arc<dyn LinkHandler>,
    mut shutdown: watch::Receiver<bool>,
    limits: LinkLimits,
) -> Result<()> {
    if !endpoint.starts_with(r"\\.\pipe\") {
        return Err(CoreError::Invalid(format!("point d'écoute invalide : {endpoint}")));
    }
    let me = current_user_sid().map_err(|e| CoreError::Io(format!("SID du compte courant : {e}")))?;
    let sd = SecurityDescriptor::only(&me).map_err(|e| CoreError::Io(format!("ACL du canal agent : {e}")))?;
    let mut server = create_instance(endpoint, true, &sd).map_err(|e| {
        CoreError::Io(format!("canal agent {endpoint} indisponible (déjà utilisé par un autre processus ?) : {e}"))
    })?;
    let mut conns = Connections::new(handler, limits);
    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => break,
            r = server.connect() => {
                // Instance suivante créée avant de céder celle-ci : le nom reste toujours tenu.
                let next = match create_instance(endpoint, false, &sd) {
                    Ok(n) => n,
                    Err(e) => {
                        conns.shutdown().await;
                        return Err(CoreError::Io(format!("canal agent : {e}")));
                    }
                };
                let conn = std::mem::replace(&mut server, next);
                if let Err(e) = r {
                    tracing::debug!("agentlink : connexion avortée : {e}");
                    continue;
                }
                let peer = pipe_peer(conn.as_raw_handle(), true)
                    .map_err(|e| format!("identité du client : {e}"))
                    .and_then(|p| check_same_user(p, &me));
                conns.spawn(conn, peer);
            }
        }
    }
    conns.shutdown().await;
    Ok(())
}

pub(super) async fn connect(endpoint: &str) -> Result<(Box<dyn LinkStream>, PeerInfo)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let client = loop {
        match ClientOptions::new().open(endpoint) {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                return Err(CoreError::Connect(
                    "ShellDeck n'écoute pas (application fermée, pont agent désactivé ou coffre verrouillé)".into(),
                ));
            }
            Err(e) => return Err(CoreError::Connect(format!("canal ShellDeck : {e}"))),
        }
    };
    let me = current_user_sid().map_err(|e| CoreError::Io(format!("SID du compte courant : {e}")))?;
    let server = pipe_peer(client.as_raw_handle(), false)
        .map_err(|e| CoreError::Connect(format!("identité du serveur : {e}")))?;
    let server = check_same_user(server, &me)
        .map_err(|why| CoreError::Connect(format!("serveur du canal refusé : {why}")))?;
    Ok((Box::new(client), server))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    /// DACL effective d'un handle, en SDDL.
    fn dacl_sddl(h: HANDLE) -> String {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY : handle valide ; `sd` libéré par LocalFree.
        let rc = unsafe {
            GetSecurityInfo(
                h,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0);
        let mut wide: *mut u16 = std::ptr::null_mut();
        // SAFETY : `sd` valide ; `wide` libéré par LocalFree.
        unsafe {
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut wide,
                    std::ptr::null_mut()
                ),
                0
            );
            let mut n = 0usize;
            while *wide.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(wide, n));
            LocalFree(wide.cast());
            LocalFree(sd);
            s
        }
    }

    #[tokio::test]
    async fn acl_limitee_au_compte_courant() {
        let me = current_user_sid().unwrap();
        assert!(me.starts_with("S-1-"));
        let sd = SecurityDescriptor::only(&me).unwrap();
        let ep = format!(r"\\.\pipe\shelldeck-agent-acl-{}", uuid::Uuid::new_v4().simple());
        let first = create_instance(&ep, true, &sd).unwrap();
        let sddl = dacl_sddl(first.as_raw_handle());
        // DACL protégée, une seule entrée d'autorisation : le compte courant.
        assert!(sddl.starts_with("D:P"), "{sddl}");
        assert_eq!(sddl.matches("(A;").count(), 1, "{sddl}");
        assert!(sddl.contains(&me), "{sddl}");
        // Instances suivantes : même nom autorisé pour nous, nom déjà pris refusé en « première ».
        let _second = create_instance(&ep, false, &sd).unwrap();
        assert!(create_instance(&ep, true, &sd).is_err());
    }
}
