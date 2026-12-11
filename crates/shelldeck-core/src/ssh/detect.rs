//! Détection du type de machine après une connexion SSH réussie (simple suggestion).

use std::time::Duration;

use crate::model::MachineType;
use crate::ssh::exec::exec_collect;
use crate::ssh::Connection;

/// Classe la sortie des sondes. Séparé pour être testable sans serveur.
pub fn classify(uname: &str, os_release: &str, ver: &str, show_version: &str) -> Option<MachineType> {
    let u = uname.to_lowercase();
    let all = format!("{u}\n{}\n{}", os_release.to_lowercase(), show_version.to_lowercase());
    if all.contains("stormshield") || all.contains("netasq") {
        return Some(MachineType::Stormshield);
    }
    if u.contains("linux") {
        let os = os_release.to_lowercase();
        return Some(if os.contains("ubuntu") {
            MachineType::Ubuntu
        } else if os.contains("debian") {
            MachineType::Debian
        } else {
            MachineType::Linux
        });
    }
    if ver.contains("Microsoft Windows") {
        return Some(MachineType::Windows);
    }
    let sv = show_version.to_lowercase();
    if sv.contains("cisco") {
        return Some(MachineType::Cisco);
    }
    if u.contains("freebsd") || u.contains("darwin") || !sv.trim().is_empty() {
        return Some(MachineType::Network);
    }
    None
}

pub async fn detect(conn: &Connection) -> Option<MachineType> {
    let t = Duration::from_secs(8);
    let run = |cmd: &'static str| async move {
        exec_collect(conn, cmd, t).await.map(|(_, o)| o).unwrap_or_default()
    };
    let uname = run("uname -a").await;
    if uname.to_lowercase().contains("linux") {
        let os = run("cat /etc/os-release").await;
        return classify(&uname, &os, "", "");
    }
    let ver = run("cmd /c ver").await;
    if ver.contains("Microsoft Windows") {
        return Some(MachineType::Windows);
    }
    let sv = if uname.trim().is_empty() { run("show version").await } else { String::new() };
    classify(&uname, "", &ver, &sv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_outputs() {
        assert_eq!(
            classify("Linux srv 6.8.0 x86_64 GNU/Linux", "NAME=\"Ubuntu\"", "", ""),
            Some(MachineType::Ubuntu)
        );
        assert_eq!(
            classify("", "", "\r\nMicrosoft Windows [version 10.0.22631.4317]\r\n", ""),
            Some(MachineType::Windows)
        );
        assert_eq!(
            classify("", "", "", "Cisco IOS Software, C2960X Software"),
            Some(MachineType::Cisco)
        );
        assert_eq!(classify("", "", "", ""), None);
    }
}
