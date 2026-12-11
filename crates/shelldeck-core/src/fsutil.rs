use std::io::Write;
use std::path::Path;

use rand::RngCore;

/// Écriture atomique : fichier temporaire au nom unique (jamais un fichier existant écrasé) puis
/// renommage, pour ne jamais laisser un fichier de configuration (ou le coffre) à moitié écrit en
/// cas de coupure. Sous Unix, le fichier est créé en mode 0600.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    std::fs::create_dir_all(&dir)?;
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "fichier".into());
    let tmp = dir.join(format!(".{name}.{:016x}.tmp", rand::rngs::OsRng.next_u64()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let res = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// Restreint un fichier à son propriétaire (Unix : 0600). Sous Windows, les droits viennent du
/// dossier de données (voir [`protect_data_dir`]).
pub fn restrict_to_owner(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Réserve le dossier de données (coffre, inventaire, clés d'hôte, journal) à l'utilisateur
/// courant : Unix 0700 ; Windows ACL sans héritage, contrôle total pour l'utilisateur et SYSTEM
/// (sauvegardes), héritée par les fichiers. Important en mode portable (dossier `data\` à côté
/// de l'exécutable, souvent sur un emplacement partagé).
pub fn protect_data_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        for e in std::fs::read_dir(dir)?.flatten() {
            if e.file_type().is_ok_and(|t| t.is_file()) {
                restrict_to_owner(&e.path());
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
            (Ok(d), Ok(u)) => format!("{d}\\{u}"),
            (_, Ok(u)) => u,
            _ => return Ok(()),
        };
        // 1) Le dossier seul : héritage coupé, contrôle total pour l'utilisateur et SYSTEM, transmis
        //    aux fichiers et sous-dossiers. Surtout pas de /T ici : sur un fichier, les indicateurs
        //    (OI)(CI) sont refusés alors que /inheritance:r passe, ce qui laissait une ACL VIDE
        //    (fichiers illisibles, y compris pour leur propriétaire).
        let status = std::process::Command::new("icacls")
            .arg(dir)
            .args(["/inheritance:r", "/grant:r"])
            .arg(format!("{user}:(OI)(CI)F"))
            .arg("*S-1-5-18:(OI)(CI)F")
            .args(["/C", "/Q"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if !status.success() {
            tracing::warn!("droits du dossier de données non appliqués ({status})");
            return Ok(());
        }
        // 2) Le contenu reprend les droits hérités du dossier. Répare aussi les fichiers dont l'ACL
        //    a été vidée par une version précédente (le propriétaire garde le droit de la modifier).
        let status = std::process::Command::new("icacls")
            .arg(dir.join("*"))
            .args(["/reset", "/T", "/C", "/Q"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if !status.success() {
            tracing::warn!("droits des fichiers de données non réinitialisés ({status})");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Régression : le dossier protégé doit rester lisible, au 1er comme au 2e lancement, et une
    /// ACL vidée par l'ancienne version doit être réparée.
    #[cfg(windows)]
    #[test]
    fn protect_data_dir_keeps_files_readable() {
        use std::os::windows::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(data.join("configs")).unwrap();
        atomic_write(&data.join("inventory.json"), b"{}").unwrap();
        std::fs::write(data.join("configs").join("a.txt"), b"x").unwrap();
        // ACL vide, comme après l'ancien bogue.
        let st = std::process::Command::new("icacls")
            .arg(data.join("inventory.json"))
            .args(["/inheritance:r", "/Q"])
            .creation_flags(0x0800_0000)
            .status()
            .unwrap();
        assert!(st.success());
        assert!(std::fs::read(data.join("inventory.json")).is_err(), "ACL vide : illisible avant réparation");
        protect_data_dir(&data).unwrap();
        protect_data_dir(&data).unwrap();
        assert_eq!(std::fs::read(data.join("inventory.json")).unwrap(), b"{}");
        assert_eq!(std::fs::read(data.join("configs").join("a.txt")).unwrap(), b"x");
        atomic_write(&data.join("vault.json"), b"{}").unwrap();
        assert!(std::fs::read(data.join("vault.json")).is_ok(), "nouveau fichier lisible");
    }

    #[test]
    fn atomic_write_never_clobbers_existing_tmp_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("foo.json");
        // Ancien nom de fichier temporaire : ne doit plus être écrasé.
        std::fs::write(dir.path().join("foo.tmp"), b"ne pas toucher").unwrap();
        atomic_write(&target, b"{}").unwrap();
        atomic_write(&target, b"{\"a\":1}").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"{\"a\":1}");
        assert_eq!(std::fs::read(dir.path().join("foo.tmp")).unwrap(), b"ne pas toucher");
        let leftovers = std::fs::read_dir(dir.path()).unwrap().filter(|e| {
            e.as_ref().unwrap().file_name().to_string_lossy().ends_with(".tmp") && e.as_ref().unwrap().file_name() != "foo.tmp"
        });
        assert_eq!(leftovers.count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("vault.json");
        atomic_write(&f, b"x").unwrap();
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
