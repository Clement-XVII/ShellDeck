//! Exécution distante indépendante du transport (SSH ou WinRM) pour les actions communes :
//! scripts, collecte d'inventaire, Windows Update, supervision.

use std::time::Duration;

use crate::error::Result;
use crate::ssh::exec::Interpreter;
use crate::ssh::Connection;
use crate::winrm::WinrmTarget;

#[derive(Clone, Copy)]
pub enum Remote<'a> {
    Ssh(&'a Connection),
    Winrm(&'a WinrmTarget),
}

impl Remote<'_> {
    pub fn is_winrm(&self) -> bool {
        matches!(self, Remote::Winrm(_))
    }

    /// Script avec l'interpréteur choisi (`Raw` : shell par défaut en SSH, cmd.exe en WinRM).
    pub async fn run_script(
        &self,
        interp: Interpreter,
        script: &str,
        timeout: Duration,
        on_out: impl FnMut(&[u8], bool) + Send,
    ) -> Result<Option<u32>> {
        match self {
            Remote::Ssh(c) => crate::ssh::exec::run_script(c, interp, script, timeout, on_out).await,
            Remote::Winrm(t) => crate::winrm::run_script(t, interp, script, timeout, None, on_out).await,
        }
    }
}
