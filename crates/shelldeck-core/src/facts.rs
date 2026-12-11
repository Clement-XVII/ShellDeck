//! Inventaire enrichi par collecte (F9) : informations système des postes Windows (PowerShell) et
//! Linux (commandes de base), stockées par hôte. Les sorties distantes sont traitées comme non
//! fiables : valeurs tronquées, jamais interprétées comme HTML.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::fsutil::atomic_write;
use crate::remote::Remote;
use crate::ssh::exec::{exec_collect, Interpreter};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Disk {
    pub name: String,
    pub size_gb: f64,
    pub free_gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Facts {
    pub hostname: String,
    pub os: String,
    pub version: String,
    pub build: String,
    pub uptime_hours: Option<f64>,
    pub cpu: String,
    pub cores: Option<u32>,
    pub memory_gb: Option<f64>,
    pub disks: Vec<Disk>,
    pub serial: String,
    pub model: String,
    pub last_hotfix: String,
    pub logged_user: String,
    pub bitlocker: String,
    pub antivirus: String,
    pub openssh: String,
    pub collected_at: Option<chrono::DateTime<chrono::Utc>>,
}

const WIN: &str = r#"$ErrorActionPreference='SilentlyContinue'
$os=Get-CimInstance Win32_OperatingSystem; $cs=Get-CimInstance Win32_ComputerSystem; $bios=Get-CimInstance Win32_BIOS
$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1
$hf=Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
$bl=try{(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus.ToString()}catch{''}
$av=try{(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object displayName) -join ', '}catch{''}
$ssh=try{(Get-Item "$env:WINDIR\System32\OpenSSH\sshd.exe").VersionInfo.ProductVersion}catch{''}
[pscustomobject]@{
 hostname=$env:COMPUTERNAME; os=$os.Caption; version=$os.Version; build=[string]$os.BuildNumber
 uptimeHours=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalHours,1)
 cpu=$cpu.Name; cores=[int]$cpu.NumberOfLogicalProcessors; memoryGb=[math]::Round($cs.TotalPhysicalMemory/1GB,1)
 disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {[pscustomobject]@{name=$_.DeviceID;sizeGb=[math]::Round($_.Size/1GB,1);freeGb=[math]::Round($_.FreeSpace/1GB,1)}})
 serial=$bios.SerialNumber; model="$($cs.Manufacturer) $($cs.Model)"
 lastHotfix= if($hf){"$($hf.HotFixID) $($hf.InstalledOn)"}else{''}
 loggedUser=$cs.UserName; bitlocker=$bl; antivirus=$av; openssh=$ssh
} | ConvertTo-Json -Compress -Depth 4"#;

const LINUX: &str = r#"echo "hostname=$(hostname)"
. /etc/os-release 2>/dev/null; echo "os=${PRETTY_NAME:-$(uname -s)}"; echo "version=$(uname -r)"
echo "uptime=$(cut -d. -f1 /proc/uptime 2>/dev/null)"
echo "cpu=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2)"; echo "cores=$(nproc 2>/dev/null)"
echo "memkb=$(grep MemTotal /proc/meminfo 2>/dev/null | tr -s ' ' | cut -d' ' -f2)"
df -P -k -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | tail -n +2 | while read fs size used avail pct mnt; do echo "disk=$mnt $size $avail"; done
echo "serial=$(cat /sys/class/dmi/id/product_serial 2>/dev/null)"; echo "model=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null) $(cat /sys/class/dmi/id/product_name 2>/dev/null)"
echo "user=$(who 2>/dev/null | head -1 | cut -d' ' -f1)"; echo "openssh=$(ssh -V 2>&1 | head -1)""#;

fn cap(s: &str) -> String {
    s.trim().chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Analyse la sortie « clé=valeur » du script Linux.
pub fn parse_linux(out: &str) -> Facts {
    let mut f = Facts::default();
    for l in out.lines() {
        let Some((k, v)) = l.split_once('=') else { continue };
        let v = cap(v);
        match k {
            "hostname" => f.hostname = v,
            "os" => f.os = v,
            "version" => f.version = v,
            "uptime" => f.uptime_hours = v.parse::<f64>().ok().map(|s| (s / 360.0).round() / 10.0),
            "cpu" => f.cpu = v,
            "cores" => f.cores = v.parse().ok(),
            "memkb" => f.memory_gb = v.parse::<f64>().ok().map(|k| (k / 1024.0 / 1024.0 * 10.0).round() / 10.0),
            "disk" => {
                let p: Vec<&str> = v.split_whitespace().collect();
                if p.len() >= 3 {
                    let gb = |x: &str| x.parse::<f64>().map(|k| (k / 1024.0 / 1024.0 * 10.0).round() / 10.0).unwrap_or(0.0);
                    f.disks.push(Disk { name: p[0].into(), size_gb: gb(p[1]), free_gb: gb(p[2]) });
                }
            }
            "serial" => f.serial = v,
            "model" => f.model = v,
            "user" => f.logged_user = v,
            "openssh" => f.openssh = v,
            _ => {}
        }
    }
    f
}

async fn is_windows(remote: Remote<'_>) -> bool {
    let Remote::Ssh(conn) = remote else { return true };
    !matches!(exec_collect(conn, "uname -s", Duration::from_secs(15)).await, Ok((Some(0), o)) if !o.trim().is_empty())
}

/// Collecte les informations d'un hôte.
pub async fn collect(remote: Remote<'_>) -> Result<Facts> {
    let mut f = if is_windows(remote).await {
        let mut out = Vec::new();
        remote.run_script(Interpreter::Powershell, WIN, Duration::from_secs(120), |b, err| {
            if !err {
                out.extend_from_slice(b)
            }
        })
        .await?;
        let text = String::from_utf8_lossy(&out);
        let json = text.find('{').and_then(|a| text.rfind('}').map(|b| &text[a..=b])).ok_or_else(|| CoreError::Other("collecte : réponse illisible".into()))?;
        let mut f: Facts = serde_json::from_str(json).map_err(|e| CoreError::Other(format!("collecte : {e}")))?;
        for s in [&mut f.hostname, &mut f.os, &mut f.cpu, &mut f.serial, &mut f.model, &mut f.last_hotfix, &mut f.logged_user, &mut f.bitlocker, &mut f.antivirus, &mut f.openssh] {
            *s = cap(s);
        }
        f.bitlocker = match f.bitlocker.as_str() {
            "On" | "1" => "activé".into(),
            "Off" | "0" => "désactivé".into(),
            o => o.into(),
        };
        f
    } else {
        let Remote::Ssh(conn) = remote else { return Err(CoreError::Invalid("collecte Linux impossible en WinRM".into())) };
        let (_, out) = exec_collect(conn, LINUX, Duration::from_secs(60)).await?;
        parse_linux(&out)
    };
    f.disks.truncate(64);
    f.collected_at = Some(chrono::Utc::now());
    Ok(f)
}

/// Stockage : un fichier `facts.json` (hôte → informations).
pub fn load_all(dir: &Path) -> BTreeMap<Uuid, Facts> {
    std::fs::read(dir.join("facts.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save_one(dir: &Path, host: Uuid, f: Facts, lock: &std::sync::Mutex<()>) -> Result<()> {
    let _g = lock.lock().unwrap();
    let mut all = load_all(dir);
    all.insert(host, f);
    atomic_write(&dir.join("facts.json"), &serde_json::to_vec_pretty(&all)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_output_and_windows_json() {
        let f = parse_linux("hostname=srv\nos=Ubuntu 24.04 LTS\nuptime=7200\ncores=4\nmemkb=8167444\ndisk=/ 102400000 51200000\nserial=ABC\x1b[31m\n");
        assert_eq!(f.hostname, "srv");
        assert_eq!(f.uptime_hours, Some(2.0));
        assert_eq!(f.cores, Some(4));
        assert_eq!(f.memory_gb, Some(7.8));
        assert_eq!(f.disks[0].name, "/");
        assert!(!f.serial.contains('\x1b'), "caractères de contrôle retirés");
        let w: Facts = serde_json::from_str(r#"{"hostname":"PC1","os":"Microsoft Windows 11 Pro","uptimeHours":12.5,"cores":8,"memoryGb":16,"disks":[{"name":"C:","sizeGb":476.3,"freeGb":120}],"bitlocker":"On"}"#).unwrap();
        assert_eq!(w.disks[0].free_gb, 120.0);
    }

    #[test]
    fn store_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let lock = std::sync::Mutex::new(());
        let id = Uuid::new_v4();
        save_one(dir.path(), id, Facts { hostname: "x".into(), ..Default::default() }, &lock).unwrap();
        assert_eq!(load_all(dir.path())[&id].hostname, "x");
    }
}
