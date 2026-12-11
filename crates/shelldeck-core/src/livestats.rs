//! Supervision en direct d'un hôte : un script tourne en boucle sur la machine distante et
//! écrit une ligne `@@ST@@<json>` par mesure (CPU, mémoire, disques, réseau, processus…).
//! Les informations lentes (services, santé des disques, mises à jour, température) sont
//! relevées toutes les 10 mesures.

use serde::Deserialize;

use crate::error::{CoreError, Result};

/// Boucle de mesure Windows (Windows PowerShell 5.1, sans module externe).
pub fn windows_script(interval_secs: u32) -> String {
    WINDOWS.replace("__IV__", &interval_secs.clamp(1, 60).to_string())
}

/// Boucle de mesure Linux (bash + outils standard : ps, df, awk).
pub fn linux_script(interval_secs: u32) -> String {
    LINUX.replace("__IV__", &interval_secs.clamp(1, 60).to_string())
}

const WINDOWS: &str = r#"$ErrorActionPreference = 'SilentlyContinue'
$iv = __IV__
$cores = [Environment]::ProcessorCount
$prev = @{}; $prevT = Get-Date; $n = 0; $slow = $null
$cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15
$static = [ordered]@{ host = $env:COMPUTERNAME; model = "$($cs.Manufacturer) $($cs.Model)".Trim(); cores = $cores; os = (Get-CimInstance Win32_OperatingSystem).Caption }
$noise = 'svchost|RuntimeBroker|sihost|ctfmon|conhost|dllhost|taskhostw|smartscreen|SearchHost|StartMenuExperienceHost|ShellExperienceHost|TextInputHost|backgroundTaskHost|SecurityHealthSystray|fontdrvhost|dwm|winlogon|csrss|ApplicationFrameHost|SystemSettingsBroker|UserOOBEBroker|LockApp|Widgets|WidgetService|CrossDeviceService|PhoneExperienceHost|msedgewebview2|rdpclip'
while ($true) {
  $now = Get-Date; $dt = ($now - $prevT).TotalSeconds; if ($dt -le 0) { $dt = $iv }; $prevT = $now
  $os = Get-CimInstance Win32_OperatingSystem
  $cpu = [int](Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime
  $net = Get-CimInstance Win32_PerfFormattedData_Tcpip_NetworkInterface
  $rx = [int64](($net | Measure-Object BytesReceivedPersec -Sum).Sum); $tx = [int64](($net | Measure-Object BytesSentPersec -Sum).Sum)
  $disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object { [ordered]@{ name = $_.DeviceID; label = $_.VolumeName; size = [int64]$_.Size; free = [int64]$_.FreeSpace } })
  $busy = [int](Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'").PercentDiskTime
  $ps = Get-Process -IncludeUserName -ErrorAction SilentlyContinue
  if (-not $ps) { $ps = Get-Process }
  $cur = @{}
  # Format compact (≈ 3 fois plus léger sur un VPN) : [pid, nom, cpu, mémoire, n° utilisateur, session, appli].
  $uix = @{}; $ul = New-Object System.Collections.ArrayList
  $procs = @(foreach ($p in $ps) {
    $c = $p.CPU; $cur[$p.Id] = $c; $o = $prev[$p.Id]
    $pct = if ($null -ne $o -and $null -ne $c) { [math]::Round(((($c - $o) / $dt) / $cores) * 100, 1) } else { 0 }
    if ($pct -lt 0) { $pct = 0 }
    $un = [string]$p.UserName; $ui = $uix[$un]
    if ($null -eq $ui) { $ui = $ul.Count; [void]$ul.Add($un); $uix[$un] = $ui }
    ,@($p.Id, $p.ProcessName, $pct, [int64]$p.WorkingSet64, $ui, $p.SessionId, [int]($p.SessionId -gt 0 -and $p.ProcessName -notmatch "^($noise)$"))
  })
  $prev = $cur
  if ($n % 10 -eq 1) {
    $cs = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 15
    $svc = @(Get-CimInstance Win32_Service -OperationTimeoutSec 15 -Filter "StartMode='Auto' AND State<>'Running'" | ForEach-Object { [ordered]@{ name = $_.Name; display = $_.DisplayName } })
    $hs = @{ 0 = 'Healthy'; 1 = 'Warning'; 2 = 'Unhealthy'; 5 = 'Unknown' }; $ms = @{ 3 = 'HDD'; 4 = 'SSD'; 5 = 'SCM' }
    $health = @(Get-CimInstance -Namespace root/Microsoft/Windows/Storage MSFT_PhysicalDisk -OperationTimeoutSec 10 | ForEach-Object { [ordered]@{ name = $_.FriendlyName; health = [string]$hs[[int]$_.HealthStatus]; media = [string]$ms[[int]$_.MediaType]; size = [int64]$_.Size } })
    $temp = $null
    $tz = @(Get-CimInstance -Namespace root/wmi MSAcpi_ThermalZoneTemperature -OperationTimeoutSec 5)
    if ($tz.Count) { $temp = [math]::Round((($tz | Measure-Object CurrentTemperature -Maximum).Maximum - 2732) / 10, 1) }
    $wuReboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    $last = $null
    # Dernier correctif installé (sans l'API COM Windows Update, lente ou bloquante en session réseau).
    $qfe = Get-CimInstance Win32_QuickFixEngineering -OperationTimeoutSec 15 | Where-Object { $_.InstalledOn } | Sort-Object { try { [datetime]$_.InstalledOn } catch { [datetime]0 } } -Descending | Select-Object -First 1
    if ($qfe) { $last = [ordered]@{ date = ([datetime]$qfe.InstalledOn).ToString('o'); title = "$($qfe.HotFixID) $($qfe.Description)".Trim(); ok = $true } }
    $lastUser = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI').LastLoggedOnUser
    $slow = [ordered]@{ services = $svc; diskHealth = $health; temp = $temp; rebootPending = [bool]$wuReboot; lastUpdate = $last; user = [string]$cs.UserName; lastUser = [string]$lastUser }
  }
  $o = [ordered]@{
    t = $now.ToString('o'); cpu = $cpu; memTotal = [int64]$os.TotalVisibleMemorySize * 1024; memFree = [int64]$os.FreePhysicalMemory * 1024
    rx = $rx; tx = $tx; diskBusy = $busy; disks = $disks; boot = $os.LastBootUpTime.ToString('o'); pz = [ordered]@{ u = $ul.ToArray(); p = $procs }; info = $static
  }
  if ($n % 10 -eq 1) { $o.slow = $slow }
  # Écriture directe : ni mise en forme ni coupure de ligne par l'hôte PowerShell.
  [Console]::Out.WriteLine('@@ST@@' + (ConvertTo-Json -InputObject $o -Depth 5 -Compress))
  [Console]::Out.Flush()
  $n++
  Start-Sleep -Seconds $iv
}
"#;

const LINUX: &str = r#"iv=__IV__
cores=$(nproc 2>/dev/null || echo 1)
host=$(hostname)
osn=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")
read_cpu() { awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8, $5+$6}' /proc/stat; }
read_net() { awk -F'[: ]+' 'NR>2 && $2!="lo"{rx+=$3; tx+=$11} END{print rx+0, tx+0}' /proc/net/dev; }
set -- $(read_cpu); pt=$1; pi=$2
set -- $(read_net); prx=$1; ptx=$2
n=0
esc() { sed 's/\\/\\\\/g; s/"/\\"/g'; }
while true; do
  sleep "$iv"
  set -- $(read_cpu); t=$1; i=$2; dtt=$((t-pt)); dti=$((i-pi)); pt=$t; pi=$i
  cpu=0; [ "$dtt" -gt 0 ] && cpu=$(( (100*(dtt-dti))/dtt ))
  set -- $(read_net); rx=$(( ($1-prx)/iv )); tx=$(( ($2-ptx)/iv )); prx=$1; ptx=$2
  mt=$(awk '/^MemTotal:/{print $2*1024}' /proc/meminfo); ma=$(awk '/^MemAvailable:/{print $2*1024}' /proc/meminfo)
  disks=$(df -PB1 -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'function j(s){gsub(/\\/,"\\\\",s); gsub(/"/,"\\\"",s); return s} NR>1{printf "%s{\"name\":\"%s\",\"label\":\"%s\",\"size\":%s,\"free\":%s}", (c++?",":""), j($6), j($1), $2, $4}')
  procs=$(ps -eo pid=,user=,pcpu=,rss=,comm= --sort=-pcpu 2>/dev/null | head -n 150 | awk '{n=$5; for(k=6;k<=NF;k++) n=n" "$k; gsub(/\\/,"\\\\",n); gsub(/"/,"\\\"",n); printf "%s{\"pid\":%s,\"user\":\"%s\",\"cpu\":%s,\"mem\":%s,\"name\":\"%s\",\"session\":0,\"app\":false}", (c++?",":""), $1, $2, $3/'"$cores"', $4*1024, n}')
  boot=$(uptime -s 2>/dev/null | sed 's/ /T/')
  slow=""
  if [ $((n % 10)) -eq 0 ]; then
    svc=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{gsub(/"/,"",$1); printf "%s{\"name\":\"%s\",\"display\":\"%s\"}", (c++?",":""), $1, $1}')
    users=$(who 2>/dev/null | awk '{print $1}' | sort -u | paste -sd, - | esc)
    temp=$(cat /sys/class/thermal/thermal_zone*/temp 2>/dev/null | sort -n | tail -1)
    [ -n "$temp" ] && temp=$(awk "BEGIN{printf \"%.1f\", $temp/1000}") || temp=null
    rb=false; [ -f /var/run/reboot-required ] && rb=true
    slow=",\"slow\":{\"services\":[$svc],\"diskHealth\":[],\"temp\":$temp,\"rebootPending\":$rb,\"lastUpdate\":null,\"user\":\"$users\",\"lastUser\":\"\"}"
  fi
  printf '@@ST@@{"t":"%s","cpu":%s,"memTotal":%s,"memFree":%s,"rx":%s,"tx":%s,"diskBusy":null,"disks":[%s],"boot":"%s","procs":[%s],"info":{"host":"%s","model":"","cores":%s,"os":"%s"}%s}\n' \
    "$(date -Iseconds)" "$cpu" "$mt" "$ma" "$rx" "$tx" "$disks" "$boot" "$procs" "$(echo "$host" | esc)" "$cores" "$(echo "$osn" | esc)" "$slow"
  n=$((n+1))
done
"#;

// ── Lecture du flux de mesures ──

/// Découpe un flux d'octets en lignes complètes, quel que soit le découpage des paquets
/// (fréquent sur un VPN : MTU réduite, pertes, relais WinRM par blocs de 32 Kio). Un caractère
/// UTF-8 coupé entre deux paquets est recomposé ; `\r\n` et `\n` sont acceptés.
pub struct LineFramer {
    dec: crate::textdec::StreamDecoder,
    pending: String,
    max: usize,
}

impl Default for LineFramer {
    fn default() -> Self {
        LineFramer { dec: Default::default(), pending: String::new(), max: 8 * 1024 * 1024 }
    }
}

impl LineFramer {
    /// Ajoute un paquet ; renvoie les lignes complètes (sans fin de ligne).
    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.pending.push_str(&self.dec.push(chunk));
        let mut out = Vec::new();
        while let Some(i) = self.pending.find('\n') {
            let mut line: String = self.pending.drain(..=i).collect();
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
            out.push(line);
        }
        // Ligne démesurée (flux corrompu) : abandonnée plutôt que de saturer la mémoire.
        if self.pending.len() > self.max {
            self.pending.clear();
        }
        out
    }

    /// Fin du flux : dernière ligne incomplète éventuelle.
    pub fn finish(&mut self) -> Option<String> {
        self.pending.push_str(&self.dec.finish());
        let rest = std::mem::take(&mut self.pending);
        let rest = rest.trim_end_matches(['\r', '\n']);
        (!rest.trim().is_empty()).then(|| rest.to_string())
    }
}

/// Ligne lue sur le flux de mesure.
#[derive(Debug, PartialEq)]
pub enum LiveLine {
    Sample(serde_json::Value),
    /// Ligne de mesure tronquée ou illisible (taille, erreur).
    Bad(usize, String),
    /// Autre texte (message d'erreur du script, avertissement du relais…).
    Text(String),
    Empty,
}

pub fn parse_line(line: &str) -> LiveLine {
    let l = line.trim();
    if l.is_empty() {
        return LiveLine::Empty;
    }
    match l.find("@@ST@@") {
        Some(i) => {
            let json = &l[i + 6..];
            match serde_json::from_str::<serde_json::Value>(json) {
                Ok(mut v) => {
                    normalize_sample(&mut v);
                    LiveLine::Sample(v)
                }
                Err(e) => LiveLine::Bad(json.len(), e.to_string()),
            }
        }
        None => LiveLine::Text(l.chars().take(400).collect()),
    }
}

/// Développe le format compact des processus (`pz`) au format attendu par l'interface (`procs`).
pub fn normalize_sample(v: &mut serde_json::Value) {
    use serde_json::{json, Value};
    let Some(pz) = v.as_object_mut().and_then(|o| o.remove("pz")) else { return };
    // Windows PowerShell 5.1 sérialise parfois un tableau enveloppé : {"value":[…],"Count":n}.
    fn arr(x: &Value) -> &[Value] {
        match x {
            Value::Array(a) => a,
            Value::Object(o) => o.get("value").and_then(|v| v.as_array()).map(|a| a.as_slice()).unwrap_or(&[]),
            _ => &[],
        }
    }
    let users = arr(&pz["u"]);
    let procs: Vec<Value> = arr(&pz["p"])
        .iter()
        .filter_map(|p| {
            let p = arr(p);
            if p.len() < 7 {
                return None;
            }
            let user = p[4].as_u64().and_then(|i| users.get(i as usize)).and_then(|u| u.as_str()).unwrap_or("");
            let app = p[6].as_bool().unwrap_or_else(|| p[6].as_i64().unwrap_or(0) != 0);
            Some(json!({ "pid": p[0], "name": p[1], "cpu": p[2], "mem": p[3], "user": user, "session": p[5], "app": app }))
        })
        .collect();
    v["procs"] = Value::Array(procs);
}

// ── Reprise après coupure (VPN) ──

/// Délai avant la tentative de reconnexion n° `attempt` (1, 2…) : 2, 5, 10, 20, puis 30 s.
pub fn reconnect_delay(attempt: u32) -> std::time::Duration {
    std::time::Duration::from_secs(match attempt {
        0 | 1 => 2,
        2 => 5,
        3 => 10,
        4 => 20,
        _ => 30,
    })
}

/// Nombre de tentatives de reconnexion avant abandon (≈ 5 min avec `reconnect_delay`).
pub const MAX_RECONNECTS: u32 = 12;

/// Silence maximal du flux de mesure avant de le considérer comme bloqué (lien mort sans
/// fermeture TCP, fréquent quand un VPN se renégocie). Large : les mesures lentes (toutes
/// les 10) peuvent prendre une minute sur un poste chargé.
pub fn stall_after(interval_secs: u32) -> std::time::Duration {
    std::time::Duration::from_secs((interval_secs.clamp(1, 60) as u64 * 4).max(30) + 90)
}

/// Erreur passagère (réseau) justifiant une nouvelle tentative ; les erreurs d'identifiants,
/// de clé d'hôte ou de paramètres ne sont jamais réessayées.
pub fn is_transient(e: &CoreError) -> bool {
    match e {
        CoreError::Connect(m) | CoreError::Other(m) | CoreError::Ssh(m) | CoreError::Io(m) => {
            let m = m.to_lowercase();
            // Nom introuvable, hôtes de confiance WinRM : une nouvelle tentative n'y changera rien.
            !["trustedhosts", "hôtes approuvés", "kerberos", "nom introuvable", "name or service not known", "no such host", "pas de bannière"]
                .iter()
                .any(|k| m.contains(k))
        }
        _ => false,
    }
}

// ── Lancement dans la session graphique d'un poste Linux ──

/// Programme à lancer dans la session graphique de l'utilisateur connecté (poste Linux).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct LinuxLaunch {
    /// `exe` : chemin d'un programme ; `cmd` : ligne de commande shell ; `open` : fichier ou URL (xdg-open).
    pub kind: String,
    pub target: String,
    /// Arguments ajoutés tels quels (interprétés par le shell de la session, comme une ligne de commande).
    pub args: String,
    pub work_dir: String,
    /// `console` : session graphique active ; `all` : toutes les sessions graphiques ; sinon un nom d'utilisateur.
    pub user: String,
}

/// Chaîne entre apostrophes POSIX : aucune interprétation par le shell (`'` → `'\''`).
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

impl LinuxLaunch {
    /// Ligne de commande exécutée par `/bin/sh -c` dans la session de l'utilisateur.
    pub fn command_line(&self) -> Result<String> {
        let target = self.target.trim();
        if target.is_empty() {
            return Err(CoreError::Invalid("commande à lancer vide".into()));
        }
        let all = [target, self.args.as_str(), self.work_dir.as_str(), self.user.as_str()];
        if all.iter().any(|s| s.contains('\0')) || all.iter().map(|s| s.len()).sum::<usize>() > 16 * 1024 {
            return Err(CoreError::Invalid("commande invalide ou trop longue".into()));
        }
        let args = self.args.trim();
        let main = match self.kind.as_str() {
            "exe" => format!("{}{}", sh_quote(target), if args.is_empty() { String::new() } else { format!(" {args}") }),
            "open" => format!("xdg-open {}", sh_quote(target)),
            "cmd" | "" => format!("{target}{}", if args.is_empty() { String::new() } else { format!(" {args}") }),
            k => return Err(CoreError::Invalid(format!("type de lancement « {k} » non disponible sous Linux"))),
        };
        let wd = self.work_dir.trim();
        Ok(if wd.is_empty() { main } else { format!("cd {} || exit 1\n{main}", sh_quote(wd)) })
    }

    /// Script POSIX (sh, dash, bash) qui trouve la ou les sessions graphiques visées et y lance
    /// la commande. Voir `LINUX_LAUNCH` pour la méthode.
    pub fn script(&self) -> Result<String> {
        let cmd = self.command_line()?;
        let who = match self.user.trim() {
            "" => "console",
            u => u,
        };
        let show: String = cmd.replace('\n', " ; ").chars().take(120).collect();
        Ok(LINUX_LAUNCH
            .replace("__CMD__", &sh_quote(&cmd))
            .replace("__WHO__", &sh_quote(who))
            .replace("__SHOW__", &sh_quote(&show))
            .replace("__AWK__", LOGINCTL_AWK))
    }

    /// Commande transmise par SSH : le script, encodé en base64, est décodé puis exécuté par
    /// `sh` quel que soit le shell de connexion (bash, zsh, fish…) : aucune apostrophe ni barre
    /// oblique inverse à protéger dans la ligne envoyée.
    pub fn ssh_command(&self) -> Result<String> {
        use base64::Engine;
        let b = base64::engine::general_purpose::STANDARD.encode(self.script()?.as_bytes());
        Ok(format!("sh -c 'eval \"$(echo {b} | base64 -d)\"'"))
    }
}

/// Lecture d'une session (`loginctl show-session <id>`, lignes `Clé=Valeur`) : une ligne
/// « actif id uid utilisateur type display leader » si c'est une session graphique locale
/// d'utilisateur (ni distante, ni écran de connexion), rien sinon.
const LOGINCTL_AWK: &str = r#"{ k = $1; p[k] = substr($0, length(k) + 2) }
END {
  t = p["Type"]
  if (t != "x11" && t != "wayland" && t != "mir") exit
  if (p["Remote"] == "yes" || p["State"] == "closing") exit
  if (p["Class"] != "" && p["Class"] != "user") exit
  if (p["Id"] == "" || p["User"] == "" || p["Name"] == "") exit
  d = p["Display"]; if (d == "") d = "-"
  l = p["Leader"]; if (l == "") l = "0"
  a = 0; if (p["Active"] == "yes") a = 1
  print a, p["Id"], p["User"], p["Name"], t, d, l
}"#;

/// Lancement dans la session graphique (POSIX sh).
///
/// 1. Sessions : `loginctl list-sessions` puis `show-session` (Type x11/wayland, locale, classe
///    « user ») ; `console` = la session active, `all` = une session par utilisateur.
/// 2. Droits : root, ou le compte SSH est l'utilisateur de la session, sinon `sudo -n` (jamais
///    d'invite de mot de passe : message clair si sudo en demande un).
/// 3. Environnement graphique (DISPLAY, WAYLAND_DISPLAY, XAUTHORITY, DBUS…) lu dans
///    `/proc/<pid>/environ` d'un processus du bureau (gnome-shell, plasmashell…), à défaut
///    déduit de la session (`Display`, `wayland-0`, `/run/user/<uid>`).
/// 4. `systemd-run --user [--machine=<user>@] --collect` (unité éphémère du gestionnaire de
///    l'utilisateur, systemd ≥ 248 pour un autre utilisateur), sinon `env … setsid` sous
///    l'identité de l'utilisateur (`runuser` en root, `sudo -n -u` sinon).
///
/// Guillemets : la commande saisie est une seule valeur entre apostrophes (`SD_CMD`), passée
/// comme UN argument à `/bin/sh -c` ; systemd-run, sudo, runuser, env et setsid transmettent
/// leurs arguments sans shell : elle n'est interprétée qu'une fois, dans la session.
const LINUX_LAUNCH: &str = r#"SD_CMD=__CMD__
SD_WHO=__WHO__
SD_SHOW=__SHOW__
PATH="$PATH:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
h=$(hostname 2>/dev/null || uname -n)
if ! command -v loginctl >/dev/null 2>&1; then
  printf '%s\n' "✖ $h : loginctl introuvable (systemd-logind requis pour trouver la session graphique)"; exit 2
fi
myuid=$(id -u); sdv=$(systemctl --version 2>/dev/null | awk 'NR==1 { print $2 + 0 }'); [ -n "$sdv" ] || sdv=0
list=$(for s in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{ print $1 }'); do
  loginctl show-session "$s" 2>/dev/null | awk -F= '__AWK__'
done)
case "$SD_WHO" in
  console) sel=$(printf '%s\n' "$list" | awk '$1 == 1' | head -n 1) ;;
  all) sel=$(printf '%s\n' "$list" | sort -k1,1nr | awk 'NF && !seen[$3]++') ;;
  *) sel=$(printf '%s\n' "$list" | awk -v u="$SD_WHO" '$4 == u' | sort -k1,1nr | head -n 1) ;;
esac
if [ -z "$sel" ]; then
  if [ "$SD_WHO" = console ] || [ "$SD_WHO" = all ]; then printf '%s\n' "✖ $h : aucune session graphique ouverte"
  else printf '%s\n' "✖ $h : aucune session graphique ouverte pour « $SD_WHO »"; fi
  exit 2
fi
sd_env() { # $1 = pid : variables graphiques de son environnement
  if [ "$as" = sudo ]; then sudo -n cat "/proc/$1/environ" 2>/dev/null; else cat "/proc/$1/environ" 2>/dev/null; fi \
    | tr '\000' '\n' | grep -E '^(DISPLAY|WAYLAND_DISPLAY|XAUTHORITY|DBUS_SESSION_BUS_ADDRESS)='
}
sd_launch() { # actif id uid utilisateur type display leader
  uid=$3; user=$4; type=$5; disp=$6; leader=$7
  if [ "$myuid" = 0 ]; then as=root
  elif [ "$myuid" = "$uid" ]; then as=self
  elif sudo -n true >/dev/null 2>&1; then as=sudo
  else printf '%s\n' "✖ $h / $user : droits insuffisants, root ou sudo sans mot de passe (sudo -n) requis pour lancer dans la session d'un autre utilisateur"; return 1; fi
  envs=""
  for p in $(for n in gnome-shell plasmashell kwin_wayland kwin_x11 xfce4-session xfce4-panel mate-session cinnamon budgie-wm lxqt-session lxsession xfwm4 sway Hyprland labwc; do pgrep -u "$uid" -x "$n" 2>/dev/null; done; echo "$leader"; pgrep -u "$uid" 2>/dev/null | head -n 300); do
    [ "$p" -gt 0 ] 2>/dev/null || continue
    envs=$(sd_env "$p")
    case "$envs" in *DISPLAY=*) break ;; esac
    envs=""
  done
  e_disp=""; e_wl=""; e_xa=""; e_dbus=""
  while IFS= read -r kv; do
    case "$kv" in
      DISPLAY=*) e_disp=${kv#DISPLAY=} ;;
      WAYLAND_DISPLAY=*) e_wl=${kv#WAYLAND_DISPLAY=} ;;
      XAUTHORITY=*) e_xa=${kv#XAUTHORITY=} ;;
      DBUS_SESSION_BUS_ADDRESS=*) e_dbus=${kv#DBUS_SESSION_BUS_ADDRESS=} ;;
    esac
  done <<SDENV
$envs
SDENV
  rt="/run/user/$uid"
  [ -n "$e_dbus" ] || e_dbus="unix:path=$rt/bus"
  if [ -z "$e_disp$e_wl" ]; then
    [ "$disp" != "-" ] && e_disp=$disp
    [ "$type" = wayland ] && e_wl=wayland-0
  fi
  if [ -z "$e_disp$e_wl" ]; then printf '%s\n' "✖ $h / $user : affichage de la session introuvable (DISPLAY / WAYLAND_DISPLAY)"; return 1; fi
  how=""; unit="shelldeck-run-$(date +%s)-$$-$uid"
  if command -v systemd-run >/dev/null 2>&1; then
    set -- --user --collect --quiet "--unit=$unit" "--setenv=XDG_RUNTIME_DIR=$rt" "--setenv=DBUS_SESSION_BUS_ADDRESS=$e_dbus"
    [ -n "$e_disp" ] && set -- "$@" "--setenv=DISPLAY=$e_disp"
    [ -n "$e_wl" ] && set -- "$@" "--setenv=WAYLAND_DISPLAY=$e_wl"
    [ -n "$e_xa" ] && set -- "$@" "--setenv=XAUTHORITY=$e_xa"
    case "$as" in
      self) XDG_RUNTIME_DIR="$rt" DBUS_SESSION_BUS_ADDRESS="$e_dbus" systemd-run "$@" /bin/sh -c "$SD_CMD" </dev/null >/dev/null 2>&1 && how=systemd ;;
      root) [ "$sdv" -ge 248 ] && systemd-run --machine="$user@" "$@" /bin/sh -c "$SD_CMD" </dev/null >/dev/null 2>&1 && how=systemd ;;
      sudo) [ "$sdv" -ge 248 ] && sudo -n systemd-run --machine="$user@" "$@" /bin/sh -c "$SD_CMD" </dev/null >/dev/null 2>&1 && how=systemd ;;
    esac
  fi
  if [ -n "$how" ]; then
    sleep 2
    case "$as" in
      self) st=$(XDG_RUNTIME_DIR="$rt" DBUS_SESSION_BUS_ADDRESS="$e_dbus" systemctl --user is-active "$unit" 2>/dev/null) ;;
      root) st=$(systemctl --user --machine="$user@" is-active "$unit" 2>/dev/null) ;;
      *) st=$(sudo -n systemctl --user --machine="$user@" is-active "$unit" 2>/dev/null) ;;
    esac
    if [ "$st" = active ]; then st="en cours"; else st="terminé"; fi
    printf '%s\n' "✔ $h / $user : $SD_SHOW ($st, systemd-run)"
    return 0
  fi
  set -- env "XDG_RUNTIME_DIR=$rt" "DBUS_SESSION_BUS_ADDRESS=$e_dbus"
  [ -n "$e_disp" ] && set -- "$@" "DISPLAY=$e_disp"
  [ -n "$e_wl" ] && set -- "$@" "WAYLAND_DISPLAY=$e_wl"
  [ -n "$e_xa" ] && set -- "$@" "XAUTHORITY=$e_xa"
  set -- "$@" setsid /bin/sh -c "$SD_CMD"
  case "$as" in
    self) "$@" </dev/null >/dev/null 2>&1 & ;;
    root) if command -v runuser >/dev/null 2>&1; then runuser -u "$user" -- "$@" </dev/null >/dev/null 2>&1 &
          else sudo -n -u "$user" -- "$@" </dev/null >/dev/null 2>&1 & fi ;;
    *) sudo -n -u "$user" -- "$@" </dev/null >/dev/null 2>&1 & ;;
  esac
  pid=$!
  sleep 2
  if [ -d "/proc/$pid" ]; then st="en cours"
  else wait "$pid"; rc=$?; if [ "$rc" = 0 ]; then st="terminé"; else st="code $rc"; fi; fi
  case "$st" in code*) printf '%s\n' "✖ $h / $user : $SD_SHOW ($st)"; return 1 ;; esac
  printf '%s\n' "✔ $h / $user : $SD_SHOW ($st, setsid)"
}
failed=0
while read -r a1 a2 a3 a4 a5 a6 a7; do
  [ -n "$a3" ] || continue
  sd_launch "$a1" "$a2" "$a3" "$a4" "$a5" "$a6" "$a7" </dev/null || failed=$((failed + 1))
done <<SDEOF
$sel
SDEOF
[ "$failed" -eq 0 ] || exit 1
"#;

/// Action du gestionnaire de tâches, validée avant exécution.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum LiveAction {
    Kill { pid: u32 },
    StartService { name: String },
    StopService { name: String },
    RestartService { name: String },
}

fn safe_service(name: &str) -> Result<&str> {
    let ok = !name.is_empty() && name.len() <= 256 && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.@$ ".contains(c)) && !name.starts_with('-');
    if ok { Ok(name) } else { Err(CoreError::Invalid(format!("nom de service « {name} » invalide"))) }
}

impl LiveAction {
    /// Commande à exécuter (PowerShell sous Windows, shell sous Linux).
    pub fn command(&self, windows: bool) -> Result<String> {
        Ok(match (self, windows) {
            (LiveAction::Kill { pid }, true) => format!("Stop-Process -Id {pid} -Force -ErrorAction Stop; 'Processus {pid} arrêté'"),
            (LiveAction::Kill { pid }, false) => format!("kill -9 {pid} && echo 'Processus {pid} arrêté'"),
            (LiveAction::StartService { name }, true) => format!("Start-Service -Name '{}' -ErrorAction Stop; 'Service démarré'", safe_service(name)?),
            (LiveAction::StopService { name }, true) => format!("Stop-Service -Name '{}' -Force -ErrorAction Stop; 'Service arrêté'", safe_service(name)?),
            (LiveAction::RestartService { name }, true) => format!("Restart-Service -Name '{}' -Force -ErrorAction Stop; 'Service redémarré'", safe_service(name)?),
            (LiveAction::StartService { name }, false) => format!("systemctl start '{}' && echo 'Service démarré'", safe_service(name)?),
            (LiveAction::StopService { name }, false) => format!("systemctl stop '{}' && echo 'Service arrêté'", safe_service(name)?),
            (LiveAction::RestartService { name }, false) => format!("systemctl restart '{}' && echo 'Service redémarré'", safe_service(name)?),
        })
    }

    pub fn describe(&self) -> String {
        match self {
            LiveAction::Kill { pid } => format!("arrêt du processus {pid}"),
            LiveAction::StartService { name } => format!("démarrage du service {name}"),
            LiveAction::StopService { name } => format!("arrêt du service {name}"),
            LiveAction::RestartService { name } => format!("redémarrage du service {name}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_names_are_validated() {
        assert!(LiveAction::StartService { name: "wuauserv".into() }.command(true).is_ok());
        assert!(LiveAction::StartService { name: "MSSQL$SQLEXPRESS".into() }.command(true).is_ok());
        for bad in ["x'; Remove-Item C:\\", "a`b", "-Force", "x;y", ""] {
            assert!(LiveAction::StopService { name: bad.into() }.command(true).is_err(), "{bad}");
            assert!(LiveAction::StopService { name: bad.into() }.command(false).is_err(), "{bad}");
        }
    }

    #[test]
    fn scripts_use_interval() {
        assert!(windows_script(3).contains("$iv = 3"));
        assert!(linux_script(100).contains("iv=60"));
    }

    const SAMPLE: &str = r#"@@ST@@{"t":"2026-12-11T10:00:00","cpu":7,"info":{"host":"PC-É","model":"","cores":4,"os":"Windows 11 — Pro"},"pz":{"u":["","CONTOSO\\jdupont"],"p":[[4,"System",0,1024,0,0,0],[812,"explorer",1.5,104857600,1,1,1]]}}"#;

    /// Flux découpé de toutes les façons possibles (paquets de 1 à 64 octets, CRLF, caractère
    /// UTF-8 coupé, ligne de bruit) : mêmes lignes qu'en un seul bloc.
    #[test]
    fn framing_survives_any_chunking() {
        let stream = format!("bruit é\r\n{SAMPLE}\n{SAMPLE}\r\nfin sans retour");
        let bytes = stream.as_bytes();
        let mut reference = LineFramer::default();
        let mut expected = reference.push(bytes);
        expected.extend(reference.finish());
        assert_eq!(expected.len(), 4);
        for size in 1..=64 {
            let mut f = LineFramer::default();
            let mut got = Vec::new();
            for c in bytes.chunks(size) {
                got.extend(f.push(c));
            }
            got.extend(f.finish());
            assert_eq!(got, expected, "paquets de {size} octets");
        }
        // Paquets irréguliers (pseudo-aléatoires, déterministes).
        let mut f = LineFramer::default();
        let (mut got, mut i, mut seed) = (Vec::new(), 0usize, 7u32);
        while i < bytes.len() {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let n = 1 + (seed >> 16) as usize % 300;
            got.extend(f.push(&bytes[i..(i + n).min(bytes.len())]));
            i += n;
        }
        got.extend(f.finish());
        assert_eq!(got, expected);
    }

    #[test]
    fn compact_processes_are_expanded() {
        let LiveLine::Sample(v) = parse_line(SAMPLE) else { panic!() };
        assert!(v.get("pz").is_none());
        let p = v["procs"].as_array().unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[1]["name"], "explorer");
        assert_eq!(p[1]["user"], "CONTOSO\\jdupont");
        assert_eq!(p[1]["app"], true);
        assert_eq!(p[0]["app"], false);
        assert_eq!(p[1]["mem"], 104857600);
        assert_eq!(v["info"]["host"], "PC-É");
        // Tableau enveloppé par Windows PowerShell 5.1.
        let LiveLine::Sample(v) = parse_line(r#"@@ST@@{"pz":{"u":{"value":["root"],"Count":1},"p":{"value":[{"value":[1,"init",0,5,0,0,0]}]}}}"#) else { panic!() };
        assert_eq!(v["procs"][0]["user"], "root");
        // Ancien format (Linux) inchangé.
        let LiveLine::Sample(v) = parse_line(r#"@@ST@@{"procs":[{"pid":1}]}"#) else { panic!() };
        assert_eq!(v["procs"][0]["pid"], 1);
        assert!(matches!(parse_line(&SAMPLE[..SAMPLE.len() - 20]), LiveLine::Bad(..)));
        assert_eq!(parse_line("  \r"), LiveLine::Empty);
        assert_eq!(parse_line("Get-Process : accès refusé"), LiveLine::Text("Get-Process : accès refusé".into()));
    }

    #[test]
    fn windows_sample_script_emits_compact_processes() {
        let s = windows_script(5);
        assert!(s.contains("pz = [ordered]@{ u = $ul.ToArray(); p = $procs }"));
        assert!(s.contains("-Depth 5"));
    }

    #[test]
    fn retry_policy() {
        assert_eq!(reconnect_delay(1).as_secs(), 2);
        assert_eq!(reconnect_delay(50).as_secs(), 30);
        let total: u64 = (1..=MAX_RECONNECTS).map(|a| reconnect_delay(a).as_secs()).sum();
        assert!((200..=400).contains(&total), "{total}");
        assert!(stall_after(2).as_secs() >= 120 && stall_after(30).as_secs() == 210);
        assert!(is_transient(&CoreError::Ssh("Connection reset by peer".into())));
        assert!(is_transient(&CoreError::Connect("WinRM : délai dépassé".into())));
        assert!(!is_transient(&CoreError::AuthFailed { host: "h".into(), tried: vec![] }));
        assert!(!is_transient(&CoreError::Connect("ajoutez le poste aux hôtes approuvés (TrustedHosts)".into())));
        assert!(!is_transient(&CoreError::Invalid("x".into())));
    }

    /// Relit une chaîne écrite entre apostrophes POSIX (concaténations `'…'\''…'`).
    fn sh_unquote(s: &str) -> String {
        let (mut out, mut quoted, mut chars) = (String::new(), false, s.chars().peekable());
        while let Some(c) = chars.next() {
            match (c, quoted) {
                ('\'', _) => quoted = !quoted,
                ('\\', false) => out.push(chars.next().unwrap()),
                (c, true) => out.push(c),
                (c, false) => panic!("caractère hors apostrophes : {c:?}"),
            }
        }
        assert!(!quoted);
        out
    }

    const NASTY: &str = "it's \"$HOME\" `id` $(rm -rf /) \\ ; & | > * ?\nligne 2 é";

    #[test]
    fn posix_quoting_round_trips() {
        for s in ["", "simple", "'", "''", NASTY] {
            assert_eq!(sh_unquote(&sh_quote(s)), s);
        }
    }

    #[test]
    fn linux_command_lines() {
        let l = |kind: &str, target: &str, args: &str, wd: &str| LinuxLaunch { kind: kind.into(), target: target.into(), args: args.into(), work_dir: wd.into(), user: String::new() }.command_line();
        assert_eq!(l("cmd", "firefox https://x", "", "").unwrap(), "firefox https://x");
        assert_eq!(l("exe", "/opt/My App/app", "--fast", "").unwrap(), "'/opt/My App/app' --fast");
        assert_eq!(l("open", "/home/a/l'été.pdf", "ignoré", "").unwrap(), "xdg-open '/home/a/l'\\''été.pdf'");
        assert_eq!(l("cmd", "ls", "", "/tmp/a b").unwrap(), "cd '/tmp/a b' || exit 1\nls");
        assert!(l("cmd", "  ", "", "").is_err());
        assert!(l("app", "x", "", "").is_err());
        assert!(l("cmd", "a\0b", "", "").is_err());
    }

    #[test]
    fn linux_script_embeds_values_quoted() {
        let o = LinuxLaunch { kind: "cmd".into(), target: NASTY.into(), user: "bob'; reboot #".into(), ..Default::default() };
        let s = o.script().unwrap();
        let line = |k: &str| s.lines().find(|l| l.starts_with(k)).unwrap().to_string();
        assert_eq!(sh_unquote(line("SD_WHO=").trim_start_matches("SD_WHO=")), "bob'; reboot #");
        // La commande (sur deux lignes) est relue intacte.
        let start = s.find("SD_CMD=").unwrap() + 7;
        let end = s.find("\nSD_WHO=").unwrap();
        assert_eq!(sh_unquote(&s[start..end]), NASTY);
        assert!(!s.contains("__"), "tous les champs sont remplacés");
        // Commande SSH : uniquement des caractères neutres pour tous les shells de connexion.
        let c = o.ssh_command().unwrap();
        let b64 = c.trim_start_matches("sh -c 'eval \"$(echo ").trim_end_matches(" | base64 -d)\"'");
        assert!(b64.chars().all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c)), "{c}");
        use base64::Engine;
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(b64).unwrap(), s.as_bytes());
    }

    // ── Exécution réelle du script avec des commandes simulées (loginctl, systemd-run…) ──

    /// `loginctl list-sessions --no-legend` (systemd 252) : session Wayland d'alice (active),
    /// écran de connexion GDM, session SSH de bob.
    const LIST_SESSIONS: &str = "      2 1000 alice seat0 tty2\n     c1  120 gdm   seat0 tty1\n      7 1001 bob   -     pts/1\n";
    const SHOW_2: &str = "Id=2\nUser=1000\nName=alice\nTimestamp=Thu 2026-12-10 08:01:02 CET\nTimestampMonotonic=31415\nVTNr=2\nSeat=seat0\nTTY=tty2\nRemote=no\nService=gdm-password\nScope=session-2.scope\nLeader=1234\nAudit=2\nType=wayland\nClass=user\nActive=yes\nState=active\nIdleHint=no\nLockedHint=no\n";
    const SHOW_C1: &str = "Id=c1\nUser=120\nName=gdm\nVTNr=1\nSeat=seat0\nRemote=no\nService=gdm-launch-environment\nLeader=987\nType=wayland\nClass=greeter\nActive=no\nState=online\n";
    const SHOW_7: &str = "Id=7\nUser=1001\nName=bob\nRemote=yes\nRemoteHost=10.8.0.4\nService=sshd\nLeader=5555\nType=tty\nClass=user\nActive=no\nState=active\n";

    fn find_sh() -> Option<std::path::PathBuf> {
        if cfg!(unix) {
            return Some("sh".into());
        }
        [r"C:\Program Files\Git\usr\bin\sh.exe", r"C:\Program Files\Git\bin\sh.exe", r"C:\msys64\usr\bin\sh.exe"]
            .iter()
            .map(std::path::PathBuf::from)
            .find(|p| p.exists())
    }

    /// Exécute le script avec des commandes simulées ; renvoie (sortie, code, arguments de
    /// systemd-run ou runuser séparés).
    fn run_stubbed(o: &LinuxLaunch, uid: u32, systemd: u32, sudo_ok: bool) -> Option<(String, i32, Vec<String>)> {
        let sh = find_sh()?;
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let stub = |name: &str, body: &str| std::fs::write(d.join(name), format!("#!/bin/sh\n{body}\n")).unwrap();
        for (k, v) in [("ls", LIST_SESSIONS), ("s2", SHOW_2), ("sc1", SHOW_C1), ("s7", SHOW_7)] {
            std::fs::write(d.join(k), v).unwrap();
        }
        stub("loginctl", r#"D=$(dirname "$0"); case "$1" in list-sessions) /bin/cat "$D/ls" ;; show-session) /bin/cat "$D/s$2" ;; esac"#);
        stub("id", &format!(r#"case "$1" in -u) echo {uid} ;; *) echo user{uid} ;; esac"#));
        stub("systemctl", &format!(r#"case "$1" in --version) echo "systemd {systemd} ({systemd}.1-1)" ;; *) echo active ;; esac"#));
        stub("systemd-run", r#"printf '%s\0' "$@" > "$(dirname "$0")/args""#);
        stub("runuser", r#"printf '%s\0' "$@" > "$(dirname "$0")/args""#);
        stub("sudo", if sudo_ok { r#"[ "$1" = -n ] && shift; [ "$1" = true ] && exit 0; if [ "$1" = cat ]; then exec "$@"; fi; "$@""# } else { "exit 1" });
        stub("pgrep", r#"[ "$2" = 1000 ] && [ "$4" = gnome-shell ] && echo 4321; exit 0"#);
        stub("cat", r#"if [ "$1" = /proc/4321/environ ]; then printf 'HOME=/home/alice\000WAYLAND_DISPLAY=wayland-0\000DISPLAY=:0\000XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth.ABC\000'; else exec /bin/cat "$@"; fi"#);
        stub("sleep", "exit 0");
        stub("hostname", "echo pc1");
        // /usr/bin avant le PATH hérité (sous Windows, sort.exe de System32 masquerait sort).
        let script = format!("PATH=\"$(cd \"$SD_STUBS\" && pwd):/usr/bin:/bin:$PATH\"\n{}", o.script().unwrap());
        std::fs::write(d.join("run.sh"), script).unwrap();
        #[cfg(unix)]
        for e in std::fs::read_dir(d).unwrap() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(e.unwrap().path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = std::process::Command::new(sh).arg(d.join("run.sh")).env("SD_STUBS", d).output().unwrap();
        // Repli setsid : le programme (simulé) tourne en arrière-plan, son écriture peut suivre la fin du script.
        for _ in 0..40 {
            if d.join("args").exists() || out.status.code() != Some(0) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let args = std::fs::read(d.join("args")).map(|b| String::from_utf8_lossy(&b).split('\0').map(String::from).collect()).unwrap_or_default();
        Some((String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr), out.status.code().unwrap_or(-1), args))
    }

    fn launch(target: &str, user: &str) -> LinuxLaunch {
        LinuxLaunch { kind: "cmd".into(), target: target.into(), user: user.into(), ..Default::default() }
    }

    #[test]
    fn linux_launch_runs_with_stubbed_tools() {
        // Root, systemd récent : systemd-run --user --machine=alice@ avec l'environnement du bureau.
        let Some((out, code, args)) = run_stubbed(&launch(NASTY, "console"), 0, 252, true) else {
            eprintln!("sh introuvable : test ignoré");
            return;
        };
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("✔ pc1 / alice") && out.contains("en cours, systemd-run"), "{out}");
        for a in ["--machine=alice@", "--user", "--collect", "--setenv=WAYLAND_DISPLAY=wayland-0", "--setenv=DISPLAY=:0", "--setenv=XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth.ABC", "--setenv=XDG_RUNTIME_DIR=/run/user/1000", "/bin/sh", "-c"] {
            assert!(args.iter().any(|x| x == a), "{a} absent : {args:?}");
        }
        let c = args.iter().position(|x| x == "-c").unwrap();
        assert_eq!(args[c + 1], NASTY, "la commande arrive intacte, en un seul argument");

        // Tous les utilisateurs : seule la session graphique locale d'alice (ni GDM ni SSH).
        let (out, code, _) = run_stubbed(&launch("xterm", "all"), 0, 252, true).unwrap();
        assert_eq!(code, 0, "{out}");
        assert_eq!(out.matches('✔').count(), 1, "{out}");

        // Utilisateur sans session graphique.
        let (out, code, _) = run_stubbed(&launch("xterm", "bob"), 0, 252, true).unwrap();
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("aucune session graphique ouverte pour « bob »"), "{out}");

        // Compte SSH différent, sudo avec mot de passe : refus explicite.
        let (out, code, _) = run_stubbed(&launch("xterm", "console"), 1001, 252, false).unwrap();
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("sudo sans mot de passe"), "{out}");

        // systemd ancien (< 248) en root : repli runuser + env + setsid.
        let (out, code, args) = run_stubbed(&launch(NASTY, "alice"), 0, 245, true).unwrap();
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("setsid"), "{out}");
        assert_eq!(&args[..4], ["-u", "alice", "--", "env"], "{args:?}");
        assert!(args.iter().any(|x| x == "DISPLAY=:0") && args.iter().any(|x| x == "setsid"), "{args:?}");
        assert_eq!(args[args.iter().position(|x| x == "-c").unwrap() + 1], NASTY);
    }
}
