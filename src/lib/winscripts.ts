// Scripts PowerShell générés pour les postes Windows : fichiers .bat/.cmd locaux, liste des
// applications d'un utilisateur, lancement d'un programme dans la session interactive.
import type { Interpreter } from "./api";

/** Interpréteur choisi dans l'interface : « cmd » est converti en PowerShell à l'exécution. */
export type UiInterp = Interpreter | "cmd";

/** Chaîne PowerShell sûre (UTF-8 en base64, aucun échappement de guillemets à gérer). */
function psStr(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  bytes.forEach((b) => (bin += String.fromCharCode(b)));
  return `([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa(bin)}')))`;
}

/** Script prêt à exécuter : un script batch est déposé dans %TEMP% puis lancé par cmd.exe. */
export function toExec(interp: UiInterp, script: string): { interpreter: Interpreter; script: string } {
  if (interp !== "cmd") return { interpreter: interp, script };
  const body = "@chcp 65001 >nul\r\n" + script.replace(/\r?\n/g, "\r\n");
  return {
    interpreter: "powershell",
    script: [
      `$f = Join-Path $env:TEMP ('shelldeck_' + [guid]::NewGuid().ToString('N') + '.cmd')`,
      `[IO.File]::WriteAllText($f, ${psStr(body)}, (New-Object Text.UTF8Encoding $false))`,
      `try { & "$env:ComSpec" /d /c "$f"; $code = $LASTEXITCODE } finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }`,
      `exit $code`,
    ].join("\n"),
  };
}

/** Interpréteur déduit de l'extension d'un script local. */
export function interpForFile(name: string): UiInterp {
  const ext = name.toLowerCase().split(".").pop() ?? "";
  if (ext === "ps1" || ext === "psm1") return "powershell";
  if (ext === "bat" || ext === "cmd") return "cmd";
  return "raw";
}

// ── Applications de l'utilisateur ──

/** Application proposée au lancement. `k` : type de cible, `t` : cible, `s` : provenance. */
export interface UserApp {
  n: string;
  k: "lnk" | "appx" | "wgl" | "exe";
  t: string;
  s: string;
}

/** Utilisateurs en session interactive : propriétaires d'explorer.exe + utilisateur de la console. */
const PS_USERS = String.raw`function Get-SdUsers {
  $u = @()
  try { $c = (Get-CimInstance Win32_ComputerSystem).UserName; if ($c) { $u += $c } } catch {}
  try {
    Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | ForEach-Object {
      $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
      if ($o.User) { $u += "$($o.Domain)\$($o.User)" }
    }
  } catch {}
  $u | Select-Object -Unique
}
function Get-SdProfile($user) {
  $n = ($user -split '\\')[-1]
  try {
    $sid = (New-Object Security.Principal.NTAccount($user)).Translate([Security.Principal.SecurityIdentifier]).Value
    $p = (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'").LocalPath
    if ($p) { return $p }
  } catch {}
  (Get-CimInstance Win32_UserProfile | Where-Object { $_.LocalPath -like "*\$n" } | Select-Object -First 1).LocalPath
}
$sdCommon = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
`;

/** Liste les raccourcis du menu Démarrer (communs et de l'utilisateur), les applications du Store et les alias winget. */
export const LIST_APPS_SCRIPT = PS_USERS + String.raw`$ErrorActionPreference = 'SilentlyContinue'
$users = @(Get-SdUsers)
$apps = New-Object System.Collections.ArrayList
$sh = New-Object -ComObject WScript.Shell
function Add-Lnk($root, $src) {
  if (-not (Test-Path $root)) { return }
  Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Extension -in '.lnk', '.url' } | ForEach-Object {
    $tp = ''
    if ($_.Extension -eq '.lnk') { try { $tp = $sh.CreateShortcut($_.FullName).TargetPath } catch {} }
    if ($_.BaseName -match '(?i)uninstall|désinstall|desinstall' -or $tp -match '(?i)unins\d*\.exe') { return }
    $rel = $_.FullName.Substring($root.Length).TrimStart('\')
    [void]$apps.Add([pscustomobject]@{ n = $_.BaseName; k = 'lnk'; t = $rel; s = $src })
  }
}
# Applications du menu Démarrer vues par Windows (Store compris, avec leur vrai nom) :
# lancement universel par shell:AppsFolder\<AppID>.
$startNames = @{}
try {
  foreach ($a in @(Get-StartApps)) {
    if (-not $a.AppID -or $a.Name -match '(?i)uninstall|désinstall|desinstall') { continue }
    $startNames[$a.AppID] = $a.Name
    $src = if ($a.AppID -match '![^\\]+$') { 'Store' } else { 'Menu Démarrer' }
    [void]$apps.Add([pscustomobject]@{ n = $a.Name; k = 'appx'; t = $a.AppID; s = $src })
  }
} catch {}
Add-Lnk $sdCommon 'Menu Démarrer'
# Programmes installés (registre machine et utilisateurs connectés) : exécutable de l'icône.
function Add-Uninstall($key, $src) {
  Get-ItemProperty -Path $key -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and $_.DisplayIcon } | ForEach-Object {
    $exe = ([string]$_.DisplayIcon).Trim('"') -replace ',\s*-?\d+$', ''
    $exe = [Environment]::ExpandEnvironmentVariables($exe.Trim('"'))
    if ($exe -notmatch '(?i)\.exe$' -or $exe -match '(?i)unins|uninst|setup\.exe$|installer') { return }
    if (Test-Path -LiteralPath $exe) { [void]$apps.Add([pscustomobject]@{ n = [string]$_.DisplayName; k = 'exe'; t = $exe; s = $src }) }
  }
}
Add-Uninstall 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' 'Installé'
Add-Uninstall 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' 'Installé'
foreach ($u in $users) {
  try {
    $sid = (New-Object Security.Principal.NTAccount($u)).Translate([Security.Principal.SecurityIdentifier]).Value
    Add-Uninstall "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" 'Installé (utilisateur)'
  } catch {}
}
# Outils système courants.
$sys32 = Join-Path $env:SystemRoot 'System32'
$tools = [ordered]@{
  'Bloc-notes' = 'notepad.exe'; 'Paint' = 'mspaint.exe'; 'Bureau à distance (mstsc)' = 'mstsc.exe'; 'Invite de commandes' = 'cmd.exe'
  'Windows PowerShell' = 'WindowsPowerShell\v1.0\powershell.exe'; 'Explorateur' = '..\explorer.exe'; 'Gestionnaire des tâches' = 'Taskmgr.exe'
  'Éditeur du Registre' = '..\regedit.exe'; 'Panneau de configuration' = 'control.exe'; 'Services' = 'services.msc'
  'Observateur d''événements' = 'eventvwr.msc'; 'Gestion de l''ordinateur' = 'compmgmt.msc'; 'Gestionnaire de périphériques' = 'devmgmt.msc'
  'Gestion des disques' = 'diskmgmt.msc'; 'Informations système' = 'msinfo32.exe'; 'Assistance rapide' = 'quickassist.exe'
}
foreach ($k in $tools.Keys) {
  $f = [IO.Path]::GetFullPath((Join-Path $sys32 $tools[$k]))
  if (Test-Path -LiteralPath $f) { [void]$apps.Add([pscustomobject]@{ n = $k; k = 'exe'; t = $f; s = 'Système' }) }
}
foreach ($u in $users) {
  $p = Get-SdProfile $u
  if (-not $p) { continue }
  Add-Lnk (Join-Path $p 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs') 'Utilisateur'
  $wl = Join-Path $p 'AppData\Local\Microsoft\WinGet\Links'
  if (Test-Path $wl) { Get-ChildItem -LiteralPath $wl -Filter *.exe | ForEach-Object { [void]$apps.Add([pscustomobject]@{ n = $_.BaseName; k = 'wgl'; t = $_.Name; s = 'winget' }) } }
  try {
    Get-AppxPackage -User $u | Where-Object { -not $_.IsFramework -and $_.SignatureKind -ne 'System' } | ForEach-Object {
      $pkg = $_
      try {
        $m = Get-AppxPackageManifest -Package $pkg
        foreach ($a in @($m.Package.Applications.Application)) {
          if (-not $a.Id -or $a.VisualElements.AppListEntry -eq 'none') { continue }
          $aumid = "$($pkg.PackageFamilyName)!$($a.Id)"
          $dn = $startNames[$aumid]
          if (-not $dn) { $dn = [string]$m.Package.Properties.DisplayName }
          if (-not $dn -or $dn -like 'ms-resource:*') { $dn = $pkg.Name -replace '^[^.]+\.', '' }
          [void]$apps.Add([pscustomobject]@{ n = $dn; k = 'appx'; t = $aumid; s = 'Store' })
        }
      } catch {}
    }
  } catch {}
}
$rank = @{ lnk = 0; wgl = 1; appx = 2; exe = 3 }
$list = @($apps | Group-Object { ([string]$_.n).Trim().ToLower() } | ForEach-Object { $_.Group | Sort-Object { $rank[$_.k] } | Select-Object -First 1 } | Sort-Object n)
$json = ConvertTo-Json -InputObject @{ users = @($users); apps = $list } -Depth 4 -Compress
'@@SD@@' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
`;

/** Lit une sortie « @@SD@@<json en base64> ». */
export function parseMarked<T>(output: string): T | null {
  const m = output.match(/@@SD@@([A-Za-z0-9+/=]+)/);
  if (!m) return null;
  try {
    const bin = atob(m[1]);
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)))) as T;
  } catch {
    return null;
  }
}

/** Lit la sortie de LIST_APPS_SCRIPT. */
export function parseAppList(output: string): { users: string[]; apps: UserApp[] } | null {
  const m = output.match(/@@SD@@([A-Za-z0-9+/=]+)/);
  if (!m) return null;
  try {
    const bin = atob(m[1]);
    const json = new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
    const v = JSON.parse(json);
    const arr = (x: unknown) => (Array.isArray(x) ? x : x ? [x] : []);
    return { users: arr(v.users).map(String), apps: arr(v.apps) as UserApp[] };
  } catch {
    return null;
  }
}

export type LaunchKind = "app" | "exe" | "cmd" | "open";
export interface LaunchOptions {
  kind: LaunchKind;
  /** Application choisie dans la liste (kind = « app »). */
  app?: UserApp | null;
  /** Chemin du programme, commande cmd ou fichier / URL à ouvrir. */
  target: string;
  args: string;
  workDir: string;
  /** « console » : utilisateur de la console ; « all » : tous les connectés ; sinon un nom. */
  user: "console" | "all" | string;
  elevated: boolean;
}

/**
 * Lance un programme dans la session interactive de l'utilisateur (tâche planifiée éphémère
 * à son nom, démarrée puis supprimée). Fonctionne sous Windows PowerShell 5.1 en administrateur.
 */
export function launchScript(o: LaunchOptions): string {
  const app = o.kind === "app" ? o.app : null;
  const kind = app ? app.k : o.kind;
  const target = app ? app.t : o.target.trim();
  return PS_USERS + String.raw`$ErrorActionPreference = 'Stop'
$kind = ${psStr(kind)}
$target = ${psStr(target)}
$extra = ${psStr(o.args.trim())}
$wd = ${psStr(o.workDir.trim())}
$who = ${psStr(o.user)}
$elevated = $${o.elevated ? "true" : "false"}
$users = @(Get-SdUsers)
if ($who -eq 'console') { $users = @($users | Select-Object -First 1) }
elseif ($who -ne 'all') { $users = @($users | Where-Object { $_ -ieq $who -or ($_ -split '\\')[-1] -ieq $who }) }
if (-not $users.Count) { Write-Output "Aucun utilisateur connecté en session interactive sur $env:COMPUTERNAME"; exit 2 }
$sh = New-Object -ComObject WScript.Shell
$explorer = Join-Path $env:WINDIR 'explorer.exe'
$failed = 0
foreach ($u in $users) {
  $exe = $null; $arg = ''; $dir = $wd
  $prof = Get-SdProfile $u
  switch ($kind) {
    'appx' { $exe = $explorer; $arg = "shell:AppsFolder\$target" }
    'wgl'  { $exe = Join-Path $prof "AppData\Local\Microsoft\WinGet\Links\$target"; $arg = $extra }
    'lnk'  {
      $lnk = @((Join-Path $prof "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\$target"), (Join-Path $sdCommon $target)) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
      if (-not $lnk) { Write-Output "✖ $env:COMPUTERNAME / ${"$"}u : raccourci « $target » absent"; $failed++; continue }
      $tp = ''; $sc = $null
      if ($lnk -like '*.lnk') { try { $sc = $sh.CreateShortcut($lnk); $tp = $sc.TargetPath } catch {} }
      if ($tp -and $tp -like '*.exe' -and (Test-Path -LiteralPath $tp)) {
        $exe = $tp; $arg = ("$($sc.Arguments) $extra").Trim()
        if (-not $dir) { $dir = $sc.WorkingDirectory }
      } else { $exe = $explorer; $arg = '"' + $lnk + '"' }
    }
    'cmd'  { $exe = $env:ComSpec; $arg = "/c $target" }
    'open' { $exe = $explorer; $arg = '"' + $target + '"' }
    default {
      if ($target -match '(?i)\.msc$') { $exe = Join-Path $env:SystemRoot 'System32\mmc.exe'; $arg = ('"' + $target + '" ' + $extra).Trim() }
      else { $exe = $target; $arg = $extra }
    }
  }
  $p = @{ Execute = $exe }
  if ($arg) { $p.Argument = $arg }
  if ($dir) { $p.WorkingDirectory = $dir }
  $name = 'ShellDeck_Run_' + [guid]::NewGuid().ToString('N').Substring(0, 12)
  try {
    $action = New-ScheduledTaskAction @p
    $principal = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel $(if ($elevated) { 'Highest' } else { 'Limited' })
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName $name
    Start-Sleep -Seconds 3
    $r = (Get-ScheduledTaskInfo -TaskName $name).LastTaskResult
    $state = if ($r -eq 267009) { 'en cours' } elseif ($r -eq 0) { 'terminé' } else { 'code ' + $r }
    Write-Output "✔ $env:COMPUTERNAME / ${"$"}u : $([IO.Path]::GetFileName($exe)) $arg ($state)"
  } catch {
    Write-Output "✖ $env:COMPUTERNAME / ${"$"}u : $($_.Exception.Message)"; $failed++
  } finally {
    Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
  }
}
if ($failed) { exit 1 }
`;
}
