# Compile et assemble une version de ShellDeck pour Windows (installeur signé pour la mise à jour
# automatique, version portable, CLI, empreintes, latest.json).
#
#   .\scripts\pack-release.ps1 -Arch arm64 -UpdateBaseUrl https://serveur/shelldeck
#   .\scripts\pack-release.ps1 -Arch x64 -SkipBuild
#
# Clé de signature des mises à jour : %USERPROFILE%\.shelldeck-signing\updater.key (à sauvegarder :
# sans elle, les postes installés ne pourront plus être mis à jour automatiquement).
param(
  [ValidateSet('arm64', 'x64')][string]$Arch = 'arm64',
  # Adresse (HTTPS) où seront publiés l'installeur et latest.json.
  [string]$UpdateBaseUrl = '',
  [string]$Notes = '',
  [switch]$SkipBuild
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$v = (Get-Content "$root\src-tauri\tauri.conf.json" -Raw | ConvertFrom-Json).version
$triple = if ($Arch -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
$platform = if ($Arch -eq 'arm64') { 'windows-aarch64' } else { 'windows-x86_64' }
$key = "$env:USERPROFILE\.shelldeck-signing\updater.key"

if (-not $SkipBuild) {
  if (-not (Test-Path $key)) { throw "clé de signature absente : $key" }
  $env:TAURI_SIGNING_PRIVATE_KEY = $key
  $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = ''
  if ($Arch -eq 'arm64' -and (Test-Path 'C:\Program Files\LLVM\bin')) { $env:PATH = "C:\Program Files\LLVM\bin;$env:PATH" }
  Push-Location $root
  try {
    # Client RDP (processus séparé, dépendances propres) : embarqué à côté de l'application.
    cargo build --release --manifest-path "$root\rdp-helper\Cargo.toml" --target $triple
    if ($LASTEXITCODE) { throw "échec de la compilation de shelldeck-rdp" }
    New-Item -ItemType Directory -Force "$root\src-tauri\binaries" | Out-Null
    Copy-Item "$root\rdp-helper\target\$triple\release\shelldeck-rdp.exe" "$root\src-tauri\binaries\shelldeck-rdp-$triple.exe" -Force
    npx tauri build --target $triple --bundles nsis
    if ($LASTEXITCODE) { throw "échec de la compilation de l'application" }
    cargo build --release -p shelldeck-cli -p shelldeck-mcp --target $triple
    if ($LASTEXITCODE) { throw "échec de la compilation de la CLI ou du pont MCP" }
  } finally { Pop-Location }
}

$t = "$root\target\$triple\release"
$out = "$root\release\ShellDeck-$v-win-$Arch"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force "$out\ShellDeck-portable" | Out-Null
$setup = "ShellDeck_${v}_$Arch-setup.exe"
Copy-Item "$t\bundle\nsis\$setup" $out
$sig = "$t\bundle\nsis\$setup.sig"
Copy-Item "$t\shelldeck.exe" "$out\ShellDeck-portable\ShellDeck.exe"
Copy-Item "$t\shelldeck-cli.exe" "$out\ShellDeck-portable\shelldeck-cli.exe"
Copy-Item "$t\shelldeck-mcp.exe" "$out\ShellDeck-portable\shelldeck-mcp.exe"
Copy-Item "$root\rdp-helper\target\$triple\release\shelldeck-rdp.exe" "$out\ShellDeck-portable\shelldeck-rdp.exe"
Copy-Item "$t\shelldeck-cli.exe" $out
Copy-Item "$t\shelldeck-mcp.exe" $out
New-Item -ItemType File "$out\ShellDeck-portable\shelldeck.portable" | Out-Null
$docs = @("$root\packaging\LISEZMOI-TEST.txt", "$root\packaging\CLI.md", "$root\packaging\AGENT.md", "$root\SECURITY.md")
$news = "$root\packaging\NOUVEAUTES-$v.txt"
if (Test-Path $news) { $docs += $news }
Copy-Item $docs $out

# Manifeste de mise à jour (à publier à côté de l'installeur).
if (Test-Path $sig) {
  if (-not $Notes -and (Test-Path $news)) { $Notes = (Get-Content $news -Raw -Encoding UTF8).Trim() }
  $base = $UpdateBaseUrl.TrimEnd('/')
  $manifest = [ordered]@{
    version   = $v
    notes     = $Notes
    pub_date  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    platforms = [ordered]@{ $platform = [ordered]@{ signature = (Get-Content $sig -Raw).Trim(); url = "$base/$setup" } }
  }
  $json = $manifest | ConvertTo-Json -Depth 5
  [IO.File]::WriteAllText("$out\latest.json", $json, (New-Object Text.UTF8Encoding $false))
  if (-not $base) { Write-Warning "latest.json : -UpdateBaseUrl non fourni, l'adresse de l'installeur est à compléter" }
} else {
  Write-Warning "pas de signature de mise à jour ($sig) : latest.json non généré"
}

$lines = Get-ChildItem -Recurse -File $out | Where-Object Name -ne 'SHA256SUMS.txt' | ForEach-Object {
  $rel = $_.FullName.Substring($out.Length + 1)
  "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower(), $rel
}
$lines | Set-Content -Encoding utf8 "$out\SHA256SUMS.txt"
$zip = "$out.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path "$out\*" -DestinationPath $zip

# Vérification de l'architecture (en-tête PE : 0xAA64 = ARM64, 0x8664 = x64).
foreach ($f in "$out\ShellDeck-portable\ShellDeck.exe", "$out\shelldeck-cli.exe", "$out\shelldeck-mcp.exe") {
  $b = [IO.File]::ReadAllBytes($f); $pe = [BitConverter]::ToInt32($b, 0x3C); $m = [BitConverter]::ToUInt16($b, $pe + 4)
  "{0} : machine 0x{1:X4}" -f (Split-Path $f -Leaf), $m
}
Get-ChildItem -Recurse -File $out | ForEach-Object { "{0,12:N0}  {1}" -f $_.Length, $_.FullName.Substring($out.Length + 1) }
"zip : {0:N1} Mo" -f ((Get-Item $zip).Length / 1MB)
