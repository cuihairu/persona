param(
  # One or more extension IDs, comma/semicolon/space separated. The CRX-pinned
  # ID is always added automatically; unpacked/dev loads pass their own ID.
  [Parameter(Mandatory = $true)]
  [string]$ExtensionId,

  [Parameter(Mandatory = $false)]
  [string]$PersonaPath
)

$ErrorActionPreference = "Stop"

$HostName = "com.persona.native"

# CRX releases are pinned to this ID via packaging/extension/persona-crx.pem;
# unpacked loads derive a path-hash ID instead. The manifest must trust both.
$CrxExtensionId = "ihbknafdcphgaliaejkicmhpacbnkiio"

function Fail($Message) {
  Write-Error $Message
  exit 1
}

function Find-Persona {
  if ($PersonaPath -and (Test-Path $PersonaPath)) {
    return (Resolve-Path $PersonaPath).Path
  }

  $cmd = Get-Command persona -ErrorAction SilentlyContinue
  if ($cmd -and $cmd.Path) {
    return (Resolve-Path $cmd.Path).Path
  }

  $candidates = @(
    "$env:USERPROFILE\.cargo\bin\persona.exe",
    "$env:ProgramFiles\Persona\persona.exe",
    "$env:LOCALAPPDATA\Programs\Persona\persona.exe"
  )

  foreach ($path in $candidates) {
    if (Test-Path $path) {
      return (Resolve-Path $path).Path
    }
  }

  Fail "Could not find persona.exe. Install it and ensure it's on PATH, or pass -PersonaPath."
}

function Ensure-Bridge($PersonaExe) {
  $p = Start-Process -FilePath $PersonaExe -ArgumentList @("bridge", "--help") -NoNewWindow -PassThru -Wait
  if ($p.ExitCode -ne 0) {
    Fail "persona.exe does not support the 'bridge' command. Please update Persona."
  }
}

function Get-ExtensionIds {
  $raw = $ExtensionId -split '[,;\s]+' | Where-Object { $_ }
  if (-not $raw) {
    Fail "ExtensionId is required (find it at chrome://extensions)."
  }
  $ids = @($CrxExtensionId)
  foreach ($id in $raw) {
    if ($id -eq $CrxExtensionId) { continue }
    if ($id -notmatch '^[a-p]{32}$') {
      Fail "Invalid extension ID: $id (expected 32 chars from a-p, see chrome://extensions)."
    }
    if ($ids -notcontains $id) { $ids += $id }
  }
  return $ids
}

function Write-Manifest($ManifestPath, $BridgeExePath) {
  $allowedOrigins = Get-ExtensionIds | ForEach-Object { "chrome-extension://$_/" }
  $manifest = @{
    name = $HostName
    description = "Persona Password Manager Native Messaging Bridge"
    path = $BridgeExePath
    type = "stdio"
    allowed_origins = $allowedOrigins
  } | ConvertTo-Json -Depth 4

  $dir = Split-Path $ManifestPath -Parent
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  Set-Content -Path $ManifestPath -Value $manifest -Encoding UTF8
}

function Set-RegistryHost($RootKey) {
  $keyPath = "HKCU:\Software\$RootKey\NativeMessagingHosts\$HostName"
  # Only create the key when missing: New-Item -Force recreates an existing
  # key and drops its (default) value, which would wipe a working NMH
  # registration if a later step failed.
  if (-not (Test-Path $keyPath)) {
    New-Item -Path $keyPath | Out-Null
  }
  # The registry default value must be written via Set-ItemProperty with the
  # literal name '(default)': New-ItemProperty rejects an empty -Name on
  # Windows PowerShell 5.1.
  Set-ItemProperty -Path $keyPath -Name '(default)' -Value $ManifestPath
}

if (-not $ExtensionId.Trim()) {
  Fail "ExtensionId is required (find it at chrome://extensions)."
}

$extensionIds = Get-ExtensionIds

$personaExe = Find-Persona
Write-Host "Found persona: $personaExe"
Ensure-Bridge $personaExe

$installDir = Join-Path $env:LOCALAPPDATA "Persona\native-messaging"
$bridgeExe = Join-Path $installDir "persona-bridge.exe"
$ManifestPath = Join-Path $installDir "$HostName.json"

New-Item -ItemType Directory -Path $installDir -Force | Out-Null
Copy-Item -Path $personaExe -Destination $bridgeExe -Force

Write-Manifest -ManifestPath $ManifestPath -BridgeExePath $bridgeExe

# Chrome, Edge, Brave, Chromium
Set-RegistryHost -RootKey "Google\Chrome"
Set-RegistryHost -RootKey "Microsoft\Edge"
Set-RegistryHost -RootKey "BraveSoftware\Brave-Browser"
Set-RegistryHost -RootKey "Chromium"

Write-Host ""
Write-Host "Native messaging host installed:"
Write-Host "  Manifest: $ManifestPath"
Write-Host "  Host exe: $bridgeExe"
Write-Host "  Trusted extension IDs: $($extensionIds -join ', ')"
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Install the Persona extension"
Write-Host "  2. Open the extension popup → Pairing"
