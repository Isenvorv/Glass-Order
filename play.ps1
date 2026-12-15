<#
.SYNOPSIS
  Glass Order - one-command launcher for Windows (PowerShell twin of ./play.sh).

.DESCRIPTION
  Does exactly what play.sh does, without needing bash:

    1. builds glassctl.exe if it is missing (first run only)
    2. builds the hosted device apps (ordererd + hostlink) if they are missing
    3. starts the Xous hosted emulator on 127.0.0.1:7600, if a sibling xous-core
       checkout exists - otherwise says so and serves browser-only mode
    4. waits for the device to answer PING, provisions and enrolls it
    5. prints the tokenized URL and opens it
    6. runs glassctl serve in the foreground (Ctrl-C stops everything)

  Everything binds to 127.0.0.1. Nothing is uploaded anywhere.

.EXAMPLE
  .\play.ps1
.EXAMPLE
  $env:GLASS_MODE='sim'; .\play.ps1     # browser toy only, no device
.EXAMPLE
  $env:GLASS_HID='1'; .\play.ps1        # drive a physical Dabao board over USB HID

.NOTES
  Environment: GLASS_PORT, GLASS_ADDR, GLASS_STATE_DIR, GLASS_XOUS_DIR,
  GLASS_MODE (auto|emu|sim), GLASS_HID, GLASS_READ_ONLY, GLASS_NO_BROWSER,
  GLASS_BRIDGE_TOKEN, GLASS_ORDER_MIN_WINDOW_MS.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$Root      = Split-Path -Parent $MyInvocation.MyCommand.Path
$Port      = if ($env:GLASS_PORT)      { $env:GLASS_PORT }      else { '8787' }
$Addr      = if ($env:GLASS_ADDR)      { $env:GLASS_ADDR }      else { '127.0.0.1:7600' }
$StateDir  = if ($env:GLASS_STATE_DIR) { $env:GLASS_STATE_DIR } else { Join-Path $Root '.tmp_play_state' }
$ReadOnly  = if ($env:GLASS_READ_ONLY) { $env:GLASS_READ_ONLY } else { '0' }
$Mode      = if ($env:GLASS_MODE)      { $env:GLASS_MODE }      else { 'auto' }
$Hid       = if ($env:GLASS_HID)       { $env:GLASS_HID }       else { '0' }
$NoBrowser = if ($env:GLASS_NO_BROWSER){ $env:GLASS_NO_BROWSER} else { '0' }
$XousDir   = if ($env:GLASS_XOUS_DIR)  { $env:GLASS_XOUS_DIR }
             else { Join-Path (Split-Path -Parent $Root) 'xous-core' }
$EmuOut    = Join-Path $StateDir 'emulator.out.log'
$EmuErr    = Join-Path $StateDir 'emulator.err.log'

New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

# Token: 32 hex chars, never sent in a query string (the bridge rejects ?token=).
$Token = if ($env:GLASS_BRIDGE_TOKEN) { $env:GLASS_BRIDGE_TOKEN }
         else { [System.Guid]::NewGuid().ToString('N') }

$Glassctl = Join-Path $Root 'target\release\glassctl.exe'
if (-not (Test-Path $Glassctl)) {
  Write-Host '[build] glassctl not built yet; building it (first run only, a few minutes)...'
  Push-Location $Root
  try {
    & cargo build --release --bin glassctl
    if ($LASTEXITCODE -ne 0) {
      Write-Host '[error] cargo build failed. See docs/LINUX_BUILD.md and docs/TROUBLESHOOTING.md.' -ForegroundColor Red
      exit 1
    }
  } finally { Pop-Location }
}

# globals: device selection + state dir
$GlassArgs = @('--state-dir', (Join-Path $StateDir 'cli'))
if ($Hid -eq '1') { $GlassArgs = @('--hid') + $GlassArgs }
else              { $GlassArgs = @('--addr', $Addr) + $GlassArgs }

function Test-Device {
  & $Glassctl @GlassArgs ping *> $null
  return ($LASTEXITCODE -eq 0)
}

# App paths for `cargo xtask dabao-emu`. A path relative to the xous-core checkout
# is preferred: it works whatever this checkout is called. Absolute paths need
# patches/0002 (otherwise a drive letter is parsed as "name:path" and an app is
# silently dropped).
function Get-AppPath([string]$Name) {
  $rel = '../{0}/firmware/target/release/{1}.exe' -f (Split-Path -Leaf $Root), $Name
  $abs = Join-Path $Root "firmware\target\release\$Name.exe"
  if ((Split-Path -Parent $XousDir) -eq (Split-Path -Parent $Root)) { return $rel }
  return $abs
}

$EmuProcess = $null
function Stop-Emulator {
  if ($EmuProcess -and -not $EmuProcess.HasExited) {
    & taskkill /F /T /PID $EmuProcess.Id *> $null
    try { $EmuProcess.Kill() } catch { }
  }
}

$SimFallback = $false
try {
  if ($Hid -eq '1') {
    Write-Host '[info] GLASS_HID=1: driving a physical Dabao board over USB HID.'
  } elseif ($Mode -eq 'sim') {
    Write-Host '[info] GLASS_MODE=sim: browser-only simulation, no device.'
    $SimFallback = $true
  } elseif (Test-Device) {
    Write-Host "[info] Reusing the device already answering on $Addr."
  } elseif (-not (Test-Path $XousDir)) {
    Write-Host "[warn] No sibling xous-core checkout at: $XousDir" -ForegroundColor Yellow
    Write-Host '       The hosted emulator needs one:'
    Write-Host "         git clone https://github.com/betrusted-io/xous-core `"$XousDir`""
    Write-Host "         `$env:GLASS_XOUS_DIR = '<path to xous-core>'"
    Write-Host '       Continuing in browser-only SIMULATED mode.'
    $SimFallback = $true
  } else {
    $OrdBin  = Join-Path $Root 'firmware\target\release\ordererd.exe'
    $HostBin = Join-Path $Root 'firmware\target\release\hostlink.exe'
    if ((-not (Test-Path $OrdBin)) -or (-not (Test-Path $HostBin))) {
      Write-Host '[build] Hosted device apps missing; building ordererd + hostlink for the host...'
      Push-Location (Join-Path $Root 'firmware')
      try {
        & cargo build --release --bin ordererd --bin hostlink
        if ($LASTEXITCODE -ne 0) {
          Write-Host '[warn] Could not build the hosted apps; continuing in browser-only mode.' -ForegroundColor Yellow
          $SimFallback = $true
        }
      } finally { Pop-Location }
    }

    if (-not $SimFallback) {
      $OrdApp  = Get-AppPath 'ordererd'
      $HostApp = Get-AppPath 'hostlink'
      Write-Host '[info] Starting hosted Xous emulator (dabao-emu) with ordererd + hostlink...'
      Write-Host "[info]   device address: $Addr"
      Write-Host "[info]   emulator log:   $EmuOut"

      $env:GLASS_ORDER_EMU_ADDR     = $Addr
      $env:GLASS_ORDER_STATE_DIR    = Join-Path $StateDir 'dev'
      if (-not $env:GLASS_ORDER_MIN_WINDOW_MS) { $env:GLASS_ORDER_MIN_WINDOW_MS = '500' }

      # Quote the app paths: Start-Process joins the array with spaces.
      $EmuProcess = Start-Process -FilePath 'cargo' `
        -ArgumentList @('xtask', 'dabao-emu', "`"$OrdApp`"", "`"$HostApp`"") `
        -WorkingDirectory $XousDir -PassThru -NoNewWindow `
        -RedirectStandardOutput $EmuOut -RedirectStandardError $EmuErr

      Write-Host '[info] Waiting for device PING...'
      $Ready = $false
      for ($i = 0; $i -lt 40; $i++) {
        if (Test-Device) { $Ready = $true; break }
        if ($EmuProcess.HasExited) { break }
        Start-Sleep -Seconds 1
      }

      if ($Ready) {
        & $Glassctl @GlassArgs provision *> $null
        & $Glassctl @GlassArgs enroll
        if ($LASTEXITCODE -ne 0) { Write-Host '[warn] Enrollment failed; the UI can retry.' -ForegroundColor Yellow }
      } else {
        $SimFallback = $true
        Write-Host '' 
        Write-Host "[warn] The emulator did not answer PING on $Addr within 40s." -ForegroundColor Yellow
        foreach ($f in @($EmuOut, $EmuErr)) {
          if (Test-Path $f) {
            Write-Host "       Last lines of $f :"
            Get-Content $f -Tail 15 | ForEach-Object { Write-Host "         $_" }
          }
        }
        Write-Host '       Most common causes:'
        Write-Host "         1. xous-core is missing patches/0002 (absolute app paths collapse) ->"
        Write-Host "            bash patches/apply-patches.sh `"$XousDir`""
        Write-Host "         2. something else already owns $Addr (change GLASS_ADDR)."
        Write-Host '       Continuing anyway: the bridge still serves browser-only mode.'
      }
    }
  }

  $Url = "http://127.0.0.1:$Port/#token=$Token"
  if ($ReadOnly -eq '1') { $Url = "http://127.0.0.1:$Port/?judge=1#token=$Token" }
  Write-Host ''
  if ($SimFallback) { Write-Host "  Open in browser (browser-only simulation): $Url" }
  else              { Write-Host "  Open in browser (live device):             $Url" }
  Write-Host ''
  Write-Host '  Ctrl-C stops the bridge and the emulator.'
  Write-Host ''

  if ($NoBrowser -ne '1') { Start-Process $Url | Out-Null }

  $ServeArgs = @()
  if ($ReadOnly -eq '1') { $ServeArgs += '--read-only' }
  & $Glassctl @GlassArgs serve --port $Port --web-dir (Join-Path $Root 'web') `
    --repo-root $Root --token $Token @ServeArgs
} finally {
  Stop-Emulator
}
