$ErrorActionPreference = "Stop"
# Glass Order Windows environment check (PowerShell twin of scripts/check-env.sh).
#   .\scripts\check-env.ps1          # exits non-zero on a hard failure
#   .\scripts\check-env.ps1 -Soft    # advice only
param([switch]$Soft)

$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$fail = 0
$warn = 0

function Ok($m)   { Write-Output "[OK]   $m" }
function Warn($m) { Write-Output "[WARN] $m"; $script:warn++ }
function Bad($m)  { Write-Output "[FAIL] $m"; $script:fail++ }
function Note($m) { Write-Output "[INFO] $m" }

function Find-Tool($name) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}

Write-Output "=== Glass Order Windows environment check ==="
Write-Output "repo: $Root"

# Foundry installs into ~\.foundry\bin, which is usually not on PATH.
$foundry = Join-Path $env:USERPROFILE ".foundry\bin"
if (-not (Find-Tool "forge")) {
    if (Test-Path (Join-Path $foundry "forge.exe")) {
        $env:PATH = "$foundry;$env:PATH"
        Note "added $foundry to PATH for this check"
    }
}

foreach ($t in @("cargo", "rustc", "rustup", "git")) {
    $s = Find-Tool $t
    if ($s) { Ok "$t -> $s" } else { Bad "missing required tool: $t (install Rust: https://rustup.rs)" }
}
foreach ($t in @("node", "forge", "anvil", "cast")) {
    $s = Find-Tool $t
    if ($s) { Ok "$t -> $s" } else { Warn "optional tool not found: $t" }
}

# Python must actually import cryptography; the Store stub named python3 cannot.
$pyPath = Find-Tool "python"
if ($pyPath) {
    if ($pyPath -like "*WindowsApps*") { Bad "python resolves to the Microsoft Store stub ($pyPath)" }
    else {
        & python -c "import cryptography" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $ver = (& python -c "import sys,cryptography; print(sys.version.split()[0] + ' cryptography ' + cryptography.__version__)")
            Ok "python with cryptography -> $pyPath ($ver)"
            & python -m pytest --version 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { Ok "pytest available" }
            else { Warn "pytest missing: python -m pip install -e `"$Root\verifier\python[dev]`"" }
        } else {
            Bad "python cannot import cryptography"
            Bad "    fix: python -m pip install -e `"$Root\verifier\python[dev]`""
        }
    }
} else { Bad "python not found (needed by the independent verifier)" }

$py3 = Find-Tool "python3"
if ($py3 -and $py3 -like "*WindowsApps*") { Warn "python3 resolves to the Store stub ($py3); use 'python' or a venv" }

$targets = & rustup target list --installed 2>$null
foreach ($t in @("riscv32imac-unknown-xous-elf", "riscv32imac-unknown-none-elf")) {
    if ($targets -contains $t) { Ok "rustup target installed: $t" }
    else { Warn "rustup target missing: $t  (rustup target add $t)" }
}
Ok (& rustc --version)

# Optional on Windows now that play.ps1 exists, so this is a warning, not a failure.
$bash = "C:\Program Files\Git\bin\bash.exe"
if (Test-Path $bash) { Ok "Git Bash -> $bash" }
else { Warn "Git Bash not found at $bash (not required: use .\play.ps1)" }

# Sibling xous-core and its patches.
$XousDir = if ($env:GLASS_XOUS_DIR) { $env:GLASS_XOUS_DIR } else { Join-Path (Split-Path -Parent $Root) "xous-core" }
if (Test-Path (Join-Path $XousDir ".git")) {
    Ok "sibling xous-core -> $XousDir"
    if (Select-String -Path (Join-Path $XousDir "libs\bao1x-api\src\lib.rs") -Pattern "GLASS_ORDERER_PID" -Quiet -ErrorAction SilentlyContinue) {
        Ok "xous-core patch 0001 applied (GLASS_ORDERER_PID present)"
    } else {
        Warn "xous-core patch 0001 may not be applied: bash patches/apply-patches.sh `"$XousDir`""
    }
    if (Select-String -Path (Join-Path $XousDir "xtask\src\builder.rs") -Pattern "has_windows_drive_prefix" -Quiet -ErrorAction SilentlyContinue) {
        Ok "xous-core patch 0002 applied (drive-letter app paths handled)"
    } else {
        Warn "xous-core patch 0002 not applied (absolute Windows app paths can be dropped)"
    }
} elseif (Test-Path $XousDir) {
    Warn "xous-core at $XousDir is not a git checkout"
} else {
    Warn "no sibling xous-core at $XousDir (needed for the hosted emulator, not for host tests)"
    Warn "    git clone https://github.com/betrusted-io/xous-core `"$XousDir`""
}

Write-Output ""
if ($fail -gt 0) {
    Write-Output "RESULT: $fail failure(s), $warn warning(s)."
    if (-not $Soft) { exit 1 }
    exit 0
}
Write-Output "RESULT: environment ready ($warn warning(s)); run .\play.ps1"
