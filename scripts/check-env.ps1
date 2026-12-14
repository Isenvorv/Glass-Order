$ErrorActionPreference = "Stop"

Write-Output "=== Glass Order Windows Environment Check ==="
$fail = $false

function Check-Tool($name, $required = $true) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if (-not $cmd) {
        if ($required) {
            Write-Output "[FAIL] missing required tool: $name"
            $script:fail = $true
        } else {
            Write-Output "[WARN] optional tool not found: $name"
        }
        return $null
    }
    Write-Output "[OK] $name -> $($cmd.Source)"
    return $cmd.Source
}

Check-Tool "cargo" $true | Out-Null
Check-Tool "rustc" $true | Out-Null
Check-Tool "rustup" $true | Out-Null
Check-Tool "git" $true | Out-Null
Check-Tool "node" $true | Out-Null
Check-Tool "forge" $false | Out-Null
Check-Tool "anvil" $false | Out-Null

$pyPath = Check-Tool "python" $true
if ($pyPath -and $pyPath -like "*WindowsApps*") {
    Write-Output "[FAIL] python resolves to Microsoft Store stub ($pyPath)"
    $fail = $true
}
$py3 = Get-Command "python3" -ErrorAction SilentlyContinue
if ($py3 -and $py3.Source -like "*WindowsApps*") {
    Write-Output "[WARN] python3 resolves to Windows Store stub ($($py3.Source)); use 'python' or venv python"
}

$bash = "C:\Program Files\Git\bin\bash.exe"
if (Test-Path $bash) {
    Write-Output "[OK] Git Bash -> $bash"
} else {
    Write-Output "[FAIL] Git Bash missing at $bash"
    $fail = $true
}

$targets = & rustup target list --installed
foreach ($t in @("riscv32imac-unknown-xous-elf", "riscv32imac-unknown-none-elf")) {
    if ($targets -contains $t) {
        Write-Output "[OK] rustup target installed: $t"
    } else {
        Write-Output "[FAIL] rustup target missing: $t (run: rustup target add $t)"
        $fail = $true
    }
}

$rustcVer = & rustc --version
Write-Output "[INFO] $rustcVer"

if ($fail) {
    Write-Error "Environment check failed; see above."
    exit 1
}
Write-Output "PASS: environment ready for glass-order builds."
