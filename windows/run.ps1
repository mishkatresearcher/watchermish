#Requires -Version 5.1
<#
.SYNOPSIS
    NetWatcher smart launcher for Windows with TrueColor preservation, user-ACL
    context passing, terminal auto-detection, and clean UAC / Scheduled Task elevation.
#>

[CmdletBinding()]
param(
    [switch]$Desktop,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ForwardArgs
)

$ErrorActionPreference = "Stop"

if ($Desktop) {
    $env:NETWATCHER_DESKTOP = "1"
}

$AppDir    = $PSScriptRoot
$PythonBin = Join-Path $AppDir "venv\Scripts\python.exe"
$TaskName  = "\NetWatcher\LaunchElevated"

# Preserve TrueColor / UTF-8 and invoking user identity before UAC elevation
if (-not $env:TERM)      { $env:TERM = "xterm-256color" }
$env:COLORTERM  = "truecolor"
$env:PYTHONUTF8 = "1"
if (-not $env:NETWATCHER_USER) {
    $env:NETWATCHER_USER = $env:USERNAME
}
if (-not $env:NETWATCHER_USER_SID) {
    try {
        $env:NETWATCHER_USER_SID = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    } catch {
        $env:NETWATCHER_USER_SID = ""
    }
}

function Pause-OnDesktopError {
    param([int]$ExitCode)
    if ($ExitCode -ne 0 -and $env:NETWATCHER_DESKTOP -eq "1") {
        Write-Host ""
        Write-Host "[NetWatcher exited with status $ExitCode]" -ForegroundColor Red
        Write-Host -NoNewline "Press any key to close..." -ForegroundColor DarkGray
        try {
            $null = [System.Console]::ReadKey($true)
        } catch {
            Read-Host | Out-Null
        }
        Write-Host ""
    }
}

function Test-IsAdmin {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Escape-PsSingleQuoted {
    param([string]$Value)
    return "'" + ($Value -replace "'", "''") + "'"
}

if (-not (Test-Path -LiteralPath $PythonBin)) {
    Write-Host "[NetWatcher] Virtual environment not found at: $AppDir\venv" -ForegroundColor Red
    Write-Host "Run $AppDir\install.bat (or .\install.ps1) first to install dependencies." -ForegroundColor Yellow
    Pause-OnDesktopError -ExitCode 1
    exit 1
}

# 1. Already Administrator -> launch NetWatcher directly in the current terminal
if (Test-IsAdmin) {
    try {
        [Console]::InputEncoding  = [System.Text.UTF8Encoding]::new($false)
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $Host.UI.RawUI.WindowTitle = "NetWatcher"
    } catch {}

    Push-Location -LiteralPath $AppDir
    try {
        $exitCode = 0
        if ($ForwardArgs -and $ForwardArgs.Count -gt 0) {
            & $PythonBin -m app.main @ForwardArgs
        } else {
            & $PythonBin -m app.main
        }
        $exitCode = $LASTEXITCODE
    } finally {
        Pop-Location
    }

    Pause-OnDesktopError -ExitCode $exitCode
    exit $exitCode
}

# 2. Not Administrator: if passwordless Scheduled Task is installed and no custom CLI flags,
#    trigger it for an instant zero-UAC elevated launch.
if ((-not $ForwardArgs -or $ForwardArgs.Count -eq 0) -and $env:NETWATCHER_NO_TASK -ne "1") {
    $null = & schtasks.exe /Query /TN $TaskName 2>$null
    if ($LASTEXITCODE -eq 0) {
        & schtasks.exe /Run /TN $TaskName | Out-Null
        if ($LASTEXITCODE -eq 0) {
            exit 0
        }
    }
}

# 3. Standard UAC elevation preserving TrueColor, invoking user SID, and CLI arguments
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  NETWATCHER // WINDOWS RAW SOCKET PRIVILEGE GATE           " -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Requesting Administrator elevation (UAC) for SIO_RCVALL..." -ForegroundColor DarkGray

$psExe = (Get-Command pwsh.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
if (-not $psExe) {
    $psExe = (Get-Command powershell.exe -ErrorAction Stop | Select-Object -ExpandProperty Source -First 1)
}
$wtExe  = (Get-Command wt.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
$wezExe = (Get-Command wezterm-gui.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
$alaExe = (Get-Command alacritty.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)

$envLines = @(
    "`$env:TERM = $(Escape-PsSingleQuoted $env:TERM)",
    "`$env:COLORTERM = 'truecolor'",
    "`$env:PYTHONUTF8 = '1'",
    "`$env:NETWATCHER_USER = $(Escape-PsSingleQuoted $env:NETWATCHER_USER)",
    "`$env:NETWATCHER_USER_SID = $(Escape-PsSingleQuoted $env:NETWATCHER_USER_SID)",
    "`$env:NETWATCHER_DESKTOP = '1'"
)

$runScript = Join-Path $AppDir "run.ps1"
$argExpr = ""
if ($ForwardArgs -and $ForwardArgs.Count -gt 0) {
    $escapedArgs = $ForwardArgs | ForEach-Object { Escape-PsSingleQuoted $_ }
    $argExpr = " " + ($escapedArgs -join " ")
}
$innerCmd = ($envLines -join "; ") + "; & $(Escape-PsSingleQuoted $runScript)$argExpr"
$encoded  = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($innerCmd))

try {
    if ($wtExe) {
        Start-Process -FilePath $wtExe -Verb RunAs -ArgumentList @(
            "--title", "NetWatcher",
            "-d", $AppDir,
            $psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded
        )
    } elseif ($wezExe) {
        Start-Process -FilePath $wezExe -Verb RunAs -ArgumentList @(
            "start", "--cwd", $AppDir, "--",
            $psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded
        )
    } elseif ($alaExe) {
        Start-Process -FilePath $alaExe -Verb RunAs -ArgumentList @(
            "--title", "NetWatcher", "--working-directory", $AppDir, "-e",
            $psExe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded
        )
    } else {
        Start-Process -FilePath $psExe -Verb RunAs -WorkingDirectory $AppDir -ArgumentList @(
            "-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", $encoded
        )
    }
    exit 0
} catch {
    Write-Host "[NetWatcher] Elevation canceled or failed: $_" -ForegroundColor Red
    Pause-OnDesktopError -ExitCode 1
    exit 1
}
