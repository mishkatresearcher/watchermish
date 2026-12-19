#Requires -Version 5.1
<#
.SYNOPSIS
    Idempotent Windows 10/11 installer & one-click shortcut generator for NetWatcher.
.DESCRIPTION
    - Verifies Python 3.10+
    - Creates portable data\ and logs\ folders
    - Creates isolated venv\ and installs ONLY textual and psutil
    - Auto-detects installed terminal emulator (Windows Terminal, WezTerm, Alacritty,
      PowerShell 7, Windows PowerShell)
    - Generates clickable NetWatcher.lnk in the app folder, Desktop, and Start Menu
      (configured for direct elevated launch with zero double-window flash)
    - Supports -Passwordless to register a strictly scoped Windows Scheduled Task
      (\NetWatcher\LaunchElevated) for UAC-free elevated launching
.EXAMPLE
    .\install.ps1
    .\install.ps1 -Passwordless
#>

[CmdletBinding()]
param(
    [switch]$Passwordless,
    [switch]$RegisterTaskOnly,
    [string]$TaskUser = "",
    [string]$TaskSid  = "",
    [switch]$Help
)

$ErrorActionPreference = "Stop"

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 0
}

$AppDir    = $PSScriptRoot
$VenvDir   = Join-Path $AppDir "venv"
$PythonBin = Join-Path $VenvDir "Scripts\python.exe"
$PipBin    = Join-Path $VenvDir "Scripts\pip.exe"
$RunPs1    = Join-Path $AppDir "run.ps1"
$TaskName  = "\NetWatcher\LaunchElevated"

function Write-Step { param([string]$Msg) Write-Host "[+] $Msg" -ForegroundColor Green }
function Write-Info { param([string]$Msg) Write-Host "[i] $Msg" -ForegroundColor Cyan }
function Write-Warn { param([string]$Msg) Write-Host "[!] $Msg" -ForegroundColor Yellow }

function Test-IsAdmin {
    $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Escape-PsSingleQuoted {
    param([string]$Value)
    return "'" + ($Value -replace "'", "''") + "'"
}

function Get-DetectedTerminal {
    $psExe = (Get-Command pwsh.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
    if (-not $psExe) {
        $psExe = (Get-Command powershell.exe -ErrorAction Stop | Select-Object -ExpandProperty Source -First 1)
    }
    $wtExe  = (Get-Command wt.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
    $wezExe = (Get-Command wezterm-gui.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
    $alaExe = (Get-Command alacritty.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)

    if ($wtExe) {
        return [pscustomobject]@{ Name = "Windows Terminal"; Kind = "wt"; Exe = $wtExe; PsExe = $psExe }
    } elseif ($wezExe) {
        return [pscustomobject]@{ Name = "WezTerm"; Kind = "wezterm"; Exe = $wezExe; PsExe = $psExe }
    } elseif ($alaExe) {
        return [pscustomobject]@{ Name = "Alacritty"; Kind = "alacritty"; Exe = $alaExe; PsExe = $psExe }
    } else {
        return [pscustomobject]@{ Name = [System.IO.Path]::GetFileNameWithoutExtension($psExe); Kind = "ps"; Exe = $psExe; PsExe = $psExe }
    }
}

function Build-TerminalLaunchSpec {
    param(
        [pscustomobject]$Term,
        [string]$EncodedCommand
    )
    switch ($Term.Kind) {
        "wt" {
            return [pscustomobject]@{
                Target = $Term.Exe
                Args   = "--title `"NetWatcher`" -d `"$AppDir`" `"$($Term.PsExe)`" -NoProfile -ExecutionPolicy Bypass -EncodedCommand $EncodedCommand"
            }
        }
        "wezterm" {
            return [pscustomobject]@{
                Target = $Term.Exe
                Args   = "start --cwd `"$AppDir`" -- `"$($Term.PsExe)`" -NoProfile -ExecutionPolicy Bypass -EncodedCommand $EncodedCommand"
            }
        }
        "alacritty" {
            return [pscustomobject]@{
                Target = $Term.Exe
                Args   = "--title `"NetWatcher`" --working-directory `"$AppDir`" -e `"$($Term.PsExe)`" -NoProfile -ExecutionPolicy Bypass -EncodedCommand $EncodedCommand"
            }
        }
        default {
            return [pscustomobject]@{
                Target = $Term.PsExe
                Args   = "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $EncodedCommand"
            }
        }
    }
}

function Register-NetWatcherTask {
    param(
        [string]$UserAccount,
        [string]$UserSid,
        [pscustomobject]$Term
    )
    $shortUser = if ($UserAccount -match '\\([^\\]+)$') { $Matches[1] } else { $UserAccount }
    $taskCmd = @(
        "`$env:NETWATCHER_DESKTOP = '1'",
        "`$env:NETWATCHER_USER = $(Escape-PsSingleQuoted $shortUser)",
        "`$env:NETWATCHER_USER_SID = $(Escape-PsSingleQuoted $UserSid)",
        "& $(Escape-PsSingleQuoted $RunPs1)"
    ) -join "; "
    $encodedTask = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($taskCmd))
    $spec = Build-TerminalLaunchSpec -Term $Term -EncodedCommand $encodedTask

    $action    = New-ScheduledTaskAction -Execute $spec.Target -Argument $spec.Args -WorkingDirectory $AppDir
    $principal = New-ScheduledTaskPrincipal -UserId $UserAccount -LogonType Interactive -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel

    Register-ScheduledTask -TaskName "LaunchElevated" -TaskPath "\NetWatcher\" `
        -Action $action -Principal $principal -Settings $settings `
        -Description "Launches NetWatcher elevated without UAC prompt for $UserAccount" -Force | Out-Null
}

function Set-ShortcutRunAsAdmin {
    param([string]$LnkPath)
    # MS-SHLLINK LinkFlags byte at offset 0x15: bit 0x20 = SLDF_RUNAS_USER
    $bytes = [System.IO.File]::ReadAllBytes($LnkPath)
    $bytes[0x15] = $bytes[0x15] -bor 0x20
    [System.IO.File]::WriteAllBytes($LnkPath, $bytes)
}

# Fast-path when self-elevated solely to register the Scheduled Task
if ($RegisterTaskOnly) {
    if (-not (Test-IsAdmin)) {
        Write-Host "[NetWatcher] Administrator privileges are required to register the Scheduled Task." -ForegroundColor Red
        exit 1
    }
    $term = Get-DetectedTerminal
    if (-not $TaskUser) { $TaskUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name }
    if (-not $TaskSid)  { $TaskSid  = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    Register-NetWatcherTask -UserAccount $TaskUser -UserSid $TaskSid -Term $term
    Write-Info "Registered Scheduled Task: $TaskName (RunLevel=Highest, Interactive)"
    exit 0
}

Write-Host "============================================================" -ForegroundColor Green
Write-Host "  NETWATCHER // WINDOWS INSTALLER" -ForegroundColor Green
Write-Host "  APP_DIR: $AppDir" -ForegroundColor DarkGray
Write-Host "============================================================" -ForegroundColor Green

# 1. Locate Python 3.10+
Write-Step "Checking Python 3.10+ installation..."
$SysPy = $null
$SysPyPrefixArgs = @()

if (Get-Command py.exe -ErrorAction SilentlyContinue) {
    $verCheck = & py.exe -3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}'); sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $SysPy = (Get-Command py.exe).Source
        $SysPyPrefixArgs = @("-3")
        Write-Info "Found Python $verCheck via py launcher ($SysPy)"
    }
}
if (-not $SysPy -and (Get-Command python.exe -ErrorAction SilentlyContinue)) {
    $verCheck = & python.exe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}'); sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $SysPy = (Get-Command python.exe).Source
        Write-Info "Found Python $verCheck ($SysPy)"
    }
}
if (-not $SysPy) {
    Write-Host "[NetWatcher] Python 3.10 or newer was not found on PATH." -ForegroundColor Red
    Write-Host "Install Python cleanly with winget, then re-run install.bat:" -ForegroundColor Yellow
    Write-Host "    winget install --id Python.Python.3.12 -e" -ForegroundColor Cyan
    exit 1
}

# 2. Create portable runtime directories
Write-Step "Creating data\ and logs\ directories..."
New-Item -ItemType Directory -Force -Path (Join-Path $AppDir "data") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $AppDir "logs") | Out-Null

# 3. Create isolated venv and install ONLY textual + psutil
Write-Step "Setting up isolated Python virtual environment in $VenvDir..."
if (-not (Test-Path -LiteralPath $PythonBin)) {
    & $SysPy @SysPyPrefixArgs -m venv $VenvDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to create Python virtual environment." }
}
& $PythonBin -m pip install --upgrade pip --quiet 2>$null
& $PipBin install --upgrade textual psutil
if ($LASTEXITCODE -ne 0) { throw "Failed to install textual and psutil into venv." }

# 4. Detect best installed terminal emulator
Write-Step "Detecting terminal emulator for shortcuts..."
$Term = Get-DetectedTerminal
Write-Info "Selected terminal: $($Term.Name) ($($Term.Exe))"
if ($Term.Kind -eq "ps") {
    Write-Info "Tip: install Windows Terminal for full 24-bit TrueColor & GPU rendering:"
    Write-Info "     winget install --id Microsoft.WindowsTerminal -e"
}
Write-Info "Optional crisp Nerd Font: winget install --id DEVCOM.JetBrainsMonoNerdFont -e"

# 5. Optional -Passwordless: register strictly scoped Scheduled Task for UAC-free elevation
$UserAccount = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$UserSid     = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

if ($Passwordless) {
    Write-Step "Configuring UAC-free Scheduled Task ($TaskName)..."
    if (Test-IsAdmin) {
        Register-NetWatcherTask -UserAccount $UserAccount -UserSid $UserSid -Term $Term
        Write-Info "Registered Scheduled Task: $TaskName (RunLevel=Highest, Interactive)"
    } else {
        Write-Info "Requesting one-time Administrator approval to register the Scheduled Task..."
        $elevArgs = @(
            "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", $MyInvocation.MyCommand.Path,
            "-RegisterTaskOnly",
            "-TaskUser", $UserAccount,
            "-TaskSid", $UserSid
        )
        $proc = Start-Process -FilePath $Term.PsExe -Verb RunAs -WorkingDirectory $AppDir -ArgumentList $elevArgs -Wait -PassThru
        if ($proc.ExitCode -ne 0) {
            throw "Failed to register Scheduled Task (exit code $($proc.ExitCode))."
        }
        Write-Info "Registered Scheduled Task: $TaskName (RunLevel=Highest, Interactive)"
    }
}

# 6. Generate portable, Desktop, and Start Menu .lnk shortcuts dynamically
Write-Step "Generating Windows shortcuts (.lnk)..."
$WshShell     = New-Object -ComObject WScript.Shell
$IconLocation = "$env:SystemRoot\System32\shell32.dll,15"

if ($Passwordless) {
    $ShortcutTarget = "$env:SystemRoot\System32\schtasks.exe"
    $ShortcutArgs   = "/Run /TN `"$TaskName`""
    $WindowStyle    = 7  # Minimized; disappears instantly as the elevated terminal opens
    $MarkRunAs      = $false
} else {
    $psCmd = if ($Term.Kind -eq "ps") { $Term.PsExe } else { [System.IO.Path]::GetFileName($Term.PsExe) }
    switch ($Term.Kind) {
        "wt" {
            $ShortcutTarget = $Term.Exe
            $ShortcutArgs   = "--title `"NetWatcher`" -d `"$AppDir`" $psCmd -NoProfile -ExecutionPolicy Bypass -File `"$RunPs1`" -Desktop"
        }
        "wezterm" {
            $ShortcutTarget = $Term.Exe
            $ShortcutArgs   = "start --cwd `"$AppDir`" -- $psCmd -NoProfile -ExecutionPolicy Bypass -File `"$RunPs1`" -Desktop"
        }
        "alacritty" {
            $ShortcutTarget = $Term.Exe
            $ShortcutArgs   = "--title `"NetWatcher`" --working-directory `"$AppDir`" -e $psCmd -NoProfile -ExecutionPolicy Bypass -File `"$RunPs1`" -Desktop"
        }
        default {
            $ShortcutTarget = $Term.PsExe
            $ShortcutArgs   = "-NoProfile -ExecutionPolicy Bypass -File `"$RunPs1`" -Desktop"
        }
    }
    $WindowStyle = 1  # Normal
    $MarkRunAs   = $true
}

function New-NetWatcherShortcut {
    param([string]$ShortcutPath)
    $parent = Split-Path -Parent $ShortcutPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $lnk = $WshShell.CreateShortcut($ShortcutPath)
    $lnk.TargetPath       = $ShortcutTarget
    $lnk.Arguments        = $ShortcutArgs
    $lnk.WorkingDirectory = $AppDir
    $lnk.WindowStyle      = $WindowStyle
    $lnk.Description      = "NetWatcher - Real-Time Hacker-Style Network Traffic Monitor"
    $lnk.IconLocation     = $IconLocation
    $lnk.Save()
    if ($MarkRunAs) {
        Set-ShortcutRunAsAdmin -LnkPath $ShortcutPath
    }
}

$LocalLnk     = Join-Path $AppDir "NetWatcher.lnk"
$DesktopDir   = [Environment]::GetFolderPath("Desktop")
$DesktopLnk   = Join-Path $DesktopDir "NetWatcher.lnk"
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$StartMenuLnk = Join-Path $StartMenuDir "NetWatcher.lnk"

foreach ($path in @($LocalLnk, $DesktopLnk, $StartMenuLnk)) {
    New-NetWatcherShortcut -ShortcutPath $path
    Write-Info "Created shortcut: $path"
}

Write-Host ""
Write-Host "[OK] NetWatcher for Windows installation complete." -ForegroundColor Green
Write-Host "     Terminal launch : $AppDir\run.bat" -ForegroundColor DarkGray
Write-Host "     Folder shortcut : $LocalLnk" -ForegroundColor DarkGray
Write-Host "     Desktop shortcut: $DesktopLnk" -ForegroundColor DarkGray
Write-Host "     Start Menu      : $StartMenuLnk" -ForegroundColor DarkGray
