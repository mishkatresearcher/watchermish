@echo off
setlocal
rem Double-click installer wrapper for NetWatcher (Windows)
rem Pass -Passwordless to install.bat to also configure UAC-free elevated launch.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set "CODE=%ERRORLEVEL%"
echo.
if not "%CODE%"=="0" (
    echo [NetWatcher installer failed with exit code %CODE%]
)
pause
exit /b %CODE%
