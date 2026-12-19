@echo off
setlocal
rem Double-click launcher for NetWatcher (bypasses PowerShell ExecutionPolicy cleanly)
echo %CMDCMDLINE% | find /i "/c" >nul && set "NETWATCHER_DESKTOP=1"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" %*
exit /b %ERRORLEVEL%
