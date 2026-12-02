@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Manage-SentinelEDRMonitoring.ps1"
set "code=%errorlevel%"
echo.
pause
exit /b %code%
