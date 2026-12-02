@echo off
setlocal
where pwsh.exe >nul 2>nul
if not errorlevel 1 (
  pwsh.exe -NoProfile -File "%~dp0Test-SentinelEDRMonitoringActivationReadiness.ps1" %*
) else (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Test-SentinelEDRMonitoringActivationReadiness.ps1" %*
)
set "code=%errorlevel%"
echo.
pause
exit /b %code%
