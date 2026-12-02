@echo off
setlocal
where pwsh.exe >nul 2>nul
if not errorlevel 1 (
  pwsh.exe -NoProfile -File "%~dp0Get-SentinelEDRStatus.ps1" %*
) else (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Get-SentinelEDRStatus.ps1" %*
)
if errorlevel 1 (
  echo.
  echo Status check failed. See the fixed error category above.
  pause
  exit /b 1
)
echo.
pause
exit /b 0
