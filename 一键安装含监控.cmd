@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-SentinelEDR.ps1" -WithMonitoring %*
if errorlevel 1 (
  echo.
  echo Installation with optional monitoring failed. See the error above.
  pause
  exit /b 1
)
exit /b 0
