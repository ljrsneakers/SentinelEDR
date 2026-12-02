@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Disable-SentinelEDRMonitoring.ps1" %*
if errorlevel 1 goto :failed
echo.
echo SentinelEDR monitoring deactivation completed.
pause
exit /b 0

:failed
echo.
echo SentinelEDR monitoring deactivation failed or was cancelled.
pause
exit /b 1
