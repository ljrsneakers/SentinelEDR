@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Enable-SentinelEDRMonitoring.ps1" %*
if errorlevel 1 goto :failed
echo.
echo SentinelEDR monitoring activation completed.
pause
exit /b 0

:failed
echo.
echo SentinelEDR monitoring activation failed or was cancelled.
pause
exit /b 1
