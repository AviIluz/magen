@echo off
chcp 65001 >nul
setlocal
set "DIR=%~dp0"
echo === Magen v1-core Launcher ===
"%DIR%magen.exe" start
if errorlevel 1 (
  echo.
  echo [ERROR] Magen failed to start cleanly.
  echo Check log file: %LOCALAPPDATA%\Magen\logs\magen.log
  pause
  exit /b 1
)
echo.
echo Magen is running in the background.
echo Log file: %LOCALAPPDATA%\Magen\logs\magen.log
echo You can close this window safely.
timeout /t 4 >nul
