@echo off
REM Launcher MalScan GUI: menjalankan skrip MalScan-GUI.ps1 (tanpa jendela konsol) dengan hak Administrator.
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
start "" powershell -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0MalScan-GUI.ps1"
endlocal
