@echo off
setlocal EnableExtensions
chcp 65001 >nul
title AMISATOXDEV-OG AntiRAT CLI v2.1
color 0B

:: Elevate to Administrator when needed
net session >nul 2>&1
if errorlevel 1 (
  echo Requesting Administrator permission...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

set "BASE=%ProgramData%\AmiSatoxDev-AntiRAT"
if not exist "%BASE%" md "%BASE%" >nul 2>&1
set "PS1=%BASE%\AntiRAT-Engine.ps1"

:: Write the PowerShell engine beside this BAT on first run.
if not exist "%PS1%" (
  echo ERROR: AntiRAT-Engine.ps1 is missing.
  echo Keep the BAT and AntiRAT-Engine.ps1 in the same folder.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%"
pause
