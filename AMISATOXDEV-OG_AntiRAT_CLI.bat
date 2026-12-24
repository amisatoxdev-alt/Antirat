@echo off
setlocal
chcp 65001 >nul
title AMISATOXDEV-OG AntiRAT CLI v2.2
color 0B
set "SOURCE=%~dp0AntiRAT-Engine.ps1"
set "BASE=%ProgramData%\AmiSatoxDev-AntiRAT"
set "ENGINE=%BASE%\AntiRAT-Engine.ps1"

net session >nul 2>&1
if errorlevel 1 (
  echo Requesting Administrator permission...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)

if not exist "%SOURCE%" (
  echo ERROR: AntiRAT-Engine.ps1 must be beside this BAT.
  echo Expected: "%SOURCE%"
  pause
  exit /b 1
)
if not exist "%BASE%" md "%BASE%" >nul 2>&1
copy /y "%SOURCE%" "%ENGINE%" >nul
if errorlevel 1 (
  echo ERROR: Could not install scanner engine.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%ENGINE%"
pause
