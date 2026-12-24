@echo off
setlocal EnableExtensions
chcp 65001 >nul
title AMISATOXDEV-OG AntiRAT CLI v2.1
color 0B

set "SOURCE=%~dp0AntiRAT-Engine.ps1"
set "BASE=%ProgramData%\AmiSatoxDev-AntiRAT"
set "TARGET=%BASE%\AntiRAT-Engine.ps1"

:: Request Administrator elevation if needed.
net session >nul 2>&1
if errorlevel 1 (
    echo Requesting Administrator permission...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

if not exist "%BASE%" md "%BASE%" >nul 2>&1

:: The engine must be beside this BAT in the cloned repository.
if not exist "%SOURCE%" (
    echo.
    echo ERROR: AntiRAT-Engine.ps1 was not found beside this BAT.
    echo Expected: "%SOURCE%"
    echo.
    echo Check that both files are committed to the GitHub repository root.
    pause
    exit /b 1
)

:: Install/copy the companion engine into ProgramData where this launcher runs it.
copy /y "%SOURCE%" "%TARGET%" >nul
if errorlevel 1 (
    echo ERROR: Could not copy the PowerShell engine to "%BASE%".
    pause
    exit /b 1
)

echo.
echo  AMISATOXDEV-OG AntiRAT CLI v2.1
echo  Starting defensive scan and cleanup interface...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%TARGET%"
echo.
echo AntiRAT session ended.
pause
endlocal
