@echo off
title "Project Zomboid - Java and Binary Mod Guard v2.10.0"
color 0F
set "PZMG_SELF=%~f0"
set "PZMG_SCRIPT=%~dp0PZ-ModGuard.ps1"
set "PZMG_PROFILE="

if not exist "%PZMG_SCRIPT%" (
    echo [!] Missing PZ-ModGuard.ps1 in "%~dp0".
    echo Please extract both PZ-ModGuard.bat and PZ-ModGuard.ps1 from PZ-ModGuard-Windows.zip into the same folder.
    echo.
    pause
    exit /b 1
)

if /i "%~1"=="--launch" goto :launch
powershell -NoProfile -ExecutionPolicy Bypass -File "%PZMG_SCRIPT%"
echo.
pause
exit /b

rem Steam launch option:  "C:\path\to\PZ-ModGuard.bat" --launch %command%
rem Runs a Quick Scan. Only a clean result starts the game directly; anything found (or a failed scan) waits
rem for the user to confirm, and anything but Y cancels the launch.
rem DISCLAIMER: Provided "AS IS" for heuristic security analysis. No scanner can guarantee
rem 100% threat detection against novel malware. Mod at your own risk. The authors assume no liability.
:launch
set "PZMG_PROFILE=1"
set "PZMG_GAME="
:collect
shift
if "%~1"=="" goto :scan
set PZMG_GAME=%PZMG_GAME% "%~1"
goto :collect
:scan
powershell -NoProfile -ExecutionPolicy Bypass -File "%PZMG_SCRIPT%"
set "PZMG_RC=%ERRORLEVEL%"
if "%PZMG_RC%"=="0" goto :play
set "PZMG_MSG=The scan did not finish"
if "%PZMG_RC%"=="10" set "PZMG_MSG=Suspicious items found (see above)"
if "%PZMG_RC%"=="20" set "PZMG_MSG=CRITICAL THREATS FOUND (see above)"
echo.
choice /c YN /n /m "%PZMG_MSG%. Launch Project Zomboid anyway? [Y/N] "
if errorlevel 2 exit /b 1
:play
%PZMG_GAME%
exit /b
