@echo off
setlocal
title File Organizer

set "ORGANIZER=%~dp0File Organizer.ps1"
if not exist "%ORGANIZER%" (
    echo Could not find the organizer script:
    echo "%ORGANIZER%"
    echo Keep "File Organizer.bat" and "File Organizer.ps1" in the same folder.
    pause
    exit /b 1
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ORGANIZER%"
set "RESULT=%ERRORLEVEL%"
echo.
pause
exit /b %RESULT%
