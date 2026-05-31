@echo off
cd /d "%~dp0"
set "PATH=%~dp0;%~dp0tools;C:\msys64\ucrt64\bin;C:\msys64\usr\bin;%PATH%"
log_parser.exe %*
pause