@echo off
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 (
    echo Install Python 3.10 or later, then run this file again.
    pause
    exit /b 1
)
if not exist data\cyberforensics.db (
    py -3 -m cyberforensics init --username admin
    if errorlevel 1 (
        pause
        exit /b 1
    )
)
echo Open http://127.0.0.1:8100 in your browser.
py -3 -m cyberforensics serve
pause
