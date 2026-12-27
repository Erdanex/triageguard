@echo off
chcp 65001 >nul
cd /d "%~dp0"
where py >nul 2>&1
if not errorlevel 1 (
    py -3 main.py
) else (
    where python >nul 2>&1
    if not errorlevel 1 (
        python main.py
    ) else (
        echo Python 3 was not found. Install Python 3.10 or later and enable "Add Python to PATH".
        echo Download: https://www.python.org/downloads/windows/
    )
)
pause
