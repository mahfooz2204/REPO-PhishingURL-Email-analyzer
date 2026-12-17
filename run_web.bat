@echo off
title PhishGuard India
echo ============================================
echo   PhishGuard India - Web UI Launcher
echo ============================================
echo.
echo Starting server on http://127.0.0.1:8000 ...
echo Browser will open automatically.
echo Press Ctrl+C to stop the server.
echo.

REM Open the browser after a 2-second delay (runs in background, doesn't block)
start "" cmd /c "timeout /t 2 /nobreak >nul && start http://127.0.0.1:8000"

REM Run the server in the foreground (keeps this window alive)
python phishguard.py web 8000
