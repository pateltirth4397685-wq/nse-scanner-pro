@echo off
title NSE Scanner helper - do not close this window
cd /d "%~dp0"
taskkill /f /im python.exe >nul 2>&1
echo Starting NSE Scanner helper...  (keep this window open)
py nse_scanner_app.py
echo.
echo Helper stopped. Read the message above, then press a key.
pause
