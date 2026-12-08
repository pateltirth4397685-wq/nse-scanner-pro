@echo off
cd /d "%~dp0"
if exist nse_scanner_app.py (py nse_scanner_app.py) else (py dhan_proxy.py)
pause
