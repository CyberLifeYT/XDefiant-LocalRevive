@echo off
REM XDefiant LocalRevive - undo install_ca.bat (remove trust + env var).
cd /d "%~dp0"
echo Removing mock CA from CurrentUser Root store...
certutil -delstore -user Root "XDefiant LocalRevive" 2>nul
certutil -delstore -user Root "public-ubiservices.ubi.com" 2>nul
echo Clearing SSL_CERT_FILE...
reg delete HKCU\Environment /v SSL_CERT_FILE /f >nul 2>&1
echo Done. Restart any open programs for the env change to apply.
pause
