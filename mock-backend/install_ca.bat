@echo off
REM XDefiant LocalRevive - trust our local mock CA so the game's TLS accepts
REM our redirected servers. No admin needed (CurrentUser store). Windows will
REM show ONE security prompt about adding a root certificate - click YES.
cd /d "%~dp0"
echo Installing mock CA into your CurrentUser Root store...
echo (Windows will ask you to confirm adding a root certificate - click YES)
certutil -addstore -user -f Root "certs\mock.crt"
echo.
echo Also setting SSL_CERT_FILE (covers the OpenSSL-default-path case)...
setx SSL_CERT_FILE "%~dp0certs\mock.crt" >nul
echo Done.
echo.
echo Next: make sure the capture server window is running (start_capture.bat),
echo then FULLY CLOSE and relaunch XDefiant so it picks up the new trust.
pause
