@echo off
REM XDefiant LocalRevive - start the local capture/mock server.
REM Leave this window OPEN, then launch the game. Close it when done.
cd /d "%~dp0"
echo Starting XDefiant LocalRevive capture server...
echo (leave this window open, then launch XDefiant)
echo.
where py >nul 2>&1 && ( py -3 capture_server.py & goto :eof )
where python >nul 2>&1 && ( python capture_server.py & goto :eof )
where python3 >nul 2>&1 && ( python3 capture_server.py & goto :eof )
echo ERROR: no Python found on PATH (tried py, python, python3).
echo Install Python 3 or tell me and I'll use another approach.
pause
