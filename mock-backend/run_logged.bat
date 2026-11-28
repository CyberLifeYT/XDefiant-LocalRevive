@echo off
REM XDefiant LocalRevive - launch the game with Snowdrop engine logging enabled.
REM Writes the engine/ubiservices SDK log to logs\xdlog.txt so we can see the
REM exact login job trace. Run this INSTEAD of launching XDefiant normally.
setlocal
cd /d "D:\Games\XDefiant"
if not exist "logs" mkdir "logs"
del /q "logs\xdlog.txt" 2>nul
echo ============================================================
echo Launching XDefiant with engine logging ON.
echo Engine log  -^> D:\Games\XDefiant\logs\xdlog.txt
echo Make sure the mock server is already running in another window.
echo ============================================================
start "" "D:\Games\XDefiant\XDefiant.exe" -logfn "D:\Games\XDefiant\logs\xdlog.txt" -logspec "*:*"
endlocal
