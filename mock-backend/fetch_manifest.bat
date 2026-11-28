@echo off
REM Fetch the REAL Battlecat manifest from Ubisoft's CDN (reachable from a
REM normal curl - our redirect only affects the game process, not this).
cd /d "%~dp0"
if not exist real mkdir real
echo Fetching manifest.json ...
curl -sS -A "Battlecat" "https://ubistatic-a.ubisoft.com/0174/updates/Battlecat/v4/manifest.json" -o "real\manifest.json"
echo ---------------- manifest.json ----------------
type "real\manifest.json"
echo.
echo -----------------------------------------------
echo Saved to %~dp0real\manifest.json
pause
