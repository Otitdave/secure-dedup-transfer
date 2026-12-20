@echo off
REM One click: starts the storage server, the key server, and the Alice and Bob apps.
REM Each opens in its own window. Close the windows (or press Ctrl+C in them) to stop.
cd /d "%~dp0"

echo Stopping anything left over from a previous run...
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /r /c:":9000 .*LISTENING" /c:":9001 .*LISTENING"') do taskkill /PID %%p /F >nul 2>&1

echo Starting storage server (empty storage)...
start "Storage server" cmd /k python -m dedup.server --reset

echo Starting key server (20 keys/s per user)...
start "Key server" cmd /k python -m dedup.keyserver --rate 20

REM give the servers a moment to start before the apps connect
timeout /t 4 /nobreak >nul

echo Opening Alice's and Bob's apps...
start "Alice" pythonw scripts\client_app.py --user alice
start "Bob" pythonw scripts\client_app.py --user bob

echo Opening the attacker window...
start "Attacker" pythonw scripts\attacker_app.py

echo.
echo All started. You can close this window.
timeout /t 5 >nul
