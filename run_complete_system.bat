@echo off
setlocal
cd /d "%~dp0"
echo Starting the configured Docker backend...
python monitoring\docker_backend.py compose up -d --build
if errorlevel 1 exit /b 1
echo Dashboard owns migrations and the single watcher.
python Dashboard/app.py
