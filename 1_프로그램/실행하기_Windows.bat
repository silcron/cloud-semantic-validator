@echo off
rem Cloud Semantic Validator - double-click to start
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 start.py
) else (
  python start.py
)
if errorlevel 1 (
  echo.
  echo [!] Python 3 is required. Install it from https://www.python.org/downloads/
  echo     During install, check "Add python.exe to PATH". Then run this file again.
)
pause
