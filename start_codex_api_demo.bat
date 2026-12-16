@echo off
REM BAP protecting an ordinary API from a config file, with a real Codex agent, on 127.0.0.1.
REM Writes localonly-api-demo-report.txt.
REM
REM   start_codex_api_demo.bat              run with Codex CLI (run `codex login` once first)
REM   start_codex_api_demo.bat --no-codex   same run with a scripted agent, no model needed
REM
REM Needs Python 3 and Go. The one Python package is installed into .grant-demo\venv, nothing global.
setlocal
cd /d "%~dp0"
where python >nul 2>nul || (echo Python 3 is required and was not found on PATH. & exit /b 1)
where go >nul 2>nul || (echo Go is required and was not found on PATH. & exit /b 1)
set VENV=.grant-demo\venv
if not exist "%VENV%\Scripts\python.exe" (
  echo Creating %VENV% ...
  python -m venv --system-site-packages "%VENV%" || exit /b 1
)
"%VENV%\Scripts\python.exe" -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo Installing the cryptography package into %VENV% ...
  "%VENV%\Scripts\python.exe" -m pip install --quiet cryptography || exit /b 1
)
"%VENV%\Scripts\python.exe" scripts\codex_api_demo.py %*
exit /b %errorlevel%
