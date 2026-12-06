@echo off
REM See that every agent gets its own identity, and that one agent cannot use another's grant.
REM Builds a throwaway control plane, gateway and identity service on 127.0.0.1, runs the attack matrix
REM (about 40 checks, most of them attacks that must fail), then leaves everything running and prints
REM what to type into two or three PowerShell windows to try it yourself. Nothing touches your real
REM BAP state.
REM
REM   start_identity_demo.bat                run the matrix, then leave the servers up for you to try
REM   start_identity_demo.bat --no-wait      run the matrix only and exit (also: --strict to fail on any gap)
REM   start_identity_demo.bat --verbose      show full evidence for every row
REM
REM Needs Python 3 + `pip install cryptography`, and Go (or --bin-dir DIR).
REM The first run may trigger a Windows Firewall prompt for the new executables; they listen on
REM 127.0.0.1 only, so you can choose "Cancel" or allow private networks.
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3 is required but was not found on PATH.
  exit /b 1
)
python -c "import cryptography" >nul 2>nul
if errorlevel 1 (
  echo Missing dependency. Run:  python -m pip install cryptography
  exit /b 1
)
set ARGS=%*
echo %ARGS% | findstr /C:"--no-wait" >nul
if errorlevel 1 (
  python scripts\identity_demo.py --keep-running %*
) else (
  python scripts\identity_demo.py %ARGS:--no-wait=%
)
exit /b %errorlevel%
