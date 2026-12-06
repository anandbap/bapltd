@echo off
REM Local sandbox demo of standards-based BAP grants (ADR-012).
REM Builds a throwaway control plane + gateway, then walks through discovery, issuance,
REM acceptance, refusals and revocation. Nothing touches your real BAP state.
REM
REM   start_grant_demo.bat              run the narrated walk-through
REM   start_grant_demo.bat --pause      wait for Enter before each step
REM   start_grant_demo.bat --keep-running   leave the servers up afterwards
REM Needs Python 3 + `pip install cryptography`, and Go (or --bin-dir DIR).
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
python scripts\grant_demo.py %*
exit /b %errorlevel%
