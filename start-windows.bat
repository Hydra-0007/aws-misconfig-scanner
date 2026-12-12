@echo off
rem One-click start for Windows. Double-click this file.
rem The first time it sets everything up. After that it just starts the dashboard.
rem For demo mode (a simulated AWS account), run in a terminal: start-windows.bat demo
setlocal EnableExtensions
title AWS Misconfiguration Scanner
cd /d "%~dp0"

echo.
echo  AWS Misconfiguration Scanner
echo  ============================
echo.

rem --- 1. Long file paths ----------------------------------------------------
rem Some file paths inside Prowler are longer than the old 260-character limit.
call :long_paths_enabled
if not errorlevel 1 goto :python
echo  Windows long file paths are turned off. Prowler needs them.
echo  Turning them on changes one Windows setting and needs administrator rights.
echo.
choice /c YN /m " Turn on long file paths now"
if errorlevel 2 goto :no_long_paths
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile -Command New-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem -Name LongPathsEnabled -Value 1 -PropertyType DWord -Force'"
call :long_paths_enabled
if errorlevel 1 goto :no_long_paths
echo  Long file paths are now on.
echo.

rem --- 2. Python environment (only the first time) -----------------------------
:python
if exist ".venv\Scripts\python.exe" goto :install
set "PY="
for %%V in (3.12 3.11 3.13 3.10) do (
    if not defined PY (
        py -%%V -c "import sys" >nul 2>&1 && set "PY=py -%%V"
    )
)
if not defined PY (
    python -c "import sys; sys.exit(0 if (3, 10) <= sys.version_info[:2] <= (3, 13) else 1)" >nul 2>&1 && set "PY=python"
)
if not defined PY goto :no_python
echo  Creating the Python environment in the .venv folder...
%PY% -m venv .venv
if errorlevel 1 goto :venv_failed

rem --- 3. Install packages (first time, or when pyproject.toml changed) --------
:install
fc /b "pyproject.toml" ".venv\installed-pyproject.toml" >nul 2>&1
if not errorlevel 1 goto :run
echo  Installing the scanner and Prowler. The first time this takes a few minutes...
echo.
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check --quiet --upgrade pip
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -e .
if errorlevel 1 goto :install_failed
copy /y "pyproject.toml" ".venv\installed-pyproject.toml" >nul

rem --- 4. Start the dashboard ---------------------------------------------------
:run
echo.
echo  Starting the dashboard. Your browser opens by itself.
echo  Keep this window open while you use the scanner. Close it to stop.
echo.
".venv\Scripts\python.exe" -m awsscan %*
if errorlevel 1 goto :run_failed
exit /b 0

rem --- Helpers and error messages -------------------------------------------------
:long_paths_enabled
reg query "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v LongPathsEnabled 2>nul | find "0x1" >nul
exit /b %errorlevel%

:no_python
echo  Python 3.10 to 3.13 was not found.
echo  Install Python 3.12 from https://www.python.org/downloads/windows/
echo  In the installer, tick "Add python.exe to PATH". Then run this file again.
goto :fail

:no_long_paths
echo  Long file paths are still turned off, so the install would fail.
echo  See "Requirements" in README.md to turn them on by hand, then run this file again.
goto :fail

:venv_failed
echo  Could not create the Python environment in the .venv folder.
goto :fail

:install_failed
echo.
echo  The install failed. Scroll up to see the error.
echo  - If it mentions long paths, restart Windows and run this file again.
echo  - Otherwise, delete the .venv folder and run this file again.
goto :fail

:run_failed
echo.
echo  The dashboard stopped with an error. Scroll up to see the message.
goto :fail

:fail
echo.
pause
exit /b 1
