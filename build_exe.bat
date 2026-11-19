@echo off
setlocal
rem Builds two standalone executables (Python 3.10+ is needed only on the build machine):
rem   dist\netlens.exe      command line (pcap analysis and "netlens live")
rem   dist\netlens-gui.exe  graphical interface
rem A specific Python can be chosen with:  set NETLENS_PYTHON=C:\path\to\python.exe
cd /d "%~dp0"
set "CHECK=import sys; sys.exit(0 if sys.version_info[:2] >= (3, 10) else 1)"
set "VPY=.venv\Scripts\python.exe"

if not exist .venv goto :find_python
"%VPY%" -c "%CHECK%" >nul 2>&1
if not errorlevel 1 goto :install
echo The existing .venv is broken or uses an old Python: recreating it.
rmdir /s /q .venv

:find_python
set "PY="
if defined NETLENS_PYTHON call :try "%NETLENS_PYTHON%"
for %%v in (3.13 3.12 3.11 3.10 3) do if not defined PY call :try py -%%v
if not defined PY call :try python3
if not defined PY call :try python
if not defined PY (
    echo No Python 3.10 or newer found. Install Python 3.12 or 3.13 from python.org
    echo or set NETLENS_PYTHON to the full path of python.exe.
    goto :fail
)
echo Using: %PY%
%PY% -m venv .venv
if errorlevel 1 goto :fail

:install
"%VPY%" -m pip install --quiet --upgrade pip
"%VPY%" -m pip install --quiet ".[gui]" pyinstaller
if errorlevel 1 goto :fail

"%VPY%" -m PyInstaller --noconfirm --onefile --console --name netlens --icon assets\netlens.ico --collect-data netlens --hidden-import netlens.live.ca --exclude-module PySide6 --exclude-module numpy --exclude-module PIL --exclude-module tkinter --exclude-module pygments --exclude-module markdown_it --exclude-module unittest --exclude-module sqlite3 run_netlens.py
if errorlevel 1 goto :fail

"%VPY%" -m PyInstaller --noconfirm netlens-gui.spec
if errorlevel 1 goto :fail

echo.
echo Done: dist\netlens.exe and dist\netlens-gui.exe
if not defined CI pause
exit /b 0

:try
%* -c "%CHECK%" >nul 2>&1
if not errorlevel 1 set "PY=%*"
exit /b 0

:fail
echo.
echo Build failed, see the messages above.
if not defined CI pause
exit /b 1
