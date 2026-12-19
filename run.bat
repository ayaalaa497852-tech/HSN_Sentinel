@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
    echo Creating environment...
    py -3.12 -m venv .venv || python -m venv .venv || goto :fail
)
if not exist .venv\installed.ok (
    echo Installing libraries. This needs internet the first time only...
    .venv\Scripts\python.exe -m pip install -r requirements.txt || goto :fail
    echo ok> .venv\installed.ok
)
.venv\Scripts\python.exe main.py
pause
exit /b 0
:fail
echo.
echo Setup failed. Install Python 3.12 from python.org and tick "Add python.exe to PATH".
pause
exit /b 1
