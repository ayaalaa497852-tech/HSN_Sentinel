@echo off
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (py -3.12 -m venv .venv || python -m venv .venv)
.venv\Scripts\python.exe -m pip install -r requirements.txt || goto :end
start "" http://127.0.0.1:5000
.venv\Scripts\python.exe wsgi.py
:end
pause
