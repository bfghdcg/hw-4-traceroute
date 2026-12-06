@echo off
"%~dp0.venv\Scripts\python.exe" "%~dp0traceroute.py" %*
exit /b %errorlevel%