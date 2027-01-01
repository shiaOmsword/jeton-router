@echo off
where py.exe >nul 2>nul
if errorlevel 1 goto python
py -3 "%~dp0jeton.py" %*
exit /b %errorlevel%
:python
python "%~dp0jeton.py" %*
exit /b %errorlevel%
