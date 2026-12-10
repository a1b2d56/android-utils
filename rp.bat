@echo off
rem rp - repack toolkit front door.
rem   Double-click for the menu, or from a terminal:  rp status / rp build system_a / rp help
setlocal
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8
if /i "%~1"=="help" (
    python "%~dp0rp.py" --help
) else (
    python "%~dp0rp.py" %*
)
exit /b %ERRORLEVEL%
