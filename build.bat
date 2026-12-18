@echo off
rem Builds dist\ClearScan.exe. Needs either uv (https://docs.astral.sh/uv/) or Python 3.13.
setlocal
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" goto install
where uv >nul 2>nul
if not errorlevel 1 (
    uv venv --python 3.13 .venv || goto failed
) else (
    py -3.13 -m venv .venv || goto failed
)

:install
where uv >nul 2>nul
if not errorlevel 1 (
    uv pip install --python .venv\Scripts\python.exe -r requirements.txt || goto failed
) else (
    .venv\Scripts\python.exe -m pip install -r requirements.txt || goto failed
)

rem Only Windows itself may be on the PATH. PyInstaller also looks there for libraries, and would
rem pack those of other programs, such as an OpenSSL from Git that does not match Python's.
set "PATH=%SystemRoot%\System32;%SystemRoot%"
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean --onefile --windowed --noupx --name ClearScan --icon assets\clearscan.ico --version-file assets\version_info.txt --runtime-hook tools\safe_start.py --add-data "data;data" --add-data "assets\clearscan.ico;assets" main.py || goto failed

echo.
echo Done: %cd%\dist\ClearScan.exe
exit /b 0

:failed
echo.
echo The build did not finish. The message above says why.
echo If ClearScan is open, close it and try again.
exit /b 1
