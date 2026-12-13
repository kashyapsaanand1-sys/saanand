@echo off
REM Builds dist\SAANAND.exe (run from the project root or scripts\ folder)
cd /d "%~dp0\.."
python -m venv .venv || exit /b 1
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt || exit /b 1
python -m tests.test_core || exit /b 1
pyinstaller --noconfirm --clean --onefile --noconsole --name SAANAND --paths . ^
  --add-data "assets;assets" windows_app\main.py || exit /b 1
python -m security.integrity generate dist dist\SHA256SUMS
echo.
echo Built dist\SAANAND.exe  (SHA-256 manifest: dist\SHA256SUMS)
