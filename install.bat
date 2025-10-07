@echo off
echo 🔑 Installing PassHunt Network Password Scanner...
echo ==================================================

:: Check if Python is installed
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Python is required but not installed. Please install Python 3.7 or higher.
    pause
    exit /b 1
)

:: Create virtual environment
echo Creating virtual environment...
python -m venv passhunt-env

:: Activate virtual environment
echo Activating virtual environment...
call passhunt-env\Scripts\activate.bat

:: Install package
echo Installing PassHunt...
pip install -e .

:: Test installation
passhunt --version >nul 2>&1
if errorlevel 1 (
    echo ❌ Installation failed. Please check the errors above.
    pause
    exit /b 1
)

echo.
echo 🎉 Installation successful!
echo.
echo USAGE EXAMPLES:
echo   passhunt scan                    # Scan your local network
echo   passhunt scan -n 192.168.1.0/24 # Scan specific network  
echo   passhunt target 192.168.1.1     # Scan specific device
echo   passhunt quick                  # Quick router scan
echo.
echo To use PassHunt, always activate the virtual environment first:
echo   passhunt-env\Scripts\activate.bat
echo.
pause