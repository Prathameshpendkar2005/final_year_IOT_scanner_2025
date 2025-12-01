@echo off
REM IoT NIST Monitor - Windows Setup Script
REM Team Sentinel - Final Year CSIT Project

echo ============================================
echo  IoT NIST Monitor - Automated Setup
echo  Team Sentinel - Final Year CSIT
echo ============================================
echo.

REM Check Python version
echo [1/5] Checking Python version...
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python 3.9 or higher from https://www.python.org/downloads/
    pause
    exit /b 1
)

python -c "import sys; exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python 3.9 or higher is required
    echo Current Python version:
    python --version
    pause
    exit /b 1
)

echo ✓ Python version is compatible
echo.

REM Create virtual environment
echo [2/5] Creating virtual environment...
if exist venv (
    echo Virtual environment already exists
) else (
    python -m venv venv
    if errorlevel 1 (
        echo ERROR: Failed to create virtual environment
        pause
        exit /b 1
    )
    echo ✓ Virtual environment created
)
echo.

REM Activate virtual environment
echo [3/5] Activating virtual environment...
call venv\Scripts\activate.bat
if errorlevel 1 (
    echo ERROR: Failed to activate virtual environment
    pause
    exit /b 1
)
echo ✓ Virtual environment activated
echo.

REM Upgrade pip
echo [4/5] Upgrading pip...
python -m pip install --upgrade pip --quiet
echo ✓ Pip upgraded
echo.

REM Install dependencies
echo [5/5] Installing dependencies...
echo This may take a few minutes...
pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install dependencies
    echo Try running: pip install -r requirements.txt manually
    pause
    exit /b 1
)
echo ✓ All dependencies installed
echo.

REM Create necessary directories
echo Creating required directories...
if not exist "scans" mkdir scans
if not exist "uploads" mkdir uploads
if not exist "logs" mkdir logs
if not exist "static" mkdir static
if not exist "templates" mkdir templates
echo ✓ Directories created
echo.

REM Run verification script
echo Running system verification...
python setup_and_check.py
echo.

echo ============================================
echo  Setup Complete!
echo ============================================
echo.
echo To start the application:
echo   1. Run: venv\Scripts\activate.bat
echo   2. Run: python app.py
echo   3. Open browser: http://localhost:5000
echo.
echo Or simply run: start_app.bat
echo.
pause
