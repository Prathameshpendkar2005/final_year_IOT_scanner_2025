@echo off
REM Quick Start Script for IoT NIST Monitor
REM Team Sentinel

echo Starting IoT NIST Monitor...
echo.

REM Check if virtual environment exists
if not exist "venv\Scripts\activate.bat" (
    echo ERROR: Virtual environment not found!
    echo Please run setup.bat first
    pause
    exit /b 1
)

REM Activate virtual environment
call venv\Scripts\activate.bat

REM Check if dependencies are installed
python -c "import flask" >nul 2>&1
if errorlevel 1 (
    echo ERROR: Dependencies not installed!
    echo Please run setup.bat first
    pause
    exit /b 1
)

REM Start the application
echo ============================================
echo  IoT NIST Monitor
echo  Team Sentinel - Final Year CSIT
echo ============================================
echo.
echo Server starting at http://localhost:5000
echo Press Ctrl+C to stop
echo.

python app.py

pause
