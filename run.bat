@echo off
title Karza Aadhaar Verification App
color 0A

echo ============================================================
echo       KARZA AADHAAR DEEP ANALYSIS WEB APPLICATION
echo ============================================================
echo.

:: Check if Python is installed
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python is not installed or not in PATH!
    echo Please install Python from https://www.python.org/downloads/
    pause
    exit /b 1
)

echo [INFO] Python found!
echo.

:: Check if virtual environment exists
if not exist "venv" (
    echo [INFO] Creating virtual environment...
    python -m venv venv
    echo [INFO] Virtual environment created!
    echo.
)

:: Activate virtual environment
echo [INFO] Activating virtual environment...
call venv\Scripts\activate.bat

:: Install requirements
echo [INFO] Installing/Updating dependencies...
pip install -r requirements.txt --quiet
echo [INFO] Dependencies installed!
echo.

echo ============================================================
echo    Starting Aadhaar Verification Web Application...
echo ============================================================
echo.
echo    Open your browser and go to:
echo.
echo        http://127.0.0.1:5000
echo.
echo    Press Ctrl+C to stop the server
echo ============================================================
echo.

:: Run the Flask application
python app.py

:: Deactivate virtual environment on exit
call venv\Scripts\deactivate.bat
pause
