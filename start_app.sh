#!/bin/bash
# Quick Start Script for IoT NIST Monitor
# Team Sentinel

echo "Starting IoT NIST Monitor..."
echo ""

# Check if virtual environment exists
if [ ! -f "venv/bin/activate" ]; then
    echo "ERROR: Virtual environment not found!"
    echo "Please run setup.sh first"
    exit 1
fi

# Activate virtual environment
source venv/bin/activate

# Check if dependencies are installed
python -c "import flask" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "ERROR: Dependencies not installed!"
    echo "Please run setup.sh first"
    exit 1
fi

# Start the application
echo "============================================"
echo " IoT NIST Monitor"
echo " Team Sentinel - Final Year CSIT"
echo "============================================"
echo ""
echo "Server starting at http://localhost:5000"
echo "Press Ctrl+C to stop"
echo ""

python app.py
