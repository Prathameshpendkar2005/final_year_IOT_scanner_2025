#!/bin/bash
# IoT NIST Monitor - Linux/macOS Setup Script
# Team Sentinel - Final Year CSIT Project

echo "============================================"
echo " IoT NIST Monitor - Automated Setup"
echo " Team Sentinel - Final Year CSIT"
echo "============================================"
echo ""

# Check Python version
echo "[1/5] Checking Python version..."
if ! command -v python3 &> /dev/null; then
    echo "ERROR: Python 3 is not installed"
    echo "Install Python 3.9+ using your package manager:"
    echo "  Ubuntu/Debian: sudo apt-get install python3.9"
    echo "  macOS: brew install python@3.9"
    exit 1
fi

PYTHON_VERSION=$(python3 -c 'import sys; print(".".join(map(str, sys.version_info[:2])))')
REQUIRED_VERSION="3.9"

if [ "$(printf '%s\n' "$REQUIRED_VERSION" "$PYTHON_VERSION" | sort -V | head -n1)" != "$REQUIRED_VERSION" ]; then
    echo "ERROR: Python 3.9 or higher is required"
    echo "Current Python version: $PYTHON_VERSION"
    exit 1
fi

echo "✓ Python version $PYTHON_VERSION is compatible"
echo ""

# Create virtual environment
echo "[2/5] Creating virtual environment..."
if [ -d "venv" ]; then
    echo "Virtual environment already exists"
else
    python3 -m venv venv
    if [ $? -ne 0 ]; then
        echo "ERROR: Failed to create virtual environment"
        exit 1
    fi
    echo "✓ Virtual environment created"
fi
echo ""

# Activate virtual environment
echo "[3/5] Activating virtual environment..."
source venv/bin/activate
if [ $? -ne 0 ]; then
    echo "ERROR: Failed to activate virtual environment"
    exit 1
fi
echo "✓ Virtual environment activated"
echo ""

# Upgrade pip
echo "[4/5] Upgrading pip..."
python -m pip install --upgrade pip --quiet
echo "✓ Pip upgraded"
echo ""

# Install dependencies
echo "[5/5] Installing dependencies..."
echo "This may take a few minutes..."
pip install -r requirements.txt
if [ $? -ne 0 ]; then
    echo "ERROR: Failed to install dependencies"
    echo "Try running: pip install -r requirements.txt manually"
    exit 1
fi
echo "✓ All dependencies installed"
echo ""

# Create necessary directories
echo "Creating required directories..."
mkdir -p scans uploads logs static templates
echo "✓ Directories created"
echo ""

# Run verification script
echo "Running system verification..."
python setup_and_check.py
echo ""

echo "============================================"
echo " Setup Complete!"
echo "============================================"
echo ""
echo "To start the application:"
echo "  1. Run: source venv/bin/activate"
echo "  2. Run: python app.py"
echo "  3. Open browser: http://localhost:5000"
echo ""
echo "Or simply run: ./start_app.sh"
echo ""
