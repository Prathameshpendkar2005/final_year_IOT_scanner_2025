# Installation Guide - IoT NIST Monitor

## For Someone Pulling from GitHub

This guide will help you set up the IoT NIST Monitor project on your local machine using **Python 3.9+**.

---

## Prerequisites

### 1. Check Python Version

Before starting, verify you have Python 3.9 or higher:

```bash
python --version
# or
python3 --version
```

**Expected output**: `Python 3.9.x` or higher

If you don't have Python 3.9+, download it from:
- **Windows/macOS**: https://www.python.org/downloads/
- **Linux**: Use your package manager (see below)

### 2. Install Python 3.9+ (if needed)

#### Windows
1. Download Python 3.9+ from python.org
2. **IMPORTANT**: Check "Add Python to PATH" during installation
3. Restart your terminal

#### Linux (Ubuntu/Debian)
```bash
sudo apt update
sudo apt install python3.9 python3.9-venv python3-pip
```

#### macOS
```bash
brew install python@3.9
```

---

## Quick Installation (Automated)

### Windows Users

1. **Clone the repository**:
   ```bash
   git clone https://github.com/Prathamesh6607/Demo.git
   cd Demo
   ```

2. **Run setup script**:
   ```bash
   setup.bat
   ```

3. **Start the application**:
   ```bash
   start_app.bat
   ```

4. **Open browser**: http://localhost:5000

### Linux/macOS Users

1. **Clone the repository**:
   ```bash
   git clone https://github.com/Prathamesh6607/Demo.git
   cd Demo
   ```

2. **Make scripts executable**:
   ```bash
   chmod +x setup.sh start_app.sh
   ```

3. **Run setup script**:
   ```bash
   ./setup.sh
   ```

4. **Start the application**:
   ```bash
   ./start_app.sh
   ```

5. **Open browser**: http://localhost:5000

---

## Manual Installation (Step-by-Step)

If the automated scripts don't work, follow these manual steps:

### Step 1: Clone Repository
```bash
git clone https://github.com/Prathamesh6607/Demo.git
cd Demo
```

### Step 2: Verify Python Version
```bash
python check_python.py
```

### Step 3: Create Virtual Environment

#### Windows:
```bash
python -m venv venv
venv\Scripts\activate
```

#### Linux/macOS:
```bash
python3 -m venv venv
source venv/bin/activate
```

You should see `(venv)` in your terminal prompt.

### Step 4: Upgrade pip
```bash
python -m pip install --upgrade pip
```

### Step 5: Install Dependencies
```bash
pip install -r requirements.txt
```

This may take 5-10 minutes depending on your internet speed.

### Step 6: Verify Installation
```bash
python setup_and_check.py
```

### Step 7: Run Application
```bash
python app.py
```

### Step 8: Access Application
Open your browser and go to: **http://localhost:5000**

---

## Troubleshooting Common Issues

### Issue 1: "python: command not found"

**Windows**:
- Reinstall Python and check "Add to PATH"
- Or manually add to PATH: `C:\Python39\` and `C:\Python39\Scripts\`

**Linux/macOS**:
```bash
# Use python3 instead
python3 -m venv venv
```

### Issue 2: "venv\Scripts\activate: cannot be loaded"

**Windows PowerShell**:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

Then retry: `venv\Scripts\activate`

### Issue 3: "pip: command not found"

```bash
# Windows
python -m pip install --upgrade pip

# Linux/macOS
python3 -m pip install --upgrade pip
```

### Issue 4: Dependencies Installation Fails

Try installing with no cache:
```bash
pip install -r requirements.txt --no-cache-dir
```

Or install individually:
```bash
pip install Flask pandas numpy requests
```

### Issue 5: "ModuleNotFoundError" when running app

Make sure virtual environment is activated:
```bash
# You should see (venv) in your prompt

# Windows
venv\Scripts\activate

# Linux/macOS
source venv/bin/activate
```

### Issue 6: Port 5000 Already in Use

Change the port in `app.py` (last line):
```python
app.run(debug=True, host='0.0.0.0', port=5001)
```

---

## Verifying Successful Installation

You'll know installation succeeded when:

1. ✓ Virtual environment activates without errors
2. ✓ All dependencies install successfully
3. ✓ `python app.py` starts Flask server
4. ✓ You see: `Running on http://127.0.0.1:5000`
5. ✓ Browser shows the IoT NIST Monitor dashboard

---

## Optional Components

### Install Nmap (for network scanning)

**Windows**:
- Download from: https://nmap.org/download.html
- Install and add to PATH

**Linux**:
```bash
sudo apt install nmap
```

**macOS**:
```bash
brew install nmap
```

### Install Node.js (for MQTT broker - optional)

Only needed if running local MQTT broker:
- Download from: https://nodejs.org/

---

## Directory Structure After Installation

```
Demo/
├── venv/                    # Virtual environment (created)
├── scans/                   # Database location (created)
│   └── iot_devices.db       # SQLite database (auto-created)
├── uploads/                 # CSV uploads (created)
├── logs/                    # Application logs (created)
├── app.py                   # Main application
├── requirements.txt         # Dependencies
├── setup.bat / setup.sh     # Setup scripts
└── start_app.bat / .sh      # Quick start scripts
```

---

## Next Steps After Installation

1. **Explore Dashboard**: Navigate to http://localhost:5000
2. **Run Network Scan**: Go to "Identify" page
3. **View Security Alerts**: Check "Protect" page
4. **Create Incident Tickets**: Visit "Respond" page

---

## Updating the Project

To get latest changes from GitHub:

```bash
git pull origin main
pip install -r requirements.txt --upgrade
```

---

## Uninstalling

To remove the project:

1. Deactivate virtual environment: `deactivate`
2. Delete project folder: `rm -rf Demo` (Linux/macOS) or delete folder (Windows)

---

## Support

If you encounter issues:

1. Check this guide's troubleshooting section
2. Review error messages in terminal
3. Check `logs/` directory for application logs
4. Open an issue on GitHub with error details

---

## Team Contact

**Team Sentinel - Final Year CSIT**

- Bhumika Deshmukh - [LinkedIn](http://linkedin.com/in/bhumika-deshmukh-513932251)
- Prathamesh Pendkar - [LinkedIn](https://www.linkedin.com/in/prathamesh-pendkar-1750b1248/)
- Anisha Miranda - [LinkedIn](https://www.linkedin.com/in/anisha-miranda)
- Yash Shingate - [LinkedIn](https://www.linkedin.com/in/yash-shingate)
- Tanmay Karle - [LinkedIn](https://www.linkedin.com/in/tanmay-karle-a40054259)

---

**Happy Monitoring! 🚀**
