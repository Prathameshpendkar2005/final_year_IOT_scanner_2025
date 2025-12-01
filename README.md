# IoT NIST Monitor

[![CI](https://github.com/Prathamesh6607/Demo/actions/workflows/python-app.yml/badge.svg)](https://github.com/Prathamesh6607/Demo/actions/workflows/python-app.yml)
[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Comprehensive IoT security monitoring aligned with NIST Cybersecurity Framework v1.1.

## 🎓 Team Sentinel - Final Year CSIT Project

**Team Members:**
- [Bhumika Deshmukh](http://linkedin.com/in/bhumika-deshmukh-513932251)
- [Prathamesh Pendkar](https://www.linkedin.com/in/prathamesh-pendkar-1750b1248/)
- [Anisha Miranda](https://www.linkedin.com/in/anisha-miranda)
- [Yash Shingate](https://www.linkedin.com/in/yash-shingate)
- [Tanmay Karle](https://www.linkedin.com/in/tanmay-karle-a40054259)

---

## 📋 Table of Contents
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Configuration](#configuration)
- [Usage](#usage)
- [Project Structure](#project-structure)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
 - [Continuous Integration](#continuous-integration)

---

## ✨ Features

### NIST Cybersecurity Framework Functions
1. **Identify** - Asset inventory and device discovery
2. **Protect** - Security hardening with Ansible playbooks
3. **Detect** - Real-time vulnerability scanning and CVE detection
4. **Respond** - Incident response and 3D network visualization
5. **Recover** - Backup and recovery mechanisms

### Core Capabilities
- 🔍 Network device scanning (Nmap integration)
- 📡 Bluetooth device detection
- 🔒 CVE vulnerability database integration
- 📊 Risk assessment and scoring
- 🎯 Incident ticket management
- 🛡️ Ansible security hardening playbooks
- 🌐 AWS IoT device simulation
- 📈 Interactive dashboards with real-time data

---

## 🔧 Requirements

### System Requirements
- **Python**: 3.9 or higher
- **Operating System**: Windows 10/11, Linux, macOS
- **RAM**: Minimum 4GB (8GB recommended)
- **Disk Space**: 500MB free space

### External Tools (Optional)
- **Nmap**: For network scanning ([Download Nmap](https://nmap.org/download.html))
- **Node.js**: For MQTT broker (optional) ([Download Node.js](https://nodejs.org/))

---

## 🚀 Installation

### Step 1: Clone the Repository
```bash
git clone https://github.com/Prathamesh6607/Demo.git
cd Demo
```

### Step 2: Verify Python Version
```bash
python --version
# Should show Python 3.9.x or higher
```

If you don't have Python 3.9+, download it from [python.org](https://www.python.org/downloads/)

### Step 3: Create Virtual Environment

#### On Windows:
```bash
python -m venv venv
venv\Scripts\activate
```

#### On Linux/macOS:
```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 4: Install Dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### Step 5: Verify Installation
```bash
python setup_and_check.py
```

---

## ⚡ Quick Start

### Option 1: Using Setup Script

#### Windows:
```bash
setup.bat
```

#### Linux/macOS:
```bash
chmod +x setup.sh
./setup.sh
```

### Option 2: Manual Start

1. **Activate virtual environment**:
   ```bash
   # Windows
   venv\Scripts\activate
   
   # Linux/macOS
   source venv/bin/activate
   ```

2. **Run the application**:
   ```bash
   python app.py
   ```

3. **Open browser**:
   Navigate to `http://localhost:5000`

---

## ⚙️ Configuration

### Database Setup
The application automatically creates the required database on first run:
- Location: `scans/iot_devices.db`
- Type: SQLite

To reset the database:
```bash
python migrate_incidents.py
```

### AWS IoT Configuration (Optional)
If using AWS IoT features:

1. Create `config.json` in the root directory:
```json
{
  "endpoint": "your-aws-iot-endpoint.iot.region.amazonaws.com",
  "clientId": "your-device-client-id",
  "thingName": "your-thing-name",
  "certPath": "path/to/certificate.pem.crt",
  "keyPath": "path/to/private.pem.key",
  "caPath": "path/to/AmazonRootCA1.pem"
}
```

2. Place certificates in `IOT/connect_device_package/` directory

### Environment Variables (Optional)
Create `.env` file in root directory:
```env
FLASK_ENV=development
FLASK_DEBUG=1
SECRET_KEY=your-secret-key-here
```

---

## 📖 Usage

### Dashboard Navigation

1. **Home Dashboard** (`/`)
   - Overview of network security status
   - Quick statistics and alerts
   - NIST workflow visualization

2. **Identify** (`/identify`)
   - Network device scanning
   - Bluetooth device discovery
   - Asset inventory management

3. **Protect** (`/protect`)
   - Security alerts and risk assessment
   - Download Ansible hardening playbooks
   - Configuration management

4. **Detect** (`/detect`)
   - Vulnerability scanning
   - CVE database lookup
   - Real-time threat detection

5. **Respond** (`/respond`)
   - 3D network topology view
   - Incident ticket creation
   - Device quarantine and management

6. **Recover** (`/recover`)
   - Backup mechanisms
   - Recovery procedures

7. **DeviceHive** (`/devicehive`)
   - AWS IoT device simulation
   - MQTT message monitoring

### Running Network Scans

1. Go to **Identify** page
2. Enter network range (e.g., `192.168.1.0/24`)
3. Click "Start Scan"
4. View detected devices with vulnerability info

### Creating Incident Tickets

1. Go to **Respond** page
2. Click "Create Ticket"
3. Select device and fill in details
4. Assign to team member
5. Execute automated actions (quarantine, block, alert)

---

## 📁 Project Structure

```
Demo/
├── app.py                      # Main Flask application
├── requirements.txt            # Python dependencies
├── setup.py                    # Setup script
├── README.md                   # This file
├── config.json                 # AWS IoT configuration
│
├── models/                     # Database models
│   ├── device_models.py        # IoT device models
│   ├── incident_models.py      # Incident response models
│   └── database.py             # Database utilities
│
├── utils/                      # Utility modules
│   ├── network_scanner.py      # Network scanning
│   ├── bluetooth_scanner.py    # Bluetooth discovery
│   ├── vulnerability_scanner.py # CVE scanning
│   ├── cve_lookup.py           # CVE database
│   ├── risk_engine.py          # Risk assessment
│   ├── incident_response.py    # Incident handling
│   └── data_analyzer.py        # Data analysis
│
├── templates/                  # HTML templates
│   ├── base.html               # Base template
│   ├── index.html              # Dashboard
│   ├── identify.html           # Asset discovery
│   ├── protect.html            # Security hardening
│   ├── detect.html             # Vulnerability detection
│   ├── respond.html            # Incident response
│   ├── recover.html            # Recovery
│   └── devicehive.html         # AWS IoT simulation
│
├── static/                     # Static files (CSS, JS)
├── scans/                      # Scan results and database
├── uploads/                    # Uploaded CSV files
├── ansible_hardening_playbooks/ # Ansible playbooks
├── scripts/                    # Utility scripts
└── IOT/                        # AWS IoT device code
```

---

## 🐛 Troubleshooting

### Common Issues

#### 1. "Python not found" Error
**Solution**: Ensure Python 3.9+ is installed and in PATH
```bash
# Windows - Add Python to PATH during installation
# Or manually add: C:\Python39\ and C:\Python39\Scripts\

# Linux/macOS
sudo apt-get install python3.9  # Debian/Ubuntu
brew install python@3.9         # macOS
```

#### 2. "Module not found" Errors
**Solution**: Reinstall dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt --force-reinstall
```

#### 3. Database Errors
**Solution**: Reset the database
```bash
# Delete old database
del scans\iot_devices.db        # Windows
rm scans/iot_devices.db         # Linux/macOS

# Restart application (will recreate database)
python app.py
```

#### 4. Nmap Scanning Issues
**Solution**: 
- Install Nmap from [nmap.org](https://nmap.org/download.html)
- Run as Administrator/sudo for full functionality
- Add Nmap to system PATH

#### 5. Port Already in Use
**Solution**: Change Flask port
```python
# In app.py, change last line to:
app.run(debug=True, host='0.0.0.0', port=5001)  # Use different port
```

### Getting Help
- Check the logs in `logs/` directory
- Review error messages in terminal
- Open an issue on GitHub

---

## 🔒 Security Notes

- **Network Scanning**: Requires appropriate permissions
- **AWS IoT**: Secure credentials in `config.json` (don't commit to Git)
- **Database**: Contains sensitive device information - protect accordingly
- **Production**: Set `FLASK_ENV=production` and use proper secret key

---

## 🤝 Contributing

This is a final year academic project. For suggestions or issues:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

---

## 🧪 Continuous Integration

This repository uses GitHub Actions to automatically:
- Set up Python 3.9
- Install dependencies from `requirements.txt`
- Run lint (flake8) checks
- Execute tests in the `tests/` folder

Workflow file: `.github/workflows/python-app.yml`

Badge at top shows current CI status. To add more tests, create files under `tests/` and push to `main` or open a PR.

### Enable Suggested Workflows in GitHub

In the GitHub UI, you may see “Suggested workflows” such as:
- Python application
- Python Package using Anaconda
- Python package

This project already includes a working Python application workflow targeting Python 3.9. If you want to adopt additional suggested workflows (e.g., Anaconda-based), you can add more YAML files under `.github/workflows/` and adjust the `python-version` or environment steps as needed.

Matrix builds example (optional):
```yaml
strategy:
   matrix:
      python-version: ["3.9", "3.10", "3.11"]
```
Add to the `setup-python` step to test across multiple Python versions.

### How to Use CI

- **Triggers**: CI runs automatically on every `push` and `pull_request` targeting `main`.
- **View Results**: In GitHub, open the repo → "Actions" tab → select the latest run; or check the PR "Checks" tab.
- **Rerun**: From a workflow run page, click "Re-run jobs" to retry failed runs.
- **Add Tests**: Place pytest tests under `tests/` (e.g., `tests/test_example.py`) and commit.
- **Local Reproduction**:
   ```cmd
   python -m venv venv
   venv\Scripts\activate
   python -m pip install --upgrade pip
   pip install -r requirements.txt
   pip install flake8 pytest
   flake8 .
   pytest -q
   ```

### Coverage Reports
- CI runs `pytest` with coverage (`pytest --cov=. --cov-report=term-missing`).
- To see coverage locally:
   ```cmd
   pytest --cov=. --cov-report=term-missing
   ```


---

## 📜 License

This project is developed as part of Final Year CSIT curriculum.
© 2025 Team Sentinel. All rights reserved.

---

## 🙏 Acknowledgments

- NIST Cybersecurity Framework
- Flask and Python community
- AWS IoT Platform
- Open source security tools

---

## 📧 Contact

For questions or support, reach out to the team members via LinkedIn (links at top of README).

---

**Built with ❤️ by Team Sentinel**
