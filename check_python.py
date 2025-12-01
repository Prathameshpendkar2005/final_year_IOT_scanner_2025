"""
Python Version Checker for IoT NIST Monitor
Ensures Python 3.9+ compatibility
"""
import sys

def check_python_version():
    """Check if Python version meets requirements"""
    required_version = (3, 9)
    current_version = sys.version_info[:2]
    
    print("=" * 50)
    print("Python Version Check")
    print("=" * 50)
    print(f"Current Python Version: {sys.version}")
    print(f"Required: Python {required_version[0]}.{required_version[1]}+")
    print()
    
    if current_version >= required_version:
        print("✓ Python version is compatible!")
        print()
        return True
    else:
        print("✗ Python version is NOT compatible!")
        print()
        print(f"You need Python {required_version[0]}.{required_version[1]} or higher")
        print("Please upgrade Python from: https://www.python.org/downloads/")
        print()
        return False

if __name__ == "__main__":
    compatible = check_python_version()
    sys.exit(0 if compatible else 1)
