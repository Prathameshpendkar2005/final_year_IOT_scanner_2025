"""Test script to verify network scanning and database saving"""
import sys
sys.path.insert(0, '.')

print("=" * 60)
print("TEST: Network Scan and Database Save")
print("=" * 60)

# Import app components
from app import network_scanner, save_network_devices, device_db

print("\n1. Testing network_scanner availability...")
print(f"   network_scanner: {network_scanner}")

print("\n2. Testing device_db availability...")
print(f"   device_db: {device_db}")

print("\n3. Running a quick test scan...")
try:
    # Scan localhost
    result = network_scanner.comprehensive_scan('127.0.0.1/32')
    print(f"   Scan result type: {type(result)}")
    print(f"   Scan result: {result}")
    
    if result and 'devices' in result:
        devices = result['devices']
        print(f"\n4. Found {len(devices)} devices")
        
        if len(devices) > 0:
            print(f"   First device: {devices[0]}")
            
            print("\n5. Testing save_network_devices...")
            saved = save_network_devices(devices)
            print(f"   Saved devices: {len(saved)}")
            
            print("\n6. Checking database...")
            from models.database import DeviceDatabase
            db = DeviceDatabase()
            db_devices = db.get_network_devices()
            print(f"   Devices in DB: {len(db_devices)}")
            
            if len(db_devices) > 0:
                print(f"   First DB device: {db_devices[0]}")
        else:
            print("   No devices found (expected for localhost)")
    else:
        print(f"   Scan failed or returned no devices")
        
except Exception as e:
    print(f"\n   ERROR: {e}")
    import traceback
    traceback.print_exc()

print("\n" + "=" * 60)
print("TEST COMPLETE")
print("=" * 60)
