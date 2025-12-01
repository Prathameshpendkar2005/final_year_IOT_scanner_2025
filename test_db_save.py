"""Quick test to verify database saves work"""
import sys
sys.path.insert(0, '.')

from app import save_network_devices, save_bluetooth_devices, device_db
from models.device_models import IoTDevice, DeviceType, Protocol, DeviceStatus

print("=" * 60)
print("TESTING DATABASE SAVE OPERATIONS")
print("=" * 60)

# Test 1: Create a test network device
print("\n1. Creating test network device...")
test_device = {
    'device_name': 'Test Router',
    'mac_address': 'AA:BB:CC:DD:EE:FF',
    'ip_address': '192.168.1.1',
    'manufacturer': 'Test Corp',
    'device_type': 'router',
    'firmware_version': '1.0',
    'protocols': ['HTTP'],
    'open_ports': [80, 443],
    'services': ['http'],
    'cves': [],
    'risk_score': 0,
    'status': 'active'
}

print("2. Saving network device...")
save_network_devices([test_device])

print("\n3. Checking database...")
devices = device_db.get_network_devices()
print(f"Network devices in DB: {len(devices)}")
if len(devices) > 0:
    print(f"First device: {devices[0]['device_name']} - {devices[0]['ip_address']}")

# Test 2: Create a test Bluetooth device  
print("\n4. Creating test Bluetooth device...")
test_bt = {
    'name': 'Test Headphones',
    'mac_address': '11:22:33:44:55:66',
    'device_type': 'Audio',
    'rssi': -60,
    'services': [],
    'last_seen': '2025-12-01'
}

print("5. Saving Bluetooth device...")
save_bluetooth_devices([test_bt])

print("\n6. Checking database...")
bt_devices = device_db.get_bluetooth_devices()
print(f"Bluetooth devices in DB: {len(bt_devices)}")
if len(bt_devices) > 0:
    print(f"First device: {bt_devices[0]['device_name']}")

print("\n" + "=" * 60)
print("TEST COMPLETE")
print("=" * 60)
