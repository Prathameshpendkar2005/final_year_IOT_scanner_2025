import sqlite3

conn = sqlite3.connect('iot_devices.db')
cursor = conn.cursor()

cursor.execute('SELECT COUNT(*) FROM network_devices')
net_count = cursor.fetchone()[0]

cursor.execute('SELECT COUNT(*) FROM bluetooth_devices')
bt_count = cursor.fetchone()[0]

print(f'Network devices in DB: {net_count}')
print(f'Bluetooth devices in DB: {bt_count}')

if net_count > 0:
    cursor.execute('SELECT device_name, mac_address, ip_address, open_ports FROM network_devices LIMIT 3')
    print('\nSample network devices:')
    for row in cursor.fetchall():
        print(f'  - Name: {row[0]}, MAC: {row[1]}, IP: {row[2]}, Ports: {row[3]}')

if bt_count > 0:
    cursor.execute('SELECT device_name, mac_address, device_type FROM bluetooth_devices LIMIT 5')
    print('\nSample Bluetooth devices:')
    for row in cursor.fetchall():
        print(f'  - Name: {row[0]}, MAC: {row[1]}, Type: {row[2]}')

conn.close()
