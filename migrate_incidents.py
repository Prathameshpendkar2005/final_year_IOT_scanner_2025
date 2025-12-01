"""
Database migration script to add new columns to Incident model
"""
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), 'scans', 'iot_devices.db')

def migrate():
    if not os.path.exists(DB_PATH):
        print("Database not found. It will be created on first run.")
        return
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    try:
        # Check if incidents table exists
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='incidents'")
        if not cursor.fetchone():
            print("Incidents table doesn't exist yet - will be created on first run")
            conn.close()
            return
        
        # Get current columns
        cursor.execute("PRAGMA table_info(incidents)")
        columns = [row[1] for row in cursor.fetchall()]
        print(f"Current columns: {columns}")
        
        # Add new columns if they don't exist
        if 'device_ip' not in columns:
            print("Adding device_ip column...")
            cursor.execute("ALTER TABLE incidents ADD COLUMN device_ip VARCHAR(50)")
        
        if 'device_hostname' not in columns:
            print("Adding device_hostname column...")
            cursor.execute("ALTER TABLE incidents ADD COLUMN device_hostname VARCHAR(100)")
        
        if 'assignee' not in columns:
            print("Adding assignee column...")
            cursor.execute("ALTER TABLE incidents ADD COLUMN assignee VARCHAR(100)")
        
        conn.commit()
        print("✓ Migration completed successfully!")
        
        # Verify new schema
        cursor.execute("PRAGMA table_info(incidents)")
        new_columns = [row[1] for row in cursor.fetchall()]
        print(f"Updated columns: {new_columns}")
        
    except Exception as e:
        print(f"Error during migration: {e}")
        conn.rollback()
    finally:
        conn.close()

if __name__ == '__main__':
    migrate()
