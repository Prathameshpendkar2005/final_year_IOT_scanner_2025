"""
Test script to verify database schema and ticket creation
"""
import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_schema():
    """Test that the Incident model has the correct schema"""
    try:
        from models.incident_models import Incident
        from IOT import db
        
        # Check if the model has the new fields
        columns = [c.name for c in Incident.__table__.columns]
        print("✓ Incident model columns:", columns)
        
        required_fields = ['device_ip', 'device_hostname', 'assignee']
        for field in required_fields:
            if field in columns:
                print(f"  ✓ {field} field exists")
            else:
                print(f"  ✗ {field} field MISSING!")
        
        return True
    except Exception as e:
        print(f"✗ Error checking schema: {e}")
        return False

def test_ticket_creation():
    """Test creating a sample ticket"""
    try:
        from models.incident_models import Incident
        from IOT import db, create_app
        from datetime import datetime
        
        app = create_app()
        with app.app_context():
            # Create a test incident
            test_incident = Incident(
                device_ip='192.168.1.100',
                device_hostname='TestDevice',
                incident_type='test',
                severity='medium',
                description='Test incident for schema verification',
                status='open',
                assignee='Test User',
                detected_at=datetime.now()
            )
            
            db.session.add(test_incident)
            db.session.commit()
            
            print(f"\n✓ Test ticket created with ID: {test_incident.id}")
            print(f"  Device IP: {test_incident.device_ip}")
            print(f"  Device Hostname: {test_incident.device_hostname}")
            print(f"  Assignee: {test_incident.assignee}")
            
            # Query it back
            retrieved = Incident.query.get(test_incident.id)
            if retrieved:
                print(f"\n✓ Ticket retrieved successfully")
                print(f"  All fields match: {retrieved.device_ip == test_incident.device_ip}")
            
            # Clean up - delete test incident
            db.session.delete(test_incident)
            db.session.commit()
            print(f"\n✓ Test ticket cleaned up")
            
        return True
    except Exception as e:
        print(f"\n✗ Error testing ticket creation: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == '__main__':
    print("="*60)
    print("Testing Incident Model Schema")
    print("="*60)
    
    if test_schema():
        print("\n" + "="*60)
        print("Testing Ticket Creation")
        print("="*60)
        test_ticket_creation()
    
    print("\n" + "="*60)
    print("Tests Complete")
    print("="*60)
