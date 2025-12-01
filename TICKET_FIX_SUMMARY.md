# Incident Ticket Database Fix - Summary

## Problem
User created a ticket but it wasn't showing in the Active Incident Tickets table. The issue was a **schema mismatch** between the API code and the database model.

## Root Cause
- **Code Expected**: `Incident` model with `device_ip` (String), `device_hostname` (String), and `assignee` (String) fields
- **Model Had**: `Incident` model with only `device_id` (Foreign Key to iot_device table)
- When tickets were created, the code tried to save fields that didn't exist in the database, causing silent failures

## Changes Made

### 1. Updated Incident Model (`models/incident_models.py`)
Added three new fields to support the ticket system:
```python
device_ip = db.Column(db.String(50))           # Device IP address
device_hostname = db.Column(db.String(100))     # Device hostname  
assignee = db.Column(db.String(100))            # Team member assigned
```

### 2. Updated API Endpoints (`app.py`)

#### `/api/ticket/create` (Line ~3610)
- Now includes `device_hostname` and `assignee` when creating incidents
- Properly stores who the ticket is assigned to

#### `/api/device/flag` (Line ~3551)  
- Adds `device_hostname` and `assignee='Security Team'` when flagging devices
- Creates proper incident records for manual flags

#### `/api/device/quarantine` (Line ~3708)
- Includes `device_hostname` and `assignee='Security Team'` for quarantine actions
- Tracks quarantine incidents with full device info

#### `/api/tickets` (Line ~3505)
- Now returns actual `incident.assignee` from database instead of hardcoded value
- Uses `incident.device_hostname` for better device identification

### 3. Database Migration
Created `migrate_incidents.py` to add new columns to existing databases:
- Safely adds `device_ip`, `device_hostname`, and `assignee` columns
- Can be run on existing databases without data loss
- Will auto-skip if columns already exist

### 4. Test Script
Created `test_incidents.py` to verify:
- Schema has all required fields
- Tickets can be created and retrieved
- All fields are properly stored and loaded

## How to Apply Changes

### For New Installations
No action needed - the database will be created with the correct schema on first run.

### For Existing Installations
Run the migration script:
```bash
python migrate_incidents.py
```

Or simply delete the old database and let it recreate:
```bash
del scans\iot_devices.db
```
(Then restart the Flask app - it will create a new database with correct schema)

## Ticket Creation Flow (Fixed)

1. **User Creates Ticket** (in Respond page)
   - Selects device, severity, issue type, description
   - Optionally assigns to team member
   - Clicks "Create Ticket"

2. **Frontend Sends Request** (`templates/respond.html` line 648-652)
   ```javascript
   {
     device_mac: "...",
     severity: "high",
     issue_type: "vulnerability",
     description: "...",
     assignee: "John Doe"  // ← Now included
   }
   ```

3. **Backend Creates Incident** (`app.py` line 3610)
   ```python
   incident = Incident(
       device_ip=device_ip,
       device_hostname=device_hostname,  # ← Now included
       incident_type=issue_type,
       severity=severity,
       description=description,
       status='open',
       assignee=assignee,  # ← Now included
       detected_at=datetime.now()
   )
   db.session.add(incident)
   db.session.commit()
   ```

4. **Ticket Appears in Table** (`templates/respond.html` line 735-741)
   - Shows ticket ID, device info, severity, status
   - Displays assignee name
   - Provides view/resolve actions

## Testing the Fix

1. **Start the Flask app**:
   ```bash
   python app.py
   ```

2. **Go to Respond page**: http://localhost:5000/respond

3. **Create a test ticket**:
   - Click "Create Ticket" button
   - Select any device
   - Fill in details
   - Enter your name in "Assign To" field
   - Click "Create Incident Ticket"

4. **Verify ticket appears**:
   - Should immediately show in "Active Incident Tickets" table
   - Should display your assigned name
   - Should show device hostname and IP

5. **Test persistence**:
   - Refresh the page
   - Ticket should still be there with all details

## Files Modified

1. `models/incident_models.py` - Added device_ip, device_hostname, assignee fields
2. `app.py` - Updated 4 API endpoints to use new fields
3. `migrate_incidents.py` - NEW: Database migration script
4. `test_incidents.py` - NEW: Schema verification script

## Files Already Correct (No Changes Needed)

- `templates/respond.html` - Already had assignee input field and display logic
- Frontend JavaScript - Already sending assignee in ticket creation
- Table rendering - Already showing assignee column

## Summary

The frontend was always working correctly - it was sending and trying to display the assignee. The problem was purely in the backend:
- Database model was missing the fields
- API wasn't storing the data
- When tickets were retrieved, fields were hardcoded instead of from DB

Now everything is properly connected end-to-end. Tickets will persist in the database with full device info and assignee tracking.
