# Location-Based Access Control Smart Contract

## Overview

This smart contract implements a comprehensive geolocation-based access management system on the Stacks blockchain using Clarity. It enables fine-grained control over physical area access through blockchain verification, managing multiple secure zones with coordinate-based boundaries, time-window restrictions, and hierarchical permission levels.

## Key Features

### Geofence Zone Management
- Create and manage multiple secure zones with GPS coordinate boundaries
- Define circular zones using center coordinates (latitude/longitude) and radius
- Enable or disable zones dynamically
- Set time-based access windows (hour restrictions)
- Assign security clearance levels per zone

### User Authorization System
- Grant and revoke user access to specific zones
- Support for three-tier clearance levels (1-3)
- Optional authorization expiration timestamps
- Administrator role management
- Batch authorization for multiple users

### Access Control Features
- Real-time location verification within geofence boundaries
- Time-window validation for restricted access periods
- Clearance level verification
- Emergency override capabilities
- System-wide operational status control

### Audit and Logging
- Comprehensive audit trail for all access attempts
- Track user access history and attempt counts
- Log successful and denied access requests
- Emergency override logging

## Contract Structure

### Data Maps

**secure-geofence-zones**
Stores zone configurations including:
- Zone display name
- Boundary coordinates (latitude/longitude)
- Radius in meters
- Enabled status
- Required security clearance
- Time restrictions
- Zone administrator

**user-zone-authorizations**
Manages user permissions for zones:
- Active authorization status
- User clearance level
- Authorization timestamps
- Granting administrator
- Optional expiration

**registered-user-profiles**
Tracks user accounts:
- Administrator privileges
- Account active status
- Access attempt history
- Timestamps

**access-attempt-audit-trail**
Logs all access requests:
- Requesting user
- Target zone
- GPS coordinates
- Grant/deny status
- Timestamp
- Request type

**emergency-response-contacts**
Manages emergency override authorities

### Constants

**Coordinate System**
- Precision multiplier: 1,000,000 (6 decimal places)
- Maximum radius: 10,000,000 meters
- Maximum coordinate value: 90,000,000 (representing 90 degrees)

**Error Codes**
- ERR-UNAUTHORIZED-ACCESS (u100)
- ERR-INVALID-COORDINATE-VALUES (u101)
- ERR-GEOFENCE-ZONE-NOT-FOUND (u102)
- ERR-USER-RECORD-NOT-FOUND (u103)
- ERR-AUTHORIZATION-ALREADY-EXISTS (u104)
- ERR-INVALID-RADIUS-VALUE (u105)
- ERR-GEOFENCE-ZONE-DUPLICATE (u106)
- ERR-INVALID-PRECISION-PARAMETER (u107)
- ERR-ACCESS-REQUEST-DENIED (u108)
- ERR-GEOFENCE-ZONE-DISABLED (u109)
- ERR-INVALID-TIME-WINDOW (u110)
- ERR-INVALID-PRINCIPAL-ADDRESS (u111)
- ERR-INVALID-NAME-STRING (u112)
- ERR-INVALID-ZONE-IDENTIFIER (u113)

## Core Functions

### Administrative Functions

**create-secure-geofence-zone**
```clarity
(create-secure-geofence-zone (zone-name string-ascii) (center-lat int) (center-lon int) 
                             (radius uint) (clearance uint) (has-time-limit bool) 
                             (start-hour uint) (end-hour uint))
```
Creates a new geofence zone with specified parameters. Requires administrator privileges.

**register-new-user-profile**
```clarity
(register-new-user-profile (user-principal principal) (grant-admin bool))
```
Registers a new user in the system with optional administrator privileges.

**grant-user-zone-authorization**
```clarity
(grant-user-zone-authorization (user-principal principal) (zone-id uint) 
                                (clearance-level uint) (expiration-timestamp (optional uint)))
```
Grants a user access to a specific zone with defined clearance level and optional expiration.

**revoke-user-zone-authorization**
```clarity
(revoke-user-zone-authorization (user-principal principal) (zone-id uint))
```
Revokes user access to a specific zone.

**authorize-multiple-users-for-zone**
```clarity
(authorize-multiple-users-for-zone (user-list (list 10 principal)) (zone-id uint) 
                                    (clearance-level uint) (expiration-block (optional uint)))
```
Batch authorizes up to 10 users for a zone simultaneously.

### Access Request Functions

**submit-location-access-request**
```clarity
(submit-location-access-request (zone-id uint) (current-latitude int) (current-longitude int))
```
Submits an access request for a zone with current GPS coordinates. Validates:
- User authorization
- Location within geofence boundary
- Time window compliance
- Zone enabled status

Returns "ACCESS_GRANTED" on success or ERR-ACCESS-REQUEST-DENIED on failure.

### Emergency Functions

**execute-emergency-access-override**
```clarity
(execute-emergency-access-override (user-principal principal) (zone-id uint))
```
Grants emergency access bypassing normal restrictions. Requires emergency contact or contract owner authorization.

**designate-emergency-contact**
```clarity
(designate-emergency-contact (contact-principal principal))
```
Designates a principal as an emergency response contact with override authority.

### System Control Functions

**toggle-geofence-zone-status**
```clarity
(toggle-geofence-zone-status (zone-id uint) (enable-zone bool))
```
Enables or disables a specific zone.

**suspend-system-operations**
```clarity
(suspend-system-operations)
```
Suspends all system operations. Contract owner only.

**resume-system-operations**
```clarity
(resume-system-operations)
```
Resumes system operations. Contract owner only.

### Read-Only Functions

**retrieve-zone-configuration**
```clarity
(retrieve-zone-configuration (zone-id uint))
```
Returns the complete configuration for a zone.

**verify-active-user-authorization**
```clarity
(verify-active-user-authorization (user-principal principal) (zone-id uint))
```
Checks if a user has active authorization for a zone.

**retrieve-user-profile-information**
```clarity
(retrieve-user-profile-information (user-principal principal))
```
Returns user profile information.

**retrieve-audit-log-entry**
```clarity
(retrieve-audit-log-entry (log-id uint))
```
Retrieves a specific audit log entry.

**verify-location-within-boundary**
```clarity
(verify-location-within-boundary (zone-id uint) (check-latitude int) (check-longitude int))
```
Verifies if coordinates fall within a zone's boundary.

**verify-current-time-permitted**
```clarity
(verify-current-time-permitted (zone-id uint))
```
Checks if current time falls within permitted access window.