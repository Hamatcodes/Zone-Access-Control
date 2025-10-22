;; location-based-access-control
;; A comprehensive geolocation-based access management system that enables fine-grained control over physical area access through blockchain verification. This contract manages multiple secure zones with coordinate-based boundaries, time-window restrictions, and hierarchical permission levels for granular access control.

(define-constant contract-owner tx-sender)
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INVALID-COORDINATE-VALUES (err u101))
(define-constant ERR-GEOFENCE-ZONE-NOT-FOUND (err u102))
(define-constant ERR-USER-RECORD-NOT-FOUND (err u103))
(define-constant ERR-AUTHORIZATION-ALREADY-EXISTS (err u104))
(define-constant ERR-INVALID-RADIUS-VALUE (err u105))
(define-constant ERR-GEOFENCE-ZONE-DUPLICATE (err u106))
(define-constant ERR-INVALID-PRECISION-PARAMETER (err u107))
(define-constant ERR-ACCESS-REQUEST-DENIED (err u108))
(define-constant ERR-GEOFENCE-ZONE-DISABLED (err u109))
(define-constant ERR-INVALID-TIME-WINDOW (err u110))
(define-constant ERR-INVALID-PRINCIPAL-ADDRESS (err u111))
(define-constant ERR-INVALID-NAME-STRING (err u112))
(define-constant ERR-INVALID-ZONE-IDENTIFIER (err u113))

(define-constant coordinate-precision-multiplier u1000000)
(define-constant maximum-radius-meters u10000000)
(define-constant maximum-coordinate-value 90000000)
(define-constant zero-address-principal 'ST000000000000000000002AMW42H)

(define-data-var system-operational-status bool true)
(define-data-var total-geofence-zones-created uint u0)
(define-data-var total-access-attempts-logged uint u0)

(define-map secure-geofence-zones
    { zone-identifier: uint }
    {
        zone-display-name: (string-ascii 64),
        boundary-center-latitude: int,
        boundary-center-longitude: int,
        boundary-radius-meters: uint,
        zone-enabled-status: bool,
        zone-creation-timestamp: uint,
        required-security-clearance: uint,
        has-time-restrictions: bool,
        permitted-start-hour: uint,
        permitted-end-hour: uint,
        zone-administrator: principal
    }
)

(define-map user-zone-authorizations
    { authorized-user: principal, zone-identifier: uint }
    {
        has-active-authorization: bool,
        user-clearance-level: uint,
        authorization-granted-timestamp: uint,
        authorization-granted-by-admin: principal,
        authorization-expiration-timestamp: (optional uint)
    }
)

(define-map registered-user-profiles
    { registered-user: principal }
    {
        has-administrator-privileges: bool,
        account-active-status: bool,
        profile-creation-timestamp: uint,
        most-recent-access-timestamp: uint,
        cumulative-access-attempts: uint
    }
)

(define-map access-attempt-audit-trail
    { audit-log-identifier: uint }
    {
        requesting-user: principal,
        target-zone-identifier: uint,
        request-latitude: int,
        request-longitude: int,
        was-access-granted: bool,
        attempt-timestamp: uint,
        access-request-type: (string-ascii 32)
    }
)

(define-map emergency-response-contacts
    { emergency-contact-principal: principal }
    { has-emergency-override-authority: bool }
)

(define-read-only (validate-principal-address (user-principal principal))
    (not (is-eq user-principal zero-address-principal))
)

(define-read-only (validate-zone-name-string (zone-name (string-ascii 64)))
    (and 
        (> (len zone-name) u0)
        (<= (len zone-name) u64)
    )
)

(define-read-only (validate-zone-identifier-exists (zone-id uint))
    (and 
        (> zone-id u0)
        (<= zone-id (var-get total-geofence-zones-created))
    )
)

(define-read-only (verify-administrator-privileges (user-principal principal))
    (or 
        (is-eq user-principal contract-owner)
        (match (map-get? registered-user-profiles { registered-user: user-principal })
            user-profile (get has-administrator-privileges user-profile)
            false
        )
    )
)

(define-read-only (verify-coordinate-validity (latitude-value int) (longitude-value int))
    (and 
        (>= latitude-value (- maximum-coordinate-value))
        (<= latitude-value maximum-coordinate-value)
        (>= longitude-value (- (* maximum-coordinate-value 2)))
        (<= longitude-value (* maximum-coordinate-value 2))
    )
)

(define-read-only (compute-coordinate-distance (first-point-latitude int) (first-point-longitude int) (second-point-latitude int) (second-point-longitude int))
    (let (
        (absolute-latitude-difference (if (>= second-point-latitude first-point-latitude) (- second-point-latitude first-point-latitude) (- first-point-latitude second-point-latitude)))
        (absolute-longitude-difference (if (>= second-point-longitude first-point-longitude) (- second-point-longitude first-point-longitude) (- first-point-longitude second-point-longitude)))
        (latitude-difference-squared (* absolute-latitude-difference absolute-latitude-difference))
        (longitude-difference-squared (* absolute-longitude-difference absolute-longitude-difference))
        (total-distance-squared (+ latitude-difference-squared longitude-difference-squared))
        (distance-squared-unsigned (to-uint total-distance-squared))
    )
    (/ (* distance-squared-unsigned u111) u1000)
    )
)

(define-read-only (verify-location-within-boundary (zone-id uint) (check-latitude int) (check-longitude int))
    (match (map-get? secure-geofence-zones { zone-identifier: zone-id })
        zone-configuration 
        (let (
            (calculated-distance (compute-coordinate-distance check-latitude check-longitude (get boundary-center-latitude zone-configuration) (get boundary-center-longitude zone-configuration)))
        )
        (<= calculated-distance (get boundary-radius-meters zone-configuration))
        )
        false
    )
)

(define-read-only (verify-current-time-permitted (zone-id uint))
    (match (map-get? secure-geofence-zones { zone-identifier: zone-id })
        zone-configuration
        (if (get has-time-restrictions zone-configuration)
            (let (
                (approximate-current-hour (mod (/ stacks-block-height u144) u24))
                (window-start-hour (get permitted-start-hour zone-configuration))
                (window-end-hour (get permitted-end-hour zone-configuration))
            )
            (if (<= window-start-hour window-end-hour)
                (and (>= approximate-current-hour window-start-hour) (<= approximate-current-hour window-end-hour))
                (or (>= approximate-current-hour window-start-hour) (<= approximate-current-hour window-end-hour))
            )
            )
            true
        )
        false
    )
)

(define-read-only (verify-active-user-authorization (user-principal principal) (zone-id uint))
    (match (map-get? user-zone-authorizations { authorized-user: user-principal, zone-identifier: zone-id })
        authorization-record
        (if (get has-active-authorization authorization-record)
            (match (get authorization-expiration-timestamp authorization-record)
                expiration-block (>= expiration-block stacks-block-height)
                true
            )
            false
        )
        false
    )
)

(define-read-only (retrieve-geofence-zone-configuration (zone-id uint))
    (map-get? secure-geofence-zones { zone-identifier: zone-id })
)

(define-read-only (retrieve-user-authorization-details (user-principal principal) (zone-id uint))
    (map-get? user-zone-authorizations { authorized-user: user-principal, zone-identifier: zone-id })
)

(define-read-only (retrieve-user-profile-information (user-principal principal))
    (map-get? registered-user-profiles { registered-user: user-principal })
)

(define-read-only (get-system-operational-status)
    (var-get system-operational-status)
)

(define-read-only (get-total-zones-created)
    (var-get total-geofence-zones-created)
)

(define-read-only (get-total-access-attempts)
    (var-get total-access-attempts-logged)
)

(define-public (register-user-profile (user-principal principal) (grant-admin-privileges bool))
    (let (
        (validated-principal (begin (asserts! (validate-principal-address user-principal) ERR-INVALID-PRINCIPAL-ADDRESS) user-principal))
    )
    (begin
        (asserts! (is-eq tx-sender contract-owner) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (var-get system-operational-status) ERR-UNAUTHORIZED-ACCESS)
        (map-set registered-user-profiles { registered-user: validated-principal } { has-administrator-privileges: grant-admin-privileges, account-active-status: true, profile-creation-timestamp: stacks-block-height, most-recent-access-timestamp: stacks-block-height, cumulative-access-attempts: u0 })
        (ok true)
    ))
)

(define-public (establish-new-geofence-zone (zone-name (string-ascii 64)) (center-latitude int) (center-longitude int) (radius-meters uint) (security-clearance uint) (enable-time-restrictions bool) (start-hour uint) (end-hour uint))
    (let (
        (validated-zone-name (begin (asserts! (validate-zone-name-string zone-name) ERR-INVALID-NAME-STRING) zone-name))
        (validated-coordinates (begin (asserts! (verify-coordinate-validity center-latitude center-longitude) ERR-INVALID-COORDINATE-VALUES) true))
        (validated-radius (begin (asserts! (and (> radius-meters u0) (<= radius-meters maximum-radius-meters)) ERR-INVALID-RADIUS-VALUE) radius-meters))
        (next-zone-id (+ (var-get total-geofence-zones-created) u1))
    )
    (begin
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (var-get system-operational-status) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (and (>= security-clearance u1) (<= security-clearance u3)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (< start-hour u24) ERR-INVALID-TIME-WINDOW)
        (asserts! (< end-hour u24) ERR-INVALID-TIME-WINDOW)
        (map-set secure-geofence-zones { zone-identifier: next-zone-id } { zone-display-name: validated-zone-name, boundary-center-latitude: center-latitude, boundary-center-longitude: center-longitude, boundary-radius-meters: validated-radius, zone-enabled-status: true, zone-creation-timestamp: stacks-block-height, required-security-clearance: security-clearance, has-time-restrictions: enable-time-restrictions, permitted-start-hour: start-hour, permitted-end-hour: end-hour, zone-administrator: tx-sender })
        (var-set total-geofence-zones-created next-zone-id)
        (ok next-zone-id)
    ))
)

(define-public (modify-geofence-zone-parameters (zone-id uint) (new-zone-name (string-ascii 64)) (new-center-latitude int) (new-center-longitude int) (new-radius-meters uint) (new-security-clearance uint) (enable-time-restrictions bool) (new-start-hour uint) (new-end-hour uint))
    (let (
        (validated-zone-id (begin 
            (asserts! (> zone-id u0) ERR-INVALID-ZONE-IDENTIFIER) 
            (asserts! (is-some (map-get? secure-geofence-zones { zone-identifier: zone-id })) ERR-GEOFENCE-ZONE-NOT-FOUND)
            zone-id))
        (validated-zone-name (begin (asserts! (validate-zone-name-string new-zone-name) ERR-INVALID-NAME-STRING) new-zone-name))
        (validated-coordinates (begin (asserts! (verify-coordinate-validity new-center-latitude new-center-longitude) ERR-INVALID-COORDINATE-VALUES) true))
        (validated-radius (begin (asserts! (and (> new-radius-meters u0) (<= new-radius-meters maximum-radius-meters)) ERR-INVALID-RADIUS-VALUE) new-radius-meters))
    )
    (begin
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (var-get system-operational-status) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (and (>= new-security-clearance u1) (<= new-security-clearance u3)) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (< new-start-hour u24) ERR-INVALID-TIME-WINDOW)
        (asserts! (< new-end-hour u24) ERR-INVALID-TIME-WINDOW)
        (match (map-get? secure-geofence-zones { zone-identifier: validated-zone-id })
            existing-zone-config
            (begin
                (map-set secure-geofence-zones { zone-identifier: validated-zone-id } (merge existing-zone-config { zone-display-name: validated-zone-name, boundary-center-latitude: new-center-latitude, boundary-center-longitude: new-center-longitude, boundary-radius-meters: validated-radius, required-security-clearance: new-security-clearance, has-time-restrictions: enable-time-restrictions, permitted-start-hour: new-start-hour, permitted-end-hour: new-end-hour }))
                (ok true)
            )
            ERR-GEOFENCE-ZONE-NOT-FOUND
        )
    ))
)

(define-public (grant-user-zone-authorization (user-principal principal) (zone-id uint) (clearance-level uint) (expiration-block (optional uint)))
    (begin
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (var-get system-operational-status) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (validate-principal-address user-principal) ERR-INVALID-PRINCIPAL-ADDRESS)
        (asserts! (> zone-id u0) ERR-INVALID-ZONE-IDENTIFIER)
        (asserts! (is-some (map-get? secure-geofence-zones { zone-identifier: zone-id })) ERR-GEOFENCE-ZONE-NOT-FOUND)
        (asserts! (and (>= clearance-level u1) (<= clearance-level u3)) ERR-UNAUTHORIZED-ACCESS)
        (match expiration-block
            exp-block 
            (begin
                (asserts! (> exp-block stacks-block-height) ERR-INVALID-TIME-WINDOW)
                (map-set user-zone-authorizations 
                    { authorized-user: user-principal, zone-identifier: zone-id } 
                    { has-active-authorization: true, 
                      user-clearance-level: clearance-level, 
                      authorization-granted-timestamp: stacks-block-height, 
                      authorization-granted-by-admin: tx-sender, 
                      authorization-expiration-timestamp: (some exp-block) })
                (ok true)
            )
            (begin
                (map-set user-zone-authorizations 
                    { authorized-user: user-principal, zone-identifier: zone-id } 
                    { has-active-authorization: true, 
                      user-clearance-level: clearance-level, 
                      authorization-granted-timestamp: stacks-block-height, 
                      authorization-granted-by-admin: tx-sender, 
                      authorization-expiration-timestamp: none })
                (ok true)
            )
        )
    )
)

(define-public (revoke-user-zone-authorization (user-principal principal) (zone-id uint))
    (let (
        (validated-zone-id (begin 
            (asserts! (> zone-id u0) ERR-INVALID-ZONE-IDENTIFIER)
            (asserts! (is-some (map-get? secure-geofence-zones { zone-identifier: zone-id })) ERR-GEOFENCE-ZONE-NOT-FOUND)
            zone-id))
    )
    (begin
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (var-get system-operational-status) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (validate-principal-address user-principal) ERR-INVALID-PRINCIPAL-ADDRESS)
        (match (map-get? user-zone-authorizations { authorized-user: user-principal, zone-identifier: validated-zone-id })
            existing-authorization
            (begin
                (map-set user-zone-authorizations { authorized-user: user-principal, zone-identifier: validated-zone-id } (merge existing-authorization { has-active-authorization: false }))
                (ok true)
            )
            ERR-USER-RECORD-NOT-FOUND
        )
    ))
)

(define-public (submit-location-access-request (zone-id uint) (current-latitude int) (current-longitude int))
    (let (
        (validated-zone-id (begin (asserts! (> zone-id u0) ERR-INVALID-ZONE-IDENTIFIER) (asserts! (is-some (map-get? secure-geofence-zones { zone-identifier: zone-id })) ERR-GEOFENCE-ZONE-NOT-FOUND) zone-id))
        (zone-configuration (unwrap! (map-get? secure-geofence-zones { zone-identifier: validated-zone-id }) ERR-GEOFENCE-ZONE-NOT-FOUND))
    )
    (begin
        (asserts! (var-get system-operational-status) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (verify-coordinate-validity current-latitude current-longitude) ERR-INVALID-COORDINATE-VALUES)
        (asserts! (get zone-enabled-status zone-configuration) ERR-GEOFENCE-ZONE-DISABLED)
        (let (
            (user-has-authorization (verify-active-user-authorization tx-sender validated-zone-id))
            (location-is-valid (verify-location-within-boundary validated-zone-id current-latitude current-longitude))
            (time-window-is-valid (verify-current-time-permitted validated-zone-id))
            (access-should-be-granted (and user-has-authorization location-is-valid time-window-is-valid))
            (next-log-identifier (+ (var-get total-access-attempts-logged) u1))
        )
        (match (map-get? registered-user-profiles { registered-user: tx-sender })
            user-profile (map-set registered-user-profiles { registered-user: tx-sender } (merge user-profile { most-recent-access-timestamp: stacks-block-height, cumulative-access-attempts: (+ (get cumulative-access-attempts user-profile) u1) }))
            false
        )
        (map-set access-attempt-audit-trail { audit-log-identifier: next-log-identifier } { requesting-user: tx-sender, target-zone-identifier: validated-zone-id, request-latitude: current-latitude, request-longitude: current-longitude, was-access-granted: access-should-be-granted, attempt-timestamp: stacks-block-height, access-request-type: "location-verification" })
        (var-set total-access-attempts-logged next-log-identifier)
        (if access-should-be-granted (ok "ACCESS_GRANTED") ERR-ACCESS-REQUEST-DENIED)
        )
    ))
)

(define-public (toggle-geofence-zone-status (zone-id uint) (enable-zone bool))
    (let (
        (validated-zone-id (begin (asserts! (> zone-id u0) ERR-INVALID-ZONE-IDENTIFIER) zone-id))
    )
    (begin
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (var-get system-operational-status) ERR-UNAUTHORIZED-ACCESS)
        (match (map-get? secure-geofence-zones { zone-identifier: validated-zone-id })
            zone-config (map-set secure-geofence-zones { zone-identifier: validated-zone-id } (merge zone-config { zone-enabled-status: enable-zone }))
            false
        )
        (ok true)
    ))
)

(define-public (execute-emergency-access-override (user-principal principal) (zone-id uint))
    (let (
        (validated-principal (begin (asserts! (validate-principal-address user-principal) ERR-INVALID-PRINCIPAL-ADDRESS) user-principal))
        (validated-zone-id (begin (asserts! (> zone-id u0) ERR-INVALID-ZONE-IDENTIFIER) zone-id))
    )
    (begin
        (asserts! (or (is-eq tx-sender contract-owner) (match (map-get? emergency-response-contacts { emergency-contact-principal: tx-sender }) contact-record (get has-emergency-override-authority contact-record) false)) ERR-UNAUTHORIZED-ACCESS)
        (let (
            (next-log-identifier (+ (var-get total-access-attempts-logged) u1))
        )
        (map-set access-attempt-audit-trail { audit-log-identifier: next-log-identifier } { requesting-user: validated-principal, target-zone-identifier: validated-zone-id, request-latitude: 0, request-longitude: 0, was-access-granted: true, attempt-timestamp: stacks-block-height, access-request-type: "emergency-override" })
        (var-set total-access-attempts-logged next-log-identifier)
        (ok "EMERGENCY_ACCESS_GRANTED")
        )
    ))
)

(define-public (designate-emergency-contact (contact-principal principal))
    (let (
        (validated-contact (begin (asserts! (validate-principal-address contact-principal) ERR-INVALID-PRINCIPAL-ADDRESS) contact-principal))
    )
    (begin
        (asserts! (is-eq tx-sender contract-owner) ERR-UNAUTHORIZED-ACCESS)
        (map-set emergency-response-contacts { emergency-contact-principal: validated-contact } { has-emergency-override-authority: true })
        (ok true)
    ))
)

(define-public (suspend-system-operations)
    (begin
        (asserts! (is-eq tx-sender contract-owner) ERR-UNAUTHORIZED-ACCESS)
        (var-set system-operational-status false)
        (ok true)
    )
)

(define-public (resume-system-operations)
    (begin
        (asserts! (is-eq tx-sender contract-owner) ERR-UNAUTHORIZED-ACCESS)
        (var-set system-operational-status true)
        (ok true)
    )
)

(define-private (process-batch-authorization (user-principal principal) (batch-context { zone-identifier: uint, clearance-level: uint, expiration-block: (optional uint), operation-result: (response bool uint) }))
    (let (
        (target-zone-id (get zone-identifier batch-context))
        (assigned-clearance (get clearance-level batch-context))
        (expiration-timestamp (get expiration-block batch-context))
        (previous-operation-result (get operation-result batch-context))
    )
    (match previous-operation-result
        success-value (let ((authorization-result (begin (map-set user-zone-authorizations { authorized-user: user-principal, zone-identifier: target-zone-id } { has-active-authorization: true, user-clearance-level: assigned-clearance, authorization-granted-timestamp: stacks-block-height, authorization-granted-by-admin: tx-sender, authorization-expiration-timestamp: expiration-timestamp }) (ok true)))) (merge batch-context { operation-result: authorization-result }))
        error-value (merge batch-context { operation-result: (err error-value) })
    )
    )
)

(define-public (authorize-multiple-users-for-zone (user-list (list 10 principal)) (zone-id uint) (clearance-level uint) (expiration-block (optional uint)))
    (begin
        (asserts! (verify-administrator-privileges tx-sender) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (var-get system-operational-status) ERR-UNAUTHORIZED-ACCESS)
        (asserts! (is-some (map-get? secure-geofence-zones { zone-identifier: zone-id })) ERR-GEOFENCE-ZONE-NOT-FOUND)
        (asserts! (and (>= clearance-level u1) (<= clearance-level u3)) ERR-UNAUTHORIZED-ACCESS)
        (let (
            (batch-operation-context { zone-identifier: zone-id, clearance-level: clearance-level, expiration-block: expiration-block, operation-result: (ok true) })
            (final-operation-result (fold process-batch-authorization user-list batch-operation-context))
        )
        (get operation-result final-operation-result)
        )
    )
)

(define-read-only (retrieve-audit-log-entry (log-id uint))
    (map-get? access-attempt-audit-trail { audit-log-identifier: log-id })
)

(define-read-only (get-user-recent-access-logs (user-principal principal) (log-count-limit uint))
    (let (
        (total-logs-recorded (var-get total-access-attempts-logged))
        (starting-log-id (if (> total-logs-recorded log-count-limit) (- total-logs-recorded log-count-limit) u0))
    )
    total-logs-recorded
    )
)