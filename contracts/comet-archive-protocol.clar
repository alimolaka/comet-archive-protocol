;; comet-archive-chainsting

;; Error codes for operation failures
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_EXISTS (err u402))
(define-constant ERR_INVALID_LABEL (err u403))
(define-constant ERR_INVALID_METRICS (err u404))
(define-constant ERR_PERMISSION_DENIED (err u405))
(define-constant ERR_INVALID_LOCATION (err u406))
(define-constant ERR_RESTRICTED_OP (err u407))
(define-constant ERR_NO_PERMISSION (err u408))
(define-constant ERR_INVALID_TOKEN (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_ALREADY_MONITORED (err u411))
(define-constant ERR_NOT_MONITORED (err u412))

;; System administrator address
(define-constant PROTOCOL_ADMIN tx-sender)

;; Global record counter
(define-data-var archive-entry-count uint u0)

;; Core archive entry storage
(define-map archive-entries
  { entry-id: uint }
  {
    entry-label: (string-ascii 64),
    custodian-address: principal,
    mass-value: uint,
    creation-height: uint,
    source-location: (string-ascii 32),
    metadata-text: (string-ascii 128),
    category-list: (list 10 (string-ascii 32))
  }
)

;; Custodian monitoring preferences
(define-map monitoring-preferences
  { custodian-addr: principal, entry-id: uint }
  {
    monitor-start: uint,
    monitor-update: uint
  }
)

;; Permission registry
(define-map permission-registry
  { entry-id: uint, permitted-addr: principal }
  { 
    is-permitted: bool,
    granted-by: principal,
    grant-height: uint
  }
)


;; Create new archive entry
(define-public (create-archive-entry (label (string-ascii 64)) (mass uint) (location (string-ascii 32)) 
                                     (metadata (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-entry-id (+ (var-get archive-entry-count) u1))
    )
    ;; Input validation
    (asserts! (> (len label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len label) u65) ERR_INVALID_LABEL)
    (asserts! (> mass u0) ERR_INVALID_METRICS)
    (asserts! (< mass u1000000000) ERR_INVALID_METRICS)
    (asserts! (> (len location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len metadata) u0) ERR_INVALID_LABEL)
    (asserts! (< (len metadata) u129) ERR_INVALID_LABEL)
    (asserts! (validate-category-list categories) ERR_INVALID_LABEL)

    ;; Store entry data
    (map-insert archive-entries
      { entry-id: next-entry-id }
      {
        entry-label: label,
        custodian-address: tx-sender,
        mass-value: mass,
        creation-height: block-height,
        source-location: location,
        metadata-text: metadata,
        category-list: categories
      }
    )

    ;; Grant creator permission
    (map-insert permission-registry
      { entry-id: next-entry-id, permitted-addr: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (var-set archive-entry-count next-entry-id)
    (ok next-entry-id)
  )
)

;; Remove permission from address
(define-public (remove-permission (entry-id uint) (addr principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
      (perm-data (unwrap! (map-get? permission-registry { entry-id: entry-id, permitted-addr: addr }) ERR_PERMISSION_DENIED))
    )
    ;; Authorization checks
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-custodian? entry-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq addr tx-sender)) ERR_INVALID_TOKEN)

    ;; Remove permission
    (map-delete permission-registry { entry-id: entry-id, permitted-addr: addr })
    ;; Clean up monitoring if active
    (if (is-monitored? entry-id addr)
      (map-delete monitoring-preferences { custodian-addr: addr, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; Check permission status
(define-read-only (check-permission (entry-id uint) (addr principal))
  (ok (has-permission? entry-id addr))
)

;; Transfer custodianship to new address
(define-public (transfer-custodianship (entry-id uint) (new-custodian principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Authorization checks
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-custodian? entry-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_INVALID_TOKEN)
    (asserts! (is-valid-address? new-custodian) ERR_INVALID_ADDRESS)

    ;; Update custodian
    (map-set archive-entries
      { entry-id: entry-id }
      (merge entry-data { custodian-address: new-custodian })
    )

    ;; Grant permission to new custodian
    (map-set permission-registry
      { entry-id: entry-id, permitted-addr: new-custodian }
      {
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

;; Retrieve mass value for entry
(define-private (get-entry-mass (entry-id uint))
  (default-to u0 
    (get mass-value 
      (map-get? archive-entries { entry-id: entry-id })
    )
  )
)

;; Verify entry exists
(define-private (entry-exists? (entry-id uint))
  (is-some (map-get? archive-entries { entry-id: entry-id }))
)

;; Check if address is custodian
(define-private (is-custodian? (entry-id uint) (addr principal))
  (match (map-get? archive-entries { entry-id: entry-id })
    entry-data (is-eq (get custodian-address entry-data) addr)
    false
  )
)

;; Validate single category tag
(define-private (validate-single-category (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate category tag list
(define-private (validate-category-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-category tags)) (len tags))
  )
)

;; Validate address format
(define-private (is-valid-address? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Check permission status
(define-private (has-permission? (entry-id uint) (addr principal))
  (match (map-get? permission-registry { entry-id: entry-id, permitted-addr: addr })
    perm-data (get is-permitted perm-data)
    false
  )
)

;; Check monitoring status
(define-private (is-monitored? (entry-id uint) (custodian principal))
  (is-some (map-get? monitoring-preferences { custodian-addr: custodian, entry-id: entry-id }))
)


;; Update entry information
(define-public (update-entry-info (entry-id uint) (new-label (string-ascii 64)) (new-mass uint) 
                                  (new-location (string-ascii 32)) (new-metadata (string-ascii 128)) 
                                  (new-categories (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Authorization and validation
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get custodian-address entry-data) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len new-label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-label) u65) ERR_INVALID_LABEL)
    (asserts! (> new-mass u0) ERR_INVALID_METRICS)
    (asserts! (< new-mass u1000000000) ERR_INVALID_METRICS)
    (asserts! (> (len new-location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len new-location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len new-metadata) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-metadata) u129) ERR_INVALID_LABEL)
    (asserts! (validate-category-list new-categories) ERR_INVALID_LABEL)

    ;; Apply updates
    (map-set archive-entries
      { entry-id: entry-id }
      (merge entry-data { 
        entry-label: new-label, 
        mass-value: new-mass, 
        source-location: new-location, 
        metadata-text: new-metadata, 
        category-list: new-categories 
      })
    )
    (ok true)
  )
)

;; Perform security verification
(define-public (perform-security-check (entry-id uint) (code uint) (op-type (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
      (perm-data (unwrap! (map-get? permission-registry { entry-id: entry-id, permitted-addr: tx-sender }) ERR_NO_PERMISSION))
      (hash-result (+ entry-id block-height (get mass-value entry-data)))
    )
    ;; Validation checks
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-permission? entry-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len op-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len op-type) u33) ERR_INVALID_LABEL)
    (asserts! (> code u0) ERR_INVALID_TOKEN)

    ;; Verify security code
    (asserts! (is-eq (mod hash-result u1000) (mod code u1000)) ERR_INVALID_TOKEN)

    ;; Update permission timestamp
    (map-set permission-registry
      { entry-id: entry-id, permitted-addr: tx-sender }
      (merge perm-data { grant-height: block-height })
    )

    (ok hash-result)
  )
)

;; Create audit record
(define-public (create-audit-record (entry-id uint) (audit-type (string-ascii 32)) (audit-notes (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Authorization checks
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-permission? entry-id tx-sender) ERR_NO_PERMISSION)
    (asserts! (> (len audit-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len audit-type) u33) ERR_INVALID_LABEL)
    (asserts! (> (len audit-notes) u0) ERR_INVALID_LABEL)
    (asserts! (< (len audit-notes) u97) ERR_INVALID_LABEL)

    ;; Update permission with audit timestamp
    (map-set permission-registry
      { entry-id: entry-id, permitted-addr: tx-sender }
      { 
        is-permitted: true,
        granted-by: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Validate entry integrity
(define-public (validate-entry-integrity (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
      (custodian-perm (map-get? permission-registry { entry-id: entry-id, permitted-addr: (get custodian-address entry-data) }))
    )
    ;; Authorization check
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-custodian? entry-id tx-sender) ERR_PERMISSION_DENIED)

    ;; Integrity validation
    (asserts! (is-some custodian-perm) ERR_NO_PERMISSION)
    (asserts! (and (> (len (get entry-label entry-data)) u0) (< (len (get entry-label entry-data)) u65)) ERR_INVALID_LABEL)
    (asserts! (and (> (get mass-value entry-data) u0) (< (get mass-value entry-data) u1000000000)) ERR_INVALID_METRICS)
    (asserts! (and (> (len (get source-location entry-data)) u0) (< (len (get source-location entry-data)) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len (get metadata-text entry-data)) u0) (< (len (get metadata-text entry-data)) u129)) ERR_INVALID_LABEL)
    (asserts! (validate-category-list (get category-list entry-data)) ERR_INVALID_LABEL)

    (ok true)
  )
)

;; Emergency admin override transfer
(define-public (admin-emergency-transfer (entry-id uint) (new-custodian principal) (reason (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: entry-id }) ERR_RECORD_NOT_FOUND))
    )
    ;; Admin authorization
    (asserts! (is-eq tx-sender PROTOCOL_ADMIN) ERR_PERMISSION_DENIED)
    (asserts! (entry-exists? entry-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-valid-address? new-custodian) ERR_INVALID_ADDRESS)
    (asserts! (> (len reason) u0) ERR_INVALID_LABEL)
    (asserts! (< (len reason) u65) ERR_INVALID_LABEL)
    (asserts! (not (is-eq new-custodian (get custodian-address entry-data))) ERR_INVALID_TOKEN)

    ;; Execute transfer
    (map-set archive-entries
      { entry-id: entry-id }
      (merge entry-data { custodian-address: new-custodian })
    )

    ;; Grant new custodian permission
    (map-set permission-registry
      { entry-id: entry-id, permitted-addr: new-custodian }
      {
        is-permitted: true,
        granted-by: PROTOCOL_ADMIN,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

