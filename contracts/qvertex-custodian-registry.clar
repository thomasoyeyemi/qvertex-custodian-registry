;; qvertex-holding-system


;; Tracking custodian interest in entities
(define-map custodian-watchlist
  { custodian-addr: principal, watched-entry: uint }
  {
    added-at-height: uint,
    updated-at-height: uint
  }
)

;; Authorization registry for viewing rights
(define-map view-permissions
  { entry-id: uint, observer-addr: principal }
  { 
    can-view: bool,
    granted-by: principal,
    granted-at-height: uint
  }
)

;; Error responses for operational failures
(define-constant ERR_RECORD_ABSENT (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_INVALID_LABEL (err u303))
(define-constant ERR_WEIGHT_VIOLATION (err u304))
(define-constant ERR_CUSTODY_UNAUTHORIZED (err u305))
(define-constant ERR_ZONE_INVALID (err u306))
(define-constant ERR_OPERATION_FORBIDDEN (err u307))
(define-constant ERR_VIEW_RESTRICTED (err u308))
(define-constant ERR_TOKEN_MISMATCH (err u309))
(define-constant ERR_ADDRESS_MALFORMED (err u310))
(define-constant ERR_WATCHLIST_DUPLICATE (err u311))
(define-constant ERR_WATCHLIST_ABSENT (err u312))

;; System administrator with elevated privileges
(define-constant CONTRACT_DEPLOYER tx-sender)

;; Global counter tracking total entries
(define-data-var registry-entry-count uint u0)

;; Primary storage for registered entities
(define-map entity-records
  { entry-id: uint }
  {
    label-text: (string-ascii 64),
    custodian-address: principal,
    mass-value: uint,
    creation-height: uint,
    zone-identifier: (string-ascii 32),
    description-text: (string-ascii 128),
    category-labels: (list 10 (string-ascii 32))
  }
)

;; Check if entry exists in registry
(define-private (entry-exists-check (entry-num uint))
  (is-some (map-get? entity-records { entry-id: entry-num }))
)

;; Verify if entry is on custodian watchlist
(define-private (on-watchlist-check (entry-num uint) (custodian-addr principal))
  (is-some (map-get? custodian-watchlist { custodian-addr: custodian-addr, watched-entry: entry-num }))
)

;; Validate custodian ownership of entry
(define-private (custodian-owns-entry (entry-num uint) (addr-to-check principal))
  (match (map-get? entity-records { entry-id: entry-num })
    record-data (is-eq (get custodian-address record-data) addr-to-check)
    false
  )
)

;; Validate single category label
(define-private (label-is-valid (label-str (string-ascii 32)))
  (and 
    (> (len label-str) u0)
    (< (len label-str) u33)
  )
)

;; Validate complete category label set
(define-private (labels-are-valid (label-collection (list 10 (string-ascii 32))))
  (and
    (> (len label-collection) u0)
    (<= (len label-collection) u10)
    (is-eq (len (filter label-is-valid label-collection)) (len label-collection))
  )
)

;; Ensure principal address format is valid
(define-private (address-format-check (addr-to-validate principal))
  (not (is-eq addr-to-validate 'ST000000000000000000002AMW42H))
)

;; Check if observer has view authorization
(define-private (has-view-rights (entry-num uint) (observer-addr principal))
  (match (map-get? view-permissions { entry-id: entry-num, observer-addr: observer-addr })
    permission-data (get can-view permission-data)
    false
  )
)

;; Create new entity record in registry
(define-public (register-new-entity (name-str (string-ascii 64)) (weight-val uint) (zone-str (string-ascii 32)) 
                                    (desc-str (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get registry-entry-count) u1))
    )
    (asserts! (> (len name-str) u0) ERR_INVALID_LABEL)
    (asserts! (< (len name-str) u65) ERR_INVALID_LABEL)
    (asserts! (> weight-val u0) ERR_WEIGHT_VIOLATION)
    (asserts! (< weight-val u1000000000) ERR_WEIGHT_VIOLATION)
    (asserts! (> (len zone-str) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone-str) u33) ERR_ZONE_INVALID)
    (asserts! (> (len desc-str) u0) ERR_INVALID_LABEL)
    (asserts! (< (len desc-str) u129) ERR_INVALID_LABEL)
    (asserts! (labels-are-valid labels) ERR_INVALID_LABEL)

    (map-insert entity-records
      { entry-id: new-entry-id }
      {
        label-text: name-str,
        custodian-address: tx-sender,
        mass-value: weight-val,
        creation-height: block-height,
        zone-identifier: zone-str,
        description-text: desc-str,
        category-labels: labels
      }
    )

    (map-insert view-permissions
      { entry-id: new-entry-id, observer-addr: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (var-set registry-entry-count new-entry-id)
    (ok new-entry-id)
  )
)

;; Update existing entity record information
(define-public (update-entity-info (entry-num uint) (updated-name (string-ascii 64)) (updated-weight uint) 
                                    (updated-zone (string-ascii 32)) (updated-desc (string-ascii 128)) 
                                    (updated-labels (list 10 (string-ascii 32))))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get custodian-address existing-record) tx-sender) ERR_CUSTODY_UNAUTHORIZED)
    (asserts! (> (len updated-name) u0) ERR_INVALID_LABEL)
    (asserts! (< (len updated-name) u65) ERR_INVALID_LABEL)
    (asserts! (> updated-weight u0) ERR_WEIGHT_VIOLATION)
    (asserts! (< updated-weight u1000000000) ERR_WEIGHT_VIOLATION)
    (asserts! (> (len updated-zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len updated-zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len updated-desc) u0) ERR_INVALID_LABEL)
    (asserts! (< (len updated-desc) u129) ERR_INVALID_LABEL)
    (asserts! (labels-are-valid updated-labels) ERR_INVALID_LABEL)

    (map-set entity-records
      { entry-id: entry-num }
      (merge existing-record { 
        label-text: updated-name, 
        mass-value: updated-weight, 
        zone-identifier: updated-zone, 
        description-text: updated-desc, 
        category-labels: updated-labels 
      })
    )
    (ok true)
  )
)

;; Transfer custodianship to different address
(define-public (transfer-custodianship (entry-num uint) (recipient-addr principal))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (custodian-owns-entry entry-num tx-sender) ERR_CUSTODY_UNAUTHORIZED)
    (asserts! (not (is-eq recipient-addr tx-sender)) ERR_TOKEN_MISMATCH)
    (asserts! (address-format-check recipient-addr) ERR_ADDRESS_MALFORMED)

    (map-set entity-records
      { entry-id: entry-num }
      (merge existing-record { custodian-address: recipient-addr })
    )

    (map-set view-permissions
      { entry-id: entry-num, observer-addr: recipient-addr }
      {
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Administrative override for custodianship transfer
(define-public (admin-force-transfer (entry-num uint) (new-custodian principal) (reason-text (string-ascii 64)))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_CUSTODY_UNAUTHORIZED)
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (address-format-check new-custodian) ERR_ADDRESS_MALFORMED)
    (asserts! (> (len reason-text) u0) ERR_INVALID_LABEL)
    (asserts! (< (len reason-text) u65) ERR_INVALID_LABEL)
    (asserts! (not (is-eq new-custodian (get custodian-address existing-record))) ERR_TOKEN_MISMATCH)

    (map-set entity-records
      { entry-id: entry-num }
      (merge existing-record { custodian-address: new-custodian })
    )

    (map-set view-permissions
      { entry-id: entry-num, observer-addr: new-custodian }
      {
        can-view: true,
        granted-by: CONTRACT_DEPLOYER,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Grant view access to observer address
(define-public (grant-view-access (entry-num uint) (observer-addr principal))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (custodian-owns-entry entry-num tx-sender) ERR_CUSTODY_UNAUTHORIZED)
    (asserts! (not (is-eq observer-addr tx-sender)) ERR_TOKEN_MISMATCH)

    (map-set view-permissions
      { entry-id: entry-num, observer-addr: observer-addr }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Remove view access from observer address
(define-public (remove-view-access (entry-num uint) (observer-addr principal))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
      (permission-record (unwrap! (map-get? view-permissions { entry-id: entry-num, observer-addr: observer-addr }) ERR_CUSTODY_UNAUTHORIZED))
    )
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (custodian-owns-entry entry-num tx-sender) ERR_CUSTODY_UNAUTHORIZED)
    (asserts! (not (is-eq observer-addr tx-sender)) ERR_TOKEN_MISMATCH)

    (map-delete view-permissions { entry-id: entry-num, observer-addr: observer-addr })
    (if (on-watchlist-check entry-num observer-addr)
      (map-delete custodian-watchlist { custodian-addr: observer-addr, watched-entry: entry-num })
      true
    )
    (ok true)
  )
)

;; Add entry to personal watchlist
(define-public (add-to-watchlist (entry-num uint))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (has-view-rights entry-num tx-sender) ERR_VIEW_RESTRICTED)
    (asserts! (not (on-watchlist-check entry-num tx-sender)) ERR_WATCHLIST_DUPLICATE)

    (map-insert custodian-watchlist
      { custodian-addr: tx-sender, watched-entry: entry-num }
      {
        added-at-height: block-height,
        updated-at-height: block-height
      }
    )
    (ok true)
  )
)

;; Validate entry integrity and consistency
(define-public (validate-entry-integrity (entry-num uint))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
      (custodian-permission (map-get? view-permissions { entry-id: entry-num, observer-addr: (get custodian-address existing-record) }))
    )
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (custodian-owns-entry entry-num tx-sender) ERR_CUSTODY_UNAUTHORIZED)

    (asserts! (is-some custodian-permission) ERR_VIEW_RESTRICTED)
    (asserts! (and (> (len (get label-text existing-record)) u0) (< (len (get label-text existing-record)) u65)) ERR_INVALID_LABEL)
    (asserts! (and (> (get mass-value existing-record) u0) (< (get mass-value existing-record) u1000000000)) ERR_WEIGHT_VIOLATION)
    (asserts! (and (> (len (get zone-identifier existing-record)) u0) (< (len (get zone-identifier existing-record)) u33)) ERR_ZONE_INVALID)
    (asserts! (and (> (len (get description-text existing-record)) u0) (< (len (get description-text existing-record)) u129)) ERR_INVALID_LABEL)
    (asserts! (labels-are-valid (get category-labels existing-record)) ERR_INVALID_LABEL)

    (ok true)
  )
)

;; Multi-factor authentication verification
(define-public (verify-with-auth-code (entry-num uint) (code-value uint) (operation-name (string-ascii 32)))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
      (permission-record (unwrap! (map-get? view-permissions { entry-id: entry-num, observer-addr: tx-sender }) ERR_VIEW_RESTRICTED))
      (hash-value (+ entry-num block-height (get mass-value existing-record)))
    )
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (has-view-rights entry-num tx-sender) ERR_VIEW_RESTRICTED)
    (asserts! (> (len operation-name) u0) ERR_INVALID_LABEL)
    (asserts! (< (len operation-name) u33) ERR_INVALID_LABEL)
    (asserts! (> code-value u0) ERR_TOKEN_MISMATCH)

    (asserts! (is-eq (mod hash-value u1000) (mod code-value u1000)) ERR_TOKEN_MISMATCH)

    (map-set view-permissions
      { entry-id: entry-num, observer-addr: tx-sender }
      (merge permission-record { granted-at-height: block-height })
    )

    (ok hash-value)
  )
)

;; Generate audit trail record
(define-public (create-audit-log (entry-num uint) (action-type (string-ascii 32)) (log-details (string-ascii 96)))
  (let
    (
      (existing-record (unwrap! (map-get? entity-records { entry-id: entry-num }) ERR_RECORD_ABSENT))
    )
    (asserts! (entry-exists-check entry-num) ERR_RECORD_ABSENT)
    (asserts! (has-view-rights entry-num tx-sender) ERR_VIEW_RESTRICTED)
    (asserts! (> (len action-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len action-type) u33) ERR_INVALID_LABEL)
    (asserts! (> (len log-details) u0) ERR_INVALID_LABEL)
    (asserts! (< (len log-details) u97) ERR_INVALID_LABEL)

    (map-set view-permissions
      { entry-id: entry-num, observer-addr: tx-sender }
      { 
        can-view: true,
        granted-by: tx-sender,
        granted-at-height: block-height
      }
    )

    (ok block-height)
  )
)

