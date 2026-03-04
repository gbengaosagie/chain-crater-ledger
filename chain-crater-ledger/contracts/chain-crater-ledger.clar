;; ChainCrater - Supply Chain Batch Management
;;
;; Core features:
;;   - Batch registration with multi-dimensional fingerprint data
;;   - Crater (disruption) mapping with configurable risk radius
;;   - Compliance validation via threshold checks

;; Constants

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-BATCH-NOT-FOUND       (err u101))
(define-constant ERR-BATCH-ALREADY-EXISTS  (err u102))
(define-constant ERR-CRATER-NOT-FOUND      (err u103))
(define-constant ERR-INVALID-STATUS        (err u104))
(define-constant ERR-NOT-VALIDATOR         (err u105))
(define-constant ERR-COMPLIANCE-FAILED     (err u106))
(define-constant ERR-INVALID-PARAM         (err u107))

;; Batch status codes
(define-constant STATUS-ACTIVE     u1)
(define-constant STATUS-QUARANTINE u2)
(define-constant STATUS-RECALLED   u3)
(define-constant STATUS-COMPLIANT  u4)
(define-constant STATUS-CLEARED    u5)

;; =========================================================
;; Data Maps and Variables
;; =========================================================

;; Tracks the next available batch ID
(define-data-var next-batch-id uint u1)

;; Tracks the next available crater ID
(define-data-var next-crater-id uint u1)

;; Approved validator principals (Proof of Compliance nodes)
(define-map validators
    principal
    bool
)

;; Core batch records
;; geo-lat and geo-lon are stored as integers scaled by 1e6 (e.g. 37422000 = 37.422)
;; sensor-score and supplier-risk-score are 0-100 integers
(define-map batches
    uint  ;; batch-id
    {
        owner:              principal,
        product-code:       (string-ascii 64),
        lot-number:         (string-ascii 32),
        geo-lat:            int,
        geo-lon:            int,
        timestamp:          uint,
        sensor-score:       uint,
        supplier-risk-score: uint,
        status:             uint,
        crater-id:          (optional uint)
    }
)

;; Crater (disruption impact zone) records
;; risk-radius is an abstract unit; batches within the radius are flagged
(define-map craters
    uint  ;; crater-id
    {
        creator:       principal,
        description:   (string-ascii 128),
        geo-lat:       int,
        geo-lon:       int,
        risk-radius:   uint,
        severity:      uint,  ;; 1 (low) to 10 (critical)
        created-at:    uint,
        active:        bool
    }
)

;; Compliance validations submitted by validator nodes
(define-map compliance-validations
    { batch-id: uint, validator: principal }
    {
        approved:   bool,
        notes:      (string-ascii 128),
        validated-at: uint
    }
)

;; Immutable audit log entries keyed by (batch-id, sequence-number)
(define-map audit-log
    { batch-id: uint, seq: uint }
    {
        actor:      principal,
        action:     (string-ascii 32),
        old-status: uint,
        new-status: uint,
        block-time: uint
    }
)

;; Per-batch audit sequence counter
(define-map audit-seq
    uint   ;; batch-id
    uint   ;; current sequence number
)

;; =========================================================
;; Private Helpers
;; =========================================================

;; Check whether the caller is a registered validator
(define-private (is-validator (who principal))
    (default-to false (map-get? validators who))
)

;; Check whether the caller is the contract owner
(define-private (is-owner (who principal))
    (is-eq who CONTRACT-OWNER)
)

;; Write an entry to the audit log and bump the sequence counter
(define-private (write-audit
    (batch-id   uint)
    (actor      principal)
    (action     (string-ascii 32))
    (old-status uint)
    (new-status uint))

    (let ((seq (default-to u0 (map-get? audit-seq batch-id))))
        (map-set audit-log
            { batch-id: batch-id, seq: seq }
            {
                actor:      actor,
                action:     action,
                old-status: old-status,
                new-status: new-status,
                block-time: block-height
            }
        )
        (map-set audit-seq batch-id (+ seq u1))
    )
)

;; Compute the absolute distance between two scaled geo coordinates
;; Returns a uint approximation suitable for radius comparisons
(define-private (geo-distance (lat1 int) (lon1 int) (lat2 int) (lon2 int))
    (let (
        (dlat (if (> lat1 lat2) (- lat1 lat2) (- lat2 lat1)))
        (dlon (if (> lon1 lon2) (- lon1 lon2) (- lon2 lon1)))
    )
        ;; Chebyshev distance (max of deltas) scaled - sufficient for crater radius checks
        (if (> dlat dlon)
            (to-uint dlat)
            (to-uint dlon)
        )
    )
)

;; =========================================================
;; Admin Functions
;; =========================================================

;; Add a validator node
(define-public (add-validator (validator principal))
    (begin
        (asserts! (is-owner tx-sender) ERR-NOT-AUTHORIZED)
        (map-set validators validator true)
        (ok validator)
    )
)

;; Remove a validator node
(define-public (remove-validator (validator principal))
    (begin
        (asserts! (is-owner tx-sender) ERR-NOT-AUTHORIZED)
        (map-set validators validator false)
        (ok validator)
    )
)

;; =========================================================
;; Batch Management
;; =========================================================

;; Register a new batch with its fingerprint data
(define-public (register-batch
    (product-code        (string-ascii 64))
    (lot-number          (string-ascii 32))
    (geo-lat             int)
    (geo-lon             int)
    (sensor-score        uint)
    (supplier-risk-score uint))

    (let ((batch-id (var-get next-batch-id)))
        (asserts! (<= sensor-score u100)        ERR-INVALID-PARAM)
        (asserts! (<= supplier-risk-score u100) ERR-INVALID-PARAM)
        (map-set batches batch-id
            {
                owner:               tx-sender,
                product-code:        product-code,
                lot-number:          lot-number,
                geo-lat:             geo-lat,
                geo-lon:             geo-lon,
                timestamp:           block-height,
                sensor-score:        sensor-score,
                supplier-risk-score: supplier-risk-score,
                status:              STATUS-ACTIVE,
                crater-id:           none
            }
        )
        (write-audit batch-id tx-sender "REGISTER" u0 STATUS-ACTIVE)
        (var-set next-batch-id (+ batch-id u1))
        (ok batch-id)
    )
)

;; Update sensor and supplier risk data for an existing batch
(define-public (update-batch-scores
    (batch-id            uint)
    (sensor-score        uint)
    (supplier-risk-score uint))

    (let ((batch (unwrap! (map-get? batches batch-id) ERR-BATCH-NOT-FOUND)))
        (asserts! (is-eq tx-sender (get owner batch)) ERR-NOT-AUTHORIZED)
        (asserts! (<= sensor-score u100)        ERR-INVALID-PARAM)
        (asserts! (<= supplier-risk-score u100) ERR-INVALID-PARAM)
        (map-set batches batch-id
            (merge batch {
                sensor-score:        sensor-score,
                supplier-risk-score: supplier-risk-score
            })
        )
        (write-audit batch-id tx-sender "UPDATE-SCORES"
            (get status batch) (get status batch))
        (ok true)
    )
)

;; =========================================================
;; Crater (Disruption) Management
;; =========================================================

;; Create a new crater impact zone (owner or validator only)
(define-public (create-crater
    (description (string-ascii 128))
    (geo-lat     int)
    (geo-lon     int)
    (risk-radius uint)
    (severity    uint))

    (let ((crater-id (var-get next-crater-id)))
        (asserts! (or (is-owner tx-sender) (is-validator tx-sender))
                  ERR-NOT-AUTHORIZED)
        (asserts! (and (>= severity u1) (<= severity u10)) ERR-INVALID-PARAM)
        (asserts! (> risk-radius u0) ERR-INVALID-PARAM)
        (map-set craters crater-id
            {
                creator:     tx-sender,
                description: description,
                geo-lat:     geo-lat,
                geo-lon:     geo-lon,
                risk-radius: risk-radius,
                severity:    severity,
                created-at:  block-height,
                active:      true
            }
        )
        (var-set next-crater-id (+ crater-id u1))
        (ok crater-id)
    )
)

;; Deactivate a crater (owner only)
(define-public (deactivate-crater (crater-id uint))
    (let ((crater (unwrap! (map-get? craters crater-id) ERR-CRATER-NOT-FOUND)))
        (asserts! (is-owner tx-sender) ERR-NOT-AUTHORIZED)
        (map-set craters crater-id (merge crater { active: false }))
        (ok true)
    )
)

;; Associate a batch with a crater if it falls within the risk radius,
;; and quarantine it automatically
(define-public (map-batch-to-crater (batch-id uint) (crater-id uint))
    (let (
        (batch  (unwrap! (map-get? batches batch-id)   ERR-BATCH-NOT-FOUND))
        (crater (unwrap! (map-get? craters crater-id)  ERR-CRATER-NOT-FOUND))
        (dist   (geo-distance
                    (get geo-lat batch) (get geo-lon batch)
                    (get geo-lat crater) (get geo-lon crater)))
        (old-status (get status batch))
    )
        (asserts! (or (is-owner tx-sender) (is-validator tx-sender))
                  ERR-NOT-AUTHORIZED)
        (asserts! (get active crater) ERR-INVALID-PARAM)
        ;; Only map if batch is within the crater risk radius
        (asserts! (<= dist (get risk-radius crater)) ERR-INVALID-PARAM)
        (map-set batches batch-id
            (merge batch {
                status:    STATUS-QUARANTINE,
                crater-id: (some crater-id)
            })
        )
        (write-audit batch-id tx-sender "QUARANTINE" old-status STATUS-QUARANTINE)
        (ok true)
    )
)

;; Manually quarantine a batch (owner or validator)
(define-public (quarantine-batch (batch-id uint))
    (let ((batch (unwrap! (map-get? batches batch-id) ERR-BATCH-NOT-FOUND)))
        (asserts! (or (is-owner tx-sender) (is-validator tx-sender)
                      (is-eq tx-sender (get owner batch)))
                  ERR-NOT-AUTHORIZED)
        (asserts! (is-eq (get status batch) STATUS-ACTIVE) ERR-INVALID-STATUS)
        (map-set batches batch-id (merge batch { status: STATUS-QUARANTINE }))
        (write-audit batch-id tx-sender "QUARANTINE"
            STATUS-ACTIVE STATUS-QUARANTINE)
        (ok true)
    )
)

;; Issue a recall for a batch (owner or validator)
(define-public (recall-batch (batch-id uint))
    (let ((batch (unwrap! (map-get? batches batch-id) ERR-BATCH-NOT-FOUND)))
        (asserts! (or (is-owner tx-sender) (is-validator tx-sender)) ERR-NOT-AUTHORIZED)
        (asserts! (or (is-eq (get status batch) STATUS-ACTIVE)
                      (is-eq (get status batch) STATUS-QUARANTINE))
                  ERR-INVALID-STATUS)
        (map-set batches batch-id (merge batch { status: STATUS-RECALLED }))
        (write-audit batch-id tx-sender "RECALL"
            (get status batch) STATUS-RECALLED)
        (ok true)
    )
)

;; =========================================================
;; Proof of Compliance
;; =========================================================

;; A validator submits a compliance decision for a batch.
;; The batch must be in QUARANTINE status.
;; If approved, the batch moves to COMPLIANT; rejection keeps it in QUARANTINE.
(define-public (submit-compliance-validation
    (batch-id uint)
    (approved bool)
    (notes    (string-ascii 128)))

    (let ((batch (unwrap! (map-get? batches batch-id) ERR-BATCH-NOT-FOUND)))
        (asserts! (is-validator tx-sender) ERR-NOT-VALIDATOR)
        (asserts! (is-eq (get status batch) STATUS-QUARANTINE) ERR-INVALID-STATUS)
        (map-set compliance-validations
            { batch-id: batch-id, validator: tx-sender }
            {
                approved:     approved,
                notes:        notes,
                validated-at: block-height
            }
        )
        (if approved
            (begin
                (map-set batches batch-id (merge batch { status: STATUS-COMPLIANT }))
                (write-audit batch-id tx-sender "VALIDATED-COMPLIANT"
                    STATUS-QUARANTINE STATUS-COMPLIANT)
            )
            (write-audit batch-id tx-sender "VALIDATED-NON-COMPLIANT"
                STATUS-QUARANTINE STATUS-QUARANTINE)
        )
        (ok approved)
    )
)

;; Clear a compliant batch back to active status (owner or validator)
(define-public (clear-batch (batch-id uint))
    (let ((batch (unwrap! (map-get? batches batch-id) ERR-BATCH-NOT-FOUND)))
        (asserts! (or (is-owner tx-sender) (is-validator tx-sender)) ERR-NOT-AUTHORIZED)
        (asserts! (is-eq (get status batch) STATUS-COMPLIANT) ERR-INVALID-STATUS)
        (map-set batches batch-id (merge batch { status: STATUS-CLEARED }))
        (write-audit batch-id tx-sender "CLEARED"
            STATUS-COMPLIANT STATUS-CLEARED)
        (ok true)
    )
)

;; =========================================================
;; Read-Only Queries
;; =========================================================

;; Get full batch record
(define-read-only (get-batch (batch-id uint))
    (map-get? batches batch-id)
)

;; Get full crater record
(define-read-only (get-crater (crater-id uint))
    (map-get? craters crater-id)
)

;; Get a specific compliance validation
(define-read-only (get-validation (batch-id uint) (validator principal))
    (map-get? compliance-validations { batch-id: batch-id, validator: validator })
)

;; Get an audit log entry by batch and sequence number
(define-read-only (get-audit-entry (batch-id uint) (seq uint))
    (map-get? audit-log { batch-id: batch-id, seq: seq })
)

;; Get current audit sequence count for a batch
(define-read-only (get-audit-count (batch-id uint))
    (default-to u0 (map-get? audit-seq batch-id))
)

;; Check whether a batch falls within a crater's risk radius
(define-read-only (check-batch-in-crater (batch-id uint) (crater-id uint))
    (match (map-get? batches batch-id)
        batch
        (match (map-get? craters crater-id)
            crater
            (let ((dist (geo-distance
                            (get geo-lat batch) (get geo-lon batch)
                            (get geo-lat crater) (get geo-lon crater))))
                (ok (<= dist (get risk-radius crater)))
            )
            ERR-CRATER-NOT-FOUND
        )
        ERR-BATCH-NOT-FOUND
    )
)

;; Get next available batch ID (useful for off-chain indexing)
(define-read-only (get-next-batch-id)
    (var-get next-batch-id)
)

;; Get next available crater ID
(define-read-only (get-next-crater-id)
    (var-get next-crater-id)
)

;; Check whether a principal is a registered validator
(define-read-only (get-is-validator (who principal))
    (is-validator who)
)
