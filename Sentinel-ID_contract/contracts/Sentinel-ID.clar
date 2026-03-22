;; Sentinel-ID
;; Sovereign identity and passport validation -- government-issued docs verified
;; on-chain without exposing raw personal data.
;;
;; Design overview:
;;   - Identity holders register a commitment hash (e.g. SHA-256 of their
;;     personal data combined with a secret salt) rather than raw PII.
;;   - Authorised issuers (government oracles / attester nodes) endorse a holder
;;     by signing off on specific document-type claims.
;;   - Verifiers check on-chain claim status and expiry without ever seeing the
;;     underlying document data.
;;   - The contract owner governs the issuer registry.

;; ---------------------------------------------------------------------------
;; Constants
;; ---------------------------------------------------------------------------

(define-constant CONTRACT-OWNER tx-sender)

;; Error codes
(define-constant ERR-NOT-OWNER              (err u100))
(define-constant ERR-NOT-ISSUER             (err u101))
(define-constant ERR-ALREADY-REGISTERED    (err u102))
(define-constant ERR-NOT-REGISTERED        (err u103))
(define-constant ERR-IDENTITY-REVOKED      (err u104))
(define-constant ERR-CLAIM-NOT-FOUND       (err u105))
(define-constant ERR-CLAIM-EXPIRED         (err u106))
(define-constant ERR-CLAIM-REVOKED         (err u107))
(define-constant ERR-INVALID-COMMITMENT    (err u108))
(define-constant ERR-INVALID-DOC-TYPE      (err u109))
(define-constant ERR-ISSUER-ALREADY-EXISTS (err u110))
(define-constant ERR-ISSUER-NOT-FOUND      (err u111))
(define-constant ERR-ZERO-EXPIRY           (err u112))
(define-constant ERR-ALREADY-REVOKED       (err u113))
(define-constant ERR-INVALID-LEVEL         (err u114))

;; Document types (encoded as uint constants for cheap comparison)
(define-constant DOC-TYPE-PASSPORT          u1)
(define-constant DOC-TYPE-NATIONAL-ID       u2)
(define-constant DOC-TYPE-DRIVERS-LICENSE   u3)
(define-constant DOC-TYPE-RESIDENCE-PERMIT  u4)
(define-constant DOC-TYPE-BIRTH-CERTIFICATE u5)

;; Assurance / trust levels
(define-constant LEVEL-LOW    u1)  ;; Self-declared
(define-constant LEVEL-MEDIUM u2)  ;; Single-issuer attested
(define-constant LEVEL-HIGH   u3)  ;; Multi-issuer or biometric-backed

;; Zero commitment sentinel used for validation
(define-constant ZERO-COMMITMENT
  0x0000000000000000000000000000000000000000000000000000000000000000)

;; ---------------------------------------------------------------------------
;; Data maps and vars
;; ---------------------------------------------------------------------------

;; Total counts for analytics / pagination
(define-data-var total-identities uint u0)
(define-data-var total-claims      uint u0)
(define-data-var total-issuers     uint u0)

;; Issuer registry
;; An issuer is a trusted authority (government node, attester service, etc.)
(define-map issuers
  { issuer: principal }
  {
    name:          (string-ascii 64),
    active:        bool,
    registered-at: uint,
    total-issued:  uint
  }
)

;; Identity registry
;; The commitment is a 32-byte hash that binds the holder to their private data
;; without revealing it on-chain.
(define-map identities
  { holder: principal }
  {
    commitment:    (buff 32),   ;; Hash(PII || salt)
    registered-at: uint,
    updated-at:    uint,
    revoked:       bool,
    trust-level:   uint         ;; LEVEL-LOW / LEVEL-MEDIUM / LEVEL-HIGH
  }
)

;; Claim index: maps holder + doc-type to the most recent claim-id
(define-map claim-index
  { holder: principal, doc-type: uint }
  { claim-id: uint }
)

;; Claim storage keyed by claim-id
(define-map claims
  { claim-id: uint }
  {
    holder:       principal,
    issuer:       principal,
    doc-type:     uint,
    ;; doc-hash is Hash(document-number || issuer-salt) -- not the raw doc number
    doc-hash:     (buff 32),
    issued-at:    uint,
    expires-at:   uint,         ;; absolute Stacks block height
    revoked:      bool,
    trust-level:  uint,
    metadata-uri: (string-ascii 128)  ;; optional off-chain reference URI
  }
)

;; Revocation log for audit trail
(define-map revocation-log
  { claim-id: uint }
  {
    revoked-by: principal,
    revoked-at: uint,
    reason:     (string-ascii 128)
  }
)

;; Identity revocation log
(define-map identity-revocation-log
  { holder: principal }
  {
    revoked-by: principal,
    revoked-at: uint,
    reason:     (string-ascii 128)
  }
)

;; ---------------------------------------------------------------------------
;; Private helpers
;; ---------------------------------------------------------------------------

(define-private (is-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (is-active-issuer (who principal))
  (match (map-get? issuers { issuer: who })
    entry (get active entry)
    false
  )
)

(define-private (is-valid-doc-type (doc-type uint))
  (or
    (is-eq doc-type DOC-TYPE-PASSPORT)
    (is-eq doc-type DOC-TYPE-NATIONAL-ID)
    (is-eq doc-type DOC-TYPE-DRIVERS-LICENSE)
    (is-eq doc-type DOC-TYPE-RESIDENCE-PERMIT)
    (is-eq doc-type DOC-TYPE-BIRTH-CERTIFICATE)
  )
)

(define-private (is-valid-level (level uint))
  (or
    (is-eq level LEVEL-LOW)
    (is-eq level LEVEL-MEDIUM)
    (is-eq level LEVEL-HIGH)
  )
)

;; ---------------------------------------------------------------------------
;; Issuer management (owner-only)
;; ---------------------------------------------------------------------------

;; Register a new trusted issuer
(define-public (register-issuer
    (issuer principal)
    (name   (string-ascii 64)))
  (begin
    (asserts! (is-owner) ERR-NOT-OWNER)
    (asserts! (is-none (map-get? issuers { issuer: issuer })) ERR-ISSUER-ALREADY-EXISTS)
    (map-set issuers
      { issuer: issuer }
      {
        name:          name,
        active:        true,
        registered-at: stacks-block-height,
        total-issued:  u0
      }
    )
    (var-set total-issuers (+ (var-get total-issuers) u1))
    (ok true)
  )
)

;; Deactivate an issuer (does NOT revoke existing claims)
(define-public (deactivate-issuer (issuer principal))
  (let ((entry (unwrap! (map-get? issuers { issuer: issuer }) ERR-ISSUER-NOT-FOUND)))
    (asserts! (is-owner) ERR-NOT-OWNER)
    (map-set issuers
      { issuer: issuer }
      (merge entry { active: false })
    )
    (ok true)
  )
)

;; Reactivate a previously deactivated issuer
(define-public (reactivate-issuer (issuer principal))
  (let ((entry (unwrap! (map-get? issuers { issuer: issuer }) ERR-ISSUER-NOT-FOUND)))
    (asserts! (is-owner) ERR-NOT-OWNER)
    (map-set issuers
      { issuer: issuer }
      (merge entry { active: true })
    )
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Identity registration
;; ---------------------------------------------------------------------------

;; A holder registers their identity commitment on-chain.
;; commitment = Hash(personal-data || secret-salt), computed entirely off-chain.
;; No PII is ever stored in the contract.
(define-public (register-identity (commitment (buff 32)))
  (begin
    (asserts! (is-none (map-get? identities { holder: tx-sender })) ERR-ALREADY-REGISTERED)
    (asserts! (not (is-eq commitment ZERO-COMMITMENT)) ERR-INVALID-COMMITMENT)
    (map-set identities
      { holder: tx-sender }
      {
        commitment:    commitment,
        registered-at: stacks-block-height,
        updated-at:    stacks-block-height,
        revoked:       false,
        trust-level:   LEVEL-LOW
      }
    )
    (var-set total-identities (+ (var-get total-identities) u1))
    (ok true)
  )
)

;; A holder may update their commitment (e.g. after document renewal or salt rotation).
(define-public (update-commitment (new-commitment (buff 32)))
  (let ((entry (unwrap! (map-get? identities { holder: tx-sender }) ERR-NOT-REGISTERED)))
    (asserts! (not (get revoked entry)) ERR-IDENTITY-REVOKED)
    (asserts! (not (is-eq new-commitment ZERO-COMMITMENT)) ERR-INVALID-COMMITMENT)
    (map-set identities
      { holder: tx-sender }
      (merge entry {
        commitment: new-commitment,
        updated-at: stacks-block-height
      })
    )
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Claim issuance (issuer-only)
;; ---------------------------------------------------------------------------

;; An active issuer attests that a holder possesses a valid government document.
;; doc-hash = Hash(document-number || issuer-salt) -- raw document numbers are
;; never stored on-chain.
;; expires-at is an absolute Stacks block height after which the claim is stale.
(define-public (issue-claim
    (holder       principal)
    (doc-type     uint)
    (doc-hash     (buff 32))
    (expires-at   uint)
    (trust-level  uint)
    (metadata-uri (string-ascii 128)))
  (let (
    (id-entry  (unwrap! (map-get? identities { holder: holder }) ERR-NOT-REGISTERED))
    (claim-id  (+ (var-get total-claims) u1))
  )
    (asserts! (is-active-issuer tx-sender) ERR-NOT-ISSUER)
    (asserts! (not (get revoked id-entry)) ERR-IDENTITY-REVOKED)
    (asserts! (is-valid-doc-type doc-type) ERR-INVALID-DOC-TYPE)
    (asserts! (is-valid-level trust-level) ERR-INVALID-LEVEL)
    (asserts! (> expires-at stacks-block-height) ERR-ZERO-EXPIRY)

    ;; Write the claim
    (map-set claims
      { claim-id: claim-id }
      {
        holder:       holder,
        issuer:       tx-sender,
        doc-type:     doc-type,
        doc-hash:     doc-hash,
        issued-at:    stacks-block-height,
        expires-at:   expires-at,
        revoked:      false,
        trust-level:  trust-level,
        metadata-uri: metadata-uri
      }
    )

    ;; Update the index so callers can look up by holder + doc-type
    (map-set claim-index
      { holder: holder, doc-type: doc-type }
      { claim-id: claim-id }
    )

    ;; Elevate identity trust level if the new claim surpasses the current level
    (if (> trust-level (get trust-level id-entry))
      (map-set identities
        { holder: holder }
        (merge id-entry {
          trust-level: trust-level,
          updated-at:  stacks-block-height
        })
      )
      true
    )

    ;; Increment issuer issued-count
    (match (map-get? issuers { issuer: tx-sender })
      issuer-entry
        (map-set issuers
          { issuer: tx-sender }
          (merge issuer-entry { total-issued: (+ (get total-issued issuer-entry) u1) })
        )
      true
    )

    (var-set total-claims claim-id)
    (ok claim-id)
  )
)

;; ---------------------------------------------------------------------------
;; Claim revocation
;; ---------------------------------------------------------------------------

;; Revoke a specific claim.
;; Callable by: the original issuer, the contract owner, or the holder themselves.
(define-public (revoke-claim
    (claim-id uint)
    (reason   (string-ascii 128)))
  (let ((claim (unwrap! (map-get? claims { claim-id: claim-id }) ERR-CLAIM-NOT-FOUND)))
    (asserts! (not (get revoked claim)) ERR-ALREADY-REVOKED)
    (asserts!
      (or
        (is-owner)
        (is-eq tx-sender (get issuer claim))
        (is-eq tx-sender (get holder claim))
      )
      ERR-NOT-ISSUER
    )
    (map-set claims
      { claim-id: claim-id }
      (merge claim { revoked: true })
    )
    (map-set revocation-log
      { claim-id: claim-id }
      {
        revoked-by: tx-sender,
        revoked-at: stacks-block-height,
        reason:     reason
      }
    )
    (ok true)
  )
)

;; Revoke an entire identity (owner-only -- reserved for court or legal orders).
(define-public (revoke-identity
    (holder principal)
    (reason  (string-ascii 128)))
  (let ((entry (unwrap! (map-get? identities { holder: holder }) ERR-NOT-REGISTERED)))
    (asserts! (is-owner) ERR-NOT-OWNER)
    (asserts! (not (get revoked entry)) ERR-ALREADY-REVOKED)
    (map-set identities
      { holder: holder }
      (merge entry { revoked: true, updated-at: stacks-block-height })
    )
    (map-set identity-revocation-log
      { holder: holder }
      {
        revoked-by: tx-sender,
        revoked-at: stacks-block-height,
        reason:     reason
      }
    )
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Read-only verification functions
;; ---------------------------------------------------------------------------

;; Verify a claim is currently valid (not revoked, not expired, identity active).
;; Returns (ok true) when valid or a descriptive error otherwise.
(define-read-only (verify-claim (claim-id uint))
  (let ((claim (unwrap! (map-get? claims { claim-id: claim-id }) ERR-CLAIM-NOT-FOUND)))
    (let ((id-entry (unwrap! (map-get? identities { holder: (get holder claim) }) ERR-NOT-REGISTERED)))
      (asserts! (not (get revoked id-entry)) ERR-IDENTITY-REVOKED)
      (asserts! (not (get revoked claim))    ERR-CLAIM-REVOKED)
      (asserts! (< stacks-block-height (get expires-at claim)) ERR-CLAIM-EXPIRED)
      (ok true)
    )
  )
)

;; Look up the active claim-id for a given holder and document type, then verify it.
(define-read-only (verify-claim-by-type (holder principal) (doc-type uint))
  (let ((idx (unwrap! (map-get? claim-index { holder: holder, doc-type: doc-type })
                      ERR-CLAIM-NOT-FOUND)))
    (verify-claim (get claim-id idx))
  )
)

;; Get full claim details (for verifiers needing trust-level, issuer, or metadata).
(define-read-only (get-claim (claim-id uint))
  (map-get? claims { claim-id: claim-id })
)

;; Get claim by holder + doc-type
(define-read-only (get-claim-by-type (holder principal) (doc-type uint))
  (match (map-get? claim-index { holder: holder, doc-type: doc-type })
    idx (map-get? claims { claim-id: (get claim-id idx) })
    none
  )
)

;; Get identity record (commitment hash and metadata -- no raw PII)
(define-read-only (get-identity (holder principal))
  (map-get? identities { holder: holder })
)

;; Get issuer record
(define-read-only (get-issuer (issuer principal))
  (map-get? issuers { issuer: issuer })
)

;; Check whether an identity is registered and not revoked
(define-read-only (is-identity-active (holder principal))
  (match (map-get? identities { holder: holder })
    entry (not (get revoked entry))
    false
  )
)

;; Retrieve the revocation log entry for a claim
(define-read-only (get-revocation-log (claim-id uint))
  (map-get? revocation-log { claim-id: claim-id })
)

;; Retrieve the identity revocation log entry for a holder
(define-read-only (get-identity-revocation-log (holder principal))
  (map-get? identity-revocation-log { holder: holder })
)

;; Returns the number of blocks remaining until a claim expires (u0 if already expired).
(define-read-only (blocks-until-expiry (claim-id uint))
  (match (map-get? claims { claim-id: claim-id })
    claim
      (if (> (get expires-at claim) stacks-block-height)
        (- (get expires-at claim) stacks-block-height)
        u0
      )
    u0
  )
)

;; Global statistics
(define-read-only (get-stats)
  {
    total-identities: (var-get total-identities),
    total-claims:     (var-get total-claims),
    total-issuers:    (var-get total-issuers)
  }
)

;; Expose document type constants for off-chain clients
(define-read-only (get-doc-types)
  {
    passport:          DOC-TYPE-PASSPORT,
    national-id:       DOC-TYPE-NATIONAL-ID,
    drivers-license:   DOC-TYPE-DRIVERS-LICENSE,
    residence-permit:  DOC-TYPE-RESIDENCE-PERMIT,
    birth-certificate: DOC-TYPE-BIRTH-CERTIFICATE
  }
)

;; Expose trust level constants for off-chain clients
(define-read-only (get-trust-levels)
  {
    low:    LEVEL-LOW,
    medium: LEVEL-MEDIUM,
    high:   LEVEL-HIGH
  }
)
