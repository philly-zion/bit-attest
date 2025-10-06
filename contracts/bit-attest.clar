;; Title: BitAttest
;;
;; Summary:
;; A decentralized attestation protocol that leverages Bitcoin's security model
;; to create unforgeable proofs of document existence. BitAttest allows users to
;; anchor cryptographic fingerprints on Bitcoin's blockchain via Stacks, enabling
;; tamper-proof verification while maintaining complete content privacy-perfect
;; for intellectual property protection, compliance auditing, and legal evidence.
;;
;; Description:
;; BitAttest transforms Bitcoin into a global notary service where any digital
;; asset can receive a permanent, verifiable timestamp without exposing sensitive
;; information. By storing SHA-256 hashes on Stacks' settlement layer, which
;; inherits Bitcoin's proof-of-work security, the protocol creates cryptographic
;; evidence that withstands both technical and legal challenges. Each attestation
;; establishes a verifiable chain of custody between originators and recipients,
;; proving document existence at a specific block height with mathematical certainty.
;; The zero-knowledge architecture means verification never requires revealing the
;; underlying content-stakeholders can independently confirm authenticity using
;; only the hash, making BitAttest ideal for patent disputes, whistleblower
;; protection, contract validation, and regulatory compliance where privacy and
;; proof must coexist. Unlike traditional notaries, BitAttest operates trustlessly:
;; no central authority, no recurring fees, and no expiration dates.
;;
;; TL;DR:
;; Turn Bitcoin into your permanent notary. Hash any document, anchor it to
;; Bitcoin through Stacks, receive cryptographic proof that lasts forever.
;; Verify authenticity anytime without revealing content-ideal for IP protection,
;; compliance, and legal evidence.
;;

;; ERROR CODES

(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_INVALID_MESSAGE (err u101))
(define-constant ERR_MESSAGE_NOT_FOUND (err u102))
(define-constant ERR_INVALID_HASH (err u103))
(define-constant ERR_INVALID_RECIPIENT (err u104))
(define-constant ERR_INVALID_VERSION (err u105))
(define-constant ERR_SELF_ATTESTATION (err u106))

;; CONSTANTS

(define-constant CONTRACT_OWNER tx-sender)
(define-constant NULL_ADDRESS 'SP000000000000000000002Q6VF78)

;; DATA STORAGE

(define-data-var total-attestations uint u0)
(define-data-var protocol-version uint u1)

;; Primary attestation ledger - stores cryptographic proofs with full metadata
(define-map attestations
  { attestation-id: uint }
  {
    originator: principal,
    recipient: principal,
    content-hash: (buff 32),
    timestamp: uint,
    block-height: uint,
    verification-status: bool
  }
)

;; User activity tracker - maintains attestation counts per principal
(define-map user-attestation-count
  { user: principal }
  { count: uint }
)

;; Hash registry - enables reverse lookups and verification audit trails
(define-map hash-verification-registry
  { content-hash: (buff 32) }
  { 
    attestation-id: uint,
    verification-attempts: uint
  }
)

;; PRIVATE UTILITIES

(define-private (is-valid-hash (hash (buff 32)))
  (> (len hash) u0)
)

(define-private (is-valid-principal (user principal))
  (not (is-eq user NULL_ADDRESS))
)

(define-private (increment-attestation-count (user principal))
  (let 
    (
      (current-count (default-to u0 
        (get count (map-get? user-attestation-count { user: user }))
      ))
    )
    (map-set user-attestation-count 
      { user: user }
      { count: (+ current-count u1) }
    )
  )
)

;; CORE PROTOCOL FUNCTIONS

;; Creates a permanent attestation record secured by Bitcoin's consensus
;; 
;; @desc: Generates an immutable attestation by anchoring a SHA-256 hash to
;;        Bitcoin's blockchain through Stacks. The hash serves as a cryptographic
;;        fingerprint proving document existence at a specific block height
;;        without revealing actual content. Establishes verifiable chain of
;;        custody between originator and recipient.
;;
;; @param recipient: Principal receiving the attestation (must differ from sender)
;; @param content-hash: 32-byte SHA-256 digest of the content being attested
;; 
;; @returns: (response uint uint) - Unique attestation ID on success, error otherwise
;;
;; Security: Prevents self-attestation, validates hash and recipient integrity
(define-public (create-attestation 
  (recipient principal) 
  (content-hash (buff 32))
)
  (let 
    (
      (attestation-id (+ (var-get total-attestations) u1))
      (current-block stacks-block-height)
    )
    ;; Input validation
    (asserts! (is-valid-principal recipient) ERR_INVALID_RECIPIENT)
    (asserts! (is-valid-hash content-hash) ERR_INVALID_HASH)
    (asserts! (not (is-eq tx-sender recipient)) ERR_SELF_ATTESTATION)
    
    ;; Store attestation record
    (map-set attestations
      { attestation-id: attestation-id }
      {
        originator: tx-sender,
        recipient: recipient,
        content-hash: content-hash,
        timestamp: current-block,
        block-height: current-block,
        verification-status: false
      }
    )
    
    ;; Create hash index for reverse lookups
    (map-set hash-verification-registry
      { content-hash: content-hash }
      {
        attestation-id: attestation-id,
        verification-attempts: u1
      }
    )
    
    ;; Update protocol state
    (var-set total-attestations attestation-id)
    (increment-attestation-count tx-sender)
    
    (ok attestation-id)
  )
)

;; Performs zero-knowledge verification of content authenticity
;;
;; @desc: Validates that a provided hash matches the on-chain attestation record,
;;        confirming document integrity without accessing the original content.
;;        Updates verification status and increments the audit counter. This
;;        cryptographic comparison proves authenticity while preserving privacy.
;;
;; @param attestation-id: Unique identifier of the target attestation
;; @param provided-hash: Hash to verify against stored record
;;
;; @returns: (response bool uint) - true if hashes match, false otherwise, error on failure
;;
;; Security: Validates attestation existence and hash format before comparison
(define-public (verify-attestation 
  (attestation-id uint) 
  (provided-hash (buff 32))
)
  (let 
    (
      (attestation-record (unwrap! 
        (map-get? attestations { attestation-id: attestation-id }) 
        ERR_MESSAGE_NOT_FOUND
      ))
      (stored-hash (get content-hash attestation-record))
    )
    ;; Input validation
    (asserts! (is-valid-hash provided-hash) ERR_INVALID_HASH)
    (asserts! (> attestation-id u0) ERR_INVALID_MESSAGE)
    
    (if (is-eq stored-hash provided-hash)
      (begin
        ;; Update verification status
        (map-set attestations
          { attestation-id: attestation-id }
          (merge attestation-record { verification-status: true })
        )
        
        ;; Increment verification audit counter
        (let 
          (
            (registry-entry (default-to 
              { attestation-id: u0, verification-attempts: u0 } 
              (map-get? hash-verification-registry { content-hash: provided-hash })
            ))
          )
          (map-set hash-verification-registry
            { content-hash: provided-hash }
            {
              attestation-id: attestation-id,
              verification-attempts: (+ (get verification-attempts registry-entry) u1)
            }
          )
        )
        (ok true)
      )
      (ok false)
    )
  )
)

;; READ-ONLY QUERIES

;; Retrieves complete attestation record with all metadata
;;
;; @param attestation-id: Target attestation identifier
;; @returns: Full attestation data structure or none if not found
(define-read-only (get-attestation-info (attestation-id uint))
  (begin
    (asserts! (> attestation-id u0) ERR_INVALID_MESSAGE)
    (ok (map-get? attestations { attestation-id: attestation-id }))
  )
)

;; Returns total number of attestations created by a specific user
;;
;; @param user: Principal to query
;; @returns: Count of attestations originated by the user
(define-read-only (get-user-attestation-count (user principal))
  (begin
    (asserts! (is-valid-principal user) ERR_INVALID_RECIPIENT)
    (ok (default-to u0 
      (get count (map-get? user-attestation-count { user: user }))
    ))
  )
)

;; Returns global attestation counter across all users
;;
;; @returns: Total attestations created since protocol deployment
(define-read-only (get-total-attestations)
  (ok (var-get total-attestations))
)

;; Returns current protocol version for compatibility checking
;;
;; @returns: Semantic version number
(define-read-only (get-protocol-version)
  (ok (var-get protocol-version))
)

;; Checks if a hash has been registered in the attestation system
;;
;; @param hash: 32-byte SHA-256 digest to check
;; @returns: true if hash exists in registry, false otherwise
(define-read-only (hash-exists (hash (buff 32)))
  (begin
    (asserts! (is-valid-hash hash) ERR_INVALID_HASH)
    (ok (is-some (map-get? hash-verification-registry { content-hash: hash })))
  )
)

;; Retrieves total verification attempts for a specific hash
;;
;; @param hash: Content hash to query
;; @returns: Number of times this hash has been verified
(define-read-only (get-verification-attempts (hash (buff 32)))
  (begin
    (asserts! (is-valid-hash hash) ERR_INVALID_HASH)
    (ok (default-to u0 
      (get verification-attempts 
        (map-get? hash-verification-registry { content-hash: hash })
      )
    ))
  )
)

;; ADMINISTRATIVE FUNCTIONS

;; Updates protocol version (restricted to contract owner)
;;
;; @param new-version: New semantic version number
;; @returns: Success status or authorization error
;;
;; Security: Owner-only access, requires version increment to prevent downgrade
(define-public (update-protocol-version (new-version uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (> new-version (var-get protocol-version)) ERR_INVALID_VERSION)
    (var-set protocol-version new-version)
    (ok true)
  )
)