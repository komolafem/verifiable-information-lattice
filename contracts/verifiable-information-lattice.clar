;; verifiable-information-lattice
;;
;; Distributed information management protocol on Stacks blockchain
;; Provides authenticated access control for digital assets with cryptographic verification
;; Supports multi-tier authorization and granular permission management

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Configuration Constants and Error Management
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Authorization Error Definitions
(define-constant UNAUTHORIZED_ENTITY_ERROR (err u300))
(define-constant INVALID_CREDENTIALS_ERROR (err u306))
(define-constant PERMISSION_DENIED_ERROR (err u308))
(define-constant INVALID_METADATA_ERROR (err u307))

;; Data Structure Error Definitions
(define-constant INVALID_SIZE_PARAMETERS (err u304))
(define-constant ENTITY_NOT_FOUND (err u301))
(define-constant DUPLICATE_ENTITY_ERROR (err u302))
(define-constant MALFORMED_IDENTIFIER (err u303))
(define-constant AUTHENTICATION_FAILURE (err u305))

;; System Configuration
(define-constant vault-administrator tx-sender)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Primary Data Architecture
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Entity Access Management Registry
(define-map access-control-matrix
  { entity-key: uint, accessor-principal: principal }
  { granted-access: bool }
)

;; Global Entity Counter Variable
(define-data-var total-entity-count uint u0)

;; Principal Entity Storage Schema
(define-map digital-asset-repository
  { entity-key: uint }
  {
    entity-label: (string-ascii 64),
    authority-principal: principal,
    content-size: uint,
    genesis-block: uint,
    descriptive-metadata: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Internal Validation Functions
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Category Tag Collection Validator
(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-single-tag tag-list)) (len tag-list))
  )
)

;; Entity Presence Checker
(define-private (entity-record-exists? (entity-key uint))
  (is-some (map-get? digital-asset-repository { entity-key: entity-key }))
)

;; Authority Verification Function
(define-private (verify-entity-authority? (entity-key uint) (authority-check principal))
  (match (map-get? digital-asset-repository { entity-key: entity-key })
    entity-record (is-eq (get authority-principal entity-record) authority-check)
    false
  )
)

;; Content Size Retrieval Utility
(define-private (fetch-entity-size (entity-key uint))
  (default-to u0
    (get content-size
      (map-get? digital-asset-repository { entity-key: entity-key })
    )
  )
)

;; Individual Tag Validation Function
(define-private (validate-single-tag (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Public Entity Management Interface
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; Entity Attribute Modification Function
(define-public (update-entity-attributes 
  (target-entity-key uint)
  (updated-label (string-ascii 64))
  (updated-size uint)
  (updated-metadata (string-ascii 128))
  (updated-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entity (unwrap! (map-get? digital-asset-repository { entity-key: target-entity-key }) ENTITY_NOT_FOUND))
    )
    ;; Permission and data validation sequence
    (asserts! (entity-record-exists? target-entity-key) ENTITY_NOT_FOUND)
    (asserts! (is-eq (get authority-principal current-entity) tx-sender) AUTHENTICATION_FAILURE)

    (asserts! (> (len updated-label) u0) MALFORMED_IDENTIFIER)
    (asserts! (< (len updated-label) u65) MALFORMED_IDENTIFIER)

    (asserts! (> updated-size u0) INVALID_SIZE_PARAMETERS)
    (asserts! (< updated-size u1000000000) INVALID_SIZE_PARAMETERS)

    (asserts! (> (len updated-metadata) u0) MALFORMED_IDENTIFIER)
    (asserts! (< (len updated-metadata) u129) MALFORMED_IDENTIFIER)

    (asserts! (validate-tag-collection updated-tags) INVALID_METADATA_ERROR)

    ;; Execute entity update operation
    (map-set digital-asset-repository
      { entity-key: target-entity-key }
      (merge current-entity { 
        entity-label: updated-label, 
        content-size: updated-size, 
        descriptive-metadata: updated-metadata, 
        category-tags: updated-tags 
      })
    )
    (ok true)
  )
)

;; New Entity Registration Function
(define-public (create-digital-entity 
  (entity-label (string-ascii 64))
  (content-size uint)
  (descriptive-metadata (string-ascii 128))
  (category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-entity-key (+ (var-get total-entity-count) u1))
    )
    ;; Comprehensive input validation
    (asserts! (> (len entity-label) u0) MALFORMED_IDENTIFIER)
    (asserts! (< (len entity-label) u65) MALFORMED_IDENTIFIER)

    (asserts! (> content-size u0) INVALID_SIZE_PARAMETERS)
    (asserts! (< content-size u1000000000) INVALID_SIZE_PARAMETERS)

    (asserts! (> (len descriptive-metadata) u0) MALFORMED_IDENTIFIER)
    (asserts! (< (len descriptive-metadata) u129) MALFORMED_IDENTIFIER)

    (asserts! (validate-tag-collection category-tags) INVALID_METADATA_ERROR)

    ;; Create new entity record
    (map-insert digital-asset-repository
      { entity-key: new-entity-key }
      {
        entity-label: entity-label,
        authority-principal: tx-sender,
        content-size: content-size,
        genesis-block: block-height,
        descriptive-metadata: descriptive-metadata,
        category-tags: category-tags
      }
    )

    ;; Establish creator access permissions
    (map-insert access-control-matrix
      { entity-key: new-entity-key, accessor-principal: tx-sender }
      { granted-access: true }
    )

    ;; Update global entity counter
    (var-set total-entity-count new-entity-key)
    (ok new-entity-key)
  )
)

;; Authority Transfer Function
(define-public (transfer-entity-authority (target-entity-key uint) (new-authority-principal principal))
  (let
    (
      (current-entity (unwrap! (map-get? digital-asset-repository { entity-key: target-entity-key }) ENTITY_NOT_FOUND))
    )
    ;; Authorization validation
    (asserts! (entity-record-exists? target-entity-key) ENTITY_NOT_FOUND)
    (asserts! (is-eq (get authority-principal current-entity) tx-sender) AUTHENTICATION_FAILURE)

    ;; Execute authority transfer
    (map-set digital-asset-repository
      { entity-key: target-entity-key }
      (merge current-entity { authority-principal: new-authority-principal })
    )
    (ok true)
  )
)

;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;
;; Public Data Query Interface
;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;

;; System Statistics Retrieval
(define-public (fetch-total-entities)
  (ok (var-get total-entity-count))
)

;; Entity Category Tags Retrieval
(define-public (get-entity-categories (entity-key uint))
  (let
    (
      (entity-record (unwrap! (map-get? digital-asset-repository { entity-key: entity-key }) ENTITY_NOT_FOUND))
    )
    (ok (get category-tags entity-record))
  )
)

;; Entity Authority Retrieval
(define-public (get-entity-authority (entity-key uint))
  (let
    (
      (entity-record (unwrap! (map-get? digital-asset-repository { entity-key: entity-key }) ENTITY_NOT_FOUND))
    )
    (ok (get authority-principal entity-record))
  )
)

;; Entity Genesis Block Retrieval
(define-public (get-entity-genesis-block (entity-key uint))
  (let
    (
      (entity-record (unwrap! (map-get? digital-asset-repository { entity-key: entity-key }) ENTITY_NOT_FOUND))
    )
    (ok (get genesis-block entity-record))
  )
)

;; Entity Content Size Retrieval
(define-public (get-entity-content-size (entity-key uint))
  (let
    (
      (entity-record (unwrap! (map-get? digital-asset-repository { entity-key: entity-key }) ENTITY_NOT_FOUND))
    )
    (ok (get content-size entity-record))
  )
)

;; Entity Metadata Retrieval
(define-public (get-entity-metadata (entity-key uint))
  (let
    (
      (entity-record (unwrap! (map-get? digital-asset-repository { entity-key: entity-key }) ENTITY_NOT_FOUND))
    )
    (ok (get descriptive-metadata entity-record))
  )
)

;; Access Permission Verification
(define-public (check-access-permission (entity-key uint) (accessor-principal principal))
  (let
    (
      (access-record (unwrap! (map-get? access-control-matrix { entity-key: entity-key, accessor-principal: accessor-principal }) PERMISSION_DENIED_ERROR))
    )
    (ok (get granted-access access-record))
  )
)

