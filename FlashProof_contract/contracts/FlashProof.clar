;; title: FlashProof
;; version: 1.0.0
;; summary: Flash loan legitimacy scoring system
;; description: Generates a legitimacy score for flash loan users by analyzing
;;              usage patterns and preventing derivative attacks

;; traits
;;

;; token definitions
;;

;; constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-USER-NOT-FOUND (err u101))
(define-constant ERR-INVALID-SCORE (err u102))
(define-constant ERR-ALREADY-REGISTERED (err u103))
(define-constant ERR-INVALID-AMOUNT (err u104))
(define-constant ERR-COOLDOWN-ACTIVE (err u105))
(define-constant ERR-SUSPICIOUS-ACTIVITY (err u106))

;; Score thresholds
(define-constant SCORE-MIN u0)
(define-constant SCORE-MAX u1000)
(define-constant SCORE-INITIAL u500)
(define-constant SCORE-THRESHOLD-TRUSTED u700)
(define-constant SCORE-THRESHOLD-SUSPICIOUS u300)

;; Pattern analysis constants
(define-constant MAX-LOANS-PER-BLOCK u3)
(define-constant COOLDOWN-BLOCKS u10)
(define-constant LARGE-LOAN-THRESHOLD u1000000000) ;; 1000 STX in microSTX
(define-constant RAPID-SUCCESSION-PENALTY u50)
(define-constant SUCCESSFUL-REPAYMENT-BONUS u10)
(define-constant FAILED-REPAYMENT-PENALTY u100)
(define-constant DERIVATIVE-ATTACK-PENALTY u200)

;; data vars
(define-data-var total-users uint u0)
(define-data-var total-loans-processed uint u0)
(define-data-var blocked-users-count uint u0)
(define-data-var paused bool false)

;; data maps

;; User profile with legitimacy score and usage patterns
(define-map user-profiles
    principal
    {
        score: uint,
        total-loans: uint,
        successful-repayments: uint,
        failed-repayments: uint,
        last-loan-block: uint,
        loans-this-block: uint,
        total-volume: uint,
        registered-at: uint,
        is-blocked: bool
    }
)

;; Track loan history for pattern analysis
(define-map loan-history
    { user: principal, loan-id: uint }
    {
        amount: uint,
        block-height: uint,
        repaid: bool,
        flagged: bool
    }
)

;; Track user's loan count for indexing
(define-map user-loan-count
    principal
    uint
)

;; Whitelist for trusted protocols
(define-map whitelisted-protocols
    principal
    bool
)

;; Blacklist for known attackers
(define-map blacklisted-addresses
    principal
    {
        reason: (string-ascii 100),
        blocked-at: uint
    }
)

;; public functions

;; Register a new user in the system
(define-public (register-user)
    (let
        (
            (caller tx-sender)
        )
        (asserts! (not (var-get paused)) ERR-NOT-AUTHORIZED)
        (asserts! (is-none (map-get? user-profiles caller)) ERR-ALREADY-REGISTERED)

        (map-set user-profiles caller {
            score: SCORE-INITIAL,
            total-loans: u0,
            successful-repayments: u0,
            failed-repayments: u0,
            last-loan-block: u0,
            loans-this-block: u0,
            total-volume: u0,
            registered-at: stacks-block-height,
            is-blocked: false
        })

        (map-set user-loan-count caller u0)
        (var-set total-users (+ (var-get total-users) u1))
        (ok true)
    )
)

;; Record a flash loan request and update score
(define-public (record-loan-request (amount uint))
    (let
        (
            (caller tx-sender)
            (user-data (unwrap! (map-get? user-profiles caller) ERR-USER-NOT-FOUND))
            (current-block stacks-block-height)
            (last-block (get last-loan-block user-data))
            (loans-in-block (if (is-eq current-block last-block)
                               (get loans-this-block user-data)
                               u0))
            (loan-count (default-to u0 (map-get? user-loan-count caller)))
        )
        (asserts! (not (var-get paused)) ERR-NOT-AUTHORIZED)
        (asserts! (not (get is-blocked user-data)) ERR-SUSPICIOUS-ACTIVITY)
        (asserts! (> amount u0) ERR-INVALID-AMOUNT)
        (asserts! (< loans-in-block MAX-LOANS-PER-BLOCK) ERR-COOLDOWN-ACTIVE)

        ;; Check for suspicious patterns
        (let
            (
                (new-score (calculate-loan-request-score
                    (get score user-data)
                    amount
                    current-block
                    last-block
                    loans-in-block))
                (new-loan-id (+ loan-count u1))
            )

            ;; Record the loan
            (map-set loan-history
                { user: caller, loan-id: new-loan-id }
                {
                    amount: amount,
                    block-height: current-block,
                    repaid: false,
                    flagged: (< new-score SCORE-THRESHOLD-SUSPICIOUS)
                }
            )

            ;; Update user profile
            (map-set user-profiles caller
                (merge user-data {
                    score: new-score,
                    total-loans: (+ (get total-loans user-data) u1),
                    last-loan-block: current-block,
                    loans-this-block: (+ loans-in-block u1),
                    total-volume: (+ (get total-volume user-data) amount)
                })
            )

            (map-set user-loan-count caller new-loan-id)
            (var-set total-loans-processed (+ (var-get total-loans-processed) u1))

            (ok new-score)
        )
    )
)

;; Record successful loan repayment
(define-public (record-repayment (loan-id uint))
    (let
        (
            (caller tx-sender)
            (user-data (unwrap! (map-get? user-profiles caller) ERR-USER-NOT-FOUND))
            (loan-data (unwrap! (map-get? loan-history { user: caller, loan-id: loan-id }) ERR-USER-NOT-FOUND))
        )
        (asserts! (not (var-get paused)) ERR-NOT-AUTHORIZED)
        (asserts! (not (get repaid loan-data)) ERR-INVALID-AMOUNT)

        (let
            (
                (new-score (min SCORE-MAX (+ (get score user-data) SUCCESSFUL-REPAYMENT-BONUS)))
            )

            ;; Update loan record
            (map-set loan-history
                { user: caller, loan-id: loan-id }
                (merge loan-data { repaid: true })
            )

            ;; Update user profile with improved score
            (map-set user-profiles caller
                (merge user-data {
                    score: new-score,
                    successful-repayments: (+ (get successful-repayments user-data) u1)
                })
            )

            (ok new-score)
        )
    )
)

;; Record failed repayment (called by protocol or admin)
(define-public (record-failed-repayment (user principal) (loan-id uint))
    (let
        (
            (user-data (unwrap! (map-get? user-profiles user) ERR-USER-NOT-FOUND))
            (loan-data (unwrap! (map-get? loan-history { user: user, loan-id: loan-id }) ERR-USER-NOT-FOUND))
        )
        (asserts! (or (is-eq tx-sender CONTRACT-OWNER)
                     (is-whitelisted tx-sender)) ERR-NOT-AUTHORIZED)

        (let
            (
                (new-score (if (> (get score user-data) FAILED-REPAYMENT-PENALTY)
                              (- (get score user-data) FAILED-REPAYMENT-PENALTY)
                              SCORE-MIN))
                (should-block (< new-score SCORE-THRESHOLD-SUSPICIOUS))
            )

            ;; Update user profile with penalty
            (map-set user-profiles user
                (merge user-data {
                    score: new-score,
                    failed-repayments: (+ (get failed-repayments user-data) u1),
                    is-blocked: should-block
                })
            )

            (if should-block
                (begin
                    (var-set blocked-users-count (+ (var-get blocked-users-count) u1))
                    (ok new-score)
                )
                (ok new-score)
            )
        )
    )
)

;; Report derivative attack pattern
(define-public (report-derivative-attack (user principal) (reason (string-ascii 100)))
    (let
        (
            (user-data (unwrap! (map-get? user-profiles user) ERR-USER-NOT-FOUND))
        )
        (asserts! (or (is-eq tx-sender CONTRACT-OWNER)
                     (is-whitelisted tx-sender)) ERR-NOT-AUTHORIZED)

        (let
            (
                (new-score (if (> (get score user-data) DERIVATIVE-ATTACK-PENALTY)
                              (- (get score user-data) DERIVATIVE-ATTACK-PENALTY)
                              SCORE-MIN))
            )

            ;; Update user profile with severe penalty
            (map-set user-profiles user
                (merge user-data {
                    score: new-score,
                    is-blocked: true
                })
            )

            ;; Add to blacklist
            (map-set blacklisted-addresses user {
                reason: reason,
                blocked-at: stacks-block-height
            })

            (var-set blocked-users-count (+ (var-get blocked-users-count) u1))
            (ok true)
        )
    )
)

;; Admin: Add protocol to whitelist
(define-public (add-to-whitelist (protocol principal))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (map-set whitelisted-protocols protocol true)
        (ok true)
    )
)

;; Admin: Remove protocol from whitelist
(define-public (remove-from-whitelist (protocol principal))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (map-delete whitelisted-protocols protocol)
        (ok true)
    )
)

;; Admin: Manually adjust user score
(define-public (adjust-user-score (user principal) (new-score uint))
    (let
        (
            (user-data (unwrap! (map-get? user-profiles user) ERR-USER-NOT-FOUND))
        )
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (asserts! (<= new-score SCORE-MAX) ERR-INVALID-SCORE)

        (map-set user-profiles user
            (merge user-data { score: new-score })
        )
        (ok true)
    )
)

;; Admin: Unblock user
(define-public (unblock-user (user principal))
    (let
        (
            (user-data (unwrap! (map-get? user-profiles user) ERR-USER-NOT-FOUND))
        )
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)

        (map-set user-profiles user
            (merge user-data {
                is-blocked: false,
                score: SCORE-THRESHOLD-SUSPICIOUS
            })
        )
        (map-delete blacklisted-addresses user)
        (var-set blocked-users-count (- (var-get blocked-users-count) u1))
        (ok true)
    )
)

;; Admin: Pause/unpause contract
(define-public (set-paused (paused-state bool))
    (begin
        (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
        (var-set paused paused-state)
        (ok true)
    )
)

;; read only functions

;; Get user's legitimacy score
(define-read-only (get-user-score (user principal))
    (match (map-get? user-profiles user)
        profile (ok (get score profile))
        ERR-USER-NOT-FOUND
    )
)

;; Get full user profile
(define-read-only (get-user-profile (user principal))
    (map-get? user-profiles user)
)

;; Check if user is trusted (high score)
(define-read-only (is-user-trusted (user principal))
    (match (map-get? user-profiles user)
        profile (>= (get score profile) SCORE-THRESHOLD-TRUSTED)
        false
    )
)

;; Check if user is suspicious (low score)
(define-read-only (is-user-suspicious (user principal))
    (match (map-get? user-profiles user)
        profile (< (get score profile) SCORE-THRESHOLD-SUSPICIOUS)
        false
    )
)

;; Check if user is blocked
(define-read-only (is-user-blocked (user principal))
    (match (map-get? user-profiles user)
        profile (get is-blocked profile)
        false
    )
)

;; Check if protocol is whitelisted
(define-read-only (is-whitelisted (protocol principal))
    (default-to false (map-get? whitelisted-protocols protocol))
)

;; Get loan details
(define-read-only (get-loan-details (user principal) (loan-id uint))
    (map-get? loan-history { user: user, loan-id: loan-id })
)

;; Get user's total loan count
(define-read-only (get-user-loan-count (user principal))
    (default-to u0 (map-get? user-loan-count user))
)

;; Get contract statistics
(define-read-only (get-contract-stats)
    {
        total-users: (var-get total-users),
        total-loans: (var-get total-loans-processed),
        blocked-users: (var-get blocked-users-count),
        is-paused: (var-get paused)
    }
)

;; Get blacklist info for user
(define-read-only (get-blacklist-info (user principal))
    (map-get? blacklisted-addresses user)
)

;; Calculate risk level (0-3: none, low, medium, high)
(define-read-only (get-risk-level (user principal))
    (match (map-get? user-profiles user)
        profile
            (let ((score (get score profile)))
                (if (>= score SCORE-THRESHOLD-TRUSTED)
                    u0  ;; No risk
                    (if (>= score SCORE-INITIAL)
                        u1  ;; Low risk
                        (if (>= score SCORE-THRESHOLD-SUSPICIOUS)
                            u2  ;; Medium risk
                            u3  ;; High risk
                        )
                    )
                )
            )
        u3  ;; Unknown user = high risk
    )
)

;; private functions

;; Calculate score adjustment for loan request
(define-private (calculate-loan-request-score
    (current-score uint)
    (amount uint)
    (current-block uint)
    (last-block uint)
    (loans-in-block uint))
    (let
        (
            ;; Penalty for rapid succession loans
            (rapid-penalty (if (and (> last-block u0)
                                   (< (- current-block last-block) COOLDOWN-BLOCKS))
                              RAPID-SUCCESSION-PENALTY
                              u0))
            ;; Additional penalty for multiple loans in same block
            (same-block-penalty (* loans-in-block u20))
            ;; Penalty for very large loans
            (large-loan-penalty (if (> amount LARGE-LOAN-THRESHOLD) u30 u0))
            ;; Total penalty
            (total-penalty (+ rapid-penalty (+ same-block-penalty large-loan-penalty)))
        )
        ;; Return adjusted score (minimum 0)
        (if (> current-score total-penalty)
            (- current-score total-penalty)
            SCORE-MIN
        )
    )
)

;; Helper to get minimum of two uints
(define-private (min (a uint) (b uint))
    (if (<= a b) a b)
)
