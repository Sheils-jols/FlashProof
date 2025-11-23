# FlashProof

A smart contract system that generates legitimacy scores for flash loan users by analyzing usage patterns and preventing derivative attacks on the Stacks blockchain.

## Overview

FlashProof is a Clarity smart contract designed to protect DeFi protocols from malicious flash loan activities. It implements a dynamic scoring system that tracks user behavior, identifies suspicious patterns, and automatically blocks potential attackers. The system provides real-time risk assessment for flash loan requests, helping protocols make informed decisions about loan approvals.

## Features

### Core Functionality
- **Legitimacy Scoring System**: Dynamic score calculation (0-1000) based on user behavior and loan patterns
- **Pattern Analysis**: Detects rapid succession loans, same-block transactions, and unusually large loan requests
- **Derivative Attack Prevention**: Identifies and penalizes coordinated attack patterns with automatic blocking
- **Risk Level Classification**: Four-tier risk assessment (none, low, medium, high) for quick evaluation

### User Management
- **User Registration**: Self-registration system with initial neutral score (500)
- **Profile Tracking**: Comprehensive user profiles including loan history, repayment records, and volume statistics
- **Automatic Blocking**: Users falling below suspicious threshold are automatically blocked

### Administrative Controls
- **Protocol Whitelisting**: Trusted protocols can report failed repayments and attacks
- **Blacklist Management**: Manual and automatic blacklisting of malicious addresses
- **Score Adjustment**: Manual override capability for administrators
- **Contract Pause**: Emergency pause functionality for security incidents

## Technical Specifications

### Blockchain Details
- **Network**: Stacks
- **Language**: Clarity (Version 3)
- **Epoch**: Latest

### Score Thresholds
| Threshold | Value | Description |
|-----------|-------|-------------|
| SCORE-MAX | 1000 | Maximum achievable score |
| SCORE-THRESHOLD-TRUSTED | 700 | Users at or above are considered trusted |
| SCORE-INITIAL | 500 | Starting score for new users |
| SCORE-THRESHOLD-SUSPICIOUS | 300 | Users below are flagged as suspicious |
| SCORE-MIN | 0 | Minimum score |

### Penalty and Bonus Values
| Action | Value | Description |
|--------|-------|-------------|
| SUCCESSFUL-REPAYMENT-BONUS | +10 | Score increase for successful repayment |
| RAPID-SUCCESSION-PENALTY | -50 | Penalty for loans within cooldown period |
| FAILED-REPAYMENT-PENALTY | -100 | Penalty for failed loan repayment |
| DERIVATIVE-ATTACK-PENALTY | -200 | Severe penalty for attack patterns |

### Operational Limits
- **MAX-LOANS-PER-BLOCK**: 3 loans maximum per block per user
- **COOLDOWN-BLOCKS**: 10 blocks between loan requests
- **LARGE-LOAN-THRESHOLD**: 1,000,000,000 microSTX (1000 STX)

### Error Codes
| Code | Constant | Description |
|------|----------|-------------|
| u100 | ERR-NOT-AUTHORIZED | Caller lacks required permissions |
| u101 | ERR-USER-NOT-FOUND | User not registered in system |
| u102 | ERR-INVALID-SCORE | Score value out of valid range |
| u103 | ERR-ALREADY-REGISTERED | User already has a profile |
| u104 | ERR-INVALID-AMOUNT | Invalid loan amount specified |
| u105 | ERR-COOLDOWN-ACTIVE | Too many loans in current block |
| u106 | ERR-SUSPICIOUS-ACTIVITY | User is blocked due to suspicious activity |

## Installation

### Prerequisites
- [Clarinet](https://github.com/hirosystems/clarinet) - Clarity development environment
- [Stacks CLI](https://docs.stacks.co/references/stacks-cli) (for deployment)

### Setup

1. Clone the repository:
```bash
git clone https://github.com/your-org/FlashProof.git
cd FlashProof
```

2. Install dependencies:
```bash
clarinet integrate
```

3. Run tests:
```bash
cd FlashProof_contract
clarinet test
```

4. Start local development console:
```bash
clarinet console
```

## Usage Examples

### User Registration

Register a new user in the FlashProof system:

```clarity
;; Register as a new user
(contract-call? .FlashProof register-user)
;; Returns: (ok true)
```

### Recording Loan Requests

Record a flash loan request (amount in microSTX):

```clarity
;; Record a loan request for 100 STX (100,000,000 microSTX)
(contract-call? .FlashProof record-loan-request u100000000)
;; Returns: (ok <new-score>)
```

### Recording Repayments

Mark a loan as successfully repaid:

```clarity
;; Record successful repayment for loan ID 1
(contract-call? .FlashProof record-repayment u1)
;; Returns: (ok <new-score>)
```

### Checking User Status

```clarity
;; Get user's current score
(contract-call? .FlashProof get-user-score 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)

;; Check if user is trusted
(contract-call? .FlashProof is-user-trusted 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)

;; Get full user profile
(contract-call? .FlashProof get-user-profile 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)

;; Get risk level (0-3)
(contract-call? .FlashProof get-risk-level 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)
```

### Administrative Functions

```clarity
;; Add a protocol to whitelist (owner only)
(contract-call? .FlashProof add-to-whitelist 'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM)

;; Report a derivative attack (owner or whitelisted only)
(contract-call? .FlashProof report-derivative-attack
    'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM
    "Coordinated price manipulation attack")

;; Pause the contract (owner only)
(contract-call? .FlashProof set-paused true)
```

## Contract Functions Documentation

### Public Functions

#### User Functions

| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `register-user` | None | `(response bool uint)` | Register caller as new user with initial score |
| `record-loan-request` | `amount: uint` | `(response uint uint)` | Record a flash loan and update score |
| `record-repayment` | `loan-id: uint` | `(response uint uint)` | Record successful loan repayment |

#### Administrative Functions

| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `record-failed-repayment` | `user: principal, loan-id: uint` | `(response uint uint)` | Record failed repayment (owner/whitelisted) |
| `report-derivative-attack` | `user: principal, reason: string-ascii` | `(response bool uint)` | Report attack pattern and block user |
| `add-to-whitelist` | `protocol: principal` | `(response bool uint)` | Add protocol to trusted whitelist |
| `remove-from-whitelist` | `protocol: principal` | `(response bool uint)` | Remove protocol from whitelist |
| `adjust-user-score` | `user: principal, new-score: uint` | `(response bool uint)` | Manually set user score |
| `unblock-user` | `user: principal` | `(response bool uint)` | Unblock user and reset score |
| `set-paused` | `paused-state: bool` | `(response bool uint)` | Pause or unpause contract |

### Read-Only Functions

| Function | Parameters | Returns | Description |
|----------|------------|---------|-------------|
| `get-user-score` | `user: principal` | `(response uint uint)` | Get user's current legitimacy score |
| `get-user-profile` | `user: principal` | `(optional tuple)` | Get complete user profile |
| `is-user-trusted` | `user: principal` | `bool` | Check if user score >= 700 |
| `is-user-suspicious` | `user: principal` | `bool` | Check if user score < 300 |
| `is-user-blocked` | `user: principal` | `bool` | Check if user is blocked |
| `is-whitelisted` | `protocol: principal` | `bool` | Check if protocol is whitelisted |
| `get-loan-details` | `user: principal, loan-id: uint` | `(optional tuple)` | Get specific loan information |
| `get-user-loan-count` | `user: principal` | `uint` | Get total loans for user |
| `get-contract-stats` | None | `tuple` | Get overall contract statistics |
| `get-blacklist-info` | `user: principal` | `(optional tuple)` | Get blacklist entry details |
| `get-risk-level` | `user: principal` | `uint` | Get risk level (0-3) |

## Deployment Guide

### Testnet Deployment

1. Configure your testnet account in Clarinet.toml

2. Deploy to testnet:
```bash
clarinet deployments generate --testnet
clarinet deployments apply --testnet
```

### Mainnet Deployment

1. Ensure thorough testing on testnet

2. Configure mainnet deployment settings:
```bash
clarinet deployments generate --mainnet
```

3. Review the generated deployment plan

4. Deploy to mainnet:
```bash
clarinet deployments apply --mainnet
```

### Post-Deployment Setup

1. **Whitelist Trusted Protocols**: Add lending protocols that will integrate with FlashProof
```clarity
(contract-call? .FlashProof add-to-whitelist '<protocol-address>)
```

2. **Monitor Contract Stats**: Regularly check system health
```clarity
(contract-call? .FlashProof get-contract-stats)
```

## Integration Guide

### For Lending Protocols

1. Before approving a flash loan, query the user's risk level:
```clarity
(let ((risk (contract-call? .FlashProof get-risk-level user)))
    (if (<= risk u1)
        ;; Proceed with loan
        ;; Deny or require additional collateral
    )
)
```

2. Record loan requests when processing:
```clarity
(contract-call? .FlashProof record-loan-request amount)
```

3. Report repayments or failures:
```clarity
;; On success (called by user)
(contract-call? .FlashProof record-repayment loan-id)

;; On failure (called by protocol)
(contract-call? .FlashProof record-failed-repayment user loan-id)
```

## Security Considerations

### Access Control
- Only the contract owner can modify whitelists and manually adjust scores
- Only whitelisted protocols can report failed repayments and attacks
- Users can only modify their own loan records

### Attack Vectors Mitigated
- **Rapid-fire attacks**: Limited to 3 loans per block with cooldown penalties
- **Large loan manipulation**: Extra penalties for loans exceeding threshold
- **Derivative attacks**: Severe penalties and automatic blocking

### Best Practices
- Integrate FlashProof checks before all flash loan approvals
- Regularly review and update whitelisted protocols
- Monitor `get-contract-stats` for unusual activity
- Use `get-risk-level` for tiered loan approval policies
- Keep the contract owner key secure; consider multi-sig

### Known Limitations
- Score calculation is deterministic and may be gamed by sophisticated attackers
- Historical data is immutable; false positives require manual intervention
- Block-based cooldowns may vary with network congestion

## Data Structures

### User Profile
```clarity
{
    score: uint,                    ;; Current legitimacy score
    total-loans: uint,              ;; Total loans requested
    successful-repayments: uint,    ;; Successful repayment count
    failed-repayments: uint,        ;; Failed repayment count
    last-loan-block: uint,          ;; Block height of last loan
    loans-this-block: uint,         ;; Loans in current block
    total-volume: uint,             ;; Total loan volume in microSTX
    registered-at: uint,            ;; Registration block height
    is-blocked: bool                ;; Block status
}
```

### Loan History Entry
```clarity
{
    amount: uint,          ;; Loan amount in microSTX
    block-height: uint,    ;; Block when loan was requested
    repaid: bool,          ;; Repayment status
    flagged: bool          ;; Whether loan was flagged as suspicious
}
```

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## Support

For questions and support, please open an issue in the GitHub repository.
