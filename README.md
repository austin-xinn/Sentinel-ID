# Sentinel-ID

Sovereign identity and passport validation — government-issued documents verified on-chain without exposing raw personal data.

Sentinel-ID is a Clarity smart contract deployed on the Stacks blockchain that enables privacy-preserving identity verification. Identity holders register cryptographic commitment hashes derived from their personal data rather than the data itself. Authorised government oracles and attester nodes endorse holders by issuing document-type claims. Third-party verifiers can confirm claim validity on-chain without ever accessing the underlying document.

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Features](#features)
- [Document Types](#document-types)
- [Trust Levels](#trust-levels)
- [Error Codes](#error-codes)
- [Contract Functions](#contract-functions)
  - [Issuer Management](#issuer-management)
  - [Identity Registration](#identity-registration)
  - [Claim Issuance](#claim-issuance)
  - [Claim and Identity Revocation](#claim-and-identity-revocation)
  - [Read-Only Verification](#read-only-verification)
- [Data Structures](#data-structures)
- [Privacy Model](#privacy-model)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Usage Examples](#usage-examples)
- [Security Considerations](#security-considerations)

---

## Architecture Overview

```
Contract Owner
    |
    |-- registers/deactivates Issuers
    |-- revokes Identities (legal/court order)

Issuers (Government Oracles / Attester Nodes)
    |
    |-- attest Claims on Identity holders
    |-- revoke Claims they previously issued

Identity Holders
    |
    |-- register a commitment hash (Hash(PII || salt))
    |-- update their commitment on renewal or salt rotation
    |-- self-revoke their own claims

Verifiers (read-only)
    |
    |-- verify-claim / verify-claim-by-type
    |-- get-claim / get-claim-by-type
    |-- is-identity-active
```

The contract never stores raw personally identifiable information (PII). Every sensitive value is replaced by a cryptographic hash computed entirely off-chain before the transaction is submitted.

---

## Features

- **Commitment-based identity registration** — holders submit `Hash(PII || salt)` so no personal data lives on-chain.
- **Authorised issuer registry** — only the contract owner can add, deactivate, or reactivate trusted government oracles and attester nodes.
- **Document-type claims** — issuers attest individual document types (passport, national ID, driver's licence, residence permit, birth certificate) independently.
- **Block-height expiry** — every claim carries an absolute Stacks block height after which it is considered stale, enabling automatic time-bounding without extra transactions.
- **Three-tier trust levels** — Low (self-declared), Medium (single-issuer attested), High (multi-issuer or biometric-backed). Issuing a higher-level claim automatically elevates the holder's identity trust level.
- **Privacy-preserving verification** — verifiers call read-only functions that return a boolean result without exposing any document numbers or personal data.
- **Layered revocation** — individual claims can be revoked by the original issuer, the contract owner, or the holder. Entire identities can be revoked by the contract owner (reserved for legal orders). All revocations are logged with a timestamp and reason string.
- **Audit trail** — dedicated `revocation-log` and `identity-revocation-log` maps provide an immutable record of who revoked what and why.
- **Global statistics** — `get-stats` exposes total identity, claim, and issuer counts for analytics and off-chain indexing.
- **Off-chain client helpers** — `get-doc-types` and `get-trust-levels` expose encoded constants so clients never need to hard-code magic numbers.

---

## Document Types

| Constant | Value | Description |
|---|---|---|
| `DOC-TYPE-PASSPORT` | `u1` | International travel passport |
| `DOC-TYPE-NATIONAL-ID` | `u2` | Government-issued national identity card |
| `DOC-TYPE-DRIVERS-LICENSE` | `u3` | Driver's licence |
| `DOC-TYPE-RESIDENCE-PERMIT` | `u4` | Residency or visa permit |
| `DOC-TYPE-BIRTH-CERTIFICATE` | `u5` | Birth certificate |

---

## Trust Levels

| Constant | Value | Meaning |
|---|---|---|
| `LEVEL-LOW` | `u1` | Self-declared — holder registered a commitment with no issuer attestation |
| `LEVEL-MEDIUM` | `u2` | Single-issuer attested — one trusted authority has endorsed the holder |
| `LEVEL-HIGH` | `u3` | Multi-issuer attested or biometric-backed — highest assurance |

When an issuer issues a claim with a trust level higher than the holder's current identity trust level, the identity record is automatically upgraded.

---

## Error Codes

| Code | Constant | Description |
|---|---|---|
| `u100` | `ERR-NOT-OWNER` | Caller is not the contract owner |
| `u101` | `ERR-NOT-ISSUER` | Caller is not an active issuer |
| `u102` | `ERR-ALREADY-REGISTERED` | Identity already exists for this principal |
| `u103` | `ERR-NOT-REGISTERED` | No identity record found for this principal |
| `u104` | `ERR-IDENTITY-REVOKED` | The identity has been revoked |
| `u105` | `ERR-CLAIM-NOT-FOUND` | No claim exists for the given ID or index |
| `u106` | `ERR-CLAIM-EXPIRED` | The claim has passed its expiry block height |
| `u107` | `ERR-CLAIM-REVOKED` | The claim has been revoked |
| `u108` | `ERR-INVALID-COMMITMENT` | Commitment is the zero sentinel value |
| `u109` | `ERR-INVALID-DOC-TYPE` | Document type is not one of the five recognised values |
| `u110` | `ERR-ISSUER-ALREADY-EXISTS` | An issuer record already exists for this principal |
| `u111` | `ERR-ISSUER-NOT-FOUND` | No issuer record found for this principal |
| `u112` | `ERR-ZERO-EXPIRY` | Expiry block height is not in the future |
| `u113` | `ERR-ALREADY-REVOKED` | The claim or identity is already in a revoked state |
| `u114` | `ERR-INVALID-LEVEL` | Trust level is not one of the three recognised values |

---

## Contract Functions

### Issuer Management

All issuer management functions are restricted to the **contract owner** (`CONTRACT-OWNER`, set to `tx-sender` at deployment time).

---

#### `register-issuer`

```
(define-public (register-issuer (issuer principal) (name (string-ascii 64))))
```

Adds a new trusted issuer to the registry with `active: true`.

| Parameter | Type | Description |
|---|---|---|
| `issuer` | `principal` | Stacks address of the issuer node |
| `name` | `string-ascii 64` | Human-readable name for the issuer (e.g. `"UK Home Office"`) |

Returns `(ok true)` on success. Fails with `ERR-NOT-OWNER` if the caller is not the contract owner, or `ERR-ISSUER-ALREADY-EXISTS` if a record for that principal already exists.

---

#### `deactivate-issuer`

```
(define-public (deactivate-issuer (issuer principal)))
```

Sets `active: false` for an existing issuer. The issuer can no longer create new claims but existing claims are unaffected.

| Parameter | Type | Description |
|---|---|---|
| `issuer` | `principal` | Stacks address of the issuer to deactivate |

Returns `(ok true)` on success. Fails with `ERR-NOT-OWNER` or `ERR-ISSUER-NOT-FOUND`.

---

#### `reactivate-issuer`

```
(define-public (reactivate-issuer (issuer principal)))
```

Restores `active: true` for a previously deactivated issuer.

| Parameter | Type | Description |
|---|---|---|
| `issuer` | `principal` | Stacks address of the issuer to reactivate |

Returns `(ok true)` on success. Fails with `ERR-NOT-OWNER` or `ERR-ISSUER-NOT-FOUND`.

---

### Identity Registration

---

#### `register-identity`

```
(define-public (register-identity (commitment (buff 32))))
```

Registers the caller's identity on-chain using a 32-byte commitment hash. The commitment must be computed off-chain as `SHA-256(PII || secret-salt)`. The contract stores only the hash.

| Parameter | Type | Description |
|---|---|---|
| `commitment` | `buff 32` | `SHA-256(personal-data-bytes || salt-bytes)` computed off-chain |

Returns `(ok true)` on success. The new identity is created with `trust-level: LEVEL-LOW` and `revoked: false`.

Fails with:
- `ERR-ALREADY-REGISTERED` — this principal already has an identity record.
- `ERR-INVALID-COMMITMENT` — the commitment is the 32-byte zero value.

---

#### `update-commitment`

```
(define-public (update-commitment (new-commitment (buff 32))))
```

Allows a holder to replace their stored commitment hash, for example after a document renewal or a deliberate salt rotation. The identity must not be revoked.

| Parameter | Type | Description |
|---|---|---|
| `new-commitment` | `buff 32` | Replacement commitment hash |

Returns `(ok true)` on success. Fails with `ERR-NOT-REGISTERED`, `ERR-IDENTITY-REVOKED`, or `ERR-INVALID-COMMITMENT`.

---

### Claim Issuance

---

#### `issue-claim`

```
(define-public (issue-claim
    (holder       principal)
    (doc-type     uint)
    (doc-hash     (buff 32))
    (expires-at   uint)
    (trust-level  uint)
    (metadata-uri (string-ascii 128))))
```

Called by an active issuer to attest that `holder` possesses a valid government document of the given type. The `doc-hash` is `SHA-256(document-number || issuer-salt)` — the raw document number is never stored.

| Parameter | Type | Description |
|---|---|---|
| `holder` | `principal` | Stacks address of the identity holder being attested |
| `doc-type` | `uint` | One of the five `DOC-TYPE-*` constants |
| `doc-hash` | `buff 32` | `SHA-256(document-number \|\| issuer-salt)` computed off-chain |
| `expires-at` | `uint` | Absolute Stacks block height after which the claim is stale |
| `trust-level` | `uint` | One of `LEVEL-LOW`, `LEVEL-MEDIUM`, or `LEVEL-HIGH` |
| `metadata-uri` | `string-ascii 128` | Optional URI pointing to off-chain metadata (pass an empty string if unused) |

Returns `(ok claim-id)` where `claim-id` is the auto-incremented integer identifier for the new claim.

The function also:
- Updates the `claim-index` map so the latest claim for a `(holder, doc-type)` pair is always retrievable by type.
- Elevates the holder's `trust-level` in the identity record if the new claim's level is higher.
- Increments `total-issued` on the issuer record.

Fails with `ERR-NOT-ISSUER`, `ERR-NOT-REGISTERED`, `ERR-IDENTITY-REVOKED`, `ERR-INVALID-DOC-TYPE`, `ERR-INVALID-LEVEL`, or `ERR-ZERO-EXPIRY`.

---

### Claim and Identity Revocation

---

#### `revoke-claim`

```
(define-public (revoke-claim (claim-id uint) (reason (string-ascii 128))))
```

Marks a claim as revoked and writes an entry to the `revocation-log`.

Callable by the **original issuer**, the **contract owner**, or the **holder** of the claim.

| Parameter | Type | Description |
|---|---|---|
| `claim-id` | `uint` | Identifier of the claim to revoke |
| `reason` | `string-ascii 128` | Human-readable reason for revocation (stored in the audit log) |

Returns `(ok true)` on success. Fails with `ERR-CLAIM-NOT-FOUND`, `ERR-ALREADY-REVOKED`, or `ERR-NOT-ISSUER` (used here as a general authorisation error when none of the three permitted callers match).

---

#### `revoke-identity`

```
(define-public (revoke-identity (holder principal) (reason (string-ascii 128))))
```

Revokes an entire identity record. This is an owner-only action reserved for legal or court orders. Individual claims belonging to the identity are not automatically revoked, but `verify-claim` and `verify-claim-by-type` will return `ERR-IDENTITY-REVOKED` for any claim whose holder's identity is revoked.

| Parameter | Type | Description |
|---|---|---|
| `holder` | `principal` | Stacks address of the identity to revoke |
| `reason` | `string-ascii 128` | Human-readable reason stored in the audit log |

Returns `(ok true)` on success. Fails with `ERR-NOT-OWNER`, `ERR-NOT-REGISTERED`, or `ERR-ALREADY-REVOKED`.

---

### Read-Only Verification

All functions in this section are `define-read-only` and cost no STX to call directly (though they consume read bandwidth inside a transaction).

---

#### `verify-claim`

```
(define-read-only (verify-claim (claim-id uint)))
```

Returns `(ok true)` if the claim is valid — the identity is not revoked, the claim is not revoked, and `stacks-block-height` is less than `expires-at`. Returns a descriptive error otherwise.

| Parameter | Type | Description |
|---|---|---|
| `claim-id` | `uint` | Identifier of the claim to verify |

Possible error responses: `ERR-CLAIM-NOT-FOUND`, `ERR-NOT-REGISTERED`, `ERR-IDENTITY-REVOKED`, `ERR-CLAIM-REVOKED`, `ERR-CLAIM-EXPIRED`.

---

#### `verify-claim-by-type`

```
(define-read-only (verify-claim-by-type (holder principal) (doc-type uint)))
```

Convenience function that resolves the most recent claim for a `(holder, doc-type)` pair via the claim index and then delegates to `verify-claim`.

| Parameter | Type | Description |
|---|---|---|
| `holder` | `principal` | Stacks address of the holder |
| `doc-type` | `uint` | One of the five `DOC-TYPE-*` constants |

---

#### `get-claim`

```
(define-read-only (get-claim (claim-id uint)))
```

Returns the full claim record as an optional tuple, or `none` if not found.

| Parameter | Type | Description |
|---|---|---|
| `claim-id` | `uint` | Identifier of the claim |

Response fields: `holder`, `issuer`, `doc-type`, `doc-hash`, `issued-at`, `expires-at`, `revoked`, `trust-level`, `metadata-uri`.

---

#### `get-claim-by-type`

```
(define-read-only (get-claim-by-type (holder principal) (doc-type uint)))
```

Returns the full claim record for the most recent claim indexed under `(holder, doc-type)`, or `none`.

---

#### `get-identity`

```
(define-read-only (get-identity (holder principal)))
```

Returns the identity record for a holder as an optional tuple. Fields include `commitment`, `registered-at`, `updated-at`, `revoked`, and `trust-level`. No raw PII is ever exposed because the contract never stored it.

---

#### `get-issuer`

```
(define-read-only (get-issuer (issuer principal)))
```

Returns the issuer record as an optional tuple. Fields include `name`, `active`, `registered-at`, and `total-issued`.

---

#### `is-identity-active`

```
(define-read-only (is-identity-active (holder principal)))
```

Returns `true` if an identity record exists for the holder and is not revoked, `false` otherwise.

---

#### `get-revocation-log`

```
(define-read-only (get-revocation-log (claim-id uint)))
```

Returns the revocation log entry for a claim as an optional tuple. Fields: `revoked-by`, `revoked-at`, `reason`. Returns `none` if the claim has not been revoked or does not exist.

---

#### `get-identity-revocation-log`

```
(define-read-only (get-identity-revocation-log (holder principal)))
```

Returns the identity revocation log entry for a holder as an optional tuple. Fields: `revoked-by`, `revoked-at`, `reason`.

---

#### `blocks-until-expiry`

```
(define-read-only (blocks-until-expiry (claim-id uint)))
```

Returns the number of Stacks blocks remaining until a claim expires. Returns `u0` if the claim has already expired or does not exist. Useful for off-chain clients that want to display an approximate time-to-expiry (each Stacks block is approximately 10 minutes).

| Parameter | Type | Description |
|---|---|---|
| `claim-id` | `uint` | Identifier of the claim |

---

#### `get-stats`

```
(define-read-only (get-stats))
```

Returns a tuple with three counters: `total-identities`, `total-claims`, and `total-issuers`. Useful for analytics dashboards and off-chain indexers.

---

#### `get-doc-types`

```
(define-read-only (get-doc-types))
```

Returns a tuple mapping document type names to their encoded `uint` values. Off-chain clients should call this once at startup rather than hard-coding magic numbers.

---

#### `get-trust-levels`

```
(define-read-only (get-trust-levels))
```

Returns a tuple mapping trust level names (`low`, `medium`, `high`) to their encoded `uint` values.

---

## Data Structures

### `issuers` map

Key: `{ issuer: principal }`

| Field | Type | Description |
|---|---|---|
| `name` | `string-ascii 64` | Human-readable issuer name |
| `active` | `bool` | Whether the issuer can currently issue claims |
| `registered-at` | `uint` | Stacks block height at registration |
| `total-issued` | `uint` | Running count of claims issued by this issuer |

### `identities` map

Key: `{ holder: principal }`

| Field | Type | Description |
|---|---|---|
| `commitment` | `buff 32` | `Hash(PII \|\| salt)` — no raw PII |
| `registered-at` | `uint` | Stacks block height at registration |
| `updated-at` | `uint` | Stacks block height of last update |
| `revoked` | `bool` | Whether the identity has been revoked |
| `trust-level` | `uint` | Highest trust level attained across all claims |

### `claims` map

Key: `{ claim-id: uint }`

| Field | Type | Description |
|---|---|---|
| `holder` | `principal` | Identity holder being attested |
| `issuer` | `principal` | Issuer that created the claim |
| `doc-type` | `uint` | Encoded document type constant |
| `doc-hash` | `buff 32` | `Hash(document-number \|\| issuer-salt)` |
| `issued-at` | `uint` | Stacks block height at issuance |
| `expires-at` | `uint` | Stacks block height at expiry |
| `revoked` | `bool` | Whether this individual claim has been revoked |
| `trust-level` | `uint` | Trust level assigned by the issuer |
| `metadata-uri` | `string-ascii 128` | Optional off-chain reference URI |

### `claim-index` map

Key: `{ holder: principal, doc-type: uint }` → `{ claim-id: uint }`

Maintains a pointer to the most recent claim per `(holder, doc-type)` pair so verifiers can look up by type without knowing the numeric claim ID.

---

## Privacy Model

| Data | Stored on-chain | Stored off-chain |
|---|---|---|
| Full name, date of birth, address | No | Yes (holder's custody) |
| Document number | No | Yes (holder's and issuer's custody) |
| Commitment hash `Hash(PII \|\| salt)` | Yes | — |
| Document hash `Hash(doc-number \|\| issuer-salt)` | Yes | — |
| Claim validity, expiry, trust level | Yes | — |
| Issuer identity (principal address) | Yes | — |

The commitment scheme means that even if the entire blockchain state were exported, no personal data could be recovered without the original PII and salt — both of which remain solely in the custody of the holder and issuer respectively.

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) v2.x or later
- [Node.js](https://nodejs.org/) v18 or later (optional, for integration tests)
- A Stacks wallet for deployment (e.g. [Hiro Wallet](https://wallet.hiro.so/))

### 1. Install Clarinet

```bash
# macOS / Linux via Homebrew
brew install clarinet

# Or via cargo
cargo install clarinet
```

Verify the installation:

```bash
clarinet --version
```

### 2. Clone the repository

```bash
git clone https://github.com/your-org/sentinel-id.git
cd sentinel-id
```

### 3. Install Node dependencies (optional)

```bash
npm install
```

### 4. Verify the project structure

```
sentinel-id/
  Clarinet.toml
  contracts/
    sentinel-id.clar
  tests/
    sentinel-id_test.ts
  settings/
    Devnet.toml
    Testnet.toml
    Mainnet.toml
```

---

## Running Tests

```bash
# Run the full test suite against a local simnet
clarinet test

# Run with verbose output
clarinet test --reporter=verbose
```

To run a single test file:

```bash
clarinet test tests/sentinel-id_test.ts
```

To open the interactive Clarinet console for manual exploration:

```bash
clarinet console
```

Inside the console you can call any public function directly:

```
>> (contract-call? .sentinel-id register-identity 0xabcd...32bytes)
```

---

## Deployment

### Devnet (local)

Start a local Stacks devnet with the contract pre-deployed:

```bash
clarinet integrate
```

This spins up a local Bitcoin node, Stacks node, and API server. The contract owner is set to the first devnet wallet address configured in `settings/Devnet.toml`.

### Testnet

1. Ensure your deployer address has testnet STX. You can obtain them from the [Stacks testnet faucet](https://explorer.hiro.so/sandbox/faucet?chain=testnet).

2. Set the deployer mnemonic in `settings/Testnet.toml` or export it as an environment variable:

```bash
export DEPLOYER_MNEMONIC="your twelve word mnemonic phrase here ..."
```

3. Deploy:

```bash
clarinet deployments apply --testnet
```

4. Confirm deployment in the [Stacks Explorer (Testnet)](https://explorer.hiro.so/?chain=testnet).

### Mainnet

1. Ensure the deployer address holds sufficient STX for the deployment transaction fee.

2. Generate a mainnet deployment plan and review it:

```bash
clarinet deployments generate --mainnet
```

3. Apply after review:

```bash
clarinet deployments apply --mainnet
```

The contract owner is permanently set to the `tx-sender` at the time of deployment. This address controls the issuer registry and identity revocation capability. Store the corresponding private key securely.

---

## Usage Examples

The examples below use pseudo-code that mirrors how you would call the contract from a Stacks transaction or the Clarinet console.

### Register an issuer (contract owner)

```clarity
(contract-call? .sentinel-id register-issuer
  'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ
  "UK Passport Office")
```

### Register an identity (holder)

Compute off-chain: `commitment = SHA-256(concat(pii-bytes, salt-bytes))`

```clarity
(contract-call? .sentinel-id register-identity
  0x3a7bd3e2360a3d29eea436fcfb7e44c735d117c42d1c1835420b6b9942dd4f1b)
```

### Issue a passport claim (issuer)

The issuer computes `doc-hash = SHA-256(concat(passport-number-bytes, issuer-salt-bytes))` off-chain.

`expires-at` should be the current Stacks block height plus the desired validity window. For a one-year validity, add approximately 52,560 blocks (6 blocks/hour × 24 × 365).

```clarity
(contract-call? .sentinel-id issue-claim
  'SPHOLDER_ADDRESS
  u1
  0xf4a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1
  u200000
  u2
  "https://api.ukpassports.gov.uk/attestations/ref-12345")
```

### Verify a claim (verifier)

```clarity
(contract-call? .sentinel-id verify-claim u1)
;; (ok true) — claim is valid

(contract-call? .sentinel-id verify-claim-by-type
  'SPHOLDER_ADDRESS
  u1)
;; (ok true) — most recent passport claim for this holder is valid
```

### Revoke a claim

```clarity
;; Called by the issuer, owner, or holder
(contract-call? .sentinel-id revoke-claim u1 "Document reported stolen")
```

### Check blocks until expiry

```clarity
(contract-call? .sentinel-id blocks-until-expiry u1)
;; (u47823) — approximately 332 days remaining at 10 min/block
```

---

## Security Considerations

**Contract owner key** — The deploying address permanently owns the contract. Compromise of this key allows arbitrary issuer registration and identity revocations. Use a multisig or hardware-secured wallet.

**Commitment pre-image security** — The privacy guarantee depends entirely on the strength of the salt. Holders must generate a cryptographically random salt (at minimum 128 bits of entropy) and store it securely. A weak or reused salt allows commitment reversal.

**Issuer salt security** — Issuers must similarly protect their per-document salts. Exposure of an issuer salt allows external parties to verify whether a specific document number corresponds to a given `doc-hash`.

**Claim index overwrites** — `issue-claim` always overwrites the `claim-index` entry for a `(holder, doc-type)` pair with the newest `claim-id`. Previous claims remain in storage and can still be queried directly by `claim-id`, but `verify-claim-by-type` will only check the latest one.

**Block-height expiry** — Stacks block times average approximately 10 minutes but can vary. Do not use block-height expiry for sub-hour precision; it is suitable for day-scale or longer validity windows.

**No upgradability** — The contract has no upgrade mechanism. A new deployment would require re-registration of all issuers and identities. Plan accordingly before mainnet launch.

**Read-only calls are free but not private** — Anyone can call read-only functions and observe `claim-id` values, issuer addresses, and trust levels. The privacy property only applies to raw PII and document numbers, not to the existence of claims or their metadata.

---

## License

MIT