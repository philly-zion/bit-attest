# 🛡️ BitAttest: Bitcoin-Powered Document Attestation Protocol

## Overview

**BitAttest** is a decentralized attestation system built on the **Stacks blockchain**, leveraging **Bitcoin’s proof-of-work finality** to provide tamper-proof, privacy-preserving, and permanent document proofs. The protocol enables users to anchor cryptographic hashes of digital content on-chain, serving as immutable attestations of existence and integrity—without revealing the underlying data.

Ideal for legal records, intellectual property protection, compliance logs, and digital timestamping, BitAttest transforms Bitcoin into a **trustless, global notary** with zero reliance on centralized authorities.

---

## 🌐 System Architecture

BitAttest uses **Stacks** as the programmable settlement layer to anchor attestations via Clarity smart contracts. Stacks blocks are secured by Bitcoin's consensus through **Proof of Transfer (PoX)**, ensuring your proofs inherit Bitcoin's immutability.

```
[User] 
  │
  ├── SHA-256 hash of document
  │
  ▼
[BitAttest Clarity Contract]
  ├── Store hash, sender, recipient, timestamp, and block height
  └── Maintain reverse lookup via hash registry
       │
       ▼
[Stacks Blockchain] -> Anchored to -> [Bitcoin Blockchain]
```

**Key Features:**

* 🔐 **Privacy-Preserving**: Only the content hash is stored—never the original document.
* ⛓️ **Immutable Proofs**: Timestamps and hashes are anchored to Bitcoin via Stacks.
* 🧾 **Verifiable Chain of Custody**: Each attestation links an originator and recipient.
* 🚫 **No Expiry / No Middlemen**: Fully trustless and permanent.

---

## 📜 Contract Architecture

This Clarity smart contract maintains a permanent ledger of document attestations, backed by a modular and auditable structure:

### 🔧 Core Data Structures

* **`attestations` (map)**
  Stores each attestation with metadata: sender, recipient, hash, block height, timestamp, and verification status.

* **`hash-verification-registry` (map)**
  Allows reverse lookups of attestations by hash and tracks verification attempts.

* **`user-attestation-count` (map)**
  Tracks how many attestations a user has created.

* **`total-attestations` (var)**
  Global counter for attestations created.

* **`protocol-version` (var)**
  Stores the current protocol version.

---

### ⚙️ Core Functions

#### ✅ `create-attestation(recipient, content-hash)`

Creates a new attestation. Ensures:

* Recipient is valid and not the sender
* Content hash is 32 bytes
* Attestation is stored immutably with timestamp and block height

**Returns**: `attestation-id` (uint)

#### 🔍 `verify-attestation(attestation-id, provided-hash)`

Performs zero-knowledge verification of content authenticity by checking that a provided hash matches the stored one.

**Returns**: `true` if match, else `false`

Also updates:

* `verification-status` to true
* `verification-attempts` counter

---

### 📖 Read-Only Queries

* `get-attestation-info(attestation-id)`
  → Returns full metadata for an attestation.

* `get-user-attestation-count(user)`
  → Returns number of attestations made by a specific principal.

* `get-total-attestations()`
  → Global total attestations since deployment.

* `get-protocol-version()`
  → Current protocol version.

* `hash-exists(hash)`
  → Returns `true` if a hash is registered in the system.

* `get-verification-attempts(hash)`
  → Returns the total number of times a hash was verified.

---

### 🔐 Administrative

* `update-protocol-version(new-version)`
  Only callable by contract owner. Prevents version downgrades.

---

## 🔄 Data Flow (Create & Verify)

### 🧾 Attestation Creation

1. User computes a SHA-256 hash of a document.
2. Calls `create-attestation()` with the hash and recipient.
3. Contract stores attestation metadata and index for reverse lookups.

### 🔎 Attestation Verification

1. User or third party computes the hash of a document.
2. Calls `verify-attestation()` with the attestation ID and hash.
3. Contract verifies match and updates verification metadata.

---

## 🧪 Example Use Cases

| Use Case                       | Description                                                       |
| ------------------------------ | ----------------------------------------------------------------- |
| **Patent Protection**          | Prove invention ownership before public disclosure.               |
| **Whistleblower Timestamping** | Anonymously prove content existed at a point in time.             |
| **Contract Integrity**         | Validate the authenticity of agreements without revealing terms.  |
| **Regulatory Compliance**      | Provide auditable evidence trails without leaking sensitive data. |

---

## ⚠️ Security Considerations

* Self-attestation is **explicitly prohibited**.
* Hashes must be exactly 32 bytes (SHA-256).
* Verification does **not** require any document disclosure—only the hash.
* Protocol versioning prevents unauthorized contract updates.

---

## 📚 Requirements

* Stacks blockchain environment
* Clarity v2 support
* SHA-256 hashing (off-chain before calling contract)

---

## 📌 Deployment & Ownership

* **Owner**: Defined as `tx-sender` during deployment (can be DAO, multisig, etc.)
* **Contract Upgrades**: Via versioning—no mutable state override without owner action.

---

## 💬 TL;DR

**Turn Bitcoin into your forever notary.**
Hash any document → Anchor it via Stacks → Get verifiable proof for eternity.
No data exposure. No third parties. No expiration.

---

## 📖 License

MIT (or update based on your preferred license)
