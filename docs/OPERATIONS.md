# Mosoo Operations & Operational Security Guide

This document describes the operational procedures, trust models, checkpoint recovery mechanisms, and multi-network deployment standards for the Mosoo Ethereum Consensus Light Client on the Logos Execution Zone (LEZ).

---

## 1. Trusted Head Provisioning & Authority Model

### 1.1 Architecture & Separation of Concerns

Mosoo strictly separates network-wide anchor observations from per-instance tracking:
- **Network-Wide Anchor Heads (`TrustedBridgeConfig.trusted_heads`)**: Global, authority-provisioned consensus checkpoints representing verified historical Ethereum state roots. Set exclusively by the contract authority or governance multisig.
- **Per-Instance Trusted Heads (`TrustedBridgeConfig.instance_trusted_heads`)**: Localized consensus progress tracked for each individual light-client PDA instance (`MosooInstance`).
- **Effective Instance Head Resolution**:
  ```text
  effective_head = instance_trusted_heads[instance_pda]
      .or_else(|| trusted_heads[chain_id])
  ```
  This ensures that an advance in Instance A never mutates the global chain anchor or affects Instance B's weak-subjectivity baseline.

### 1.2 Authority Model
- **Config Authority**: The LEZ account or governance multisig that owns the `TrustedBridgeConfig` PDA.
- **Allowed Operations**:
  - `register_trusted_head(chain_id, slot)`: Updates the chain-wide anchor head.
  - `register_trusted_instance(chain_id, instance_pda)`: Whitelists a canonical instance PDA.
  - `register_trusted_locker(chain_id, locker_address)`: Whitelists an authentic Ethereum deposit locker.
  - `allow_token(chain_id, token_address)`: Whitelists an ERC-20 token for trustless cross-chain minting.
  - Emergency circuit breaking on Ethereum L1 uses `MosooLocker.emergencyPause()` / `emergencyPauseToken()`.

### 1.3 Multi-Instance Coexistence & Checkpoint Registries (RFP-021 Functionality #15)
To support multiple coexisting light-client instances per network (e.g. parallel instances for distinct applications, testing, or multi-period tracking), `TrustedBridgeConfig` maintains multi-registries:
- `trusted_instances_registry: HashMap<u64, HashSet<[u8; 32]>>`: Approves multiple independent instance PDAs per chain ID.
- `trusted_checkpoints_registry: HashMap<u64, HashSet<[u8; 32]>>`: Approves multiple historical beacon checkpoint roots per chain ID.

When an instance advances its head slot via `FinishUpdate`, its progress is recorded exclusively in `instance_trusted_heads[instance_pda]`. It never mutates the chain's `trusted_heads[chain_id]`, ensuring complete state isolation across coexisting instances.

---

## 2. Weak-Subjectivity Bounds & Operational Freshness

### 2.1 The 54,000-Slot Rule

Under Ethereum consensus:
- **Consensus Weak Subjectivity Window**: ~1,728,000 slots (~240 days).
- **Mosoo Operational Freshness Bound**: `CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS = 54,000` slots (~7.5 days at 12s/slot).

### 2.2 Freshness Invariants
1. **Bootstrap Freshness**: Any new instance initialized via `bootstrap_instance` must use a finalized checkpoint within 54,000 slots of the chain's trusted anchor head:
   $$\text{bootstrap\_slot} + 54,000 \ge \text{anchor\_head}$$
2. **Update Progression**: Updates cannot skip backward (`update.attested_header.slot <= instance.current_slot` is rejected).
3. **Anchor Upper Bound**: Callers cannot supply an unauthenticated inflated slot (`s > anchor_head + 54,000` is rejected fail-closed).

---

## 3. Stalled Instance Recovery Procedure

If an active light-client instance stalls (e.g., due to an extended network partition or sequencer downtime exceeding 54,000 slots), it can no longer be updated via standard sync-committee updates because its weak-subjectivity window has expired.

### 3.1 Retirement and Replacement (ADR-004)

Instances are **strictly immutable** and cannot be overwritten in place. To restore light-client operations:

```
+-------------------+        +--------------------+        +---------------------+
|  Stalled Instance | -----> | Governance Anchor  | -----> | Fresh Instance PDA  |
|   (Slot <= S_st)  |        | Rotation (Slot S_0)|        |   (Bootstrap S_0)   |
|   [DEPRECATED]    |        |  (2-step timelock) |        |      [ACTIVE]       |
+-------------------+        +--------------------+        +---------------------+
```

1. **Step 1: Fetch Fresh Ethereum Checkpoint**:
   Query a trusted Ethereum beacon node for the latest finalized checkpoint:
   ```bash
   curl -s "https://ethereum-beacon-api.example.com/eth/v1/beacon/states/finalized/finality_checkpoints" | jq .
   ```
2. **Step 2: Propose Anchor Update via Governance**:
   Propose advancing `TrustedBridgeConfig.trusted_heads[chain_id]` to the new finalized slot $S_0$.
3. **Step 3: Execute Timelock**:
   Wait for the 2-step governance timelock delay (`GOVERNANCE_TIMELOCK_DELAY = 2 days`) to elapse. Execute the anchor update.
4. **Step 4: Initialize New Instance**:
   Verify the new checkpoint via CLI (`mosoo-cli verify-checkpoint`) and initialize the fresh instance PDA (`handle_initialize` / `LezRuntimeAdapter`):
   ```bash
   cargo run -p mosoo-cli -- verify-checkpoint --chain-id 11155111 --trusted-head-slot $S_0
   ```
5. **Step 5: Pin New Instance**:
   Governance executes `register_trusted_instance(chain_id, new_instance_pda)`, retiring the old instance PDA from consumer whitelists.

---

## 4. Checkpoint Rotation & 2-Step Timelock Governance

To eliminate single-key compromise risks, all administrative changes to `MosooLocker.sol` and `TrustedBridgeConfig` enforce a mandatory 2-step timelock:

| Parameter / Action | Delay | Enforced By |
| :--- | :--- | :--- |
| Attester Authority Rotation | 2 days (172,800s) | `MosooLocker.proposeAttesterAuthority` / `executeAttesterAuthority` |
| Guardian Authority Rotation | 2 days (172,800s) | `MosooLocker.proposeGuardian` / `executeGuardian` |
| Quorum Threshold Modification | 2 days (172,800s) | `MosooLocker.proposeQuorum` / `executeQuorum` |
| Daily Rate Limit Adjustment | 2 days (172,800s) | `MosooLocker.proposeDailyWithdrawalLimitETH` / `proposeDailyWithdrawalLimitERC20` |
| Large Withdrawal (>= 10 ETH) | 1 day (86,400s) | Auto-queued by `MosooLocker.unlock*` (`queuedWithdrawalUnlockTime`) |

### 4.1 Attester Authority Rotation Workflow
1. Call `proposeAttesterAuthority(newAuthority)` from owner key.
2. Event `AttesterAuthorityChangeProposed` is emitted with `unlockTimestamp` (`AUTHORITY_CHANGE_DELAY = 2 days`).
3. During the 48-hour timelock window, the Guardian can inspect or cancel the pending proposal (`cancelPendingGovernance(0)`).
4. After 48 hours, call `executeAttesterAuthority()`.

### 4.2 On-Chain Administrative Instructions on LEZ Runtime
For on-chain configuration management on LEZ without redeploying code, the `LezRuntimeAdapter<S>` provides authenticated dispatch instructions protected by `admin_authority`:
- `GuestInstruction::RegisterNetworkCheckpoint { caller, chain_id, checkpoint_root, initial_head_slot }`: Registers an approved root-of-trust checkpoint and initial anchor head slot.
- `GuestInstruction::RegisterTrustedInstance { caller, chain_id, instance_pda }`: Whitelists an approved instance PDA into `trusted_instances_registry`.

Calls with an unauthorized caller key are rejected immediately with `MosooError::DomainSeparationFailed`. Zero roots, slots, or PDA addresses are rejected with `MosooError::InvalidBootstrap`.

---

## 5. Supported Networks & Chain IDs

Mosoo separates **default consumer settlement chain whitelisting** (`mosoo_core::types::is_supported_chain_id`) from **consensus/CLI/daemon fork-schedule support** (`mosoo_core::crypto::is_supported_chain`):

| Network Name | Chain ID | `types::is_supported_chain_id` (Default Consumer Settlement) | `crypto::is_supported_chain` (Consensus / CLI / Daemon) | Consensus Fork Support |
| :--- | :---: | :---: | :---: | :---: |
| Ethereum Mainnet | `1` | Supported (`true`) | Supported (`true`) | Altair -> Fulu (+ Gloas config) |
| Ethereum Sepolia Testnet | `11155111` | Supported (`true`) | Supported (`true`) | Altair -> Fulu -> Gloas (slot `11,296,768`, real vectors tested) |
| Ethereum Holesky Testnet | `17000` | Supported (`true`) | Supported (`true`) | Deneb -> Electra -> Fulu |
| Ethereum Hoodi Testnet | `560048` | **Rejected (`false`)** — requires explicit `NetworkConfig` + `TrustedBridgeConfig` checkpoint registration for core verifier; no default consumer settlement | Supported (`true`) | Deneb (`0`) -> Electra (`65,536`) -> Fulu (`1,622,016`), real vectors tested |

> [!NOTE]
> `daemon/src/main.rs`, `cli/src/main.rs`, `mosoo-core/src/crypto.rs`, and `vectors/hoodi/` support Hoodi (`560048`) consensus updates and Fulu vectors, whereas default consumer bridge settlement helpers (`erc20-receiver`, `ether-receiver`) and `types::is_supported_chain_id` currently whitelist only Mainnet (`1`), Sepolia (`11155111`), and Holesky (`17000`). Initializing Hoodi in the core verifier therefore requires passing an explicit non-zero `NetworkConfig` and registering its checkpoint in `TrustedBridgeConfig`.

---

## 6. Privacy Modes & Operational Usage

When generating state attestations via `AttestStateArgs`:

| Mode | Enum Variant | Salt Requirement | Emitted Journal | Suitable Use Case |
| :--- | :--- | :--- | :--- | :--- |
| **Public** | `PrivacyMode::Public` | Salt forbidden / unused | Unshielded statement | Public data feeds, transparency oracles |
| **Address Private** | `PrivacyMode::AddressPrivate` | `privacy_salt: Some([u8; 32])` mandatory | Blinded subject & nullifier, raw value clear | Cross-chain settlement (ERC-20 & ETH claims) |
| **Confidential** | `PrivacyMode::Confidential` | `privacy_salt: Some([u8; 32])` mandatory | Blinded subject & SHA-256 value commitment | Private identity & balance proofs, zk-compliance |

> [!CAUTION]
> If `privacy_mode` is set to `Confidential` or `AddressPrivate` but `privacy_salt` is `None`, the verifier immediately rejects the transaction at Step 0 with `MosooError::InvalidBootstrap`. It will never silently fall back to an unshielded statement.

---

## 7. Emergency Procedures: Pause, Veto, and Rollback

### 7.1 Guardian Independent Veto
The independent `Guardian` key can immediately cancel any queued withdrawal:
```solidity
// Called by Guardian or Owner within 24 hours of a queued large withdrawal
mosooLocker.cancelQueuedWithdrawal(burnId);
```
- Effect: Marks `cancelledBurns[burnId] = true` and deletes the queue entry.
- Funds remain locked safely in the contract.
- Subsequent unlock attempts for that `burnId` revert with `BurnCancelled()`.

### 7.2 Emergency Bridge Pause
- In `MosooLocker.sol`: Owner or Guardian calls `emergencyPause()` to freeze all deposits and withdrawals immediately (or `emergencyPauseToken(token)` in v5 source for single-asset isolation).
- Re-enabling requires owner action via `setPaused(false)` (or `setTokenPaused(token, false)`). On LEZ consumers, trusted instance/locker bindings in `TrustedBridgeConfig` can also be rotated or unlisted administratively.
