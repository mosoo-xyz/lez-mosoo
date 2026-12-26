# LEZ v0.3.1 → LEZ v0.4.1 Migration Guide & Cutover Status

This document summarizes the transition from the archival **LEZ v0.3.1** deployment (`mosoo-lez-v03`) to the **LEZ v0.4.1** actor runtime (`mosoo-lez-v04`), `risc0-zkvm =3.1.0`, and camelCase JSON-RPC interface.

---

## 1. Current Upstream Network Status

| Environment | Upstream Status | Mosoo Status | Verification Mechanism |
|---|---|---|---|
| **LEZ Public Testnet v0.3.1 Archive (`mosoo_lc`)** | **Archived pre-reset (`30/30` on `v0.3.1`)** | **Deployed pre-reset at `Co5EYuBRRS21wiawBQRXjMyEBUbbzquZM6LmNHYYo7Fg`** (`mosoo-core` + `programs/mosoo-lez-v03/`, ImageID `961a7e12...`, blocks `81142`–`81163`; state pruned during `v0.4.1` reset). | `scripts/verify-mosoo-lez.py --allow-offline` (`8/8` archival checks) -> `evidence/mosoo-testnet-v03/`. |
| **LEZ Testnet v0.4.1** | **`v0.4.1` live on `https://testnet.lez.logos.co` (`getZoneId = 52a0e231...`)** | **`risc0-zkvm =3.1.0` pinned across workspace; `programs/mosoo-lez-v04/` actor model + `zone_id` binding + `v0.4.1` RPC probes implemented** (`artifacts/idl/mosoo-v04-actor-idl.json`, `daemon`, `cli`, `scripts/lez_deploy.py --probe-v04`); live `v0.4.1` deployment awaits funded `v0.4.1` accounts. | `cargo test --workspace` (`369`), `cargo test -p mosoo-lez-v04`, `scripts/lez_deploy.py --probe-v04`, `scripts/verify-evidence.py`. |
| **Ethereum Sepolia (`11155111`)** | **Live** | **Live EIP-170 Commissioned v4 `MosooLocker`** at `0xF94eA0F9Ecbf5c0edB780F871552164ad68d14Cd`. Source contracts (`MosooLocker.sol` `24,206 B`, `MosooZkBurnVerifier.sol` `6,654 B`) and `scripts/deploy-zk-verifier.js` target Sepolia `RiscZeroVerifierRouter` `0x925d8331...` (`47` Foundry checks). | Etherscan / Ethereum RPC + `forge test -vvv`. |

---

## 2. Protocol Changes Across v0.3.1 → v0.4.1

### 2.1 Actor Execution Model (`programs/mosoo-lez-v04/`)
- **LEZ v0.3.1**: Programs returned `Plan` / `Effect` records over multi-row `PlanInput` tables (`programs/mosoo-lez-v03/`).
- **LEZ v0.4.1 (`lee_core::actor_entrypoint!`)**: Actors process `ReceiveInput { receiver, from, grants, pre_state, message }` and return `Response { post_state, sync_messages, async_messages, events, validity }`. Cross-PDA state updates (`Init -> RecordHeader`, `Begin -> OpenJob`, `Finish -> ApplyAdvance -> RecordHeader`, `Attest -> ConsumerStatementDelivery`) pass explicit `SyncMessage` deliveries carrying `.with_pda_seeds(...)` over `AccountId::for_public_pda` (`b"/LEE/v0.2/AccountId/PDA/\x00\x00\x00\x00\x00\x00\x00\x00"`), with optimistic concurrency digest checking in `ApplyAdvance`.

### 2.2 Zone Binding & CamelCase JSON-RPC (`daemon/`, `cli/`, `scripts/lez_deploy.py`)
- **Zone Domain Separation**: All actor instances, jobs, headers, tenant PDAs, and signed transaction payloads bind `zone_id` returned by `getZoneId`.
- **CamelCase RPC Methods**: `daemon`, `cli config --sequencer-url`, and `scripts/lez_deploy.py` support `getZoneId`, `getLastBlockId`, `getFeeState` (`base_fee_exec`, `base_fee_stor`, `max_gas_exec`, `max_gas_stor`), and `getAccountView`, while `daemon` retains `"auto"` fallback for `-32601` compatibility.

### 2.3 Single-Transaction Gas Cap (<= 10,000,000 Gas)
Both LEZ v0.3.1 and v0.4.1 (`getFeeState().max_gas_exec == 10_000_000`) enforce the 10M per-transaction gas cap. Mosoo splits BLS12-381 pairing verification into three transactions (`Begin` -> `Miller` -> `Finish`).

---

## 3. Live Cutover Checklist

1. **Fund Deployer Account on `testnet.lez.logos.co` (`v0.4.1`)**.
2. **Build Deterministic Guest ELF (`risc0-zkvm =3.1.0`)**: Build via `docker/Dockerfile.guest` (`Ubuntu 24.04`, `Rust 1.94.0`).
3. **Deploy `mosoo_lc_v04` via `program_loader`** and record live `ProgramId`, `ImageID`, and `ZoneId` transactions under `evidence/`.
4. **Deploy `MosooZkBurnVerifier` on Sepolia** via `node scripts/deploy-zk-verifier.js` targeting `0x925d8331ddc0a1F0d96E68CF073DFE1d92b69187` (`RiscZeroVerifierRouter` v3.1.0 selector `0xe71e6620`).
