# Mosoo

[![CI](https://github.com/mosoo-xyz/lez-mosoo/actions/workflows/ci.yml/badge.svg)](https://github.com/mosoo-xyz/lez-mosoo/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/Rust-1.94%2B-orange.svg)](https://www.rust-lang.org)

Mosoo is an Ethereum consensus light client and state-attestation program for the Logos Execution Zone (LEZ), built for [Logos RFP-021](https://github.com/logos-co/rfp) with modular two-way bridge and recovery primitives.

It verifies 512-validator Ethereum sync-committee BLS12-381 aggregate signatures across a 3-transaction split (`begin`, `miller`, `finish`) inside LEZ's 10M per-transaction gas cap, verifies Merkle-Patricia Trie (MPT) inclusion proofs for Ethereum balances, storage slots, and receipt logs against authenticated `HeaderRecord` accounts, and implements the LEZ `v0.4.1` actor runtime (`programs/mosoo-lez-v04`).

---

## Current Status & Scope

### Implemented & Verified
- **RISC Zero `3.1.0` & LEZ `v0.4.1` Actor Runtime (`programs/mosoo-lez-v04/`)**: Workspace crates pin `risc0-zkvm =3.1.0` and `risc0-build 3.0.7` matching `logos-blockchain/logos-execution-zone` tag `v0.4.1` (eliminating `GHSA-g6qg-9j8p-7j87`). `mosoo-lez-v04` implements `v0.4.1` actor IO (`ReceiveInput`, `Response`, `SyncMessage`, `PdaSeed`, `AccountId::for_public_pda` with `b"/LEE/v0.2/AccountId/PDA/..."`), `zone_id` binding (`getZoneId`), synchronous cross-actor `ConsumerStatementDelivery`, and tenant scope checks, verified end-to-end against real Ethereum Mainnet Fulu vectors (`vectors/mainnet/`).
- **Cryptographic Recovery & Multi-Tenant Isolation (`mosoo-core/src/{recovery,tenant}.rs`)**: Direct RFC-2104 HMAC / RFC-5869 HKDF-SHA256 destination binding, LEZ/EVM dual-nullifier separation, EIP-2 low-`s` EIP-712 `HMAC-SHA512` seed recovery (`vectors/destination_golden.json`), isolated `BridgeTenantConfig` PDAs, minimum 64-slot finality floors, fixed-denomination fee splits, and 24-hour dual-sided rolling volume caps.
- **LEZ `v0.4.1` JSON-RPC Integration (`daemon/`, `cli/`, `scripts/lez_deploy.py`)**: Supports upstream `v0.4.1` camelCase endpoints (`getZoneId`, `getLastBlockId`, `getFeeState`, `getAccountView`) with `zone_id` transaction domain separation (`--probe-v04` verified read-only against live `https://testnet.lez.logos.co`).
- **Sepolia `MosooLocker` v4 & `MosooZkBurnVerifier` Tooling**: Commissioned EIP-170 v4 live on Sepolia at [`0xF94eA0F9Ecbf5c0edB780F871552164ad68d14Cd`](https://sepolia.etherscan.io/address/0xF94eA0F9Ecbf5c0edB780F871552164ad68d14Cd) (Block `12119389`, tx `0x2af69c9c...`; `productionCommissioned = true` `2-of-2` latch, irreversible `shieldedDepositsOnly` & `strictFixedDenominationMode`, `legacyRoutesPermanentlyDisabled = true`, payload-bound 24h queue (`10,000 USDC/USDT`), live `DepositCommitted` and `UnlockedShieldedETH` roundtrip). Repository contracts include `MosooLocker.sol` (`24,206 B` runtime, `26,159 B` initcode) and `MosooZkBurnVerifier.sol` (`6,654 B` runtime, `7,862 B` initcode), `scripts/deploy-zk-verifier.js` targeting official Sepolia `RiscZeroVerifierRouter` (`0x925d8331ddc0a1F0d96E68CF073DFE1d92b69187`, `v3.1.0` Groth16 selector `0xe71e6620`), and Foundry selector-dispatch tests (`47/47` Foundry checks).
- **LEZ v0.3.1 Historical Archive (`mosoo_lc`)**: Deployed pre-reset at `Co5EYuBRRS21wiawBQRXjMyEBUbbzquZM6LmNHYYo7Fg` (blocks `81142`–`81163`, Mainnet slot `15,632,352` / execution block `#26,392,691`); archival verification (`8/8` checks) passes via `scripts/verify-mosoo-lez.py --allow-offline`.
- **Automated Test & Container Suite**: `369` Rust workspace tests (`cargo test --workspace`) + `1` standalone `mosoo-lez-v03` guest wire test + `47` Foundry EVM tests (`36` `MosooLockerTest` + `1` `MosooLockerInvariantTest` over `64` runs / `1,536` calls + `10` `MosooZkBurnVerifierTest`) pass with `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`. Turnkey Linux container verification is packaged in [`Dockerfile`](Dockerfile), [`docker-compose.yml`](docker-compose.yml), and [`scripts/docker-verify.sh`](scripts/docker-verify.sh).

### Current Boundaries
- **Public LEZ `v0.4.1` Deployment**: `https://testnet.lez.logos.co` runs `v0.4.1` (`getZoneId = 52a0e231...`). `mosoo-lez-v04` actor workflows run against the local `ActorLedger` scheduler and offline `LezRuntimeAdapter` tests, while live on-chain `v0.4.1` deployment awaits funded LEZ `v0.4.1` test accounts.
- **Reproducible `risc0-zkvm 3.1.0` Guest ELF**: [`docker/Dockerfile.guest`](docker/Dockerfile.guest) targets `Ubuntu 24.04` + `Rust 1.94.0` + `risc0-zkvm =3.1.0` and builds in GitHub Actions CI (`Mosoo CI`); [`artifacts/v04-guest/mosoo-guest`](artifacts/v04-guest/mosoo-guest) (`632,100` B, `9f724da2...`) is the earlier archived ELF prior to the `3.1.0` upgrade.
- **Sepolia `MosooZkBurnVerifier` Deployment**: `MosooZkBurnVerifier.sol` and `scripts/deploy-zk-verifier.js` are configured for Sepolia `RiscZeroVerifierRouter` (`0x925d8331...`), verified locally in Foundry (`MockRiscZeroVerifier` and `MockRiscZeroRouterV31`), and ready for live broadcast once funded deployer keys are supplied; Sepolia `MosooLocker` v4 (`0xF94eA0F9...`) continues operating via its commissioned `2-of-2` EIP-712 committee.
- **External Audit**: No third-party external security audit has been conducted ([`SECURITY.md`](SECURITY.md), [`docs/security-review.md`](docs/security-review.md)).

---

## Architecture

### Why the 3-Transaction BLS Split Exists

Verifying a 512-validator BLS12-381 aggregate signature in a single RISC Zero call exceeds LEZ's `10,000,000` gas cap (modeled ~`13.3M` gas; [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)). Mosoo splits pairing verification across three transactions linked by a `JobAccount` PDA:

1. **`begin_update`**: Checks monotonic slot progression, validates the 64-byte participation bitfield (`>= 342 / 512`), aggregates participating G1 pubkeys, computes the G2 signing root point, and validates finality/execution branches.
2. **`miller_update`**: Evaluates the dual Miller loop accumulator `e(sig, G1) * e(msg, agg_pk)^-1` via `blst`.
3. **`finish_update`**: Runs the `F_p12` final exponentiation, checks identity, advances `MosooInstanceState` (using optimistic concurrency over pre-state digest in `mosoo-lez-v04`), writes `HeaderRecord`, and retires the job state.

Measured `r0vm 3.0.5` cycle counts for `mosoo_lc` are recorded in [`evidence/mosoo-testnet-v03/local_simulation.txt`](evidence/mosoo-testnet-v03/local_simulation.txt) (`Init`: `927,806`, `Begin`: `2,558,057`, `Miller`: `4,568,088`, `Finish`: `3,705,545`, `Attest`: `200,594`–`362,755` cycles).

### Fork-Aware SSZ Generalized Indices

[`mosoo-core/src/crypto.rs`](mosoo-core/src/crypto.rs) selects SSZ generalized indices dynamically by chain/slot:

| Proof Field | Altair / Deneb | Electra / Fulu | Gloas (ePBS) |
| :--- | :---: | :---: | :---: |
| Current sync committee | 54 | 86 | 2945 |
| Next sync committee | 55 | 87 | 2946 |
| Finalized checkpoint root | 105 | 169 | 735 |
| Execution payload / block hash | 25 | 25 | 2856 |
| Historical block roots vector | 37 | 69 | 352 |

For Gloas ePBS, `gindex 2856` commits to `block_hash`, so [`mosoo-core/src/verifier.rs`](mosoo-core/src/verifier.rs) requires `execution_rlp`, asserts `keccak256(execution_rlp) == block_hash`, and extracts `state_root` and `receipts_root` from RLP.

### Replay Protection & Consumer Verification

Consumers verify MPT proofs (`alloy-trie`) against an authenticated `HeaderRecord` and derive canonical V2 statement IDs ([`mosoo-core/src/predicate.rs`](mosoo-core/src/predicate.rs)):

```text
statement_id = sha256("mosoo_statement_v2" || chain_id || genesis_validators_root || subject_key || proof_type_tag || verified_value)
```

---

## Quick Verification

```bash
git clone https://github.com/mosoo-xyz/lez-mosoo && cd lez-mosoo

# Turnkey Docker verification (builds Ubuntu 24.04 image with Rust 1.94, Foundry, Python, Node)
docker compose run --rm verify

# Or run natively on host:
cargo test --workspace
forge test -vvv
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check

python3 scripts/verify-evidence.py
python3 scripts/test-evidence-mutation.py
python3 scripts/verify-mosoo-lez.py --allow-offline
python3 scripts/lez_deploy.py --self-test
python3 scripts/testnet-two-way-bridge.py --mode simulated

node --check scripts/deploy-locker.js scripts/deploy-zk-verifier.js scripts/deposit-eth.js

cargo run -p mosoo-cli -- benchmarks
cargo run -p mosoo-cli -- demo --mode fixture
```

Full check runners: [`scripts/verify_all.sh`](scripts/verify_all.sh), [`scripts/verify_all.ps1`](scripts/verify_all.ps1), and [`scripts/docker-verify.sh`](scripts/docker-verify.sh). Reproducible zkVM guest ELF build instructions: [`docs/REPRODUCE.md`](docs/REPRODUCE.md).

---

## Repository Layout

```text
lez-mosoo/
├── mosoo-core/              Core crypto (blst), SSZ/fork proofs, MPT inclusion, predicates, recovery, tenant
├── methods/guest/           RISC Zero guest target (riscv32im-risc0-zkvm-elf, risc0-zkvm =3.1.0)
├── programs/mosoo-lez-v04/  LEZ v0.4.1 actor runtime crate (ReceiveInput/Response/PdaSeed, zone binding)
├── programs/mosoo-lez-v03/  LEZ v0.3.1 archival light-client wrapper + CLI
├── consumers/               Reference consumer logic (erc20-receiver, ether-receiver)
├── daemon/                  Beacon polling relayer with v0.4.1 JSON-RPC fallback & verified proxy routing
├── cli/                     CLI (demo, attest, dry-run, submit-update, config, verify-checkpoint, benchmarks)
├── contracts/               MosooLocker.sol, MosooZkBurnVerifier.sol, deployments & Foundry tests
├── vectors/                 Ethereum chain fixtures (Mainnet, Sepolia, Hoodi) & destination_golden.json
├── evidence/                LEZ v0.3.1 archival traces, offline v0.4 harness manifest & verify outputs
├── artifacts/               Compiled binaries & LEZ v0.4.1 actor IDL (artifacts/idl/mosoo-v04-actor-idl.json)
├── docker/                  Dockerfile.guest for reproducible RISC0 3.1.0 guest ELF compilation
├── Dockerfile               Turnkey container verification environment
├── docker-compose.yml       Compose definitions for workspace verification and guest ELF builds
├── scripts/                 Verification, deployment, wallet & bridge scripts
└── docs/                    Architecture, deployment registry, security review, ADRs, SPEL IDL
```

---

## Documentation

- [`docs/DEPLOYMENTS.md`](docs/DEPLOYMENTS.md) — Live Sepolia v4, RISC Zero Sepolia router metadata, LEZ v0.3.1 archive, and v0.4.1 harness boundaries.
- [`docs/REPRODUCE.md`](docs/REPRODUCE.md) — Turnkey Docker verification and deterministic RISC0 guest ELF builds.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System architecture, generalized indices, and PDA state schema.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — Measured `r0vm 3.0.5` cycles, host CPU timings, and modeled v0.4 estimates.
- [`docs/BLS_LIBRARY_ANALYSIS.md`](docs/BLS_LIBRARY_ANALYSIS.md) — BLS12-381 implementation selection rationale.
- [`docs/CONSUMERS.md`](docs/CONSUMERS.md) — Atomic consumer integration pattern and verification checks.
- [`docs/DAEMON.md`](docs/DAEMON.md) & [`docs/OPERATIONS.md`](docs/OPERATIONS.md) — Relayer configuration, proxy routing, and operations.
- [`docs/TRUST_ASSUMPTIONS.md`](docs/TRUST_ASSUMPTIONS.md) & [`docs/security-review.md`](docs/security-review.md) — Threat model, economic attack bounds, and security invariants.
- [`docs/DECISIONS.md`](docs/DECISIONS.md) & [`docs/PRIOR_ART.md`](docs/PRIOR_ART.md) — Architectural decision records and Helios/prior-art evaluation.
- [`docs/TESTING.md`](docs/TESTING.md), [`docs/SPEL_IDL.md`](docs/SPEL_IDL.md), & [`docs/V04_MIGRATION.md`](docs/V04_MIGRATION.md) — Test matrix, SPEL/actor IDL, and v0.4.1 runtime migration notes.

## License

Dual-licensed under [MIT](LICENSE-MIT) and [Apache 2.0](LICENSE-APACHE).
