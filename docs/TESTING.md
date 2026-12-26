# Mosoo Testing & Verification Matrix

Automated verification spans Rust workspace unit and integration suites (`369` checks), Foundry Solidity EVM unit/fuzz/invariant suites (`47` checks), Python evidence and LEZ deployment verifiers, Node syntax checks, and CLI fixture runners.

---

## Quick Verification Commands

```powershell
# Windows (Rust workspace, clippy -D warnings, fmt, Python verifiers, JS checks, and Foundry EVM suite)
.\scripts\verify_all.ps1
```

```bash
# Linux / macOS or turnkey container
./scripts/verify_all.sh
docker compose run --rm verify
```

```powershell
# Individual checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
forge test -vvv

# Evidence integrity, mutation, and deployer checks
py -3 scripts/verify-evidence.py --manifest evidence/sequencer-harness-v04/run.tsv
py -3 scripts/test-evidence-mutation.py
py -3 scripts/verify-mosoo-lez.py --allow-offline
py -3 scripts/lez_deploy.py --self-test
node --check scripts/deploy-locker.js scripts/deploy-zk-verifier.js scripts/deposit-eth.js

# Deterministic CLI & simulated bridge walkthroughs
cargo run -p mosoo-cli -- demo --mode fixture
cargo run -p mosoo-cli -- dry-run
py -3 scripts/testnet-two-way-bridge.py --mode simulated
```

---

## Rust Workspace Test Inventory (369 Total)

### Unit & Doc Tests (`189` unit + `3` doc = `192`)

| Crate | Source Location | Unit | Doc | Primary Scope |
| :--- | :--- | :---: | :---: | :--- |
| `mosoo-core` | `mosoo-core/src/*.rs` | 72 | 1 | BLS12-381 split pairing & subgroup checks, SSZ gindices, MPT proofs, `outbound_zk`, `recovery` (RFC-2104/RFC-5869/EIP-712 + `vectors/destination_golden.json`), `tenant` isolation & rolling caps, `derive_lez_public_pda` |
| `erc20-receiver` | `consumers/erc20-receiver/src/{lib,tests}.rs` | 45 | 1 | `claim_atomic`, ERC-20 deposit/transfer proofs, token allowlists, shielded claims, nullifier PDAs |
| `ether-receiver` | `consumers/ether-receiver/src/{lib,tests}.rs` | 41 | 1 | `claim_ether_atomic`, `MethLedger`, shielded ETH claims, burn receipts, custody checks |
| `mosoo-daemon` | `daemon/src/{main,tests}.rs` | 21 | 0 | Beacon API parsing, period-boundary fail-closed guards, `v0.4.1` JSON-RPC (`getZoneId`, `getFeeState`, `getLastBlockId`, `-32601` fallback, `MosooInstanceState` slot decoding), jitter, redaction |
| `mosoo-cli` | `cli/src/{main,tests}.rs` | 8 | 0 | CLI subcommands (`demo`, `attest`, `dry-run`, `submit-update`, `config --sequencer-url`, `verify-checkpoint`, `benchmarks`) |
| `mosoo-lez-v04` | `programs/mosoo-lez-v04/src/*.rs` | 2 | 0 | LEZ `v0.4.1` actor runtime (`ReceiveInput`/`Response`/`SyncMessage`/`PdaSeed`), `ActorLedger`, Mainnet Fulu real-vector lifecycle & CPI consumer delivery, tenant scope isolation |

### Integration & Adversarial Suites (`mosoo-core/tests/`, `177` total)

| Suite | File / Directory | Count | Focus |
| :--- | :--- | :---: | :--- |
| Security Hardening | `mosoo-core/tests/security_hardening_tests/` | 60 | Account ownership, instance/checkpoint pinning, weak-subjectivity bounds, fork adapters |
| Adversarial Mutation | `mosoo-core/tests/adversarial_mutation_tests/` | 50 | Mutated headers, quorum deficits, period skips, Gloas RLP mismatch, replay, storage/job tampering |
| Two-Way Bridge | `mosoo-core/tests/two_way_bridge_tests.rs` | 25 | EIP-712 attester separation, burn-to-unlock flow, `outbound_zk` burn witness & 288-byte journal roundtrip, rate caps, guardian veto paths |
| Light Client | `mosoo-core/tests/light_client_tests.rs` | 22 | End-to-end Altair–Gloas updates, 3-tx `JobAccount` execution, receipt inclusion |
| Privacy & Correlation | `mosoo-core/tests/privacy_and_correlation_tests.rs` | 6 | Confidential commitment salts, `DepositCommitted` unlinkability checks |
| LEZ v0.4 Acceptance | `mosoo-core/tests/lez_v04_acceptance_tests.rs` | 4 | Offline LEZ v0.4 conformance, isolated instances, 10M gas ceilings |
| Real Chain Vectors | `mosoo-core/tests/real_chain_vectors_tests.rs` | 4 | SHA-256 vector manifest checks + Mainnet Fulu, Sepolia Gloas, Hoodi Fulu JSON vectors |
| Sequencer Harness | `mosoo-core/tests/sequencer_e2e_tests.rs` | 4 | Multi-tx persistence across simulated restart, PDA nullifier durability |
| E2E Consumer Flow | `mosoo-core/tests/e2e_consumer_tests.rs` | 2 | Full light-client update -> attestation -> consumer mint integration |

---

## Solidity, LEZ & Python Verifiers

- **Foundry (`contracts/test/`):** `47` unit, fuzz, and stateful invariant tests (`36` `MosooLockerTest` + `1` `MosooLockerInvariantTest` suite running `3` invariants across `64` runs / `1,536` calls / `0` reverts + `10` `MosooZkBurnVerifierTest` including `test_risc0_v3_1_0_router_selector_routing_and_rejection`).
- **Evidence Integrity (`scripts/verify-evidence.py`):** Verifies SHA-256 hashes, deterministic host witness artifacts, and sequencer run logs (`evidence/sequencer-harness-v04/run.tsv`).
- **Evidence Mutation (`scripts/test-evidence-mutation.py`):** Runs `8` negative mutation scenarios against temporary manifest copies and asserts `verify-evidence.py` fails on every tampered input.
- **LEZ Verifier & Deployer Self-Test:** `scripts/verify-mosoo-lez.py --allow-offline` (`8/8` archival checks) and `scripts/lez_deploy.py --self-test` (BIP-340 Schnorr + `AccountId` + `v0.2/v0.4` PDA + tx encoding).
- **LEZ v0.3 Archival Guest Check:**
  ```bash
  cargo check --manifest-path programs/mosoo-lez-v03/Cargo.toml
  cargo test --manifest-path programs/mosoo-lez-v03/Cargo.toml
  ```

---

## Verification Boundaries

- **Verified locally & in CI (`416/416` workspace + EVM checks, plus `1` `mosoo-lez-v03` wire test):** `369` Rust workspace tests + `47` Foundry tests (`MosooZkBurnVerifierTest` exercises `MockRiscZeroVerifier` and `MockRiscZeroRouterV31` `0xe71e6620` selector routing locally; live Sepolia verifier router broadcast requires funded operator keys).
- **Live read-only LEZ `v0.4.1` RPC probe:** `python3 scripts/lez_deploy.py --probe-v04` verified against `https://testnet.lez.logos.co` (`getZoneId`, `getLastBlockId`, `getFeeState`, `getSequencerStatus`). Live on-chain `v0.4.1` program deployment awaits funded `v0.4.1` accounts.
