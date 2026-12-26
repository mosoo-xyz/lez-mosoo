# Building & Reproducing Verification

This document covers turnkey Docker verification, host setup, deterministic RISC Zero guest ELF builds (`riscv32im-risc0-zkvm-elf` with `risc0-zkvm =3.1.0`), identifier boundaries, and test execution.

---

## 1. Prerequisites

- **Rust Toolchain:** `1.94.0+` (`Cargo.lock` v4, workspace pinned to `risc0-zkvm =3.1.0` & `risc0-build 3.0.7`)
- **Foundry:** `forge` & `solc` (`contracts/test/`)
- **Python 3.9+ & Node.js 20+:** Evidence, LEZ RPC, and EVM deploy scripts (`scripts/*.py`, `scripts/*.js`)
- **Docker:** Used for both turnkey verification ([`Dockerfile`](../Dockerfile), [`docker-compose.yml`](../docker-compose.yml)) and compiling the `riscv32im-risc0-zkvm-elf` guest ELF ([`docker/Dockerfile.guest`](../docker/Dockerfile.guest))

---

## 2. Binary & Identifier Boundaries

| Identifier | Value | Notes |
|---|---|---|
| **Archival LEZ v0.3.1 Program (`mosoo_lc`)** | `Co5EYuBRRS21wiawBQRXjMyEBUbbzquZM6LmNHYYo7Fg` | Deployed pre-reset on `https://testnet.lez.logos.co` (Block `81148`; offline archival checks pass `8/8` via `scripts/verify-mosoo-lez.py --allow-offline`) |
| **Archival LEZ v0.3.1 ImageID** | `961a7e12973295f5d728443b4ee3aea6131c9de03111aba40e6751adae8503e0` | Matches [`artifacts/programs/v0.3/mosoo_lc.bin`](../artifacts/programs/v0.3/mosoo_lc.bin) (`601,892` B package; `569,468` B user ELF; `SHA-256: 0fc6ce72...`) |
| **Archived Pre-3.1.0 Guest ELF (`mosoo-guest`)** | `SHA-256: 9f724da2cfddeebe43ed7e77923ed9e34ae15db1a154c43e1ed258522b13b736` | [`artifacts/v04-guest/mosoo-guest`](../artifacts/v04-guest/mosoo-guest) (`632,100` B `riscv32im-risc0-zkvm-elf`, `5` `PT_LOAD` segments / `0.46 MiB` memsz); CI rebuilds fresh `risc0-zkvm =3.1.0` ELFs via `docker/Dockerfile.guest` |
| **LEZ v0.4.1 Testnet ZoneId** | `52a0e23142834d7fd34215a14622015982d3c0b2e5c0252a74addf9bb6671bcb` | Live `getZoneId` on `https://testnet.lez.logos.co` (`v0.4.1`) |
| **Offline Harness Constant (`MOSOO_PROGRAM_ID`)** | `0x01ab35fda434bdfe7af601eabc14992b9ca807bc4ddfec46c896d81dc4961e1c` | Static Rust constant in `mosoo-core/src/types.rs` for offline harness PDA derivation |
| **Offline Harness Diagnostic ImageID** | `0x7a9f145e82c14d33b847226e90153dfa8801be4f5c318726aac90473512ed8b4` | Diagnostic ID emitted by offline `mosoo-cli` fixtures (`evidence/sequencer-harness-v04/run.tsv`) |

Running `cargo build -p mosoo-guest --release` on a host OS compiles a host executable for unit tests rather than the `riscv32im-risc0-zkvm-elf` guest ELF. Use `docker/Dockerfile.guest` or `cargo risczero build` for the zkVM target.

---

## 3. Turnkey Container Verification & Reproducible Guest ELF Build

Run the entire verification suite (Rust workspace tests, Clippy, rustfmt, Foundry EVM suite, Python verifiers, and JS checks) inside a clean `ubuntu:24.04` container:

```bash
docker compose run --rm verify
```

Build the deterministic `riscv32im-risc0-zkvm-elf` guest binary via [`docker/Dockerfile.guest`](../docker/Dockerfile.guest) (`Ubuntu 24.04`, `RUST_VERSION=1.94.0`, `clang`, `cmake`, `risc0-zkvm =3.1.0`, `SOURCE_DATE_EPOCH=1700000000`):

```bash
docker build -t mosoo-guest-builder -f docker/Dockerfile.guest .

CONTAINER_ID=$(docker create mosoo-guest-builder)
mkdir -p target/zkvm-elf
docker cp "${CONTAINER_ID}:/out/mosoo-guest" target/zkvm-elf/mosoo-guest
docker cp "${CONTAINER_ID}:/out/mosoo-guest.sha256" target/zkvm-elf/mosoo-guest.sha256
docker rm "${CONTAINER_ID}"

cat target/zkvm-elf/mosoo-guest.sha256
sha256sum target/zkvm-elf/mosoo-guest
```

Host-based Linux/macOS/WSL2 ELF build (without Docker):

```bash
curl -L https://risczero.com/install | bash
rzup install cargo-risczero
rzup install cpp
RUSTFLAGS='--cfg getrandom_backend="custom"' cargo risczero build --manifest-path methods/guest/Cargo.toml --release
sha256sum target/riscv32im-risc0-zkvm-elf/release/mosoo-guest
```

---

## 4. Running Host Workspace & Verification Suites

```bash
cargo check --workspace
cargo test --workspace
forge test -vvv
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo audit --ignore RUSTSEC-2026-0387 --ignore RUSTSEC-2025-0055

python3 scripts/verify-evidence.py
python3 scripts/test-evidence-mutation.py
python3 scripts/verify-mosoo-lez.py --allow-offline
python3 scripts/lez_deploy.py --self-test
python3 scripts/testnet-two-way-bridge.py --mode live
node --check scripts/deploy-locker.js scripts/deploy-zk-verifier.js scripts/deposit-eth.js
```

Bundled runners: [`scripts/verify_all.sh`](../scripts/verify_all.sh) (Linux/macOS), [`scripts/verify_all.ps1`](../scripts/verify_all.ps1) (Windows), and [`scripts/docker-verify.sh`](../scripts/docker-verify.sh).
