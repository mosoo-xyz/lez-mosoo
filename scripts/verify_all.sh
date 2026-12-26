#!/usr/bin/env bash
set -euo pipefail

echo "Mosoo verification suite"

echo ""
echo "[1/19] Checking workspace compilation..."
cargo check --workspace

echo ""
echo "[2/19] Running workspace Rust unit, integration & doc-tests..."
cargo test --workspace

echo ""
echo "[3/19] Running Two-Way Bridge integration suite..."
cargo test --test two_way_bridge_tests

echo ""
echo "[4/19] Running Adversarial & Mutation test suite..."
cargo test --test adversarial_mutation_tests

echo ""
echo "[5/19] Running Security Hardening suite..."
cargo test --test security_hardening_tests

echo ""
echo "[6/19] Running Privacy & Zero-Correlation test suite..."
cargo test --test privacy_and_correlation_tests

echo ""
echo "[7/19] Running Offline LEZ v0.4 conformance suite..."
cargo test --test lez_v04_acceptance_tests

echo ""
echo "[8/19] Running Offline LEZ sequencer E2E suite..."
cargo test --test sequencer_e2e_tests

echo ""
echo "[9/19] Running Real Ethereum Beacon Chain vector tests..."
cargo test --test real_chain_vectors_tests

echo ""
echo "[10/19] Running Daemon operational tests..."
cargo test -p mosoo-daemon

echo ""
echo "[11/19] Running LEZ v0.4.1 actor model tests..."
cargo test -p mosoo-lez-v04

echo ""
echo "[12/19] Running host benchmark suite..."
cargo run -p mosoo-cli -- benchmarks

echo ""
echo "[13/19] Running canonical Ethereum fixture walkthrough..."
cargo run -p mosoo-cli -- demo --mode fixture

echo ""
echo "[14/19] Running Clippy linter (-D warnings)..."
cargo clippy --workspace --all-targets -- -D warnings

echo ""
echo "[15/19] Verifying formatting..."
cargo fmt --all -- --check

echo ""
echo "[16/19] Verifying sequencer harness execution manifest..."
if command -v python3 >/dev/null 2>&1; then
    PY=python3
elif command -v python >/dev/null 2>&1; then
    PY=python
else
    echo "[-] Python 3 is required for manifest verification." >&2
    exit 1
fi
"${PY}" scripts/verify-evidence.py

echo ""
echo "[17/19] Running evidence tamper-detection suite..."
"${PY}" scripts/test-evidence-mutation.py

echo ""
echo "[18/19] Verifying LEZ archival artifacts and v0.4 deployer self-test..."
"${PY}" scripts/verify-mosoo-lez.py --allow-offline
"${PY}" scripts/lez_deploy.py --self-test

if command -v node >/dev/null 2>&1; then
    node --check scripts/deploy-locker.js
    node --check scripts/deploy-zk-verifier.js
    node --check scripts/deposit-eth.js
fi

echo ""
echo "[19/19] Running Foundry Solidity EVM suite..."
FORGE_BIN=""
if command -v forge >/dev/null 2>&1; then
    FORGE_BIN="$(command -v forge)"
elif [[ -x "${HOME}/.foundry/bin/forge" ]]; then
    FORGE_BIN="${HOME}/.foundry/bin/forge"
fi
if [[ -n "${FORGE_BIN}" ]]; then
    "${FORGE_BIN}" test -vvv
    SUMMARY="[PASS] Rust workspace, Python verifiers, JS scripts, and Foundry EVM suite passed."
else
    echo "[!] Warning: Foundry (forge) not found; skipping Solidity tests (run in CI)." >&2
    SUMMARY="[PASS] Rust workspace, Python verifiers, and JS scripts passed (Foundry skipped)."
fi

echo ""
echo "${SUMMARY}"
