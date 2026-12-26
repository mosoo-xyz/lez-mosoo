#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

echo "[1/10] cargo check --workspace"
cargo check --workspace

echo "[2/10] cargo test --workspace"
cargo test --workspace

echo "[3/10] cargo clippy --workspace --all-targets -- -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "[4/10] cargo fmt --all -- --check"
cargo fmt --all -- --check

echo "[5/10] forge test -vvv"
if command -v forge >/dev/null 2>&1; then
  forge test -vvv
else
  echo "forge not found on PATH; skipping Solidity tests"
fi

echo "[6/10] node syntax checks"
node --check scripts/deploy-locker.js
node --check scripts/deploy-zk-verifier.js
node --check scripts/deposit-eth.js

echo "[7/10] scripts/verify-evidence.py"
python3 scripts/verify-evidence.py --manifest evidence/sequencer-harness-v04/run.tsv

echo "[8/10] scripts/test-evidence-mutation.py"
python3 scripts/test-evidence-mutation.py

echo "[9/10] scripts/verify-mosoo-lez.py --allow-offline"
python3 scripts/verify-mosoo-lez.py --allow-offline

echo "[10/10] scripts/lez_deploy.py --self-test"
python3 scripts/lez_deploy.py --self-test

if command -v cargo-audit >/dev/null 2>&1; then
  cargo audit --ignore RUSTSEC-2026-0387 --ignore RUSTSEC-2025-0055
fi

echo "All Mosoo verification steps completed cleanly."
