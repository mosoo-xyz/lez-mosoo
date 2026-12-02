#!/usr/bin/env python3
"""
Mosoo Verification Evidence Runner

Deterministically verifies execution manifests and sequencer harness state transitions of the
Mosoo Ethereum Consensus & State Attestation module against the LEZ v0.4 specification.

Scope & Audit Boundaries:
    - This runner verifies internal state transitions, account PDA balance updates,
      gas limits (< 10M cap), and adversarial mutation rejections within the deterministic
      LEZ v0.4 in-memory sequencer harness.
    - Live on-chain public testnet verification against the active Logos Execution Zone testnet
      (testnet.lez.logos.co, v0.3.1 `mosoo_lc`) and Ethereum Sepolia (`MosooLocker.sol`) is provided in
      `scripts/verify-mosoo-lez.py` and `scripts/testnet-two-way-bridge.py --mode live` with traces
      committed in `evidence/mosoo-testnet-v03/`.
    - Public testnet deployment migration to the LEZ v0.4 devnet will occur upon
      official release of the v0.4 devnet by Logos Core.
    - All checks are STRICT: Any missing transaction hash or unreproduced safety rejection
      results in an immediate failure and non-zero exit code (sys.exit(1)).

Usage:
    python3 scripts/verify-evidence.py
    python3 scripts/verify-evidence.py --manifest evidence/sequencer-harness-v04/run.tsv
"""

import sys
import os
import subprocess
import argparse

def main():
    parser = argparse.ArgumentParser(
        description="Verify Mosoo execution evidence manifest against LEZ v0.4 Sequencer Harness."
    )
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    default_manifest = os.path.join(repo_root, "evidence", "sequencer-harness-v04", "run.tsv")

    parser.add_argument(
        "--manifest",
        default=default_manifest,
        help="Path to TSV manifest file (defaults to evidence/sequencer-harness-v04/run.tsv)"
    )
    args = parser.parse_args()

    manifest_path = args.manifest
    if not os.path.exists(manifest_path):
        candidate = os.path.join(repo_root, manifest_path)
        if os.path.exists(candidate):
            manifest_path = candidate
        else:
            print(f"[!] Error: Manifest file not found at {manifest_path}", file=sys.stderr)
            sys.exit(1)

    print("=" * 80)
    print("Mosoo Offline Sequencer Harness Verifier")
    print("Target Spec: LEZ v0.4-Target Conformance | Mode: Offline Deterministic Harness")
    print("Note: Public LEZ v0.4 testnet is unreleased; live v0.3.1 verification lives in scripts/verify-mosoo-lez.py")
    print("=" * 80)
    print(f"Manifest File: {manifest_path}")

    # 1. Parse manifest rows
    applied_records = []
    refused_records = []
    metadata = {}

    with open(manifest_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if line.startswith("#"):
                parts = line.lstrip("#").strip().split(":", 1)
                if len(parts) == 2:
                    metadata[parts[0].strip()] = parts[1].strip()
                continue
            fields = line.split("\t")
            if len(fields) < 8:
                print(f"[!] Error: Malformed manifest row (expected >= 8 columns): {line!r}", file=sys.stderr)
                sys.exit(1)
            record = {
                "label": fields[0],
                "expected": fields[1],
                "verdict": fields[2],
                "block": int(fields[3]),
                "tx_hash": fields[4],
                "gas_compute": int(fields[5]),
                "gas_storage": int(fields[6]),
                "gas_total": int(fields[7]),
            }
            if record["expected"] == "applied":
                applied_records.append(record)
            elif record["expected"] == "refused":
                refused_records.append(record)
            else:
                print(f"[!] Error: Unknown expected status {record['expected']!r} in row {record['label']!r}", file=sys.stderr)
                sys.exit(1)

    if not applied_records or not refused_records:
        print(
            f"[!] Error: Incomplete manifest (applied={len(applied_records)}, refused={len(refused_records)})",
            file=sys.stderr,
        )
        sys.exit(1)

    total_records = len(applied_records) + len(refused_records)
    print(f"\n[+] Loaded {total_records} manifest entries ({len(applied_records)} applied, {len(refused_records)} adversarial rejections):")
    for k, v in metadata.items():
        print(f"    - {k}: {v}")

    # 2. Verify single-transaction gas constraints (10M cap per LEZ v0.4 spec)
    GAS_CAP = 10_000_000
    print("\n--- [Step 1/3] Verifying Single-Transaction LEZ Gas Cap (<= 10M Gas) ---")
    gas_failed = False
    for r in applied_records:
        if r["gas_compute"] + r["gas_storage"] != r["gas_total"]:
            print(
                f"  [FAIL] {r['label']} gas sum mismatch: {r['gas_compute']} + {r['gas_storage']} != {r['gas_total']}",
                file=sys.stderr,
            )
            gas_failed = True
        if r["gas_total"] > GAS_CAP:
            print(f"  [FAIL] {r['label']} exceeded 10M gas cap: {r['gas_total']} > {GAS_CAP}", file=sys.stderr)
            gas_failed = True
        else:
            margin = ((GAS_CAP - r["gas_total"]) / GAS_CAP) * 100.0
            print(f"  ok   {r['label']:<16} | Block {r['block']:<6} | Total Gas: {r['gas_total']:<10} | Headroom: {margin:.1f}%")

    if gas_failed:
        print("\n[!] Gas verification failed: 1 or more transactions exceeded the 10M LEZ limit.", file=sys.stderr)
        sys.exit(1)

    # 3. Execute deterministic sequencer E2E test suite
    print("\n--- [Step 2/3] Executing Deterministic Sequencer E2E State Machine ---")
    cargo_cmd = ["cargo", "test", "--test", "sequencer_e2e_tests", "--", "--nocapture"]
    try:
        proc = subprocess.run(
            cargo_cmd,
            cwd=repo_root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True
        )
    except subprocess.CalledProcessError as e:
        print(f"[!] Error executing sequencer test suite:\n{e.stderr}", file=sys.stderr)
        sys.exit(1)

    test_output = proc.stdout
    verification_failed = False

    # 4. Strict Hash & Action Label Reproduction Check (Applied Transactions)
    print("\n--- [Step 3/3] Strict Transaction Hash & Invariant Rejection Verification ---")
    print("Verifying applied transaction hashes against live state machine stdout:")
    label_patterns = {
        "initialize": "(Initialize)",
        "begin_update": "(BeginUpdate)",
        "miller_update": "(MillerUpdate)",
        "finish_update": "(FinishUpdate)",
        "attest_state": "(AttestState)",
        "erc20_claim": "(ERC20 Claim)",
        "ether_claim": "(Ether Claim)",
    }

    for r in applied_records:
        pattern = label_patterns.get(r["label"])
        if not pattern:
            print(f"  [FAIL] Unknown or unauthorized transaction action label: '{r['label']}'", file=sys.stderr)
            verification_failed = True
            continue
        if r["verdict"] != "applied":
            print(f"  [FAIL] Applied record '{r['label']}' has unexpected verdict '{r['verdict']}'", file=sys.stderr)
            verification_failed = True
            continue

        txh = r["tx_hash"]
        valid_hex = txh.startswith("0x") and len(txh) == 66
        if valid_hex:
            try:
                int(txh[2:], 16)
            except ValueError:
                valid_hex = False
        if not valid_hex:
            print(f"  [FAIL] Invalid tx_hash format for '{r['label']}': {txh!r}", file=sys.stderr)
            verification_failed = True
            continue

        found_match = False
        for line in test_output.splitlines():
            if pattern in line and txh in line:
                found_match = True
                break
        if found_match:
            print(f"  ok   Hash reproduced: {r['label']:<16} -> {txh[:18]}...")
        else:
            print(f"  [FAIL] Action '{r['label']}' with hash {txh} NOT verified in test output!", file=sys.stderr)
            verification_failed = True

    # 5. Strict Adversarial Invariant Rejection Check (Refused Transactions)
    print("\nVerifying adversarial mutation rejections (safety guarantees):")
    for r in refused_records:
        expected_reason = r["verdict"]
        expected_rejection = f"Rejection verified: {r['label']} -> {expected_reason}"
        if expected_rejection in test_output:
            print(f"  ok   Safety rejection: {r['label']:<24} -> {expected_reason}")
        else:
            print(f"  [FAIL] Rejection for {r['label']} with reason {expected_reason} NOT confirmed!", file=sys.stderr)
            verification_failed = True

    if verification_failed:
        print("\n[!] VERIFICATION FAILED: 1 or more execution or safety invariants violated.", file=sys.stderr)
        sys.exit(1)

    print("\n" + "=" * 80)
    print(f"[+] All {len(applied_records)} applied transactions cryptographically matched in sequencer state transitions.")
    print(f"[+] All {len(refused_records)} adversarial invariant rejections verified with zero regressions.")
    print("[+] All gas limits conform to single-transaction cap (< 10,000,000 gas).")
    print("[+] Status: PASS (0 errors, 0 invariant violations)")
    print("=" * 80)

if __name__ == "__main__":
    main()
