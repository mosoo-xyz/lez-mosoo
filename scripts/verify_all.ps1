# Mosoo: Complete Verification & Test Suite Runner (PowerShell)
$ErrorActionPreference = "Stop"

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$Label failed with exit code $LASTEXITCODE"
    }
}

Write-Host "=====================================================================" -ForegroundColor Cyan
Write-Host "  Mosoo: Complete Verification & Test Suite Runner (Logos RFP-021)   " -ForegroundColor Cyan
Write-Host "=====================================================================" -ForegroundColor Cyan

Write-Host "`n[1/18] Checking entire workspace compilation..." -ForegroundColor Yellow
Invoke-Checked "cargo check --workspace" { cargo check --workspace }

Write-Host "`n[2/18] Running all workspace Rust unit, integration & doc-tests (359 tests)..." -ForegroundColor Yellow
Invoke-Checked "cargo test --workspace" { cargo test --workspace }

Write-Host "`n[3/18] Running Two-Way Bridge End-to-End Integration Suite (25 tests)..." -ForegroundColor Yellow
Invoke-Checked "two_way_bridge_tests" { cargo test --test two_way_bridge_tests }

Write-Host "`n[4/18] Running Adversarial & Mutation Test Suite (50 tests, 42 attack vectors)..." -ForegroundColor Yellow
Invoke-Checked "adversarial_mutation_tests" { cargo test --test adversarial_mutation_tests }

Write-Host "`n[5/18] Running Security Hardening & Boundary Suite (60 tests)..." -ForegroundColor Yellow
Invoke-Checked "security_hardening_tests" { cargo test --test security_hardening_tests }

Write-Host "`n[6/18] Running Privacy & Zero-Correlation Test Suite (6 tests)..." -ForegroundColor Yellow
Invoke-Checked "privacy_and_correlation_tests" { cargo test --test privacy_and_correlation_tests }

Write-Host "`n[7/18] Running Offline LEZ v0.4-Target Conformance Tests (4 tests)..." -ForegroundColor Yellow
Invoke-Checked "lez_v04_acceptance_tests" { cargo test --test lez_v04_acceptance_tests }

Write-Host "`n[8/18] Running Offline Standalone LEZ Sequencer E2E Suite (4 tests)..." -ForegroundColor Yellow
Invoke-Checked "sequencer_e2e_tests" { cargo test --test sequencer_e2e_tests }

Write-Host "`n[9/18] Running Real Ethereum Beacon Chain Vector Tests (4 tests)..." -ForegroundColor Yellow
Invoke-Checked "real_chain_vectors_tests" { cargo test --test real_chain_vectors_tests }

Write-Host "`n[10/18] Running Daemon Operational Tests (20 tests)..." -ForegroundColor Yellow
Invoke-Checked "mosoo-daemon tests" { cargo test -p mosoo-daemon }

Write-Host "`n[11/18] Running Live Empirical Benchmark Suite & Emitting JSON Artifact..." -ForegroundColor Yellow
Invoke-Checked "mosoo-cli benchmarks" { cargo run -p mosoo-cli -- benchmarks }

Write-Host "`n[12/18] Running Canonical Ethereum Fixture Verification..." -ForegroundColor Yellow
Invoke-Checked "mosoo-cli demo fixture" { cargo run -p mosoo-cli -- demo --mode fixture }

Write-Host "`n[13/18] Running Clippy linter with zero warnings tolerance..." -ForegroundColor Yellow
Invoke-Checked "cargo clippy" { cargo clippy --workspace --all-targets -- -D warnings }

Write-Host "`n[14/18] Verifying code formatting..." -ForegroundColor Yellow
Invoke-Checked "cargo fmt --check" { cargo fmt --all -- --check }

Write-Host "`n[15/18] Verifying committed sequencer harness execution manifest..." -ForegroundColor Yellow
if (Get-Command py -ErrorAction SilentlyContinue) {
    $pyCmd = "py"
    $pyArgs = @("-3")
} elseif (Get-Command python3 -ErrorAction SilentlyContinue) {
    $pyCmd = "python3"
    $pyArgs = @()
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $pyCmd = "python"
    $pyArgs = @()
} else {
    Write-Error "Python 3 is required for manifest verification, but neither py, python3, nor python was found."
    exit 1
}
Invoke-Checked "scripts/verify-evidence.py" { & $pyCmd @($pyArgs + @("scripts/verify-evidence.py")) }

Write-Host "`n[16/18] Running Python subprocess evidence tamper-detection suite (8 mutations)..." -ForegroundColor Yellow
Invoke-Checked "scripts/test-evidence-mutation.py" { & $pyCmd @($pyArgs + @("scripts/test-evidence-mutation.py")) }

Write-Host "`n[17/18] Verifying Mosoo's own live LEZ v0.3.1 deployment & PDAs (Co5EYuBR...)..." -ForegroundColor Yellow
Invoke-Checked "scripts/verify-mosoo-lez.py" { & $pyCmd @($pyArgs + @("scripts/verify-mosoo-lez.py", "--allow-offline")) }

Write-Host "`n[18/18] Running Foundry Solidity EVM suite (`contracts/test/`, 46 tests)..." -ForegroundColor Yellow
$forgeCmd = $null
if (Get-Command forge -ErrorAction SilentlyContinue) {
    $forgeCmd = (Get-Command forge).Source
} elseif (Test-Path "$env:USERPROFILE\.foundry\bin\forge.exe") {
    $forgeCmd = "$env:USERPROFILE\.foundry\bin\forge.exe"
}
if ($forgeCmd) {
    Invoke-Checked "forge test" { & $forgeCmd test -vvv }
    $summaryLine = "  [SUCCESS] All 359 Rust + 46 Foundry = 405/405 checks passed!   "
} else {
    Write-Warning "Foundry (`forge`) not found on PATH or $env:USERPROFILE\.foundry\bin\forge.exe; skipping 46 Solidity tests (run in CI)."
    $summaryLine = "  [SUCCESS] All 359 Rust + Python checks passed (Foundry skipped)!  "
}

Write-Host "`n=====================================================================" -ForegroundColor Green
Write-Host $summaryLine -ForegroundColor Green
Write-Host "=====================================================================" -ForegroundColor Green
