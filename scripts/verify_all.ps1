# Mosoo Verification & Test Suite Runner (Windows PowerShell)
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

Write-Host "Mosoo verification suite" -ForegroundColor Cyan

Write-Host "`n[1/19] Checking workspace compilation..." -ForegroundColor Yellow
Invoke-Checked "cargo check --workspace" { cargo check --workspace }

Write-Host "`n[2/19] Running workspace Rust unit, integration & doc-tests..." -ForegroundColor Yellow
Invoke-Checked "cargo test --workspace" { cargo test --workspace }

Write-Host "`n[3/19] Running Two-Way Bridge integration suite..." -ForegroundColor Yellow
Invoke-Checked "two_way_bridge_tests" { cargo test --test two_way_bridge_tests }

Write-Host "`n[4/19] Running Adversarial & Mutation test suite..." -ForegroundColor Yellow
Invoke-Checked "adversarial_mutation_tests" { cargo test --test adversarial_mutation_tests }

Write-Host "`n[5/19] Running Security Hardening suite..." -ForegroundColor Yellow
Invoke-Checked "security_hardening_tests" { cargo test --test security_hardening_tests }

Write-Host "`n[6/19] Running Privacy & Zero-Correlation test suite..." -ForegroundColor Yellow
Invoke-Checked "privacy_and_correlation_tests" { cargo test --test privacy_and_correlation_tests }

Write-Host "`n[7/19] Running Offline LEZ v0.4 conformance suite..." -ForegroundColor Yellow
Invoke-Checked "lez_v04_acceptance_tests" { cargo test --test lez_v04_acceptance_tests }

Write-Host "`n[8/19] Running Offline LEZ sequencer E2E suite..." -ForegroundColor Yellow
Invoke-Checked "sequencer_e2e_tests" { cargo test --test sequencer_e2e_tests }

Write-Host "`n[9/19] Running Real Ethereum Beacon Chain vector tests..." -ForegroundColor Yellow
Invoke-Checked "real_chain_vectors_tests" { cargo test --test real_chain_vectors_tests }

Write-Host "`n[10/19] Running Daemon operational tests..." -ForegroundColor Yellow
Invoke-Checked "mosoo-daemon tests" { cargo test -p mosoo-daemon }

Write-Host "`n[11/19] Running LEZ v0.4.1 actor model tests..." -ForegroundColor Yellow
Invoke-Checked "mosoo-lez-v04 tests" { cargo test -p mosoo-lez-v04 }

Write-Host "`n[12/19] Running host benchmark suite..." -ForegroundColor Yellow
Invoke-Checked "mosoo-cli benchmarks" { cargo run -p mosoo-cli -- benchmarks }

Write-Host "`n[13/19] Running canonical Ethereum fixture walkthrough..." -ForegroundColor Yellow
Invoke-Checked "mosoo-cli demo fixture" { cargo run -p mosoo-cli -- demo --mode fixture }

Write-Host "`n[14/19] Running Clippy linter (-D warnings)..." -ForegroundColor Yellow
Invoke-Checked "cargo clippy" { cargo clippy --workspace --all-targets -- -D warnings }

Write-Host "`n[15/19] Verifying formatting..." -ForegroundColor Yellow
Invoke-Checked "cargo fmt --check" { cargo fmt --all -- --check }

Write-Host "`n[16/19] Verifying sequencer harness execution manifest..." -ForegroundColor Yellow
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
    Write-Error "Python 3 is required for manifest verification."
    exit 1
}
Invoke-Checked "scripts/verify-evidence.py" { & $pyCmd @($pyArgs + @("scripts/verify-evidence.py")) }

Write-Host "`n[17/19] Running evidence tamper-detection suite..." -ForegroundColor Yellow
Invoke-Checked "scripts/test-evidence-mutation.py" { & $pyCmd @($pyArgs + @("scripts/test-evidence-mutation.py")) }

Write-Host "`n[18/19] Verifying LEZ archival artifacts and v0.4 deployer self-test..." -ForegroundColor Yellow
Invoke-Checked "scripts/verify-mosoo-lez.py" { & $pyCmd @($pyArgs + @("scripts/verify-mosoo-lez.py", "--allow-offline")) }
Invoke-Checked "scripts/lez_deploy.py --self-test" { & $pyCmd @($pyArgs + @("scripts/lez_deploy.py", "--self-test")) }

if (Get-Command node -ErrorAction SilentlyContinue) {
    Invoke-Checked "node --check deploy-locker.js" { node --check scripts/deploy-locker.js }
    Invoke-Checked "node --check deploy-zk-verifier.js" { node --check scripts/deploy-zk-verifier.js }
    Invoke-Checked "node --check deposit-eth.js" { node --check scripts/deposit-eth.js }
}

Write-Host "`n[19/19] Running Foundry Solidity EVM suite..." -ForegroundColor Yellow
$forgeCmd = $null
if (Get-Command forge -ErrorAction SilentlyContinue) {
    $forgeCmd = (Get-Command forge).Source
} elseif (Test-Path "$env:USERPROFILE\.foundry\bin\forge.exe") {
    $forgeCmd = "$env:USERPROFILE\.foundry\bin\forge.exe"
}
if ($forgeCmd) {
    Invoke-Checked "forge test" { & $forgeCmd test -vvv }
    $summaryLine = "[PASS] Rust workspace, Python verifiers, JS scripts, and Foundry EVM suite passed."
} else {
    Write-Warning "Foundry (forge) not found; skipping Solidity tests (run in CI)."
    $summaryLine = "[PASS] Rust workspace, Python verifiers, and JS scripts passed (Foundry skipped)."
}

Write-Host "`n$summaryLine" -ForegroundColor Green
