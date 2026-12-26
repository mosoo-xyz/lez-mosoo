# Deployment Registry & Verification Boundaries

This document separates live deployed contracts/programs from local development and offline harness artifacts.

---

## 1. Environment Matrix

| Environment | Network / Endpoint | Status | On-Chain Assets | Scope Notes |
|---|---|---|---|---|
| **1. Ethereum Sepolia (`MosooLocker` v4 + RISC0 Router Metadata)** | EIP-155 `11155111` | Live EIP-170 hardened (`2-of-2` commissioned, shielded-only) | Contract `0xF94eA0F9Ecbf5c0edB780F871552164ad68d14Cd` (block `12119389`, tx `0x2af69c9c...`), `productionCommissioned = true`, irreversible `shieldedDepositsOnly = true` & `strictFixedDenominationMode = true`, `permanentlyRetireLegacyRoutes`, payload-bound 24h queue (`10,000 USDC/USDT`), `DepositCommitted` (`0x29a9a209...` & `0x5beca8cd...`, `0.01 ETH`), `UnlockedShieldedETH` (`0x9a986ef0...`, `0.01 ETH`). Official Sepolia `RiscZeroVerifierRouter` (`0x925d8331ddc0a1F0d96E68CF073DFE1d92b69187`, `v3.1.0` `0x8c915b50...` selector `0xe71e6620`) recorded in `contracts/deployments/sepolia.json` with `scripts/deploy-zk-verifier.js`. Historical v3 (`0x374B...`), v2 (`0xEFEf...`), and v1 (`0x7462...`) retained in `sepolia.json`. | Live Sepolia v4 settles outbound unlocks via `2-of-2` EIP-712 attesters; `MosooZkBurnVerifier` source & deploy script are tested locally against `MockRiscZeroRouterV31` and await funded Sepolia broadcast. |
| **2. LEZ Public Testnet v0.3.1 Archive (`mosoo_lc`)** | `https://testnet.lez.logos.co` (pre-reset) | Archived pre-reset (`30/30` on `v0.3.1`) | Program `Co5EYuBRRS21wiawBQRXjMyEBUbbzquZM6LmNHYYo7Fg` (block `81148`, `immutable = true`, ImageID `961a7e12...`, 6 ELF segments), 9 txs (`81154`–`81163`) decoded to Mainnet slot `15,632,352` / block `#26,392,691`. | Public testnet reset onto `v0.4.1`, pruning historical `v0.3.1` state; archival artifacts verify `8/8` offline via `scripts/verify-mosoo-lez.py --allow-offline`. |
| **3. LEZ `v0.4.1` Target Runtime & Offline Harness** | `https://testnet.lez.logos.co` (`v0.4.1`, `getZoneId = 52a0e231...`) | Live RPC probed read-only; actor suite passes locally | Workspace pins `risc0-zkvm =3.1.0` & `risc0-build 3.0.7` matching `v0.4.1`; `programs/mosoo-lez-v04` implements actor IO & `zone_id` binding; `daemon`, `cli`, and `scripts/lez_deploy.py` support `getZoneId`, `getLastBlockId`, `getFeeState`, `getAccountView`; `artifacts/idl/mosoo-v04-actor-idl.json` committed. | Live `v0.4.1` program deployment awaits funded `v0.4.1` test accounts; `mosoo-lez-v04` actor tests (`ActorLedger`), `369` Rust workspace tests, and `47` Foundry checks run locally and in CI (`docker/Dockerfile.guest` builds `risc0-zkvm =3.1.0` guest ELF in CI). |

---

## 2. Live Ethereum Sepolia Details (`contracts/deployments/sepolia.json`)

- **Active Hardened v4 Contract**: [`0xF94eA0F9Ecbf5c0edB780F871552164ad68d14Cd`](https://sepolia.etherscan.io/address/0xF94eA0F9Ecbf5c0edB780F871552164ad68d14Cd) (`CANONICAL_SEPOLIA_MOSOO_LOCKER_V4`)
  - Deploy Tx: `0x2af69c9cc3c5eb68ade512f4f913e361f1b369d29cb8cf69657cb3e58b70959a` (Block `12119389`)
  - Deployer / Attester 1: `0xb1DF758aEff9E23b8049a807B188B9B67652B212`
  - Guardian (non-owner, enforced across rotations): `0x528605F78c650Cf4d84705e3dB85db37b4de30a0`
  - Hardening Txs: `setShieldedDepositsOnly(true)` (`0x1bad410e...`), `setStrictFixedDenominationMode(true)` (`0x9b9b1fcb...`), `permanentlyRetireLegacyRoutes()` (`0xa955a123...`), `commissionLocker(2-of-2)` (`0x43358207...`)
  - `depositShieldedETH` (leaf `0`, `0.01 ETH`): `0x29a9a209e2beb5a18b0150a71e691e896b8306ef1b3002a14d6bdb6103e00e47` (Block `12119396`)
  - `unlockShieldedETH` (`2-of-2`, `0.01 ETH`): `0x9a986ef0e864a894e82b531ee710fab1c773ba71c265fc73db306d64f26404e8` (Block `12119398`)
  - Canonical `DepositCommitted` leaf (`leaf 1`, `0.01 ETH`): `0x5beca8cddc24ca97448b428b679642d88238df7b5502650a540817c2ccbc8c0c` (Block `12119399`)
- **Official RISC Zero Sepolia Router Config (`sepolia.json#riscZeroSepolia`)**:
  - `RiscZeroVerifierRouter`: `0x925d8331ddc0a1F0d96E68CF073DFE1d92b69187`
  - `RiscZeroGroth16Verifier` v3.1.0: `0x8c915b5071206C6E328BC18529586c513408aB3b` (`selector: 0xe71e6620`)
  - `RiscZeroGroth16Verifier` v3.2.0: `0x1C41Bfb0C782a517B68ac7aD6e737aFE3f85d7d3` (`selector: 0x73c457ba`)
  - Deploy helper: [`scripts/deploy-zk-verifier.js`](../scripts/deploy-zk-verifier.js)
- **Historical Locker Contracts**: v3 `0x374B9F073A6aC1aF2c147392319499e35E8C7e82`, v2 `0xEFEf6dA5f8690D6C1cE8EA83c19DFD72DE621B1b`, v1 `0x74625D146B8d9413F3c3976B323d94A739be7856`.

---

## 3. LEZ `v0.4.1` Public Testnet Parameters

| Parameter | Value | Method / Reference |
|---|---|---|
| Sequencer RPC | `https://testnet.lez.logos.co` | JSON-RPC 2.0 (camelCase `v0.4.1`) |
| Explorer | `https://explorer.testnet.lez.logos.co/` | Web explorer |
| Live Zone ID (`v0.4.1`) | `52a0e23142834d7fd34215a14622015982d3c0b2e5c0252a74addf9bb6671bcb` | `getZoneId` |
| Execution Gas Cap | `10,000,000` gas | `getFeeState.max_gas_exec` |
| Storage Gas Cap | `1,000,000` gas | `getFeeState.max_gas_stor` |
| Fee Program | `2TsGdKDWTY92X4vSBZzjzemZpThhyqNEdZJj3xBrQ9AZ` | `fee_core::fee_account_id()` |
| Program Loader | `JAQ5MVHbCkSYRzXunsrNuM2m1LS859PGveHfoYPAmcvZ` | `[0xFE; 32]` |
| Archival LEZ v0.3.1 `mosoo_lc` | `Co5EYuBRRS21wiawBQRXjMyEBUbbzquZM6LmNHYYo7Fg` | [`evidence/mosoo-testnet-v03/`](../evidence/mosoo-testnet-v03/README.md) |

```bash
python3 scripts/verify-mosoo-lez.py --allow-offline
python3 scripts/lez_deploy.py --probe-v04
python3 scripts/testnet-two-way-bridge.py --mode live
```
