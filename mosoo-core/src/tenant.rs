//! Multi-tenant bridge isolation, reciprocal chain/zone/program pairing hashes,
//! independent finality floors, protocol fee splits, and dual-sided rolling volume caps (RFP-022).

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, U256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::MosooError;

/// Absolute protocol fee ceiling in basis points (0.50%).
pub const MAX_PROTOCOL_FEE_BPS: u16 = 50;

/// Minimum finality depth matching 2 Ethereum Casper FFG epochs (64 slots).
pub const MIN_SAFE_FINALITY_SLOTS: u64 = 64;

/// 24-hour rolling cap window duration in seconds.
pub const TENANT_CAP_WINDOW_SECS: u64 = 86_400;

/// Isolated configuration for an independent bridge deployment tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeTenantConfig {
    pub tenant_id: [u8; 32],
    pub admin_authority: [u8; 32],
    pub evm_chain_id: u64,
    pub evm_vault: [u8; 20],
    pub lez_blockchain_id: u64,
    pub lez_zone_id: [u8; 32],
    pub lez_program_id: [u8; 32],
    /// Minimum Ethereum slots required before inbound deposits become claimable on LEZ.
    pub ethereum_deposit_finality: u64,
    /// Minimum LEZ slots/blocks required before outbound burns settle on Ethereum.
    pub lez_burn_finality: u64,
    /// Tenant floor below which governance cannot lower either finality threshold.
    pub minimum_safe_finality: u64,
    /// Mint fee in basis points (0..=50), applied on gross fixed denominations.
    pub mint_fee_bps: u16,
    /// Burn fee in basis points (0..=50).
    pub burn_fee_bps: u16,
    /// Share of collected fee allocated deterministically to the submitting relayer (0..=10_000 bps of the fee).
    pub relayer_share_of_fee_bps: u16,
    pub treasury_recipient: [u8; 20],
    pub paused: bool,
    pub daily_deposit_limit_wei: u128,
    pub daily_redemption_limit_wei: u128,
}

impl BridgeTenantConfig {
    /// Derives the tenant config PDA:
    /// `sha256("bridge_tenant" || tenant_id || evm_chain_id_le8 || lez_blockchain_id_le8 || lez_zone_id || lez_program_id)`.
    pub fn pda_address(&self) -> [u8; 32] {
        derive_bridge_tenant_pda(
            &self.tenant_id,
            self.evm_chain_id,
            self.lez_blockchain_id,
            &self.lez_zone_id,
            &self.lez_program_id,
        )
    }

    /// Computes reciprocal cryptographic binding across Ethereum and LEZ deployment coordinates.
    pub fn pairing_hash(&self) -> [u8; 32] {
        derive_pairing_hash(
            &self.tenant_id,
            self.evm_chain_id,
            &self.evm_vault,
            self.lez_blockchain_id,
            &self.lez_zone_id,
            &self.lez_program_id,
        )
    }

    /// Validates safety floors, fee ceilings, and non-zero caps fail-closed.
    pub fn validate(&self) -> Result<(), MosooError> {
        if self.tenant_id.iter().all(|&b| b == 0)
            || self.admin_authority.iter().all(|&b| b == 0)
            || self.evm_vault.iter().all(|&b| b == 0)
            || self.lez_zone_id.iter().all(|&b| b == 0)
            || self.lez_program_id.iter().all(|&b| b == 0)
            || self.treasury_recipient.iter().all(|&b| b == 0)
        {
            return Err(MosooError::InvalidBootstrap(
                "tenant configuration rejects zero addresses or identifiers".into(),
            ));
        }
        if self.evm_chain_id == 0 || self.lez_blockchain_id == 0 {
            return Err(MosooError::InvalidBootstrap(
                "tenant configuration rejects zero chain ids".into(),
            ));
        }
        if self.minimum_safe_finality < MIN_SAFE_FINALITY_SLOTS
            || self.ethereum_deposit_finality < self.minimum_safe_finality
            || self.lez_burn_finality < self.minimum_safe_finality
        {
            return Err(MosooError::InvalidBootstrap(
                "tenant finality depths violate minimum safe floor".into(),
            ));
        }
        if self.mint_fee_bps > MAX_PROTOCOL_FEE_BPS || self.burn_fee_bps > MAX_PROTOCOL_FEE_BPS {
            return Err(MosooError::InvalidBootstrap(
                "tenant protocol fee exceeds 50 bps ceiling".into(),
            ));
        }
        if self.relayer_share_of_fee_bps > 10_000 {
            return Err(MosooError::InvalidBootstrap(
                "relayer share of fee exceeds 10000 bps".into(),
            ));
        }
        if self.daily_deposit_limit_wei == 0 || self.daily_redemption_limit_wei == 0 {
            return Err(MosooError::InvalidBootstrap(
                "tenant rolling deposit and redemption limits must be non-zero".into(),
            ));
        }
        Ok(())
    }
}

/// Derives `BridgeTenantConfig PDA` from canonical seeds.
pub fn derive_bridge_tenant_pda(
    tenant_id: &[u8; 32],
    evm_chain_id: u64,
    lez_blockchain_id: u64,
    lez_zone_id: &[u8; 32],
    lez_program_id: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"bridge_tenant");
    hasher.update(tenant_id);
    hasher.update(evm_chain_id.to_le_bytes());
    hasher.update(lez_blockchain_id.to_le_bytes());
    hasher.update(lez_zone_id);
    hasher.update(lez_program_id);
    hasher.finalize().into()
}

/// Derives the cross-chain reciprocal pairing hash binding EVM and LEZ endpoints.
pub fn derive_pairing_hash(
    tenant_id: &[u8; 32],
    evm_chain_id: u64,
    evm_vault: &[u8; 20],
    lez_blockchain_id: u64,
    lez_zone_id: &[u8; 32],
    lez_program_id: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(32 + 32 + 20 + 32 + 32 + 32);
    buf.extend_from_slice(tenant_id);
    buf.extend_from_slice(&U256::from(evm_chain_id).to_be_bytes::<32>());
    buf.extend_from_slice(evm_vault);
    buf.extend_from_slice(&U256::from(lez_blockchain_id).to_be_bytes::<32>());
    buf.extend_from_slice(lez_zone_id);
    buf.extend_from_slice(lez_program_id);
    keccak256(&buf).0
}

/// Exact protocol + relayer fee breakdown alongside the fixed-denomination gross principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeAllocation {
    pub gross_principal: u128,
    pub total_fee: u128,
    pub relayer_reward: u128,
    pub treasury_fee: u128,
    /// Total gross deposit required (`gross_principal + total_fee`) so user-facing shielded notes
    /// preserve exact standard denomination buckets without net-amount fingerprinting.
    pub total_funding_required: u128,
}

/// Computes deterministic fee split on a separate fee channel preserving exact fixed denomination `gross_principal`.
pub fn compute_fixed_denomination_fee_split(
    gross_principal: u128,
    fee_bps: u16,
    relayer_share_of_fee_bps: u16,
) -> Result<FeeAllocation, MosooError> {
    if gross_principal == 0 {
        return Err(MosooError::InvalidBootstrap(
            "gross principal must be non-zero".into(),
        ));
    }
    if fee_bps > MAX_PROTOCOL_FEE_BPS {
        return Err(MosooError::InvalidBootstrap(
            "fee_bps exceeds 50 bps maximum".into(),
        ));
    }
    if relayer_share_of_fee_bps > 10_000 {
        return Err(MosooError::InvalidBootstrap(
            "relayer_share_of_fee_bps exceeds 10000".into(),
        ));
    }

    let total_fee = gross_principal
        .checked_mul(u128::from(fee_bps))
        .ok_or_else(|| MosooError::Internal("fee multiplication overflow".into()))?
        / 10_000;
    let relayer_reward = total_fee
        .checked_mul(u128::from(relayer_share_of_fee_bps))
        .ok_or_else(|| MosooError::Internal("relayer fee multiplication overflow".into()))?
        / 10_000;
    let treasury_fee = total_fee - relayer_reward;
    let total_funding_required = gross_principal
        .checked_add(total_fee)
        .ok_or_else(|| MosooError::Internal("gross funding addition overflow".into()))?;

    Ok(FeeAllocation {
        gross_principal,
        total_fee,
        relayer_reward,
        treasury_fee,
        total_funding_required,
    })
}

#[derive(Debug, Clone, Default)]
struct RollingWindowLedger {
    events: Vec<(u64, u128)>,
    head: usize,
    rolling_total: u128,
}

impl RollingWindowLedger {
    fn try_record(&mut self, ts: u64, amount: u128, limit: u128) -> Result<(), MosooError> {
        let cutoff = ts.saturating_sub(TENANT_CAP_WINDOW_SECS);
        let mut cleaned = 0usize;
        while self.head < self.events.len() && self.events[self.head].0 <= cutoff && cleaned < 64 {
            self.rolling_total = self.rolling_total.saturating_sub(self.events[self.head].1);
            self.head += 1;
            cleaned += 1;
        }
        let next = self
            .rolling_total
            .checked_add(amount)
            .ok_or_else(|| MosooError::Internal("rolling cap overflow".into()))?;
        if next > limit {
            return Err(MosooError::PredicateFailed);
        }
        self.rolling_total = next;
        self.events.push((ts, amount));
        Ok(())
    }
}

/// Multi-tenant registry enforcing per-tenant isolation, admin boundaries, and dual-sided rolling caps.
#[derive(Debug, Clone, Default)]
pub struct BridgeTenantRegistry {
    tenants: BTreeMap<[u8; 32], BridgeTenantConfig>,
    pairings: BTreeMap<[u8; 32], [u8; 32]>,
    deposit_caps: BTreeMap<[u8; 32], RollingWindowLedger>,
    redemption_caps: BTreeMap<[u8; 32], RollingWindowLedger>,
}

impl BridgeTenantRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_tenant(&mut self, config: BridgeTenantConfig) -> Result<[u8; 32], MosooError> {
        config.validate()?;
        if self.tenants.contains_key(&config.tenant_id) {
            return Err(MosooError::InvalidBootstrap(
                "tenant_id already registered".into(),
            ));
        }
        let pairing = config.pairing_hash();
        if self.pairings.contains_key(&pairing) {
            return Err(MosooError::InvalidBootstrap(
                "pairing_hash already registered".into(),
            ));
        }
        let tenant_id = config.tenant_id;
        self.pairings.insert(pairing, tenant_id);
        self.tenants.insert(tenant_id, config);
        Ok(pairing)
    }

    pub fn get(&self, tenant_id: &[u8; 32]) -> Option<&BridgeTenantConfig> {
        self.tenants.get(tenant_id)
    }

    pub fn set_paused(
        &mut self,
        caller: &[u8; 32],
        tenant_id: &[u8; 32],
        paused: bool,
    ) -> Result<(), MosooError> {
        let cfg = self
            .tenants
            .get_mut(tenant_id)
            .ok_or(MosooError::UnconfiguredTrustedCheckpoint { chain_id: 0 })?;
        if caller != &cfg.admin_authority {
            return Err(MosooError::DomainSeparationFailed);
        }
        cfg.paused = paused;
        Ok(())
    }

    pub fn update_finality_depths(
        &mut self,
        caller: &[u8; 32],
        tenant_id: &[u8; 32],
        ethereum_deposit_finality: u64,
        lez_burn_finality: u64,
    ) -> Result<(), MosooError> {
        let cfg = self
            .tenants
            .get_mut(tenant_id)
            .ok_or(MosooError::UnconfiguredTrustedCheckpoint { chain_id: 0 })?;
        if caller != &cfg.admin_authority {
            return Err(MosooError::DomainSeparationFailed);
        }
        if ethereum_deposit_finality < cfg.minimum_safe_finality
            || lez_burn_finality < cfg.minimum_safe_finality
        {
            return Err(MosooError::InvalidBootstrap(
                "cannot lower finality depth below minimum_safe_finality".into(),
            ));
        }
        cfg.ethereum_deposit_finality = ethereum_deposit_finality;
        cfg.lez_burn_finality = lez_burn_finality;
        Ok(())
    }

    /// Verifies that an incoming proof or cross-chain action strictly matches `tenant_id`'s
    /// active pairing, chain, vault, zone, and program coordinates and is not paused.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_scoped_action(
        &self,
        tenant_id: &[u8; 32],
        claimed_pairing_hash: &[u8; 32],
        evm_chain_id: u64,
        evm_vault: &[u8; 20],
        lez_blockchain_id: u64,
        lez_zone_id: &[u8; 32],
        lez_program_id: &[u8; 32],
    ) -> Result<&BridgeTenantConfig, MosooError> {
        let cfg = self
            .tenants
            .get(tenant_id)
            .ok_or(MosooError::UnconfiguredTrustedCheckpoint {
                chain_id: evm_chain_id,
            })?;
        if cfg.paused {
            return Err(MosooError::PredicateFailed);
        }
        let derived = derive_pairing_hash(
            tenant_id,
            evm_chain_id,
            evm_vault,
            lez_blockchain_id,
            lez_zone_id,
            lez_program_id,
        );
        if &derived != claimed_pairing_hash || derived != cfg.pairing_hash() {
            return Err(MosooError::DomainSeparationFailed);
        }
        if self.pairings.get(&derived) != Some(tenant_id) {
            return Err(MosooError::DomainSeparationFailed);
        }
        Ok(cfg)
    }

    pub fn record_deposit(
        &mut self,
        tenant_id: &[u8; 32],
        amount: u128,
        timestamp_secs: u64,
    ) -> Result<(), MosooError> {
        let cfg = self
            .tenants
            .get(tenant_id)
            .ok_or(MosooError::UnconfiguredTrustedCheckpoint { chain_id: 0 })?;
        if cfg.paused {
            return Err(MosooError::PredicateFailed);
        }
        self.deposit_caps.entry(*tenant_id).or_default().try_record(
            timestamp_secs,
            amount,
            cfg.daily_deposit_limit_wei,
        )
    }

    pub fn record_redemption(
        &mut self,
        tenant_id: &[u8; 32],
        amount: u128,
        timestamp_secs: u64,
    ) -> Result<(), MosooError> {
        let cfg = self
            .tenants
            .get(tenant_id)
            .ok_or(MosooError::UnconfiguredTrustedCheckpoint { chain_id: 0 })?;
        if cfg.paused {
            return Err(MosooError::PredicateFailed);
        }
        self.redemption_caps
            .entry(*tenant_id)
            .or_default()
            .try_record(timestamp_secs, amount, cfg.daily_redemption_limit_wei)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tenant(tag: u8, admin: u8, vault: u8, zone: u8) -> BridgeTenantConfig {
        BridgeTenantConfig {
            tenant_id: [tag; 32],
            admin_authority: [admin; 32],
            evm_chain_id: 11_155_111,
            evm_vault: [vault; 20],
            lez_blockchain_id: 401,
            lez_zone_id: [zone; 32],
            lez_program_id: [0x77; 32],
            ethereum_deposit_finality: 64,
            lez_burn_finality: 64,
            minimum_safe_finality: 64,
            mint_fee_bps: 20,
            burn_fee_bps: 25,
            relayer_share_of_fee_bps: 2_500,
            treasury_recipient: [0x99; 20],
            paused: false,
            daily_deposit_limit_wei: 50_000_000_000_000_000_000,
            daily_redemption_limit_wei: 50_000_000_000_000_000_000,
        }
    }

    #[test]
    fn multi_tenant_isolation_and_admin_boundaries() {
        let mut reg = BridgeTenantRegistry::new();
        let cfg_a = sample_tenant(0x0a, 0xa1, 0xaa, 0x10);
        let cfg_b = sample_tenant(0x0b, 0xb1, 0xbb, 0x20);
        let pair_a = reg.register_tenant(cfg_a.clone()).unwrap();
        let pair_b = reg.register_tenant(cfg_b.clone()).unwrap();
        assert_ne!(pair_a, pair_b);
        assert_ne!(cfg_a.pda_address(), cfg_b.pda_address());

        // Cross-tenant proof replay against Tenant B fails.
        assert!(reg
            .verify_scoped_action(
                &cfg_b.tenant_id,
                &pair_a,
                cfg_a.evm_chain_id,
                &cfg_a.evm_vault,
                cfg_a.lez_blockchain_id,
                &cfg_a.lez_zone_id,
                &cfg_a.lez_program_id,
            )
            .is_err());

        // Wrong zone fails even under correct tenant_id and pairing hash check.
        assert!(reg
            .verify_scoped_action(
                &cfg_a.tenant_id,
                &pair_a,
                cfg_a.evm_chain_id,
                &cfg_a.evm_vault,
                cfg_a.lez_blockchain_id,
                &cfg_b.lez_zone_id,
                &cfg_a.lez_program_id,
            )
            .is_err());

        // Tenant A admin cannot mutate or pause Tenant B.
        assert!(reg
            .set_paused(&cfg_a.admin_authority, &cfg_b.tenant_id, true)
            .is_err());
        assert!(reg
            .update_finality_depths(&cfg_a.admin_authority, &cfg_b.tenant_id, 128, 128)
            .is_err());

        // Tenant B admin cannot drop below minimum_safe_finality.
        assert!(reg
            .update_finality_depths(&cfg_b.admin_authority, &cfg_b.tenant_id, 32, 64)
            .is_err());
        assert!(reg
            .update_finality_depths(&cfg_b.admin_authority, &cfg_b.tenant_id, 96, 128)
            .is_ok());
    }

    #[test]
    fn fixed_denomination_fee_split_and_rolling_caps() {
        let split = compute_fixed_denomination_fee_split(100_000_000, 50, 2_000).unwrap();
        assert_eq!(split.gross_principal, 100_000_000);
        assert_eq!(split.total_fee, 500_000);
        assert_eq!(split.relayer_reward, 100_000);
        assert_eq!(split.treasury_fee, 400_000);
        assert_eq!(split.total_funding_required, 100_500_000);
        assert!(compute_fixed_denomination_fee_split(100, 51, 0).is_err());

        let mut reg = BridgeTenantRegistry::new();
        let mut cfg = sample_tenant(0x01, 0x02, 0x03, 0x04);
        cfg.daily_deposit_limit_wei = 1_000;
        cfg.daily_redemption_limit_wei = 500;
        reg.register_tenant(cfg.clone()).unwrap();

        reg.record_deposit(&cfg.tenant_id, 600, 1_000).unwrap();
        assert!(reg.record_deposit(&cfg.tenant_id, 401, 2_000).is_err());
        // Expires after 24h window
        reg.record_deposit(&cfg.tenant_id, 900, 1_000 + TENANT_CAP_WINDOW_SECS + 1)
            .unwrap();

        reg.record_redemption(&cfg.tenant_id, 500, 1_000).unwrap();
        assert!(reg.record_redemption(&cfg.tenant_id, 1, 2_000).is_err());
    }
}
