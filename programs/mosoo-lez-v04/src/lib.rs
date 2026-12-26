//! LEZ v0.4.1 actor-model Ethereum consensus & state attestation program (`mosoo_lc_v04`).
//!
//! Aligns with `logos-blockchain/logos-execution-zone` tag `v0.4.1` (`lee_core` actor runtime):
//! - Public accounts and PDAs are addressed via `AccountId::for_public_pda` using prefix
//!   `b"/LEE/v0.2/AccountId/PDA/\x00\x00\x00\x00\x00\x00\x00\x00"`.
//! - Each actor mutates only its own `ReceiveInput::pre_state` and authorizes cross-PDA writes
//!   using `SyncMessage::with_pda_seeds` and `ReceiveInput::from_own_program`.
//! - All initialized instances, jobs, headers, and tenant configs bind `zone_id` (`getZoneId`).

pub mod actor_abi;
pub mod wire;

use std::{collections::BTreeMap, fmt};

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};

use actor_abi::{
    event_selector, write_once, AccountId, Actor, ActorState, PdaSeed, ProgramEvent, ReceiveInput,
    Response, SyncMessage, TransactionEvent,
};
use mosoo_core::{
    crypto,
    error::MosooError,
    inclusion::StateProof,
    tenant::{
        derive_pairing_hash, BridgeTenantConfig, MAX_PROTOCOL_FEE_BPS, MIN_SAFE_FINALITY_SLOTS,
    },
    types::{
        compute_sync_committee_period, HeaderRecord, LightClientUpdate, NetworkConfig, Predicate,
        PrivacyMode, SyncCommittee, CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS,
    },
    verifier,
};
use wire::{
    WireBeaconHeader, WireExecutionPayloadHeader, WireKeyWitness, WireNetworkConfig, WirePredicate,
    WirePrivacyMode, WireStateProof, WireSyncCommittee, WireUpdate,
};

pub const PROGRAM_NAME: &str = "mosoo_lc_v04";

pub const E_INVALID_INPUT: u32 = 8400;
pub const E_ZONE_MISMATCH: u32 = 8401;
pub const E_UNAUTHORIZED_ACTOR: u32 = 8402;
pub const E_EXISTS: u32 = 8403;
pub const E_NO_INSTANCE: u32 = 8404;
pub const E_NO_JOB: u32 = 8405;
pub const E_JOB_STEP: u32 = 8406;
pub const E_STALE: u32 = 8407;
pub const E_CORE_BASE: u32 = 8410;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorError {
    pub code: u32,
    pub message: String,
}

impl ActorError {
    fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn core(err: MosooError) -> Self {
        let offset = match err {
            MosooError::UnsupportedChain(_) => 1,
            MosooError::StaleUpdate { .. } => 2,
            MosooError::InsufficientParticipation { .. } => 3,
            MosooError::InvalidSignature => 4,
            MosooError::InvalidPublicKey(_) | MosooError::AggregationFailed => 5,
            MosooError::MissingCommitteeBranch | MosooError::SyncCommitteePeriodSkip { .. } => 6,
            MosooError::SyncCommitteeBranchInvalid => 7,
            MosooError::MissingExecutionPayload | MosooError::MissingExecutionPayloadBranch => 8,
            MosooError::ExecutionPayloadBranchInvalid => 9,
            MosooError::FinalityBranchInvalid => 10,
            MosooError::PredicateFailed => 11,
            MosooError::DomainSeparationFailed => 13,
            MosooError::WeakSubjectivityExpired { .. } => 14,
            MosooError::UnconfiguredTrustedCheckpoint { .. }
            | MosooError::UntrustedCheckpoint { .. }
            | MosooError::UnconfiguredGenesisValidatorsRoot => 15,
            _ => 17,
        };
        Self::new(E_CORE_BASE + offset, err.to_string())
    }
}

impl fmt::Display for ActorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "E{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ActorError {}

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn put<T: BorshSerialize>(val: &T) -> Vec<u8> {
    borsh::to_vec(val).expect("borsh serialization is infallible")
}

fn digest_borsh<T: BorshSerialize>(val: &T) -> [u8; 32] {
    Sha256::digest(put(val)).into()
}

fn emit_event<T: BorshSerialize>(name: &str, payload: &T) -> ProgramEvent {
    ProgramEvent {
        selector: event_selector(PROGRAM_NAME, name),
        data: put(payload),
    }
}

/// Derives the PDA seed for a light-client instance scoped to `(zone_id, instance_id)`.
#[must_use]
pub fn instance_seed(zone_id: &[u8; 32], instance_id: &[u8; 32]) -> PdaSeed {
    PdaSeed::new(sha256_parts(&[
        b"mosoo:v0.4:instance",
        zone_id,
        instance_id,
    ]))
}

#[must_use]
pub fn instance_account(
    program_id: &AccountId,
    zone_id: &[u8; 32],
    instance_id: &[u8; 32],
) -> AccountId {
    AccountId::for_public_pda(program_id, &instance_seed(zone_id, instance_id))
}

/// Derives the PDA seed for an in-flight pairing job scoped to `(zone_id, instance_id, job_id)`.
#[must_use]
pub fn job_seed(zone_id: &[u8; 32], instance_id: &[u8; 32], job_id: &[u8; 32]) -> PdaSeed {
    PdaSeed::new(sha256_parts(&[
        b"mosoo:v0.4:job",
        zone_id,
        instance_id,
        job_id,
    ]))
}

#[must_use]
pub fn job_account(
    program_id: &AccountId,
    zone_id: &[u8; 32],
    instance_id: &[u8; 32],
    job_id: &[u8; 32],
) -> AccountId {
    AccountId::for_public_pda(program_id, &job_seed(zone_id, instance_id, job_id))
}

/// Derives the PDA seed for an anchored Ethereum header scoped to `(zone_id, instance_id, slot)`.
#[must_use]
pub fn header_seed(zone_id: &[u8; 32], instance_id: &[u8; 32], slot: u64) -> PdaSeed {
    PdaSeed::new(sha256_parts(&[
        b"mosoo:v0.4:header",
        zone_id,
        instance_id,
        &slot.to_le_bytes(),
    ]))
}

#[must_use]
pub fn header_account(
    program_id: &AccountId,
    zone_id: &[u8; 32],
    instance_id: &[u8; 32],
    slot: u64,
) -> AccountId {
    AccountId::for_public_pda(program_id, &header_seed(zone_id, instance_id, slot))
}

/// Derives the PDA seed for an isolated bridge tenant scoped to `(zone_id, tenant_id)`.
#[must_use]
pub fn tenant_seed(zone_id: &[u8; 32], tenant_id: &[u8; 32]) -> PdaSeed {
    PdaSeed::new(sha256_parts(&[b"bridge_tenant", zone_id, tenant_id]))
}

#[must_use]
pub fn tenant_account(
    program_id: &AccountId,
    zone_id: &[u8; 32],
    tenant_id: &[u8; 32],
) -> AccountId {
    AccountId::for_public_pda(program_id, &tenant_seed(zone_id, tenant_id))
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct MosooInstanceState {
    pub zone_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub chain_id: u64,
    pub checkpoint: [u8; 32],
    pub genesis_validators_root: [u8; 32],
    pub network_config: Option<WireNetworkConfig>,
    pub min_participation: u16,
    pub weak_subjectivity_window: u64,
    pub current_slot: u64,
    pub current_committee_root: [u8; 32],
    pub next_committee_root: Option<[u8; 32]>,
    pub current_header_hash: [u8; 32],
    pub current_state_root: [u8; 32],
    pub execution_block_number: u64,
    pub execution_block_hash: [u8; 32],
    pub execution_state_root: [u8; 32],
    pub receipts_root: [u8; 32],
}

impl MosooInstanceState {
    #[must_use]
    pub fn to_header_record(&self, program_id: &AccountId) -> MosooHeaderState {
        let pda = instance_account(program_id, &self.zone_id, &self.instance_id);
        MosooHeaderState {
            zone_id: self.zone_id,
            instance_id: self.instance_id,
            instance_pda: pda.into_value(),
            chain_id: self.chain_id,
            genesis_validators_root: self.genesis_validators_root,
            slot: self.current_slot,
            beacon_block_root: self.current_header_hash,
            execution_block_number: self.execution_block_number,
            execution_block_hash: self.execution_block_hash,
            execution_state_root: self.execution_state_root,
            receipts_root: self.receipts_root,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct MosooHeaderState {
    pub zone_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub instance_pda: [u8; 32],
    pub chain_id: u64,
    pub genesis_validators_root: [u8; 32],
    pub slot: u64,
    pub beacon_block_root: [u8; 32],
    pub execution_block_number: u64,
    pub execution_block_hash: [u8; 32],
    pub execution_state_root: [u8; 32],
    pub receipts_root: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct MosooJobState {
    pub zone_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub job_id: [u8; 32],
    pub prev_digest: [u8; 32],
    pub next_state: MosooInstanceState,
    pub next_header: MosooHeaderState,
    pub agg_pk: [u8; 48],
    pub msg_g2: [u8; 96],
    pub sig: Vec<u8>,
    pub miller_result: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct MosooTenantState {
    pub zone_id: [u8; 32],
    pub tenant_id: [u8; 32],
    pub admin_authority: [u8; 32],
    pub pairing_hash: [u8; 32],
    pub evm_chain_id: u64,
    pub evm_vault: [u8; 20],
    pub lez_blockchain_id: u64,
    pub lez_program_id: [u8; 32],
    pub ethereum_deposit_finality: u64,
    pub lez_burn_finality: u64,
    pub minimum_safe_finality: u64,
    pub mint_fee_bps: u16,
    pub burn_fee_bps: u16,
    pub relayer_share_of_fee_bps: u16,
    pub treasury_recipient: [u8; 20],
    pub paused: bool,
    pub daily_deposit_limit_wei: u128,
    pub daily_redemption_limit_wei: u128,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ConsumerStatementDelivery {
    pub zone_id: [u8; 32],
    pub statement_id: [u8; 32],
    pub source_instance_id: [u8; 32],
    pub source_instance_pda: [u8; 32],
    pub attester_program_id: [u8; 32],
    pub chain_id: u64,
    pub slot: u64,
    pub proof_type_tag: u8,
    pub subject_key: [u8; 32],
    pub predicate_holds: bool,
    pub verified_value: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct InitPayload {
    pub zone_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub chain_id: u64,
    pub checkpoint: [u8; 32],
    pub network_config: Option<WireNetworkConfig>,
    pub min_participation: u16,
    pub weak_subjectivity_window: u64,
    pub header: WireBeaconHeader,
    pub committee: WireSyncCommittee,
    pub committee_branch: Vec<[u8; 32]>,
    pub execution_payload_header: Option<WireExecutionPayloadHeader>,
    pub execution_branch: Option<Vec<[u8; 32]>>,
    pub execution_rlp: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct BeginPayload {
    pub zone_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub update: WireUpdate,
    pub committee: WireSyncCommittee,
    pub witness: WireKeyWitness,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AttestPayload {
    pub zone_id: [u8; 32],
    pub chain_id: u64,
    pub slot: u64,
    pub proof: WireStateProof,
    pub predicate: WirePredicate,
    pub privacy_salt: Option<[u8; 32]>,
    pub privacy_mode: Option<WirePrivacyMode>,
    pub consumer: Option<Actor>,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TenantInitPayload {
    pub zone_id: [u8; 32],
    pub tenant_id: [u8; 32],
    pub admin_authority: [u8; 32],
    pub evm_chain_id: u64,
    pub evm_vault: [u8; 20],
    pub lez_blockchain_id: u64,
    pub ethereum_deposit_finality: u64,
    pub lez_burn_finality: u64,
    pub minimum_safe_finality: u64,
    pub mint_fee_bps: u16,
    pub burn_fee_bps: u16,
    pub relayer_share_of_fee_bps: u16,
    pub treasury_recipient: [u8; 20],
    pub daily_deposit_limit_wei: u128,
    pub daily_redemption_limit_wei: u128,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum V04Message {
    /// Target: `instance_pda`
    Init(InitPayload),
    /// Internal sync delivery targeting `header_pda`, authorized by caller PDA seed.
    RecordHeader { header: MosooHeaderState },
    /// Target: `instance_pda`
    Begin(BeginPayload),
    /// Internal sync delivery targeting `job_pda`, authorized by instance PDA seed.
    OpenJob { job: MosooJobState },
    /// Target: `job_pda`
    Miller { zone_id: [u8; 32] },
    /// Target: `job_pda`
    Finish { zone_id: [u8; 32] },
    /// Internal sync delivery targeting `instance_pda`, authorized by job PDA seed.
    ApplyAdvance {
        zone_id: [u8; 32],
        job_id: [u8; 32],
        prev_digest: [u8; 32],
        next_state: MosooInstanceState,
        next_header: MosooHeaderState,
    },
    /// Target: `header_pda`
    Attest(AttestPayload),
    /// Target: `tenant_pda`
    RegisterTenant(TenantInitPayload),
    /// Target: `tenant_pda`
    AuthorizeTenantScope {
        zone_id: [u8; 32],
        tenant_id: [u8; 32],
        claimed_pairing_hash: [u8; 32],
        evm_chain_id: u64,
        evm_vault: [u8; 20],
        lez_blockchain_id: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct InstanceInitializedEvent {
    pub zone_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub chain_id: u64,
    pub slot: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct JobStepEvent {
    pub zone_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub job_id: [u8; 32],
    pub step: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct AdvancedEvent {
    pub zone_id: [u8; 32],
    pub instance_id: [u8; 32],
    pub slot: u64,
    pub period: u64,
    pub block_number: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct StatementIssuedEvent {
    pub zone_id: [u8; 32],
    pub statement_id: [u8; 32],
    pub chain_id: u64,
    pub slot: u64,
    pub predicate_holds: bool,
}

#[must_use]
pub fn compute_job_id(
    zone_id: &[u8; 32],
    instance: &MosooInstanceState,
    update: &WireUpdate,
) -> [u8; 32] {
    sha256_parts(&[zone_id, &digest_borsh(instance), &digest_borsh(update)])
}

fn require_non_zero_zone(zone_id: &[u8; 32]) -> Result<(), ActorError> {
    if zone_id.iter().all(|&b| b == 0) {
        return Err(ActorError::new(
            E_ZONE_MISMATCH,
            "zone_id must be non-zero for LEZ v0.4 domain binding",
        ));
    }
    Ok(())
}

fn require_self_authorized(input: &ReceiveInput, context: &str) -> Result<(), ActorError> {
    if !input.from_own_program() || !input.is_authorized() {
        return Err(ActorError::new(
            E_UNAUTHORIZED_ACTOR,
            format!("{context} requires authorized sync delivery from own program"),
        ));
    }
    Ok(())
}

fn genesis_time_sec(chain_id: u64) -> Option<u64> {
    match chain_id {
        1 => Some(1_606_824_023),
        11_155_111 => Some(1_655_733_600),
        17_000 => Some(1_695_902_400),
        560_048 => Some(1_742_212_800),
        _ => None,
    }
}

fn stale_from_ms(chain_id: u64, slot: u64, window_slots: u64) -> Option<u64> {
    let gen_sec = genesis_time_sec(chain_id)?;
    let slot_sec = gen_sec.saturating_add(slot.saturating_mul(12));
    let stale_sec = slot_sec.saturating_add(window_slots.saturating_mul(12));
    Some(stale_sec.saturating_mul(1000))
}

fn fast_sync_committee_root(committee: &WireSyncCommittee) -> Result<[u8; 32], ActorError> {
    crypto::hash_tree_root_sync_committee_iter(
        committee.pubkeys.iter().map(|pk| pk.0.as_slice()),
        &committee.aggregate_pubkey.0,
    )
    .map_err(ActorError::core)
}

fn handle_init(input: &ReceiveInput, payload: &InitPayload) -> Result<Response, ActorError> {
    require_non_zero_zone(&payload.zone_id)?;
    let me = input.receiver.program_account_id;
    let expected_inst = instance_account(&me, &payload.zone_id, &payload.instance_id);
    if input.receiver.account_id != expected_inst {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "Init must target the deterministic zone-bound instance PDA",
        ));
    }
    if !input.pre_state.is_empty() {
        return Err(ActorError::new(
            E_EXISTS,
            "an instance already exists at this PDA",
        ));
    }

    let core_cfg: Option<NetworkConfig> = payload.network_config.as_ref().map(Into::into);
    if !crypto::is_supported_chain_or_configured(payload.chain_id, core_cfg.as_ref()) {
        return Err(ActorError::core(MosooError::UnsupportedChain(
            payload.chain_id,
        )));
    }
    let gvr = match core_cfg.as_ref() {
        Some(c) => c.genesis_validators_root,
        None => crypto::genesis_validators_root(payload.chain_id),
    };
    if gvr == [0u8; 32] {
        return Err(ActorError::core(
            MosooError::UnconfiguredGenesisValidatorsRoot,
        ));
    }
    if payload.checkpoint == [0u8; 32] || payload.header.slot == 0 {
        return Err(ActorError::core(MosooError::InvalidBootstrap(
            "checkpoint root and slot must be non-zero".into(),
        )));
    }
    if !(342..=512).contains(&payload.min_participation) {
        return Err(ActorError::core(MosooError::InvalidBootstrap(
            "min_participation must lie within 342..=512".into(),
        )));
    }
    if payload.weak_subjectivity_window == 0
        || payload.weak_subjectivity_window > CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS
    {
        return Err(ActorError::core(MosooError::WeakSubjectivityExpired {
            update_slot: payload.header.slot,
            current_slot: payload.header.slot,
        }));
    }

    let core_hdr = (&payload.header).into();
    let header_hash = crypto::hash_tree_root_beacon_header(&core_hdr);
    if header_hash != payload.checkpoint {
        return Err(ActorError::core(MosooError::UntrustedCheckpoint {
            chain_id: payload.chain_id,
        }));
    }

    let committee_leaf = fast_sync_committee_root(&payload.committee)?;
    let gindex = crypto::current_sync_committee_gindex(payload.chain_id, payload.header.slot);
    let computed_state =
        crypto::compute_branch_root_checked(committee_leaf, &payload.committee_branch, gindex)
            .map_err(ActorError::core)?;
    if computed_state != payload.header.state_root {
        return Err(ActorError::core(
            MosooError::BootstrapCommitteeBranchInvalid,
        ));
    }

    let (exec_block_num, exec_block_hash, exec_state_root, receipts_root) =
        if let (Some(exec), Some(branch)) = (
            payload.execution_payload_header.as_ref(),
            payload.execution_branch.as_ref(),
        ) {
            let core_payload = exec.into();
            verifier::verify_execution_payload_branch(
                payload.chain_id,
                &core_payload,
                &core_hdr,
                branch,
            )
            .map_err(ActorError::core)?;
            verifier::verify_execution_roots_and_number_binding(
                payload.chain_id,
                payload.header.slot,
                &core_payload,
                payload.execution_rlp.as_deref(),
            )
            .map_err(ActorError::core)?
        } else {
            (0, [0u8; 32], [0u8; 32], [0u8; 32])
        };

    let inst = MosooInstanceState {
        zone_id: payload.zone_id,
        instance_id: payload.instance_id,
        chain_id: payload.chain_id,
        checkpoint: payload.checkpoint,
        genesis_validators_root: gvr,
        network_config: payload.network_config.clone(),
        min_participation: payload.min_participation,
        weak_subjectivity_window: payload.weak_subjectivity_window,
        current_slot: payload.header.slot,
        current_committee_root: committee_leaf,
        next_committee_root: None,
        current_header_hash: header_hash,
        current_state_root: payload.header.state_root,
        execution_block_number: exec_block_num,
        execution_block_hash: exec_block_hash,
        execution_state_root: exec_state_root,
        receipts_root,
    };
    let hdr_rec = inst.to_header_record(&me);
    let hdr_acct = header_account(&me, &payload.zone_id, &payload.instance_id, hdr_rec.slot);
    let hdr_seed = header_seed(&payload.zone_id, &payload.instance_id, hdr_rec.slot);

    let mut resp = Response::set_state(put(&inst))
        .send_sync_raw(
            SyncMessage::new(
                Actor::new(hdr_acct, me),
                &V04Message::RecordHeader { header: hdr_rec },
            )
            .with_pda_seeds([hdr_seed]),
        )
        .event(emit_event(
            "InstanceInitialized",
            &InstanceInitializedEvent {
                zone_id: payload.zone_id,
                instance_id: payload.instance_id,
                chain_id: payload.chain_id,
                slot: payload.header.slot,
            },
        ));
    if let Some(limit_ms) = stale_from_ms(
        payload.chain_id,
        payload.header.slot,
        payload.weak_subjectivity_window,
    ) {
        resp = resp.until_timestamp(limit_ms);
    }
    Ok(resp)
}

fn handle_record_header(
    input: &ReceiveInput,
    header: MosooHeaderState,
) -> Result<Response, ActorError> {
    require_self_authorized(input, "RecordHeader")?;
    require_non_zero_zone(&header.zone_id)?;
    let me = input.receiver.program_account_id;
    let expected = header_account(&me, &header.zone_id, &header.instance_id, header.slot);
    if input.receiver.account_id != expected {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "RecordHeader targeted wrong header PDA",
        ));
    }
    let encoded = put(&header);
    let written = write_once(input.pre_state.as_slice(), encoded);
    Ok(Response::set_state(written))
}

fn handle_begin(input: &ReceiveInput, payload: &BeginPayload) -> Result<Response, ActorError> {
    require_non_zero_zone(&payload.zone_id)?;
    let me = input.receiver.program_account_id;
    let expected_inst = instance_account(&me, &payload.zone_id, &payload.instance_id);
    if input.receiver.account_id != expected_inst {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "Begin must target the deterministic instance PDA",
        ));
    }
    if input.pre_state.is_empty() {
        return Err(ActorError::new(
            E_NO_INSTANCE,
            "instance does not exist at target PDA",
        ));
    }
    let current: MosooInstanceState = borsh::from_slice(input.pre_state.as_slice())
        .map_err(|e| ActorError::new(E_INVALID_INPUT, format!("corrupt instance state: {e}")))?;
    if current.zone_id != payload.zone_id || current.instance_id != payload.instance_id {
        return Err(ActorError::new(
            E_ZONE_MISMATCH,
            "Begin payload zone_id or instance_id mismatch against actor pre_state",
        ));
    }

    let core_update: LightClientUpdate = (&payload.update).into();
    if core_update.finalized_header.slot <= current.current_slot {
        return Err(ActorError::core(MosooError::StaleUpdate {
            update_slot: core_update.finalized_header.slot,
            current_slot: current.current_slot,
        }));
    }
    if core_update
        .finalized_header
        .slot
        .saturating_sub(current.current_slot)
        > current.weak_subjectivity_window
        || core_update
            .signature_slot
            .saturating_sub(current.current_slot)
            > CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS
    {
        return Err(ActorError::core(MosooError::WeakSubjectivityExpired {
            update_slot: core_update.finalized_header.slot,
            current_slot: current.current_slot,
        }));
    }
    if core_update.attested_header.slot < core_update.finalized_header.slot
        || core_update.signature_slot < core_update.attested_header.slot
    {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "invalid update slot ordering",
        ));
    }

    let store_period = compute_sync_committee_period(current.current_slot);
    let sig_period = compute_sync_committee_period(core_update.signature_slot);
    let fin_period = compute_sync_committee_period(core_update.finalized_header.slot);

    let expected_comm_root = if sig_period == store_period {
        current.current_committee_root
    } else if sig_period == store_period + 1 {
        current
            .next_committee_root
            .ok_or_else(|| ActorError::core(MosooError::MissingCommitteeBranch))?
    } else if sig_period > store_period + 1 {
        return Err(ActorError::core(MosooError::SyncCommitteePeriodSkip {
            sig_period,
            current_period: store_period,
        }));
    } else {
        return Err(ActorError::core(MosooError::StaleUpdate {
            update_slot: core_update.signature_slot,
            current_slot: current.current_slot,
        }));
    };
    if fin_period == store_period + 1 && current.next_committee_root.is_none() {
        return Err(ActorError::core(MosooError::MissingCommitteeBranch));
    }
    if fin_period > store_period + 1 {
        return Err(ActorError::core(MosooError::SyncCommitteePeriodSkip {
            sig_period: fin_period,
            current_period: store_period,
        }));
    }

    let actual_comm_root = fast_sync_committee_root(&payload.committee)?;
    if actual_comm_root != expected_comm_root {
        return Err(ActorError::core(MosooError::SyncCommitteeBranchInvalid));
    }
    let core_comm: SyncCommittee = (&payload.committee).into();

    crypto::verify_sync_aggregate_lengths(
        &core_update.sync_aggregate.sync_committee_bits,
        &core_update.sync_aggregate.sync_committee_signature,
    )
    .map_err(ActorError::core)?;
    let participation =
        crypto::count_participation(&core_update.sync_aggregate.sync_committee_bits);
    if participation < current.min_participation as usize {
        return Err(ActorError::core(MosooError::InsufficientParticipation {
            actual: participation,
            required: current.min_participation as usize,
        }));
    }

    let core_cfg: Option<NetworkConfig> = current.network_config.as_ref().map(Into::into);
    let signing_root = crypto::compute_signing_root_with_config(
        &core_update.attested_header,
        current.chain_id,
        core_update.signature_slot,
        core_cfg.as_ref(),
    )
    .map_err(ActorError::core)?;
    let core_witness = (&payload.witness).into();
    let agg_pk = crypto::verify_complement_aggregate_pubkey(
        &core_comm,
        &core_update.sync_aggregate.sync_committee_bits,
        &core_witness,
    )
    .map_err(ActorError::core)?;
    let msg_g2 = crypto::blst_hash_to_g2(&signing_root);

    verifier::verify_finality_branch(
        current.chain_id,
        &core_update.finalized_header,
        &core_update.attested_header,
        &core_update.finality_branch,
    )
    .map_err(ActorError::core)?;

    let exec_payload = core_update
        .execution_payload_header
        .as_ref()
        .ok_or_else(|| ActorError::core(MosooError::MissingExecutionPayload))?;
    let exec_branch = core_update
        .execution_branch
        .as_ref()
        .ok_or_else(|| ActorError::core(MosooError::MissingExecutionPayloadBranch))?;
    verifier::verify_execution_payload_branch(
        current.chain_id,
        exec_payload,
        &core_update.finalized_header,
        exec_branch,
    )
    .map_err(ActorError::core)?;
    let (exec_block_num, exec_hash, exec_state_root, receipts_root) =
        verifier::verify_execution_roots_and_number_binding(
            current.chain_id,
            core_update.finalized_header.slot,
            exec_payload,
            core_update.execution_rlp.as_deref(),
        )
        .map_err(ActorError::core)?;

    let mut rotated_current_comm = current.current_committee_root;
    let mut next_comm_root = current.next_committee_root;
    if fin_period > store_period {
        rotated_current_comm = next_comm_root
            .take()
            .ok_or_else(|| ActorError::core(MosooError::MissingCommitteeBranch))?;
    }
    if let Some(ref nc) = core_update.next_sync_committee {
        let att_period = compute_sync_committee_period(core_update.attested_header.slot);
        let nb = core_update
            .next_sync_committee_branch
            .as_ref()
            .ok_or_else(|| ActorError::core(MosooError::MissingCommitteeBranch))?;
        verifier::verify_sync_committee_branch(
            current.chain_id,
            nc,
            &core_update.attested_header,
            nb,
        )
        .map_err(ActorError::core)?;
        if att_period == fin_period && next_comm_root.is_none() {
            next_comm_root =
                Some(crypto::hash_tree_root_sync_committee(nc).map_err(ActorError::core)?);
        }
    }

    let fin_hash = crypto::hash_tree_root_beacon_header(&core_update.finalized_header);
    let next_state = MosooInstanceState {
        current_slot: core_update.finalized_header.slot,
        current_committee_root: rotated_current_comm,
        next_committee_root: next_comm_root,
        current_header_hash: fin_hash,
        current_state_root: core_update.finalized_header.state_root,
        execution_block_number: exec_block_num,
        execution_block_hash: exec_hash,
        execution_state_root: exec_state_root,
        receipts_root,
        ..current.clone()
    };
    let next_header = next_state.to_header_record(&me);
    let jid = compute_job_id(&payload.zone_id, &current, &payload.update);
    let j_acct = job_account(&me, &payload.zone_id, &payload.instance_id, &jid);
    let j_seed = job_seed(&payload.zone_id, &payload.instance_id, &jid);
    let prev_digest = digest_borsh(&current);

    let job = MosooJobState {
        zone_id: payload.zone_id,
        instance_id: payload.instance_id,
        job_id: jid,
        prev_digest,
        next_state,
        next_header,
        agg_pk,
        msg_g2,
        sig: core_update.sync_aggregate.sync_committee_signature,
        miller_result: None,
    };

    let mut resp = Response::keep_state()
        .send_sync_raw(
            SyncMessage::new(Actor::new(j_acct, me), &V04Message::OpenJob { job })
                .with_pda_seeds([j_seed]),
        )
        .event(emit_event(
            "JobStep",
            &JobStepEvent {
                zone_id: payload.zone_id,
                instance_id: payload.instance_id,
                job_id: jid,
                step: 1,
            },
        ));
    if let Some(limit_ms) = stale_from_ms(
        current.chain_id,
        current.current_slot,
        current.weak_subjectivity_window,
    ) {
        resp = resp.until_timestamp(limit_ms);
    }
    Ok(resp)
}

fn handle_open_job(input: &ReceiveInput, job: MosooJobState) -> Result<Response, ActorError> {
    require_self_authorized(input, "OpenJob")?;
    require_non_zero_zone(&job.zone_id)?;
    let me = input.receiver.program_account_id;
    let expected_job = job_account(&me, &job.zone_id, &job.instance_id, &job.job_id);
    if input.receiver.account_id != expected_job {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "OpenJob targeted wrong job PDA",
        ));
    }
    if !input.pre_state.is_empty() && input.pre_state.as_slice() != put(&job).as_slice() {
        return Err(ActorError::new(
            E_EXISTS,
            "job PDA already open for a different transition",
        ));
    }
    Ok(Response::set_state(put(&job)))
}

fn handle_miller(input: &ReceiveInput, zone_id: [u8; 32]) -> Result<Response, ActorError> {
    require_non_zero_zone(&zone_id)?;
    if input.pre_state.is_empty() {
        return Err(ActorError::new(E_NO_JOB, "no open job at this PDA"));
    }
    let mut job: MosooJobState = borsh::from_slice(input.pre_state.as_slice())
        .map_err(|e| ActorError::new(E_INVALID_INPUT, format!("corrupt job state: {e}")))?;
    if job.zone_id != zone_id {
        return Err(ActorError::new(
            E_ZONE_MISMATCH,
            "Miller zone_id does not match job PDA zone_id",
        ));
    }
    let me = input.receiver.program_account_id;
    if input.receiver.account_id != job_account(&me, &job.zone_id, &job.instance_id, &job.job_id) {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "Miller targeted mismatched job PDA",
        ));
    }
    if job.miller_result.is_some() {
        return Err(ActorError::new(
            E_JOB_STEP,
            "Miller already completed for this job",
        ));
    }
    let ml = crypto::blst_two_miller_loops(&job.sig, &job.agg_pk, &job.msg_g2)
        .map_err(ActorError::core)?;
    job.miller_result = Some(ml.to_vec());

    Ok(Response::set_state(put(&job)).event(emit_event(
        "JobStep",
        &JobStepEvent {
            zone_id: job.zone_id,
            instance_id: job.instance_id,
            job_id: job.job_id,
            step: 2,
        },
    )))
}

fn handle_finish(input: &ReceiveInput, zone_id: [u8; 32]) -> Result<Response, ActorError> {
    require_non_zero_zone(&zone_id)?;
    if input.pre_state.is_empty() {
        return Err(ActorError::new(E_NO_JOB, "no open job at this PDA"));
    }
    let job: MosooJobState = borsh::from_slice(input.pre_state.as_slice())
        .map_err(|e| ActorError::new(E_INVALID_INPUT, format!("corrupt job state: {e}")))?;
    if job.zone_id != zone_id {
        return Err(ActorError::new(
            E_ZONE_MISMATCH,
            "Finish zone_id does not match job PDA zone_id",
        ));
    }
    let me = input.receiver.program_account_id;
    let j_acct = job_account(&me, &job.zone_id, &job.instance_id, &job.job_id);
    if input.receiver.account_id != j_acct {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "Finish targeted mismatched job PDA",
        ));
    }
    let ml = job
        .miller_result
        .as_ref()
        .ok_or_else(|| ActorError::new(E_JOB_STEP, "Miller step must complete before Finish"))?;
    let valid = crypto::blst_final_exp_and_verify(ml).map_err(ActorError::core)?;
    if !valid {
        return Err(ActorError::core(MosooError::InvalidSignature));
    }

    let inst_acct = instance_account(&me, &job.zone_id, &job.instance_id);
    let inst_seed = instance_seed(&job.zone_id, &job.instance_id);
    let j_seed = job_seed(&job.zone_id, &job.instance_id, &job.job_id);
    let job_id = job.job_id;
    let instance_id = job.instance_id;

    // Retire job state cleanly so completed jobs cannot be replayed.
    Ok(Response::set_state(Vec::new())
        .send_sync_raw(
            SyncMessage::new(
                Actor::new(inst_acct, me),
                &V04Message::ApplyAdvance {
                    zone_id: job.zone_id,
                    job_id,
                    prev_digest: job.prev_digest,
                    next_state: job.next_state,
                    next_header: job.next_header,
                },
            )
            .with_pda_seeds([j_seed, inst_seed]),
        )
        .event(emit_event(
            "JobStep",
            &JobStepEvent {
                zone_id,
                instance_id,
                job_id,
                step: 3,
            },
        )))
}

fn handle_apply_advance(
    input: &ReceiveInput,
    zone_id: [u8; 32],
    jid: [u8; 32],
    prev_digest: [u8; 32],
    next_state: MosooInstanceState,
    next_header: MosooHeaderState,
) -> Result<Response, ActorError> {
    require_self_authorized(input, "ApplyAdvance")?;
    require_non_zero_zone(&zone_id)?;
    let me = input.receiver.program_account_id;
    let expected_sender = job_account(&me, &zone_id, &next_state.instance_id, &jid);
    if input
        .from
        .is_none_or(|sender| sender.account_id != expected_sender)
    {
        return Err(ActorError::new(
            E_UNAUTHORIZED_ACTOR,
            "ApplyAdvance sender must be the verified job PDA actor",
        ));
    }
    if input.pre_state.is_empty() {
        return Err(ActorError::new(E_NO_INSTANCE, "target instance missing"));
    }
    let pre_digest: [u8; 32] = Sha256::digest(input.pre_state.as_slice()).into();
    if pre_digest != prev_digest {
        return Err(ActorError::new(
            E_STALE,
            "instance advanced concurrently before job finalized",
        ));
    }
    let current: MosooInstanceState = borsh::from_slice(input.pre_state.as_slice())
        .map_err(|e| ActorError::new(E_INVALID_INPUT, format!("corrupt instance state: {e}")))?;
    if current.zone_id != zone_id
        || next_state.zone_id != zone_id
        || next_state.instance_id != current.instance_id
        || next_state.chain_id != current.chain_id
        || next_state.current_slot <= current.current_slot
    {
        return Err(ActorError::new(
            E_STALE,
            "invalid zone or monotonic slot transition on ApplyAdvance",
        ));
    }

    let hdr_acct = header_account(&me, &zone_id, &next_state.instance_id, next_header.slot);
    let hdr_seed = header_seed(&zone_id, &next_state.instance_id, next_header.slot);
    let evt = AdvancedEvent {
        zone_id,
        instance_id: next_state.instance_id,
        slot: next_header.slot,
        period: compute_sync_committee_period(next_header.slot),
        block_number: next_header.execution_block_number,
    };

    Ok(Response::set_state(put(&next_state))
        .send_sync_raw(
            SyncMessage::new(
                Actor::new(hdr_acct, me),
                &V04Message::RecordHeader {
                    header: next_header,
                },
            )
            .with_pda_seeds([hdr_seed]),
        )
        .event(emit_event("Advanced", &evt)))
}

fn handle_attest(input: &ReceiveInput, payload: &AttestPayload) -> Result<Response, ActorError> {
    require_non_zero_zone(&payload.zone_id)?;
    if input.pre_state.is_empty() {
        return Err(ActorError::new(
            E_NO_INSTANCE,
            "no authenticated header recorded at this PDA",
        ));
    }
    let hdr: MosooHeaderState = borsh::from_slice(input.pre_state.as_slice())
        .map_err(|e| ActorError::new(E_INVALID_INPUT, format!("corrupt header state: {e}")))?;
    if hdr.zone_id != payload.zone_id
        || hdr.chain_id != payload.chain_id
        || hdr.slot != payload.slot
    {
        return Err(ActorError::new(
            E_ZONE_MISMATCH,
            "Attest header zone, chain_id, or slot mismatch",
        ));
    }
    if hdr.execution_state_root == [0u8; 32] || hdr.receipts_root == [0u8; 32] {
        return Err(ActorError::core(MosooError::MissingExecutionPayload));
    }

    let me = input.receiver.program_account_id;
    let expected_hdr = header_account(&me, &hdr.zone_id, &hdr.instance_id, hdr.slot);
    if input.receiver.account_id != expected_hdr {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "Attest targeted wrong header PDA",
        ));
    }

    let core_header = HeaderRecord {
        chain_id: hdr.chain_id,
        slot: hdr.slot,
        beacon_block_root: hdr.beacon_block_root,
        execution_block_hash: hdr.execution_block_hash,
        execution_state_root: hdr.execution_state_root,
        receipts_root: hdr.receipts_root,
    };
    let core_proof: StateProof = (&payload.proof)
        .try_into()
        .map_err(|e: &str| ActorError::new(E_INVALID_INPUT, e))?;
    let core_pred: Predicate = (&payload.predicate)
        .try_into()
        .map_err(|e: &str| ActorError::new(E_INVALID_INPUT, e))?;
    let core_mode: Option<PrivacyMode> = payload.privacy_mode.as_ref().map(Into::into);

    let stmt = verifier::verify_statement_against_authenticated_header(
        hdr.chain_id,
        hdr.instance_id,
        hdr.instance_pda,
        hdr.genesis_validators_root,
        &core_header,
        &core_proof,
        &core_pred,
        payload.privacy_salt,
        core_mode,
        None,
    )
    .map_err(ActorError::core)?;

    let mut resp = Response::keep_state().event(emit_event(
        "StatementIssued",
        &StatementIssuedEvent {
            zone_id: hdr.zone_id,
            statement_id: stmt.statement_id,
            chain_id: stmt.chain_id,
            slot: hdr.slot,
            predicate_holds: stmt.predicate_holds,
        },
    ));

    if let Some(consumer) = payload.consumer {
        let h_seed = header_seed(&hdr.zone_id, &hdr.instance_id, hdr.slot);
        let delivery = ConsumerStatementDelivery {
            zone_id: hdr.zone_id,
            statement_id: stmt.statement_id,
            source_instance_id: stmt.source_instance_id,
            source_instance_pda: stmt.source_instance_pda,
            attester_program_id: stmt.attester_program_id,
            chain_id: stmt.chain_id,
            slot: hdr.slot,
            proof_type_tag: stmt.proof_type_tag,
            subject_key: stmt.subject_key,
            predicate_holds: stmt.predicate_holds,
            verified_value: stmt.verified_value,
        };
        resp = resp.send_sync_raw(SyncMessage::new(consumer, &delivery).with_pda_seeds([h_seed]));
    }

    Ok(resp)
}

fn handle_register_tenant(
    input: &ReceiveInput,
    payload: &TenantInitPayload,
) -> Result<Response, ActorError> {
    require_non_zero_zone(&payload.zone_id)?;
    let me = input.receiver.program_account_id;
    let expected = tenant_account(&me, &payload.zone_id, &payload.tenant_id);
    if input.receiver.account_id != expected {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "RegisterTenant must target deterministic tenant PDA",
        ));
    }
    if !input.pre_state.is_empty() {
        return Err(ActorError::new(E_EXISTS, "tenant already registered"));
    }

    let cfg = BridgeTenantConfig {
        tenant_id: payload.tenant_id,
        admin_authority: payload.admin_authority,
        evm_chain_id: payload.evm_chain_id,
        evm_vault: payload.evm_vault,
        lez_blockchain_id: payload.lez_blockchain_id,
        lez_zone_id: payload.zone_id,
        lez_program_id: me.into_value(),
        ethereum_deposit_finality: payload.ethereum_deposit_finality,
        lez_burn_finality: payload.lez_burn_finality,
        minimum_safe_finality: payload.minimum_safe_finality,
        mint_fee_bps: payload.mint_fee_bps,
        burn_fee_bps: payload.burn_fee_bps,
        relayer_share_of_fee_bps: payload.relayer_share_of_fee_bps,
        treasury_recipient: payload.treasury_recipient,
        paused: false,
        daily_deposit_limit_wei: payload.daily_deposit_limit_wei,
        daily_redemption_limit_wei: payload.daily_redemption_limit_wei,
    };
    cfg.validate().map_err(ActorError::core)?;
    if cfg.minimum_safe_finality < MIN_SAFE_FINALITY_SLOTS
        || cfg.mint_fee_bps > MAX_PROTOCOL_FEE_BPS
        || cfg.burn_fee_bps > MAX_PROTOCOL_FEE_BPS
    {
        return Err(ActorError::new(
            E_INVALID_INPUT,
            "tenant policy bounds violated",
        ));
    }

    let state = MosooTenantState {
        zone_id: payload.zone_id,
        tenant_id: cfg.tenant_id,
        admin_authority: cfg.admin_authority,
        pairing_hash: cfg.pairing_hash(),
        evm_chain_id: cfg.evm_chain_id,
        evm_vault: cfg.evm_vault,
        lez_blockchain_id: cfg.lez_blockchain_id,
        lez_program_id: cfg.lez_program_id,
        ethereum_deposit_finality: cfg.ethereum_deposit_finality,
        lez_burn_finality: cfg.lez_burn_finality,
        minimum_safe_finality: cfg.minimum_safe_finality,
        mint_fee_bps: cfg.mint_fee_bps,
        burn_fee_bps: cfg.burn_fee_bps,
        relayer_share_of_fee_bps: cfg.relayer_share_of_fee_bps,
        treasury_recipient: cfg.treasury_recipient,
        paused: cfg.paused,
        daily_deposit_limit_wei: cfg.daily_deposit_limit_wei,
        daily_redemption_limit_wei: cfg.daily_redemption_limit_wei,
    };
    Ok(Response::set_state(put(&state)))
}

fn handle_authorize_tenant_scope(
    input: &ReceiveInput,
    zone_id: [u8; 32],
    tenant_id: [u8; 32],
    claimed_pairing_hash: [u8; 32],
    evm_chain_id: u64,
    evm_vault: [u8; 20],
    lez_blockchain_id: u64,
) -> Result<Response, ActorError> {
    require_non_zero_zone(&zone_id)?;
    if input.pre_state.is_empty() {
        return Err(ActorError::new(E_NO_INSTANCE, "tenant state missing"));
    }
    let state: MosooTenantState = borsh::from_slice(input.pre_state.as_slice())
        .map_err(|e| ActorError::new(E_INVALID_INPUT, format!("corrupt tenant state: {e}")))?;
    if state.paused {
        return Err(ActorError::core(MosooError::PredicateFailed));
    }
    let expected_pairing = derive_pairing_hash(
        &tenant_id,
        evm_chain_id,
        &evm_vault,
        lez_blockchain_id,
        &zone_id,
        input.receiver.program_account_id.value(),
    );
    if state.zone_id != zone_id
        || state.tenant_id != tenant_id
        || expected_pairing != claimed_pairing_hash
        || expected_pairing != state.pairing_hash
    {
        return Err(ActorError::core(MosooError::DomainSeparationFailed));
    }
    Ok(Response::keep_state())
}

/// Pure actor handler matching LEZ v0.4.1 `lee_core::program::run_actor` message semantics.
pub fn handle_message(input: &ReceiveInput, msg: V04Message) -> Result<Response, ActorError> {
    match msg {
        V04Message::Init(payload) => handle_init(input, &payload),
        V04Message::RecordHeader { header } => handle_record_header(input, header),
        V04Message::Begin(payload) => handle_begin(input, &payload),
        V04Message::OpenJob { job } => handle_open_job(input, job),
        V04Message::Miller { zone_id } => handle_miller(input, zone_id),
        V04Message::Finish { zone_id } => handle_finish(input, zone_id),
        V04Message::ApplyAdvance {
            zone_id,
            job_id,
            prev_digest,
            next_state,
            next_header,
        } => handle_apply_advance(input, zone_id, job_id, prev_digest, next_state, next_header),
        V04Message::Attest(payload) => handle_attest(input, &payload),
        V04Message::RegisterTenant(payload) => handle_register_tenant(input, &payload),
        V04Message::AuthorizeTenantScope {
            zone_id,
            tenant_id,
            claimed_pairing_hash,
            evm_chain_id,
            evm_vault,
            lez_blockchain_id,
        } => handle_authorize_tenant_scope(
            input,
            zone_id,
            tenant_id,
            claimed_pairing_hash,
            evm_chain_id,
            evm_vault,
            lez_blockchain_id,
        ),
    }
}

/// Entrypoint wrapper reproducing guest panic-on-error transaction revert behavior.
#[must_use]
pub fn dispatch_actor(input: &ReceiveInput) -> Response {
    let msg: V04Message =
        borsh::from_slice(&input.message).expect("ReceiveInput.message must decode as V04Message");
    handle_message(input, msg).unwrap_or_else(|e| panic!("{e}"))
}

/// Deterministic in-memory actor ledger executing synchronous LEZ v0.4.1 message trees.
pub mod ledger {
    use super::*;
    use std::collections::BTreeSet;

    pub type CustomActorHandler = fn(&ReceiveInput) -> Result<Response, ActorError>;

    #[derive(Default)]
    pub struct ActorLedger {
        states: BTreeMap<Actor, ActorState>,
        external_handlers: BTreeMap<AccountId, CustomActorHandler>,
        pub emitted_events: Vec<TransactionEvent>,
        pub consumer_deliveries: Vec<(Actor, ConsumerStatementDelivery)>,
    }

    impl ActorLedger {
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        pub fn register_external_handler(
            &mut self,
            program_id: AccountId,
            handler: CustomActorHandler,
        ) {
            self.external_handlers.insert(program_id, handler);
        }

        #[must_use]
        pub fn state(&self, actor: &Actor) -> Option<&ActorState> {
            self.states.get(actor)
        }

        pub fn deliver_raw(
            &mut self,
            mosoo_program_id: AccountId,
            target: Actor,
            message: Vec<u8>,
        ) -> Result<Vec<TransactionEvent>, ActorError> {
            let mut staged = self.states.clone();
            let mut events = Vec::new();
            let input = ReceiveInput {
                receiver: target,
                from: None,
                grants: BTreeSet::new(),
                pre_state: staged
                    .get(&target)
                    .cloned()
                    .unwrap_or_else(ActorState::empty),
                message,
            };
            self.execute_recursive(mosoo_program_id, &mut staged, &mut events, input, 0)?;
            self.states = staged;
            self.emitted_events.extend(events.clone());
            Ok(events)
        }

        pub fn deliver(
            &mut self,
            mosoo_program_id: AccountId,
            target: Actor,
            msg: &V04Message,
        ) -> Result<Vec<TransactionEvent>, ActorError> {
            self.deliver_raw(mosoo_program_id, target, put(msg))
        }

        fn execute_recursive(
            &mut self,
            mosoo_program_id: AccountId,
            staged: &mut BTreeMap<Actor, ActorState>,
            events: &mut Vec<TransactionEvent>,
            input: ReceiveInput,
            depth: usize,
        ) -> Result<(), ActorError> {
            if depth > 16 {
                return Err(ActorError::new(
                    E_INVALID_INPUT,
                    "sync message depth limit exceeded",
                ));
            }
            let receiver = input.receiver;
            let resp = if receiver.program_account_id == mosoo_program_id {
                let decoded: V04Message = borsh::from_slice(&input.message).map_err(|e| {
                    ActorError::new(E_INVALID_INPUT, format!("invalid V04Message: {e}"))
                })?;
                handle_message(&input, decoded)?
            } else if let Some(ext) = self.external_handlers.get(&receiver.program_account_id) {
                if let Ok(delivery) = borsh::from_slice::<ConsumerStatementDelivery>(&input.message)
                {
                    self.consumer_deliveries.push((receiver, delivery));
                }
                ext(&input)?
            } else {
                return Err(ActorError::new(
                    E_UNAUTHORIZED_ACTOR,
                    "unknown target program_account_id in ActorLedger",
                ));
            };

            if let Some(post) = resp.post_state {
                if post.is_empty() {
                    staged.remove(&receiver);
                } else {
                    staged.insert(receiver, post);
                }
            }
            for evt in resp.events {
                events.push(TransactionEvent {
                    account_id: receiver.program_account_id,
                    event: evt,
                });
            }

            for sync_msg in resp.sync_messages {
                let mut child_grants = sync_msg.grants;
                for seed in &sync_msg.pda_seeds {
                    let pda = AccountId::for_public_pda(&receiver.program_account_id, seed);
                    child_grants.insert(Actor::new(pda, sync_msg.to.program_account_id));
                }
                let child_input = ReceiveInput {
                    receiver: sync_msg.to,
                    from: Some(receiver),
                    grants: child_grants,
                    pre_state: staged
                        .get(&sync_msg.to)
                        .cloned()
                        .unwrap_or_else(ActorState::empty),
                    message: sync_msg.message,
                };
                self.execute_recursive(mosoo_program_id, staged, events, child_input, depth + 1)?;
            }

            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256, U256};
    use ledger::ActorLedger;
    use mosoo_core::inclusion::ProofTarget;
    use serde::Deserialize;
    use std::path::{Path, PathBuf};
    use wire::{WireProofTarget, WireSyncAggregate};

    fn vectors_dir() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("programs")
            .parent()
            .expect("repo root")
            .join("vectors")
    }

    fn decode_hex_vec(s: &str) -> Vec<u8> {
        hex::decode(s.trim_start_matches("0x")).expect("valid hex")
    }

    fn decode_hex32(s: &str) -> [u8; 32] {
        decode_hex_vec(s).try_into().expect("32 bytes")
    }

    fn decode_hex20(s: &str) -> [u8; 20] {
        decode_hex_vec(s).try_into().expect("20 bytes")
    }

    fn parse_u256_le32(s: &str) -> [u8; 32] {
        let v = if let Some(h) = s.strip_prefix("0x") {
            U256::from_be_slice(&hex::decode(h).unwrap())
        } else {
            U256::from_str_radix(s, 10).unwrap()
        };
        v.to_le_bytes()
    }

    #[derive(Deserialize)]
    struct RawBootstrap {
        block_root: String,
        bootstrap: RawBootstrapInner,
    }
    #[derive(Deserialize)]
    struct RawBootstrapInner {
        data: RawBootstrapData,
    }
    #[derive(Deserialize)]
    struct RawBootstrapData {
        header: RawHeaderWrap,
        current_sync_committee: RawCommittee,
        current_sync_committee_branch: Vec<String>,
    }
    #[derive(Deserialize)]
    struct RawUpdateEnv {
        data: RawUpdateData,
    }
    #[derive(Deserialize)]
    struct RawUpdateData {
        attested_header: RawHeaderWrap,
        finalized_header: RawHeaderWrap,
        finality_branch: Vec<String>,
        sync_aggregate: RawAgg,
        signature_slot: String,
        next_sync_committee: Option<RawCommittee>,
        next_sync_committee_branch: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    struct RawHeaderWrap {
        beacon: RawBeacon,
        execution: Option<RawExec>,
        execution_branch: Option<Vec<String>>,
    }
    #[derive(Deserialize)]
    struct RawBeacon {
        slot: String,
        proposer_index: String,
        parent_root: String,
        state_root: String,
        body_root: String,
    }
    #[derive(Deserialize)]
    struct RawExec {
        parent_hash: String,
        fee_recipient: String,
        state_root: String,
        receipts_root: String,
        logs_bloom: String,
        prev_randao: String,
        block_number: String,
        gas_limit: String,
        gas_used: String,
        timestamp: String,
        extra_data: String,
        base_fee_per_gas: String,
        block_hash: String,
        transactions_root: String,
        withdrawals_root: String,
        blob_gas_used: Option<String>,
        excess_blob_gas: Option<String>,
    }
    #[derive(Deserialize)]
    struct RawCommittee {
        pubkeys: Vec<String>,
        aggregate_pubkey: String,
    }
    #[derive(Deserialize)]
    struct RawAgg {
        sync_committee_bits: String,
        sync_committee_signature: String,
    }
    #[derive(Deserialize)]
    struct MainnetExecProofFile {
        weth: MainnetAccountEntry,
    }
    #[derive(Deserialize)]
    struct MainnetAccountEntry {
        address: String,
        balance_wei: String,
        account_rlp: String,
        account_proof: Vec<String>,
    }

    fn to_wire_hdr(b: &RawBeacon) -> WireBeaconHeader {
        WireBeaconHeader {
            slot: b.slot.parse().unwrap(),
            proposer_index: b.proposer_index.parse().unwrap(),
            parent_root: decode_hex32(&b.parent_root),
            state_root: decode_hex32(&b.state_root),
            body_root: decode_hex32(&b.body_root),
        }
    }

    fn to_wire_comm(c: &RawCommittee) -> WireSyncCommittee {
        WireSyncCommittee {
            pubkeys: c
                .pubkeys
                .iter()
                .map(|p| wire::Bytes48(decode_hex_vec(p).try_into().unwrap()))
                .collect(),
            aggregate_pubkey: wire::Bytes48(
                decode_hex_vec(&c.aggregate_pubkey).try_into().unwrap(),
            ),
        }
    }

    fn to_wire_exec(e: &RawExec) -> WireExecutionPayloadHeader {
        WireExecutionPayloadHeader {
            parent_hash: decode_hex32(&e.parent_hash),
            fee_recipient: decode_hex20(&e.fee_recipient),
            state_root: decode_hex32(&e.state_root),
            receipts_root: decode_hex32(&e.receipts_root),
            logs_bloom: decode_hex_vec(&e.logs_bloom),
            prev_randao: decode_hex32(&e.prev_randao),
            block_number: e.block_number.parse().unwrap(),
            gas_limit: e.gas_limit.parse().unwrap(),
            gas_used: e.gas_used.parse().unwrap(),
            timestamp: e.timestamp.parse().unwrap(),
            extra_data: decode_hex_vec(&e.extra_data),
            base_fee_per_gas: parse_u256_le32(&e.base_fee_per_gas),
            block_hash: decode_hex32(&e.block_hash),
            transactions_root: decode_hex32(&e.transactions_root),
            withdrawals_root: Some(decode_hex32(&e.withdrawals_root)),
            blob_gas_used: e.blob_gas_used.as_deref().map(|s| s.parse().unwrap()),
            excess_blob_gas: e.excess_blob_gas.as_deref().map(|s| s.parse().unwrap()),
        }
    }

    #[test]
    fn upstream_v04_account_id_and_pda_golden_vectors_match() {
        // Golden vector directly from logos-execution-zone v0.4.1 lee_core::account::tests
        let acct = AccountId::for_initial_key_schnorr(&[7u8; 32]);
        assert_eq!(
            acct.to_string(),
            "N2k68narJVM21VGmt8V6nM5o9E38ASXxAwvLZzt7XjE"
        );
        assert_eq!(
            mosoo_core::types::encode_base58_bytes(acct.value()),
            "N2k68narJVM21VGmt8V6nM5o9E38ASXxAwvLZzt7XjE"
        );

        let prog_a = AccountId::new([0x11; 32]);
        let prog_b = AccountId::new([0x22; 32]);
        let seed = instance_seed(&[0x52; 32], &[0xaa; 32]);
        assert_ne!(
            AccountId::for_public_pda(&prog_a, &seed),
            AccountId::for_public_pda(&prog_b, &seed)
        );
        assert_ne!(
            instance_account(&prog_a, &[0x01; 32], &[0xaa; 32]),
            instance_account(&prog_a, &[0x02; 32], &[0xaa; 32])
        );
    }

    #[test]
    fn end_to_end_v04_actor_pipeline_with_real_mainnet_fulu_vectors() {
        let dir = vectors_dir().join("mainnet");
        let bs: RawBootstrap = serde_json::from_str(
            &std::fs::read_to_string(dir.join("bootstrap_earlier.json")).unwrap(),
        )
        .unwrap();
        let fin: RawUpdateEnv = serde_json::from_str(
            &std::fs::read_to_string(dir.join("finality_update.json")).unwrap(),
        )
        .unwrap();
        let exec: MainnetExecProofFile = serde_json::from_str(
            &std::fs::read_to_string(dir.join("execution_proof.json")).unwrap(),
        )
        .unwrap();

        let zone_id: [u8; 32] =
            decode_hex32("0x52a0e23142834d7fd34215a14622015982d3c0b2e5c0252a74addf9bb6671bcb");
        let program_id = AccountId::new([0x04; 32]);
        let instance_id: [u8; 32] = Sha256::digest(b"mosoo_v04_mainnet_actor").into();
        let inst_pda = instance_account(&program_id, &zone_id, &instance_id);

        let consumer_program = AccountId::new([0xc0; 32]);
        let consumer_actor = Actor::new(AccountId::new([0xc1; 32]), consumer_program);

        let mut ledger = ActorLedger::new();
        ledger.register_external_handler(consumer_program, |input| {
            let delivery: ConsumerStatementDelivery = borsh::from_slice(&input.message).unwrap();
            assert!(delivery.predicate_holds);
            assert_eq!(delivery.chain_id, 1);
            Ok(Response::set_state(put(&delivery)))
        });

        let wire_comm = to_wire_comm(&bs.bootstrap.data.current_sync_committee);
        let core_comm: SyncCommittee = (&wire_comm).into();
        let bits = decode_hex_vec(&fin.data.sync_aggregate.sync_committee_bits);
        let core_witness = crypto::build_complement_key_witness(&core_comm, &bits).unwrap();

        // 1. Init -> instance PDA sets state & sync-calls RecordHeader
        let init_msg = V04Message::Init(InitPayload {
            zone_id,
            instance_id,
            chain_id: 1,
            checkpoint: decode_hex32(&bs.block_root),
            network_config: None,
            min_participation: 342,
            weak_subjectivity_window: CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS,
            header: to_wire_hdr(&bs.bootstrap.data.header.beacon),
            committee: wire_comm.clone(),
            committee_branch: bs
                .bootstrap
                .data
                .current_sync_committee_branch
                .iter()
                .map(|s| decode_hex32(s))
                .collect(),
            execution_payload_header: None,
            execution_branch: None,
            execution_rlp: None,
        });
        ledger
            .deliver(program_id, Actor::new(inst_pda, program_id), &init_msg)
            .expect("Init actor delivery succeeds");

        let pre_inst_bytes = ledger
            .state(&Actor::new(inst_pda, program_id))
            .unwrap()
            .as_slice()
            .to_vec();
        let inst_state: MosooInstanceState = borsh::from_slice(&pre_inst_bytes).unwrap();
        assert_eq!(inst_state.current_slot, 15_632_288);

        // 2. Begin -> opens Job PDA via SyncMessage with PDA seed
        let wire_update = WireUpdate {
            attested_header: to_wire_hdr(&fin.data.attested_header.beacon),
            next_sync_committee: fin.data.next_sync_committee.as_ref().map(to_wire_comm),
            next_sync_committee_branch: fin
                .data
                .next_sync_committee_branch
                .as_ref()
                .map(|v| v.iter().map(|s| decode_hex32(s)).collect()),
            finalized_header: to_wire_hdr(&fin.data.finalized_header.beacon),
            finality_branch: fin
                .data
                .finality_branch
                .iter()
                .map(|s| decode_hex32(s))
                .collect(),
            execution_payload_header: fin
                .data
                .finalized_header
                .execution
                .as_ref()
                .map(to_wire_exec),
            execution_branch: fin
                .data
                .finalized_header
                .execution_branch
                .as_ref()
                .map(|v| v.iter().map(|s| decode_hex32(s)).collect()),
            execution_rlp: None,
            sync_aggregate: WireSyncAggregate {
                sync_committee_bits: bits,
                sync_committee_signature: decode_hex_vec(
                    &fin.data.sync_aggregate.sync_committee_signature,
                ),
            },
            signature_slot: fin.data.signature_slot.parse().unwrap(),
        };
        let jid = compute_job_id(&zone_id, &inst_state, &wire_update);
        let job_pda = job_account(&program_id, &zone_id, &instance_id, &jid);

        // Wrong zone_id fails closed
        let wrong_zone_err = ledger.deliver(
            program_id,
            Actor::new(inst_pda, program_id),
            &V04Message::Begin(BeginPayload {
                zone_id: [0x99; 32],
                instance_id,
                update: wire_update.clone(),
                committee: wire_comm.clone(),
                witness: (&core_witness).into(),
            }),
        );
        assert_eq!(wrong_zone_err.unwrap_err().code, E_INVALID_INPUT);

        // Finish before Miller fails closed
        ledger
            .deliver(
                program_id,
                Actor::new(inst_pda, program_id),
                &V04Message::Begin(BeginPayload {
                    zone_id,
                    instance_id,
                    update: wire_update,
                    committee: wire_comm,
                    witness: (&core_witness).into(),
                }),
            )
            .expect("Begin succeeds");

        let early_fin = ledger.deliver(
            program_id,
            Actor::new(job_pda, program_id),
            &V04Message::Finish { zone_id },
        );
        assert_eq!(early_fin.unwrap_err().code, E_JOB_STEP);

        // 3. Miller on Job PDA
        ledger
            .deliver(
                program_id,
                Actor::new(job_pda, program_id),
                &V04Message::Miller { zone_id },
            )
            .expect("Miller succeeds");

        // 4. Finish on Job PDA -> verifies final_exp -> closes Job -> sync ApplyAdvance -> sync RecordHeader
        ledger
            .deliver(
                program_id,
                Actor::new(job_pda, program_id),
                &V04Message::Finish { zone_id },
            )
            .expect("Finish succeeds and advances instance");

        // Closed job PDA cannot be replayed
        let replay_fin = ledger.deliver(
            program_id,
            Actor::new(job_pda, program_id),
            &V04Message::Finish { zone_id },
        );
        assert_eq!(replay_fin.unwrap_err().code, E_NO_JOB);

        // 5. Attest WETH Mainnet balance against anchored slot 15_632_352 header PDA + deliver SyncMessage to consumer
        let hdr_pda = header_account(&program_id, &zone_id, &instance_id, 15_632_352);
        let weth_addr = Address::from(decode_hex20(&exec.weth.address));
        let expected_bal: U256 = exec.weth.balance_wei.parse().unwrap();
        let attest_msg = V04Message::Attest(AttestPayload {
            zone_id,
            chain_id: 1,
            slot: 15_632_352,
            proof: WireStateProof {
                target: WireProofTarget::AccountBalance {
                    address: weth_addr.into(),
                },
                account_proof: exec
                    .weth
                    .account_proof
                    .iter()
                    .map(|n| decode_hex_vec(n))
                    .collect(),
                storage_proof: None,
                receipt_proof: None,
                account_value: Some(decode_hex_vec(&exec.weth.account_rlp)),
                storage_value: None,
                receipt_value: None,
            },
            predicate: (&Predicate::Equal {
                expected: expected_bal.to_be_bytes(),
            })
                .into(),
            privacy_salt: None,
            privacy_mode: None,
            consumer: Some(consumer_actor),
        });
        ledger
            .deliver(program_id, Actor::new(hdr_pda, program_id), &attest_msg)
            .expect("Attest and synchronous consumer CPI delivery succeed");

        assert_eq!(ledger.consumer_deliveries.len(), 1);
        assert_eq!(ledger.consumer_deliveries[0].0, consumer_actor);
        assert_eq!(
            ledger.consumer_deliveries[0].1.verified_value,
            expected_bal.to_be_bytes()
        );

        // Unauthorized external call to RecordHeader without PDA seed grant must fail
        let fake_hdr = MosooHeaderState {
            zone_id,
            instance_id,
            instance_pda: inst_pda.into_value(),
            chain_id: 1,
            genesis_validators_root: crypto::genesis_validators_root(1),
            slot: 99_999_999,
            beacon_block_root: [0xaa; 32],
            execution_block_number: 1,
            execution_block_hash: [0xbb; 32],
            execution_state_root: [0xcc; 32],
            receipts_root: [0xdd; 32],
        };
        let fake_acct = header_account(&program_id, &zone_id, &instance_id, 99_999_999);
        let unauth_err = ledger.deliver(
            program_id,
            Actor::new(fake_acct, program_id),
            &V04Message::RecordHeader { header: fake_hdr },
        );
        assert_eq!(unauth_err.unwrap_err().code, E_UNAUTHORIZED_ACTOR);

        // Tenant PDA registration + cross-zone scope rejection
        let tenant_id = [0x7au8; 32];
        let tenant_pda = tenant_account(&program_id, &zone_id, &tenant_id);
        ledger
            .deliver(
                program_id,
                Actor::new(tenant_pda, program_id),
                &V04Message::RegisterTenant(TenantInitPayload {
                    zone_id,
                    tenant_id,
                    admin_authority: [0xa1; 32],
                    evm_chain_id: 1,
                    evm_vault: [0x11; 20],
                    lez_blockchain_id: 401,
                    ethereum_deposit_finality: 64,
                    lez_burn_finality: 64,
                    minimum_safe_finality: 64,
                    mint_fee_bps: 20,
                    burn_fee_bps: 25,
                    relayer_share_of_fee_bps: 2_500,
                    treasury_recipient: [0x99; 20],
                    daily_deposit_limit_wei: 1_000_000,
                    daily_redemption_limit_wei: 1_000_000,
                }),
            )
            .expect("Tenant registration succeeds");

        let valid_pairing = derive_pairing_hash(
            &tenant_id,
            1,
            &[0x11; 20],
            401,
            &zone_id,
            program_id.value(),
        );
        ledger
            .deliver(
                program_id,
                Actor::new(tenant_pda, program_id),
                &V04Message::AuthorizeTenantScope {
                    zone_id,
                    tenant_id,
                    claimed_pairing_hash: valid_pairing,
                    evm_chain_id: 1,
                    evm_vault: [0x11; 20],
                    lez_blockchain_id: 401,
                },
            )
            .expect("Matching tenant zone scope succeeds");

        let wrong_zone_tenant = ledger.deliver(
            program_id,
            Actor::new(tenant_pda, program_id),
            &V04Message::AuthorizeTenantScope {
                zone_id: [0x01; 32],
                tenant_id,
                claimed_pairing_hash: valid_pairing,
                evm_chain_id: 1,
                evm_vault: [0x11; 20],
                lez_blockchain_id: 401,
            },
        );
        assert_eq!(
            wrong_zone_tenant.unwrap_err().code,
            ActorError::core(MosooError::DomainSeparationFailed).code
        );

        let _ = B256::ZERO;
        let _ = ProofTarget::AccountBalance {
            address: Address::ZERO,
        };
    }
}
