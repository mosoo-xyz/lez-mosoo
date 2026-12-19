//! Verification and state-transition logic for the Mosoo zkVM guest.
//!
//! Exposes the four SPEL instructions for Ethereum consensus tracking
//! and verified state attestation on the Logos Execution Zone.

use crate::{crypto, error::MosooError, inclusion, predicate, types::*};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeginUpdateArgs {
    pub instance: InstanceAccount,
    pub update: LightClientUpdate,
    pub nonce: u64,
    #[serde(default)]
    pub trusted_head_slot: Option<u64>,
}

impl BeginUpdateArgs {
    pub fn new(instance: InstanceAccount, update: LightClientUpdate, nonce: u64) -> Self {
        Self {
            instance,
            update,
            nonce,
            trusted_head_slot: None,
        }
    }

    pub fn with_trusted_head_slot(mut self, slot: u64) -> Self {
        self.trusted_head_slot = Some(slot);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MillerUpdateArgs {
    pub instance: InstanceAccount,
    pub job: JobAccount,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinishUpdateArgs {
    pub instance: InstanceAccount,
    pub job: JobAccount,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestStateArgs {
    pub instance: InstanceAccount,
    pub header: HeaderRecord,
    pub header_history_branch: Option<Vec<[u8; 32]>>,
    #[serde(default)]
    pub historical_execution_proof: Option<HistoricalHeaderProof>,
    pub proof: inclusion::StateProof,
    pub predicate: Predicate,
    #[serde(default)]
    pub privacy_salt: Option<[u8; 32]>,
    #[serde(default)]
    pub trusted_head_slot: Option<u64>,
    #[serde(default)]
    pub privacy_mode: Option<crate::types::PrivacyMode>,
}

impl AttestStateArgs {
    pub fn new(
        instance: InstanceAccount,
        header: HeaderRecord,
        header_history_branch: Option<Vec<[u8; 32]>>,
        historical_execution_proof: Option<HistoricalHeaderProof>,
        proof: inclusion::StateProof,
        predicate: Predicate,
    ) -> Self {
        Self {
            instance,
            header,
            header_history_branch,
            historical_execution_proof,
            proof,
            predicate,
            privacy_salt: None,
            trusted_head_slot: None,
            privacy_mode: None,
        }
    }

    pub fn with_privacy_salt(mut self, salt: [u8; 32]) -> Self {
        self.privacy_salt = Some(salt);
        self
    }

    pub fn with_trusted_head_slot(mut self, slot: u64) -> Self {
        self.trusted_head_slot = Some(slot);
        self
    }

    pub fn with_privacy_mode(mut self, mode: crate::types::PrivacyMode) -> Self {
        self.privacy_mode = Some(mode);
        self
    }

    pub fn with_confidential_privacy(mut self, salt: [u8; 32]) -> Self {
        self.privacy_mode = Some(crate::types::PrivacyMode::Confidential);
        self.privacy_salt = Some(salt);
        self
    }

    pub fn with_address_privacy(mut self, salt: [u8; 32]) -> Self {
        self.privacy_mode = Some(crate::types::PrivacyMode::AddressPrivate);
        self.privacy_salt = Some(salt);
        self
    }
}

/// Top-level zkVM instruction envelope dispatched by the Logos Execution Zone guest program.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GuestInstruction {
    Initialize(InitializeArgs),
    BeginUpdate(BeginUpdateArgs),
    MillerUpdate(MillerUpdateArgs),
    FinishUpdate(FinishUpdateArgs),
    AttestState(AttestStateArgs),
    /// Authenticated instruction: Enforces that caller-supplied instance & header state
    /// matches expected LEZ persistent PDA addresses before verifying state attestation.
    AttestStateAuthenticated {
        expected_instance_pda: [u8; 32],
        expected_header_pda: Option<[u8; 32]>,
        args: AttestStateArgs,
    },
    /// Authenticated instruction: Enforces that caller-supplied instance & job state
    /// matches expected LEZ persistent PDA addresses before finalizing chain update.
    FinishUpdateAuthenticated {
        expected_instance_pda: [u8; 32],
        expected_job_pda: [u8; 32],
        args: FinishUpdateArgs,
    },
    /// Authenticated instruction: Enforces that caller-supplied instance
    /// matches expected LEZ persistent PDA addresses before beginning chain update.
    BeginUpdateAuthenticated {
        expected_instance_pda: [u8; 32],
        args: BeginUpdateArgs,
    },
    /// Authenticated instruction: Enforces that caller-supplied instance & job
    /// matches expected LEZ persistent PDA addresses before performing Miller loop.
    MillerUpdateAuthenticated {
        expected_instance_pda: [u8; 32],
        expected_job_pda: [u8; 32],
        args: MillerUpdateArgs,
    },
    /// Store-backed execution: runs an instruction with an authentic persistent AccountStore.
    /// Loaded accounts (committee, headers, instance state) are strictly retrieved from
    /// the store with MOSOO_PROGRAM_ID ownership, preventing caller fabrication.
    StoreBacked {
        store: ProgramAccountStore,
        instruction: Box<GuestInstruction>,
    },
    /// Authorized instruction: Register or update an authorized checkpoint and initial anchor head for a network.
    /// Strictly requires authorization by the configured admin authority.
    RegisterNetworkCheckpoint {
        caller: [u8; 32],
        chain_id: u64,
        checkpoint_root: [u8; 32],
        initial_head_slot: u64,
    },
    /// Authorized instruction: Register an approved light-client instance PDA into the multi-instance registry for a network.
    /// Strictly requires authorization by the configured admin authority.
    RegisterTrustedInstance {
        caller: [u8; 32],
        chain_id: u64,
        instance_pda: [u8; 32],
    },
    /// Authorized instruction: One-time bootstrap of the admin authority on a fresh store.
    /// Fails with `MosooError::AlreadyInitialized` if admin_authority is already configured.
    BootstrapAdminAuthority {
        initial_admin: [u8; 32],
    },
}

/// Dispatches a guest instruction inside zkVM, enforcing persistent PDA authentication invariants.
pub fn dispatch_guest_instruction(
    instruction: GuestInstruction,
) -> Result<InstructionOutput, MosooError> {
    match instruction {
        GuestInstruction::Initialize(args) => {
            validate_initialize(&args)?;
            handle_initialize(args)
        }

        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::BeginUpdate(args) => handle_begin_update(args),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::BeginUpdate(_) => Err(MosooError::UnauthenticatedInstance),

        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::MillerUpdate(args) => handle_miller_update(args),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::MillerUpdate(_) => Err(MosooError::UnauthenticatedInstance),

        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::FinishUpdate(args) => handle_finish_update(args),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::FinishUpdate(_) => Err(MosooError::UnauthenticatedInstance),

        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::AttestState(args) => handle_attest_state(args),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::AttestState(_) => Err(MosooError::UnauthenticatedInstance),

        GuestInstruction::AttestStateAuthenticated {
            expected_instance_pda,
            expected_header_pda,
            args,
        } => {
            if expected_instance_pda == [0u8; 32] {
                return Err(MosooError::UnauthenticatedInstance);
            }
            if args.instance.pda_address() != expected_instance_pda {
                return Err(MosooError::UnauthenticatedInstance);
            }
            if let Some(pinned) = crate::types::TrustedBridgeConfig::canonical()
                .get_trusted_instance(args.instance.chain_id)
            {
                if expected_instance_pda != pinned {
                    return Err(MosooError::UntrustedSourceInstance);
                }
            } else {
                return Err(MosooError::UntrustedSourceInstance);
            }
            if let Some(expected_h_pda) = expected_header_pda {
                if args.header.pda_address() != expected_h_pda {
                    return Err(MosooError::UnauthenticatedHeaderRecord);
                }
            }
            args.instance
                .validate_authenticity_strict(&crate::types::TrustedBridgeConfig::canonical())
                .map_err(|msg| {
                    MosooError::Internal(format!("invalid instance authenticity: {msg}"))
                })?;
            #[cfg(not(any(test, feature = "test-harness")))]
            return Err(MosooError::UnauthenticatedInstance);
            #[cfg(any(test, feature = "test-harness"))]
            handle_attest_state(args)
        }
        GuestInstruction::FinishUpdateAuthenticated {
            expected_instance_pda,
            expected_job_pda,
            args,
        } => {
            if expected_instance_pda == [0u8; 32] {
                return Err(MosooError::UnauthenticatedInstance);
            }
            if args.instance.pda_address() != expected_instance_pda {
                return Err(MosooError::UnauthenticatedInstance);
            }
            if let Some(pinned) = crate::types::TrustedBridgeConfig::canonical()
                .get_trusted_instance(args.instance.chain_id)
            {
                if expected_instance_pda != pinned {
                    return Err(MosooError::UntrustedSourceInstance);
                }
            } else {
                return Err(MosooError::UntrustedSourceInstance);
            }
            if args.job.pda_address() != expected_job_pda {
                return Err(MosooError::UnauthenticatedJobAccount);
            }
            if args.job.instance_pda() != expected_instance_pda {
                return Err(MosooError::DomainSeparationFailed);
            }
            args.instance
                .validate_authenticity_strict(&crate::types::TrustedBridgeConfig::canonical())
                .map_err(|msg| {
                    MosooError::Internal(format!("invalid instance authenticity: {msg}"))
                })?;
            let computed_digest = crypto::compute_update_digest(&args.job.update);
            if computed_digest != args.job.update_digest {
                return Err(MosooError::JobDigestMismatch {
                    computed: computed_digest,
                    recorded: args.job.update_digest,
                });
            }
            if args.job.miller_output.is_none() {
                return Err(MosooError::MissingMillerOutput);
            }
            #[cfg(not(any(test, feature = "test-harness")))]
            return Err(MosooError::UnauthenticatedInstance);
            #[cfg(any(test, feature = "test-harness"))]
            handle_finish_update(args)
        }
        GuestInstruction::BeginUpdateAuthenticated {
            expected_instance_pda,
            args,
        } => {
            if expected_instance_pda == [0u8; 32] {
                return Err(MosooError::UnauthenticatedInstance);
            }
            if args.instance.pda_address() != expected_instance_pda {
                return Err(MosooError::UnauthenticatedInstance);
            }
            if let Some(pinned) = crate::types::TrustedBridgeConfig::canonical()
                .get_trusted_instance(args.instance.chain_id)
            {
                if expected_instance_pda != pinned {
                    return Err(MosooError::UntrustedSourceInstance);
                }
            } else {
                return Err(MosooError::UntrustedSourceInstance);
            }
            args.instance
                .validate_authenticity_strict(&crate::types::TrustedBridgeConfig::canonical())
                .map_err(|msg| {
                    MosooError::Internal(format!("invalid instance authenticity: {msg}"))
                })?;
            #[cfg(not(any(test, feature = "test-harness")))]
            return Err(MosooError::UnauthenticatedInstance);
            #[cfg(any(test, feature = "test-harness"))]
            handle_begin_update(args)
        }
        GuestInstruction::MillerUpdateAuthenticated {
            expected_instance_pda,
            expected_job_pda,
            args,
        } => {
            if expected_instance_pda == [0u8; 32] {
                return Err(MosooError::UnauthenticatedInstance);
            }
            if args.instance.pda_address() != expected_instance_pda {
                return Err(MosooError::UnauthenticatedInstance);
            }
            if let Some(pinned) = crate::types::TrustedBridgeConfig::canonical()
                .get_trusted_instance(args.instance.chain_id)
            {
                if expected_instance_pda != pinned {
                    return Err(MosooError::UntrustedSourceInstance);
                }
            } else {
                return Err(MosooError::UntrustedSourceInstance);
            }
            if args.job.pda_address() != expected_job_pda {
                return Err(MosooError::UnauthenticatedJobAccount);
            }
            if args.job.instance_pda() != expected_instance_pda {
                return Err(MosooError::DomainSeparationFailed);
            }
            args.instance
                .validate_authenticity_strict(&crate::types::TrustedBridgeConfig::canonical())
                .map_err(|msg| {
                    MosooError::Internal(format!("invalid instance authenticity: {msg}"))
                })?;
            let computed_digest = crypto::compute_update_digest(&args.job.update);
            if computed_digest != args.job.update_digest {
                return Err(MosooError::JobDigestMismatch {
                    computed: computed_digest,
                    recorded: args.job.update_digest,
                });
            }
            #[cfg(not(any(test, feature = "test-harness")))]
            return Err(MosooError::UnauthenticatedInstance);
            #[cfg(any(test, feature = "test-harness"))]
            handle_miller_update(args)
        }
        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::StoreBacked {
            mut store,
            instruction,
        } => dispatch_store_instruction_with_signer(&mut store, None, *instruction),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::StoreBacked { .. } => Err(MosooError::UnauthenticatedInstance),

        GuestInstruction::RegisterNetworkCheckpoint { .. }
        | GuestInstruction::RegisterTrustedInstance { .. }
        | GuestInstruction::BootstrapAdminAuthority { .. } => {
            Err(MosooError::UnauthenticatedInstance)
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InstructionOutput {
    Initialized(InstanceAccount),
    JobCreated(JobAccount),
    JobMillerDone(JobAccount),
    UpdateFinished {
        updated_instance: InstanceAccount,
        header_record: HeaderRecord,
        closed_job: JobAccount,
    },
    StatementIssued(VerifiedStatement),
    ConfigUpdated,
}

/// Validates initialization arguments against authorized checkpoints in TrustedBridgeConfig.
/// Caller-supplied NetworkConfig is never treated as its own root-of-trust authorization.
pub fn validate_initialize_with_config(
    args: &InitializeArgs,
    config: &TrustedBridgeConfig,
) -> Result<(), MosooError> {
    // 0. Instance Authentication & Pinning:
    // Verifies that the instance derived from args.chain_id and args.instance_id is an approved instance
    // in the multi-instance registry, matches the pinned instance, or the chain is unpinned.
    let actual_pda = crate::types::derive_instance_pda(args.chain_id, &args.instance_id);
    if !config.is_trusted_or_unpinned(args.chain_id, &actual_pda) {
        return Err(MosooError::UntrustedSourceInstance);
    }

    // 1. Guard: custom chains without trusted checkpoint anchor must fail closed unless registered in TrustedBridgeConfig
    if !crate::types::is_supported_chain_id(args.chain_id) {
        let Some(ref net_cfg) = args.network_config else {
            return Err(MosooError::UnconfiguredTrustedCheckpoint {
                chain_id: args.chain_id,
            });
        };
        if net_cfg.genesis_validators_root == [0u8; 32] {
            return Err(MosooError::UnconfiguredGenesisValidatorsRoot);
        }
    }

    // 2. Guard: chain_id must be a supported Ethereum network or configured with explicit NetworkConfig
    if !crypto::is_supported_chain_or_configured(args.chain_id, args.network_config.as_ref()) {
        return Err(MosooError::UnsupportedChain(args.chain_id));
    }

    // 3. Verify bootstrap checkpoint root against independently authorized TrustedBridgeConfig.
    // Self-certifying caller NetworkConfig is STRICTLY REJECTED:
    // Unregistered networks MUST be independently registered in TrustedBridgeConfig.
    let has_any_checkpoint = config.get_trusted_checkpoint(args.chain_id).is_some()
        || config
            .trusted_checkpoints_registry
            .get(&args.chain_id)
            .map(|s| !s.is_empty())
            .unwrap_or(false);
    if !has_any_checkpoint {
        return Err(MosooError::UnconfiguredTrustedCheckpoint {
            chain_id: args.chain_id,
        });
    }

    if !config.is_trusted_checkpoint(args.chain_id, &args.trusted_checkpoint_root) {
        return Err(MosooError::UntrustedCheckpoint {
            chain_id: args.chain_id,
        });
    }

    // If caller provided a NetworkConfig with a checkpoint, verify it matches the independently authorized checkpoint
    if let Some(ref net_cfg) = args.network_config {
        if let Some(net_checkpoint) = net_cfg.trusted_checkpoint_root {
            if !config.is_trusted_checkpoint(args.chain_id, &net_checkpoint) {
                return Err(MosooError::UntrustedCheckpoint {
                    chain_id: args.chain_id,
                });
            }
        }
    }

    // 4. Mandatory Root-of-Trust Checkpoint Anchor:
    // In strict adherence to Ethereum light client specifications and Logos RFP-021,
    // the trusted_checkpoint_root is MANDATORY and CANNOT be zero.
    // An instance cannot be initialized without binding to an authentic beacon block root anchor.
    if args.trusted_checkpoint_root == [0u8; 32] {
        return Err(MosooError::InvalidBootstrap(
            "trusted_checkpoint_root is mandatory and cannot be zero".into(),
        ));
    }

    let header_hash = crypto::hash_tree_root_beacon_header(&args.bootstrap_header);
    if header_hash != args.trusted_checkpoint_root {
        return Err(MosooError::InvalidBootstrap(
            "bootstrap header root does not match trusted_checkpoint_root anchor".into(),
        ));
    }

    // 5. Independent Weak-Subjectivity Freshness Verification:
    // For supported Ethereum networks or any network with a configured anchor head,
    // an instance cannot be initialized without binding to an authentic anchor head in TrustedBridgeConfig.
    // Callers cannot self-certify freshness by supplying arbitrary head slots.
    if let Some(anchor_head) = config.get_trusted_head(args.chain_id) {
        if args.trusted_head_slot < anchor_head {
            return Err(MosooError::InvalidBootstrap(format!(
                "trusted_head_slot ({}) cannot precede authenticated anchor head ({})",
                args.trusted_head_slot, anchor_head
            )));
        }
        if args.trusted_head_slot
            > anchor_head.saturating_add(CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS)
        {
            return Err(MosooError::InvalidBootstrap(format!(
                "caller-supplied trusted_head_slot ({}) exceeds weak-subjectivity window beyond authenticated anchor head ({})",
                args.trusted_head_slot, anchor_head
            )));
        }
        if anchor_head
            > args
                .bootstrap_header
                .slot
                .saturating_add(CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS)
        {
            return Err(MosooError::WeakSubjectivityExpired {
                update_slot: args.bootstrap_header.slot,
                current_slot: anchor_head,
            });
        }
    } else if crate::types::is_supported_chain_id(args.chain_id) {
        return Err(MosooError::InvalidBootstrap(format!(
            "trusted freshness verification requires an authenticated anchor head configured in TrustedBridgeConfig for chain_id {}",
            args.chain_id
        )));
    }

    Ok(())
}

/// Validates initialization arguments against canonical TrustedBridgeConfig.
pub fn validate_initialize(args: &InitializeArgs) -> Result<(), MosooError> {
    validate_initialize_with_config(args, &TrustedBridgeConfig::canonical())
}

pub fn handle_initialize(args: InitializeArgs) -> Result<InstructionOutput, MosooError> {
    // Guard: chain_id must be a supported Ethereum network or configured with explicit NetworkConfig
    if !crypto::is_supported_chain_or_configured(args.chain_id, args.network_config.as_ref()) {
        return Err(MosooError::UnsupportedChain(args.chain_id));
    }

    // Guard: custom chains without trusted checkpoint anchor must fail closed unless explicit NetworkConfig is provided
    if !crate::types::is_supported_chain_id(args.chain_id) {
        let Some(ref net_cfg) = args.network_config else {
            return Err(MosooError::UnconfiguredTrustedCheckpoint {
                chain_id: args.chain_id,
            });
        };
        if net_cfg.genesis_validators_root == [0u8; 32] {
            return Err(MosooError::UnconfiguredGenesisValidatorsRoot);
        }
    }

    // Mandatory Root-of-Trust Checkpoint Anchor:
    // In strict adherence to Ethereum light client specifications and Logos RFP-021,
    // the trusted_checkpoint_root is MANDATORY and CANNOT be zero.
    // An instance cannot be initialized without binding to an authentic beacon block root anchor.
    if args.trusted_checkpoint_root == [0u8; 32] {
        return Err(MosooError::InvalidBootstrap(
            "trusted_checkpoint_root is mandatory and cannot be zero".into(),
        ));
    }
    let header_hash = crypto::hash_tree_root_beacon_header(&args.bootstrap_header);
    if header_hash != args.trusted_checkpoint_root {
        return Err(MosooError::InvalidBootstrap(
            "bootstrap header root does not match trusted_checkpoint_root anchor".into(),
        ));
    }

    // Guard: bootstrap slot must be non-zero (freshness / sanity).
    if args.bootstrap_header.slot == 0 {
        return Err(MosooError::InvalidBootstrap(
            "bootstrap slot must be non-zero".into(),
        ));
    }

    // Validation: the bootstrap committee must have exactly 512 pubkeys.
    if args.current_sync_committee.pubkeys.len() != 512 {
        return Err(MosooError::Internal(
            "bootstrap sync committee must have exactly 512 pubkeys".into(),
        ));
    }

    // Mandatory Weak Subjectivity Freshness Guard:
    // 1. trusted_head_slot cannot be 0.
    // 2. trusted_head_slot cannot precede the bootstrap header slot.
    // 3. bootstrap checkpoint must be within the canonical operational weak-subjectivity threshold (54,000 slots / ~7.5 days).
    if args.trusted_head_slot == 0 {
        return Err(MosooError::InvalidBootstrap(
            "trusted_head_slot is mandatory for weak-subjectivity verification and cannot be zero"
                .into(),
        ));
    }
    if args.trusted_head_slot < args.bootstrap_header.slot {
        return Err(MosooError::InvalidBootstrap(format!(
            "trusted_head_slot ({}) cannot precede bootstrap_header.slot ({})",
            args.trusted_head_slot, args.bootstrap_header.slot
        )));
    }
    if args.trusted_head_slot
        > args
            .bootstrap_header
            .slot
            .saturating_add(CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS)
    {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: args.bootstrap_header.slot,
            current_slot: args.trusted_head_slot,
        });
    }

    // Cryptographic validation: verify current_sync_committee branch against bootstrap_header.state_root
    // using fork-aware SSZ generalized index (54 for Altair/Deneb, 86 for Electra/Fulu, 2945 for Gloas).
    let committee_leaf = crypto::hash_tree_root_sync_committee(&args.current_sync_committee)?;
    let gindex = crypto::current_sync_committee_gindex(args.chain_id, args.bootstrap_header.slot);
    let computed_root = crypto::compute_branch_root_checked(
        committee_leaf,
        &args.current_sync_committee_branch,
        gindex,
    )?;

    if computed_root != args.bootstrap_header.state_root {
        return Err(MosooError::BootstrapCommitteeBranchInvalid);
    }

    // Cryptographic validation: verify initial_next_committee branch against bootstrap_header.state_root if provided.
    if let Some(ref next_comm) = args.initial_next_committee {
        if next_comm.pubkeys.len() != 512 {
            return Err(MosooError::Internal(
                "bootstrap next sync committee must have exactly 512 pubkeys".into(),
            ));
        }
        let branch = args
            .initial_next_committee_branch
            .as_ref()
            .ok_or(MosooError::BootstrapNextCommitteeBranchInvalid)?;
        let next_leaf = crypto::hash_tree_root_sync_committee(next_comm)?;
        let next_gindex =
            crypto::next_sync_committee_gindex(args.chain_id, args.bootstrap_header.slot);
        let computed_next = crypto::compute_branch_root_checked(next_leaf, branch, next_gindex)?;
        if computed_next != args.bootstrap_header.state_root {
            return Err(MosooError::BootstrapNextCommitteeBranchInvalid);
        }
    }

    let instance = InstanceAccount {
        instance_id: args.instance_id,
        chain_id: args.chain_id,
        current_header_hash: header_hash,
        current_state_root: args.bootstrap_header.state_root,
        current_slot: args.bootstrap_header.slot,
        current_sync_committee: args.current_sync_committee,
        next_sync_committee: args.initial_next_committee,
        bootstrap_slot: args.bootstrap_header.slot,
        bootstrap_header_hash: header_hash,
        initialized: true,
        current_execution_block_hash: [0u8; 32],
        current_execution_state_root: [0u8; 32],
        current_receipts_root: [0u8; 32],
        network_config: args.network_config,
    };

    Ok(InstructionOutput::Initialized(instance))
}

pub fn handle_begin_update(args: BeginUpdateArgs) -> Result<InstructionOutput, MosooError> {
    let instance = &args.instance;
    let update = &args.update;

    // Guard: instance must be initialized.
    if !instance.initialized {
        return Err(MosooError::NotInitialized);
    }

    // Guard: update must advance the chain head.
    if update.finalized_header.slot <= instance.current_slot {
        return Err(MosooError::StaleUpdate {
            update_slot: update.finalized_header.slot,
            current_slot: instance.current_slot,
        });
    }

    // Enforce weak-subjectivity freshness bounds.
    // 1. Verify that effective head slot does not precede instance.current_slot and that the active instance
    //    has not expired past the operational weak-subjectivity window (CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS = 54,000 slots).
    //    If trusted_head_slot is omitted, fallback to checking update.signature_slot freshness.
    let effective_head_slot = args.trusted_head_slot.unwrap_or(update.signature_slot);
    if effective_head_slot < instance.current_slot {
        return Err(MosooError::InvalidBootstrap(format!(
            "trusted_head_slot ({effective_head_slot}) cannot precede instance.current_slot ({})",
            instance.current_slot
        )));
    }
    if instance.is_stale_canonical(effective_head_slot) {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: effective_head_slot,
            current_slot: instance.current_slot,
        });
    }

    // 2. Incremental updates cannot jump beyond the operational weak-subjectivity window (54,000 slots / ~7.5 days)
    //    or the consensus safety bound (1,728,000 slots).
    if update
        .finalized_header
        .slot
        .saturating_sub(instance.current_slot)
        > CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS
        || update.signature_slot.saturating_sub(instance.current_slot)
            > CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS
    {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: update.finalized_header.slot,
            current_slot: instance.current_slot,
        });
    }

    // Period boundary and sync committee selection (Ethereum Altair Light Client Sync Protocol).
    let store_period = crate::types::compute_sync_committee_period(instance.current_slot);
    let sig_period = crate::types::compute_sync_committee_period(update.signature_slot);
    let fin_period = crate::types::compute_sync_committee_period(update.finalized_header.slot);

    // Determine the signing committee that created this aggregate signature.
    let signing_committee = if sig_period == store_period {
        &instance.current_sync_committee
    } else if sig_period == store_period + 1 {
        instance
            .next_sync_committee
            .as_ref()
            .ok_or(MosooError::MissingCommitteeBranch)?
    } else if sig_period > store_period + 1 {
        return Err(MosooError::SyncCommitteePeriodSkip {
            sig_period,
            current_period: store_period,
        });
    } else {
        return Err(MosooError::StaleUpdate {
            update_slot: update.signature_slot,
            current_slot: instance.current_slot,
        });
    };

    // Period consistency: finalized header cannot jump beyond next period without an authenticated handoff.
    if fin_period == store_period + 1 && instance.next_sync_committee.is_none() {
        return Err(MosooError::MissingCommitteeBranch);
    }
    if fin_period > store_period + 1 {
        return Err(MosooError::SyncCommitteePeriodSkip {
            sig_period: fin_period,
            current_period: store_period,
        });
    }

    // Temporal consistency: attested header cannot precede finalized header,
    // and signature slot must be at or after attested header slot.
    if update.attested_header.slot < update.finalized_header.slot {
        return Err(MosooError::Internal(
            "attested header slot must be >= finalized header slot".into(),
        ));
    }
    if update.signature_slot < update.attested_header.slot {
        return Err(MosooError::Internal(
            "signature slot must be >= attested header slot".into(),
        ));
    }

    // Strict length validation: 512 bits = exactly 64 bytes; signature = exactly 96 bytes.
    // Ensure the bitfield matches the Altair sync committee size before checking quorum.
    crypto::verify_sync_aggregate_lengths(
        &update.sync_aggregate.sync_committee_bits,
        &update.sync_aggregate.sync_committee_signature,
    )?;

    // Guard: >= 2/3 of 512 validators must have participated.
    let participation = crypto::count_participation(&update.sync_aggregate.sync_committee_bits);
    let threshold = (512usize * 2).div_ceil(3); // 342 validators
    if participation < threshold {
        return Err(MosooError::InsufficientParticipation {
            actual: participation,
            required: threshold,
        });
    }

    // Compute deterministic update digest binding this update across all 3 transactions.
    let update_digest = crypto::compute_update_digest(update);

    // Compute the signing root for the attested header with optional instance network configuration.
    let signing_root = crypto::compute_signing_root_with_config(
        &update.attested_header,
        instance.chain_id,
        update.signature_slot,
        instance.network_config.as_ref(),
    )?;

    // Aggregate the participating validators' public keys using the authenticated signing committee.
    let agg_pubkey_bytes = crypto::aggregate_participating_pubkeys(
        signing_committee,
        &update.sync_aggregate.sync_committee_bits,
    )?;

    // Compute hash_to_G2(signing_root) — the most expensive step in Begin.
    let msg_g2 = crypto::blst_hash_to_g2(&signing_root);

    let job = JobAccount {
        instance_id: instance.instance_id,
        instance_chain_id: instance.chain_id,
        instance_slot: instance.current_slot,
        stage: JobStage::Miller,
        update_digest,
        update: update.clone(),
        miller_input: Some(MillerInput {
            agg_pubkey_compressed: agg_pubkey_bytes.to_vec(),
            msg_g2: msg_g2.to_vec(),
        }),
        miller_output: None,
        nonce: args.nonce,
    };

    Ok(InstructionOutput::JobCreated(job))
}

pub fn handle_miller_update(args: MillerUpdateArgs) -> Result<InstructionOutput, MosooError> {
    let mut job = args.job;

    // Cross-stage provenance and instance binding checks (chain ID and unique instance ID)
    if job.instance_chain_id != args.instance.chain_id
        || job.instance_id != args.instance.instance_id
    {
        return Err(MosooError::JobInstanceMismatch {
            expected: args.instance.chain_id,
            actual: job.instance_chain_id,
        });
    }

    if job.instance_slot != args.instance.current_slot {
        return Err(MosooError::JobSlotMismatch {
            expected: args.instance.current_slot,
            actual: job.instance_slot,
        });
    }

    if job.stage != JobStage::Miller {
        return Err(MosooError::WrongJobStage {
            expected: "Miller".into(),
            actual: format!("{:?}", job.stage),
        });
    }

    let computed_digest = crypto::compute_update_digest(&job.update);
    if computed_digest != job.update_digest {
        return Err(MosooError::JobDigestMismatch {
            computed: computed_digest,
            recorded: job.update_digest,
        });
    }

    crypto::verify_sync_aggregate_lengths(
        &job.update.sync_aggregate.sync_committee_bits,
        &job.update.sync_aggregate.sync_committee_signature,
    )?;

    let input = job
        .miller_input
        .as_ref()
        .ok_or(MosooError::MissingMillerInput)?;

    // Compute real Miller loops over the aggregated pubkey and signature.
    let miller_result = crypto::blst_two_miller_loops(
        job.update
            .sync_aggregate
            .sync_committee_signature
            .as_slice(),
        &input.agg_pubkey_compressed,
        &input.msg_g2,
    )?;

    job.miller_output = Some(MillerOutput {
        miller_result: miller_result.to_vec(),
    });
    job.stage = JobStage::Finish;

    Ok(InstructionOutput::JobMillerDone(job))
}

pub fn handle_finish_update(args: FinishUpdateArgs) -> Result<InstructionOutput, MosooError> {
    let mut instance = args.instance;
    let job = args.job;

    // Cross-stage provenance and instance binding checks (chain ID and unique instance ID)
    if job.instance_chain_id != instance.chain_id || job.instance_id != instance.instance_id {
        return Err(MosooError::JobInstanceMismatch {
            expected: instance.chain_id,
            actual: job.instance_chain_id,
        });
    }

    if job.instance_slot != instance.current_slot {
        return Err(MosooError::JobSlotMismatch {
            expected: instance.current_slot,
            actual: job.instance_slot,
        });
    }

    if job.stage != JobStage::Finish {
        return Err(MosooError::WrongJobStage {
            expected: "Finish".into(),
            actual: format!("{:?}", job.stage),
        });
    }

    let computed_digest = crypto::compute_update_digest(&job.update);
    if computed_digest != job.update_digest {
        return Err(MosooError::JobDigestMismatch {
            computed: computed_digest,
            recorded: job.update_digest,
        });
    }

    let output = job
        .miller_output
        .as_ref()
        .ok_or(MosooError::MissingMillerOutput)?;

    // Final exponentiation + pairing equality check.
    let valid = crypto::blst_final_exp_and_verify(&output.miller_result)?;
    if !valid {
        return Err(MosooError::InvalidSignature);
    }

    // BLS signature verified — proceed to Merkle branches.
    let update = &job.update;

    // Verify finality branch: finalized_header is in attested_header's state.
    verify_finality_branch(
        instance.chain_id,
        &update.finalized_header,
        &update.attested_header,
        &update.finality_branch,
    )?;

    // Period boundary committee rotation logic:
    // Under the Ethereum Altair Light Client Sync Protocol, the active sync committee
    // rotates if and only if the finalized header crosses into the next sync committee period.
    // Tying rotation strictly to `fin_period > store_period` guarantees that `instance.current_slot`
    // and `instance.current_sync_committee` remain synchronized across arbitrary update boundaries.
    let store_period = crate::types::compute_sync_committee_period(instance.current_slot);
    let fin_period = crate::types::compute_sync_committee_period(update.finalized_header.slot);

    if fin_period > store_period {
        // We crossed into a new sync committee period.
        // The previously verified next_sync_committee now becomes active current_sync_committee.
        let next = instance
            .next_sync_committee
            .take()
            .ok_or(MosooError::MissingCommitteeBranch)?;
        instance.current_sync_committee = next;
    }

    // If this update provides the next sync committee, verify its branch and record it only when
    // `attested_header` is in the finalized period (preventing P+1 attested updates with fin_period == P
    // from overwriting committee P+1 with P+2).
    if let Some(ref next_committee) = update.next_sync_committee {
        let att_period = crate::types::compute_sync_committee_period(update.attested_header.slot);
        let branch = update
            .next_sync_committee_branch
            .as_ref()
            .ok_or(MosooError::MissingCommitteeBranch)?;
        verify_sync_committee_branch(
            instance.chain_id,
            next_committee,
            &update.attested_header,
            branch,
        )?;
        if att_period == fin_period && instance.next_sync_committee.is_none() {
            instance.next_sync_committee = Some(next_committee.clone());
        }
    }

    // Verify execution payload branch.
    let payload_header = update
        .execution_payload_header
        .as_ref()
        .ok_or(MosooError::MissingExecutionPayload)?;
    let branch = update
        .execution_branch
        .as_ref()
        .ok_or(MosooError::MissingExecutionPayloadBranch)?;

    verify_execution_payload_branch(
        instance.chain_id,
        payload_header,
        &update.finalized_header,
        branch,
    )?;

    // Execution Roots Authentication & Binding:
    // In Gloas ePBS (generalized index 2856), the beacon block body commits only to payload_header.block_hash.
    // The state_root and receipts_root MUST be derived from the verified execution_rlp header.
    let (execution_block_hash, execution_state_root, receipts_root) =
        verify_execution_roots_binding(
            instance.chain_id,
            update.finalized_header.slot,
            payload_header,
            update.execution_rlp.as_deref(),
        )?;

    // Update instance head, state root anchor, and authenticated execution roots.
    instance.current_header_hash = crypto::hash_tree_root_beacon_header(&update.finalized_header);
    instance.current_state_root = update.finalized_header.state_root;
    instance.current_slot = update.finalized_header.slot;
    instance.current_execution_block_hash = execution_block_hash;
    instance.current_execution_state_root = execution_state_root;
    instance.current_receipts_root = receipts_root;

    // Build the authenticated header record for consumer programs.
    let header_record = HeaderRecord {
        chain_id: instance.chain_id,
        slot: update.finalized_header.slot,
        beacon_block_root: crypto::hash_tree_root_beacon_header(&update.finalized_header),
        execution_block_hash,
        execution_state_root,
        receipts_root,
    };

    let mut closed_job = job;
    closed_job.stage = JobStage::Done;

    Ok(InstructionOutput::UpdateFinished {
        updated_instance: instance,
        header_record,
        closed_job,
    })
}

pub fn handle_attest_state(args: AttestStateArgs) -> Result<InstructionOutput, MosooError> {
    handle_attest_state_inner(args, None)
}

fn handle_attest_state_inner(
    args: AttestStateArgs,
    config_override: Option<&TrustedBridgeConfig>,
) -> Result<InstructionOutput, MosooError> {
    // 0a. Guard: Confidential and AddressPrivate privacy modes strictly require a secret 256-bit privacy_salt
    if let Some(mode) = args.privacy_mode {
        match mode {
            crate::types::PrivacyMode::Confidential => {
                if args.privacy_salt.is_none() {
                    return Err(MosooError::InvalidBootstrap(
                        "Confidential privacy mode strictly requires a secret 256-bit privacy_salt; missing salt fails closed to prevent unshielded value leakage".into(),
                    ));
                }
            }
            crate::types::PrivacyMode::AddressPrivate => {
                if args.privacy_salt.is_none() {
                    return Err(MosooError::InvalidBootstrap(
                        "AddressPrivate privacy mode strictly requires a secret 256-bit privacy_salt; missing salt fails closed to prevent unshielded identity leakage".into(),
                    ));
                }
            }
            crate::types::PrivacyMode::Public => {}
        }
    }

    // 0. Instance Authentication & Authenticated Account Binding:
    // A caller cannot supply an unauthenticated, uninitialized, or fabricated InstanceAccount.
    if !args.instance.initialized {
        return Err(MosooError::NotInitialized);
    }
    if args.instance.bootstrap_slot == 0 || args.instance.bootstrap_header_hash == [0u8; 32] {
        return Err(MosooError::InvalidBootstrap(
            "instance contains unauthenticated bootstrap parameters".into(),
        ));
    }
    if args.instance.current_sync_committee.pubkeys.len() != 512 {
        return Err(MosooError::Internal(
            "instance sync committee must contain exactly 512 validator keys".into(),
        ));
    }
    if args.instance.current_slot < args.instance.bootstrap_slot {
        return Err(MosooError::StaleUpdate {
            update_slot: args.instance.current_slot,
            current_slot: args.instance.bootstrap_slot,
        });
    }

    // 0b. Strict weak-subjectivity freshness guard for state attestation:
    // 1. Attestation against a historical header older than canonical weak subjectivity window fails closed.
    if args.instance.current_slot.saturating_sub(args.header.slot)
        > CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS
    {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: args.header.slot,
            current_slot: args.instance.current_slot,
        });
    }

    // 2. If trusted_head_slot is provided, verify active instance has not stalled past weak-subjectivity window.
    if let Some(head_slot) = args.trusted_head_slot {
        if head_slot < args.instance.current_slot {
            return Err(MosooError::InvalidBootstrap(format!(
                "trusted_head_slot ({head_slot}) cannot precede instance current_slot ({})",
                args.instance.current_slot
            )));
        }
        if args.instance.is_stale_canonical(head_slot) {
            return Err(MosooError::WeakSubjectivityExpired {
                update_slot: head_slot,
                current_slot: args.instance.current_slot,
            });
        }
    }

    // 1. Assert chain binding between the active instance and the requested header
    if args.header.chain_id != args.instance.chain_id {
        return Err(MosooError::DomainSeparationFailed);
    }

    // 2. The header slot cannot exceed the latest finalized slot of the instance
    if args.header.slot > args.instance.current_slot {
        return Err(MosooError::UnfinalizedHeader {
            header_slot: args.header.slot,
            current_slot: args.instance.current_slot,
        });
    }

    // 3. Cryptographic State & Provenance Binding:
    // When proving against the latest finalized block, the header's beacon root and all execution roots
    // MUST match the instance's active authenticated roots committed by handle_finish_update.
    if args.header.slot == args.instance.current_slot {
        if args.header.beacon_block_root != args.instance.current_header_hash {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
        // Fail-closed verification: To attest state at current_slot, the instance MUST have
        // authenticated non-zero execution roots. Zero is NEVER a bypass or skip signal!
        if args.instance.current_execution_state_root == [0u8; 32]
            || args.header.execution_state_root != args.instance.current_execution_state_root
        {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
        if args.instance.current_receipts_root == [0u8; 32]
            || args.header.receipts_root != args.instance.current_receipts_root
        {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
        if args.instance.current_execution_block_hash == [0u8; 32]
            || args.header.execution_block_hash != args.instance.current_execution_block_hash
        {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
    } else {
        // Historical block root authentication:
        // In Ethereum consensus specs, BeaconState contains `block_roots: Vector[Root, 8192]`.
        // Guard: block_roots is a cyclic ring buffer of 8,192 slots. Proving blocks older than
        // 8,192 slots requires historical_summaries / historical_roots.
        const SLOTS_PER_HISTORICAL_ROOT: u64 = 8192;
        let delta = args.instance.current_slot.saturating_sub(args.header.slot);
        if delta == 0 || delta > SLOTS_PER_HISTORICAL_ROOT {
            return Err(MosooError::HistoricalSummariesWindowExceeded {
                target_slot: args.header.slot,
                current_slot: args.instance.current_slot,
            });
        }

        // Fail-closed cryptographic provenance: Historical execution roots MUST be independently
        // authenticated against the historical beacon block body. A caller CANNOT supply arbitrary
        // execution roots with a genuine beacon block root!
        let hist_proof = args
            .historical_execution_proof
            .as_ref()
            .ok_or(MosooError::HistoricalExecutionRootUnauthenticated)?;

        // 1. Verify beacon block header matches the claimed beacon_block_root
        if hist_proof.beacon_header.slot != args.header.slot {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
        let computed_beacon_root = crypto::hash_tree_root_beacon_header(&hist_proof.beacon_header);
        if computed_beacon_root != args.header.beacon_block_root {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }

        // 2. Verify beacon block root is anchored in instance.current_state_root (block_roots ring buffer)
        let gindex = crypto::historical_block_roots_gindex(
            args.instance.chain_id,
            args.instance.current_slot,
            args.header.slot,
        );
        let branch = args
            .header_history_branch
            .as_ref()
            .unwrap_or(&hist_proof.block_roots_branch);
        let computed_state_root =
            crypto::compute_branch_root_checked(args.header.beacon_block_root, branch, gindex)?;
        if computed_state_root != args.instance.current_state_root {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }

        // 3. Verify execution payload header is anchored in beacon_header.body_root
        verify_execution_payload_branch(
            args.instance.chain_id,
            &hist_proof.execution_payload_header,
            &hist_proof.beacon_header,
            &hist_proof.execution_branch,
        )?;

        // 4. Derive authentic execution roots from verified payload header
        let (auth_exec_hash, auth_state_root, auth_receipts_root) = verify_execution_roots_binding(
            args.instance.chain_id,
            args.header.slot,
            &hist_proof.execution_payload_header,
            hist_proof.execution_rlp.as_deref(),
        )?;

        // 5. Strict equality check: the caller's HeaderRecord execution roots MUST match the authenticated roots!
        if args.header.execution_state_root != auth_state_root
            || args.header.receipts_root != auth_receipts_root
            || args.header.execution_block_hash != auth_exec_hash
            || args.header.execution_state_root == [0u8; 32]
            || args.header.receipts_root == [0u8; 32]
            || args.header.execution_block_hash == [0u8; 32]
        {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
    }

    // 4-6. Verify MPT proof, predicate, locker/token policy, and privacy shielding against authenticated header.
    let gvr = match args.instance.network_config.as_ref() {
        Some(config) if config.genesis_validators_root != [0u8; 32] => {
            config.genesis_validators_root
        }
        _ => crate::crypto::genesis_validators_root(args.instance.chain_id),
    };
    let statement = verify_statement_against_authenticated_header(
        args.instance.chain_id,
        args.instance.instance_id,
        args.instance.pda_address(),
        gvr,
        &args.header,
        &args.proof,
        &args.predicate,
        args.privacy_salt,
        args.privacy_mode,
        config_override,
    )?;

    Ok(InstructionOutput::StatementIssued(statement))
}

/// Verify an inclusion proof and predicate against an already-authenticated `HeaderRecord`,
/// enforcing trusted locker/token allowlists and mandatory privacy blinding rules.
#[allow(clippy::too_many_arguments)]
pub fn verify_statement_against_authenticated_header(
    instance_chain_id: u64,
    instance_id: [u8; 32],
    source_instance_pda: [u8; 32],
    genesis_validators_root: [u8; 32],
    header: &HeaderRecord,
    proof: &inclusion::StateProof,
    predicate_expr: &Predicate,
    privacy_salt: Option<[u8; 32]>,
    privacy_mode: Option<crate::types::PrivacyMode>,
    config_override: Option<&TrustedBridgeConfig>,
) -> Result<VerifiedStatement, MosooError> {
    if let Some(mode) = privacy_mode {
        match mode {
            crate::types::PrivacyMode::Confidential if privacy_salt.is_none() => {
                return Err(MosooError::InvalidBootstrap(
                    "Confidential privacy mode strictly requires a secret 256-bit privacy_salt; missing salt fails closed to prevent unshielded value leakage".into(),
                ));
            }
            crate::types::PrivacyMode::AddressPrivate if privacy_salt.is_none() => {
                return Err(MosooError::InvalidBootstrap(
                    "AddressPrivate privacy mode strictly requires a secret 256-bit privacy_salt; missing salt fails closed to prevent unshielded identity leakage".into(),
                ));
            }
            _ => {}
        }
    }

    if header.chain_id != instance_chain_id {
        return Err(MosooError::DomainSeparationFailed);
    }

    // Verify the Merkle-Patricia inclusion proof against the authenticated header.
    let verified_value = inclusion::verify_state_proof(proof, header)?;

    // Derive collision-free deterministic subject key and provenance binding.
    let (subject_key, proof_type_tag, binding) = match &proof.target {
        inclusion::ProofTarget::AccountBalance { address } => {
            use sha2::Digest;
            let mut addr = [0u8; 20];
            addr.copy_from_slice(address.as_slice());
            let key = sha2::Sha256::digest(address.as_slice());
            (
                key.into(),
                crate::types::PROOF_TYPE_ACCOUNT_BALANCE,
                crate::types::StatementBinding::Account { address: addr },
            )
        }
        inclusion::ProofTarget::StorageSlot { contract, slot } => {
            use sha2::Digest;
            let mut c = [0u8; 20];
            c.copy_from_slice(contract.as_slice());
            let mut s = [0u8; 32];
            s.copy_from_slice(slot.as_slice());
            let mut hasher = sha2::Sha256::new();
            hasher.update(contract.as_slice());
            hasher.update(slot.as_slice());
            (
                hasher.finalize().into(),
                crate::types::PROOF_TYPE_STORAGE_SLOT,
                crate::types::StatementBinding::Storage {
                    contract: c,
                    slot: s,
                },
            )
        }
        inclusion::ProofTarget::ReceiptLog {
            tx_index,
            log_index,
            emitter,
            topic0,
        } => {
            let mut emitter_arr = [0u8; 20];
            emitter_arr.copy_from_slice(emitter.as_slice());
            let mut topic0_arr = [0u8; 32];
            topic0_arr.copy_from_slice(topic0.as_slice());

            let key = predicate::derive_receipt_log_subject_key(
                &header.execution_block_hash,
                header.slot,
                *tx_index,
                *log_index,
                &emitter_arr,
                &topic0_arr,
            );
            (
                key,
                crate::types::PROOF_TYPE_RECEIPT_LOG,
                crate::types::StatementBinding::ReceiptLog {
                    emitter: emitter_arr,
                    topic0: topic0_arr,
                },
            )
        }
        inclusion::ProofTarget::Erc20Transfer {
            tx_index,
            log_index,
            token_contract,
            sender,
            recipient,
        } => {
            let mut tc = [0u8; 20];
            tc.copy_from_slice(token_contract.as_slice());
            let mut snd = [0u8; 20];
            snd.copy_from_slice(sender.as_slice());
            let key = predicate::derive_erc20_transfer_subject_key(
                &header.execution_block_hash,
                header.slot,
                *tx_index,
                *log_index,
                &tc,
                &snd,
                recipient,
            );
            (
                key,
                crate::types::PROOF_TYPE_ERC20_TRANSFER,
                crate::types::StatementBinding::Erc20Transfer {
                    execution_block_hash: header.execution_block_hash,
                    slot: header.slot,
                    tx_index: *tx_index,
                    log_index: *log_index,
                    token_contract: tc,
                    sender: snd,
                    recipient: *recipient,
                },
            )
        }
        inclusion::ProofTarget::NativeEthDeposit {
            tx_index,
            log_index,
            deposit_contract,
            sender,
            recipient,
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            let mut snd = [0u8; 20];
            snd.copy_from_slice(sender.as_slice());
            let key = predicate::derive_eth_deposit_subject_key(
                &header.execution_block_hash,
                header.slot,
                *tx_index,
                *log_index,
                &dc,
                &snd,
                recipient,
            );
            (
                key,
                crate::types::PROOF_TYPE_ETH_DEPOSIT,
                crate::types::StatementBinding::NativeEthDeposit {
                    execution_block_hash: header.execution_block_hash,
                    slot: header.slot,
                    tx_index: *tx_index,
                    log_index: *log_index,
                    deposit_contract: dc,
                    sender: snd,
                    recipient: *recipient,
                },
            )
        }
        inclusion::ProofTarget::Erc20Deposit {
            tx_index,
            log_index,
            deposit_contract,
            token_contract,
            sender,
            recipient,
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            let mut tc = [0u8; 20];
            tc.copy_from_slice(token_contract.as_slice());
            let mut snd = [0u8; 20];
            snd.copy_from_slice(sender.as_slice());
            let key = predicate::derive_erc20_deposit_subject_key(
                &header.execution_block_hash,
                header.slot,
                *tx_index,
                *log_index,
                &dc,
                &tc,
                &snd,
                recipient,
            );
            (
                key,
                crate::types::PROOF_TYPE_ERC20_DEPOSIT,
                crate::types::StatementBinding::Erc20Deposit {
                    execution_block_hash: header.execution_block_hash,
                    slot: header.slot,
                    tx_index: *tx_index,
                    log_index: *log_index,
                    deposit_contract: dc,
                    token_contract: tc,
                    sender: snd,
                    recipient: *recipient,
                },
            )
        }
        inclusion::ProofTarget::ShieldedCommitmentDeposit {
            tx_index,
            log_index,
            deposit_contract,
            token_contract,
            commitment,
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            let mut tc = [0u8; 20];
            tc.copy_from_slice(token_contract.as_slice());
            let (dec_commitment, dec_token, _amount, leaf_index, new_root, nonce) =
                inclusion::decode_deposit_committed_from_proof(
                    proof,
                    *tx_index,
                    *log_index,
                    *deposit_contract,
                )?;
            if dec_commitment != *commitment || dec_token != *token_contract {
                return Err(MosooError::DomainSeparationFailed);
            }
            let key = predicate::derive_shielded_deposit_subject_key(
                &header.execution_block_hash,
                header.slot,
                *tx_index,
                *log_index,
                &dc,
                &tc,
                &commitment.0,
                nonce,
            );
            (
                key,
                crate::types::PROOF_TYPE_SHIELDED_DEPOSIT,
                crate::types::StatementBinding::ShieldedCommitment {
                    execution_block_hash: header.execution_block_hash,
                    slot: header.slot,
                    tx_index: *tx_index,
                    log_index: *log_index,
                    locker_contract: dc,
                    token_contract: tc,
                    commitment: commitment.0,
                    leaf_index,
                    new_root: new_root.0,
                    nonce,
                },
            )
        }
    };
    if genesis_validators_root == [0u8; 32] {
        return Err(MosooError::UnconfiguredGenesisValidatorsRoot);
    }
    let statement = predicate::evaluate_with_binding_v2(
        predicate_expr,
        &verified_value,
        header.chain_id,
        genesis_validators_root,
        instance_id,
        source_instance_pda,
        subject_key,
        proof_type_tag,
        binding,
    )?;

    if !statement.predicate_holds {
        return Err(MosooError::PredicateFailed);
    }

    let canonical_storage;
    let has_explicit_config = config_override.is_some();
    let effective_config = match config_override {
        Some(cfg) => cfg,
        None => {
            canonical_storage = TrustedBridgeConfig::canonical();
            &canonical_storage
        }
    };
    match &proof.target {
        inclusion::ProofTarget::NativeEthDeposit {
            deposit_contract, ..
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            if (has_explicit_config
                || !cfg!(any(test, feature = "test-harness"))
                || effective_config
                    .get_trusted_locker(instance_chain_id)
                    .is_some())
                && !effective_config.is_trusted_shielded_locker(instance_chain_id, &dc)
            {
                return Err(MosooError::UntrustedDepositContract {
                    chain_id: instance_chain_id,
                    contract: dc,
                });
            }
        }
        inclusion::ProofTarget::Erc20Deposit {
            deposit_contract,
            token_contract,
            ..
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            if (has_explicit_config
                || !cfg!(any(test, feature = "test-harness"))
                || effective_config
                    .get_trusted_locker(instance_chain_id)
                    .is_some())
                && !effective_config.is_trusted_shielded_locker(instance_chain_id, &dc)
            {
                return Err(MosooError::UntrustedDepositContract {
                    chain_id: instance_chain_id,
                    contract: dc,
                });
            }
            let mut tc = [0u8; 20];
            tc.copy_from_slice(token_contract.as_slice());
            if (has_explicit_config
                || !cfg!(any(test, feature = "test-harness"))
                || effective_config
                    .allowed_tokens
                    .contains_key(&instance_chain_id))
                && !effective_config.is_token_allowed(instance_chain_id, &tc)
            {
                return Err(MosooError::UntrustedTokenContract {
                    chain_id: instance_chain_id,
                    token: tc,
                });
            }
        }
        inclusion::ProofTarget::ShieldedCommitmentDeposit {
            deposit_contract,
            token_contract,
            ..
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            if (has_explicit_config
                || !cfg!(any(test, feature = "test-harness"))
                || effective_config
                    .get_trusted_locker(instance_chain_id)
                    .is_some())
                && !effective_config.is_trusted_shielded_locker(instance_chain_id, &dc)
            {
                return Err(MosooError::UntrustedDepositContract {
                    chain_id: instance_chain_id,
                    contract: dc,
                });
            }
            if *token_contract != alloy_primitives::Address::ZERO {
                let mut tc = [0u8; 20];
                tc.copy_from_slice(token_contract.as_slice());
                if (has_explicit_config
                    || !cfg!(any(test, feature = "test-harness"))
                    || effective_config
                        .allowed_tokens
                        .contains_key(&instance_chain_id))
                    && !effective_config.is_token_allowed(instance_chain_id, &tc)
                {
                    return Err(MosooError::UntrustedTokenContract {
                        chain_id: instance_chain_id,
                        token: tc,
                    });
                }
            }
        }
        _ => {}
    }

    let effective_privacy_mode = privacy_mode.unwrap_or_else(|| {
        if privacy_salt.is_some() {
            match proof.target {
                inclusion::ProofTarget::Erc20Deposit { .. }
                | inclusion::ProofTarget::NativeEthDeposit { .. }
                | inclusion::ProofTarget::Erc20Transfer { .. } => {
                    crate::types::PrivacyMode::AddressPrivate
                }
                _ => crate::types::PrivacyMode::Confidential,
            }
        } else {
            crate::types::PrivacyMode::Public
        }
    });

    let statement = match effective_privacy_mode {
        crate::types::PrivacyMode::Confidential => {
            let salt = privacy_salt.ok_or_else(|| {
                MosooError::InvalidBootstrap(
                    "Confidential privacy mode strictly requires a secret 256-bit privacy_salt; missing salt fails closed to prevent unshielded value leakage".into(),
                )
            })?;
            statement.shield_confidential(&salt)
        }
        crate::types::PrivacyMode::AddressPrivate => {
            let salt = privacy_salt.ok_or_else(|| {
                MosooError::InvalidBootstrap(
                    "AddressPrivate privacy mode strictly requires a secret 256-bit privacy_salt; missing salt fails closed to prevent unshielded identity leakage".into(),
                )
            })?;
            statement.shield_with_salt(&salt)
        }
        crate::types::PrivacyMode::Public => statement,
    };

    Ok(statement)
}

/// Authenticate an InstanceAccount loaded from persistent LEZ storage.
/// Verifies the instance is initialized, has authentic bootstrap parameters,
/// and that the instance PDA matches the canonical address.
pub fn verify_instance_account_authenticity<S: AccountStore>(
    store: &S,
    expected_pda: &[u8; 32],
) -> Result<InstanceAccount, MosooError> {
    // 1. Program ownership verification: Account MUST be owned by MOSOO_PROGRAM_ID
    if let Some(owner) = store.get_account_owner(expected_pda) {
        if owner != MOSOO_PROGRAM_ID {
            return Err(MosooError::DomainSeparationFailed);
        }
    } else {
        return Err(MosooError::NotInitialized);
    }

    let data = store
        .get_account(expected_pda)
        .ok_or(MosooError::NotInitialized)?;
    let instance: InstanceAccount = serde_json::from_slice(&data).map_err(|e| {
        MosooError::Internal(format!(
            "Failed to deserialize InstanceAccount from persistent store: {e}"
        ))
    })?;
    if !instance.initialized {
        return Err(MosooError::NotInitialized);
    }
    if instance.bootstrap_slot == 0 || instance.bootstrap_header_hash == [0u8; 32] {
        return Err(MosooError::InvalidBootstrap(
            "Instance contains unauthenticated bootstrap parameters".into(),
        ));
    }
    let derived_pda = instance.pda_address();
    if derived_pda != *expected_pda {
        return Err(MosooError::DomainSeparationFailed);
    }
    instance
        .validate_authenticity()
        .map_err(|msg| MosooError::Internal(format!("invalid instance authenticity: {msg}")))?;
    Ok(instance)
}

/// Authenticate a JobAccount loaded from persistent LEZ storage.
/// Verifies the job account is owned by MOSOO_PROGRAM_ID and matches canonical PDA derivation.
pub fn verify_job_account_authenticity<S: AccountStore>(
    store: &S,
    expected_pda: &[u8; 32],
) -> Result<JobAccount, MosooError> {
    if let Some(owner) = store.get_account_owner(expected_pda) {
        if owner != MOSOO_PROGRAM_ID {
            return Err(MosooError::UnauthorizedAccount);
        }
    } else {
        return Err(MosooError::NotInitialized);
    }

    let data = store
        .get_account(expected_pda)
        .ok_or(MosooError::NotInitialized)?;
    let job: JobAccount = serde_json::from_slice(&data).map_err(|e| {
        MosooError::Internal(format!(
            "Failed to deserialize JobAccount from persistent store: {e}"
        ))
    })?;
    let derived_pda = job.pda_address();
    if derived_pda != *expected_pda {
        return Err(MosooError::DomainSeparationFailed);
    }
    Ok(job)
}

/// Authenticated BeginUpdate entrypoint that loads and authenticates the InstanceAccount
/// from persistent LEZ storage, performs participation checks and hash_to_G2,
/// and stores the newly created JobAccount with MOSOO_PROGRAM_ID ownership.
pub fn handle_begin_update_authenticated<S: AccountStore>(
    store: &mut S,
    instance_pda: &[u8; 32],
    args: BeginUpdateArgs,
) -> Result<InstructionOutput, MosooError> {
    let authentic_instance = verify_instance_account_authenticity(store, instance_pda)?;
    let mut args = args;
    args.instance = authentic_instance;

    // Freshness enforcement against authenticated anchor in TrustedBridgeConfig
    let config = TrustedBridgeConfig::load_strict(store)?;
    // Instance Pinning Guard:
    // Only approved trusted instances can execute updates and advance consensus state.
    if !config.is_trusted_or_unpinned(args.instance.chain_id, instance_pda) {
        return Err(MosooError::UntrustedSourceInstance);
    }
    // Network anchor head resolution:
    // Requires an authenticated anchor head configured in TrustedBridgeConfig for the chain.
    let network_anchor = config.get_effective_instance_head(args.instance.chain_id, instance_pda).ok_or_else(|| {
        MosooError::InvalidBootstrap(format!(
            "trusted freshness verification requires an authenticated anchor head configured in TrustedBridgeConfig for chain_id {}",
            args.instance.chain_id
        ))
    })?;

    // Guard against dormant / stale instances:
    // If the network anchor has advanced beyond the instance by more than CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS,
    // the instance has stalled past the weak-subjectivity threshold and cannot be updated without a fresh bootstrap.
    if network_anchor.saturating_sub(args.instance.current_slot)
        > crate::types::CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS
    {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: network_anchor,
            current_slot: args.instance.current_slot,
        });
    }

    let effective_head = match args.trusted_head_slot {
        Some(s) => {
            if s < network_anchor {
                return Err(MosooError::InvalidBootstrap(format!(
                    "caller-supplied trusted_head_slot ({s}) cannot precede authenticated anchor head ({network_anchor})"
                )));
            }
            if s < args.instance.current_slot {
                return Err(MosooError::InvalidBootstrap(format!(
                    "caller-supplied trusted_head_slot ({s}) cannot precede instance current_slot ({})",
                    args.instance.current_slot
                )));
            }
            if s > network_anchor
                .saturating_add(crate::types::CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS)
            {
                return Err(MosooError::InvalidBootstrap(format!(
                    "caller-supplied trusted_head_slot ({s}) exceeds weak-subjectivity window beyond authenticated anchor head ({network_anchor})"
                )));
            }
            s
        }
        None => network_anchor.max(args.instance.current_slot),
    };
    if args.instance.is_stale_canonical(effective_head) {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: effective_head,
            current_slot: args.instance.current_slot,
        });
    }
    args.trusted_head_slot = Some(effective_head);

    let out = handle_begin_update(args)?;
    if let InstructionOutput::JobCreated(ref job) = out {
        let job_pda = job.pda_address();
        // Reject overwriting an existing or foreign-owned account at job_pda.
        if let Some(existing_owner) = store.get_account_owner(&job_pda) {
            if existing_owner != MOSOO_PROGRAM_ID {
                return Err(MosooError::DomainSeparationFailed);
            }
        }
        if let Some(existing_bytes) = store.get_account(&job_pda) {
            if let Ok(existing_job) = serde_json::from_slice::<JobAccount>(&existing_bytes) {
                if existing_job.update_digest == job.update_digest {
                    // Idempotent duplicate submission of identical update
                    return Ok(InstructionOutput::JobCreated(existing_job));
                } else {
                    // Conflicting update attempted at existing nonce PDA
                    return Err(MosooError::JobAccountCollision);
                }
            }
            return Err(MosooError::JobAccountCollision);
        }
        let job_bytes = serde_json::to_vec(job)
            .map_err(|e| MosooError::Internal(format!("Failed to serialize JobAccount: {e}")))?;
        store
            .try_set_account_with_owner(&job_pda, job_bytes, MOSOO_PROGRAM_ID)
            .map_err(|e| {
                MosooError::StorageWriteFailed(format!("Failed to persist JobAccount: {e}"))
            })?;
    }
    Ok(out)
}

/// Authenticated MillerUpdate entrypoint that loads and authenticates both the InstanceAccount
/// and JobAccount from persistent LEZ storage, executes the pairing Miller loops,
/// and updates the JobAccount in persistent storage with MOSOO_PROGRAM_ID ownership.
pub fn handle_miller_update_authenticated<S: AccountStore>(
    store: &mut S,
    instance_pda: &[u8; 32],
    job_pda: &[u8; 32],
    args: MillerUpdateArgs,
) -> Result<InstructionOutput, MosooError> {
    let authentic_instance = verify_instance_account_authenticity(store, instance_pda)?;
    let authentic_job = verify_job_account_authenticity(store, job_pda)?;

    // Instance Pinning Guard:
    // Only the approved trusted instance can execute updates.
    let config = TrustedBridgeConfig::load_strict(store)?;
    if !config.is_trusted_or_unpinned(authentic_instance.chain_id, instance_pda) {
        return Err(MosooError::UntrustedSourceInstance);
    }

    let mut args = args;
    args.instance = authentic_instance;
    args.job = authentic_job;
    let out = handle_miller_update(args)?;
    if let InstructionOutput::JobMillerDone(ref job) = out {
        let job_bytes = serde_json::to_vec(job)
            .map_err(|e| MosooError::Internal(format!("Failed to serialize JobAccount: {e}")))?;
        store
            .try_set_account_with_owner(job_pda, job_bytes, MOSOO_PROGRAM_ID)
            .map_err(|e| {
                MosooError::StorageWriteFailed(format!("Failed to update JobAccount: {e}"))
            })?;
    }
    Ok(out)
}

/// Authenticated FinishUpdate entrypoint that loads and authenticates both the InstanceAccount
/// and JobAccount from persistent LEZ storage, executes final exponentiation and SSZ branch checks,
/// atomically commits the updated InstanceAccount and HeaderRecord to persistent storage,
/// and updates the completed JobAccount to Done state.
pub fn handle_finish_update_authenticated<S: AccountStore>(
    store: &mut S,
    instance_pda: &[u8; 32],
    job_pda: &[u8; 32],
    args: FinishUpdateArgs,
) -> Result<InstructionOutput, MosooError> {
    let authentic_instance = verify_instance_account_authenticity(store, instance_pda)?;
    let authentic_job = verify_job_account_authenticity(store, job_pda)?;

    // Instance Pinning Guard:
    // Only the approved trusted instance can execute updates and advance consensus state.
    let mut config = TrustedBridgeConfig::load_strict(store)?;
    if !config.is_trusted_or_unpinned(authentic_instance.chain_id, instance_pda) {
        return Err(MosooError::UntrustedSourceInstance);
    }

    let mut args = args;
    args.instance = authentic_instance;
    args.job = authentic_job;
    let out = handle_finish_update(args)?;
    if let InstructionOutput::UpdateFinished {
        ref updated_instance,
        ref header_record,
        ref closed_job,
    } = out
    {
        let inst_bytes = serde_json::to_vec(updated_instance).map_err(|e| {
            MosooError::Internal(format!("Failed to serialize InstanceAccount: {e}"))
        })?;
        let header_pda = header_record.pda_address();
        let header_bytes = serde_json::to_vec(header_record)
            .map_err(|e| MosooError::Internal(format!("Failed to serialize HeaderRecord: {e}")))?;
        let done_job_bytes = serde_json::to_vec(closed_job).map_err(|e| {
            MosooError::Internal(format!("Failed to serialize Closed JobAccount: {e}"))
        })?;

        // Automatic consensus head advancement:
        // When a light-client update is verified and finalized on-chain, automatically advance
        // the authenticated trusted head slot for this chain and instance PDA and commit it atomically to persistent storage.
        config.register_trusted_head_for_instance(
            updated_instance.chain_id,
            *instance_pda,
            updated_instance.current_slot,
        );
        let config_pda = crate::types::derive_bridge_config_pda();
        let config_bytes = serde_json::to_vec(&config).map_err(|e| {
            MosooError::Internal(format!("Failed to serialize TrustedBridgeConfig: {e}"))
        })?;

        let entries = vec![
            (*instance_pda, inst_bytes, MOSOO_PROGRAM_ID),
            (header_pda, header_bytes, MOSOO_PROGRAM_ID),
            (*job_pda, done_job_bytes, MOSOO_PROGRAM_ID),
            (config_pda, config_bytes, MOSOO_PROGRAM_ID),
        ];

        store
            .try_set_accounts_batch_with_owner(&entries)
            .map_err(|e| {
                MosooError::StorageWriteFailed(format!("Atomic batch commit failed: {e}"))
            })?;
    }
    Ok(out)
}

/// Authenticated state attestation entrypoint that loads and authenticates the InstanceAccount
/// (and optionally HeaderRecord) directly from the persistent LEZ AccountStore.
/// Guarantees that only canonical, program-owned instances previously committed on-chain
/// can attest execution states or issue verified statements.
pub fn handle_attest_state_authenticated<S: AccountStore>(
    store: &S,
    instance_pda: &[u8; 32],
    header_pda: Option<&[u8; 32]>,
    mut args: AttestStateArgs,
) -> Result<InstructionOutput, MosooError> {
    // 1. Strictly load and authenticate InstanceAccount from persistent store
    let authentic_instance = verify_instance_account_authenticity(store, instance_pda)?;
    args.instance = authentic_instance;

    // Security-critical freshness check: enforce trusted_head_slot against authenticated anchor
    let config = TrustedBridgeConfig::load_strict(store)?;
    // Instance Pinning:
    // In authenticated attestation paths, enforce that if trusted instances
    // are configured for this chain, the attesting instance matches an approved instance.
    if !config.is_trusted_or_unpinned(args.instance.chain_id, instance_pda) {
        return Err(MosooError::UntrustedSourceInstance);
    }
    // Network anchor head resolution:
    // Requires an authenticated anchor head configured in TrustedBridgeConfig for the chain.
    let network_anchor = config.get_effective_instance_head(args.instance.chain_id, instance_pda).ok_or_else(|| {
        MosooError::InvalidBootstrap(format!(
            "trusted freshness verification requires an authenticated anchor head configured in TrustedBridgeConfig for chain_id {}",
            args.instance.chain_id
        ))
    })?;

    // Guard against dormant / stale instances:
    // If the network anchor has advanced beyond the instance by more than CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS,
    // the instance has stalled past the weak-subjectivity threshold and cannot issue state attestations without fresh bootstrap.
    if network_anchor.saturating_sub(args.instance.current_slot)
        > crate::types::CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS
    {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: network_anchor,
            current_slot: args.instance.current_slot,
        });
    }

    let effective_head = match args.trusted_head_slot {
        Some(s) => {
            if s < network_anchor {
                return Err(MosooError::InvalidBootstrap(format!(
                    "caller-supplied trusted_head_slot ({s}) cannot precede authenticated anchor head ({network_anchor})"
                )));
            }
            if s < args.instance.current_slot {
                return Err(MosooError::InvalidBootstrap(format!(
                    "caller-supplied trusted_head_slot ({s}) cannot precede instance current_slot ({})",
                    args.instance.current_slot
                )));
            }
            if s > network_anchor
                .saturating_add(crate::types::CANONICAL_WEAK_SUBJECTIVITY_WINDOW_SLOTS)
            {
                return Err(MosooError::InvalidBootstrap(format!(
                    "caller-supplied trusted_head_slot ({s}) exceeds weak-subjectivity window beyond authenticated anchor head ({network_anchor})"
                )));
            }
            s
        }
        None => network_anchor.max(args.instance.current_slot),
    };
    if args.instance.is_stale_canonical(effective_head) {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: effective_head,
            current_slot: args.instance.current_slot,
        });
    }
    args.trusted_head_slot = Some(effective_head);

    // 2. If a header PDA is provided, load and authenticate HeaderRecord from store
    if let Some(h_pda) = header_pda {
        if let Some(owner) = store.get_account_owner(h_pda) {
            if owner != MOSOO_PROGRAM_ID {
                return Err(MosooError::DomainSeparationFailed);
            }
        } else {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
        let h_data = store
            .get_account(h_pda)
            .ok_or(MosooError::UnauthenticatedHeaderRecord)?;
        let stored_header: HeaderRecord = serde_json::from_slice(&h_data).map_err(|e| {
            MosooError::Internal(format!("Failed to deserialize HeaderRecord: {e}"))
        })?;
        if stored_header.pda_address() != *h_pda {
            return Err(MosooError::DomainSeparationFailed);
        }
        if stored_header.chain_id != args.instance.chain_id {
            return Err(MosooError::DomainSeparationFailed);
        }
        args.header = stored_header;
    }

    // 3. Verify Deposit Contract and Token Allowlist against TrustedBridgeConfig
    match &args.proof.target {
        inclusion::ProofTarget::NativeEthDeposit {
            deposit_contract, ..
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            if !config.is_trusted_shielded_locker(args.instance.chain_id, &dc) {
                return Err(MosooError::UntrustedDepositContract {
                    chain_id: args.instance.chain_id,
                    contract: dc,
                });
            }
        }
        inclusion::ProofTarget::Erc20Deposit {
            deposit_contract,
            token_contract,
            ..
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            if !config.is_trusted_shielded_locker(args.instance.chain_id, &dc) {
                return Err(MosooError::UntrustedDepositContract {
                    chain_id: args.instance.chain_id,
                    contract: dc,
                });
            }
            let mut tc = [0u8; 20];
            tc.copy_from_slice(token_contract.as_slice());
            if !config.is_token_allowed(args.instance.chain_id, &tc) {
                return Err(MosooError::UntrustedTokenContract {
                    chain_id: args.instance.chain_id,
                    token: tc,
                });
            }
        }
        inclusion::ProofTarget::ShieldedCommitmentDeposit {
            deposit_contract,
            token_contract,
            ..
        } => {
            let mut dc = [0u8; 20];
            dc.copy_from_slice(deposit_contract.as_slice());
            if !config.is_trusted_shielded_locker(args.instance.chain_id, &dc) {
                return Err(MosooError::UntrustedDepositContract {
                    chain_id: args.instance.chain_id,
                    contract: dc,
                });
            }
            if *token_contract != alloy_primitives::Address::ZERO {
                let mut tc = [0u8; 20];
                tc.copy_from_slice(token_contract.as_slice());
                if !config.is_token_allowed(args.instance.chain_id, &tc) {
                    return Err(MosooError::UntrustedTokenContract {
                        chain_id: args.instance.chain_id,
                        token: tc,
                    });
                }
            }
        }
        _ => {}
    }

    handle_attest_state_inner(args, Some(&config))
}

/// Initializing light-client instance and writing the program-owned InstanceAccount directly into LEZ persistent storage.
pub fn handle_initialize_store<S: AccountStore>(
    store: &mut S,
    args: InitializeArgs,
) -> Result<InstructionOutput, MosooError> {
    let config = if store.has_account(&crate::types::derive_bridge_config_pda()) {
        TrustedBridgeConfig::load_strict(store)?
    } else {
        // Bootstrap persistent canonical bridge configuration
        let cfg = TrustedBridgeConfig::canonical();
        cfg.save(store)
            .map_err(|e| MosooError::StorageWriteFailed(e.to_string()))?;
        cfg
    };
    validate_initialize_with_config(&args, &config)?;
    let out = handle_initialize(args)?;
    if let InstructionOutput::Initialized(ref instance) = out {
        let pda = instance.pda_address();
        // Reject re-initialization of an existing instance account (instances are immutable).
        if store.has_account(&pda) {
            return Err(MosooError::AlreadyInitialized {
                chain_id: instance.chain_id,
            });
        }
        let bytes = serde_json::to_vec(instance).map_err(|e| {
            MosooError::Internal(format!("Failed to serialize InstanceAccount: {e}"))
        })?;
        store
            .try_set_account_with_owner(&pda, bytes, MOSOO_PROGRAM_ID)
            .map_err(|e| MosooError::StorageWriteFailed(e.to_string()))?;
    }
    Ok(out)
}

/// Dispatches an instruction inside the LEZ transaction runtime using persistent AccountStore.
/// Strictly loads and authenticates accounts from store, guaranteeing that no caller can fabricate
/// committee, headers, or state roots. Privileged admin/bootstrap instructions require an explicit
/// `authenticated_signer` verified by the host runtime.
pub fn dispatch_store_instruction<S: AccountStore>(
    store: &mut S,
    instruction: GuestInstruction,
) -> Result<InstructionOutput, MosooError> {
    dispatch_store_instruction_with_signer(store, None, instruction)
}

/// Runtime-authenticated variant of [`dispatch_store_instruction`] enforcing caller identity binding
/// on privileged bootstrap and registry instructions.
pub fn dispatch_store_instruction_with_signer<S: AccountStore>(
    store: &mut S,
    authenticated_signer: Option<[u8; 32]>,
    instruction: GuestInstruction,
) -> Result<InstructionOutput, MosooError> {
    match instruction {
        GuestInstruction::Initialize(args) => handle_initialize_store(store, args),
        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::BeginUpdate(args) => handle_begin_update(args),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::BeginUpdate(_) => Err(MosooError::UnauthenticatedInstance),

        GuestInstruction::BeginUpdateAuthenticated {
            expected_instance_pda,
            args,
        } => handle_begin_update_authenticated(store, &expected_instance_pda, args),

        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::MillerUpdate(args) => handle_miller_update(args),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::MillerUpdate(_) => Err(MosooError::UnauthenticatedInstance),

        GuestInstruction::MillerUpdateAuthenticated {
            expected_instance_pda,
            expected_job_pda,
            args,
        } => handle_miller_update_authenticated(
            store,
            &expected_instance_pda,
            &expected_job_pda,
            args,
        ),

        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::FinishUpdate(args) => handle_finish_update(args),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::FinishUpdate(_) => Err(MosooError::UnauthenticatedInstance),

        GuestInstruction::FinishUpdateAuthenticated {
            expected_instance_pda,
            expected_job_pda,
            args,
        } => handle_finish_update_authenticated(
            store,
            &expected_instance_pda,
            &expected_job_pda,
            args,
        ),

        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::AttestState(args) => handle_attest_state(args),
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::AttestState(_) => Err(MosooError::UnauthenticatedInstance),

        GuestInstruction::AttestStateAuthenticated {
            expected_instance_pda,
            expected_header_pda,
            args,
        } => handle_attest_state_authenticated(
            store,
            &expected_instance_pda,
            expected_header_pda.as_ref(),
            args,
        ),

        GuestInstruction::RegisterNetworkCheckpoint {
            caller,
            chain_id,
            checkpoint_root,
            initial_head_slot,
        } => {
            if authenticated_signer != Some(caller) {
                return Err(MosooError::DomainSeparationFailed);
            }
            handle_register_network_checkpoint_authenticated(
                store,
                &caller,
                chain_id,
                checkpoint_root,
                initial_head_slot,
            )
        }

        GuestInstruction::RegisterTrustedInstance {
            caller,
            chain_id,
            instance_pda,
        } => {
            if authenticated_signer != Some(caller) {
                return Err(MosooError::DomainSeparationFailed);
            }
            handle_register_trusted_instance_authenticated(store, &caller, chain_id, instance_pda)
        }

        GuestInstruction::BootstrapAdminAuthority { initial_admin } => {
            if authenticated_signer != Some(initial_admin) {
                return Err(MosooError::DomainSeparationFailed);
            }
            handle_bootstrap_admin_authority(store, initial_admin)
        }

        #[cfg(any(test, feature = "test-harness"))]
        GuestInstruction::StoreBacked { instruction, .. } => {
            // Ignore any caller-supplied store and drop signer context to prevent nested escalation.
            dispatch_store_instruction_with_signer(store, None, *instruction)
        }
        #[cfg(not(any(test, feature = "test-harness")))]
        GuestInstruction::StoreBacked { .. } => Err(MosooError::UnauthenticatedInstance),
    }
}

/// Authenticated instruction: Registers an approved checkpoint root and initial trusted head
/// for a network into the persistent TrustedBridgeConfig. Strictly checks admin authorization.
pub fn handle_register_network_checkpoint_authenticated<S: AccountStore>(
    store: &mut S,
    caller: &[u8; 32],
    chain_id: u64,
    checkpoint_root: [u8; 32],
    initial_head_slot: u64,
) -> Result<InstructionOutput, MosooError> {
    if checkpoint_root == [0u8; 32] || initial_head_slot == 0 {
        return Err(MosooError::InvalidBootstrap(
            "checkpoint_root and initial_head_slot cannot be zero".into(),
        ));
    }
    let mut config = TrustedBridgeConfig::load_strict(store)?;
    let Some(expected_admin) = config.admin_authority else {
        return Err(MosooError::InvalidBootstrap(
            "admin authority not configured in TrustedBridgeConfig".into(),
        ));
    };
    if *caller != expected_admin {
        return Err(MosooError::DomainSeparationFailed);
    }
    config.register_trusted_checkpoint(chain_id, checkpoint_root);
    config.register_trusted_checkpoint_in_registry(chain_id, checkpoint_root);
    config.register_trusted_head(chain_id, initial_head_slot);
    config
        .save_to_store(store)
        .map_err(|e| MosooError::Internal(e.to_string()))?;
    Ok(InstructionOutput::ConfigUpdated)
}

/// Authenticated instruction: Registers an approved light-client instance PDA into the multi-instance
/// registry for a network in the persistent TrustedBridgeConfig. Strictly checks admin authorization.
pub fn handle_register_trusted_instance_authenticated<S: AccountStore>(
    store: &mut S,
    caller: &[u8; 32],
    chain_id: u64,
    instance_pda: [u8; 32],
) -> Result<InstructionOutput, MosooError> {
    if instance_pda == [0u8; 32] {
        return Err(MosooError::InvalidBootstrap(
            "instance_pda cannot be zero".into(),
        ));
    }
    let mut config = TrustedBridgeConfig::load_strict(store)?;
    let Some(expected_admin) = config.admin_authority else {
        return Err(MosooError::InvalidBootstrap(
            "admin authority not configured in TrustedBridgeConfig".into(),
        ));
    };
    if *caller != expected_admin {
        return Err(MosooError::DomainSeparationFailed);
    }
    config.register_trusted_instance_in_registry(chain_id, instance_pda);
    config
        .save_to_store(store)
        .map_err(|e| MosooError::Internal(e.to_string()))?;
    Ok(InstructionOutput::ConfigUpdated)
}

/// Authenticated instruction: Initializes the admin authority on a fresh TrustedBridgeConfig.
///
/// Strictly one-time: If an `admin_authority` is already configured in the stored configuration,
/// this instruction fails closed with `MosooError::AlreadyInitialized`.
/// Fails with `MosooError::InvalidBootstrap` if `initial_admin` is the zero address.
pub fn handle_bootstrap_admin_authority<S: AccountStore>(
    store: &mut S,
    initial_admin: [u8; 32],
) -> Result<InstructionOutput, MosooError> {
    if initial_admin == [0u8; 32] {
        return Err(MosooError::InvalidBootstrap(
            "initial admin authority cannot be zero address".into(),
        ));
    }
    let mut config = if store.has_account(&crate::types::derive_bridge_config_pda()) {
        TrustedBridgeConfig::load_strict(store)?
    } else {
        TrustedBridgeConfig::canonical()
    };

    if config.admin_authority.is_some() {
        return Err(MosooError::AlreadyInitialized { chain_id: 0 });
    }

    config.set_admin_authority(initial_admin);
    config
        .save_to_store(store)
        .map_err(|e| MosooError::Internal(e.to_string()))?;

    Ok(InstructionOutput::ConfigUpdated)
}

/// Production LEZ Runtime Adapter providing native execution of Mosoo transactions
/// against an authentic persistent AccountStore (e.g. RocksDB or LEZ state trie).
#[derive(Debug, Clone)]
pub struct LezRuntimeAdapter<S: AccountStore> {
    store: S,
}

impl<S: AccountStore> LezRuntimeAdapter<S> {
    /// Constructs a new adapter wrapping the persistent account store.
    pub fn new(store: S) -> Self {
        Self { store }
    }

    /// Access the underlying persistent account store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Mutably access the underlying persistent account store.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Consumes the adapter and returns the underlying store.
    pub fn into_store(self) -> S {
        self.store
    }

    /// Dispatches an unprivileged transaction instruction against the persistent host account store.
    /// Privileged bootstrap/admin instructions require [`Self::dispatch_transaction_authenticated`].
    pub fn dispatch_transaction(
        &mut self,
        instruction: GuestInstruction,
    ) -> Result<InstructionOutput, MosooError> {
        dispatch_store_instruction_with_signer(&mut self.store, None, instruction)
    }

    /// Dispatches a transaction instruction alongside a runtime-authenticated signer address.
    pub fn dispatch_transaction_authenticated(
        &mut self,
        authenticated_signer: [u8; 32],
        instruction: GuestInstruction,
    ) -> Result<InstructionOutput, MosooError> {
        dispatch_store_instruction_with_signer(
            &mut self.store,
            Some(authenticated_signer),
            instruction,
        )
    }

    /// Convenience runner for authenticated BeginUpdate transaction.
    pub fn dispatch_begin_update(
        &mut self,
        instance_pda: &[u8; 32],
        args: BeginUpdateArgs,
    ) -> Result<InstructionOutput, MosooError> {
        handle_begin_update_authenticated(&mut self.store, instance_pda, args)
    }

    /// Convenience runner for authenticated MillerUpdate transaction.
    pub fn dispatch_miller_update(
        &mut self,
        instance_pda: &[u8; 32],
        job_pda: &[u8; 32],
        args: MillerUpdateArgs,
    ) -> Result<InstructionOutput, MosooError> {
        handle_miller_update_authenticated(&mut self.store, instance_pda, job_pda, args)
    }

    /// Convenience runner for authenticated FinishUpdate transaction.
    pub fn dispatch_finish_update(
        &mut self,
        instance_pda: &[u8; 32],
        job_pda: &[u8; 32],
        args: FinishUpdateArgs,
    ) -> Result<InstructionOutput, MosooError> {
        handle_finish_update_authenticated(&mut self.store, instance_pda, job_pda, args)
    }

    /// Convenience runner for authenticated AttestState transaction.
    pub fn dispatch_attest_state(
        &self,
        instance_pda: &[u8; 32],
        header_pda: Option<&[u8; 32]>,
        args: AttestStateArgs,
    ) -> Result<InstructionOutput, MosooError> {
        handle_attest_state_authenticated(&self.store, instance_pda, header_pda, args)
    }

    /// Convenience runner for registering an authorized network checkpoint.
    pub fn dispatch_register_network_checkpoint(
        &mut self,
        authenticated_signer: [u8; 32],
        caller: [u8; 32],
        chain_id: u64,
        checkpoint_root: [u8; 32],
        initial_head_slot: u64,
    ) -> Result<InstructionOutput, MosooError> {
        self.dispatch_transaction_authenticated(
            authenticated_signer,
            GuestInstruction::RegisterNetworkCheckpoint {
                caller,
                chain_id,
                checkpoint_root,
                initial_head_slot,
            },
        )
    }

    /// Convenience runner for registering a trusted instance in the multi-instance registry.
    pub fn dispatch_register_trusted_instance(
        &mut self,
        authenticated_signer: [u8; 32],
        caller: [u8; 32],
        chain_id: u64,
        instance_pda: [u8; 32],
    ) -> Result<InstructionOutput, MosooError> {
        self.dispatch_transaction_authenticated(
            authenticated_signer,
            GuestInstruction::RegisterTrustedInstance {
                caller,
                chain_id,
                instance_pda,
            },
        )
    }

    /// Convenience runner for one-time bootstrap of the bridge admin authority.
    pub fn dispatch_bootstrap_admin_authority(
        &mut self,
        authenticated_signer: [u8; 32],
        initial_admin: [u8; 32],
    ) -> Result<InstructionOutput, MosooError> {
        self.dispatch_transaction_authenticated(
            authenticated_signer,
            GuestInstruction::BootstrapAdminAuthority { initial_admin },
        )
    }
}

/// Verify that `finalized_header` appears in the `attested_header` state trie
/// at the fork's generalized index for the finalized checkpoint.
pub fn verify_finality_branch(
    chain_id: u64,
    finalized: &BeaconBlockHeader,
    attested: &BeaconBlockHeader,
    branch: &[[u8; 32]],
) -> Result<(), MosooError> {
    let leaf = crypto::hash_tree_root_beacon_header(finalized);
    let gindex = crypto::finalized_root_gindex(chain_id, attested.slot);
    let root = crypto::compute_branch_root_checked(leaf, branch, gindex)?;

    if root != attested.state_root {
        return Err(MosooError::FinalityBranchInvalid);
    }
    Ok(())
}

/// Verify that `committee` appears in the `attested_header` state trie.
pub fn verify_sync_committee_branch(
    chain_id: u64,
    committee: &SyncCommittee,
    attested: &BeaconBlockHeader,
    branch: &[[u8; 32]],
) -> Result<(), MosooError> {
    // Spec-compliant SSZ hash-tree-root of the SyncCommittee struct.
    let leaf = crypto::hash_tree_root_sync_committee(committee)?;
    let gindex = crypto::next_sync_committee_gindex(chain_id, attested.slot);
    let root = crypto::compute_branch_root_checked(leaf, branch, gindex)?;

    if root != attested.state_root {
        return Err(MosooError::SyncCommitteeBranchInvalid);
    }
    Ok(())
}

/// Verify that `payload_header` appears in the `finalized_header` body at the fork's generalized index.
pub fn verify_execution_payload_branch(
    chain_id: u64,
    payload: &ExecutionPayloadHeader,
    finalized: &BeaconBlockHeader,
    branch: &[[u8; 32]],
) -> Result<(), MosooError> {
    let gindex = crypto::execution_proof_gindex(chain_id, finalized.slot);
    let leaf = if gindex == crypto::EXECUTION_BLOCK_HASH_GINDEX_GLOAS {
        payload.block_hash
    } else {
        crypto::hash_tree_root_execution_payload_header(payload)?
    };
    let root = crypto::compute_branch_root_checked(leaf, branch, gindex)?;

    if root != finalized.body_root {
        return Err(MosooError::ExecutionPayloadBranchInvalid);
    }
    Ok(())
}

/// Cryptographically verify and bind execution roots.
///
/// In Gloas ePBS (generalized index 2856), the beacon block body commits only to `payload_header.block_hash`.
/// The `state_root` and `receipts_root` MUST be derived from the authentic RLP execution block header
/// whose keccak256 hash matches `payload_header.block_hash`.
///
/// If `payload_header` contains conflicting non-zero roots, or if `execution_rlp` is missing,
/// this function fails closed with `ExecutionPayloadBranchInvalid` or `GloasExecutionRlpMismatch`.
/// Cryptographically binds execution payload `(block_number, block_hash, state_root, receipts_root)`
/// against `payload_header` and (for Gloas ePBS) the RLP execution block header.
#[allow(clippy::type_complexity)]
pub fn verify_execution_roots_and_number_binding(
    chain_id: u64,
    slot: u64,
    payload_header: &ExecutionPayloadHeader,
    execution_rlp: Option<&[u8]>,
) -> Result<(u64, [u8; 32], [u8; 32], [u8; 32]), MosooError> {
    let gindex = crypto::execution_proof_gindex(chain_id, slot);
    if gindex == crypto::EXECUTION_BLOCK_HASH_GINDEX_GLOAS {
        let rlp = execution_rlp.ok_or(MosooError::GloasExecutionRlpMismatch)?;
        let (derived_state_root, derived_receipts_root, derived_block_num) =
            crate::inclusion::execution_header_roots(&payload_header.block_hash, rlp)?;

        // Fail-closed invariant: if caller-supplied payload_header contains conflicting roots or block_number, reject.
        if payload_header.block_number != 0 && payload_header.block_number != derived_block_num {
            return Err(MosooError::ExecutionPayloadBranchInvalid);
        }
        if payload_header.state_root != [0u8; 32] && payload_header.state_root != derived_state_root
        {
            return Err(MosooError::ExecutionPayloadBranchInvalid);
        }
        if payload_header.receipts_root != [0u8; 32]
            && payload_header.receipts_root != derived_receipts_root
        {
            return Err(MosooError::ExecutionPayloadBranchInvalid);
        }

        Ok((
            derived_block_num,
            payload_header.block_hash,
            derived_state_root,
            derived_receipts_root,
        ))
    } else {
        Ok((
            payload_header.block_number,
            payload_header.block_hash,
            payload_header.state_root,
            payload_header.receipts_root,
        ))
    }
}

#[allow(clippy::type_complexity)]
pub fn verify_execution_roots_binding(
    chain_id: u64,
    slot: u64,
    payload_header: &ExecutionPayloadHeader,
    execution_rlp: Option<&[u8]>,
) -> Result<([u8; 32], [u8; 32], [u8; 32]), MosooError> {
    let (_block_number, block_hash, state_root, receipts_root) =
        verify_execution_roots_and_number_binding(chain_id, slot, payload_header, execution_rlp)?;
    Ok((block_hash, state_root, receipts_root))
}

/// Verify provenance and root integrity of a `HeaderRecord` against an authenticated `InstanceAccount`.
///
/// Ensures callers cannot supply fabricated execution roots alongside a genuine beacon block root.
pub fn verify_header_record_provenance(
    instance: &InstanceAccount,
    header: &HeaderRecord,
) -> Result<(), MosooError> {
    if header.chain_id != instance.chain_id {
        return Err(MosooError::DomainSeparationFailed);
    }
    if header.slot > instance.current_slot {
        return Err(MosooError::UnfinalizedHeader {
            header_slot: header.slot,
            current_slot: instance.current_slot,
        });
    }
    if header.slot == instance.current_slot {
        if header.beacon_block_root != instance.current_header_hash {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
        if instance.current_execution_state_root == [0u8; 32]
            || header.execution_state_root != instance.current_execution_state_root
        {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
        if instance.current_receipts_root == [0u8; 32]
            || header.receipts_root != instance.current_receipts_root
        {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
        if instance.current_execution_block_hash == [0u8; 32]
            || header.execution_block_hash != instance.current_execution_block_hash
        {
            return Err(MosooError::UnauthenticatedHeaderRecord);
        }
    } else {
        // Enforce fail-closed invariant for historical slots (header.slot < instance.current_slot):
        // Standalone InstanceAccount does not hold historical execution roots. Complete
        // cryptographic provenance requires HistoricalHeaderProof via verify_historical_header_provenance.
        return Err(MosooError::HistoricalExecutionRootUnauthenticated);
    }
    Ok(())
}

/// Verify cryptographic provenance and execution root authenticity of a historical `HeaderRecord`.
pub fn verify_historical_header_provenance(
    instance: &InstanceAccount,
    header: &HeaderRecord,
    proof: &HistoricalHeaderProof,
) -> Result<(), MosooError> {
    if header.chain_id != instance.chain_id {
        return Err(MosooError::DomainSeparationFailed);
    }
    if header.slot >= instance.current_slot {
        return Err(MosooError::Internal(
            "verify_historical_header_provenance expects historical slot strictly prior to current head".into(),
        ));
    }
    const SLOTS_PER_HISTORICAL_ROOT: u64 = 8192;
    let delta = instance.current_slot.saturating_sub(header.slot);
    if delta == 0 || delta > SLOTS_PER_HISTORICAL_ROOT {
        return Err(MosooError::HistoricalSummariesWindowExceeded {
            target_slot: header.slot,
            current_slot: instance.current_slot,
        });
    }

    if proof.beacon_header.slot != header.slot {
        return Err(MosooError::UnauthenticatedHeaderRecord);
    }
    let computed_beacon_root = crypto::hash_tree_root_beacon_header(&proof.beacon_header);
    if computed_beacon_root != header.beacon_block_root {
        return Err(MosooError::UnauthenticatedHeaderRecord);
    }

    let gindex = crypto::historical_block_roots_gindex(
        instance.chain_id,
        instance.current_slot,
        header.slot,
    );
    let computed_state_root = crypto::compute_branch_root_checked(
        header.beacon_block_root,
        &proof.block_roots_branch,
        gindex,
    )?;
    if computed_state_root != instance.current_state_root {
        return Err(MosooError::UnauthenticatedHeaderRecord);
    }

    verify_execution_payload_branch(
        instance.chain_id,
        &proof.execution_payload_header,
        &proof.beacon_header,
        &proof.execution_branch,
    )?;

    let (auth_exec_hash, auth_state_root, auth_receipts_root) = verify_execution_roots_binding(
        instance.chain_id,
        header.slot,
        &proof.execution_payload_header,
        proof.execution_rlp.as_deref(),
    )?;

    if header.execution_state_root != auth_state_root
        || header.receipts_root != auth_receipts_root
        || header.execution_block_hash != auth_exec_hash
        || header.execution_state_root == [0u8; 32]
        || header.receipts_root == [0u8; 32]
        || header.execution_block_hash == [0u8; 32]
    {
        return Err(MosooError::UnauthenticatedHeaderRecord);
    }

    Ok(())
}

/// Detailed diagnostic and verification report returned by `verify_weak_subjectivity_checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointVerificationReport {
    pub chain_id: u64,
    pub checkpoint_slot: u64,
    pub beacon_block_root: [u8; 32],
    pub beacon_state_root: [u8; 32],
    pub current_sync_committee_root: [u8; 32],
    pub next_sync_committee_root: Option<[u8; 32]>,
    pub trusted_head_slot: u64,
    pub slot_delta: u64,
    pub within_weak_subjectivity_window: bool,
    pub within_operational_window: bool,
    pub current_committee_branch_valid: bool,
    pub next_committee_branch_valid: bool,
    pub matches_trusted_block_root: Option<bool>,
    pub header_anchored_to_trusted_root: bool,
    pub is_valid: bool,
}

/// Standalone API to independently verify a weak-subjectivity bootstrap checkpoint
/// against Ethereum consensus rules and optional public beacon chain state/roots.
///
/// In compliance with Logos RFP-021 Functionality requirements:
/// 1. Validates the bootstrap header slot and state root.
/// 2. Cryptographically validates the current sync committee SSZ Merkle branch against `bootstrap_header.state_root`
///    using fork-aware generalized indices.
/// 3. If provided, validates the initial next sync committee SSZ Merkle branch against `bootstrap_header.state_root`.
/// 4. Checks the freshness delta against `trusted_head_slot` ensuring it is strictly within the consensus
///    weak-subjectivity limit (1,728,000 slots / ~240 days) and recommended operational window (200,000 slots / ~28 days).
/// 5. If `trusted_block_root` is provided (e.g. from public Beacon chain API), strictly confirms that the computed
///    beacon block root matches.
#[allow(clippy::too_many_arguments)]
pub fn verify_weak_subjectivity_checkpoint(
    chain_id: u64,
    bootstrap_header: &BeaconBlockHeader,
    current_sync_committee: &SyncCommittee,
    current_sync_committee_branch: &[[u8; 32]],
    initial_next_committee: Option<&SyncCommittee>,
    initial_next_committee_branch: Option<&[[u8; 32]]>,
    trusted_head_slot: u64,
    trusted_block_root: Option<[u8; 32]>,
    network_config: Option<&NetworkConfig>,
) -> Result<CheckpointVerificationReport, MosooError> {
    if !crypto::is_supported_chain_or_configured(chain_id, network_config) {
        return Err(MosooError::UnsupportedChain(chain_id));
    }
    if bootstrap_header.slot == 0 {
        return Err(MosooError::InvalidBootstrap(
            "bootstrap slot must be non-zero".into(),
        ));
    }
    if current_sync_committee.pubkeys.len() != 512 {
        return Err(MosooError::Internal(
            "bootstrap sync committee must have exactly 512 pubkeys".into(),
        ));
    }

    const WEAK_SUBJECTIVITY_SLOTS: u64 = 1_728_000;
    const OPERATIONAL_WINDOW_SLOTS: u64 = 200_000;

    if trusted_head_slot == 0 {
        return Err(MosooError::InvalidBootstrap(
            "trusted_head_slot is mandatory for weak-subjectivity verification and cannot be zero"
                .into(),
        ));
    }
    if trusted_head_slot < bootstrap_header.slot {
        return Err(MosooError::InvalidBootstrap(format!(
            "trusted_head_slot ({}) cannot precede bootstrap_header.slot ({})",
            trusted_head_slot, bootstrap_header.slot
        )));
    }

    let slot_delta = trusted_head_slot.saturating_sub(bootstrap_header.slot);
    if slot_delta > WEAK_SUBJECTIVITY_SLOTS {
        return Err(MosooError::WeakSubjectivityExpired {
            update_slot: bootstrap_header.slot,
            current_slot: trusted_head_slot,
        });
    }

    let committee_leaf = crypto::hash_tree_root_sync_committee(current_sync_committee)?;
    let gindex = crypto::current_sync_committee_gindex(chain_id, bootstrap_header.slot);
    let computed_root =
        crypto::compute_branch_root_checked(committee_leaf, current_sync_committee_branch, gindex)?;

    if computed_root != bootstrap_header.state_root {
        return Err(MosooError::BootstrapCommitteeBranchInvalid);
    }

    let mut next_committee_leaf = None;
    let mut next_branch_valid = false;
    if let Some(next_comm) = initial_next_committee {
        if next_comm.pubkeys.len() != 512 {
            return Err(MosooError::Internal(
                "bootstrap next sync committee must have exactly 512 pubkeys".into(),
            ));
        }
        let branch =
            initial_next_committee_branch.ok_or(MosooError::BootstrapNextCommitteeBranchInvalid)?;
        let leaf = crypto::hash_tree_root_sync_committee(next_comm)?;
        let next_gindex = crypto::next_sync_committee_gindex(chain_id, bootstrap_header.slot);
        let computed_next = crypto::compute_branch_root_checked(leaf, branch, next_gindex)?;
        if computed_next != bootstrap_header.state_root {
            return Err(MosooError::BootstrapNextCommitteeBranchInvalid);
        }
        next_committee_leaf = Some(leaf);
        next_branch_valid = true;
    }

    let computed_block_root = crypto::hash_tree_root_beacon_header(bootstrap_header);
    let matches_trusted = if let Some(trusted_root) = trusted_block_root {
        if computed_block_root != trusted_root {
            return Err(MosooError::HeaderHashMismatch {
                expected: trusted_root,
                actual: computed_block_root,
            });
        }
        Some(true)
    } else {
        None
    };

    Ok(CheckpointVerificationReport {
        chain_id,
        checkpoint_slot: bootstrap_header.slot,
        beacon_block_root: computed_block_root,
        beacon_state_root: bootstrap_header.state_root,
        current_sync_committee_root: committee_leaf,
        next_sync_committee_root: next_committee_leaf,
        trusted_head_slot,
        slot_delta,
        within_weak_subjectivity_window: slot_delta <= WEAK_SUBJECTIVITY_SLOTS,
        within_operational_window: slot_delta <= OPERATIONAL_WINDOW_SLOTS,
        current_committee_branch_valid: true,
        next_committee_branch_valid: next_branch_valid || initial_next_committee.is_none(),
        matches_trusted_block_root: matches_trusted,
        header_anchored_to_trusted_root: matches_trusted == Some(true),
        is_valid: true,
    })
}

/// Strictly anchored checkpoint verification API where `trusted_block_root` is mandatory.
/// This prevents unanchored bootstrap checkpoints from being accepted in production.
#[allow(clippy::too_many_arguments)]
pub fn verify_anchored_checkpoint(
    chain_id: u64,
    bootstrap_header: &BeaconBlockHeader,
    current_sync_committee: &SyncCommittee,
    current_sync_committee_branch: &[[u8; 32]],
    initial_next_committee: Option<&SyncCommittee>,
    initial_next_committee_branch: Option<&[[u8; 32]]>,
    trusted_head_slot: u64,
    trusted_block_root: [u8; 32],
    network_config: Option<&NetworkConfig>,
) -> Result<CheckpointVerificationReport, MosooError> {
    verify_weak_subjectivity_checkpoint(
        chain_id,
        bootstrap_header,
        current_sync_committee,
        current_sync_committee_branch,
        initial_next_committee,
        initial_next_committee_branch,
        trusted_head_slot,
        Some(trusted_block_root),
        network_config,
    )
}

#[cfg(test)]
mod signer_auth_tests {
    use super::*;

    #[test]
    fn test_runtime_signer_auth_enforced_and_nested_store_escalation_blocked() {
        let admin = [0x11u8; 32];
        let attacker = [0x99u8; 32];
        let store = ProgramAccountStore::new();
        let mut adapter = LezRuntimeAdapter::new(store);

        // Unauthenticated dispatch fails closed on bootstrap and admin registry operations.
        assert!(matches!(
            adapter.dispatch_transaction(GuestInstruction::BootstrapAdminAuthority {
                initial_admin: admin
            }),
            Err(MosooError::DomainSeparationFailed)
        ));

        // Signer mismatch on BootstrapAdminAuthority rejects.
        assert!(matches!(
            adapter.dispatch_transaction_authenticated(
                attacker,
                GuestInstruction::BootstrapAdminAuthority {
                    initial_admin: admin
                }
            ),
            Err(MosooError::DomainSeparationFailed)
        ));

        // Nested StoreBacked cannot bypass signer checks inside store dispatcher.
        assert!(matches!(
            adapter.dispatch_transaction_authenticated(
                admin,
                GuestInstruction::StoreBacked {
                    store: ProgramAccountStore::new(),
                    instruction: Box::new(GuestInstruction::BootstrapAdminAuthority {
                        initial_admin: admin,
                    }),
                }
            ),
            Err(MosooError::DomainSeparationFailed)
        ));

        // Authenticated bootstrap with matching signer succeeds once, then locks out replays.
        assert!(matches!(
            adapter.dispatch_bootstrap_admin_authority(admin, admin),
            Ok(InstructionOutput::ConfigUpdated)
        ));
        assert!(matches!(
            adapter.dispatch_bootstrap_admin_authority(attacker, attacker),
            Err(MosooError::AlreadyInitialized { .. })
        ));

        // Spoofed caller bytes inside RegisterNetworkCheckpoint fail when runtime signer differs.
        assert!(matches!(
            adapter.dispatch_register_network_checkpoint(attacker, admin, 1, [0x22u8; 32], 500,),
            Err(MosooError::DomainSeparationFailed)
        ));

        // Matching admin signer succeeds.
        assert!(matches!(
            adapter.dispatch_register_network_checkpoint(admin, admin, 1, [0x22u8; 32], 500),
            Ok(InstructionOutput::ConfigUpdated)
        ));
    }

    #[test]
    fn test_verify_execution_roots_and_number_binding_gloas_rlp() {
        let expected_state = [0x33u8; 32];
        let expected_receipts = [0x44u8; 32];
        let expected_num = 999_999u64;
        let rlp = crate::inclusion::test_helpers::build_test_execution_header_rlp(
            expected_state,
            expected_receipts,
            expected_num,
        );
        let block_hash = alloy_primitives::keccak256(&rlp).0;
        let payload_header = crate::types::ExecutionPayloadHeader {
            parent_hash: [0u8; 32],
            fee_recipient: [0u8; 20],
            state_root: [0u8; 32],
            receipts_root: [0u8; 32],
            logs_bloom: Vec::new(),
            prev_randao: [0u8; 32],
            block_number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: Vec::new(),
            base_fee_per_gas: [0u8; 32],
            block_hash,
            transactions_root: [0u8; 32],
            withdrawals_root: None,
            blob_gas_used: None,
            excess_blob_gas: None,
        };

        // Sepolia Gloas slot >= 11_296_768 derives block_number & roots directly from RLP.
        let gloas_slot = 11_296_768u64;
        let res = verify_execution_roots_and_number_binding(
            crate::types::ETH_SEPOLIA_CHAIN_ID,
            gloas_slot,
            &payload_header,
            Some(&rlp),
        )
        .expect("Gloas RLP binding succeeds");
        assert_eq!(
            res,
            (expected_num, block_hash, expected_state, expected_receipts)
        );

        // Missing RLP fails closed on Gloas.
        assert!(matches!(
            verify_execution_roots_and_number_binding(
                crate::types::ETH_SEPOLIA_CHAIN_ID,
                gloas_slot,
                &payload_header,
                None,
            ),
            Err(MosooError::GloasExecutionRlpMismatch)
        ));

        // Conflicting non-zero payload_header.block_number is rejected.
        let mut conflicting = payload_header;
        conflicting.block_number = 123;
        assert!(matches!(
            verify_execution_roots_and_number_binding(
                crate::types::ETH_SEPOLIA_CHAIN_ID,
                gloas_slot,
                &conflicting,
                Some(&rlp),
            ),
            Err(MosooError::ExecutionPayloadBranchInvalid)
        ));
    }
}
