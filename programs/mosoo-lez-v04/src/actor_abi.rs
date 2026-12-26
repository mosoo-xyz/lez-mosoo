//! Binary-compatible LEZ v0.4.1 (`lee_core`) actor model ABI and PDA derivations.
//!
//! Matches `logos-blockchain/logos-execution-zone` tag `v0.4.1` (`lee/state_machine/core`).

use std::{collections::BTreeSet, fmt::Display, str::FromStr};

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const PDA_ACCOUNT_ID_PREFIX: &[u8; 32] = mosoo_core::types::LEZ_V02_PDA_PREFIX;
pub const PUBLIC_ACCOUNT_ID_PREFIX: &[u8; 32] = b"/LEE/v0.3/AccountId/Public/\x00\x00\x00\x00\x00";
pub const PREFIX_SCHNORR: &[u8; 32] = b"/LEE/v0.3/AccountId/Public/Schn/";

pub const PROGRAM_LOADER_ACCOUNT_ID: AccountId = AccountId::new([0xFE; 32]);
pub const SYSTEM_UPGRADER_ACCOUNT_ID: AccountId = AccountId::new([0xFD; 32]);

pub type MessageData = Vec<u8>;
pub type BlockId = u64;
pub type Timestamp = u64;

#[derive(
    Default, Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, BorshSerialize, BorshDeserialize,
)]
pub struct AccountId {
    value: [u8; 32],
}

impl AccountId {
    #[must_use]
    pub const fn new(value: [u8; 32]) -> Self {
        Self { value }
    }

    #[must_use]
    pub const fn value(&self) -> &[u8; 32] {
        &self.value
    }

    #[must_use]
    pub const fn into_value(self) -> [u8; 32] {
        self.value
    }

    /// Derives a public Program-Derived Account ID matching `lee_core::account::AccountId::for_public_pda`.
    #[must_use]
    pub fn for_public_pda(program_id: &Self, seed: &PdaSeed) -> Self {
        Self::new(mosoo_core::types::derive_lez_public_pda(
            program_id.value(),
            seed.as_bytes(),
        ))
    }

    /// Derives the AccountId for an initial Schnorr key commitment matching `AccountId::for_initial_key`.
    #[must_use]
    pub fn for_initial_key_schnorr(key_commitment: &[u8; 32]) -> Self {
        let mut step1 = [0u8; 64];
        step1[..32].copy_from_slice(PREFIX_SCHNORR);
        step1[32..].copy_from_slice(key_commitment);
        let key_hash: [u8; 32] = Sha256::digest(step1).into();

        let mut step2 = [0u8; 64];
        step2[..32].copy_from_slice(PUBLIC_ACCOUNT_ID_PREFIX);
        step2[32..].copy_from_slice(&key_hash);
        let acct: [u8; 32] = Sha256::digest(step2).into();
        Self::new(acct)
    }
}

impl AsRef<[u8]> for AccountId {
    fn as_ref(&self) -> &[u8] {
        &self.value
    }
}

impl std::fmt::Debug for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", bs58::encode(self.value).into_string())
    }
}

impl Display for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", bs58::encode(self.value).into_string())
    }
}

impl FromStr for AccountId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = bs58::decode(s)
            .into_vec()
            .map_err(|e| format!("invalid base58 account id: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))?;
        Ok(Self::new(arr))
    }
}

impl Serialize for AccountId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = <String as Deserialize>::deserialize(deserializer)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    Eq,
    PartialEq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
pub struct PdaSeed(pub [u8; 32]);

impl PdaSeed {
    #[must_use]
    pub const fn new(value: [u8; 32]) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(
    Debug,
    Copy,
    Clone,
    Eq,
    PartialEq,
    Ord,
    PartialOrd,
    Hash,
    Serialize,
    Deserialize,
    BorshSerialize,
    BorshDeserialize,
)]
pub struct Actor {
    pub account_id: AccountId,
    pub program_account_id: AccountId,
}

impl Actor {
    #[must_use]
    pub const fn new(account_id: AccountId, program_account_id: AccountId) -> Self {
        Self {
            account_id,
            program_account_id,
        }
    }
}

#[derive(
    Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize,
)]
pub struct ActorState(pub Vec<u8>);

impl ActorState {
    #[must_use]
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for ActorState {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct SyncMessage {
    pub to: Actor,
    pub message: MessageData,
    pub pda_seeds: BTreeSet<PdaSeed>,
    pub grants: BTreeSet<Actor>,
}

impl SyncMessage {
    pub fn new<M: BorshSerialize>(to: Actor, message: &M) -> Self {
        Self {
            to,
            message: borsh::to_vec(message).expect("borsh serialization is infallible"),
            pda_seeds: BTreeSet::new(),
            grants: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn with_pda_seeds(mut self, seeds: impl IntoIterator<Item = PdaSeed>) -> Self {
        self.pda_seeds = seeds.into_iter().collect();
        self
    }

    #[must_use]
    pub fn with_grants(mut self, grants: impl IntoIterator<Item = Actor>) -> Self {
        self.grants.extend(grants);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
pub struct AsyncMessage {
    pub to: Actor,
    pub message: MessageData,
}

impl AsyncMessage {
    pub fn new<M: BorshSerialize>(to: Actor, message: &M) -> Self {
        Self {
            to,
            message: borsh::to_vec(message).expect("borsh serialization is infallible"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ProgramEvent {
    pub selector: [u8; 8],
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct TransactionEvent {
    pub account_id: AccountId,
    pub event: ProgramEvent,
}

#[must_use]
pub fn event_selector(program: &str, name: &str) -> [u8; 8] {
    let mut hasher = Sha256::new();
    hasher.update(program.as_bytes());
    hasher.update(b"::");
    hasher.update(name.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    digest[..8].try_into().expect("8 bytes")
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ValidityWindow<T> {
    pub from: Option<T>,
    pub to: Option<T>,
}

impl<T> ValidityWindow<T> {
    #[must_use]
    pub const fn new_unbounded() -> Self {
        Self {
            from: None,
            to: None,
        }
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ValidityWindows {
    pub blocks: ValidityWindow<BlockId>,
    pub timestamps: ValidityWindow<Timestamp>,
}

impl ValidityWindows {
    #[must_use]
    pub const fn new_unbounded() -> Self {
        Self {
            blocks: ValidityWindow::new_unbounded(),
            timestamps: ValidityWindow::new_unbounded(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct ReceiveInput {
    pub receiver: Actor,
    pub from: Option<Actor>,
    pub grants: BTreeSet<Actor>,
    pub pre_state: ActorState,
    pub message: MessageData,
}

impl ReceiveInput {
    #[must_use]
    pub fn is_authorized(&self) -> bool {
        self.grants.contains(&self.receiver)
    }

    #[must_use]
    pub fn from_own_program(&self) -> bool {
        self.from
            .is_some_and(|from| from.program_account_id == self.receiver.program_account_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Response {
    pub post_state: Option<ActorState>,
    pub sync_messages: Vec<SyncMessage>,
    pub async_messages: Vec<AsyncMessage>,
    pub events: Vec<ProgramEvent>,
    pub validity: ValidityWindows,
}

impl Response {
    #[must_use]
    pub const fn keep_state() -> Self {
        Self {
            post_state: None,
            sync_messages: Vec::new(),
            async_messages: Vec::new(),
            events: Vec::new(),
            validity: ValidityWindows::new_unbounded(),
        }
    }

    #[must_use]
    pub fn set_state(data: impl Into<ActorState>) -> Self {
        Self {
            post_state: Some(data.into()),
            ..Self::keep_state()
        }
    }

    #[must_use]
    pub fn send_sync_raw(mut self, msg: SyncMessage) -> Self {
        self.sync_messages.push(msg);
        self
    }

    #[must_use]
    pub fn send_async<M: BorshSerialize>(mut self, to: Actor, message: &M) -> Self {
        self.async_messages.push(AsyncMessage::new(to, message));
        self
    }

    #[must_use]
    pub fn event(mut self, event: ProgramEvent) -> Self {
        self.events.push(event);
        self
    }

    #[must_use]
    pub const fn until_timestamp(mut self, upper_exclusive: Timestamp) -> Self {
        self.validity.timestamps.to = Some(upper_exclusive);
        self
    }

    #[must_use]
    pub const fn into_transition(self, input: ReceiveInput) -> Transition {
        Transition {
            input,
            response: self,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Transition {
    pub input: ReceiveInput,
    pub response: Response,
}

/// Enforces LEZ write-once actor state initialization semantics.
#[must_use]
pub fn write_once(pre_state: &[u8], data: Vec<u8>) -> Vec<u8> {
    assert!(
        pre_state.is_empty() || *pre_state == *data,
        "actor state already holds different data"
    );
    data
}
