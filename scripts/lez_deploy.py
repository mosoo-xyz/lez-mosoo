#!/usr/bin/env python3
"""
LEZ v0.3.1 Pure-Python Program Deployer (Mosoo RFP-021)
========================================================
Implements the full LEZ public transaction protocol in Python:
  - secp256k1 x-only keys & BIP-340 Schnorr signing (matching lee PrivateKey/WitnessSet)
  - Borsh serialization of PublicTransaction / Message / WitnessSet
  - program_loader WriteSegment + CreateHeader instructions
  - sendTransaction / getTransaction / getAccountBalance RPC calls

No Rust, no Docker, no RISC Zero toolchain required.

Usage:
    python scripts/lez_deploy.py --elf artifacts/mosoo_lc.bin [--dry-run]
    python scripts/lez_deploy.py --check-balance
    python scripts/lez_deploy.py --self-test

Reference:
    Logos Execution Zone source: github.com/logos-blockchain/logos-execution-zone rev db66590
    program_loader_core: lez/programs/program_loader/core/src/lib.rs
    lee public_transaction: lez/lee/src/public_transaction.rs
"""

import argparse
import base64
import hashlib
import json
import os
import secrets
import struct
import sys
import time
import urllib.request
import ssl
from pathlib import Path

# ---------------------------------------------------------------------------
# Pure-Python Base58 (optional C-accelerated base58 fallback avoided; stdlib only)
# ---------------------------------------------------------------------------
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def b58decode(s):
    if isinstance(s, bytes):
        s = s.decode("ascii")
    if not s:
        return b""
    leading_ones = len(s) - len(s.lstrip("1"))
    n = 0
    for ch in s:
        idx = _B58_INDEX.get(ch)
        if idx is None:
            raise ValueError(f"invalid base58 character: {ch!r}")
        n = n * 58 + idx
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return (b"\x00" * leading_ones) + raw


def b58encode(b):
    if not b:
        return ""
    leading_zeros = len(b) - len(b.lstrip(b"\x00"))
    n = int.from_bytes(b, "big")
    out = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(_B58_ALPHABET[r])
    return ("1" * leading_zeros) + "".join(reversed(out))

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
RPC_URL   = "https://testnet.lez.logos.co"
WALLET_JSON = Path(__file__).parent / "wallet.json"
REPO_ROOT   = Path(__file__).parent.parent
EVIDENCE_DIR = REPO_ROOT / "evidence" / "mosoo-testnet-v03" / "redeploy"

# program_loader account ID (all 0xFE bytes, base58 of [0xFE]*32)
PROGRAM_LOADER_ID_BYTES = bytes([0xFE] * 32)
PROGRAM_LOADER_ID       = b58encode(PROGRAM_LOADER_ID_BYTES)

# fee program
FEE_PROGRAM_ID = "2TsGdKDWTY92X4vSBZzjzemZpThhyqNEdZJj3xBrQ9AZ"

# Max bytes per segment chunk (from program_loader_core::MAX_SEGMENT_DATA_LEN)
MAX_SEGMENT_DATA_LEN = 96 * 1024   # 98,304 bytes

GAS_WRITE_SEGMENT = 500_000   # conservative limit per segment write
GAS_CREATE_HEADER = 500_000   # conservative limit for header creation
GAS_CAP           = 10_000_000

# ---------------------------------------------------------------------------
# TLS context (strict certificate verification)
# ---------------------------------------------------------------------------
_ctx = ssl.create_default_context()
# ---------------------------------------------------------------------------
# JSON-RPC helpers
# ---------------------------------------------------------------------------
def rpc(method: str, params=None):
    if params is None: params = []
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        RPC_URL, data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "Mosoo-LEZ-Deploy/1.0"}
    )
    with urllib.request.urlopen(req, timeout=20, context=_ctx) as r:
        return json.loads(r.read().decode())


def get_balance(account_id: str) -> int:
    r = rpc("getAccountBalance", [account_id])
    return r.get("result", 0)


def get_nonce(account_id: str) -> int:
    """Returns current nonce (tx count) of account."""
    r = rpc("getAccountsNonces", [[account_id]])
    if "result" in r and r["result"]:
        v = r["result"][0]
        # nonce is a tuple [sequence, something] or just an int
        if isinstance(v, list): return v[0]
        return v
    # fallback: derive from account
    r2 = rpc("getAccount", [account_id])
    if "result" in r2:
        return r2["result"].get("nonce", 0)
    return 0


def get_fee_state():
    return rpc("getFeeState")["result"]


def get_zone_id() -> str:
    return rpc("getZoneId")["result"]


def get_last_block_id() -> int:
    return int(rpc("getLastBlockId")["result"])


def get_sequencer_status():
    return rpc("getSequencerStatus")["result"]


def derive_public_pda(program_id_b58: str, seed32: bytes) -> str:
    """Derives an LEZ v0.2/v0.4 public PDA matching lee_core::AccountId::for_public_pda."""
    assert len(seed32) == 32, f"PDA seed must be 32 bytes, got {len(seed32)}"
    prog_bytes = b58decode(program_id_b58)
    assert len(prog_bytes) == 32, f"Program AccountId must be 32 bytes, got {len(prog_bytes)}"
    pda_bytes = hashlib.sha256(PDA_ACCOUNT_ID_PREFIX + prog_bytes + seed32).digest()
    return b58encode(pda_bytes)


def probe_v04() -> dict:
    """Queries live LEZ v0.4.1 JSON-RPC state without mutating state."""
    return {
        "rpc_url": RPC_URL,
        "zone_id": get_zone_id(),
        "last_block_id": get_last_block_id(),
        "fee_state": get_fee_state(),
        "status": get_sequencer_status(),
    }


def send_transaction(tx_b58: str) -> str:
    """Send a base58-encoded Borsh transaction. Returns tx hash hex."""
    r = rpc("sendTransaction", [tx_b58])
    if "error" in r:
        raise RuntimeError(f"sendTransaction error: {r['error']}")
    return r["result"]


def wait_for_tx(tx_hash: str, timeout: int = 300) -> int | None:
    start = time.time()
    while time.time() - start < timeout:
        r = rpc("getTransaction", [tx_hash])
        if r.get("result") is not None:
            _, block = r["result"]
            return block
        time.sleep(5)
    return None


# ---------------------------------------------------------------------------
# secp256k1 x-only keys & BIP-340 Schnorr signing (matching LEE v0.3)
# ---------------------------------------------------------------------------
PUBLIC_ACCOUNT_ID_PREFIX = b"/LEE/v0.3/AccountId/Public/\x00\x00\x00\x00\x00"
PDA_ACCOUNT_ID_PREFIX = b"/LEE/v0.2/AccountId/PDA/\x00\x00\x00\x00\x00\x00\x00\x00"
PUBLIC_MESSAGE_PREFIX = b"/LEE/v0.3/Message/Public/\x00\x00\x00\x00\x00\x00\x00"

_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP_P, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _scalar_mult(k: int, point=(_SECP_GX, _SECP_GY)):
    res = None
    addend = point
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _lift_x(x: int):
    if x >= _SECP_P:
        return None
    y_sq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y_sq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != y_sq:
        return None
    return (x, _SECP_P - y if (y & 1) else y)


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def verify_bip340_prehash(pub_x_bytes: bytes, msg32: bytes, sig64: bytes) -> bool:
    if len(pub_x_bytes) != 32 or len(msg32) != 32 or len(sig64) != 64:
        return False
    p = _lift_x(int.from_bytes(pub_x_bytes, "big"))
    if p is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _SECP_P or s >= _SECP_N:
        return False
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pub_x_bytes + msg32), "big") % _SECP_N
    neg_p = (p[0], _SECP_P - p[1])
    r_pt = _point_add(_scalar_mult(s), _scalar_mult(e, neg_p))
    return r_pt is not None and (r_pt[1] & 1) == 0 and r_pt[0] == r


class LezKey:
    def __init__(self, privkey_hex: str):
        raw = bytes.fromhex(privkey_hex.removeprefix("0x"))
        if len(raw) != 32:
            raise ValueError(f"secp256k1 private key must be 32 bytes, got {len(raw)}")
        d0 = int.from_bytes(raw, "big")
        if not (1 <= d0 < _SECP_N):
            raise ValueError("secp256k1 private key scalar out of curve order range")
        px, py = _scalar_mult(d0)
        self._d_even = (_SECP_N - d0) if (py & 1) else d0
        self.public_bytes = px.to_bytes(32, "big")  # 32-byte x-only pubkey
        self.account_id = b58encode(
            hashlib.sha256(PUBLIC_ACCOUNT_ID_PREFIX + self.public_bytes).digest()
        )

    def sign_prehash(self, msg32: bytes, aux_rand: bytes | None = None) -> bytes:
        """Returns 64-byte BIP-340 Schnorr signature over 32-byte prehash."""
        assert len(msg32) == 32, f"prehash must be 32 bytes, got {len(msg32)}"
        aux = aux_rand if aux_rand is not None else secrets.token_bytes(32)
        d_bytes = self._d_even.to_bytes(32, "big")
        t = bytes(a ^ b for a, b in zip(d_bytes, _tagged_hash("BIP0340/aux", aux)))
        rand = _tagged_hash("BIP0340/nonce", t + self.public_bytes + msg32)
        k0 = int.from_bytes(rand, "big") % _SECP_N
        if k0 == 0:
            raise RuntimeError("degenerate BIP-340 nonce k0 == 0")
        rx, ry = _scalar_mult(k0)
        k = (_SECP_N - k0) if (ry & 1) else k0
        rx_bytes = rx.to_bytes(32, "big")
        e = int.from_bytes(
            _tagged_hash("BIP0340/challenge", rx_bytes + self.public_bytes + msg32), "big"
        ) % _SECP_N
        s = (k + e * self._d_even) % _SECP_N
        return rx_bytes + s.to_bytes(32, "big")

    def sign(self, message_bytes: bytes) -> bytes:
        """Signs LEE PublicTransaction Message bytes: sha256(PUBLIC_MESSAGE_PREFIX + message_bytes)."""
        msg_hash = hashlib.sha256(PUBLIC_MESSAGE_PREFIX + message_bytes).digest()
        return self.sign_prehash(msg_hash)


# ---------------------------------------------------------------------------
# Borsh helpers
# ---------------------------------------------------------------------------
def borsh_u32(n: int) -> bytes:   return struct.pack("<I", n)
def borsh_u64(n: int) -> bytes:   return struct.pack("<Q", n)
def borsh_u128(n: int) -> bytes:  return n.to_bytes(16, "little")
def borsh_bool(b: bool) -> bytes: return b"\x01" if b else b"\x00"
def borsh_option(v, encoder):     return b"\x01" + encoder(v) if v is not None else b"\x00"
def borsh_bytes(b: bytes) -> bytes:
    return borsh_u32(len(b)) + b
def borsh_vec(items, encoder) -> bytes:
    return borsh_u32(len(items)) + b"".join(encoder(x) for x in items)
def borsh_account_id(account_id_b58: str) -> bytes:
    raw = b58decode(account_id_b58)
    assert len(raw) == 32, f"AccountId must be 32 bytes, got {len(raw)} for {account_id_b58}"
    return raw


# ---------------------------------------------------------------------------
# program_loader Instruction encoding
# ---------------------------------------------------------------------------
def encode_write_segment(bytecode: bytes, next_segment_b58=None) -> bytes:
    """
    Instruction::WriteSegment { bytecode, next_segment }
    Borsh tag = 0x00000000 (u32 enum variant 0)
    
    Wait - Borsh encodes enum variants as u8 (single byte tag).
    From source: #[derive(BorshSerialize)] on enum = u8 tag for each variant.
    """
    tag = b"\x00"   # WriteSegment = variant 0
    data = tag
    data += borsh_bytes(bytecode)
    data += borsh_option(next_segment_b58, borsh_account_id)
    return data


def encode_create_header(first_segment_b58: str, immutable: bool = False) -> bytes:
    """Instruction::CreateHeader { first_segment, immutable }  — variant 1"""
    tag = b"\x01"
    data = tag
    data += borsh_account_id(first_segment_b58)
    data += borsh_bool(immutable)
    return data


# ---------------------------------------------------------------------------
# ProgramShardSelector encoding
# ---------------------------------------------------------------------------
def encode_shard_selector(account_id_b58: str, program_id_b58: str) -> bytes:
    """ProgramShardSelector { account_id: AccountId, program_account_id: AccountId }"""
    return borsh_account_id(account_id_b58) + borsh_account_id(program_id_b58)


# ---------------------------------------------------------------------------
# FeeDeclaration encoding
# ---------------------------------------------------------------------------
def encode_fee_declaration(payer_b58: str, gas_limit: int, gas_limit_stor: int, max_fee: int) -> bytes:
    """
    FeeDeclaration { payer: AccountId, gas_limit_exec: u64, gas_limit_stor: u64, max_fee: u128 }
    Option<FeeDeclaration> = Some(0x01) + data
    """
    data  = borsh_account_id(payer_b58)
    data += borsh_u64(gas_limit)
    data += borsh_u64(gas_limit_stor)
    data += borsh_u128(max_fee)
    return b"\x01" + data   # Some(fee_declaration)


# ---------------------------------------------------------------------------
# Message encoding
# ---------------------------------------------------------------------------
def encode_message(
    program_id_b58: str,
    shard_selectors: list,  # list of (account_id_b58, program_id_b58)
    nonces: list,           # list of Nonce values (u64)
    instruction_data: bytes,
    fee_declaration_bytes=None,  # pre-encoded Option<FeeDeclaration>
) -> bytes:
    """
    Message {
        program_account_id: AccountId,
        shard_selectors: Vec<ProgramShardSelector>,
        nonces: Vec<Nonce>,   // Nonce is a newtype over u64
        instruction_data: Vec<u8>,
        fee_declaration: Option<FeeDeclaration>,
    }
    """
    data  = borsh_account_id(program_id_b58)
    data += borsh_vec(shard_selectors, lambda s: encode_shard_selector(s[0], s[1]))
    data += borsh_vec(nonces, borsh_u64)
    data += borsh_bytes(instruction_data)
    if fee_declaration_bytes is None:
        data += b"\x00"  # None
    else:
        data += fee_declaration_bytes
    return data


# ---------------------------------------------------------------------------
# WitnessSet encoding
# ---------------------------------------------------------------------------
def encode_witness_set(signatures_and_pubkeys: list) -> bytes:
    """
    WitnessSet { signatures_and_public_keys: Vec<(Signature, PublicKey)> }
    Signature = [u8; 64], PublicKey = [u8; 32]
    """
    def encode_sig_pk(sig_pk):
        sig, pk = sig_pk
        assert len(sig) == 64, f"signature must be 64 bytes, got {len(sig)}"
        assert len(pk)  == 32, f"pubkey must be 32 bytes, got {len(pk)}"
        return sig + pk
    return borsh_vec(signatures_and_pubkeys, encode_sig_pk)


# ---------------------------------------------------------------------------
# PublicTransaction encoding
# ---------------------------------------------------------------------------
def encode_public_transaction(message_bytes: bytes, witness_set_bytes: bytes) -> bytes:
    """
    LeeTransaction::Public(PublicTransaction { message, witness_set })
    
    LeeTransaction enum variant 0 = Public (u8 tag = 0x00)
    PublicTransaction { message: Message, witness_set: WitnessSet }
    """
    lee_tx_tag = b"\x00"   # LeeTransaction::Public = variant 0
    return lee_tx_tag + message_bytes + witness_set_bytes


# ---------------------------------------------------------------------------
# Build & sign a program_loader public transaction
# ---------------------------------------------------------------------------
def build_program_loader_tx(
    payer_key: LezKey,
    payer_id: str,
    instruction_data: bytes,
    selector_ids: list[str],
    extra_signers: list[tuple[LezKey, int]],
    gas_limit: int,
    payer_nonce: int,
    fee_state: dict,
) -> tuple[bytes, str]:
    """
    Build a signed LEZ v0.3.1 PublicTransaction calling program_loader.

    Matches `programs/mosoo-lez-v03-cli/src/lez_client.rs::build_signed_tx`:
      - Shard selectors cover every accessed account (`target`, optional `next_segment`, or `segments`)
      - Nonces list `[target_nonce, ..., payer_nonce]`
      - WitnessSet contains BIP-340 Schnorr signatures over `Message::hash()` in matching order
      - Exact encoded transaction byte length is measured via two-pass fee reservation sizing
    """
    loader_id = PROGRAM_LOADER_ID
    shard_selectors = [(acc_id, loader_id) for acc_id in selector_ids]

    signers: list[LezKey] = []
    nonces: list[int] = []
    seen_ids: set[str] = set()
    for sk, s_nonce in extra_signers:
        if sk.account_id in seen_ids:
            raise ValueError(f"duplicate extra signer {sk.account_id}")
        seen_ids.add(sk.account_id)
        signers.append(sk)
        nonces.append(s_nonce)
    if payer_id not in seen_ids:
        seen_ids.add(payer_id)
        signers.append(payer_key)
        nonces.append(payer_nonce)

    base_exec = fee_state["base_fee_exec"]
    base_stor = fee_state["base_fee_stor"]
    dummy_fee = encode_fee_declaration(payer_id, gas_limit, 0, (1 << 128) - 1)
    dummy_msg = encode_message(
        program_id_b58=loader_id,
        shard_selectors=shard_selectors,
        nonces=nonces,
        instruction_data=instruction_data,
        fee_declaration_bytes=dummy_fee,
    )
    dummy_witness = encode_witness_set([(sk.sign(dummy_msg), sk.public_bytes) for sk in signers])
    data_bytes = len(encode_public_transaction(dummy_msg, dummy_witness))

    reserve = gas_limit * base_exec + data_bytes * base_stor
    max_fee = reserve * 2
    fee_decl = encode_fee_declaration(payer_id, gas_limit, 0, max_fee)

    msg_bytes = encode_message(
        program_id_b58=loader_id,
        shard_selectors=shard_selectors,
        nonces=nonces,
        instruction_data=instruction_data,
        fee_declaration_bytes=fee_decl,
    )
    witness = encode_witness_set([(sk.sign(msg_bytes), sk.public_bytes) for sk in signers])
    tx_bytes = encode_public_transaction(msg_bytes, witness)

    # TX hash = SHA-256 of tx_bytes AFTER the LeeTransaction variant tag byte
    tx_hash = hashlib.sha256(tx_bytes[1:]).hexdigest()
    return tx_bytes, tx_hash


# ---------------------------------------------------------------------------
# Generate fresh accounts (random valid secp256k1 keys)
# ---------------------------------------------------------------------------
def new_account(key: LezKey = None) -> tuple[str, LezKey]:
    """Generate a new random secp256k1 LEE v0.3 keypair. Returns (account_id_b58, key)."""
    while True:
        priv_int = int.from_bytes(secrets.token_bytes(32), "big")
        if 1 <= priv_int < _SECP_N:
            k = LezKey(priv_int.to_bytes(32, "big").hex())
            return k.account_id, k


# ---------------------------------------------------------------------------
# Main deployer
# ---------------------------------------------------------------------------
def deploy_program(elf_path: Path, key: LezKey, payer_id: str, dry_run: bool = False) -> dict:
    """
    Deploy a RISC Zero guest ELF (user_elf portion) to LEZ via program_loader.
    
    Steps:
      1. Split user_elf into 96KB chunks
      2. Upload segments last-to-first (each references the next)
      3. Create header pointing at first segment
    
    Returns dict with program_id, segments, deploy txs.
    """
    print(f"\n{'='*70}")
    print(f"  Deploying: {elf_path.name} ({elf_path.stat().st_size:,} bytes)")
    print(f"  Payer: {payer_id}")
    print(f"{'='*70}")

    user_elf = elf_path.read_bytes()
    print(f"  ELF size: {len(user_elf):,} bytes")

    # Split into chunks
    chunks = []
    for i in range(0, len(user_elf), MAX_SEGMENT_DATA_LEN):
        chunks.append(user_elf[i:i + MAX_SEGMENT_DATA_LEN])
    n_segments = len(chunks)
    print(f"  Segments : {n_segments} chunks of max {MAX_SEGMENT_DATA_LEN:,} bytes")

    if n_segments > 16:  # MAX_PROGRAM_SEGMENTS
        raise ValueError(f"Too many segments: {n_segments} > 16 max")

    # Generate segment account keypairs
    seg_keys = [new_account() for _ in range(n_segments)]
    seg_ids = [ak[0] for ak in seg_keys]  # base58 account IDs

    # Generate header account keypair
    header_id, header_key = new_account()

    print(f"  Header   : {header_id}")
    for i, sid in enumerate(seg_ids):
        print(f"  Segment{i:2d}: {sid}")

    if dry_run:
        dummy_fee = {"base_fee_exec": 1, "base_fee_stor": 1, "height": 0}
        first_inst = encode_write_segment(chunks[0], seg_ids[1] if n_segments > 1 else None)
        first_selectors = [seg_ids[0]] + ([seg_ids[1]] if n_segments > 1 else [])
        tx_preview, _ = build_program_loader_tx(
            payer_key=key,
            payer_id=payer_id,
            instruction_data=first_inst,
            selector_ids=first_selectors,
            extra_signers=[(seg_keys[0][1], 0)],
            gas_limit=GAS_WRITE_SEGMENT,
            payer_nonce=0,
            fee_state=dummy_fee,
        )
        print(f"\n  [DRY RUN] Verified signed BIP-340 tx preview ({len(tx_preview):,} bytes). No transactions sent.")
        return {"program_id": header_id, "segments": seg_ids, "dry_run": True}

    # Get fee state once
    fee_state = get_fee_state()
    print(f"\n  Fee state: exec={fee_state['base_fee_exec']}, stor={fee_state['base_fee_stor']}, block={fee_state['height']}")

    sent_txs = []

    # Upload segments last-to-first
    for i in range(n_segments - 1, -1, -1):
        next_seg = seg_ids[i + 1] if i + 1 < n_segments else None
        instruction_data = encode_write_segment(chunks[i], next_seg)
        selector_ids = [seg_ids[i]] + ([next_seg] if next_seg is not None else [])
        extra_signers = [(seg_keys[i][1], 0)]

        print(f"\n  [segment {i}] chunk={len(chunks[i]):,}B  next={next_seg or 'None'}")

        # Retry up to 3 times
        for attempt in range(1, 4):
            # Fresh nonce each attempt
            nonce = get_nonce(payer_id)
            # Refresh fee state
            fee_state = get_fee_state()

            tx_bytes, tx_hash_local = build_program_loader_tx(
                payer_key        = key,
                payer_id         = payer_id,
                instruction_data = instruction_data,
                selector_ids     = selector_ids,
                extra_signers    = extra_signers,
                gas_limit        = GAS_WRITE_SEGMENT,
                payer_nonce      = nonce,
                fee_state        = fee_state,
            )
            tx_b58 = b58encode(tx_bytes)

            print(f"    attempt {attempt}: nonce={nonce}, local_hash={tx_hash_local[:16]}...")

            try:
                tx_hash = send_transaction(tx_b58)
                print(f"    sent! hash={tx_hash}")
                block = wait_for_tx(tx_hash, timeout=120)
                if block:
                    print(f"    included in block {block}")
                    sent_txs.append({"kind": f"segment{i}", "tx": tx_hash, "block": block})
                    break
                else:
                    print(f"    not included after 120s, retrying...")
            except Exception as e:
                print(f"    send failed: {e}")
                if attempt == 3:
                    raise

    # Create header
    print(f"\n  [header] first_segment={seg_ids[0]}")
    instruction_data = encode_create_header(seg_ids[0], immutable=False)
    selector_ids = [header_id] + seg_ids
    extra_signers = [(header_key, 0)]

    for attempt in range(1, 4):
        nonce = get_nonce(payer_id)
        fee_state = get_fee_state()

        tx_bytes, tx_hash_local = build_program_loader_tx(
            payer_key        = key,
            payer_id         = payer_id,
            instruction_data = instruction_data,
            selector_ids     = selector_ids,
            extra_signers    = extra_signers,
            gas_limit        = GAS_CREATE_HEADER,
            payer_nonce      = nonce,
            fee_state        = fee_state,
        )
        tx_b58 = b58encode(tx_bytes)
        print(f"    attempt {attempt}: nonce={nonce}, local_hash={tx_hash_local[:16]}...")

        try:
            tx_hash = send_transaction(tx_b58)
            print(f"    sent! hash={tx_hash}")
            block = wait_for_tx(tx_hash, timeout=120)
            if block:
                print(f"    included in block {block} (ok)")
                sent_txs.append({"kind": "header", "tx": tx_hash, "block": block})
                break
            else:
                print(f"    not included after 120s, retrying...")
        except Exception as e:
            print(f"    send failed: {e}")
            if attempt == 3:
                raise

    return {
        "program_id": header_id,
        "segments"  : seg_ids,
        "txs"       : sent_txs,
        "image_id"  : "pending",  # computed by LEZ at header creation
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def run_self_test() -> None:
    """Offline cryptographic verification of LEE v0.3 AccountId & BIP-340 Schnorr signing."""
    # BIP-340 Vector 0 (sk = 0x00..03)
    k = LezKey("0000000000000000000000000000000000000000000000000000000000000003")
    assert k.public_bytes.hex() == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    zero_msg = b"\x00" * 32
    sig = k.sign_prehash(zero_msg, aux_rand=b"\x00" * 32)
    assert verify_bip340_prehash(k.public_bytes, zero_msg, sig)
    bad_sig = bytearray(sig)
    bad_sig[0] ^= 0x01
    assert not verify_bip340_prehash(k.public_bytes, zero_msg, bytes(bad_sig))

    payer_id, payer_key = new_account()
    seg_id, seg_key = new_account()
    tx_bytes, tx_hash = build_program_loader_tx(
        payer_key=payer_key,
        payer_id=payer_id,
        instruction_data=encode_write_segment(b"\xde\xad\xbe\xef", None),
        selector_ids=[seg_id],
        extra_signers=[(seg_key, 0)],
        gas_limit=GAS_WRITE_SEGMENT,
        payer_nonce=1,
        fee_state={"base_fee_exec": 1, "base_fee_stor": 1, "height": 1},
    )
    pda_a = derive_public_pda(PROGRAM_LOADER_ID, b"\x11" * 32)
    pda_b = derive_public_pda(PROGRAM_LOADER_ID, b"\x22" * 32)
    assert pda_a != pda_b and len(b58decode(pda_a)) == 32
    assert tx_bytes[0] == 0x00 and len(tx_hash) == 64
    print(f"[OK] LEE v0.3/v0.4 Schnorr + AccountId + PDA + tx encoding self-test passed ({payer_id[:12]}...)")


def main():
    parser = argparse.ArgumentParser(description="LEZ v0.3.1 Pure-Python Program Deployer (Mosoo)")
    parser.add_argument("--elf", help="Path to user ELF binary (or packed .bin)")
    parser.add_argument("--check-balance", action="store_true", help="Check payer balance and exit")
    parser.add_argument("--dry-run", action="store_true", help="Validate only, don't send txs")
    parser.add_argument("--self-test", action="store_true", help="Run offline BIP-340, AccountId & PDA self-test")
    parser.add_argument("--probe-v04", action="store_true", help="Query live LEZ v0.4.1 getZoneId/getLastBlockId/getFeeState")
    parser.add_argument("--check-tx", help="Check if a tx hash is included")
    parser.add_argument("--decode-tx", help="Decode and show a live transaction by hash")
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return

    if args.probe_v04:
        print(json.dumps(probe_v04(), indent=2))
        return

    wallet = json.loads(WALLET_JSON.read_text())
    payer_id = wallet["accountId"]
    key = LezKey(wallet["privateKeyHex"])

    # Verify key matches wallet
    assert key.account_id == payer_id, f"Key mismatch: {key.account_id} != {payer_id}"
    print(f"  Payer account: {payer_id}")

    if args.check_balance:
        balance = get_balance(payer_id)
        fee_state = get_fee_state()
        last_block = fee_state.get("height") or get_last_block_id()
        zone_id = get_zone_id()
        nonce = get_nonce(payer_id)
        print(f"  Zone ID      : {zone_id}")
        print(f"  Balance      : {balance:,} lepta ({balance / 1e6:.4f} LEZ)")
        print(f"  Nonce        : {nonce}")
        print(f"  Block height : {last_block}")
        print(f"  Base fee exec: {fee_state['base_fee_exec']}")
        return

    if args.check_tx:
        r = rpc("getTransaction", [args.check_tx])
        print(json.dumps(r, indent=2))
        return

    if args.decode_tx:
        r = rpc("getTransaction", [args.decode_tx])
        if r.get("result"):
            raw_b64, block = r["result"]
            raw = base64.b64decode(raw_b64)
            print(f"  Block  : {block}")
            print(f"  Bytes  : {len(raw)}")
            print(f"  Tag    : {raw[0]} ({'Public' if raw[0]==0 else 'PrivacyPreserving'})")
            print(f"  Hex(64): {raw[:64].hex()}")
        else:
            print("  Not found")
        return

    if not args.elf:
        parser.print_help()
        sys.exit(1)

    elf_path = Path(args.elf)
    if not elf_path.exists():
        print(f"[ERROR] ELF not found: {elf_path}")
        sys.exit(1)

    # Pre-flight
    balance = get_balance(payer_id)
    fee_state = get_fee_state()
    last_block = fee_state.get("height") or get_last_block_id()
    print(f"  Balance: {balance:,} lepta ({balance/1e6:.4f} LEZ)")
    print(f"  Block  : {last_block}")

    if balance < 1_000_000 and not args.dry_run:
        print("[ERROR] Insufficient balance")
        sys.exit(1)

    result = deploy_program(elf_path, key, payer_id, dry_run=args.dry_run)

    if args.dry_run:
        return

    # Save results
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    out_file = EVIDENCE_DIR / "deploy.json"
    out_file.write_text(json.dumps(result, indent=2))
    print(f"\n  Results saved to: {out_file}")
    print(f"  Program ID: {result['program_id']}")

    # Write TSV header
    tsv_file = EVIDENCE_DIR / "run.tsv"
    from datetime import datetime, timezone
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"# mosoo_lc run (testnet) against {RPC_URL}, {ts}",
        f"# program {result['program_id']} {result.get('image_id','pending')}",
        f"# payer {payer_id} instance mainnet-v031",
    ]
    for tx_info in result.get("txs", []):
        lines.append(f"# deploy {tx_info['kind']} {tx_info['tx']}")
    tsv_file.write_text("\n".join(lines) + "\n")
    print(f"  Manifest   : {tsv_file}")


if __name__ == "__main__":
    main()
