#!/usr/bin/env python3
"""
Logos Execution Zone (LEZ) Wallet & Testnet Explorer Tool for Mosoo.
Connects directly to the public LEZ testnet sequencer at https://testnet.lez.logos.co.
"""

import sys
import json
import secrets
import hashlib
import argparse
import urllib.request
import ssl

B58_CHARS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
DEFAULT_SEQUENCER = "https://testnet.lez.logos.co"
PINATA_ACCOUNT = "EfQhKQAkX2FJiwNii2WFQsGndjvF1Mzd7RuVe7QdPLw7"
FEE_PROGRAM = "2TsGdKDWTY92X4vSBZzjzemZpThhyqNEdZJj3xBrQ9AZ"
PUBLIC_ACCOUNT_ID_PREFIX = b"/LEE/v0.3/AccountId/Public/\x00\x00\x00\x00\x00"

# secp256k1 curve parameters for LEE/NSSA PublicKey::new_from_private_key (x-only pubkey)
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

ctx = ssl.create_default_context()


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


def _scalar_mult_g(k: int):
    res = None
    addend = (_SECP_GX, _SECP_GY)
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res
def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    chars = []
    while n > 0:
        n, r = divmod(n, 58)
        chars.append(B58_CHARS[r])
    for byte in b:
        if byte == 0:
            chars.append(B58_CHARS[0])
        else:
            break
    return "".join(reversed(chars))

def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        if c not in B58_CHARS:
            raise ValueError(f"invalid base58 character {c!r}")
        n = n * 58 + B58_CHARS.index(c)
    pad = len(s) - len(s.lstrip("1"))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    out = b"\x00" * pad + raw
    if len(out) != 32:
        raise ValueError(f"decoded base58 account id must be 32 bytes, got {len(out)}")
    return out

def rpc_call(url: str, method: str, params: list):
    payload = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "Mosoo-LEZ-Client/1.0"}
    )
    with urllib.request.urlopen(req, timeout=10, context=ctx) as res:
        return json.loads(res.read().decode("utf-8"))

def cmd_new(args):
    while True:
        priv_int = int.from_bytes(secrets.token_bytes(32), "big")
        if 1 <= priv_int < _SECP_N:
            break
    privkey = priv_int.to_bytes(32, "big")
    pub_x, _ = _scalar_mult_g(priv_int)
    x_only_pubkey = pub_x.to_bytes(32, "big")
    raw_account_id = hashlib.sha256(PUBLIC_ACCOUNT_ID_PREFIX + x_only_pubkey).digest()
    account_id = b58encode(raw_account_id)
    print("=" * 60)
    print("New LEZ Public Account Created (secp256k1 / LEE AccountId)")
    print("=" * 60)
    print(f"Account ID (Base58) : {account_id}")
    print(f"Public Address      : Public/{account_id}")
    print(f"X-Only Pubkey (hex) : {x_only_pubkey.hex()}")
    print(f"Private Key (hex)   : {privkey.hex()}")
    print("=" * 60)
    print("Save your private key safely. Query its balance anytime with:")
    print(f"  py scripts/lez-wallet.py balance {account_id}")

def cmd_balance(args):
    acc = args.account.replace("Public/", "").strip()
    try:
        raw_acc = b58decode(acc)
        assert len(raw_acc) == 32
    except Exception as exc:
        print(f"Invalid Base58 account ID {acc!r}: {exc}", file=sys.stderr)
        sys.exit(1)
    res = rpc_call(args.rpc, "getAccountBalance", [acc])
    if res.get("error") is not None:
        print(f"RPC Error querying balance for {acc}: {res['error']}", file=sys.stderr)
        sys.exit(1)
    bal = res.get("result")
    bal = bal if isinstance(bal, int) else 0
    print(f"Account: Public/{acc}")
    print(f"Live Testnet Balance: {bal} LEZ")

def cmd_faucet_status(args):
    print("=" * 60)
    print("Logos Execution Zone (LEZ) Public Testnet Faucet Status")
    print(f"Sequencer RPC: {args.rpc}")
    print("=" * 60)
    fee_res = rpc_call(args.rpc, "getFeeState", [])
    if fee_res.get("error") is not None:
        print(f"Warning: getFeeState RPC error: {fee_res['error']}")
    elif isinstance(fee_res.get("result"), dict):
        f = fee_res["result"]
        print(f"Current Chain Block Height : {f.get('height')}")
        print(f"Base Execution Fee         : {f.get('base_fee_exec')}")
        print(f"Base Storage Fee           : {f.get('base_fee_stor')}")
        print(f"Single-Tx Max Execution Gas: {f.get('max_gas_exec')} (10M Gas Cap)")
    pinata_bal = rpc_call(args.rpc, "getAccountBalance", [PINATA_ACCOUNT])
    if pinata_bal.get("error") is not None:
        print(f"Pinata Pool Query Error    : {pinata_bal['error']}")
        bal = 0
    else:
        raw_bal = pinata_bal.get("result")
        bal = raw_bal if isinstance(raw_bal, int) else 0
    print(f"Piñata Pool Account (Base58): {PINATA_ACCOUNT}")
    print(f"Piñata Pool Balance        : {bal} LEZ")
    if bal == 0:
        print("Status                     : DEPLETED (0 LEZ remaining in community pool)")
        print("Note                       : The Piñata pool was fully claimed by prior testnet runs.")
        print("                             Pre-funded accounts retain active balances for transactions.")
    else:
        print(f"Claims Available           : {bal // 150} (150 LEZ per claim)")

def main():
    parser = argparse.ArgumentParser(description="LEZ Wallet & Testnet Explorer for Mosoo")
    parser.add_argument("--rpc", default=DEFAULT_SEQUENCER, help="Sequencer RPC URL")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # new account
    subparsers.add_parser("new", help="Generate a new LEZ Base58 testnet keypair")

    # balance
    p_bal = subparsers.add_parser("balance", help="Check account balance on live testnet")
    p_bal.add_argument("account", help="Base58 account ID or Public/<id>")

    # faucet
    subparsers.add_parser("faucet-status", help="Check Piñata pool and testnet fee state")

    args = parser.parse_args()
    if args.command == "new":
        cmd_new(args)
    elif args.command == "balance":
        cmd_balance(args)
    elif args.command == "faucet-status":
        cmd_faucet_status(args)

if __name__ == "__main__":
    main()
