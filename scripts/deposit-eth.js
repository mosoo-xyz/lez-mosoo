#!/usr/bin/env node
/**
 * MosooLocker ETH Deposit Script
 * Locks Sepolia ETH into MosooLocker.sol targeting a LEZ recipient address.
 *
 * Usage:
 *   node scripts/deposit-eth.js --private-key <HEX_KEY> [--amount 0.01] [--recipient <HEX_OR_BASE58>]
 *   DEPLOYER_PRIVATE_KEY=<HEX_KEY> node scripts/deposit-eth.js
 */

const { ethers } = require('ethers');
const fs = require('fs');
const path = require('path');

const SEPOLIA_RPCS = [
  'https://ethereum-sepolia-rpc.publicnode.com',
  'https://1rpc.io/sepolia'
];

const CANONICAL_SEPOLIA_V4 = '0xF94eA0F9Ecbf5c0edB780F871552164ad68d14Cd';
const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function resolveDefaultLocker() {
  try {
    const depPath = path.join(__dirname, '..', 'contracts', 'deployments', 'sepolia.json');
    if (fs.existsSync(depPath)) {
      const data = JSON.parse(fs.readFileSync(depPath, 'utf8'));
      if (data && typeof data.address === 'string' && /^0x[0-9a-fA-F]{40}$/.test(data.address)) {
        return data.address;
      }
    }
  } catch (_) {}
  return CANONICAL_SEPOLIA_V4;
}

function decodeBase58ToBytes32(str) {
  let n = 0n;
  for (const ch of str) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid Base58 character '${ch}' in recipient`);
    }
    n = n * 58n + BigInt(idx);
  }
  const bytes = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    bytes[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  if (n !== 0n) {
    throw new Error('Base58 account ID exceeds 32 bytes');
  }
  return ethers.hexlify(bytes);
}

function formatBytes32Recipient(input) {
  const clean = input.trim().replace(/^Public\//, '');
  if (/^(0x|0X)?[0-9a-fA-F]{64}$/.test(clean)) {
    return '0x' + clean.replace(/^0[xX]/, '').toLowerCase();
  }
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(clean)) {
    return decodeBase58ToBytes32(clean);
  }
  throw new Error(`Invalid LEZ recipient (expected 32-byte hex or Base58 AccountId): ${input}`);
}

function parseArgs() {
  const args = process.argv.slice(2);
  const options = {
    amount: '0.01',
    privateKey: process.env.DEPLOYER_PRIVATE_KEY || process.env.PRIVATE_KEY || null,
    locker: resolveDefaultLocker(),
    recipient: null,
    commitment: null,
    rpc: null
  };

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--private-key' && args[i + 1]) {
      options.privateKey = args[++i];
    } else if (args[i] === '--amount' && args[i + 1]) {
      options.amount = args[++i];
    } else if (args[i] === '--locker' && args[i + 1]) {
      options.locker = args[++i];
    } else if (args[i] === '--recipient' && args[i + 1]) {
      options.recipient = args[++i];
    } else if (args[i] === '--commitment' && args[i + 1]) {
      options.commitment = args[++i];
    } else if (args[i] === '--rpc' && args[i + 1]) {
      options.rpc = args[++i];
    }
  }

  // Fallback to local wallet.json recipient if neither commitment nor recipient was supplied
  if (!options.commitment && !options.recipient) {
    const walletPath = path.join(__dirname, 'wallet.json');
    if (fs.existsSync(walletPath)) {
      try {
        const wData = JSON.parse(fs.readFileSync(walletPath, 'utf8'));
        options.recipient = wData.accountId || wData.publicKeyHex || null;
      } catch (_) {}
    }
  }

  return options;
}

async function getProvider(explicitRpc) {
  const candidates = explicitRpc ? [explicitRpc] : SEPOLIA_RPCS;
  for (const rpcUrl of candidates) {
    try {
      const req = new ethers.FetchRequest(rpcUrl);
      req.setHeader('User-Agent', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)');
      const provider = new ethers.JsonRpcProvider(req, 11155111, { staticNetwork: true });
      const net = await provider.getNetwork();
      if (Number(net.chainId) === 11155111) {
        return provider;
      }
    } catch (_) {}
  }
  throw new Error('Failed connecting to any Ethereum Sepolia RPC endpoint.');
}

async function main() {
  const options = parseArgs();
  const mode = options.commitment ? 'shielded (depositShieldedETH)' : 'legacy (depositETH)';

  console.log('='.repeat(75));
  console.log('MOSOO ETH TO LEZ ON-CHAIN DEPOSIT TOOL (SEPOLIA)');
  console.log('='.repeat(75));
  console.log(`MosooLocker Contract : ${options.locker}`);
  console.log(`Deposit Mode         : ${mode}`);
  console.log(`Deposit Amount       : ${options.amount} ETH`);
  console.log(`Target               : ${options.commitment || options.recipient || '(not provided)'}`);

  if (!options.privateKey) {
    console.log('\n[!] Notice: No private key provided.');
    console.log('To execute a shielded v4 deposit on Sepolia:');
    console.log('  node scripts/deposit-eth.js --private-key <KEY> --amount ' + options.amount + ' --commitment <0x64HEX>');
    console.log('or for a non-shielded locker with an explicit LEZ account:');
    console.log('  node scripts/deposit-eth.js --private-key <KEY> --amount ' + options.amount + ' --recipient <HEX_OR_BASE58>');
    console.log('='.repeat(75));
    process.exit(0);
  }

  if (!options.commitment && !options.recipient) {
    console.error('[-] Error: Pass --commitment <0x...> (for shielded v4) or explicit --recipient <HEX_OR_BASE58>.');
    process.exit(1);
  }

  let rawKey = options.privateKey.trim();
  if (!rawKey.startsWith('0x')) rawKey = '0x' + rawKey;

  const provider = await getProvider(options.rpc);
  const signer = new ethers.Wallet(rawKey, provider);
  const signerAddress = await signer.getAddress();
  const balance = await provider.getBalance(signerAddress);

  console.log(`Sender Address       : ${signerAddress}`);
  console.log(`Sender Balance       : ${ethers.formatEther(balance)} ETH`);

  const amountWei = ethers.parseEther(options.amount);
  if (balance < amountWei) {
    console.error(`[-] Error: Insufficient balance. Need ${options.amount} ETH + gas.`);
    process.exit(1);
  }

  const abi = [
    'function depositShieldedETH(bytes32 commitment) external payable returns (uint64 nonce, uint32 leafIndex)',
    'function depositETH(bytes32 lezRecipient) external payable returns (uint64 nonce)',
    'function shieldedDepositsOnly() external view returns (bool)',
    'function totalLockedETH() external view returns (uint256)',
    'event DepositCommitted(bytes32 indexed commitment, address indexed token, uint256 amount, uint32 indexed leafIndex, bytes32 newRoot, uint64 nonce)',
    'event DepositETH(address indexed sender, bytes32 indexed lezRecipient, uint256 amount, uint64 indexed nonce)'
  ];

  const contract = new ethers.Contract(options.locker, abi, signer);

  if (!options.commitment) {
    let shieldedOnly = false;
    try {
      shieldedOnly = await contract.shieldedDepositsOnly();
    } catch (_) {}
    if (shieldedOnly) {
      console.error('[-] Error: This MosooLocker enforces shieldedDepositsOnly=true.');
      console.error('    Pass --commitment <0x64HEX> to call depositShieldedETH instead of legacy depositETH.');
      process.exit(1);
    }
  }

  console.log('\n[+] Broadcasting deposit transaction to Sepolia...');
  const tx = options.commitment
    ? await contract.depositShieldedETH(formatBytes32Recipient(options.commitment), { value: amountWei })
    : await contract.depositETH(formatBytes32Recipient(options.recipient), { value: amountWei });
  console.log(`[+] Tx Hash Broadcasted: ${tx.hash}`);
  console.log('[-] Waiting for block confirmation...');

  const receipt = await tx.wait(1);
  console.log(`[+] Confirmed in Block: ${receipt.blockNumber} (Status: ${receipt.status === 1 ? 'SUCCESS' : 'FAILED'})`);
  console.log(`[+] Gas Used: ${receipt.gasUsed.toString()}`);

  const newTotal = await contract.totalLockedETH();
  console.log(`[+] Updated Total Locked ETH in Vault: ${ethers.formatEther(newTotal)} ETH`);
  console.log('\nView on Sepolia Etherscan:');
  console.log(`  https://sepolia.etherscan.io/tx/${tx.hash}`);
  console.log('='.repeat(75));
}

main().catch(err => {
  console.error('[-] Fatal error:', err.message);
  process.exit(1);
});
