#!/usr/bin/env node
/**
 * MosooZkBurnVerifier Ethereum Deployment Script
 * Deploys MosooZkBurnVerifier pointing to the official RISC Zero RiscZeroVerifierRouter.
 *
 * Usage:
 *   node scripts/deploy-zk-verifier.js --network sepolia \
 *     --outbound-image-id 0x... --state-image-id 0x... \
 *     --source-instance 0x... --genesis-root 0x... --genesis-slot 81000 \
 *     [--locker 0xF94eA0F9Ecbf5c0edB780F871552164ad68d14Cd] [--dry-run]
 */

const { ethers } = require('ethers');
const fs = require('fs');
const path = require('path');

const OFFICIAL_RISC0_ROUTERS = {
  // Upstream risc0-ethereum deployment.toml (RiscZeroVerifierRouter; routes 0xe71e6620 -> Groth16Verifier v3.1.0)
  sepolia: '0x925d8331ddc0a1F0d96E68CF073DFE1d92b69187',
  mainnet: '0x8EaB2D97Dfce405A1692a21b3ff3A172d593D319'
};

const DEFAULT_RPCS = {
  sepolia: [
    'https://ethereum-sepolia-rpc.publicnode.com',
    'https://rpc.sepolia.org',
    'https://1rpc.io/sepolia'
  ],
  mainnet: [
    'https://ethereum-rpc.publicnode.com',
    'https://rpc.ankr.com/eth'
  ]
};

function parseArgs() {
  const args = process.argv.slice(2);
  const opts = {
    network: 'sepolia',
    rpc: null,
    privateKey: process.env.DEPLOYER_PRIVATE_KEY || null,
    router: process.env.RISC0_VERIFIER_ROUTER || null,
    outboundImageId: process.env.OUTBOUND_BURN_IMAGE_ID || null,
    stateImageId: process.env.STATE_TRANSITION_IMAGE_ID || null,
    locker: process.env.MOSOO_LOCKER_ADDRESS || null,
    sourceInstance: process.env.MOSOO_SOURCE_INSTANCE || null,
    genesisRoot: process.env.LEZ_GENESIS_ROOT || null,
    genesisSlot: process.env.LEZ_GENESIS_SLOT || '1',
    strict: false,
    dryRun: false
  };

  for (let i = 0; i < args.length; i++) {
    const k = args[i];
    if (k === '--network' && args[i + 1]) opts.network = args[++i];
    else if (k === '--rpc' && args[i + 1]) opts.rpc = args[++i];
    else if (k === '--private-key' && args[i + 1]) opts.privateKey = args[++i];
    else if (k === '--verifier-router' && args[i + 1]) opts.router = args[++i];
    else if (k === '--outbound-image-id' && args[i + 1]) opts.outboundImageId = args[++i];
    else if (k === '--state-image-id' && args[i + 1]) opts.stateImageId = args[++i];
    else if (k === '--locker' && args[i + 1]) opts.locker = args[++i];
    else if (k === '--source-instance' && args[i + 1]) opts.sourceInstance = args[++i];
    else if (k === '--genesis-root' && args[i + 1]) opts.genesisRoot = args[++i];
    else if (k === '--genesis-slot' && args[i + 1]) opts.genesisSlot = args[++i];
    else if (k === '--strict') opts.strict = true;
    else if (k === '--dry-run') opts.dryRun = true;
  }
  return opts;
}

function requireBytes32(val, name) {
  if (!val || !/^0x[0-9a-fA-F]{64}$/.test(val.trim())) {
    throw new Error(`Missing or invalid 32-byte hex for ${name}: ${val}`);
  }
  return val.trim();
}

async function connectProvider(network, explicitRpc) {
  const urls = explicitRpc ? [explicitRpc] : (DEFAULT_RPCS[network] || DEFAULT_RPCS.sepolia);
  const chainId = network === 'mainnet' ? 1 : 11155111;
  for (const url of urls) {
    try {
      const req = new ethers.FetchRequest(url);
      req.setHeader('User-Agent', 'Mosoo-Deploy/1.0');
      const provider = new ethers.JsonRpcProvider(req, chainId, { staticNetwork: true });
      await provider.getBlockNumber();
      return provider;
    } catch (_) {
      // Try next fallback RPC.
    }
  }
  throw new Error(`Unable to reach any Ethereum RPC for ${network}`);
}

async function main() {
  const opts = parseArgs();
  const rootDir = path.resolve(__dirname, '..');

  if (!opts.locker) {
    const depFile = path.join(rootDir, 'contracts', 'deployments', `${opts.network}.json`);
    if (fs.existsSync(depFile)) {
      const dep = JSON.parse(fs.readFileSync(depFile, 'utf8'));
      opts.locker = dep.address;
    }
  }

  const router = opts.router || OFFICIAL_RISC0_ROUTERS[opts.network];
  if (!router || !ethers.isAddress(router)) {
    throw new Error(`Invalid verifier router for ${opts.network}`);
  }
  if (!opts.locker || !ethers.isAddress(opts.locker)) {
    throw new Error(`Missing or invalid --locker address: ${opts.locker}`);
  }

  const outboundImageId = requireBytes32(opts.outboundImageId, '--outbound-image-id');
  const stateImageId = requireBytes32(opts.stateImageId, '--state-image-id');
  const sourceInstance = requireBytes32(opts.sourceInstance, '--source-instance');
  const genesisRoot = requireBytes32(opts.genesisRoot, '--genesis-root');
  const genesisSlot = BigInt(opts.genesisSlot);
  if (genesisSlot <= 0n) {
    throw new Error('--genesis-slot must be > 0');
  }

  if (!opts.privateKey) {
    throw new Error('Missing --private-key or DEPLOYER_PRIVATE_KEY');
  }
  const key = opts.privateKey.trim().startsWith('0x')
    ? opts.privateKey.trim()
    : '0x' + opts.privateKey.trim();

  const abiPath = path.join(rootDir, 'contracts', 'artifacts', 'MosooZkBurnVerifier.abi');
  const binPath = path.join(rootDir, 'contracts', 'artifacts', 'MosooZkBurnVerifier.bin');
  const abi = JSON.parse(fs.readFileSync(abiPath, 'utf8'));
  let bin = fs.readFileSync(binPath, 'utf8').trim();
  if (!bin.startsWith('0x')) bin = '0x' + bin;

  const provider = await connectProvider(opts.network, opts.rpc);
  const wallet = new ethers.Wallet(key, provider);
  const factory = new ethers.ContractFactory(abi, bin, wallet);

  const txReq = await factory.getDeployTransaction(
    router,
    outboundImageId,
    stateImageId,
    opts.locker,
    sourceInstance,
    genesisRoot,
    genesisSlot,
    opts.strict,
    [],
    0
  );
  const estGas = await provider.estimateGas(txReq);

  console.log(`Network          : ${opts.network}`);
  console.log(`Deployer         : ${wallet.address}`);
  console.log(`Risc0 Router     : ${router}`);
  console.log(`MosooLocker      : ${opts.locker}`);
  console.log(`Estimated Gas    : ${estGas.toString()}`);

  if (opts.dryRun) {
    console.log('Dry-run succeeded; broadcast skipped.');
    return;
  }

  const contract = await factory.deploy(
    router,
    outboundImageId,
    stateImageId,
    opts.locker,
    sourceInstance,
    genesisRoot,
    genesisSlot,
    opts.strict,
    [],
    0,
    { gasLimit: (estGas * 110n) / 100n }
  );
  const receipt = await contract.deploymentTransaction().wait(1);
  console.log(`Deployed Address : ${await contract.getAddress()}`);
  console.log(`Tx Hash          : ${receipt.hash}`);
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
