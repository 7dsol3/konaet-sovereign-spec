'use strict';

// Rede v10 de teste: gênese com conversão, ledger e atos da conversão com a assinatura
// híbrida obrigatória (Ed25519 + ML-DSA-65 presas à mesma transação).

const fs = require('node:fs');
const path = require('node:path');
const { createHash, generateKeyPairSync } = require('node:crypto');
const { crypto: vcrypto, UNIT, VlockLedger } = require('../../src');
const conv = require('../../src/btcConversion');
const { createBtcEvent, KINDS } = require('../../src/btcEvent');
const { HybridIdentity } = require('../../src/hybridCrypto');
const { createHybridTransferAuthorization } = require('../../src/hybridTransferAuthorization');
const { compileKoPolicy } = require('../../src/koPolicy');
const { AUTHORIZED_PROFILE, CONVERSION_PROTOCOL } = require('../../src/koConsensusProfile');
const { createGenesis, stateFromGenesis, CONVERSION_FORMAT, RESERVE_ADDRESS } = require('../../../network/sovereign');
const R = require('./bitcoinRegtest');

const root = path.resolve(__dirname, '../../../..');
const official = JSON.parse(fs.readFileSync(path.join(root, 'chain/network/sovereign/genesis-0.json'), 'utf8'));
const nativePolicy = compileKoPolicy(fs.readFileSync(path.join(root, 'chain/contracts-ko/SindraRuntime.ko'), 'utf8'));
const RESERVE = 200_000_000_000_000_000n; // 200 milhões de SND, só para os testes

const hybrids = new WeakMap();
/** Identidade híbrida da conta: a mesma Ed25519 da conta e uma ML-DSA-65 própria. */
function hybridOf(keypair, fresh = false) {
  if (!fresh && hybrids.has(keypair)) return hybrids.get(keypair);
  const identity = new HybridIdentity({ ed25519PrivateKey: keypair.privateKeyObject(),
    mlDsa65PrivateKey: generateKeyPairSync('ml-dsa-65').privateKey, mlKem768PrivateKey: generateKeyPairSync('ml-kem-768').privateKey });
  if (!fresh) hybrids.set(keypair, identity);
  return identity;
}

function evidence(sender, signedEvent, identity = hybridOf(sender)) {
  return { authorization: createHybridTransferAuthorization(signedEvent, identity), publicIdentity: identity.publicIdentity() };
}

function v10({ chain = new R.RegtestChain(), rate = { model: 'fixed', sndAtomicPerBtc: '1000000000000' }, reserve = RESERVE, confirmations = 6, relayWindow = 144, opener = false } = {}) {
  const relayer = vcrypto.IdentityKeypair.generate();
  const validators = Array.from({ length: 4 }, () => vcrypto.IdentityKeypair.generate());
  const founder = vcrypto.IdentityKeypair.generate();
  const options = {
    format: CONVERSION_FORMAT, contractRuntime: AUTHORIZED_PROFILE, networkId: 77110780, createdAt: '2026-12-04T20:00:00.000Z', threshold: 3,
    nativePolicy,
    deploymentPolicy: { schema: 'konaet.contract-deployment-policy.v1', deployers: [{ address: founder.address(), maxContracts: 1 }] },
    validators: validators.map((key, index) => ({ id: `validator-${index}`, publicKey: key.publicBytes() })),
    allocations: [{ address: founder.address(), amountAtomic: UNIT.initialSupplyAtomic - reserve }, { address: RESERVE_ADDRESS, amountAtomic: reserve }],
    parameters: { maxActs: 64, maxBytes: 262144, stateSyncChunk: 2, messageRateLimit: 512 },
    foundation: official,
    conversion: { schema: conv.SCHEMA, bitcoinNetwork: 'regtest', checkpoint: chain.checkpoint, relayWindow, confirmations, minimumSats: '10000', reserveAtomic: reserve.toString(), rate,
      ...(opener ? { opener: relayer.address() } : {}) },
  };
  const genesis = createGenesis(options);
  const ledger = new VlockLedger({ state: stateFromGenesis(genesis), protocolVersion: CONVERSION_PROTOCOL, nativePolicy: genesis.nativePolicy });
  return { chain, genesis, ledger, options, founder, relayer };
}

function event(ledger, sender, kind, payload) {
  const state = ledger.getState();
  return createBtcEvent({ kind, payload, networkId: ledger.networkId, publicKey: sender.publicBytes(), sequence: state.sequence + 1n,
    nonce: state.getNonce(sender.address()) + 1n, previousRoot: state.root() }).sign(sender);
}

function submitBtc(ledger, sender, kind, payload, identity = undefined) {
  const signed = event(ledger, sender, kind, payload);
  return ledger.submitAct(signed, evidence(sender, signed, identity));
}

function run(net, kind, payload, sender = net.relayer) {
  submitBtc(net.ledger, sender, kind, payload);
  net.ledger.closeConstellation();
  return net.ledger.getState();
}

function headers(net, blocks) { return run(net, KINDS.HEADERS, { headers: blocks.map((b) => b.header) }); }

function mineMany(chain, count) { return Array.from({ length: count }, () => chain.next()); }

function registry(net) { return net.ledger.getState().conversion; }

/** Carimba o arquivo de abertura, confirma 6 blocos e abre a rede. */
function open(net) {
  const digest = createHash('sha256').update(conv.openingFile(registry(net).paramsHash)).digest();
  const stamp = R.stampTransaction(digest);
  const block = net.chain.next({ txs: [stamp] });
  headers(net, [block, ...mineMany(net.chain, 5)]);
  const proof = R.otsProof({ digest, txHex: stamp, branch: block.branches[1], index: 1, height: block.height });
  run(net, KINDS.OPEN, { ots: proof });
  return { block, proof };
}

function kntc(net, destination, sats, { tag = registry(net).networkTag, extra = [] } = {}) {
  const payload = conv.encodePayload({ networkTag: tag, destination });
  return R.transaction([{ value: sats, script: conv.outputScript(payload) }, { value: 5000n, script: R.p2wpkh() }, ...extra]);
}

/** Minera o bloco com a transação de conversão e mais 5, e envia os cabeçalhos. */
function confirm(net, tx) {
  const block = net.chain.next({ txs: [tx] });
  headers(net, [block, ...mineMany(net.chain, 5)]);
  return block;
}

function convertPayload(net, block, index, destination) {
  return { ...net.chain.proof(block, index), destination };
}

function supply(state) { return state.entries().reduce((sum, row) => sum + row.balance, 0n) + (state.accountRules?.merkleTotal() ?? 0n); }


module.exports = Object.freeze({ RESERVE, hybridOf, evidence, v10, event, submitBtc, run, headers, mineMany, registry, open, kntc, confirm, convertPayload, supply });
