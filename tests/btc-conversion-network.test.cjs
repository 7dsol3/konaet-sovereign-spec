'use strict';

// Rede v10 com quatro validadores: cabeçalhos do Bitcoin, abertura e conversão passam pelo
// consenso, um validador atrasado alcança a rede e um nó reiniciado refaz o estado pelo WAL.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { createHash } = require('node:crypto');
const { crypto: vcrypto, UNIT, recoverWal } = require('../chain/vlock7sin-js/src');
const { createGenesis, SovereignNode, CONVERSION_FORMAT, RESERVE_ADDRESS } = require('../chain/network/sovereign');
const { compileKoPolicy } = require('../chain/vlock7sin-js/src/koPolicy');
const { AUTHORIZED_PROFILE } = require('../chain/vlock7sin-js/src/koConsensusProfile');
const { KINDS } = require('../chain/vlock7sin-js/src/btcEvent');
const conv = require('../chain/vlock7sin-js/src/btcConversion');
const R = require('../chain/vlock7sin-js/tests/helpers/bitcoinRegtest');
const { hybridOf, evidence } = require('../chain/vlock7sin-js/tests/helpers/konaetV10');
const { HybridIdentity } = require('../chain/vlock7sin-js/src/hybridCrypto');
const { createAuthorityPolicy, createCoAuthorization } = require('../chain/vlock7sin-js/src/authorityGate');

const root = path.resolve(__dirname, '..');
const official = JSON.parse(fs.readFileSync(path.join(root, 'chain/network/sovereign/genesis-0.json'), 'utf8'));
const RESERVE = 100_000_000_000_000_000n;

function directory(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'konaet-btc-conversion-'));
  t.after(() => {
    const target = path.resolve(base);
    assert.ok(target.startsWith(path.resolve(os.tmpdir()) + path.sep));
    assert.match(path.basename(target), /^konaet-btc-conversion-/);
    fs.rmSync(target, { recursive: true, force: true });
  });
  return base;
}

test('quatro validadores abrem a rede pelo Bitcoin, convertem BTC em KoBTC e SND e um nó atrasado alcança', async (t) => {
  const chain = new R.RegtestChain();
  const keys = Array.from({ length: 4 }, () => vcrypto.IdentityKeypair.generate());
  const founder = vcrypto.IdentityKeypair.generate();
  const relayer = vcrypto.IdentityKeypair.generate();
  const holder = vcrypto.IdentityKeypair.generate();
  const genesis = createGenesis({
    format: CONVERSION_FORMAT, contractRuntime: AUTHORIZED_PROFILE, networkId: 77110781, createdAt: '2026-12-04T21:00:00.000Z', threshold: 3,
    nativePolicy: compileKoPolicy(fs.readFileSync(path.join(root, 'chain/contracts-ko/SindraRuntime.ko'), 'utf8')),
    deploymentPolicy: { schema: 'konaet.contract-deployment-policy.v1', deployers: [{ address: founder.address(), maxContracts: 1 }] },
    validators: keys.map((key, i) => ({ id: `validator-${i}`, publicKey: key.publicBytes() })),
    allocations: [{ address: founder.address(), amountAtomic: UNIT.initialSupplyAtomic - RESERVE }, { address: RESERVE_ADDRESS, amountAtomic: RESERVE }],
    parameters: { maxActs: 64, maxBytes: 262144, stateSyncChunk: 4, messageRateLimit: 512 },
    foundation: official,
    conversion: { schema: conv.SCHEMA, bitcoinNetwork: 'regtest', checkpoint: chain.checkpoint, relayWindow: 144, confirmations: 6,
      minimumSats: '10000', reserveAtomic: RESERVE.toString(), rate: { model: 'fixed', sndAtomicPerBtc: '1000000000000' } },
  });
  const base = directory(t);
  const nodes = keys.map((identity, i) => new SovereignNode({ genesis, identity, validatorId: `validator-${i}`,
    dataDir: path.join(base, `node-${i}`), automaticConsensus: true, proposalDelayMs: 30, roundTimeoutMs: 180 }));
  let restarted;
  t.after(async () => { if (restarted) await restarted.close(); await Promise.all(nodes.map((node) => node.close())); });
  const ports = [];
  for (let i = 0; i < 3; i += 1) ports[i] = (await nodes[i].start({ host: '127.0.0.1', port: 0 })).address.port;
  for (let i = 0; i < 3; i += 1) for (let j = i + 1; j < 3; j += 1) await nodes[i].connect(`ws://127.0.0.1:${ports[j]}`, `validator-${j}`);

  let sequence = 0n;
  const send = async (kind, payload) => {
    const signed = nodes[0].createBitcoinEvent({ sender: relayer, kind, payload });
    nodes[0].submitBitcoin(signed, evidence(relayer, signed));
    sequence += 1n;
    await Promise.all(nodes.slice(0, 3).map((node) => node.waitForSequence(sequence, 15000)));
  };
  // Abertura: o arquivo de abertura é carimbado no Bitcoin e confirmado por 6 blocos.
  const paramsHash = nodes[0].ledger.getState().conversion.paramsHash;
  const digest = createHash('sha256').update(conv.openingFile(paramsHash)).digest();
  const stamp = R.stampTransaction(digest);
  const stamped = chain.next({ txs: [stamp] });
  const confirmations = Array.from({ length: 5 }, () => chain.next());
  await send(KINDS.HEADERS, { headers: [stamped, ...confirmations].map((block) => block.header) });
  await send(KINDS.OPEN, { ots: R.otsProof({ digest, txHex: stamp, branch: stamped.branches[1], index: 1, height: stamped.height }) });
  assert.ok(nodes.slice(0, 3).every((node) => node.ledger.getState().conversion.opened));

  // Conversão de 0,5 BTC para o endereço escrito na saída KNTC.
  const networkTag = nodes[0].ledger.getState().conversion.networkTag;
  const burn = R.transaction([{ value: 50_000_000n, script: conv.outputScript(conv.encodePayload({ networkTag, destination: holder.address() })) }]);
  const burned = chain.next({ txs: [burn] });
  await send(KINDS.HEADERS, { headers: [burned, ...Array.from({ length: 5 }, () => chain.next())].map((block) => block.header) });
  await send(KINDS.CONVERT, { ...chain.proof(burned, 1), destination: holder.address() });

  const due = (50_000_000n * 1_000_000_000_000n) / 100_000_000n;
  for (const node of nodes.slice(0, 3)) {
    const state = node.ledger.getState();
    assert.equal(state.getBalance(holder.address()), due);
    assert.equal(state.conversion.kobtcBalance(holder.address()), 50_000_000n);
  }
  assert.equal(new Set(nodes.slice(0, 3).map((node) => node.ledger.root)).size, 1);

  // Transferência com Ed25519 + ML-DSA-65: a conta fica presa à identidade híbrida em todos os validadores.
  const transfer = nodes[0].createTransfer({ sender: holder, amountAtomic: 7n, receiverAddress: founder.address() });
  nodes[0].submitTransfer(transfer, evidence(holder, transfer));
  sequence += 1n;
  await Promise.all(nodes.slice(0, 3).map((node) => node.waitForSequence(sequence, 15000)));
  const fingerprint = hybridOf(holder).publicIdentity().fingerprint;
  assert.ok(nodes.slice(0, 3).every((node) => node.ledger.getState().identityFingerprint(holder.address()) === fingerprint));

  // Portão no consenso: a conta registra a política e uma transferência acima do limite
  // passa pela rede com as co-autorizações de dois aparelhos independentes.
  const coSigners = [HybridIdentity.generate(), HybridIdentity.generate(), HybridIdentity.generate()];
  const policy = createAuthorityPolicy({ networkId: genesis.networkId, accountKeypair: holder, rootIdentity: HybridIdentity.generate(),
    coSigners: coSigners.map((identity) => identity.publicIdentity()), threshold: 2, autonomousLimitAtomic: '1000000000' });
  const setPolicy = nodes[0].createBitcoinEvent({ sender: holder, kind: KINDS.POLICY_SET, payload: { policy } });
  nodes[0].submitBitcoin(setPolicy, evidence(holder, setPolicy));
  sequence += 1n;
  await Promise.all(nodes.slice(0, 3).map((node) => node.waitForSequence(sequence, 15000)));
  const big = nodes[0].createTransfer({ sender: holder, amountAtomic: 10_000_000_000n, receiverAddress: founder.address() });
  assert.throws(() => nodes[0].submitTransfer(big, evidence(holder, big)), { code: 'AUTHORITY_REJECTED' });
  const coAuthorizations = coSigners.slice(0, 2).map((identity) => createCoAuthorization(big, policy, identity))
    .sort((a, b) => (a.signerFingerprint < b.signerFingerprint ? -1 : 1));
  nodes[1].submitTransfer(big, { ...evidence(holder, big), coAuthorizations });
  sequence += 1n;
  await Promise.all(nodes.slice(0, 3).map((node) => node.waitForSequence(sequence, 15000)));
  assert.ok(nodes.slice(0, 3).every((node) => node.ledger.getState().accountRules.policy(holder.address())?.policyHash === policy.policyHash));

  // O quarto validador entra depois e recebe o estado v10 pela sincronização.
  const port = (await nodes[3].start({ host: '127.0.0.1', port: 0 })).address.port;
  await nodes[0].connect(`ws://127.0.0.1:${port}`, 'validator-3');
  await nodes[3].waitForSequence(sequence, 15000);
  assert.equal(new Set(nodes.map((node) => node.ledger.root)).size, 1);
  assert.equal(nodes[3].ledger.getState().conversion.lotCount, 1);

  // Cada fechamento tem certificado de 3 dos 4; o nó reiniciado refaz o mesmo estado pelo WAL.
  const frames = recoverWal(nodes[1].ledgerPath, { decodeRecords: true }).frames;
  assert.equal(frames.length, Number(sequence));
  assert.ok(frames.every((frame) => frame.record.certificate.signatures.length >= 3));
  await nodes[1].close();
  restarted = new SovereignNode({ genesis, identity: keys[1], validatorId: 'validator-1', dataDir: path.join(base, 'node-1') });
  assert.equal(restarted.ledger.root, nodes[0].ledger.root);
  assert.equal(restarted.ledger.getState().conversion.lotCount, 1);
  assert.equal(restarted.ledger.getState().identityFingerprint(holder.address()), fingerprint);
  assert.equal(nodes[3].ledger.getState().identityFingerprint(holder.address()), fingerprint);
  assert.equal(restarted.ledger.getState().accountRules.policy(holder.address())?.policyHash, policy.policyHash);
  assert.equal(nodes[3].ledger.getState().accountRules.policy(holder.address())?.policyHash, policy.policyHash);
});
