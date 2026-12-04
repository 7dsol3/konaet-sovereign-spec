'use strict';

// Conversão BTC -> KoBTC -> SND (CONVERSAO-BTC.md): observador Bitcoin com dados reais da
// mainnet, abertura pela prova .ots e os ataques da tabela do documento, na rede v10.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { crypto: vcrypto, UNIT, VlockLedger } = require('../src');
const spv = require('../src/bitcoinSpv');
const ots = require('../src/otsProof');
const conv = require('../src/btcConversion');
const { createBtcEvent, KINDS, MAX_HEADERS } = require('../src/btcEvent');
const { KoGlobalState } = require('../src/koState');
const { compileKoPolicy } = require('../src/koPolicy');
const { AUTHORIZED_PROFILE, CONVERSION_PROTOCOL } = require('../src/koConsensusProfile');
const { createGenesis, validateGenesis, stateFromGenesis, CONVERSION_FORMAT, RESERVE_ADDRESS } = require('../../network/sovereign');
const R = require('./helpers/bitcoinRegtest');

const root = path.resolve(__dirname, '../../..');
const mainnet = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/bitcoin-mainnet.json'), 'utf8'));
const H = mainnet.headers;
const official = JSON.parse(fs.readFileSync(path.join(root, 'chain/network/sovereign/genesis-0.json'), 'utf8'));
const nativePolicy = compileKoPolicy(fs.readFileSync(path.join(root, 'chain/contracts-ko/SindraRuntime.ko'), 'utf8'));
const RESERVE = 200_000_000_000_000_000n; // 200 milhões de SND, só para os testes

const time = (height) => spv.parseHeader(H[height]).time;
const mainnetCheckpoint = (height, periodStart) => ({
  height, header: H[height], periodStartTime: periodStart, previousTimes: Array.from({ length: 10 }, (_, i) => time(height - 10 + i)),
});
const range = (from, to) => Array.from({ length: to - from + 1 }, (_, i) => H[from + i]);

// ----- Observador Bitcoin com dados reais da mainnet -----

test('mainnet real: o observador refaz o ajuste de dificuldade do bloco 977760 e segue a cadeia', () => {
  let relay = spv.BitcoinRelay.fromCheckpoint({ network: 'mainnet', window: 2016, checkpoint: mainnetCheckpoint(977748, time(975744)) });
  relay = relay.addHeaders(range(977749, 977770));
  assert.equal(relay.best.height, 977770);
  assert.equal(relay.bestAt(977760).bits, 0x1701f0a3, 'novo alvo calculado igual ao da rede');
  assert.equal(relay.bestAt(977759).bits, 0x17021673);
  assert.equal(relay.confirmations(relay.bestAt(977760).hash), 11);
  // Um bloco de virada com a dificuldade antiga é recusado, mesmo com prova de trabalho.
  const stale = Buffer.from(H[977760], 'hex'); stale.writeUInt32LE(0x17021673, 72);
  const before = spv.BitcoinRelay.fromCheckpoint({ network: 'mainnet', window: 2016, checkpoint: mainnetCheckpoint(977748, time(975744)) })
    .addHeaders(range(977749, 977759));
  assert.throws(() => before.addHeaders([stale.toString('hex')]), { code: 'BTC_HEADERS_INVALID' });
});

test('mainnet real: cabeçalho adulterado, fora de ordem ou repetido é recusado', () => {
  const relay = spv.BitcoinRelay.fromCheckpoint({ network: 'mainnet', window: 2016, checkpoint: mainnetCheckpoint(978685, time(977760)) });
  const tampered = Buffer.from(H[978686], 'hex'); tampered[79] ^= 1;
  assert.throws(() => relay.addHeaders([tampered.toString('hex')]), { code: 'BTC_HEADERS_INVALID' });
  assert.throws(() => relay.addHeaders([H[978687]]), { code: 'BTC_HEADERS_INVALID' });
  assert.throws(() => relay.addHeaders([H[978686], H[978688]]), { code: 'BTC_HEADERS_INVALID' });
  const next = relay.addHeaders([H[978686]]);
  assert.throws(() => next.addHeaders([H[978686]]), { code: 'BTC_HEADERS_INVALID' });
  assert.throws(() => spv.BitcoinRelay.fromCheckpoint({ network: 'mainnet', window: 2016,
    checkpoint: { ...mainnetCheckpoint(978685, time(977760)), header: tampered.toString('hex') } }), { code: 'BTC_HEADERS_INVALID' });
});

test('mainnet real: ramos Merkle de transações do bloco 978691 chegam à raiz do cabeçalho', () => {
  const relay = spv.BitcoinRelay.fromCheckpoint({ network: 'mainnet', window: 2016, checkpoint: mainnetCheckpoint(978685, time(977760)) })
    .addHeaders(range(978686, 978700));
  const block = relay.bestAt(978691);
  assert.equal(block.hash, mainnet.block978691.hash);
  for (const name of ['coinbase', 'segwitTx']) {
    const row = mainnet.block978691[name];
    const tx = spv.parseTransaction(row.hex);
    assert.equal(tx.txid, row.txid, 'txid sem testemunha');
    assert.equal(spv.merkleRootFromBranch(tx.txid, row.branch, row.index), block.merkleRoot);
    const flipped = [...row.branch]; flipped[3] = flipped[3].replace(/^./, (c) => (c === '0' ? '1' : '0'));
    assert.notEqual(spv.merkleRootFromBranch(tx.txid, flipped, row.index), block.merkleRoot);
  }
  assert.equal(spv.parseTransaction(mainnet.block978691.coinbase.hex).coinbase, true);
  assert.equal(spv.parseTransaction(mainnet.block978691.segwitTx.hex).coinbase, false);
  assert.throws(() => spv.merkleRootFromBranch(mainnet.block978691.segwitTx.txid, mainnet.block978691.segwitTx.branch, 2 ** 11), { code: 'BTC_MERKLE_MISMATCH' });
});

test('mainnet real: a prova .ots do selo pós-quântico confirma no bloco 978691 pela regra de abertura', () => {
  const sealOts = fs.readFileSync(path.join(root, 'docs/autoria/genesis-0-pq.json.ots'));
  const sealFile = fs.readFileSync(path.join(root, 'docs/autoria/genesis-0-pq.json'));
  const proof = ots.readProof(sealOts);
  assert.equal(proof.fileDigest, createHash('sha256').update(sealFile).digest('hex'));
  const partial = spv.BitcoinRelay.fromCheckpoint({ network: 'mainnet', window: 2016, checkpoint: mainnetCheckpoint(978685, time(977760)) })
    .addHeaders(range(978686, 978694));
  assert.throws(() => conv.confirmedAttestation(proof, partial, 6), { code: 'BTC_UNCONFIRMED' }, '4 confirmações não bastam');
  const relay = partial.addHeaders(range(978695, 978700));
  const block = conv.confirmedAttestation(proof, relay, 6);
  assert.equal(block.height, 978691);
  assert.equal(block.hash, mainnet.block978691.hash);
});

// ----- Rede v10 no perfil regtest -----

function v10({ chain = new R.RegtestChain(), rate = { model: 'fixed', sndAtomicPerBtc: '1000000000000' }, reserve = RESERVE, confirmations = 6, relayWindow = 144 } = {}) {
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
    conversion: { schema: conv.SCHEMA, bitcoinNetwork: 'regtest', checkpoint: chain.checkpoint, relayWindow, confirmations, minimumSats: '10000', reserveAtomic: reserve.toString(), rate },
  };
  const genesis = createGenesis(options);
  const ledger = new VlockLedger({ state: stateFromGenesis(genesis), protocolVersion: CONVERSION_PROTOCOL, nativePolicy: genesis.nativePolicy });
  return { chain, genesis, ledger, options, founder, relayer: vcrypto.IdentityKeypair.generate() };
}

function event(ledger, sender, kind, payload) {
  const state = ledger.getState();
  return createBtcEvent({ kind, payload, networkId: ledger.networkId, publicKey: sender.publicBytes(), sequence: state.sequence + 1n,
    nonce: state.getNonce(sender.address()) + 1n, previousRoot: state.root() }).sign(sender);
}

function run(net, kind, payload, sender = net.relayer) {
  net.ledger.submitAct(event(net.ledger, sender, kind, payload));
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

function supply(state) { return state.entries().reduce((sum, row) => sum + row.balance, 0n); }

test('v10: a gênese leva a conversão, a reserva sem chave e muda a identidade da rede', () => {
  const net = v10();
  assert.equal(net.genesis.format, CONVERSION_FORMAT);
  assert.equal(net.genesis.protocolVersion, CONVERSION_PROTOCOL);
  assert.equal(net.genesis.conversion.genesisAccountsRoot.length, 64);
  assert.equal(validateGenesis(JSON.parse(JSON.stringify(net.genesis))).genesisId, net.genesis.genesisId);
  const state = stateFromGenesis(net.genesis);
  assert.ok(state instanceof KoGlobalState && state.conversion);
  assert.equal(state.getBalance(RESERVE_ADDRESS), RESERVE);
  assert.equal(state.conversion.opened, false);
  assert.match(RESERVE_ADDRESS, /^v7[a-z2-7]{32}$/);
  // A reserva precisa estar alocada exatamente; parâmetros mudados mudam a identidade.
  assert.throws(() => createGenesis({ ...net.options, conversion: { ...net.options.conversion, reserveAtomic: '1' } }), { code: 'CONVERSION_RESERVE_MISMATCH' });
  assert.throws(() => createGenesis({ ...net.options, conversion: { ...net.options.conversion, genesisAccountsRoot: '00'.repeat(32) } }), { code: 'CONVERSION_ACCOUNTS_MISMATCH' });
  assert.throws(() => createGenesis({ ...net.options, conversion: { ...net.options.conversion, confirmations: 0 } }), { code: 'CONVERSION_PARAMS_INVALID' });
  const other = createGenesis({ ...net.options, conversion: { ...net.options.conversion, minimumSats: '20000' } });
  assert.notEqual(other.genesisId, net.genesis.genesisId);
  const tampered = JSON.parse(JSON.stringify(net.genesis)); tampered.conversion.confirmations = 1;
  assert.throws(() => validateGenesis(tampered), { code: 'GENESIS_MISMATCH' });
});

test('ataques: rede fechada, abertura com prova errada, abertura repetida', () => {
  const net = v10();
  const tx = kntc(net, net.founder.address(), 1_000_000n);
  const early = confirm(net, tx);
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.CONVERT, convertPayload(net, early, 1, net.founder.address()))), { code: 'NETWORK_NOT_OPEN' });
  // Prova .ots de outro arquivo não abre a rede.
  const wrong = createHash('sha256').update('outro arquivo').digest();
  const stamp = R.stampTransaction(wrong);
  const block = net.chain.next({ txs: [stamp] });
  headers(net, [block, ...mineMany(net.chain, 5)]);
  const wrongProof = R.otsProof({ digest: wrong, txHex: stamp, branch: block.branches[1], index: 1, height: block.height });
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.OPEN, { ots: wrongProof })), { code: 'OPENING_PROOF_INVALID' });
  open(net);
  assert.equal(registry(net).opened, true);
  const again = open.bind(null, net);
  assert.throws(again, { code: 'ALREADY_OPEN' });
  // Queima feita antes da abertura não converte.
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.CONVERT, convertPayload(net, early, 1, net.founder.address()))), { code: 'CONVERSION_BEFORE_OPENING' });
});

test('conversão na taxa fixa: lote de KoBTC com origem, SND da reserva e oferta total intacta', () => {
  const net = v10();
  open(net);
  const holder = vcrypto.IdentityKeypair.generate().address();
  const block = confirm(net, kntc(net, holder, 30_000_000n));
  const before = net.ledger.getState();
  const state = run(net, KINDS.CONVERT, convertPayload(net, block, 1, holder));
  const due = (30_000_000n * 1_000_000_000_000n) / 100_000_000n;
  assert.equal(state.getBalance(holder), due);
  assert.equal(state.getBalance(RESERVE_ADDRESS), before.getBalance(RESERVE_ADDRESS) - due);
  assert.equal(supply(state), UNIT.initialSupplyAtomic, 'a oferta continua 1 bilhão');
  const [lot] = state.conversion.lots();
  assert.equal(lot.sats, 30_000_000n); assert.equal(lot.blockHash, block.hash); assert.equal(lot.height, block.height);
  assert.equal(lot.outpoint, `${block.txids[1]}:0`); assert.equal(lot.claimed, true);
  assert.equal(state.conversion.kobtcBalance(holder), 30_000_000n);
  const receipt = state.receipts().at(-1);
  assert.equal(receipt.btc, KINDS.CONVERT); assert.equal(receipt.outpoint, lot.outpoint); assert.equal(receipt.sndAtomic, due.toString());
});

test('ataques: saída repetida, rede errada, duas saídas KNTC, destino desviado, abaixo do mínimo, Conta Merkle', () => {
  const net = v10();
  open(net);
  const holder = vcrypto.IdentityKeypair.generate().address();
  const thief = vcrypto.IdentityKeypair.generate();
  const good = confirm(net, kntc(net, holder, 1_000_000n));
  const reject = (block, index, destination, code, sender = net.relayer) => assert.throws(
    () => net.ledger.submitAct(event(net.ledger, sender, KINDS.CONVERT, convertPayload(net, block, index, destination))), { code });
  // Terceiro copia a prova e troca o destino: recusado; enviando com o destino certo, o valor vai para o dono.
  reject(good, 1, thief.address(), 'CONVERSION_DESTINATION_MISMATCH', thief);
  run(net, KINDS.CONVERT, convertPayload(net, good, 1, holder), thief);
  assert.equal(net.ledger.getState().getBalance(thief.address()), 0n);
  assert.ok(net.ledger.getState().getBalance(holder) > 0n);
  reject(good, 1, holder, 'CONVERSION_REPLAY');
  const wrongNet = confirm(net, kntc(net, holder, 1_000_000n, { tag: 'ab'.repeat(8) }));
  reject(wrongNet, 1, holder, 'CONVERSION_WRONG_NETWORK');
  const payload = conv.encodePayload({ networkTag: registry(net).networkTag, destination: holder });
  const twice = confirm(net, kntc(net, holder, 1_000_000n, { extra: [{ value: 20_000n, script: conv.outputScript(payload) }] }));
  reject(twice, 1, holder, 'CONVERSION_AMBIGUOUS');
  const small = confirm(net, kntc(net, holder, 9_999n));
  reject(small, 1, holder, 'CONVERSION_BELOW_MINIMUM');
  const merkleDestination = `vq${'a'.repeat(52)}`;
  const vq = confirm(net, R.transaction([{ value: 1_000_000n, script: conv.outputScript(conv.encodePayload({ networkTag: registry(net).networkTag, destination: merkleDestination })) }]));
  reject(vq, 1, holder, 'DESTINATION_UNSUPPORTED');
  const none = confirm(net, R.transaction([{ value: 1_000_000n, script: R.p2wpkh() }]));
  reject(none, 1, holder, 'CONVERSION_NOT_FOUND');
});

test('ataques: prova Merkle falsa, transação de 64 bytes, transação do minerador, poucas confirmações, galho sem mais trabalho', () => {
  const net = v10();
  open(net);
  const holder = vcrypto.IdentityKeypair.generate().address();
  const tx = kntc(net, holder, 1_000_000n);
  const block = net.chain.next({ txs: [tx] });
  headers(net, [block, ...mineMany(net.chain, 4)]);
  const submit = (payload) => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.CONVERT, { ...payload, destination: holder }));
  assert.throws(() => submit(net.chain.proof(block, 1)), { code: 'BTC_UNCONFIRMED' }, '5 confirmações não bastam');
  headers(net, mineMany(net.chain, 1));
  const proof = net.chain.proof(block, 1);
  const flipped = [...proof.branch]; flipped[0] = flipped[0].replace(/^./, (c) => (c === '0' ? '1' : '0'));
  assert.throws(() => submit({ ...proof, branch: flipped }), { code: 'BTC_MERKLE_MISMATCH' });
  assert.throws(() => submit({ ...proof, index: 3 }), { code: 'BTC_MERKLE_MISMATCH' });
  assert.throws(() => submit(net.chain.proof(block, 0)), { code: 'BTC_COINBASE' });
  // Transação de 64 bytes sem testemunha: pode se passar por um nó interno da árvore.
  const tiny = R.transaction([{ value: 1_000_000n, script: Buffer.from('6a024b4e', 'hex') }]);
  assert.equal(spv.parseTransaction(tiny).strippedSize, 64);
  const tinyBlock = confirm(net, tiny);
  assert.throws(() => submit(net.chain.proof(tinyBlock, 1)), { code: 'BTC_TX_64_BYTES' });
  // Galho com menos trabalho que a cadeia principal: o bloco existe, mas não conta.
  const forkParent = net.chain.blocks.at(-8);
  const forkTx = kntc(net, holder, 2_000_000n);
  const fork = net.chain.next({ parent: forkParent, txs: [forkTx] });
  headers(net, [fork]);
  assert.equal(registry(net).relay.confirmations(fork.hash), 0);
  assert.throws(() => submit(net.chain.proof(fork, 1)), { code: 'BTC_NOT_IN_BEST_CHAIN' });
  // Prova de um bloco que o observador ainda não tem.
  const unseen = net.chain.next({ parent: net.chain.blocks.at(-2), txs: [kntc(net, holder, 3_000_000n)] });
  assert.throws(() => submit(net.chain.proof(unseen, 1)), { code: 'BTC_NOT_IN_BEST_CHAIN' });
});

test('ataques: cabeçalhos sem trabalho, lote gigante e cabeçalho que não liga à cadeia', () => {
  const net = v10();
  const tip = net.chain.next();
  const bad = R.unmined({ prevHash: tip.hash, merkleRoot: '11'.repeat(32), time: tip.time + 600 });
  headers(net, [tip]);
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.HEADERS, { headers: [bad] })), { code: 'BTC_HEADERS_INVALID' });
  const orphan = R.mine({ prevHash: '22'.repeat(32), merkleRoot: '11'.repeat(32), time: tip.time + 600 });
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.HEADERS, { headers: [orphan] })), { code: 'BTC_HEADERS_INVALID' });
  const slow = R.mine({ prevHash: tip.hash, merkleRoot: '11'.repeat(32), time: tip.time - 6000 });
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.HEADERS, { headers: [slow] })), { code: 'BTC_HEADERS_INVALID' });
  assert.throws(() => event(net.ledger, net.relayer, KINDS.HEADERS, { headers: Array(MAX_HEADERS + 1).fill(tip.header) }), /headers per event/);
  assert.throws(() => registry(net).relay.addHeaders(Array(2017).fill(tip.header)), { code: 'PROOF_TOO_LARGE' });
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.OPEN, { ots: 'ab'.repeat(20000) })), /opening proof|byte limit/);
});

test('janela proporcional: SND só depois da janela, dividido pelo BTC convertido, sem pagar duas vezes', () => {
  const chain = new R.RegtestChain();
  // Abertura nos blocos 1..6 depois do ponto de partida; a janela começa no bloco seguinte.
  const start = chain.checkpoint.height + 7;
  const net = v10({ chain, rate: { model: 'window', startHeight: start, endHeight: start + 20 } });
  open(net);
  const alice = vcrypto.IdentityKeypair.generate().address();
  const bob = vcrypto.IdentityKeypair.generate().address();
  const a = confirm(net, kntc(net, alice, 30_000_000n));
  const b = confirm(net, kntc(net, bob, 10_000_000n));
  run(net, KINDS.CONVERT, convertPayload(net, a, 1, alice));
  run(net, KINDS.CONVERT, convertPayload(net, b, 1, bob));
  assert.equal(net.ledger.getState().getBalance(alice), 0n, 'nada é pago durante a janela');
  assert.equal(registry(net).windowSats, 40_000_000n);
  const outpointA = `${a.txids[1]}:0`;
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.CLAIM, { outpoint: outpointA, destination: alice })), { code: 'CLAIM_TOO_EARLY' });
  // Depois da janela, mais 144 blocos: nenhuma prova da janela cabe mais no observador.
  while (net.chain.tip.height - 144 <= start + 20) headers(net, mineMany(net.chain, Math.min(200, start + 20 + 145 - net.chain.tip.height)));
  const late = confirm(net, kntc(net, alice, 50_000_000n));
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.CONVERT, convertPayload(net, late, 1, alice))), { code: 'CONVERSION_OUTSIDE_WINDOW' });
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.CLAIM, { outpoint: outpointA, destination: bob })), { code: 'CONVERSION_DESTINATION_MISMATCH' });
  run(net, KINDS.CLAIM, { outpoint: outpointA, destination: alice });
  run(net, KINDS.CLAIM, { outpoint: `${b.txids[1]}:0`, destination: bob });
  const state = net.ledger.getState();
  assert.equal(state.getBalance(alice), (RESERVE * 3n) / 4n);
  assert.equal(state.getBalance(bob), RESERVE / 4n);
  assert.equal(state.getBalance(RESERVE_ADDRESS), 0n);
  assert.equal(supply(state), UNIT.initialSupplyAtomic);
  assert.throws(() => net.ledger.submitAct(event(net.ledger, net.relayer, KINDS.CLAIM, { outpoint: outpointA, destination: alice })), { code: 'CLAIM_REPLAY' });
});

test('reserva esgotada na taxa fixa: o lote fica registrado e recebe só o que resta', () => {
  const net = v10({ reserve: 10_000_000_000_000n });
  open(net);
  const holder = vcrypto.IdentityKeypair.generate().address();
  const block = confirm(net, kntc(net, holder, 2_000_000_000n));
  const state = run(net, KINDS.CONVERT, convertPayload(net, block, 1, holder));
  assert.equal(state.getBalance(holder), 10_000_000_000_000n, 'devia 20.000 SND; a reserva tinha 10.000');
  assert.equal(state.getBalance(RESERVE_ADDRESS), 0n);
  assert.equal(state.conversion.kobtcBalance(holder), 2_000_000_000n);
  assert.equal(supply(state), UNIT.initialSupplyAtomic);
});

test('reinício: o snapshot do ledger guarda o observador, a abertura e as saídas usadas', () => {
  const net = v10();
  open(net);
  const holder = vcrypto.IdentityKeypair.generate().address();
  const block = confirm(net, kntc(net, holder, 1_000_000n));
  run(net, KINDS.CONVERT, convertPayload(net, block, 1, holder));
  const restored = VlockLedger.fromSnapshot(net.ledger.snapshot(), { protocolVersion: CONVERSION_PROTOCOL, nativePolicy: net.genesis.nativePolicy });
  assert.equal(restored.root, net.ledger.root);
  const reg = restored.getState().conversion;
  assert.equal(reg.opened, true); assert.equal(reg.lotCount, 1);
  assert.throws(() => restored.submitAct(event(restored, net.relayer, KINDS.CONVERT, convertPayload(net, block, 1, holder))), { code: 'CONVERSION_REPLAY' });
});

test('a v9 continua igual: transações da conversão são recusadas sem a gênese v10', () => {
  const net = v10();
  const { conversion, ...v9options } = net.options;
  const v9 = createGenesis({ ...v9options, format: undefined });
  const { AUTHORIZED_PROTOCOL } = require('../src/koConsensusProfile');
  const ledger = new VlockLedger({ state: stateFromGenesis(v9), protocolVersion: AUTHORIZED_PROTOCOL, nativePolicy: v9.nativePolicy });
  assert.equal(v9.format, 'konaet-sovereign-genesis-v9-foundation');
  assert.throws(() => ledger.submitAct(event(ledger, net.relayer, KINDS.HEADERS, { headers: [net.chain.next().header] })), { code: 'BTC_CONVERSION_NOT_ACTIVE' });
});

test('saída KNTC: formato, endereço canônico e script de push único', () => {
  const tag = '0123456789abcdef';
  const address = vcrypto.IdentityKeypair.generate().address();
  const payload = conv.encodePayload({ networkTag: tag, destination: address });
  assert.equal(payload.length, 34);
  assert.equal(payload.subarray(0, 4).toString(), 'KNTC');
  const script = conv.outputScript(payload);
  assert.equal(script[0], 0x6a); assert.equal(script[1], 34);
  const tx = spv.parseTransaction(R.transaction([{ value: 50_000n, script }]));
  assert.deepEqual(conv.decodeConversionOutput(tx, tag), { vout: 0, sats: 50_000n, destination: address });
  const pushdata = Buffer.concat([Buffer.from([0x6a, 0x4c, payload.length]), payload]);
  assert.throws(() => conv.decodeConversionOutput(spv.parseTransaction(R.transaction([{ value: 50_000n, script: pushdata }])), tag), { code: 'CONVERSION_AMBIGUOUS' });
  assert.throws(() => conv.encodePayload({ networkTag: tag, destination: 'v7' + 'A'.repeat(32) }), { code: 'DESTINATION_INVALID' });
  assert.equal(conv.openingFile('ab'.repeat(32)).toString(), `{"schema":"konaet-btc-opening-v1","paramsHash":"${'ab'.repeat(32)}"}\n`);
});
