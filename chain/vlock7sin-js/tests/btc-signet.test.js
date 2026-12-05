'use strict';

// Perfil signet do observador: cabeçalhos reais da rede de teste pública do Bitcoin, com o
// ajuste de dificuldade do bloco 332640, e a prova Merkle de uma transação real.

const assert = require('node:assert/strict');
const test = require('node:test');
const spv = require('../src/bitcoinSpv');
const conv = require('../src/btcConversion');
const fixture = require('./fixtures/bitcoin-signet.json');
const mainnet = require('./fixtures/bitcoin-mainnet.json');

const checkpoint = { ...fixture.checkpoint, header: fixture.headers[0] };
const relay = () => spv.BitcoinRelay.fromCheckpoint({ network: 'signet', window: 144, checkpoint });

test('signet: 16 cabeçalhos reais passam, com o ajuste de dificuldade no bloco 332640', () => {
  const next = relay().addHeaders(fixture.headers.slice(1));
  assert.equal(next.best.height, 332645);
  assert.equal(next.best.hash, '0000000a04fa0273ec3507ae914740dd5889c5af687d315a9471a7f6370b2708');
  const parent = next.bestAt(332639);
  const boundary = next.bestAt(332640);
  assert.equal(parent.bits, 0x1d14fcee);
  assert.equal(boundary.bits, 0x1d14828b);
  assert.equal(spv.expectedBits(spv.NETWORKS.signet, parent), boundary.bits);
  assert.equal(boundary.periodStartTime, boundary.time, 'o bloco 332640 começa um período');
});

test('signet: dificuldade errada no ajuste é recusada', () => {
  const base = relay().addHeaders(fixture.headers.slice(1, 10)); // até 332639
  const boundary = Buffer.from(fixture.headers[10], 'hex');
  boundary.writeUInt32LE(0x1d14fcee, 72); // mantém a dificuldade antiga
  assert.throws(() => base.addHeaders([boundary.toString('hex')]), (error) => error.code === 'BTC_HEADERS_INVALID');
});

test('signet e mainnet não se misturam', () => {
  assert.throws(() => spv.BitcoinRelay.fromCheckpoint({ network: 'mainnet', window: 144, checkpoint }), (error) => error.code === 'BTC_HEADERS_INVALID');
  const time = (height) => spv.parseHeader(mainnet.headers[String(height)]).time;
  const main = { height: 977748, header: mainnet.headers['977748'], periodStartTime: time(975744),
    previousTimes: Array.from({ length: 10 }, (_, i) => time(977738 + i)) };
  const signetFromMainnet = spv.BitcoinRelay.fromCheckpoint({ network: 'signet', window: 144, checkpoint: main });
  assert.equal(signetFromMainnet.network, 'signet', 'um bloco da mainnet cumpre o alvo da signet, mas não liga à cadeia da signet');
  assert.throws(() => signetFromMainnet.addHeaders([fixture.headers[1]]), (error) => error.code === 'BTC_HEADERS_INVALID');
  assert.throws(() => spv.BitcoinRelay.fromCheckpoint({ network: 'testnet3', window: 144, checkpoint }), (error) => error.code === 'BTC_UNKNOWN_NETWORK');
});

test('signet: prova Merkle real do mempool.space liga a transação ao bloco 332641', () => {
  const next = relay().addHeaders(fixture.headers.slice(1));
  const tx = spv.parseTransaction(fixture.tx.hex);
  assert.equal(tx.txid, fixture.tx.txid);
  assert.equal(next.entry(fixture.tx.blockHash).height, 332641);
  assert.equal(spv.merkleRootFromBranch(tx.txid, fixture.tx.branch, fixture.tx.index), next.entry(fixture.tx.blockHash).merkleRoot);
});

test('signet: parâmetros da conversão aceitam a rede; transação sem saída KNTC não converte', () => {
  const params = conv.normalizeParams({ schema: conv.SCHEMA, bitcoinNetwork: 'signet', checkpoint, relayWindow: 144, confirmations: 2,
    minimumSats: '10000', reserveAtomic: '100000000000000000', rate: { model: 'fixed', sndAtomicPerBtc: '1000000000000000' }, genesisAccountsRoot: '00'.repeat(32) });
  assert.equal(params.bitcoinNetwork, 'signet');
  assert.throws(() => conv.decodeConversionOutput(spv.parseTransaction(fixture.tx.hex), 'aa'.repeat(8)), (error) => error.code === 'CONVERSION_NOT_FOUND');
  assert.throws(() => conv.normalizeParams({ ...params, bitcoinNetwork: 'testnet4' }), (error) => error.code === 'CONVERSION_PARAMS_INVALID');
});
