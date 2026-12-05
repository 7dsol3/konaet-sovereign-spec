// KoBTC na signet: carteira de teste (vetores oficiais), prova de abertura, leitura do esplora,
// envio P2P contra um nó falso e o fluxo completo contra uma cadeia regtest: fundos, abertura
// pelo Bitcoin, conversão, créditos de KoBTC e SND e reinício com o estado preservado.

import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { startKobtc } from '../tools/kobtc-signet.mjs';

const require = createRequire(import.meta.url);
const btc = require('../tools/kobtc/bitcoin.cjs');
const spv = require('../chain/vlock7sin-js/src/bitcoinSpv');
const ots = require('../chain/vlock7sin-js/src/otsProof');
const R = require('../chain/vlock7sin-js/tests/helpers/bitcoinRegtest');
const signet = require('../chain/vlock7sin-js/tests/fixtures/bitcoin-signet.json');

function directory(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'konaet-kobtc-'));
  t.after(() => { assert.match(path.basename(base), /^konaet-kobtc-/); fs.rmSync(base, { recursive: true, force: true }); });
  return base;
}

test('carteira: RIPEMD-160, bech32 (BIP173) e sighash P2WPKH (BIP143) batem com os vetores oficiais', () => {
  assert.equal(btc.ripemd160js(Buffer.from('abc')).toString('hex'), '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc');
  const big = crypto.randomBytes(1000);
  assert.deepEqual(btc.ripemd160js(big), btc.ripemd160(big));
  const pub = Buffer.from('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', 'hex');
  assert.equal(btc.segwitAddress('tb', btc.hash160(pub)), 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx');
  assert.equal(btc.decodeSegwitAddress('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx').program.toString('hex'), '751e76e8199196d454941c45d1b3a323f1433bd6');
  assert.throws(() => btc.decodeSegwitAddress('tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsy'), (error) => error.code === 'BECH32_INVALID');
  const wallet = btc.TestWallet.fromSecret('619c335025c7f4012e556c2a58b2506e30b8511b53ade95ea316fd8c3286feb9');
  assert.equal(wallet.pubkeyHash.toString('hex'), '1d0f172a0ecb48aee1be1f2687d2963ae33f71a1');
  const rev = (hex) => Buffer.from(hex, 'hex').reverse().toString('hex');
  const tx = { version: 1, locktime: 17,
    inputs: [{ txid: rev('fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f'), vout: 0, sequence: 0xffffffee },
      { txid: rev('ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a'), vout: 1, sequence: 0xffffffff }],
    outputs: [{ value: 112340000n, script: Buffer.from('76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac', 'hex') },
      { value: 223450000n, script: Buffer.from('76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac', 'hex') }] };
  assert.equal(btc.sighashP2wpkh(tx, 1, wallet.pubkeyHash, 600000000n).toString('hex'), 'c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670');
  assert.throws(() => btc.TestWallet.generate({ network: 'mainnet' }), (error) => error.code === 'TEST_NETWORK_ONLY');
});

test('carteira Taproot: Schnorr BIP340 (vetores oficiais), endereço bech32m e gasto misto conferido', () => {
  const vectors = [
    ['0000000000000000000000000000000000000000000000000000000000000003', 'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9', '00'.repeat(32), '00'.repeat(32),
      'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0'],
    ['b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef', 'dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659', '00'.repeat(31) + '01',
      '243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89',
      '6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a'],
  ];
  for (const [secret, publicKey, aux, message, signature] of vectors) {
    const signed = btc.schnorrSign(Buffer.from(message, 'hex'), Buffer.from(secret, 'hex'), Buffer.from(aux, 'hex'));
    assert.equal(signed.toString('hex'), signature);
    assert.equal(btc.schnorrVerify(Buffer.from(message, 'hex'), Buffer.from(publicKey, 'hex'), signed), true);
    signed[63] ^= 1;
    assert.equal(btc.schnorrVerify(Buffer.from(message, 'hex'), Buffer.from(publicKey, 'hex'), signed), false);
  }
  const wallet = btc.TestWallet.fromSecret('11'.repeat(32));
  assert.equal(wallet.taprootAddress, 'tb1p9fjtrm3nwhemkjek0wxtswz2glmneu33w9lcylrvd7alttk0psmqds9pcj', 'endereço conferido com a biblioteca embit');
  assert.deepEqual(btc.scriptForAddress(wallet.taprootAddress), wallet.taprootScript);
  assert.equal(btc.decodeSegwitAddress(wallet.taprootAddress).version, 1);
  const utxos = [{ txid: 'aa'.repeat(32), vout: 0, value: 2500000n, script: wallet.taprootScript.toString('hex') }, { txid: 'bb'.repeat(32), vout: 3, value: 40000n, script: wallet.script.toString('hex') }];
  const built = wallet.build({ utxos, outputs: [{ value: 2510000n, script: Buffer.from('6a024b4e', 'hex') }] });
  const parsed = spv.parseTransaction(built.hex);
  const tx = { version: 2, locktime: 0, inputs: [{ txid: 'aa'.repeat(32), vout: 0, sequence: 0xfffffffd }, { txid: 'bb'.repeat(32), vout: 3, sequence: 0xfffffffd }],
    outputs: parsed.outputs.map((row) => ({ value: row.value, script: row.script })) };
  const raw = Buffer.from(built.hex, 'hex');
  const witnessStart = 4 + 2 + parsed.strippedSize - 8;
  assert.equal(raw[witnessStart], 1, 'Taproot: um item na testemunha');
  assert.equal(raw[witnessStart + 1], 64, 'assinatura Schnorr de 64 bytes (SIGHASH_DEFAULT)');
  const sighash = btc.sighashTaproot(tx, 0, utxos.map((row) => ({ value: row.value, script: Buffer.from(row.script, 'hex') })));
  assert.equal(btc.schnorrVerify(sighash, wallet.taprootScript.subarray(2), raw.subarray(witnessStart + 2, witnessStart + 66)), true);
  assert.throws(() => wallet.build({ utxos: [{ ...utxos[0], script: '5120' + '00'.repeat(32) }], outputs: [{ value: 1000n, script: Buffer.from('6a', 'hex') }] }), (error) => error.code === 'TX_INVALID');
});

test('carteira: a transação de conversão sai assinada (S baixo) e queima o valor na saída KNTC', () => {
  const wallet = btc.TestWallet.generate();
  assert.match(wallet.address, /^tb1q[02-9ac-hj-np-z]{38}$/);
  const utxos = [{ txid: 'ab'.repeat(32), vout: 1, value: 50000n }, { txid: 'cd'.repeat(32), vout: 0, value: 300000n }];
  const kntc = Buffer.concat([Buffer.from([0x6a, 0x04]), Buffer.from('KNTC')]);
  const built = wallet.build({ utxos, outputs: [{ value: 120000n, script: kntc }], feeRate: 2 });
  assert.equal(built.burns, true);
  const parsed = spv.parseTransaction(built.hex);
  assert.equal(parsed.txid, built.txid);
  assert.equal(parsed.outputs[0].value, 120000n);
  assert.equal(parsed.outputs[1].value, built.change);
  assert.equal(300000n - 120000n - built.fee, built.change, 'só a maior moeda basta');
  assert.equal(btc.strippedTransaction(built.hex).length / 2, parsed.strippedSize);
  // Confere a assinatura pela pré-imagem BIP143, como um nó faria.
  const raw = Buffer.from(built.hex, 'hex');
  const witnessStart = 4 + 2 + parsed.strippedSize - 8; // versão + marcador + corpo sem versão e locktime
  const sigLength = raw[witnessStart + 1];
  const der = raw.subarray(witnessStart + 2, witnessStart + 2 + sigLength - 1);
  assert.equal(raw[witnessStart + 1 + sigLength], 0x01, 'SIGHASH_ALL');
  const tx = { version: 2, locktime: 0, inputs: [{ txid: 'cd'.repeat(32), vout: 0, sequence: 0xfffffffd }], outputs: parsed.outputs.map((row) => ({ value: row.value, script: row.script })) };
  const preimage = btc.bip143Preimage(tx, 0, wallet.pubkeyHash, 300000n);
  const publicKey = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('3036301006072a8648ce3d020106052b8104000a032200', 'hex'), wallet.publicKey]), format: 'der', type: 'spki' });
  assert.equal(crypto.verify('sha256', btc.sha256(preimage), { key: publicKey, dsaEncoding: 'der' }, der), true);
  const sLength = der[5 + der[3]];
  const s = BigInt(`0x${der.subarray(6 + der[3], 6 + der[3] + sLength).toString('hex')}`);
  assert.ok(s <= 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n, 'S baixo');
  assert.throws(() => wallet.build({ utxos: [utxos[0]], outputs: [{ value: 120000n, script: kntc }] }), (error) => error.code === 'INSUFFICIENT_FUNDS');
});

test('abertura: a prova .ots montada a partir de uma transação com testemunha leva ao bloco', () => {
  const chain = new R.RegtestChain();
  const wallet = btc.TestWallet.generate({ network: 'regtest' });
  const digest = crypto.randomBytes(32);
  const stamp = wallet.build({ utxos: [{ txid: 'ef'.repeat(32), vout: 0, value: 100000n }], outputs: [{ value: 0n, script: btc.stampScript(digest) }] });
  assert.equal(stamp.burns, false);
  const block = chain.next({ txs: [stamp.hex] });
  const proof = btc.openingProof({ digest, txHex: stamp.hex, branch: block.branches[1], index: 1, height: block.height });
  const read = ots.readProof(Buffer.from(proof, 'hex'));
  const attestation = read.attestations.find((row) => row.kind === 'bitcoin');
  assert.equal(attestation.height, block.height);
  assert.equal(ots.attestedMerkleRoot(attestation), spv.parseHeader(block.header).merkleRoot);
  assert.throws(() => btc.openingProof({ digest: crypto.randomBytes(32), txHex: stamp.hex, branch: block.branches[1], index: 1, height: block.height }), (error) => error.code === 'OPENING_PROOF_INVALID');
});

test('esplora: cabeçalhos reconstruídos pelo hash, bloco de partida com o início do período', async () => {
  const rows = new Map(signet.headers.map((hex, i) => {
    const h = spv.parseHeader(hex); const height = 332630 + i;
    return [height, { id: h.hash, height, version: Buffer.from(hex, 'hex').readUInt32LE(0), timestamp: h.time, bits: h.bits,
      nonce: Buffer.from(hex, 'hex').readUInt32LE(76), merkle_root: h.merkleRoot, previousblockhash: h.prevHash }];
  }));
  const fetchImpl = async (url) => {
    const at = url.indexOf('/blocks/');
    const start = Number(url.slice(at + 8));
    const body = Array.from({ length: 10 }, (_, i) => rows.get(start - i)).filter(Boolean);
    return { ok: true, status: 200, json: async () => body, text: async () => JSON.stringify(body) };
  };
  const source = new btc.EsploraSource({ base: 'https://example.invalid/api', fetchImpl });
  const headers = await source.headers(332635, 332645);
  assert.deepEqual(headers.map((row) => row.header), signet.headers.slice(5));
  const checkpoint = await source.checkpoint(332640);
  assert.equal(checkpoint.periodStartTime, rows.get(332640).timestamp, 'o bloco de ajuste começa o próprio período');
  assert.deepEqual(checkpoint.previousTimes, Array.from({ length: 10 }, (_, i) => rows.get(332630 + i).timestamp));
  spv.BitcoinRelay.fromCheckpoint({ network: 'signet', window: 144, checkpoint }).addHeaders(signet.headers.slice(11));
  const broken = { ...rows.get(332641), nonce: 1 };
  assert.throws(() => btc.headerFromEsplora(broken), (error) => error.code === 'SOURCE_INVALID');
});

test('envio P2P: aperto de mão, transação e ping/pong com um nó da signet', async (t) => {
  const tx = btc.TestWallet.generate().build({ utxos: [{ txid: '11'.repeat(32), vout: 0, value: 90000n }], outputs: [{ value: 20000n, script: Buffer.from('6a024b4e', 'hex') }] });
  const received = [];
  const server = net.createServer((socket) => {
    let buffer = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 24 && buffer.length >= 24 + buffer.readUInt32LE(16)) {
        const length = buffer.readUInt32LE(16);
        assert.equal(buffer.subarray(0, 4).toString('hex'), '0a03cf40');
        const command = buffer.subarray(4, 16).toString('ascii').replace(/\0+$/, '');
        const payload = buffer.subarray(24, 24 + length);
        assert.deepEqual(buffer.subarray(20, 24), btc.sha256d(payload).subarray(0, 4));
        buffer = buffer.subarray(24 + length);
        received.push(command);
        if (command === 'version') { socket.write(btc.p2pMessage('0a03cf40', 'version', payload)); socket.write(btc.p2pMessage('0a03cf40', 'verack')); }
        if (command === 'tx') assert.equal(payload.toString('hex'), tx.hex);
        if (command === 'ping') socket.write(btc.p2pMessage('0a03cf40', 'pong', payload));
      }
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const result = await btc.broadcastP2P(tx.hex, { network: { ...btc.SIGNET, seeds: [], port: server.address().port }, peers: ['127.0.0.1'], want: 1 });
  assert.deepEqual(result.delivered, ['127.0.0.1']);
  assert.deepEqual(received, ['version', 'verack', 'tx', 'ping']);
  await assert.rejects(btc.broadcastP2P(tx.hex, { network: { ...btc.SIGNET, seeds: [] }, peers: [] }), (error) => error.code === 'NO_PEERS');
});

/** Bitcoin de mentira para o fluxo completo: cadeia regtest, mempool, moedas e provas Merkle. */
class FakeBitcoin {
  constructor() {
    this.chain = new R.RegtestChain();
    this.byHeight = new Map([[this.chain.checkpoint.height, this.chain.blocks[0]]]);
    this.mempool = []; this.txs = new Map(); this.coins = new Map(); this.sent = [];
  }

  accept(hex) {
    const tx = spv.parseTransaction(hex);
    for (const input of tx.inputs) this.coins.delete(`${input.prevTxid}:${input.prevVout}`);
    for (const output of tx.outputs) if (output.script[0] !== 0x6a) this.coins.set(`${tx.txid}:${output.index}`, { txid: tx.txid, vout: output.index, value: output.value, script: output.script.toString('hex'), confirmed: false });
    this.mempool.push(hex); this.txs.set(tx.txid, { hex, block: null, index: null });
    return tx.txid;
  }

  fund(script, value) { return this.accept(R.transaction([{ value, script }])); }

  mine(count = 1) {
    for (let i = 0; i < count; i += 1) {
      const txs = this.mempool.splice(0);
      const block = this.chain.next({ txs });
      this.byHeight.set(block.height, block);
      block.txids.forEach((txid, index) => { const row = this.txs.get(txid); if (row) { row.block = block; row.index = index; } });
      for (const coin of this.coins.values()) if (this.txs.get(coin.txid)?.block) coin.confirmed = true;
    }
  }

  async tipHeight() { return this.chain.tip.height; }

  async headers(from, to) {
    const out = [];
    for (let height = from; height <= to; height += 1) {
      const block = this.byHeight.get(height); const h = spv.parseHeader(block.header);
      out.push({ height, hash: h.hash, prevHash: h.prevHash, time: h.time, header: block.header });
    }
    return out;
  }

  async checkpoint() { return this.chain.checkpoint; }

  async utxos(address) {
    const script = btc.scriptForAddress(address).toString('hex');
    return [...this.coins.values()].filter((coin) => coin.script === script).map(({ script: _, ...coin }) => coin);
  }

  async txHex(txid) { return this.txs.get(txid)?.hex ?? null; }

  async txStatus(txid) {
    const row = this.txs.get(txid);
    if (!row) return null;
    return row.block ? { confirmed: true, blockHash: row.block.hash, height: row.block.height } : { confirmed: false, blockHash: null, height: null };
  }

  async merkleProof(txid) { const row = this.txs.get(txid); return { index: row.index, branch: row.block.branches[row.index], height: row.block.height }; }

  async broadcast(tx) { this.sent.push(tx); this.accept(tx.hex); return { delivered: ['regtest'] }; }
}

test('KoBTC de ponta a ponta: fundos, abertura pelo Bitcoin, conversão em KoBTC e SND e reinício', { timeout: 180_000 }, async (t) => {
  const dir = directory(t);
  const fake = new FakeBitcoin();
  const options = { directory: dir, network: 'regtest', source: fake, broadcast: (tx) => fake.broadcast(tx), autoLoop: false, checkpointHeight: 1000 };
  let app = await startKobtc(options);
  t.after(() => app.close());

  await app.tick();
  let state = await app.estado();
  assert.equal(state.opening.state, 'aguardando-fundos');
  assert.equal(state.monetaryValue, false);
  assert.equal(state.network.converged, true);
  await assert.rejects(app.convert({ sats: '150000' }), (error) => error.code === 'OPENING_REQUIRED');

  // 1. Fundos de teste chegam à carteira.
  fake.fund(app.wallet.taprootScript, 2_000_000n); // a torneira paga em Taproot
  fake.mine();
  await app.tick();
  state = await app.estado();
  assert.equal(state.bitcoin.stored.height, 1001);
  assert.equal(state.opening.state, 'enviada');
  assert.equal(fake.sent.length, 1);
  assert.equal(fake.sent[0].burns, false, 'o carimbo de abertura não queima valor');

  // 2. O carimbo confirma e a rede abre pelo bloco do Bitcoin.
  fake.mine();
  await app.tick();
  state = await app.estado();
  assert.match(state.opening.state, /^no bloco 1002 \(1\/2/);
  assert.equal(state.opened, false);
  fake.mine();
  await app.tick();
  state = await app.estado();
  assert.equal(state.opened, true);
  assert.equal(state.opening.block.height, 1002);

  // 3. Conversão: 150.000 sats queimados na saída KNTC da sua conta.
  await assert.rejects(app.convert({ sats: '9999' }), (error) => error.code === 'CONVERSION_BELOW_MINIMUM');
  const sent = await app.convert({ sats: '150000' });
  assert.equal(fake.sent.at(-1).burns, true);
  fake.mine();
  await app.tick();
  state = await app.estado();
  assert.equal(state.account.kobtcSats, '0', 'uma confirmação ainda não basta');
  fake.mine();
  await app.tick();
  state = await app.estado();
  assert.equal(state.account.kobtcSats, '150000');
  assert.equal(state.account.sndAtomic, (150000n * 10_000_000n).toString(), '1 BTC de teste = 1.000.000 SND');
  assert.equal(state.lots.length, 1);
  assert.equal(state.lots[0].outpoint, `${sent.txid}:0`);
  assert.equal(state.conversions[0].state, 'convertida');
  assert.equal(BigInt(state.reserveAtomic), 100_000_000n * 1_000_000_000n - 150000n * 10_000_000n);

  // 4. Transação acompanhada sem saída KNTC é recusada, sem crédito.
  const other = fake.fund(Buffer.from('0014' + '22'.repeat(20), 'hex'), 5000n);
  fake.mine(2);
  app.follow(other);
  await app.tick();
  state = await app.estado();
  const refused = state.conversions.find((row) => row.txid === other);
  assert.equal(refused.state, 'recusada');
  assert.equal(refused.error, 'CONVERSION_NOT_FOUND');
  assert.equal(state.account.kobtcSats, '150000');

  // 5. A página local exige a sessão para escrever.
  const page = await fetch(`${app.url}/api/estado`);
  assert.equal(page.status, 200);
  const blocked = await fetch(`${app.url}/api/converter`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"sats":"20000"}' });
  assert.equal(blocked.status, 403);
  const html = await (await fetch(`${app.url}/`)).text();
  const token = html.match(/name="konaet-token" content="([0-9a-f]{64})"/)[1];
  const viaPage = await fetch(`${app.url}/api/converter`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Konaet-Token': token }, body: '{"sats":"20000"}' });
  assert.equal(viaPage.status, 200);
  assert.ok(fs.existsSync(path.join(dir, 'estado.json')));

  // 6. Reinício: a rede volta pelo WAL com a abertura, os lotes e os saldos.
  const sequence = state.network.sequence;
  await app.close();
  app = await startKobtc(options);
  state = await app.estado();
  assert.equal(state.network.sequence, sequence);
  assert.equal(state.opened, true);
  assert.equal(state.account.kobtcSats, '150000');
  fake.mine(2);
  await app.tick();
  state = await app.estado();
  assert.equal(state.account.kobtcSats, '170000', 'a conversão feita pela página também entrou');
});
