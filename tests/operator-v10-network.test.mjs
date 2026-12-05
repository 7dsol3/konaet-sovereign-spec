// v10 com operadores independentes: quatro validadores separados (pastas, chaves e certificados
// próprios, mTLS de verdade), gênese v10 montada pelo roster público e o serviço de cabeçalhos
// falando só com o validador do próprio operador. A rede abre pelo Bitcoin, converte, recusa o
// que não vale, paga a janela e volta igual depois de reiniciar dois validadores.

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';
import { operators, eventually } from './operators-v10.mjs';

const require = createRequire(import.meta.url);
const { crypto: vcrypto, recoverWal, HybridPermissionedQuorum } = require('../chain/vlock7sin-js/src');
import path from 'node:path';
const conv = require('../chain/vlock7sin-js/src/btcConversion');
const btc = require('../tools/kobtc/bitcoin.cjs');
const { build } = require('../chain/scripts/buildIndependentGenesis');
const { start } = require('../chain/scripts/runIndependentValidator');

test('v10 com 4 operadores independentes: serviço de cabeçalhos abre a rede, converte e sobrevive a reinício', { timeout: 180000 }, async (t) => {
  const { base, nodes, configs, statusPorts, tokens, bitcoin, relay, validator, sameEverywhere, wallet, coins, destination, reserve, genesis, roster, conversion } = await operators(t, { model: 'fixed', sndAtomicPerBtc: (1_000_000n * 1_000_000_000n).toString() });
  void tokens;
  assert.throws(() => build({ ...roster, conversion: { ...conversion, bitcoinNetwork: 'mainnet' } }), /TEST_BITCOIN_NETWORK_ONLY/);
  assert.equal(build(JSON.parse(JSON.stringify(roster))).genesisId, genesis.genesisId, 'o mesmo roster dá a mesma gênese em qualquer máquina');
  // 1. Cabeçalhos: o Bitcoin anda e os quatro validadores guardam o mesmo.
  bitcoin.mine(3);
  await relay.tick();
  let rows = await sameEverywhere();
  assert.ok(rows, 'os quatro validadores na mesma raiz');
  assert.equal(rows[0].bitcoin.best.height, 1003);
  assert.equal(rows[0].opened, false);

  // 2. Abertura: alguém grava o carimbo com a própria carteira; o serviço só acompanha o txid.
  bitcoin.fund(wallet.taprootScript, 1_000_000n); bitcoin.mine();
  const stamp = wallet.build({ utxos: await coins(), outputs: [{ value: 0n, script: btc.stampScript(await relay.openingDigest()) }] });
  bitcoin.accept(stamp.hex); bitcoin.mine();
  relay.follow(stamp.txid, 'opening');
  await relay.tick();
  assert.equal((await validator.bitcoin()).opened, false, 'uma confirmação ainda não abre');
  bitcoin.mine();
  await relay.tick();
  rows = await sameEverywhere();
  assert.ok(rows.every((row) => row.opened === true), 'a rede abre nos quatro validadores');

  // 3. Conversão feita por outra carteira; o serviço recebe só o txid.
  const kntc = conv.outputScript(conv.encodePayload({ networkTag: rows[0].networkTag, destination }));
  const burn = wallet.build({ utxos: await coins(), outputs: [{ value: 250000n, script: kntc }] });
  bitcoin.accept(burn.hex); bitcoin.mine(2);
  relay.follow(burn.txid);
  const unrelated = bitcoin.fund(Buffer.from('0014' + '33'.repeat(20), 'hex'), 7000n); bitcoin.mine(2);
  relay.follow(unrelated);
  await relay.tick();
  assert.equal(relay.state.conversions.find((row) => row.txid === burn.txid).state, 'convertida');
  assert.equal(relay.state.conversions.find((row) => row.txid === unrelated).error, 'CONVERSION_NOT_FOUND');
  for (const port of statusPorts) {
    const account = await (await fetch(`http://127.0.0.1:${port}/account/${destination}`)).json();
    assert.equal(account.kobtcSats, '250000');
    assert.equal(account.balanceAtomic, (250000n * 10_000_000n).toString());
  }
  rows = await sameEverywhere();
  assert.ok(rows);
  assert.equal(rows[0].lots.length, 1);
  assert.equal(BigInt(rows[0].reserveAtomic), reserve - 250000n * 10_000_000n);

  // Cada fechamento gravado no WAL tem o certificado híbrido: Ed25519 + ML-DSA-65 de pelo menos 3 validadores.
  const quorum = new HybridPermissionedQuorum({ networkId: genesis.networkId, protocolVersion: genesis.protocolVersion, threshold: 3, validators: genesis.validators });
  const wal = recoverWal(path.join(base, 'validator-0/data/ledger.v7wal'), { decodeRecords: true });
  const closures = wal.frames.map((row) => row.record).filter((row) => row.certificate);
  assert.ok(closures.length >= 4);
  for (const closure of closures) {
    assert.equal(closure.certificate.signaturePolicy, 'ED25519_AND_ML_DSA_65_V1');
    assert.ok(closure.certificate.signatures.length >= 3);
    quorum.verifyCertificate(closure.certificate, closure);
  }
  const signature = closures[0].certificate.signatures[0].signature;
  assert.equal(Buffer.from(signature.ed25519Signature, 'base64').length, 64);
  assert.equal(Buffer.from(signature.mlDsa65Signature, 'base64').length, 3309, 'ML-DSA-65 de verdade em cada voto');
  const forged = JSON.parse(JSON.stringify(closures[0].certificate));
  forged.signatures[0].signature = { ...signature, mlDsa65Signature: Buffer.alloc(3309, 7).toString('base64') };
  assert.throws(() => quorum.verifyCertificate(forged, closures[0]), 'Ed25519 certa com ML-DSA-65 adulterada é recusada');

  // 4. A mesma conversão de novo não credita duas vezes.
  const replay = relay.submitBtc('KONAET_BTC_CONVERT_V1', { tx: burn.hex, blockHash: (await bitcoin.txStatus(burn.txid)).blockHash,
    branch: (await bitcoin.merkleProof(burn.txid)).branch, index: (await bitcoin.merkleProof(burn.txid)).index, destination });
  await assert.rejects(replay, (error) => error.code === 'INVALID_SIGNED_TRANSFER', 'o validador recusa na entrada');

  // 5. Dois validadores reiniciam pelo WAL e voltam com a abertura, o lote e os saldos.
  const before = (await validator.bitcoin()).root;
  await nodes[3].close(); nodes[3] = undefined; await nodes[1].close(); nodes[1] = undefined;
  nodes[1] = await start(configs[1].file); nodes[3] = await start(configs[3].file);
  await eventually(async () => { const all = await sameEverywhere(); return all && all[0].root === before && nodes.every((node) => node.readiness().ready); }, 'reinício preserva o estado da conversão');
  bitcoin.mine();
  await relay.tick();
  rows = await sameEverywhere();
  assert.ok(rows && rows[0].bitcoin.best.height === bitcoin.chain.tip.height && rows.every((row) => row.opened));
});

test('v10 com taxa por janela: o preço do SND sai do BTC queimado e cada lote recebe a sua parte', { timeout: 180000 }, async (t) => {
  const { bitcoin, relay, validator, sameEverywhere, wallet, coins, destination, reserve, statusPorts } = await operators(t, { model: 'window', startHeight: 1001, endHeight: 1010 });
  const other = vcrypto.IdentityKeypair.generate().address();
  bitcoin.mine(2); bitcoin.fund(wallet.taprootScript, 2_000_000n); bitcoin.mine();
  await relay.tick();
  const stamp = wallet.build({ utxos: await coins(), outputs: [{ value: 0n, script: btc.stampScript(await relay.openingDigest()) }] });
  bitcoin.accept(stamp.hex); bitcoin.mine(2); relay.follow(stamp.txid, 'opening');
  await relay.tick();
  let rows = await sameEverywhere();
  assert.ok(rows.every((row) => row.opened));
  const tag = rows[0].networkTag;
  // Duas pessoas queimam valores diferentes dentro da janela.
  const burnA = wallet.build({ utxos: await coins(), outputs: [{ value: 300000n, script: conv.outputScript(conv.encodePayload({ networkTag: tag, destination })) }] });
  bitcoin.accept(burnA.hex);
  const burnB = wallet.build({ utxos: (await coins()).filter((row) => !burnA.inputs.includes(`${row.txid}:${row.vout}`)), outputs: [{ value: 100000n, script: conv.outputScript(conv.encodePayload({ networkTag: tag, destination: other })) }] });
  bitcoin.accept(burnB.hex); bitcoin.mine(2);
  assert.ok(bitcoin.chain.tip.height <= 1010, 'as duas conversões caem dentro da janela');
  relay.follow(burnA.txid); relay.follow(burnB.txid);
  await relay.tick();
  rows = await sameEverywhere();
  assert.equal(rows[0].rate.model, 'window');
  assert.equal(rows[0].rate.windowSats, '400000');
  assert.equal(rows[0].rate.satsPerSnd, '0.00400000', '400.000 sats ÷ 100.000.000 SND');
  assert.equal(rows[0].rate.claimable, false);
  assert.ok(rows[0].lots.every((lot) => lot.claimed === false), 'na janela o SND ainda não saiu');
  // A janela fecha: o observador passa de endHeight + relayWindow e o serviço paga os lotes.
  bitcoin.mine(1010 + 144 + 1 - bitcoin.chain.tip.height);
  await relay.tick();
  rows = await sameEverywhere();
  assert.ok(rows, 'os quatro validadores na mesma raiz');
  assert.equal(rows[0].rate.claimable, true);
  assert.ok(rows[0].lots.every((lot) => lot.claimed === true));
  const balance = async (address) => (await (await fetch(`http://127.0.0.1:${statusPorts[1]}/account/${address}`)).json()).balanceAtomic;
  assert.equal(await balance(destination), ((reserve * 3n) / 4n).toString(), '3/4 da reserva para quem queimou 300.000 sats');
  assert.equal(await balance(other), (reserve / 4n).toString(), '1/4 para quem queimou 100.000');
  assert.equal(rows[0].reserveAtomic, '0');
  void validator;
});
