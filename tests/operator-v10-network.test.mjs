// v10 com operadores independentes: quatro validadores separados (pastas, chaves e certificados
// próprios, mTLS de verdade), gênese v10 montada pelo roster público e o serviço de cabeçalhos
// falando só com o validador do próprio operador. A rede abre pelo Bitcoin, converte, recusa o
// que não vale e volta igual depois de reiniciar dois validadores.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { reserveFixturePorts } from './reserved-ports.mjs';
import { FakeBitcoin } from './fake-bitcoin.mjs';
import { createRelay, createRelayIdentity, loadRelayIdentity, validatorClient } from '../tools/kobtc-relay.mjs';

const require = createRequire(import.meta.url);
const { crypto: vcrypto, UNIT } = require('../chain/vlock7sin-js/src');
const { compileKoPolicy } = require('../chain/vlock7sin-js/src/koPolicy');
const { AUTHORIZED_PROFILE } = require('../chain/vlock7sin-js/src/koConsensusProfile');
const { CONVERSION_FORMAT, RESERVE_ADDRESS } = require('../chain/network/sovereign');
const conv = require('../chain/vlock7sin-js/src/btcConversion');
const btc = require('../tools/kobtc/bitcoin.cjs');
const { build } = require('../chain/scripts/buildIndependentGenesis');
const { start } = require('../chain/scripts/runIndependentValidator');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

async function eventually(check, description, timeout = 30000) {
  const until = Date.now() + timeout;
  while (Date.now() < until) { if (await check()) return; await new Promise((resolve) => setTimeout(resolve, 100)); }
  assert.fail(description);
}

async function operators(t, rate) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'konaet-v10-operators-'));
  const nodes = []; const configs = []; let reservations;
  t.after(async () => {
    await Promise.all(nodes.map((node) => node?.close()));
    if (reservations) await reservations.close();
    assert.match(path.basename(base), /^konaet-v10-operators-/);
    fs.rmSync(base, { recursive: true, force: true });
  });
  const openssl = ['openssl', ...(process.env.ProgramFiles ? [path.join(process.env.ProgramFiles, 'Git', 'usr', 'bin', 'openssl.exe')] : [])]
    .find((candidate) => spawnSync(candidate, ['version'], { windowsHide: true, encoding: 'utf8' }).status === 0);
  assert.ok(openssl, 'OpenSSL is required for the real mTLS integration test');
  const ssl = (args, cwd = base) => {
    const result = spawnSync(openssl, args, { cwd, encoding: 'utf8', windowsHide: true, timeout: 15000 });
    assert.equal(result.status, 0, result.stderr);
  };
  ssl(['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=KonaetV10TestCA', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '1', '-addext', 'basicConstraints=critical,CA:TRUE']);

  // Cada operador gera a própria chave na própria pasta e publica só a chave pública.
  const identities = Array.from({ length: 4 }, (_, index) => {
    const directory = path.join(base, `validator-${index}`); fs.mkdirSync(directory);
    const seed = crypto.randomBytes(32); const identity = vcrypto.IdentityKeypair.fromSeed(seed);
    fs.writeFileSync(path.join(directory, 'own.seed'), seed.toString('hex')); seed.fill(0);
    return identity;
  });
  const founder = vcrypto.IdentityKeypair.generate();
  const destination = vcrypto.IdentityKeypair.generate().address();
  const bitcoin = new FakeBitcoin();
  const reserve = 100_000_000n * 1_000_000_000n;
  const conversion = { schema: conv.SCHEMA, bitcoinNetwork: 'regtest', checkpoint: bitcoin.chain.checkpoint, relayWindow: 144,
    confirmations: 2, minimumSats: '10000', reserveAtomic: reserve.toString(), rate };
  const roster = { scope: 'private-testnet-no-value', format: CONVERSION_FORMAT, networkId: 77991234, createdAt: '2026-12-05T00:00:00.000Z',
    contractRuntime: AUTHORIZED_PROFILE, nativePolicy: compileKoPolicy(fs.readFileSync(path.join(ROOT, 'chain/contracts-ko/SindraRuntime.ko'), 'utf8')),
    deploymentPolicy: { schema: 'konaet.contract-deployment-policy.v1', deployers: [{ address: founder.address(), maxContracts: 1 }] },
    validators: identities.map((identity, index) => ({ id: `validator-${index}`, administratorId: `operador-${index}`, publicKey: identity.publicBytes().toString('hex') })),
    allocations: [{ address: founder.address(), amountAtomic: (UNIT.initialSupplyAtomic - reserve).toString() }, { address: RESERVE_ADDRESS, amountAtomic: reserve.toString() }],
    conversion };
  const genesis = build(roster);

  reservations = await reserveFixturePorts(8);
  const genesisBytes = Buffer.from(JSON.stringify(genesis)); const meshPorts = reservations.ports.slice(0, 4); const statusPorts = reservations.ports.slice(4);
  const tokens = identities.map(() => crypto.randomBytes(32).toString('hex'));
  for (let index = 0; index < 4; index += 1) {
    const directory = path.join(base, `validator-${index}`);
    ssl(['req', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=validator-${index}`, '-keyout', 'own.key', '-out', 'own.csr'], directory);
    fs.writeFileSync(path.join(directory, 'extensions.cnf'), 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=CA:FALSE\n');
    ssl(['x509', '-req', '-in', 'own.csr', '-CA', path.join(base, 'ca.pem'), '-CAkey', path.join(base, 'ca.key'), '-set_serial', String(index + 300), '-out', 'own.pem', '-days', '1', '-extfile', 'extensions.cnf'], directory);
    fs.copyFileSync(path.join(base, 'ca.pem'), path.join(directory, 'ca.pem'));
    fs.writeFileSync(path.join(directory, 'genesis.json'), genesisBytes);
    fs.writeFileSync(path.join(directory, 'submit.token'), tokens[index]);
    const config = { schema: 'konaet.independent-validator.config.v1', scope: 'private-testnet-no-value', mutualTlsRequired: true,
      validatorId: `validator-${index}`, host: '127.0.0.1', port: meshPorts[index], statusPort: statusPorts[index],
      genesisFile: 'genesis.json', genesisSha256: crypto.createHash('sha256').update(genesisBytes).digest('hex'),
      seedFile: 'own.seed', caFile: 'ca.pem', certificateFile: 'own.pem', tlsKeyFile: 'own.key', submitTokenFile: 'submit.token', dataDirectory: 'data',
      peers: meshPorts.flatMap((peerPort, peer) => (peer === index ? [] : [{ validatorId: `validator-${peer}`, url: `wss://127.0.0.1:${peerPort}/` }])) };
    const file = path.join(directory, 'operator.json'); fs.writeFileSync(file, JSON.stringify(config)); configs.push({ file, ...config });
    await reservations.release(meshPorts[index]); await reservations.release(statusPorts[index]);
    nodes.push(await start(file));
  }
  await eventually(() => nodes.every((node) => node.readiness().ready), 'os quatro operadores precisam ver o quórum');

  // O serviço de cabeçalhos do operador 2 tem conta própria e fala só com o validador dele.
  const relayDir = path.join(base, 'relay');
  const created = createRelayIdentity(relayDir);
  const { identity, hybrid } = loadRelayIdentity(created.seedFile, created.hybridFile);
  assert.equal(identity.address(), created.address);
  const validator = validatorClient({ url: `http://127.0.0.1:${statusPorts[2]}`, token: tokens[2] });
  const relay = createRelay({ validator, source: bitcoin, identity, hybrid });
  const wrongToken = validatorClient({ url: `http://127.0.0.1:${statusPorts[2]}`, token: tokens[1] });
  await assert.rejects(wrongToken.submit({ eventBase64: 'AA==', authorization: {}, publicIdentity: {} }), (error) => error.code === 'OPERATOR_TOKEN_REQUIRED');

  const views = () => Promise.all(statusPorts.map(async (port) => (await fetch(`http://127.0.0.1:${port}/bitcoin`)).json()));
  const sameEverywhere = async () => { const rows = await views(); return new Set(rows.map((row) => `${row.sequence}:${row.root}`)).size === 1 ? rows : null; };

  const wallet = btc.TestWallet.generate({ network: 'regtest' });
  const coins = async () => (await bitcoin.utxos(wallet.taprootAddress)).map((row) => ({ ...row, script: wallet.taprootScript.toString('hex') }))
    .concat((await bitcoin.utxos(wallet.address)).map((row) => ({ ...row, script: wallet.script.toString('hex') })));
  return { base, nodes, configs, statusPorts, tokens, bitcoin, relay, validator, views, sameEverywhere, wallet, coins, destination, reserve, genesis, roster, conversion };
}

test('v10 com 4 operadores independentes: serviço de cabeçalhos abre a rede, converte e sobrevive a reinício', { timeout: 180000 }, async (t) => {
  const { nodes, configs, statusPorts, tokens, bitcoin, relay, validator, sameEverywhere, wallet, coins, destination, reserve, genesis, roster, conversion } = await operators(t, { model: 'fixed', sndAtomicPerBtc: (1_000_000n * 1_000_000_000n).toString() });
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
