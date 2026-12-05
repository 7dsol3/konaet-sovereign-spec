// Quatro operadores independentes numa gênese v10, para os testes: pastas, chaves e certificados
// próprios, mTLS de verdade, Bitcoin regtest e o serviço de cabeçalhos do operador 2.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { reserveFixturePorts } from './reserved-ports.mjs';
import { FakeBitcoin } from './fake-bitcoin.mjs';
import { createRelay, createRelayIdentity, loadRelayIdentity, validatorClient } from '../tools/kobtc-relay.mjs';

const require = createRequire(import.meta.url);
const { crypto: vcrypto, UNIT } = require('../chain/vlock7sin-js/src');
const { compileKoPolicy } = require('../chain/vlock7sin-js/src/koPolicy');
const { AUTHORIZED_PROFILE } = require('../chain/vlock7sin-js/src/koConsensusProfile');
const { CONVERSION_FORMAT, RESERVE_ADDRESS, HYBRID_PROFILE } = require('../chain/network/sovereign');
const { generate: generateOperatorIdentity } = require('../chain/scripts/createOperatorIdentity');
const conv = require('../chain/vlock7sin-js/src/btcConversion');
const btc = require('../tools/kobtc/bitcoin.cjs');
const { build } = require('../chain/scripts/buildIndependentGenesis');
const { start } = require('../chain/scripts/runIndependentValidator');
const spv = require('../chain/vlock7sin-js/src/bitcoinSpv');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/** Cabeçalhos reais da mainnet (fixture), servidos como uma fonte esplora: 977738..977770. */
export class MainnetFixture {
  constructor() {
    const file = path.join(ROOT, 'chain/vlock7sin-js/tests/fixtures/bitcoin-mainnet.json');
    this.H = JSON.parse(fs.readFileSync(file, 'utf8')).headers;
    this.tip = 977770;
  }
  time(height) { return spv.parseHeader(this.H[height]).time; }
  get checkpoint() {
    return { height: 977748, header: this.H[977748], periodStartTime: this.time(975744),
      previousTimes: Array.from({ length: 10 }, (_, i) => this.time(977738 + i)) };
  }
  async tipHeight() { return this.tip; }
  async headers(from, to) {
    const out = [];
    for (let height = from; height <= Math.min(to, this.tip); height += 1) {
      const h = spv.parseHeader(this.H[height]);
      out.push({ height, hash: h.hash, prevHash: h.prevHash, time: h.time, header: this.H[height] });
    }
    return out;
  }
  async txStatus() { return null; }
  async utxos() { return []; }
}

export async function eventually(check, description, timeout = 30000) {
  const until = Date.now() + timeout;
  while (Date.now() < until) { if (await check()) return; await new Promise((resolve) => setTimeout(resolve, 100)); }
  assert.fail(description);
}

export async function operators(t, rate, { production = false, opener = production } = {}) {
  const scope = production ? 'konaet-production' : 'private-testnet-no-value';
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

  // Cada operador gera a própria identidade híbrida na própria pasta e publica só a parte pública.
  const publics = Array.from({ length: 4 }, (_, index) => {
    const directory = path.join(base, `validator-${index}`); fs.mkdirSync(directory);
    return generateOperatorIdentity(directory, `validator-${index}`, scope);
  });
  const founder = vcrypto.IdentityKeypair.generate();
  const destination = vcrypto.IdentityKeypair.generate().address();
  // O serviço de cabeçalhos do operador 2 tem conta própria; com `opener`, só ela abre a rede.
  const relayDir = path.join(base, 'relay');
  const created = createRelayIdentity(relayDir);
  const bitcoin = production ? new MainnetFixture() : new FakeBitcoin();
  const reserve = 100_000_000n * 1_000_000_000n;
  const conversion = { schema: conv.SCHEMA, bitcoinNetwork: production ? 'mainnet' : 'regtest',
    checkpoint: production ? bitcoin.checkpoint : bitcoin.chain.checkpoint, relayWindow: 144,
    confirmations: production ? 6 : 2, minimumSats: '10000', reserveAtomic: reserve.toString(), rate,
    ...(opener ? { opener: created.address } : {}) };
  const roster = { scope, format: CONVERSION_FORMAT, networkId: 77991234, createdAt: '2026-12-05T00:00:00.000Z',
    contractRuntime: AUTHORIZED_PROFILE, nativePolicy: compileKoPolicy(fs.readFileSync(path.join(ROOT, 'chain/contracts-ko/SindraRuntime.ko'), 'utf8')),
    deploymentPolicy: { schema: 'konaet.contract-deployment-policy.v1', deployers: [{ address: founder.address(), maxContracts: 1 }] },
    consensusSignatureProfile: HYBRID_PROFILE,
    validators: publics.map((row, index) => ({ id: `validator-${index}`, administratorId: `operador-${index}`, publicKey: row.publicKey, publicIdentity: row.publicIdentity })),
    allocations: [{ address: founder.address(), amountAtomic: (UNIT.initialSupplyAtomic - reserve).toString() }, { address: RESERVE_ADDRESS, amountAtomic: reserve.toString() }],
    conversion };
  const genesis = build(roster);

  reservations = await reserveFixturePorts(8);
  const genesisBytes = Buffer.from(JSON.stringify(genesis)); const meshPorts = reservations.ports.slice(0, 4); const statusPorts = reservations.ports.slice(4);
  const tokens = publics.map(() => crypto.randomBytes(32).toString('hex'));
  for (let index = 0; index < 4; index += 1) {
    const directory = path.join(base, `validator-${index}`);
    ssl(['req', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=validator-${index}`, '-keyout', 'own.key', '-out', 'own.csr'], directory);
    fs.writeFileSync(path.join(directory, 'extensions.cnf'), 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\nbasicConstraints=CA:FALSE\n');
    ssl(['x509', '-req', '-in', 'own.csr', '-CA', path.join(base, 'ca.pem'), '-CAkey', path.join(base, 'ca.key'), '-set_serial', String(index + 300), '-out', 'own.pem', '-days', '1', '-extfile', 'extensions.cnf'], directory);
    fs.copyFileSync(path.join(base, 'ca.pem'), path.join(directory, 'ca.pem'));
    fs.writeFileSync(path.join(directory, 'genesis.json'), genesisBytes);
    fs.writeFileSync(path.join(directory, 'submit.token'), tokens[index]);
    const config = { schema: 'konaet.independent-validator.config.v1', scope, mutualTlsRequired: true,
      validatorId: `validator-${index}`, host: '127.0.0.1', port: meshPorts[index], statusPort: statusPorts[index],
      genesisFile: 'genesis.json', genesisSha256: crypto.createHash('sha256').update(genesisBytes).digest('hex'),
      seedFile: `validator-${index}.seed`, consensusIdentityFile: `validator-${index}.consensus.secret.json`, caFile: 'ca.pem', certificateFile: 'own.pem', tlsKeyFile: 'own.key', submitTokenFile: 'submit.token', dataDirectory: 'data',
      peers: meshPorts.flatMap((peerPort, peer) => (peer === index ? [] : [{ validatorId: `validator-${peer}`, url: `wss://127.0.0.1:${peerPort}/` }])) };
    const file = path.join(directory, 'operator.json'); fs.writeFileSync(file, JSON.stringify(config)); configs.push({ file, ...config });
    await reservations.release(meshPorts[index]); await reservations.release(statusPorts[index]);
    nodes.push(await start(file));
  }
  await eventually(() => nodes.every((node) => node.readiness().ready), 'os quatro operadores precisam ver o quórum');

  // O serviço de cabeçalhos fala só com o validador do operador 2.
  const { identity, hybrid } = loadRelayIdentity(created.seedFile, created.hybridFile);
  assert.equal(identity.address(), created.address);
  const validator = validatorClient({ url: `http://127.0.0.1:${statusPorts[2]}`, token: tokens[2] });
  const relay = createRelay({ validator, source: bitcoin, identity, hybrid });
  const wrongToken = validatorClient({ url: `http://127.0.0.1:${statusPorts[2]}`, token: tokens[1] });
  await assert.rejects(wrongToken.submit({ eventBase64: 'AA==', authorization: {}, publicIdentity: {} }), (error) => error.code === 'OPERATOR_TOKEN_REQUIRED');

  const views = () => Promise.all(statusPorts.map(async (port) => (await fetch(`http://127.0.0.1:${port}/bitcoin`)).json()));
  const sameEverywhere = async () => { const rows = await views(); return new Set(rows.map((row) => `${row.sequence}:${row.root}`)).size === 1 ? rows : null; };

  const wallet = btc.TestWallet.generate({ network: 'regtest' });
  const coins = async () => production ? [] : (await bitcoin.utxos(wallet.taprootAddress)).map((row) => ({ ...row, script: wallet.taprootScript.toString('hex') }))
    .concat((await bitcoin.utxos(wallet.address)).map((row) => ({ ...row, script: wallet.script.toString('hex') })));
  return { base, nodes, configs, statusPorts, tokens, bitcoin, relay, validator, views, sameEverywhere, wallet, coins, destination, reserve, genesis, roster, conversion, founder };
}
