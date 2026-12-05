// Carteira v10 de ponta a ponta: quatro operadores independentes com mTLS, gateway público na
// frente do operador 0 e a carteira local (senha, chaves cifradas, assinatura híbrida) enviando
// SND para uma conta v7 e para uma Conta Merkle.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import test from 'node:test';
import { operators, eventually } from './operators-v10.mjs';
import { startGateway } from '../tools/operator-gateway.mjs';
import { startCarteira } from '../tools/carteira.mjs';

const require = createRequire(import.meta.url);
const { crypto: vcrypto } = require('../chain/vlock7sin-js/src');
const { HybridIdentity } = require('../chain/vlock7sin-js/src/hybridCrypto');
const { createMerkleAccount, hybridLeaf } = require('../chain/vlock7sin-js/src/merkleAccount');
const lib = require('../tools/carteira/lib.cjs');

test('carteira: valores em SND com 9 casas', () => {
  assert.equal(lib.parseSnd('250'), 250_000_000_000n);
  assert.equal(lib.parseSnd('0,5'), 500_000_000n);
  assert.equal(lib.parseSnd('1.000000001'), 1_000_000_001n);
  for (const bad of ['0', '-1', '1.0000000001', 'abc', '']) assert.throws(() => lib.parseSnd(bad), (error) => error.code === 'AMOUNT_INVALID');
  assert.equal(lib.formatSnd(250_500_000_000n), '250.5');
  assert.throws(() => lib.gatewayClient('http://203.0.113.9:8080'), (error) => error.code === 'GATEWAY_INVALID');
});

test('carteira v10 pelo gateway: conta cifrada, recebe do fundador, envia para v7 e Conta Merkle', { timeout: 240000 }, async (t) => {
  const ops = await operators(t, { model: 'fixed', sndAtomicPerBtc: (1_000_000n * 1_000_000_000n).toString() });
  const gateway = await startGateway({ upstream: `http://127.0.0.1:${ops.statusPorts[0]}`, submitToken: ops.tokens[0], allowSubmissions: true });
  t.after(() => gateway.close());
  const api = lib.gatewayClient(gateway.url);
  const dir = path.join(ops.base, 'carteira-a');
  let wallet = await startCarteira({ directory: dir, gateway: gateway.url });
  t.after(() => wallet.close());
  const session = async () => (await (await fetch(`${wallet.url}/`)).text()).match(/name="konaet-token" content="([0-9a-f]{64})"/)[1];
  let token = await session();
  const call = async (route, body) => {
    const response = await fetch(`${wallet.url}${route}`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Konaet-Token': token }, body: JSON.stringify(body ?? {}) });
    return { status: response.status, body: await response.json() };
  };
  const sameSequence = async (sequence) => eventually(async () => {
    const rows = await Promise.all(ops.statusPorts.map(async (port) => (await fetch(`http://127.0.0.1:${port}/status`)).json()));
    return rows.every((row) => row.sequence === sequence) && new Set(rows.map((row) => row.root)).size === 1;
  }, `os quatro validadores no fechamento ${sequence}`);

  // 1. Conta nova, cifrada com a senha.
  assert.equal((await call('/api/criar', { senha: 'curta' })).body.code, 'WEAK_PASSWORD');
  const created = await call('/api/criar', { senha: 'senha-forte-123' });
  assert.equal(created.status, 200);
  const me = created.body.conta;
  assert.match(me, /^v7[a-z2-7]{32}$/);
  const stored = fs.readFileSync(path.join(dir, 'conta.json'), 'utf8');
  assert.equal(JSON.parse(stored).schema, lib.KEYSTORE);
  assert.ok(!/"seed"|mlDsa65|BEGIN/.test(stored), 'nada das chaves em texto puro no arquivo');
  assert.equal((await call('/api/criar', { senha: 'senha-forte-123' })).body.code, 'KEYSTORE_EXISTS');

  // 2. O fundador manda 1.000 SND para a carteira (também com a assinatura híbrida).
  const founderHybrid = new HybridIdentity({ ed25519PrivateKey: ops.founder.privateKeyObject(),
    mlDsa65PrivateKey: crypto.generateKeyPairSync('ml-dsa-65').privateKey, mlKem768PrivateKey: crypto.generateKeyPairSync('ml-kem-768').privateKey });
  const [genesis, status, founderAccount] = await Promise.all([api.genesis(), api.status(), api.account(ops.founder.address())]);
  const gift = lib.buildEnvelope({ identity: ops.founder, hybrid: founderHybrid, genesis, status, account: founderAccount, to: me, amountAtomic: lib.parseSnd('1000') });
  await api.submit(gift);
  await sameSequence('1');
  let state = await wallet.estado();
  assert.equal(state.saldo.snd, '1000');
  assert.equal(state.desbloqueada, true);
  assert.equal(state.rede.validadores, 4);

  // 3. Bloqueada não envia; senha errada não abre.
  await call('/api/bloquear');
  assert.equal((await call('/api/enviar', { para: ops.destination, valor: '1' })).body.code, 'LOCKED');
  assert.equal((await call('/api/desbloquear', { senha: 'senha-errada-000' })).body.code, 'WRONG_PASSWORD');
  assert.equal((await call('/api/desbloquear', { senha: 'senha-forte-123' })).status, 200);

  // 4. Envia 250,5 SND para uma conta v7.
  const other = vcrypto.IdentityKeypair.generate().address();
  const sent = await call('/api/enviar', { para: other, valor: '250,5', memo: 'primeiro envio' });
  assert.equal(sent.status, 200, JSON.stringify(sent.body));
  await sameSequence('2');
  assert.equal((await api.account(other)).balanceAtomic, '250500000000');
  assert.equal((await wallet.estado()).saldo.snd, '749.5');
  assert.equal((await call('/api/enviar', { para: other, valor: '9999' })).body.code, 'INSUFFICIENT_BALANCE');
  assert.equal((await call('/api/enviar', { para: 'v7invalido', valor: '1' })).body.code, 'DESTINATION_INVALID');

  // 5. Deposita 10 SND numa Conta Merkle (vq…).
  const merkle = createMerkleAccount([hybridLeaf(HybridIdentity.generate().publicIdentity())]).address;
  assert.equal((await call('/api/enviar', { para: merkle, valor: '10' })).status, 200);
  await sameSequence('3');
  const vq = await api.account(merkle);
  assert.equal(vq.balanceAtomic, '10000000000');
  assert.equal(vq.nonce, null);
  state = await wallet.estado();
  assert.equal(state.saldo.snd, '739.5');
  assert.equal(state.historico.length, 2);
  assert.ok(state.historico.every((row) => row.state === 'confirmada'));
  assert.match(state.conversao.script, /^6a2[24]4b4e5443/, 'a saída KNTC da própria conta para converter BTC');

  // 6. A página exige a sessão local; reabrir a carteira começa bloqueada e guarda o histórico.
  const blocked = await fetch(`${wallet.url}/api/enviar`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(blocked.status, 403);
  await wallet.close();
  wallet = await startCarteira({ directory: dir, gateway: gateway.url });
  token = await session();
  state = await wallet.estado();
  assert.equal(state.conta, me);
  assert.equal(state.desbloqueada, false);
  assert.equal(state.historico.length, 2);
});
