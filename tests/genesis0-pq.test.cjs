'use strict';
// Selo pós-quântico da Gênese 0: ataques contra o selo, com um fundador de teste.
// O selo oficial (docs/autoria/genesis-0-pq.json), quando publicado, é conferido contra a Gênese 0 oficial.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const test = require('node:test');
const { crypto: vcrypto } = require('../chain/vlock7sin-js/src');
const { HybridIdentity } = require('../chain/vlock7sin-js/src/hybridCrypto');
const { sealGenesis0 } = require('../chain/network/sovereign/Genesis0');
const { sealGenesis0Pq, verifyGenesis0Pq, hashGenesis0Pq } = require('../chain/network/sovereign/Genesis0Pq');

const root = path.resolve(__dirname, '..');
const official = JSON.parse(fs.readFileSync(path.join(root, 'chain/network/sovereign/genesis-0.json'), 'utf8'));
const officialSeal = path.join(root, 'docs/autoria/genesis-0-pq.json');

// Um fundador de teste com a mesma Gênese 0, só com outra chave.
const founder = vcrypto.IdentityKeypair.generate();
const { hash: _h, signature: _s, ...officialBody } = official;
const genesis = sealGenesis0({ ...officialBody,
  founder: { address: founder.address(), public_key: founder.publicBytes().toString('hex') } }, founder);
const hybrid = (ed25519PrivateKey = founder.privateKeyObject()) => new HybridIdentity({ ed25519PrivateKey,
  mlDsa65PrivateKey: crypto.generateKeyPairSync('ml-dsa-65').privateKey,
  mlKem768PrivateKey: crypto.generateKeyPairSync('ml-kem-768').privateKey });
const founderPq = hybrid();
const block = { height: 978900, hash: '00000000000000000000aa' + 'b'.repeat(42) };
const seal = sealGenesis0Pq(genesis, founderPq, { createdAt: '2026-12-04T01:30:00.000Z', bitcoinNotBefore: block });
const copy = (value) => JSON.parse(JSON.stringify(value));
const flipBase64 = (value) => { const bytes = Buffer.from(value, 'base64'); bytes[20] ^= 1; return bytes.toString('base64'); };

test('selo pós-quântico: a chave Ed25519 da Gênese 0 e a ML-DSA-65 nova assinam juntas o hash da Gênese 0', () => {
  const ok = verifyGenesis0Pq(copy(seal), genesis);
  assert.equal(ok.genesis_0.hash, genesis.hash);
  assert.equal(ok.founder.public_key, genesis.founder.public_key);
  assert.equal(ok.algorithms.signature, 'Ed25519 + ML-DSA-65 (FIPS 204)');
  assert.equal(ok.hash.length, 128);
  assert.equal(ok.signature.policy, 'ED25519_AND_ML_DSA_65_IDENTITY_BOUND_V2');
});

test('mudar um bit só no ML-DSA-65 ou só no Ed25519 derruba o selo: as duas assinaturas são obrigatórias', () => {
  for (const field of ['mlDsa65Signature', 'ed25519Signature']) {
    const broken = copy(seal);
    broken.signature[field] = flipBase64(broken.signature[field]);
    assert.throws(() => verifyGenesis0Pq(broken, genesis), { code: 'GENESIS0_PQ_SIGNATURE' }, field);
  }
});

test('uma identidade híbrida com outra chave Ed25519 não consegue selar a Gênese 0 do fundador', () => {
  const impostor = hybrid(crypto.generateKeyPairSync('ed25519').privateKey);
  assert.throws(() => sealGenesis0Pq(genesis, impostor, { createdAt: seal.created_at, bitcoinNotBefore: block }),
    { code: 'GENESIS0_PQ_NOT_FOUNDER_KEY' });
  // Trocar só a identidade dentro de um selo válido também falha.
  const swapped = { ...copy(seal), post_quantum_identity: copy(impostor.publicIdentity()) };
  assert.throws(() => verifyGenesis0Pq(swapped, genesis), { code: 'GENESIS0_PQ_NOT_FOUNDER_KEY' });
  // E trocar a ML-DSA-65 mantendo a Ed25519 do fundador muda a impressão digital: a assinatura não confere.
  const otherMl = { ...copy(seal), post_quantum_identity: copy(hybrid().publicIdentity()) };
  const { hash, signature, ...body } = otherMl;
  assert.throws(() => verifyGenesis0Pq({ ...body, hash: hashGenesis0Pq(body, genesis), signature }, genesis),
    { code: 'GENESIS0_PQ_SIGNATURE' });
});

test('o selo fica preso à Gênese 0 exata, ao texto oficial e à data depois dela', () => {
  assert.throws(() => verifyGenesis0Pq(copy(seal), official), { code: 'GENESIS0_PQ_WRONG_GENESIS' });
  assert.throws(() => verifyGenesis0Pq({ ...copy(seal), statement: 'Outro texto.' }, genesis), { code: 'GENESIS0_PQ_STATEMENT' });
  assert.throws(() => verifyGenesis0Pq({ ...copy(seal), created_at: '2026-12-04T01:30:01.000Z' }, genesis), { code: 'GENESIS0_PQ_HASH' });
  assert.throws(() => sealGenesis0Pq(genesis, founderPq, { createdAt: '2026-12-01T00:00:00.000Z', bitcoinNotBefore: block }),
    { code: 'GENESIS0_PQ_TIME' });
  assert.throws(() => sealGenesis0Pq(genesis, founderPq, { createdAt: seal.created_at,
    bitcoinNotBefore: { height: official.bitcoin_not_before.height, hash: block.hash } }), { code: 'GENESIS0_PQ_BITCOIN' });
  assert.throws(() => verifyGenesis0Pq({ ...copy(seal), extra: 1 }, genesis), { code: 'GENESIS0_PQ_FIELDS' });
});

test('selo oficial publicado, quando existir, confere contra a Gênese 0 oficial', { skip: !fs.existsSync(officialSeal) }, () => {
  const published = JSON.parse(fs.readFileSync(officialSeal, 'utf8'));
  const ok = verifyGenesis0Pq(published, official);
  assert.equal(ok.founder.address, 'v7mdybuppm663pjvr3voborwy26jqkrsvm');
  assert.equal(ok.genesis_0.hash, official.hash);
});
