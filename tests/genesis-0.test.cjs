'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { crypto: vcrypto, UNIT, VlockLedger } = require('../chain/vlock7sin-js/src');
const { createGenesis, validateGenesis, stateFromGenesis, FOUNDATION_FORMAT, GENESIS0 } = require('../chain/network/sovereign');
const { verifyGenesis0, sealGenesis0, hashGenesis0 } = require('../chain/network/sovereign/Genesis0');
const { compileKoPolicy } = require('../chain/vlock7sin-js/src/koPolicy');
const { KoGlobalState } = require('../chain/vlock7sin-js/src/koState');
const { AUTHORIZED_FORMAT, AUTHORIZED_PROTOCOL, AUTHORIZED_PROFILE } = require('../chain/vlock7sin-js/src/koConsensusProfile');

const root = path.resolve(__dirname, '..');
const official = JSON.parse(fs.readFileSync(path.join(root, 'chain/network/sovereign/genesis-0.json'), 'utf8'));
const published = JSON.parse(fs.readFileSync(path.join(root, 'docs/autoria/genesis-0.json'), 'utf8'));

function options(extra = {}) {
  const keys = Array.from({ length: 4 }, () => vcrypto.IdentityKeypair.generate());
  const a = vcrypto.IdentityKeypair.generate();
  return { format: FOUNDATION_FORMAT, contractRuntime: AUTHORIZED_PROFILE, networkId: 77110779, createdAt: '2026-12-02T15:00:00.000Z', threshold: 3,
    nativePolicy: compileKoPolicy(fs.readFileSync(path.join(root, 'chain/contracts-ko/SindraRuntime.ko'), 'utf8')),
    deploymentPolicy: { schema: 'konaet.contract-deployment-policy.v1', deployers: [{ address: a.address(), maxContracts: 1 }] },
    validators: keys.map((key, index) => ({ id: `validator-${index}`, publicKey: key.publicBytes() })),
    allocations: [{ address: a.address(), amountAtomic: UNIT.initialSupplyAtomic }],
    parameters: { maxActs: 64, maxBytes: 262144, stateSyncChunk: 2, messageRateLimit: 512 },
    foundation: official, ...extra };
}

test('Gênese 0 oficial: texto, SHA3-512 e assinatura do fundador conferem; a página publica o mesmo registro', () => {
  const record = verifyGenesis0(official);
  assert.equal(record.network, 'KONAET'); assert.equal(record.block, 0); assert.equal(record.previous_hash, null);
  assert.equal(record.message, 'The origin is not for sale.'); assert.equal(record.hash_algorithm, 'SHA3-512');
  assert.equal(record.hash.length, 128); assert.equal(GENESIS0.hash, record.hash);
  assert.deepEqual(published, official, 'docs/autoria/genesis-0.json é o mesmo registro fixado no protocolo');
  const { hash, signature, ...body } = official;
  assert.equal(hashGenesis0(body), hash);
  for (const change of [{ message: 'The origin is for sale.' }, { author: 'Outra pessoa' }, { created_at: '2030-01-01T00:00:00.000Z' },
    { bitcoin_not_before: { ...official.bitcoin_not_before, height: official.bitcoin_not_before.height + 1 } }]) {
    assert.throws(() => verifyGenesis0({ ...official, ...change }), { code: 'GENESIS0_HASH' });
  }
  const flipped = (official.signature[0] === '0' ? '1' : '0') + official.signature.slice(1);
  assert.throws(() => verifyGenesis0({ ...official, signature: flipped }), { code: 'GENESIS0_SIGNATURE' });
  assert.throws(() => verifyGenesis0({ ...official, extra: 1 }), { code: 'GENESIS0_FIELDS' });
});

test('v9: a gênese carrega a Gênese 0, muda a identidade da rede e mantém as regras da v8', () => {
  const v9 = createGenesis(options());
  assert.equal(v9.format, FOUNDATION_FORMAT); assert.equal(v9.foundation.hash, official.hash);
  assert.equal(v9.protocolVersion, AUTHORIZED_PROTOCOL);
  const v8options = options(); delete v8options.foundation; v8options.format = AUTHORIZED_FORMAT;
  const v8 = createGenesis({ ...v8options, validators: options().validators });
  assert.notEqual(v9.genesisId, v8.genesisId);
  const roundTrip = validateGenesis(JSON.parse(JSON.stringify(v9)));
  assert.equal(roundTrip.genesisId, v9.genesisId);
  const state = stateFromGenesis(v9); assert.ok(state instanceof KoGlobalState);
  const ledger = new VlockLedger({ state, protocolVersion: AUTHORIZED_PROTOCOL, nativePolicy: v9.nativePolicy });
  assert.equal(ledger.root, state.root().toString('hex'));
});

test('v9 recusa gênese sem a origem, com origem falsificada ou com outra origem assinada por outra chave', () => {
  const base = options();
  assert.throws(() => createGenesis({ ...base, foundation: undefined }), { code: 'GENESIS0_REQUIRED' });
  assert.throws(() => createGenesis({ ...base, format: AUTHORIZED_FORMAT }), { code: 'GENESIS0_FORMAT' });
  assert.throws(() => createGenesis({ ...base, foundation: { ...official, message: 'Tudo à venda.' } }), { code: 'GENESIS0_INVALID' });
  const impostor = vcrypto.IdentityKeypair.generate();
  const { hash, signature, ...body } = official;
  const other = sealGenesis0({ ...body, founder: { address: impostor.address(), public_key: impostor.publicBytes().toString('hex') } }, impostor);
  assert.throws(() => createGenesis({ ...base, foundation: other }), { code: 'GENESIS0_NOT_OFFICIAL' });
  const v9 = JSON.parse(JSON.stringify(createGenesis(base)));
  const stripped = { ...v9 }; delete stripped.foundation;
  assert.throws(() => validateGenesis(stripped));
  assert.throws(() => validateGenesis({ ...v9, foundation: { ...v9.foundation, author: 'Outra pessoa' } }), { code: 'GENESIS0_INVALID' });
  assert.throws(() => validateGenesis({ ...v9, genesisId: '00'.repeat(32) }), { code: 'GENESIS_MISMATCH' });
});
