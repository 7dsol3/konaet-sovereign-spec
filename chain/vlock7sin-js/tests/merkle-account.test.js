'use strict';

// Conta Merkle: cada teste ataca a conta como um invasor faria.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const test = require('node:test');
const { HybridIdentity } = require('../src/hybridCrypto');
const {
  createMerkleAccount, createSpend, verifySpend, addressFromRoot, hybridLeaf, slhDsaLeaf, gateLeaf, LEAF_SCHEMA,
} = require('../src/merkleAccount');

const daily = HybridIdentity.generate();
const phone = HybridIdentity.generate();
const lawyer = HybridIdentity.generate();
const stranger = HybridIdentity.generate();
const slh = crypto.generateKeyPairSync('slh-dsa-sha2-128s');
const leaves = [hybridLeaf(daily.publicIdentity()), slhDsaLeaf(slh.publicKey), gateLeaf([phone.publicIdentity(), lawyer.publicIdentity()], 2, 1000)];
const account = createMerkleAccount(leaves);
const next = createMerkleAccount([hybridLeaf(HybridIdentity.generate().publicIdentity())]);
const eventId = crypto.randomBytes(32).toString('hex');
const HYBRID = 0, SLH = 1, GATE = 2;

const signHybrid = (identity) => (message) => identity.signBound(message);
const signSlh = (privateKey) => (message) => crypto.sign(null, message, privateKey).toString('base64');
const signGate = (identities) => (message) => identities.map((id) => id.signBound(message))
  .sort((a, b) => (a.signerFingerprint < b.signerFingerprint ? -1 : 1));
const copy = (value) => JSON.parse(JSON.stringify(value));
const flip = (b64, at = 40) => { const bytes = Buffer.from(b64, 'base64'); bytes[at] ^= 1; return bytes.toString('base64'); };

test('endereço vq de 32 bytes, diferente do v7 e estável para as mesmas folhas em qualquer ordem', () => {
  assert.match(account.address, /^vq[a-z2-7]{52}$/);
  assert.equal(createMerkleAccount([leaves[2], leaves[0], leaves[1]]).address, account.address);
  assert.notEqual(createMerkleAccount(leaves.slice(0, 2)).address, account.address);
});

test('folha do dia a dia: Ed25519 + ML-DSA-65; mexer em qualquer uma das duas derruba o gasto', () => {
  const spend = createSpend(account, HYBRID, { eventId, nextAddress: next.address }, signHybrid(daily));
  const ok = verifySpend(spend, { eventId });
  assert.equal(ok.leafKind, 'HYBRID');
  assert.equal(ok.nextAddress, next.address);
  for (const field of ['mlDsa65Signature', 'ed25519Signature']) {
    const bad = copy(spend); bad.authorization[field] = flip(bad.authorization[field]);
    assert.throws(() => verifySpend(bad), { code: 'BAD_SIGNATURE' }, field);
  }
});

test('folha SLH-DSA (só hash, outra família): gasta sozinha se a de reticulados cair', () => {
  const spend = createSpend(account, SLH, { eventId, nextAddress: next.address }, signSlh(slh.privateKey));
  assert.equal(verifySpend(spend).leafKind, 'SLH_DSA');
  const bad = copy(spend); bad.authorization = flip(bad.authorization, 100);
  assert.throws(() => verifySpend(bad), { code: 'BAD_SIGNATURE' });
});

test('gastar revela só a folha usada: as outras chaves continuam fora da vista', () => {
  const spend = JSON.stringify(createSpend(account, HYBRID, { eventId, nextAddress: next.address }, signHybrid(daily)));
  assert.ok(!spend.includes(leaves[SLH].publicKeyDer), 'a chave SLH-DSA não aparece');
  assert.ok(!spend.includes(phone.publicIdentity().mlDsa65PublicKeyDer), 'os co-signatários não aparecem');
});

test('o próximo endereço é assinado: trocar depois, reusar a mesma raiz ou mudar o evento é recusado', () => {
  const spend = createSpend(account, HYBRID, { eventId, nextAddress: next.address }, signHybrid(daily));
  const stolen = createMerkleAccount([hybridLeaf(stranger.publicIdentity())]);
  assert.throws(() => verifySpend({ ...copy(spend), nextAddress: stolen.address }), { code: 'BAD_SIGNATURE' });
  assert.throws(() => createSpend(account, HYBRID, { eventId, nextAddress: account.address }, signHybrid(daily)), { code: 'ADDRESS_REUSE' });
  assert.throws(() => verifySpend({ ...copy(spend), nextAddress: spend.address }), { code: 'ADDRESS_REUSE' });
  assert.throws(() => verifySpend(spend, { eventId: crypto.randomBytes(32).toString('hex') }), { code: 'WRONG_EVENT' });
  assert.throws(() => verifySpend({ ...copy(spend), eventId: crypto.randomBytes(32).toString('hex') }), { code: 'BAD_SIGNATURE' });
});

test('folha de fora ou caminho falso não levam ao endereço; nó interno não passa por folha', () => {
  const spend = copy(createSpend(account, HYBRID, { eventId, nextAddress: next.address }, signHybrid(daily)));
  // Invasor troca a folha pela dele, assinando certo com a própria chave.
  const own = createMerkleAccount([hybridLeaf(stranger.publicIdentity()), leaves[SLH]]);
  const forged = copy(createSpend(own, 0, { eventId, nextAddress: next.address }, signHybrid(stranger)));
  assert.throws(() => verifySpend({ ...forged, address: account.address, path: spend.path }), { code: 'NOT_IN_ACCOUNT' });
  assert.throws(() => verifySpend({ ...spend, path: spend.path.slice(1) }), { code: 'NOT_IN_ACCOUNT' });
  // Caminho com 5 passos (o limite é 4), sempre: o tamanho real varia com a ordem das folhas.
  assert.throws(() => verifySpend({ ...spend, path: Array(5).fill(spend.path[0]) }), { code: 'INVALID_PATH' });
  // Um nó interno apresentado como "folha" não tem formato de folha.
  assert.throws(() => verifySpend({ ...spend, leaf: { schema: LEAF_SCHEMA, kind: 'NODE', hash: spend.path[0] } }), { code: 'INVALID_LEAF' });
});

test('folha do portão: precisa de 2 de 2 co-signatários e só abre na sequência marcada', () => {
  const both = createSpend(account, GATE, { eventId, nextAddress: next.address }, signGate([phone, lawyer]));
  assert.throws(() => verifySpend(both, { sequence: 999n }), { code: 'GATE_TOO_EARLY' });
  assert.equal(verifySpend(both, { sequence: 1000n }).leafKind, 'GATE');
  assert.throws(() => verifySpend(both), { code: 'SEQUENCE_REQUIRED' });
  const one = createSpend(account, GATE, { eventId, nextAddress: next.address }, signGate([phone]));
  assert.throws(() => verifySpend(one, { sequence: 1000n }), { code: 'THRESHOLD_NOT_MET' });
  const dup = copy(both); dup.authorization = [dup.authorization[0], dup.authorization[0]];
  assert.throws(() => verifySpend(dup, { sequence: 1000n }), { code: 'BAD_SIGNATURE' });
  const outsider = createSpend(account, GATE, { eventId, nextAddress: next.address }, signGate([phone, stranger]));
  assert.throws(() => verifySpend(outsider, { sequence: 1000n }), { code: 'BAD_SIGNATURE' });
});

test('limites: folha repetida, conta vazia e mais de 16 folhas são recusadas', () => {
  assert.throws(() => createMerkleAccount([leaves[0], leaves[0]]), { code: 'DUPLICATE_LEAF' });
  assert.throws(() => createMerkleAccount([]), { code: 'INVALID_ACCOUNT' });
  const many = Array.from({ length: 17 }, (_, i) => gateLeaf([phone.publicIdentity()], 1, i));
  assert.throws(() => createMerkleAccount(many), { code: 'INVALID_ACCOUNT' });
  const sixteen = createMerkleAccount(many.slice(0, 16));
  for (const index of [0, 7, 15]) {
    const spend = createSpend(sixteen, index, { eventId, nextAddress: next.address }, signGate([phone]));
    assert.equal(verifySpend(spend, { sequence: 20n }).address, sixteen.address);
  }
  assert.throws(() => addressFromRoot(Buffer.alloc(31)), { code: 'INVALID_ROOT' });
});
