'use strict';

// Portão de legitimidade: assinatura válida não significa autorização.
// Cada teste ataca o portão como um invasor faria e confere a decisão do ledger.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const core = require('../src');
const { VlockLedger } = require('../src/ledger');
const { HybridIdentity } = require('../src/hybridCrypto');
const { decodeRecord, encodeRecord, recoverWal, WalStore } = require('../src/persistence');
const {
  createAuthorityPolicy,
  createCoAuthorization,
  evaluateTransferLegitimacy,
  verifyAuthorityPolicy,
} = require('../src/authorityGate');

const NETWORK = String(core.NETWORK_ID);
const LIMIT = 1_000n;

function identity(label) {
  return core.crypto.IdentityKeypair.fromTestSeed(Buffer.from(`authority-gate/${label}`, 'utf8'));
}

// Gera as identidades híbridas uma vez: ML-DSA-65 é caro e os testes só precisam de chaves distintas.
const root = HybridIdentity.generate();
const phone = HybridIdentity.generate();
const hardwareKey = HybridIdentity.generate();
const lawyer = HybridIdentity.generate();
const stranger = HybridIdentity.generate();

function scenario({ threshold = 2, allowedReceivers = [], validUntilSequence = null } = {}) {
  const account = identity('treasury');
  const friend = identity('friend');
  const attacker = identity('attacker');
  const plain = identity('plain');
  const policy = createAuthorityPolicy({
    networkId: NETWORK,
    accountKeypair: account,
    rootIdentity: root,
    coSigners: [phone.publicIdentity(), hardwareKey.publicIdentity(), lawyer.publicIdentity()],
    threshold,
    autonomousLimitAtomic: LIMIT,
    allowedReceivers: allowedReceivers.map((who) => who.address()),
    validUntilSequence,
  });
  const state = new core.GlobalState({ balances: [[account.address(), 1_000_000n], [plain.address(), 500n]] });
  return { account, friend, attacker, plain, policy, state };
}

function transfer(state, sender, receiver, amount, memo = 'authority-gate') {
  return core.createTransfer({
    sequence: state.sequence + 1n,
    nonce: state.getNonce(sender.address()) + 1n,
    timestampMs: 1n,
    amountAtomic: amount,
    previousRoot: state.root(),
    senderPublicKey: sender.publicBytes(),
    receiverAddress: receiver.address(),
    memo,
  }, sender);
}

function statusById(report) {
  return Object.fromEntries(report.checks.map((item) => [item.id, item.status]));
}

function temporaryDirectory(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'konaet-authority-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  return directory;
}

test('simulação adversarial: chave da conta roubada assina uma transferência grande e o ledger rejeita', () => {
  const { account, attacker, policy, state } = scenario();
  const ledger = new VlockLedger({ state, authorityPolicies: [policy] });
  // O invasor tem a chave da conta: a assinatura é perfeitamente válida.
  const theft = transfer(state, account, attacker, 900_000n);
  assert.equal(theft.verify(), true);

  let report = null;
  try { ledger.submitAct(theft); } catch (caught) {
    assert.equal(caught.code, 'AUTHORITY_REJECTED');
    report = caught.details.report;
  }
  assert.ok(report, 'the stolen-key transfer must be rejected');
  assert.equal(report.decision, 'REJEITADO');
  assert.equal(report.summary, 'A assinatura é válida, mas a operação não está autorizada.');
  assert.deepEqual(statusById(report), {
    assinatura: 'VALIDA',
    identidade: 'VALIDA',
    coerenciaTemporal: 'VALIDA',
    permissao: 'AUSENTE',
    autorizacaoIndependente: 'AUSENTE',
  });
  // Nada mudou: o saldo está intacto e o nonce continua livre para o dono legítimo.
  assert.equal(ledger.getState().getBalance(account.address()), 1_000_000n);
  ledger.submitAct(transfer(state, account, identity('friend'), 10n, 'legit-after-attack'));
  ledger.closeConstellation();
  assert.equal(ledger.getState().getBalance(account.address()), 999_990n);
});

test('dentro do limite autônomo a chave da conta opera sozinha e o bloco fecha', () => {
  const { account, friend, policy, state } = scenario();
  const ledger = new VlockLedger({ state, authorityPolicies: [policy] });
  const small = transfer(state, account, friend, LIMIT);
  ledger.submitAct(small);
  const closure = ledger.closeConstellation();
  assert.equal(ledger.getState().getBalance(friend.address()), LIMIT);
  assert.equal(Object.hasOwn(closure, 'authorityCoAuthorizations'), false);
  assert.equal(ledger.evaluateAuthority(transfer(ledger.getState(), account, friend, 1n)).decision, 'ACEITO');
});

test('acima do limite, 2 de 3 co-autorizações independentes liberam e viajam no registro do bloco', () => {
  const { account, friend, policy, state } = scenario();
  const ledger = new VlockLedger({ state, authorityPolicies: [policy] });
  const big = transfer(state, account, friend, 250_000n);
  const coAuthorizations = [createCoAuthorization(big, policy, phone), createCoAuthorization(big, policy, lawyer)]
    .sort((left, right) => Buffer.compare(Buffer.from(left.signerFingerprint), Buffer.from(right.signerFingerprint)));
  const report = evaluateTransferLegitimacy(big, { policy, coAuthorizations, state });
  assert.equal(report.decision, 'ACEITO');
  assert.equal(statusById(report).autorizacaoIndependente, 'VALIDA');

  const id = ledger.submitAct(big, { coAuthorizations });
  const proposal = ledger.prepareConstellation(ledger.proposeConstellation());
  assert.deepEqual(proposal.authorityCoAuthorizations.map((row) => row.eventId), [id]);
  const closure = ledger.commitPrepared(proposal);
  assert.equal(closure.authorityCoAuthorizations[0].coAuthorizations.length, 2);
  assert.equal(ledger.getState().getBalance(friend.address()), 250_000n);
});

test('uma co-autorização só não basta quando a política pede duas', () => {
  const { account, friend, policy, state } = scenario();
  const ledger = new VlockLedger({ state, authorityPolicies: [policy] });
  const big = transfer(state, account, friend, 250_000n);
  const only = [createCoAuthorization(big, policy, phone)];
  try { ledger.submitAct(big, { coAuthorizations: only }); assert.fail('should reject'); } catch (error) {
    assert.equal(error.code, 'AUTHORITY_REJECTED');
    assert.equal(statusById(error.details.report).autorizacaoIndependente, 'INSUFICIENTE');
  }
});

test('co-autorização não pode ser reaproveitada em outro evento, outra política ou repetida', () => {
  const { account, friend, attacker, policy, state } = scenario();
  const ledger = new VlockLedger({ state, authorityPolicies: [policy] });
  const legit = transfer(state, account, friend, 250_000n);
  const approvals = [createCoAuthorization(legit, policy, phone), createCoAuthorization(legit, policy, hardwareKey)]
    .sort((left, right) => Buffer.compare(Buffer.from(left.signerFingerprint), Buffer.from(right.signerFingerprint)));
  // Mesmo valor, outro destinatário: o id do evento muda e as aprovações não valem.
  const redirected = transfer(state, account, attacker, 250_000n);
  assert.throws(() => ledger.submitAct(redirected, { coAuthorizations: approvals }), { code: 'AUTHORITY_REJECTED' });
  // A mesma aprovação duas vezes não conta como duas pessoas.
  assert.throws(() => ledger.submitAct(legit, { coAuthorizations: [approvals[0], approvals[0]] }), { code: 'AUTHORITY_REJECTED' });
  // Fora de ordem canônica também é recusado.
  assert.throws(() => ledger.submitAct(legit, { coAuthorizations: [...approvals].reverse() }), { code: 'AUTHORITY_REJECTED' });
  // Aprovação válida para outra política (limite maior) não serve nesta.
  const other = createAuthorityPolicy({ networkId: NETWORK, accountKeypair: account, rootIdentity: root,
    coSigners: [phone.publicIdentity(), hardwareKey.publicIdentity()], threshold: 1, autonomousLimitAtomic: 5n });
  assert.throws(() => ledger.submitAct(legit, { coAuthorizations: [createCoAuthorization(legit, other, phone)] }),
    { code: 'AUTHORITY_REJECTED' });
  // Lista inchada para gastar CPU do validador é cortada antes de verificar assinatura.
  assert.throws(() => ledger.submitAct(legit, { coAuthorizations: Array(9).fill(approvals[0]) }), { code: 'INVALID_CO_AUTHORIZATION' });
  assert.equal(evaluateTransferLegitimacy(legit, { policy, state, coAuthorizations: Array(4).fill(approvals[0]) })
    .checks.find((item) => item.id === 'autorizacaoIndependente').status, 'INVALIDA');
  // Quem não é co-signatário não consegue nem criar a aprovação.
  assert.throws(() => createCoAuthorization(legit, policy, stranger), { code: 'NOT_A_CO_SIGNER' });
  // E a combinação correta passa.
  ledger.submitAct(legit, { coAuthorizations: approvals });
});

test('a camada pós-quântica é conferida: mexer só no ML-DSA-65 ou só no Ed25519 invalida a aprovação', () => {
  const { account, friend, policy, state } = scenario({ threshold: 1 });
  const big = transfer(state, account, friend, 250_000n);
  const good = createCoAuthorization(big, policy, phone);
  for (const field of ['mlDsa65Signature', 'ed25519Signature']) {
    const bytes = Buffer.from(good.signature[field], 'base64');
    bytes[10] ^= 1;
    const tampered = { ...good, signature: { ...good.signature, [field]: bytes.toString('base64') } };
    const report = evaluateTransferLegitimacy(big, { policy, coAuthorizations: [tampered], state });
    assert.equal(report.decision, 'REJEITADO', field);
    assert.equal(statusById(report).autorizacaoIndependente, 'INVALIDA', field);
  }
  assert.equal(evaluateTransferLegitimacy(big, { policy, coAuthorizations: [good], state }).decision, 'ACEITO');
});

test('o invasor não consegue reescrever a política: hash, assinatura da raiz e consentimento da conta são conferidos', () => {
  const { account, attacker, policy } = scenario();
  // Subir o limite quebra o hash.
  const raised = JSON.parse(JSON.stringify(policy));
  raised.statement.autonomousLimitAtomic = '999999999';
  assert.throws(() => verifyAuthorityPolicy(raised), { code: 'POLICY_HASH_MISMATCH' });
  // Recalcular o hash não ajuda: a raiz não assinou.
  const forged = createAuthorityPolicy({ networkId: NETWORK, accountKeypair: account, rootIdentity: stranger,
    coSigners: [phone.publicIdentity()], threshold: 1, autonomousLimitAtomic: 999_999_999n });
  const swapped = { ...JSON.parse(JSON.stringify(forged)), rootSignature: policy.rootSignature };
  assert.throws(() => verifyAuthorityPolicy(swapped), { code: 'ROOT_SIGNATURE_INVALID' });
  // Uma política para a conta de outra pessoa sem o consentimento dela é recusada.
  const victimless = JSON.parse(JSON.stringify(policy));
  victimless.accountSignature = attacker.sign(Buffer.from('x')).toString('hex');
  assert.throws(() => verifyAuthorityPolicy(victimless), { code: 'ACCOUNT_SIGNATURE_INVALID' });
  // A chave da conta nunca pode ser co-signatária nem raiz.
  const accountAsHybrid = new HybridIdentity({
    ed25519PrivateKey: account.privateKeyObject(),
    mlDsa65PrivateKey: require('node:crypto').generateKeyPairSync('ml-dsa-65').privateKey,
    mlKem768PrivateKey: require('node:crypto').generateKeyPairSync('ml-kem-768').privateKey,
  });
  assert.throws(() => createAuthorityPolicy({ networkId: NETWORK, accountKeypair: account, rootIdentity: root,
    coSigners: [accountAsHybrid.publicIdentity()], threshold: 1, autonomousLimitAtomic: 1n }), { code: 'CO_SIGNER_NOT_INDEPENDENT' });
  assert.throws(() => createAuthorityPolicy({ networkId: NETWORK, accountKeypair: account, rootIdentity: accountAsHybrid,
    coSigners: [phone.publicIdentity()], threshold: 1, autonomousLimitAtomic: 1n }), { code: 'ROOT_NOT_INDEPENDENT' });
  // O ledger recusa política de outra rede e duas políticas para a mesma conta.
  const state = new core.GlobalState({ balances: [[account.address(), 1n]] });
  const foreign = createAuthorityPolicy({ networkId: '1', accountKeypair: account, rootIdentity: root,
    coSigners: [phone.publicIdentity()], threshold: 1, autonomousLimitAtomic: 1n });
  assert.throws(() => new VlockLedger({ state, authorityPolicies: [foreign] }), { code: 'INVALID_AUTHORITY_POLICY' });
  assert.throws(() => new VlockLedger({ state, authorityPolicies: [policy, forged] }), { code: 'DUPLICATE_AUTHORITY_POLICY' });
});

test('destinatário fora da lista e autonomia vencida exigem autorização independente', () => {
  const allowed = identity('friend');
  const { account, attacker, policy, state } = scenario({ allowedReceivers: [allowed], validUntilSequence: 0n, threshold: 1 });
  const toFriend = transfer(state, account, allowed, 10n);
  const toAttacker = transfer(state, account, attacker, 10n);
  const friendReport = evaluateTransferLegitimacy(toFriend, { policy, state });
  assert.equal(friendReport.decision, 'REJEITADO');
  assert.match(friendReport.checks.find((item) => item.id === 'permissao').detail, /expirada/);
  const attackerReport = evaluateTransferLegitimacy(toAttacker, { policy, state });
  assert.match(attackerReport.checks.find((item) => item.id === 'permissao').detail, /fora da lista/);
  const approved = evaluateTransferLegitimacy(toFriend, { policy, state, coAuthorizations: [createCoAuthorization(toFriend, policy, hardwareKey)] });
  assert.equal(approved.decision, 'ACEITO');
});

test('contas sem política funcionam como antes e não aceitam co-autorização solta', () => {
  const { plain, friend, policy, state } = scenario();
  const ledger = new VlockLedger({ state, authorityPolicies: [policy] });
  const ordinary = transfer(state, plain, friend, 400n);
  assert.equal(ledger.evaluateAuthority(ordinary), null);
  assert.throws(() => ledger.submitAct(ordinary, { coAuthorizations: [{}] }), { code: 'UNEXPECTED_CO_AUTHORIZATION' });
  ledger.submitAct(ordinary);
  ledger.closeConstellation();
  assert.equal(ledger.getState().getBalance(friend.address()), 400n);
  // Sem política nenhuma, o snapshot não ganha campo novo.
  const bare = new VlockLedger({ state: new core.GlobalState({ balances: [[plain.address(), 1n]] }) });
  assert.equal(Object.hasOwn(bare.snapshot(), 'authorityPoliciesHash'), false);
  assert.equal(bare.authorityPoliciesHash, null);
});

test('recuperação pelo WAL repõe o bloco com co-autorizações e recusa um WAL sem elas', (t) => {
  const { account, friend, policy, state } = scenario({ threshold: 1 });
  const initial = state.snapshot();
  const fresh = () => new VlockLedger({
    state: new core.GlobalState({
      networkId: initial.networkId, suite: initial.suite, sequence: initial.sequence,
      balances: initial.accounts.map((item) => [item.address, item.balance]),
      nonces: initial.accounts.map((item) => [item.address, item.nonce]),
      parametersRoot: initial.parametersRoot, identitiesRoot: initial.identitiesRoot, replayRoot: initial.replayRoot,
    }),
    authorityPolicies: [policy],
  });
  const walPath = path.join(temporaryDirectory(t), 'ledger.wal');
  const wal = new WalStore(walPath);
  const ledger = new VlockLedger({ state, wal, requireWal: true, authorityPolicies: [policy] });
  const big = transfer(state, account, friend, 300_000n);
  ledger.submitAct(big, { coAuthorizations: [createCoAuthorization(big, policy, hardwareKey)] });
  ledger.closeConstellation();
  const root = ledger.root;
  wal.close();

  const report = recoverWal(walPath, { decodeRecords: true });
  assert.equal(fresh().recover(report).root, root);

  // Um validador que recebesse o mesmo bloco sem as co-autorizações recusaria.
  const stripped = { ...report, frames: report.frames.map((frame) => {
    const { authorityCoAuthorizations, ...record } = frame.record;
    assert.ok(authorityCoAuthorizations);
    return { ...frame, record };
  }) };
  assert.throws(() => fresh().recover(stripped), { code: 'AUTHORITY_REJECTED' });
});

test('snapshot preserva aprovações pendentes e se amarra ao conjunto de políticas', () => {
  const { account, friend, policy, state } = scenario({ threshold: 1 });
  const ledger = new VlockLedger({ state, authorityPolicies: [policy] });
  const big = transfer(state, account, friend, 300_000n);
  ledger.submitAct(big, { coAuthorizations: [createCoAuthorization(big, policy, phone)] });
  const roundTrip = (value) => decodeRecord(encodeRecord(value));
  const snapshot = roundTrip(ledger.snapshot());
  assert.equal(snapshot.authorityPoliciesHash, ledger.authorityPoliciesHash);
  assert.equal(snapshot.graph.authorityCoAuthorizations.length, 1);

  const restored = VlockLedger.fromSnapshot(snapshot, { authorityPolicies: [policy] });
  restored.closeConstellation();
  assert.equal(restored.getState().getBalance(friend.address()), 300_000n);

  // Rodar o mesmo snapshot sem a política, ou com outra, é recusado.
  assert.throws(() => VlockLedger.fromSnapshot(snapshot), { code: 'AUTHORITY_POLICY_MISMATCH' });
  const { authorityCoAuthorizations, ...graphWithout } = snapshot.graph;
  assert.ok(authorityCoAuthorizations);
  const tampered = { ...snapshot, graph: graphWithout };
  assert.throws(() => VlockLedger.fromSnapshot(tampered, { authorityPolicies: [policy] }), { code: 'AUTHORITY_REJECTED' });
});
