'use strict';

// Portão de legitimidade e Conta Merkle no consenso da v10: política registrada pela conta,
// troca e revogação só com co-signatários, recuperação pela autoridade originária e
// Contas Merkle com gasto único por endereço.

const test = require('node:test');
const assert = require('node:assert/strict');
const { crypto: vcrypto, VlockLedger, createTransfer } = require('../src');
const { HybridIdentity } = require('../src/hybridCrypto');
const { createAuthorityPolicy, createCoAuthorization } = require('../src/authorityGate');
const { createMerkleAccount, createSpend, hybridLeaf, gateLeaf } = require('../src/merkleAccount');
const { recoveryMessage, spendIntentId } = require('../src/accountRules');
const { KINDS } = require('../src/btcEvent');
const { verifyKoAccountProof } = require('../src/koState');
const { CONVERSION_PROTOCOL } = require('../src/koConsensusProfile');
const { v10, event, evidence, submitBtc, supply } = require('./helpers/konaetV10');

const SND = 1_000_000_000n;
const root = HybridIdentity.generate();
const phone = HybridIdentity.generate();
const lawyer = HybridIdentity.generate();
const notary = HybridIdentity.generate();

function transfer(net, sender, receiverAddress, amountAtomic) {
  const state = net.ledger.getState();
  return createTransfer({ networkId: Number(net.genesis.networkId), sequence: state.sequence + 1n, nonce: state.getNonce(sender.address()) + 1n,
    timestampMs: 1_800_000_000_000n, previousRoot: state.root(), amountAtomic, senderPublicKey: sender.publicBytes(), receiverAddress, memo: '' }, sender);
}

function close(net) { net.ledger.closeConstellation(); return net.ledger.getState(); }

function act(net, sender, kind, payload, extra = {}) {
  const signed = event(net.ledger, sender, kind, payload);
  net.ledger.submitAct(signed, { ...evidence(sender, signed), ...extra });
  return signed;
}

function policyFor(net, account, { limit = 1000n * SND, threshold = 2 } = {}) {
  return createAuthorityPolicy({ networkId: net.genesis.networkId, accountKeypair: account, rootIdentity: root,
    coSigners: [phone.publicIdentity(), lawyer.publicIdentity(), notary.publicIdentity()], threshold, autonomousLimitAtomic: limit.toString() });
}

const sortedCo = (signedEvent, policy, signers) => signers.map((identity) => createCoAuthorization(signedEvent, policy, identity))
  .sort((a, b) => (a.signerFingerprint < b.signerFingerprint ? -1 : 1));

test('portão no consenso: a política é registrada pela conta e o estado passa a exigir co-autorização acima do limite', () => {
  const net = v10();
  const bob = vcrypto.IdentityKeypair.generate().address();
  const policy = policyFor(net, net.founder);
  // Ninguém registra política em nome de outra conta.
  const stranger = vcrypto.IdentityKeypair.generate();
  assert.throws(() => submitBtc(net.ledger, stranger, KINDS.POLICY_SET, { policy }), { code: 'POLICY_WRONG_ACCOUNT' });
  act(net, net.founder, KINDS.POLICY_SET, { policy });
  const state = close(net);
  assert.equal(state.accountRules.policy(net.founder.address()).policyHash, policy.policyHash);
  // Com as duas chaves da conta (o mesmo aparelho invadido), só passa o que está dentro do limite.
  const small = transfer(net, net.founder, bob, 10n * SND);
  net.ledger.submitAct(small, evidence(net.founder, small)); close(net);
  const big = transfer(net, net.founder, bob, 5000n * SND);
  assert.throws(() => net.ledger.submitAct(big, evidence(net.founder, big)), { code: 'AUTHORITY_REJECTED' });
  assert.throws(() => net.ledger.submitAct(big, { ...evidence(net.founder, big), coAuthorizations: sortedCo(big, policy, [phone]) }), { code: 'AUTHORITY_REJECTED' });
  net.ledger.submitAct(big, { ...evidence(net.founder, big), coAuthorizations: sortedCo(big, policy, [phone, lawyer]) });
  assert.equal(close(net).getBalance(bob), 5010n * SND);
  // Registrar de novo para escapar do portão não funciona.
  assert.throws(() => submitBtc(net.ledger, net.founder, KINDS.POLICY_SET, { policy: policyFor(net, net.founder, { limit: 10n ** 30n }) }), { code: 'POLICY_EXISTS' });
});

test('troca e revogação da política só com os co-signatários da política atual', () => {
  const net = v10();
  const policy = policyFor(net, net.founder);
  act(net, net.founder, KINDS.POLICY_SET, { policy }); close(net);
  // A chave da conta sozinha não revoga nem afrouxa a política.
  assert.throws(() => act(net, net.founder, KINDS.POLICY_REPLACE, { account: net.founder.address(), policy: null }), { code: 'POLICY_REPLACE_UNAUTHORIZED' });
  const loose = policyFor(net, net.founder, { limit: 10n ** 30n });
  const attempt = event(net.ledger, net.founder, KINDS.POLICY_REPLACE, { account: net.founder.address(), policy: loose });
  assert.throws(() => net.ledger.submitAct(attempt, { ...evidence(net.founder, attempt), coAuthorizations: sortedCo(attempt, policy, [phone]) }), { code: 'POLICY_REPLACE_UNAUTHORIZED' });
  // Com 2 de 3 co-signatários, a troca vale.
  const tighter = policyFor(net, net.founder, { limit: 1n * SND, threshold: 3 });
  const replace = event(net.ledger, net.founder, KINDS.POLICY_REPLACE, { account: net.founder.address(), policy: tighter });
  net.ledger.submitAct(replace, { ...evidence(net.founder, replace), coAuthorizations: sortedCo(replace, policy, [lawyer, notary]) });
  assert.equal(close(net).accountRules.policy(net.founder.address()).policyHash, tighter.policyHash);
  // E a revogação exige os 3 da política nova.
  const revoke = event(net.ledger, net.founder, KINDS.POLICY_REPLACE, { account: net.founder.address(), policy: null });
  assert.throws(() => net.ledger.submitAct(revoke, { ...evidence(net.founder, revoke), coAuthorizations: sortedCo(revoke, tighter, [lawyer, notary]) }), { code: 'POLICY_REPLACE_UNAUTHORIZED' });
  net.ledger.submitAct(revoke, { ...evidence(net.founder, revoke), coAuthorizations: sortedCo(revoke, tighter, [phone, lawyer, notary]) });
  assert.equal(close(net).accountRules.policy(net.founder.address()), null);
});

test('recuperação: autoridade originária e co-signatários levam o saldo e invalidam o nonce do ladrão', () => {
  const net = v10();
  const policy = policyFor(net, net.founder);
  act(net, net.founder, KINDS.POLICY_SET, { policy }); close(net);
  const safe = vcrypto.IdentityKeypair.generate().address();
  const helper = vcrypto.IdentityKeypair.generate();
  const state = net.ledger.getState();
  const balance = state.getBalance(net.founder.address());
  const nonce = state.getNonce(net.founder.address());
  const message = recoveryMessage({ networkId: net.genesis.networkId, account: net.founder.address(), receiver: safe, policyHash: policy.policyHash, accountNonce: nonce });
  const signers = (list) => list.map((identity) => identity.signBound(message)).sort((a, b) => (a.signerFingerprint < b.signerFingerprint ? -1 : 1));
  const recover = (approvals, sender = helper) => submitBtc(net.ledger, sender, KINDS.RECOVER, { account: net.founder.address(), receiver: safe, approvals });
  assert.throws(() => recover({ root: root.signBound(message), coSigners: signers([phone]) }), { code: 'RECOVERY_UNAUTHORIZED' });
  assert.throws(() => recover({ root: phone.signBound(message), coSigners: signers([phone, lawyer]) }), { code: 'RECOVERY_UNAUTHORIZED' });
  assert.throws(() => recover({ root: root.signBound(message), coSigners: signers([phone, lawyer]) }, net.founder), { code: 'RECOVERY_INVALID' });
  // O ladrão deixa uma transferência pendente com o nonce atual.
  const pending = transfer(net, net.founder, vcrypto.IdentityKeypair.generate().address(), 1n * SND);
  recover({ root: root.signBound(message), coSigners: signers([phone, lawyer]) });
  const after = close(net);
  assert.equal(after.getBalance(safe), balance);
  assert.equal(after.getBalance(net.founder.address()), 0n);
  assert.equal(after.getNonce(net.founder.address()), nonce + 1n);
  assert.throws(() => net.ledger.submitAct(pending, evidence(net.founder, pending)));
  assert.equal(supply(after), 10n ** 18n);
  // As mesmas aprovações não servem de novo: o nonce da conta mudou.
  const replay = event(net.ledger, helper, KINDS.RECOVER, { account: net.founder.address(), receiver: safe, approvals: { root: root.signBound(message), coSigners: signers([phone, lawyer]) } });
  assert.throws(() => net.ledger.submitAct(replay, evidence(helper, replay)), (error) => ['RECOVERY_UNAUTHORIZED', 'RECOVERY_EMPTY'].includes(error.code));
});

test('Conta Merkle no consenso: depósito, gasto único, saídas presas ao que foi assinado', () => {
  const net = v10();
  const owner = HybridIdentity.generate();
  const account = createMerkleAccount([hybridLeaf(owner.publicIdentity()), gateLeaf([phone.publicIdentity(), lawyer.publicIdentity()], 2, 1)]);
  const next = createMerkleAccount([hybridLeaf(owner.publicIdentity()), hybridLeaf(lawyer.publicIdentity())]);
  const bob = vcrypto.IdentityKeypair.generate().address();
  act(net, net.founder, KINDS.MERKLE_DEPOSIT, { to: account.address, amountAtomic: (1000n * SND).toString() });
  let state = close(net);
  assert.equal(state.balanceOf(account.address), 1000n * SND);
  const outputs = [{ to: bob, amountAtomic: (300n * SND).toString() }];
  const intent = spendIntentId({ networkId: net.genesis.networkId, address: account.address, nextAddress: next.address, outputs });
  const spend = createSpend(account, 0, { eventId: intent, nextAddress: next.address }, (message) => owner.signBound(message));
  const relayer = vcrypto.IdentityKeypair.generate();
  // Saídas trocadas depois da assinatura não batem com o que o dono assinou.
  assert.throws(() => submitBtc(net.ledger, relayer, KINDS.MERKLE_SPEND, { spend, outputs: [{ to: relayer.address(), amountAtomic: (300n * SND).toString() }] }), { code: 'WRONG_EVENT' });
  const forged = createSpend(account, 0, { eventId: intent, nextAddress: next.address }, (message) => HybridIdentity.generate().signBound(message));
  assert.throws(() => submitBtc(net.ledger, relayer, KINDS.MERKLE_SPEND, { spend: forged, outputs }), { code: 'BAD_SIGNATURE' });
  const tooMuch = [{ to: bob, amountAtomic: (2000n * SND).toString() }];
  const greedy = createSpend(account, 0, { eventId: spendIntentId({ networkId: net.genesis.networkId, address: account.address, nextAddress: next.address, outputs: tooMuch }), nextAddress: next.address }, (message) => owner.signBound(message));
  assert.throws(() => submitBtc(net.ledger, relayer, KINDS.MERKLE_SPEND, { spend: greedy, outputs: tooMuch }), { code: 'INSUFFICIENT_BALANCE' });
  submitBtc(net.ledger, relayer, KINDS.MERKLE_SPEND, { spend, outputs });
  state = close(net);
  assert.equal(state.getBalance(bob), 300n * SND);
  assert.equal(state.balanceOf(next.address), 700n * SND);
  assert.equal(state.balanceOf(account.address), 0n);
  assert.ok(state.accountRules.isSpent(account.address));
  // O endereço gasto não gasta de novo nem recebe mais nada.
  assert.throws(() => submitBtc(net.ledger, relayer, KINDS.MERKLE_SPEND, { spend, outputs }), { code: 'MERKLE_ADDRESS_SPENT' });
  assert.throws(() => submitBtc(net.ledger, net.founder, KINDS.MERKLE_DEPOSIT, { to: account.address, amountAtomic: '1' }), { code: 'MERKLE_ADDRESS_SPENT' });
  assert.equal(supply(state), 10n ** 18n);
  // O estado das regras entra na raiz, no snapshot e na prova de conta.
  const restored = VlockLedger.fromSnapshot(net.ledger.snapshot(), { protocolVersion: CONVERSION_PROTOCOL, nativePolicy: net.genesis.nativePolicy });
  assert.equal(restored.root, net.ledger.root);
  assert.equal(restored.getState().balanceOf(next.address), 700n * SND);
  const proof = state.createInclusionProof(bob);
  assert.ok(verifyKoAccountProof(proof, net.ledger.root));
  assert.ok(!verifyKoAccountProof({ ...proof, accountRulesRoot: '00'.repeat(32) }, net.ledger.root));
});

test('conta governada não deposita em Conta Merkle sem passar pelo portão', () => {
  const net = v10();
  act(net, net.founder, KINDS.POLICY_SET, { policy: policyFor(net, net.founder) }); close(net);
  const account = createMerkleAccount([hybridLeaf(HybridIdentity.generate().publicIdentity())]);
  assert.throws(() => submitBtc(net.ledger, net.founder, KINDS.MERKLE_DEPOSIT, { to: account.address, amountAtomic: '1' }), { code: 'AUTHORITY_EXTENSION_UNSUPPORTED' });
});
