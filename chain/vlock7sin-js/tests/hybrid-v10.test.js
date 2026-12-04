'use strict';

// Assinatura híbrida obrigatória na v10: toda transação de conta leva Ed25519 e ML-DSA-65
// (FIPS 204) sobre os mesmos bytes, presas à rede, à conta e ao nonce; e cada conta fica
// presa à identidade híbrida com que assinou pela primeira vez.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { crypto: vcrypto, VlockLedger, createTransfer } = require('../src');
const { ContractEvent } = require('../src/contractEvent');
const { runtime, auth } = require('../src/koProgramRuntime');
const { verifyKoAccountProof } = require('../src/koState');
const { CONVERSION_PROTOCOL } = require('../src/koConsensusProfile');
const { createHybridTransferAuthorization } = require('../src/hybridTransferAuthorization');
const { createGenesis, HYBRID_TRANSFER_PROFILE } = require('../../network/sovereign');
const { v10, hybridOf, evidence } = require('./helpers/konaetV10');

const root = path.resolve(__dirname, '../../..');

function transfer(net, sender, receiverAddress, amountAtomic) {
  const state = net.ledger.getState();
  return createTransfer({
    networkId: Number(net.genesis.networkId), sequence: state.sequence + 1n, nonce: state.getNonce(sender.address()) + 1n,
    timestampMs: 1_800_000_000_000n, previousRoot: state.root(), amountAtomic, senderPublicKey: sender.publicBytes(), receiverAddress, memo: '',
  }, sender);
}

function flip(base64) { const bytes = Buffer.from(base64, 'base64'); bytes[10] ^= 1; return bytes.toString('base64'); }

test('v10 exige o perfil híbrido na gênese e o ledger não deixa desligar', () => {
  const net = v10();
  assert.equal(net.genesis.transferAuthorizationProfile, HYBRID_TRANSFER_PROFILE);
  assert.throws(() => createGenesis({ ...net.options, transferAuthorizationProfile: null }), { code: 'CONVERSION_HYBRID_REQUIRED' });
  const ledger = new VlockLedger({ state: net.ledger.getState(), protocolVersion: CONVERSION_PROTOCOL, nativePolicy: net.genesis.nativePolicy, requireHybridTransferAuthorization: false });
  assert.equal(ledger.requireHybridTransferAuthorization, true);
  assert.equal(net.ledger.getState().identityBindings.size, 0);
});

test('transferência sem as duas assinaturas, com uma delas adulterada ou com só uma é recusada', () => {
  const net = v10();
  const bob = vcrypto.IdentityKeypair.generate().address();
  const event = transfer(net, net.founder, bob, 1000n);
  const good = evidence(net.founder, event);
  assert.throws(() => net.ledger.submitAct(event), { code: 'HYBRID_AUTHORIZATION_REQUIRED' });
  const signature = good.authorization.signature;
  const variants = [
    { ...signature, mlDsa65Signature: flip(signature.mlDsa65Signature) },
    { ...signature, ed25519Signature: flip(signature.ed25519Signature) },
    { ...signature, mlDsa65Signature: '' },
    (({ mlDsa65Signature, ...onlyEd25519 }) => onlyEd25519)(signature),
  ];
  for (const variant of variants) {
    assert.throws(() => net.ledger.submitAct(event, { ...good, authorization: { ...good.authorization, signature: variant } }), { code: 'INVALID_HYBRID_AUTHORIZATION' });
  }
  // A autorização de outra transação (outro valor) não serve para esta.
  const other = transfer(net, net.founder, bob, 2000n);
  assert.throws(() => net.ledger.submitAct(event, evidence(net.founder, other)), { code: 'INVALID_HYBRID_AUTHORIZATION' });
  // Identidade híbrida de outra conta (Ed25519 diferente do remetente) também não.
  const stranger = vcrypto.IdentityKeypair.generate();
  assert.throws(() => createHybridTransferAuthorization(event, hybridOf(stranger)), /does not match the transfer sender/);
  net.ledger.submitAct(event, good);
  net.ledger.closeConstellation();
  assert.equal(net.ledger.getState().getBalance(bob), 1000n);
});

test('a conta fica presa à primeira identidade híbrida: Ed25519 roubada com outra ML-DSA-65 é recusada', () => {
  const net = v10();
  const bob = vcrypto.IdentityKeypair.generate().address();
  const first = transfer(net, net.founder, bob, 10n);
  const proof = evidence(net.founder, first);
  net.ledger.submitAct(first, proof); net.ledger.closeConstellation();
  const fingerprint = proof.authorization.signerFingerprint;
  assert.equal(net.ledger.getState().identityFingerprint(net.founder.address()), fingerprint);
  // Quem tem só a Ed25519 do fundador gera a sua própria ML-DSA-65: a assinatura confere, mas a conta não é dele.
  const thief = hybridOf(net.founder, true);
  const theft = transfer(net, net.founder, vcrypto.IdentityKeypair.generate().address(), 999n);
  assert.throws(() => net.ledger.submitAct(theft, evidence(net.founder, theft, thief)), { code: 'HYBRID_IDENTITY_MISMATCH' });
  // A identidade legítima continua assinando.
  const second = transfer(net, net.founder, bob, 20n);
  net.ledger.submitAct(second, evidence(net.founder, second)); net.ledger.closeConstellation();
  assert.equal(net.ledger.getState().getBalance(bob), 30n);
  // Repetir a mesma transação com a mesma autorização é recusado.
  assert.throws(() => net.ledger.submitAct(second, evidence(net.founder, second)), (error) => ['DUPLICATE_ACT', 'STALE_ROOT', 'NONCE_REPLAY'].includes(error.code));
  // A ligação entra na raiz do estado e sobrevive ao snapshot.
  const restored = VlockLedger.fromSnapshot(net.ledger.snapshot(), { protocolVersion: CONVERSION_PROTOCOL, nativePolicy: net.genesis.nativePolicy });
  assert.equal(restored.root, net.ledger.root);
  assert.equal(restored.getState().identityFingerprint(net.founder.address()), fingerprint);
  const proofOfAccount = net.ledger.getState().createInclusionProof(net.founder.address());
  assert.equal(proofOfAccount.format, 'vlock7sin-ko-account-proof-v3');
  assert.ok(verifyKoAccountProof(proofOfAccount, net.ledger.root));
  assert.ok(!verifyKoAccountProof({ ...proofOfAccount, identityBindingsRoot: '00'.repeat(32) }, net.ledger.root));
});

test('a transação e a autorização ficam presas à rede: outra rede v10 recusa as duas', () => {
  const net = v10();
  const other = v10();
  const event = transfer(net, net.founder, vcrypto.IdentityKeypair.generate().address(), 5n);
  const proof = evidence(net.founder, event);
  assert.throws(() => other.ledger.submitAct(event, proof), (error) => ['INVALID_ACT', 'STALE_ROOT', 'INVALID_HYBRID_AUTHORIZATION'].includes(error.code));
});

test('contratos .ko na v10 também exigem as duas assinaturas', () => {
  const net = v10();
  const source = fs.readFileSync(path.join(root, 'chain/ko-program/examples/RegistryToken.ko'), 'utf8');
  const state = net.ledger.getState();
  const artifact = runtime.compileContract(source);
  const envelope = auth.signDeployment(artifact, { networkId: net.genesis.networkId, salt: '0', gasLimit: 10000 }, net.founder.privateKeyObject());
  const deploy = new ContractEvent({ source, envelope, previousRoot: state.root().toString('hex'), sequence: (state.sequence + 1n).toString(),
    nonce: (state.getNonce(net.founder.address()) + 1n).toString(), signature: '' }).sign(net.founder);
  assert.throws(() => net.ledger.submitAct(deploy), { code: 'HYBRID_AUTHORIZATION_REQUIRED' });
  net.ledger.submitAct(deploy, evidence(net.founder, deploy));
  net.ledger.closeConstellation();
  assert.equal(net.ledger.getState().contracts().length, 1);
  assert.ok(net.ledger.getState().identityFingerprint(net.founder.address()));
});
