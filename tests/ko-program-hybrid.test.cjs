'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const test = require('node:test');
const { compileContract } = require('../chain/ko-program/runtime');
const { signDeployment, signCall, deploySignedContract, callSignedContract, hybridAddress, HYBRID_BOUND_POLICY } = require('../chain/ko-program/auth');
const { createSignedStore, callSignedStore, recoverStore } = require('../chain/ko-program/store');
const { envelope: checkEnvelope } = require('../chain/ko-program/messages');
const { HybridIdentity } = require('../chain/vlock7sin-js/src/hybridCrypto');
const { encodeAddress } = require('../chain/vlock7sin-js/src/crypto');
const { ContractEvent } = require('../chain/vlock7sin-js/src/contractEvent');
const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'chain/ko-program/examples/KonaetAsset.ko'), 'utf8');
const artifact = compileContract(source);
const owner = HybridIdentity.generate(), holder = HybridIdentity.generate();
const classical = crypto.generateKeyPairSync('ed25519').privateKey;
const options = { networkId: '77', salt: '0', gasLimit: 10000 };
const copy = value => JSON.parse(JSON.stringify(value));
const deployment = signDeployment(artifact, options, owner);
const initial = deploySignedContract(artifact, deployment);
const holderAddress = hybridAddress(holder.publicIdentity().fingerprint);
function temporary(t) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'konaet-hybrid-program-'));
  t.after(() => { const target = path.resolve(base); assert.ok(target.startsWith(path.resolve(os.tmpdir()) + path.sep));
    assert.match(path.basename(target), /^konaet-hybrid-program-/); fs.rmSync(target, { force: true, recursive: true }); });
  return base;
}

test('hybrid deployment and calls verify Ed25519 and ML-DSA-65 and name the policy', () => {
  assert.equal(initial.signaturePolicy, HYBRID_BOUND_POLICY);
  assert.equal(initial.state.deployer, hybridAddress(owner.publicIdentity().fingerprint));
  assert.equal(initial.state.storage.owner, initial.state.deployer);
  const minted = callSignedContract(artifact, initial.state, signCall(artifact, initial.state, { method: 'mint', args: [holderAddress, '500'], gasLimit: 10000 }, owner));
  assert.equal(minted.signaturePolicy, HYBRID_BOUND_POLICY); assert.equal(minted.result, '500');
  const moved = callSignedContract(artifact, minted.state, signCall(artifact, minted.state, { method: 'transfer', args: [initial.state.deployer, '20'], gasLimit: 10000 }, holder));
  assert.equal(moved.caller, holderAddress); assert.deepEqual(moved.events[0].values, [holderAddress, initial.state.deployer, '20']);
});

test('changing either signature, the payload or the identity rejects the envelope', () => {
  const request = { method: 'mint', args: [holderAddress, '1'], gasLimit: 10000 };
  const signed = signCall(artifact, initial.state, request, owner);
  for (const field of ['ed25519Signature', 'mlDsa65Signature']) {
    const forged = copy(signed), bytes = Buffer.from(forged.signature[field], 'base64'); bytes[7] ^= 1;
    forged.signature[field] = bytes.toString('base64');
    assert.throws(() => callSignedContract(artifact, initial.state, forged), { code: 'KO_SIGNATURE_INVALID' });
  }
  const changed = copy(signed); changed.payload.args = [holderAddress, '2'];
  assert.throws(() => callSignedContract(artifact, initial.state, changed), { code: 'KO_SIGNATURE_INVALID' });
  const swapped = copy(signed); swapped.signer = copy(holder.publicIdentity());
  assert.throws(() => callSignedContract(artifact, initial.state, swapped), /Hybrid signature names another signer/);
  const relabeled = copy(signed); relabeled.signer.mlDsa65PublicKeyDer = copy(holder.publicIdentity()).mlDsa65PublicKeyDer;
  assert.throws(() => callSignedContract(artifact, initial.state, relabeled), { code: 'KO_SIGNATURE_INVALID' });
});

test('a classical Ed25519 key cannot act as the hybrid owner, even with the same Ed25519 key material', () => {
  const edKey = crypto.generateKeyPairSync('ed25519').privateKey;
  const identity = new HybridIdentity({ ed25519PrivateKey: edKey, mlDsa65PrivateKey: crypto.generateKeyPairSync('ml-dsa-65').privateKey,
    mlKem768PrivateKey: crypto.generateKeyPairSync('ml-kem-768').privateKey });
  const deployed = deploySignedContract(artifact, signDeployment(artifact, options, identity)).state;
  const downgrade = signCall(artifact, deployed, { method: 'mint', args: [holderAddress, '1'], gasLimit: 10000 }, edKey);
  assert.throws(() => callSignedContract(artifact, deployed, downgrade), { code: 'KO_REQUIRE_FAILED' });
  assert.notEqual(encodeAddress(crypto.createPublicKey(edKey)), deployed.deployer);
  const other = signCall(artifact, initial.state, { method: 'mint', args: [holderAddress, '1'], gasLimit: 10000 }, classical);
  assert.throws(() => callSignedContract(artifact, initial.state, other), { code: 'KO_REQUIRE_FAILED' });
});

test('a hybrid store pins the policy: classical calls are refused and replay revalidates both signatures', t => {
  const store = path.join(temporary(t), 'asset');
  createSignedStore(store, artifact, deployment);
  const restored = recoverStore(store);
  assert.equal(restored.signaturePolicy, 'hybrid');
  const minted = callSignedStore(store, signCall(artifact, restored.state, { method: 'mint', args: [holderAddress, '9'], gasLimit: 10000 }, owner));
  assert.equal(minted.result, '9');
  const classicalCall = signCall(artifact, minted.state, { method: 'balanceOf', args: [holderAddress], gasLimit: 10000 }, classical);
  assert.throws(() => callSignedStore(store, classicalCall), { code: 'KO_SIGNATURE_POLICY' });
  const replayed = recoverStore(store);
  assert.equal(replayed.committedCalls, 1); assert.deepEqual(replayed.state, minted.state);
});

test('consensus events refuse hybrid envelopes until a hybrid consensus profile exists', () => {
  const event = { envelope: deployment, source, sequence: '1', nonce: '1', previousRoot: '0'.repeat(64), signature: '' };
  assert.throws(() => new ContractEvent(event), /hybrid contract envelopes require a hybrid consensus profile/);
  assert.equal(checkEnvelope(copy(deployment)).signer.fingerprint, owner.publicIdentity().fingerprint);
});

test('CLI creates encrypted hybrid keys and runs a signed hybrid session end to end', t => {
  const base = temporary(t), cli = path.join(root, 'chain/ko-program/cli.js');
  const env = { ...process.env, KONAET_KO_KEY_PASSPHRASE: 'senha-de-teste-hibrida' };
  const run = (...args) => {
    const result = spawnSync(process.execPath, [cli, ...args], { cwd: base, env, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr); return JSON.parse(result.stdout);
  };
  const keys = run('keygen-hybrid', 'owner-keys.json');
  assert.equal(keys.policy, HYBRID_BOUND_POLICY); assert.equal(keys.encrypted, true);
  const stored = fs.readFileSync(path.join(base, 'owner-keys.json'), 'utf8');
  assert.equal((stored.match(/BEGIN ENCRYPTED PRIVATE KEY/g) || []).length, 3);
  fs.writeFileSync(path.join(base, 'asset.ko'), source);
  fs.writeFileSync(path.join(base, 'deploy.json'), JSON.stringify(options));
  fs.writeFileSync(path.join(base, 'mint.json'), JSON.stringify({ method: 'mint', args: [keys.address, '42'], gasLimit: 10000 }));
  run('compile', 'asset.ko', 'asset.json');
  const deploy = run('sign-deploy', 'asset.json', 'deploy.json', 'owner-keys.json', 'deploy-envelope.json');
  assert.equal(deploy.signerFingerprint, keys.fingerprint);
  run('deploy-signed', 'asset.json', 'state', 'deploy-envelope.json');
  run('sign-call', 'state', 'mint.json', 'owner-keys.json', 'mint-envelope.json');
  const minted = run('call-signed', 'state', 'mint-envelope.json');
  assert.equal(minted.result, '42'); assert.equal(minted.caller, keys.address);
  const status = run('status', 'state');
  assert.equal(status.committedCalls, 1); assert.equal(status.state.storage.supply, '42');
  const wrong = spawnSync(process.execPath, [cli, 'sign-call', 'state', 'mint.json', 'owner-keys.json', 'other.json'], { cwd: base, env: { ...env, KONAET_KO_KEY_PASSPHRASE: 'senha-errada-123' }, encoding: 'utf8' });
  assert.notEqual(wrong.status, 0); assert.equal(fs.existsSync(path.join(base, 'other.json')), false);
});
