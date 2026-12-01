'use strict';
const { createHash } = require('node:crypto');
const { encodeAddress, rawPublicKey, sign, verify, base32NoPadding } = require('../vlock7sin-js/src/crypto');
const { verifyHybridBoundSignature, HYBRID_BOUND_POLICY } = require('../vlock7sin-js/src/hybridCrypto');
const { validateContract, deployContract, callContract, KoProgramError } = require('./runtime');
const codec = require('./messages');
const HYBRID_CALLER_DOMAIN = Buffer.from('VLOCK7SIN/KO-HYBRID-CALLER/v1\0', 'ascii');
function fail(code, message) { throw new KoProgramError(code, message); }
// Hybrid callers live in their own address domain. An Ed25519-only envelope
// derives addresses from another domain, so it can never act as a hybrid caller.
function hybridAddress(fingerprint) {
  if (typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(fingerprint)) fail('KO_ENVELOPE_INVALID', 'Canonical hybrid fingerprint required.');
  return `v7${base32NoPadding(createHash('sha3-256').update(HYBRID_CALLER_DOMAIN).update(Buffer.from(fingerprint, 'hex')).digest().subarray(0, 20))}`;
}
function isHybridIdentity(key) { return Boolean(key && typeof key.signBound === 'function' && typeof key.publicIdentity === 'function'); }
function signed(schema, payload, key) {
  if (isHybridIdentity(key)) {
    const signer = key.publicIdentity();
    const bytes = Buffer.from(codec.hybridSigningText(schema, signer.fingerprint, payload), 'utf8');
    return JSON.parse(JSON.stringify({ schema, signer, payload, signature: key.signBound(bytes) }));
  }
  const publicKey = rawPublicKey(require('node:crypto').createPublicKey(key)).toString('hex');
  const bytes = Buffer.from(codec.signingText(schema, publicKey, payload), 'utf8');
  return { schema, publicKey, payload, signature: sign(key, bytes).toString('hex') };
}
function signDeployment(artifact, options, privateKey) {
  const policy = validateContract(artifact);
  return signed(codec.DEPLOY_SCHEMA, codec.deploymentPayload(policy, options), privateKey);
}
function signCall(artifact, state, request, privateKey) {
  const policy = validateContract(artifact);
  return signed(codec.CALL_SCHEMA, codec.callPayload(policy, state, request), privateKey);
}
function authenticate(input, schema, artifact) {
  const message = codec.envelope(input);
  if (message.schema !== schema) fail('KO_SIGNING_DOMAIN', 'Envelope is for a different operation.');
  if (message.payload.programSha256 !== artifact.programSha256) fail('KO_PROGRAM_MISMATCH', 'Envelope targets another program.');
  if (codec.isHybrid(message)) {
    const bytes = Buffer.from(codec.hybridSigningText(message.schema, message.signer.fingerprint, message.payload), 'utf8');
    if (!verifyHybridBoundSignature(message.signer, bytes, message.signature)) fail('KO_SIGNATURE_INVALID', 'Hybrid Ed25519 + ML-DSA-65 signature did not verify.');
    return { message, caller: hybridAddress(message.signer.fingerprint), policy: HYBRID_BOUND_POLICY };
  }
  const publicKey = Buffer.from(message.publicKey, 'hex');
  if (!verify(publicKey, Buffer.from(codec.signingText(message.schema, message.publicKey, message.payload), 'utf8'), Buffer.from(message.signature, 'hex'))) fail('KO_SIGNATURE_INVALID', 'Ed25519 signature did not verify.');
  return { message, caller: encodeAddress(publicKey), policy: null };
}
// Existing Ed25519 receipts keep their exact shape; hybrid receipts name the policy.
function signedReceipt(receipt, caller, policy) { return { ...receipt, signatureVerified: true, caller, ...(policy ? { signaturePolicy: policy } : {}) }; }
function deploySignedContract(input, envelope) {
  const artifact = validateContract(input), { message, caller, policy } = authenticate(envelope, codec.DEPLOY_SCHEMA, artifact);
  const { networkId, salt, gasLimit } = message.payload;
  return signedReceipt(deployContract(artifact, { caller, networkId, salt, gasLimit }), caller, policy);
}
function callSignedContract(input, state, envelope) {
  const artifact = validateContract(input), { message, caller, policy } = authenticate(envelope, codec.CALL_SCHEMA, artifact);
  const { networkId, contractId, expectedRevision, expectedStateRoot, method, args, gasLimit } = message.payload;
  if (networkId !== state.networkId) fail('KO_NETWORK_MISMATCH', 'Envelope targets another network.');
  if (contractId !== state.contractId) fail('KO_CONTRACT_MISMATCH', 'Envelope targets another contract.');
  if (expectedStateRoot !== state.stateRoot) fail('KO_STALE_STATE', 'Envelope targets a different state root.');
  return signedReceipt(callContract(artifact, state, { caller, method, args, expectedRevision, gasLimit }), caller, policy);
}
module.exports = Object.freeze({ HYBRID_BOUND_POLICY, hybridAddress, signDeployment, signCall, deploySignedContract, callSignedContract });
