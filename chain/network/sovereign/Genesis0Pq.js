'use strict';

// Selo pós-quântico da Gênese 0.
//
// A Gênese 0 foi assinada com Ed25519 e carimbada no Bitcoin. Um computador quântico
// grande o bastante forjaria assinaturas Ed25519 no futuro, mas não reescreveria o
// carimbo do Bitcoin. Este selo liga, antes desse dia, uma chave ML-DSA-65 (FIPS 204)
// ao fundador: a MESMA chave Ed25519 da Gênese 0 e a chave ML-DSA-65 nova assinam juntas
// o hash da Gênese 0. O selo também é carimbado no Bitcoin, então a ligação fica datada
// por algo que não depende de nenhuma das duas assinaturas.
//
// O registro da Gênese 0 não muda: o selo só aponta para o hash e a assinatura dela.

const { createHash, createPublicKey } = require('node:crypto');
const { canonicalBytes } = require('../../vlock7sin-js/src/causalGraph');
const { encodeAddress, rawPublicKey } = require('../../vlock7sin-js/src/crypto');
const { normalizePublicIdentity, verifyHybridBoundSignature } = require('../../vlock7sin-js/src/hybridCrypto');
const { verifyGenesis0 } = require('./Genesis0');

const SCHEMA = 'konaet-genesis-0-pq-seal-v1';
const EVENT = 'GENESIS_0_POST_QUANTUM_SEAL';
const DOMAIN_HASH = Buffer.from('KONAET/GENESIS-0-PQ/v1\0', 'ascii');
const DOMAIN_SIGNATURE = Buffer.from('KONAET/GENESIS-0-PQ/SIGNATURE/v1\0', 'ascii');
const ALGORITHMS = Object.freeze({
  hash: 'SHA3-512',
  signature: 'Ed25519 + ML-DSA-65 (FIPS 204)',
  key_encapsulation: 'ML-KEM-768 (FIPS 203)',
});
const STATEMENT = 'A chave ML-DSA-65 desta identidade pertence ao fundador da KONAET. '
  + 'A mesma chave Ed25519 que assinou a Gênese 0 assina este selo junto com ela, '
  + 'para que a origem continue verificável depois dos computadores quânticos.';
const FIELDS = Object.freeze(['schema', 'network', 'event', 'genesis_0', 'founder', 'post_quantum_identity',
  'algorithms', 'statement', 'created_at', 'bitcoin_not_before']);
const SEALED_FIELDS = Object.freeze([...FIELDS, 'hash', 'signature']);

class Genesis0PqError extends Error {
  constructor(code, message) { super(message); this.name = 'Genesis0PqError'; this.code = code; }
}
const fail = (code, message) => { throw new Genesis0PqError(code, message); };

function exact(value, fields, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) {
    fail('GENESIS0_PQ_INVALID', `${label} must be a plain object.`);
  }
  const keys = Object.keys(value).sort();
  const want = [...fields].sort();
  if (keys.length !== want.length || keys.some((key, index) => key !== want[index])) fail('GENESIS0_PQ_FIELDS', `${label} fields are not exact.`);
}
const hex = (value, bytes, label) => {
  if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)) {
    fail('GENESIS0_PQ_HEX', `${label} must be ${bytes} bytes of lowercase hex.`);
  }
  return value;
};

function identityEd25519Hex(publicIdentity) {
  const normalized = normalizePublicIdentity(publicIdentity);
  return rawPublicKey(createPublicKey({
    key: Buffer.from(normalized.identity.ed25519PublicKeyDer, 'base64'), format: 'der', type: 'spki',
  })).toString('hex');
}

/** Confere o corpo do selo contra a Gênese 0 oficial e devolve uma cópia. */
function normalizeBody(input, genesis0) {
  exact(input, FIELDS, 'genesis 0 pq seal');
  if (input.schema !== SCHEMA || input.network !== 'KONAET' || input.event !== EVENT) fail('GENESIS0_PQ_CONSTANTS', 'Seal constants do not match.');
  if (input.statement !== STATEMENT) fail('GENESIS0_PQ_STATEMENT', 'Seal statement is not the official text.');
  exact(input.algorithms, Object.keys(ALGORITHMS), 'algorithms');
  for (const [key, value] of Object.entries(ALGORITHMS)) if (input.algorithms[key] !== value) fail('GENESIS0_PQ_CONSTANTS', 'Seal algorithms do not match.');
  exact(input.genesis_0, ['hash', 'signature'], 'genesis_0');
  if (hex(input.genesis_0.hash, 64, 'genesis_0.hash') !== genesis0.hash
    || hex(input.genesis_0.signature, 64, 'genesis_0.signature') !== genesis0.signature) {
    fail('GENESIS0_PQ_WRONG_GENESIS', 'Seal does not point to this Genesis 0.');
  }
  exact(input.founder, ['address', 'public_key'], 'founder');
  if (input.founder.address !== genesis0.founder.address || input.founder.public_key !== genesis0.founder.public_key) {
    fail('GENESIS0_PQ_FOUNDER', 'Seal founder is not the Genesis 0 founder.');
  }
  if (encodeAddress(Buffer.from(hex(input.founder.public_key, 32, 'founder.public_key'), 'hex')) !== input.founder.address) {
    fail('GENESIS0_PQ_FOUNDER', 'Founder address does not match the public key.');
  }
  let identityEd;
  try { identityEd = identityEd25519Hex(input.post_quantum_identity); } catch (error) {
    fail('GENESIS0_PQ_IDENTITY', `Post-quantum identity is invalid: ${error.message}`);
  }
  if (identityEd !== input.founder.public_key) {
    fail('GENESIS0_PQ_NOT_FOUNDER_KEY', 'The hybrid identity must reuse the Genesis 0 founder Ed25519 key.');
  }
  const createdAt = new Date(input.created_at);
  if (typeof input.created_at !== 'string' || !Number.isFinite(createdAt.getTime()) || createdAt.toISOString() !== input.created_at) {
    fail('GENESIS0_PQ_TIME', 'created_at must be canonical ISO-8601 UTC.');
  }
  if (createdAt.getTime() < new Date(genesis0.created_at).getTime()) fail('GENESIS0_PQ_TIME', 'The seal cannot predate Genesis 0.');
  exact(input.bitcoin_not_before, ['height', 'hash'], 'bitcoin_not_before');
  if (!Number.isSafeInteger(input.bitcoin_not_before.height) || input.bitcoin_not_before.height <= genesis0.bitcoin_not_before.height) {
    fail('GENESIS0_PQ_BITCOIN', 'The seal must cite a Bitcoin block after the Genesis 0 block.');
  }
  hex(input.bitcoin_not_before.hash, 32, 'bitcoin_not_before.hash');
  return JSON.parse(JSON.stringify(input));
}

function hashGenesis0Pq(body, genesis0) {
  return createHash('sha3-512').update(DOMAIN_HASH).update(canonicalBytes(normalizeBody(body, genesis0))).digest('hex');
}
const signingMessage = (hash) => Buffer.concat([DOMAIN_SIGNATURE, Buffer.from(hex(hash, 64, 'hash'), 'hex')]);

/**
 * Sela a Gênese 0 com uma HybridIdentity cuja chave Ed25519 é a do fundador.
 * Roda no computador do fundador; as chaves privadas não saem de lá.
 */
function sealGenesis0Pq(genesis0Record, hybridIdentity, { createdAt = new Date().toISOString(), bitcoinNotBefore }) {
  const genesis0 = verifyGenesis0(genesis0Record);
  if (!hybridIdentity || typeof hybridIdentity.signBound !== 'function') fail('GENESIS0_PQ_KEY', 'A HybridIdentity with private keys is required.');
  const body = {
    schema: SCHEMA,
    network: 'KONAET',
    event: EVENT,
    genesis_0: { hash: genesis0.hash, signature: genesis0.signature },
    founder: { address: genesis0.founder.address, public_key: genesis0.founder.public_key },
    post_quantum_identity: JSON.parse(JSON.stringify(hybridIdentity.publicIdentity())),
    algorithms: { ...ALGORITHMS },
    statement: STATEMENT,
    created_at: createdAt,
    bitcoin_not_before: { height: bitcoinNotBefore?.height, hash: bitcoinNotBefore?.hash },
  };
  const hash = hashGenesis0Pq(body, genesis0);
  const signature = JSON.parse(JSON.stringify(hybridIdentity.signBound(signingMessage(hash))));
  return verifyGenesis0Pq({ ...body, hash, signature }, genesis0);
}

/** Confere selo, hash e as duas assinaturas (Ed25519 e ML-DSA-65); devolve o selo congelado. */
function verifyGenesis0Pq(seal, genesis0Record) {
  const genesis0 = verifyGenesis0(genesis0Record);
  exact(seal, SEALED_FIELDS, 'genesis 0 pq seal');
  const { hash, signature, ...body } = seal;
  const normalized = normalizeBody(body, genesis0);
  if (hex(hash, 64, 'hash') !== hashGenesis0Pq(normalized, genesis0)) fail('GENESIS0_PQ_HASH', 'Seal hash does not match its content.');
  if (!verifyHybridBoundSignature(normalized.post_quantum_identity, signingMessage(hash), signature)) {
    fail('GENESIS0_PQ_SIGNATURE', 'The Ed25519 + ML-DSA-65 signature of the seal is invalid.');
  }
  return deepFreeze({ ...normalized, hash, signature: JSON.parse(JSON.stringify(signature)) });
}

function deepFreeze(value) {
  if (value && typeof value === 'object') { for (const item of Object.values(value)) deepFreeze(item); Object.freeze(value); }
  return value;
}

module.exports = Object.freeze({
  GENESIS0_PQ_SCHEMA: SCHEMA,
  GENESIS0_PQ_STATEMENT: STATEMENT,
  GENESIS0_PQ_ALGORITHMS: ALGORITHMS,
  Genesis0PqError,
  hashGenesis0Pq,
  sealGenesis0Pq,
  verifyGenesis0Pq,
  genesis0PqSigningMessage: signingMessage,
});
