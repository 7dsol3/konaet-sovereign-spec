'use strict';

// Gênese 0 da KONAET: o registro inaugural da rede. Texto do fundador, hash SHA3-512,
// assinatura Ed25519 da chave do fundador e um bloco do Bitcoin que prova que o registro
// não foi escrito antes dele. Toda gênese v9 carrega este registro e o confere.

const { createHash } = require('node:crypto');
const { canonicalBytes } = require('../../vlock7sin-js/src/causalGraph');
const { crypto: vlockCrypto } = require('../../vlock7sin-js/src');

const SCHEMA = 'konaet-genesis-0-v1';
const DOMAIN_HASH = Buffer.from('KONAET/GENESIS-0/v1\0', 'ascii');
const DOMAIN_SIGNATURE = Buffer.from('KONAET/GENESIS-0/SIGNATURE/v1\0', 'ascii');
const FIELDS = Object.freeze([
  'schema', 'network', 'block', 'event', 'author', 'identity', 'principle', 'principle_pt', 'message', 'manifesto',
  'signed_as', 'hash_algorithm', 'signature_algorithm', 'previous_hash', 'created_at', 'bitcoin_not_before',
  'prior_evidence', 'founder',
]);
const SEALED_FIELDS = Object.freeze([...FIELDS, 'hash', 'signature']);

class Genesis0Error extends Error {
  constructor(code, message) { super(message); this.name = 'Genesis0Error'; this.code = code; }
}
const fail = (code, message) => { throw new Genesis0Error(code, message); };

function exact(value, fields, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.getPrototypeOf(value) !== Object.prototype) fail('GENESIS0_INVALID', `${label} must be an object.`);
  const keys = Object.keys(value).sort();
  const want = [...fields].sort();
  if (keys.length !== want.length || keys.some((key, index) => key !== want[index])) fail('GENESIS0_FIELDS', `${label} fields are not exact.`);
}
function text(value, label, maximum) {
  if (typeof value !== 'string' || !value.length || value !== value.normalize('NFC') || Buffer.byteLength(value, 'utf8') > maximum
    || /[\u0000-\u0008\u000b-\u001f\u007f]/.test(value)) fail('GENESIS0_TEXT', `${label} is not valid text.`);
  return value;
}
const hex = (value, bytes, label) => {
  if (typeof value !== 'string' || !new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value)) fail('GENESIS0_HEX', `${label} must be ${bytes} bytes of lowercase hex.`);
  return value;
};

/** Confere o conteúdo do registro (sem hash e sem assinatura) e devolve uma cópia congelada. */
function normalizeBody(input) {
  exact(input, FIELDS, 'genesis 0');
  if (input.schema !== SCHEMA || input.network !== 'KONAET' || input.block !== 0 || input.event !== 'GENESIS_CAUSAL'
    || input.hash_algorithm !== 'SHA3-512' || input.signature_algorithm !== 'Ed25519' || input.previous_hash !== null) {
    fail('GENESIS0_CONSTANTS', 'Genesis 0 constants do not match.');
  }
  for (const [key, max] of [['author', 128], ['identity', 64], ['principle', 128], ['principle_pt', 128], ['message', 280], ['manifesto', 2048], ['signed_as', 128]]) text(input[key], key, max);
  const createdAt = new Date(input.created_at);
  if (typeof input.created_at !== 'string' || !Number.isFinite(createdAt.getTime()) || createdAt.toISOString() !== input.created_at) fail('GENESIS0_TIME', 'created_at must be canonical ISO-8601 UTC.');
  exact(input.bitcoin_not_before, ['height', 'hash'], 'bitcoin_not_before');
  if (!Number.isSafeInteger(input.bitcoin_not_before.height) || input.bitcoin_not_before.height < 1) fail('GENESIS0_BITCOIN', 'Bitcoin height is invalid.');
  hex(input.bitcoin_not_before.hash, 32, 'bitcoin_not_before.hash');
  exact(input.prior_evidence, ['authorship_manifest_sha256', 'authorship_record_sha256', 'authorship_event'], 'prior_evidence');
  hex(input.prior_evidence.authorship_manifest_sha256, 32, 'authorship_manifest_sha256');
  hex(input.prior_evidence.authorship_record_sha256, 32, 'authorship_record_sha256');
  hex(input.prior_evidence.authorship_event, 32, 'authorship_event');
  exact(input.founder, ['address', 'public_key'], 'founder');
  hex(input.founder.public_key, 32, 'founder.public_key');
  if (vlockCrypto.encodeAddress(Buffer.from(input.founder.public_key, 'hex')) !== input.founder.address) fail('GENESIS0_FOUNDER', 'Founder address does not match the public key.');
  return JSON.parse(JSON.stringify(input));
}

/** SHA3-512 do registro, com separação de domínio e codificação canônica dos nós. */
function hashGenesis0(body) {
  return createHash('sha3-512').update(DOMAIN_HASH).update(canonicalBytes(normalizeBody(body))).digest('hex');
}
const signingMessage = (hash) => Buffer.concat([DOMAIN_SIGNATURE, Buffer.from(hex(hash, 64, 'hash'), 'hex')]);

/** Assina com a identidade do fundador (IdentityKeypair). A chave só é usada aqui, no aparelho dele. */
function sealGenesis0(body, founder) {
  const normalized = normalizeBody(body);
  if (founder.address() !== normalized.founder.address || founder.publicBytes().toString('hex') !== normalized.founder.public_key) fail('GENESIS0_FOUNDER', 'Signer is not the declared founder.');
  const hash = hashGenesis0(normalized);
  const signature = Buffer.from(founder.sign(signingMessage(hash))).toString('hex');
  return verifyGenesis0({ ...normalized, hash, signature });
}

/** Confere hash e assinatura; devolve o registro congelado. */
function verifyGenesis0(record) {
  exact(record, SEALED_FIELDS, 'genesis 0');
  const { hash, signature, ...body } = record;
  const expected = hashGenesis0(body);
  if (hex(hash, 64, 'hash') !== expected) fail('GENESIS0_HASH', 'Genesis 0 hash does not match its content.');
  hex(signature, 64, 'signature');
  if (!vlockCrypto.verify(Buffer.from(body.founder.public_key, 'hex'), signingMessage(hash), Buffer.from(signature, 'hex'))) fail('GENESIS0_SIGNATURE', 'Founder signature is invalid.');
  return deepFreeze({ ...normalizeBody(body), hash, signature });
}

function deepFreeze(value) {
  if (value && typeof value === 'object') { for (const item of Object.values(value)) deepFreeze(item); Object.freeze(value); }
  return value;
}

module.exports = Object.freeze({
  GENESIS0_SCHEMA: SCHEMA,
  GENESIS0_FIELDS: FIELDS,
  Genesis0Error,
  hashGenesis0,
  sealGenesis0,
  verifyGenesis0,
  genesis0SigningMessage: signingMessage,
});
