'use strict';

/*
 * Conta Merkle da Konaet: o endereço é o hash de uma raiz Merkle de regras de gasto.
 *
 * - Cada folha é uma regra pós-quântica completa:
 *     HYBRID  Ed25519 + ML-DSA-65 (FIPS 204), as duas obrigatórias;
 *     SLH_DSA SLH-DSA (FIPS 205), só funções de hash: outra família matemática;
 *     GATE    k co-signatários híbridos, só a partir de uma sequência (recuperação com prazo).
 * - Gastar revela só a folha usada e o caminho até a raiz; as outras folhas continuam ocultas.
 * - Todo gasto assina também o próximo endereço. A chave pública exposta no gasto não volta
 *   a proteger saldo: o que sobra vai para uma raiz nova, que ninguém viu.
 *
 * Endereços `vq…` têm 32 bytes de hash (SHA3-256), não 20: margem contra busca quântica.
 */

const { createHash, createPublicKey, verify: nodeVerify } = require('node:crypto');
const { canonicalBytes } = require('./causalGraph');
const { base32NoPadding } = require('./crypto');
const { normalizePublicIdentity, verifyHybridBoundSignature } = require('./hybridCrypto');

const LEAF_SCHEMA = 'konaet.merkle-account.leaf.v1';
const SPEND_SCHEMA = 'konaet.merkle-account.spend.v1';
const DOMAIN_LEAF = Buffer.from('KONAET/MERKLE-ACCOUNT/LEAF/v1\0', 'ascii');
const DOMAIN_NODE = Buffer.from('KONAET/MERKLE-ACCOUNT/NODE/v1\0', 'ascii');
const DOMAIN_ADDRESS = Buffer.from('KONAET/MERKLE-ACCOUNT/ADDRESS/v1\0', 'ascii');
const DOMAIN_SPEND = Buffer.from('KONAET/MERKLE-ACCOUNT/SPEND/v1\0', 'ascii');
const MAX_LEAVES = 16;
const MAX_DEPTH = 4;
const MAX_CO_SIGNERS = 8;
const SLH_DSA_ALGORITHMS = Object.freeze(['slh-dsa-sha2-128s', 'slh-dsa-sha2-192s', 'slh-dsa-shake-256s']);
const ADDRESS_RE = /^vq[a-z2-7]{52}$/;
const HEX32_RE = /^[0-9a-f]{64}$/;

class MerkleAccountError extends Error {
  constructor(code, message) { super(message); this.name = 'MerkleAccountError'; this.code = code; }
}
const fail = (code, message) => { throw new MerkleAccountError(code, message); };

function sha3(...parts) {
  const hash = createHash('sha3-256');
  for (const part of parts) hash.update(part);
  return hash.digest();
}
const compareBytes = (a, b) => Buffer.compare(a, b);
const jsonCopy = (value) => JSON.parse(JSON.stringify(value));

function exact(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('NON_CANONICAL', `${label} has missing or unexpected fields`);
  }
}

function identityFingerprint(identity) {
  try { return normalizePublicIdentity(identity).fingerprint; } catch (error) { return fail('INVALID_IDENTITY', error.message); }
}

/** Confere uma folha e devolve a cópia canônica. */
function normalizeLeaf(input) {
  const leaf = jsonCopy(input);
  if (!leaf || typeof leaf !== 'object' || leaf.schema !== LEAF_SCHEMA) fail('INVALID_LEAF', 'unsupported leaf schema');
  if (leaf.kind === 'HYBRID') {
    exact(leaf, ['schema', 'kind', 'identity'], 'hybrid leaf');
    identityFingerprint(leaf.identity);
  } else if (leaf.kind === 'SLH_DSA') {
    exact(leaf, ['schema', 'kind', 'algorithm', 'publicKeyDer'], 'SLH-DSA leaf');
    if (!SLH_DSA_ALGORITHMS.includes(leaf.algorithm)) fail('INVALID_LEAF', 'unsupported SLH-DSA parameter set');
    let key;
    try { key = createPublicKey({ key: Buffer.from(leaf.publicKeyDer, 'base64'), format: 'der', type: 'spki' }); } catch {
      fail('INVALID_LEAF', 'SLH-DSA public key is invalid');
    }
    if (key.asymmetricKeyType !== leaf.algorithm
      || Buffer.from(leaf.publicKeyDer, 'base64').toString('base64') !== leaf.publicKeyDer) {
      fail('INVALID_LEAF', 'SLH-DSA key does not match its declared parameter set');
    }
  } else if (leaf.kind === 'GATE') {
    exact(leaf, ['schema', 'kind', 'coSigners', 'threshold', 'notBeforeSequence'], 'gate leaf');
    if (!Array.isArray(leaf.coSigners) || !leaf.coSigners.length || leaf.coSigners.length > MAX_CO_SIGNERS) {
      fail('INVALID_LEAF', `a gate leaf needs 1 to ${MAX_CO_SIGNERS} co-signers`);
    }
    const prints = leaf.coSigners.map(identityFingerprint);
    if (prints.some((print, i) => i && prints[i - 1] >= print)) fail('INVALID_LEAF', 'gate co-signers must be sorted by fingerprint and unique');
    if (!Number.isSafeInteger(leaf.threshold) || leaf.threshold < 1 || leaf.threshold > prints.length) fail('INVALID_LEAF', 'invalid gate threshold');
    if (typeof leaf.notBeforeSequence !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(leaf.notBeforeSequence)) {
      fail('INVALID_LEAF', 'notBeforeSequence must be a canonical decimal string');
    }
  } else {
    fail('INVALID_LEAF', 'unknown leaf kind');
  }
  return Object.freeze(leaf);
}

const leafHash = (leaf) => sha3(DOMAIN_LEAF, canonicalBytes(normalizeLeaf(leaf)));
const nodeHash = (a, b) => (compareBytes(a, b) <= 0 ? sha3(DOMAIN_NODE, a, b) : sha3(DOMAIN_NODE, b, a));

function addressFromRoot(root) {
  if (!Buffer.isBuffer(root) || root.length !== 32) fail('INVALID_ROOT', 'root must be 32 bytes');
  return `vq${base32NoPadding(sha3(DOMAIN_ADDRESS, root))}`;
}

function validateAddress(address, label = 'address') {
  if (typeof address !== 'string' || !ADDRESS_RE.test(address)) fail('INVALID_ADDRESS', `${label} must be a canonical vq address`);
  return address;
}

/** Monta a árvore: folhas ordenadas por hash, pares ordenados, nó ímpar sobe sem par. */
function buildTree(leafHashes) {
  const levels = [[...leafHashes].sort(compareBytes)];
  while (levels[levels.length - 1].length > 1) {
    const level = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? nodeHash(level[i], level[i + 1]) : level[i]);
    levels.push(next);
  }
  return levels;
}

function pathFor(levels, hash) {
  let index = levels[0].findIndex((item) => item.equals(hash));
  if (index < 0) fail('LEAF_NOT_IN_TREE', 'leaf is not part of this account');
  const path = [];
  for (let depth = 0; depth < levels.length - 1; depth += 1) {
    const level = levels[depth];
    const sibling = index % 2 === 0 ? index + 1 : index - 1;
    if (sibling < level.length) path.push(level[sibling].toString('hex'));
    index = Math.floor(index / 2);
  }
  return path;
}

function rootFromPath(hash, path) {
  if (!Array.isArray(path) || path.length > MAX_DEPTH || path.some((item) => typeof item !== 'string' || !HEX32_RE.test(item))) {
    fail('INVALID_PATH', `path must have at most ${MAX_DEPTH} canonical 32-byte hashes`);
  }
  return path.reduce((acc, sibling) => nodeHash(acc, Buffer.from(sibling, 'hex')), hash);
}

/** Cria uma conta a partir das folhas públicas. */
function createMerkleAccount(leavesInput) {
  if (!Array.isArray(leavesInput) || !leavesInput.length || leavesInput.length > MAX_LEAVES) {
    fail('INVALID_ACCOUNT', `an account needs 1 to ${MAX_LEAVES} leaves`);
  }
  const leaves = leavesInput.map(normalizeLeaf);
  const hashes = leaves.map(leafHash);
  if (new Set(hashes.map((h) => h.toString('hex'))).size !== hashes.length) fail('DUPLICATE_LEAF', 'leaves must be unique');
  const levels = buildTree(hashes);
  const root = levels[levels.length - 1][0];
  const address = addressFromRoot(root);
  return Object.freeze({
    address,
    root: root.toString('hex'),
    leaves: Object.freeze(leaves),
    proof(index) {
      if (!Number.isSafeInteger(index) || index < 0 || index >= leaves.length) fail('INVALID_LEAF', 'unknown leaf index');
      return Object.freeze({ leaf: leaves[index], path: Object.freeze(pathFor(levels, hashes[index])) });
    },
  });
}

/** Bytes que toda autorização de gasto assina: conta, próximo endereço, evento e folha. */
function spendMessage({ address, nextAddress, eventId, leafHashHex }) {
  validateAddress(address);
  validateAddress(nextAddress, 'nextAddress');
  if (!HEX32_RE.test(String(eventId))) fail('INVALID_EVENT', 'eventId must be 32 bytes of lowercase hex');
  return Buffer.concat([DOMAIN_SPEND, canonicalBytes({ address, nextAddress, eventId, leaf: leafHashHex })]);
}

/**
 * Monta um gasto. `sign(message)` devolve a autorização da folha:
 *   HYBRID  -> envelope de HybridIdentity.signBound
 *   SLH_DSA -> assinatura em base64
 *   GATE    -> lista de envelopes de co-signatários (ordenada por fingerprint)
 */
function createSpend(account, leafIndex, { eventId, nextAddress }, sign) {
  const { leaf, path } = account.proof(leafIndex);
  if (nextAddress === account.address) fail('ADDRESS_REUSE', 'every spend must move to a new root');
  const leafHashHex = leafHash(leaf).toString('hex');
  const message = spendMessage({ address: account.address, nextAddress, eventId, leafHashHex });
  const authorization = jsonCopy(sign(message, leaf));
  return Object.freeze(jsonCopy({ schema: SPEND_SCHEMA, address: account.address, nextAddress, eventId, leaf, path, authorization }));
}

/**
 * Confere um gasto. `context.sequence` (BigInt ou decimal) é a sequência em que o gasto entra,
 * usada pelo prazo da folha GATE. Devolve o resumo ou lança MerkleAccountError.
 */
function verifySpend(spendInput, context = {}) {
  const spend = jsonCopy(spendInput);
  exact(spend, ['schema', 'address', 'nextAddress', 'eventId', 'leaf', 'path', 'authorization'], 'spend');
  if (spend.schema !== SPEND_SCHEMA) fail('INVALID_SPEND', 'unsupported spend schema');
  validateAddress(spend.address);
  validateAddress(spend.nextAddress, 'nextAddress');
  if (spend.nextAddress === spend.address) fail('ADDRESS_REUSE', 'a spend must move to a new root');
  if (context.eventId !== undefined && context.eventId !== spend.eventId) fail('WRONG_EVENT', 'spend authorizes another event');
  const leaf = normalizeLeaf(spend.leaf);
  const hash = leafHash(leaf);
  if (addressFromRoot(rootFromPath(hash, spend.path)) !== spend.address) fail('NOT_IN_ACCOUNT', 'leaf and path do not lead to this address');
  const message = spendMessage({ address: spend.address, nextAddress: spend.nextAddress, eventId: spend.eventId, leafHashHex: hash.toString('hex') });

  if (leaf.kind === 'HYBRID') {
    if (!verifyHybridBoundSignature(leaf.identity, message, spend.authorization)) fail('BAD_SIGNATURE', 'Ed25519 + ML-DSA-65 authorization is invalid');
  } else if (leaf.kind === 'SLH_DSA') {
    const signature = typeof spend.authorization === 'string' ? Buffer.from(spend.authorization, 'base64') : null;
    const key = createPublicKey({ key: Buffer.from(leaf.publicKeyDer, 'base64'), format: 'der', type: 'spki' });
    let ok = false;
    try { ok = Boolean(signature) && signature.length < 65536 && nodeVerify(null, message, key, signature); } catch { ok = false; }
    if (!ok) fail('BAD_SIGNATURE', 'SLH-DSA authorization is invalid');
  } else {
    const sequence = context.sequence === undefined ? null : BigInt(context.sequence);
    if (sequence === null) fail('SEQUENCE_REQUIRED', 'a gate spend needs the current sequence');
    if (sequence < BigInt(leaf.notBeforeSequence)) fail('GATE_TOO_EARLY', `gate leaf opens at sequence ${leaf.notBeforeSequence}`);
    const list = spend.authorization;
    if (!Array.isArray(list) || list.length > leaf.coSigners.length) fail('BAD_SIGNATURE', 'invalid co-signature list');
    const bySigner = new Map(leaf.coSigners.map((identity) => [identityFingerprint(identity), identity]));
    let previous = null;
    for (const envelope of list) {
      const signer = envelope?.signerFingerprint;
      if (typeof signer !== 'string' || (previous !== null && previous >= signer) || !bySigner.has(signer)) {
        fail('BAD_SIGNATURE', 'co-signatures must come from distinct listed co-signers, sorted');
      }
      previous = signer;
      if (!verifyHybridBoundSignature(bySigner.get(signer), message, envelope)) fail('BAD_SIGNATURE', 'a co-signature is invalid');
    }
    if (list.length < leaf.threshold) fail('THRESHOLD_NOT_MET', `${list.length} of ${leaf.threshold} co-signatures`);
  }
  return Object.freeze({ address: spend.address, nextAddress: spend.nextAddress, eventId: spend.eventId, leafKind: leaf.kind, leafHash: hash.toString('hex') });
}

// Ajudantes para montar folhas a partir de chaves públicas.
const hybridLeaf = (publicIdentity) => normalizeLeaf({ schema: LEAF_SCHEMA, kind: 'HYBRID', identity: publicIdentity });
const slhDsaLeaf = (publicKey) => normalizeLeaf({ schema: LEAF_SCHEMA, kind: 'SLH_DSA', algorithm: publicKey.asymmetricKeyType,
  publicKeyDer: publicKey.export({ format: 'der', type: 'spki' }).toString('base64') });
const gateLeaf = (identities, threshold, notBeforeSequence) => normalizeLeaf({ schema: LEAF_SCHEMA, kind: 'GATE', threshold,
  notBeforeSequence: BigInt(notBeforeSequence).toString(10),
  coSigners: identities.map(jsonCopy).sort((a, b) => (identityFingerprint(a) < identityFingerprint(b) ? -1 : 1)) });

module.exports = Object.freeze({
  LEAF_SCHEMA,
  SPEND_SCHEMA,
  MAX_LEAVES,
  MerkleAccountError,
  createMerkleAccount,
  createSpend,
  verifySpend,
  spendMessage,
  addressFromRoot,
  hybridLeaf,
  slhDsaLeaf,
  gateLeaf,
});
