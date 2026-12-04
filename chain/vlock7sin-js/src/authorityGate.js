'use strict';

/*
 * Portão de legitimidade: assinatura válida não basta.
 *
 * Uma conta governada tem uma política assinada por duas partes:
 *   - a autoridade originária (identidade híbrida Ed25519 + ML-DSA-65, fora do uso diário);
 *   - a própria conta (Ed25519), consentindo com os limites.
 * A chave da conta é autoridade derivada: move sozinha só o que a política permite.
 * Fora disso, a transferência precisa de k co-autorizações de co-signatários
 * independentes, cada uma presa ao id exato do evento e ao hash da política.
 * Uma chave de conta roubada continua produzindo assinaturas válidas, mas não
 * consegue produzir a autorização independente.
 */

const { createHash, createPublicKey } = require('node:crypto');
const { canonicalBytes } = require('./causalGraph');
const { normalizeAct } = require('./event');
const { addressMatchesPublicKey, rawPublicKey, validateAddress, verify: verifyEd25519 } = require('./crypto');
const { normalizePublicIdentity, verifyHybridBoundSignature } = require('./hybridCrypto');

const POLICY_SCHEMA = 'konaet.authority-policy.v1';
const CO_AUTHORIZATION_SCHEMA = 'konaet.co-authorization.v1';
const DOMAIN_POLICY = Buffer.from('KONAET/AUTHORITY-POLICY/v1\0', 'ascii');
const DOMAIN_POLICY_SIGNATURE = Buffer.from('KONAET/AUTHORITY-POLICY-SIGNATURE/v1\0', 'ascii');
const DOMAIN_CO_AUTHORIZATION = Buffer.from('KONAET/CO-AUTHORIZATION/v1\0', 'ascii');
const DOMAIN_POLICY_SET = Buffer.from('KONAET/AUTHORITY-POLICY-SET/v1\0', 'ascii');
const MAX_CO_SIGNERS = 8;
const MAX_ALLOWED_RECEIVERS = 64;
const MAX_U128 = (1n << 128n) - 1n;
const DECIMAL_RE = /^(0|[1-9][0-9]{0,38})$/;
const HEX32_RE = /^[0-9a-f]{64}$/;

const CHECK = Object.freeze({
  SIGNATURE: 'assinatura',
  IDENTITY: 'identidade',
  TEMPORAL: 'coerenciaTemporal',
  PERMISSION: 'permissao',
  INDEPENDENT: 'autorizacaoIndependente',
});
const LABEL = Object.freeze({
  [CHECK.SIGNATURE]: 'Assinatura criptográfica',
  [CHECK.IDENTITY]: 'Identidade digital',
  [CHECK.TEMPORAL]: 'Coerência temporal',
  [CHECK.PERMISSION]: 'Permissão para transferência',
  [CHECK.INDEPENDENT]: 'Autorização independente',
});

class AuthorityGateError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.name = 'AuthorityGateError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

function fail(code, message, details) { throw new AuthorityGateError(code, message, details); }

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.values(value).forEach(deepFreeze);
    Object.freeze(value);
  }
  return value;
}

function jsonCopy(value, label) {
  try { return JSON.parse(JSON.stringify(value)); } catch { return fail('NOT_JSON_SAFE', `${label} must be JSON-safe`); }
}

function exactKeys(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).sort().join(',') !== [...keys].sort().join(',')) {
    fail('NON_CANONICAL', `${label} has missing or unexpected fields`);
  }
}

function decimal(value, label) {
  if (typeof value !== 'string' || !DECIMAL_RE.test(value) || BigInt(value) > MAX_U128) {
    fail('INVALID_DECIMAL', `${label} must be a canonical unsigned decimal string`);
  }
  return BigInt(value);
}

function sha3(...parts) {
  const hash = createHash('sha3-256');
  for (const part of parts) hash.update(part);
  return hash.digest();
}

function compareText(left, right) { return Buffer.compare(Buffer.from(left), Buffer.from(right)); }

function identityKeys(publicIdentity) {
  const normalized = normalizePublicIdentity(publicIdentity);
  const ed25519 = rawPublicKey(createPublicKey({
    key: Buffer.from(normalized.identity.ed25519PublicKeyDer, 'base64'), format: 'der', type: 'spki',
  }));
  return {
    publicIdentity: jsonCopy(publicIdentity, 'public identity'),
    fingerprint: normalized.fingerprint,
    ed25519Hex: ed25519.toString('hex'),
    mlDsa65: normalized.identity.mlDsa65PublicKeyDer,
  };
}

function policySigningMessage(policyHashHex) {
  return Buffer.concat([DOMAIN_POLICY_SIGNATURE, Buffer.from(policyHashHex, 'hex')]);
}

function coAuthorizationMessage(policyHashHex, eventIdHex) {
  return Buffer.concat([DOMAIN_CO_AUTHORIZATION, Buffer.from(policyHashHex, 'hex'), Buffer.from(eventIdHex, 'hex')]);
}

function validateStatement(statement) {
  exactKeys(statement, ['schema', 'version', 'networkId', 'account', 'accountPublicKey', 'rootAuthority',
    'autonomousLimitAtomic', 'allowedReceivers', 'validUntilSequence', 'coSigners', 'threshold'], 'authority policy statement');
  if (statement.schema !== POLICY_SCHEMA || statement.version !== 1) fail('UNSUPPORTED_POLICY', 'unsupported authority policy schema');
  if (typeof statement.networkId !== 'string' || !/^(0|[1-9][0-9]{0,9})$/.test(statement.networkId)) {
    fail('INVALID_NETWORK', 'networkId must be a canonical decimal string');
  }
  try { validateAddress(statement.account); } catch { fail('INVALID_ACCOUNT', 'account must be a canonical v7 address'); }
  if (typeof statement.accountPublicKey !== 'string' || !HEX32_RE.test(statement.accountPublicKey)
    || !addressMatchesPublicKey(statement.account, Buffer.from(statement.accountPublicKey, 'hex'))) {
    fail('ACCOUNT_KEY_MISMATCH', 'account address does not belong to accountPublicKey');
  }
  decimal(statement.autonomousLimitAtomic, 'autonomousLimitAtomic');
  if (statement.validUntilSequence !== null) decimal(statement.validUntilSequence, 'validUntilSequence');
  if (!Array.isArray(statement.allowedReceivers) || statement.allowedReceivers.length > MAX_ALLOWED_RECEIVERS) {
    fail('INVALID_RECEIVERS', `allowedReceivers must be an array of at most ${MAX_ALLOWED_RECEIVERS} addresses`);
  }
  statement.allowedReceivers.forEach((address, index) => {
    try { validateAddress(address); } catch { fail('INVALID_RECEIVERS', 'allowedReceivers must contain canonical v7 addresses'); }
    if (index && compareText(statement.allowedReceivers[index - 1], address) >= 0) {
      fail('INVALID_RECEIVERS', 'allowedReceivers must be sorted and unique');
    }
  });
  const root = identityKeys(statement.rootAuthority);
  if (root.ed25519Hex === statement.accountPublicKey) {
    fail('ROOT_NOT_INDEPENDENT', 'the root authority must not reuse the account key');
  }
  if (!Array.isArray(statement.coSigners) || statement.coSigners.length < 1 || statement.coSigners.length > MAX_CO_SIGNERS) {
    fail('INVALID_CO_SIGNERS', `a policy needs between 1 and ${MAX_CO_SIGNERS} co-signers`);
  }
  const seenEd = new Set();
  const seenMl = new Set();
  const coSigners = statement.coSigners.map((identity, index) => {
    const keys = identityKeys(identity);
    if (index && compareText(identityKeys(statement.coSigners[index - 1]).fingerprint, keys.fingerprint) >= 0) {
      fail('INVALID_CO_SIGNERS', 'co-signers must be sorted by fingerprint and unique');
    }
    if (keys.ed25519Hex === statement.accountPublicKey) {
      fail('CO_SIGNER_NOT_INDEPENDENT', 'a co-signer must not reuse the account key');
    }
    if (seenEd.has(keys.ed25519Hex) || seenMl.has(keys.mlDsa65)) {
      fail('CO_SIGNER_KEY_REUSED', 'two co-signers must not share an Ed25519 or ML-DSA-65 key');
    }
    seenEd.add(keys.ed25519Hex);
    seenMl.add(keys.mlDsa65);
    return keys;
  });
  if (!Number.isSafeInteger(statement.threshold) || statement.threshold < 1 || statement.threshold > coSigners.length) {
    fail('INVALID_THRESHOLD', 'threshold must be between 1 and the number of co-signers');
  }
  return { root, coSigners };
}

function computePolicyHash(statement) {
  return sha3(DOMAIN_POLICY, canonicalBytes(statement)).toString('hex');
}

/**
 * Cria uma política assinada pela autoridade originária e pela conta.
 * rootIdentity: HybridIdentity (com chave privada). accountKeypair: IdentityKeypair da conta.
 */
function createAuthorityPolicy({
  networkId,
  accountKeypair,
  rootIdentity,
  coSigners,
  threshold,
  autonomousLimitAtomic,
  allowedReceivers = [],
  validUntilSequence = null,
}) {
  if (!rootIdentity || typeof rootIdentity.signBound !== 'function' || typeof rootIdentity.publicIdentity !== 'function') {
    fail('ROOT_KEY_REQUIRED', 'createAuthorityPolicy needs the root HybridIdentity with its private keys');
  }
  if (!accountKeypair || typeof accountKeypair.sign !== 'function' || typeof accountKeypair.publicBytes !== 'function') {
    fail('ACCOUNT_KEY_REQUIRED', 'createAuthorityPolicy needs the account IdentityKeypair to consent');
  }
  const sortedCoSigners = (coSigners ?? [])
    .map((identity) => jsonCopy(identity, 'co-signer'))
    .sort((left, right) => compareText(normalizePublicIdentity(left).fingerprint, normalizePublicIdentity(right).fingerprint));
  const statement = {
    schema: POLICY_SCHEMA,
    version: 1,
    networkId: String(networkId),
    account: accountKeypair.address(),
    accountPublicKey: accountKeypair.publicBytes().toString('hex'),
    rootAuthority: jsonCopy(rootIdentity.publicIdentity(), 'root authority'),
    autonomousLimitAtomic: BigInt(autonomousLimitAtomic).toString(10),
    allowedReceivers: [...new Set(allowedReceivers)].sort(compareText),
    validUntilSequence: validUntilSequence === null ? null : BigInt(validUntilSequence).toString(10),
    coSigners: sortedCoSigners,
    threshold,
  };
  validateStatement(statement);
  const policyHash = computePolicyHash(statement);
  const message = policySigningMessage(policyHash);
  const policy = deepFreeze({
    statement,
    policyHash,
    rootSignature: jsonCopy(rootIdentity.signBound(message), 'root signature'),
    accountSignature: accountKeypair.sign(message).toString('hex'),
  });
  return verifyAuthorityPolicy(policy, { networkId });
}

/** Confere a política inteira e devolve uma cópia congelada. Lança AuthorityGateError se algo não bate. */
function verifyAuthorityPolicy(policyLike, { networkId } = {}) {
  const policy = jsonCopy(policyLike, 'authority policy');
  exactKeys(policy, ['statement', 'policyHash', 'rootSignature', 'accountSignature'], 'authority policy');
  validateStatement(policy.statement);
  if (networkId !== undefined && policy.statement.networkId !== String(networkId)) {
    fail('WRONG_NETWORK', 'authority policy belongs to another network');
  }
  if (policy.policyHash !== computePolicyHash(policy.statement)) fail('POLICY_HASH_MISMATCH', 'policy hash does not match its statement');
  const message = policySigningMessage(policy.policyHash);
  if (!verifyHybridBoundSignature(policy.statement.rootAuthority, message, policy.rootSignature)) {
    fail('ROOT_SIGNATURE_INVALID', 'root authority did not sign this policy');
  }
  if (typeof policy.accountSignature !== 'string' || !/^[0-9a-f]{128}$/.test(policy.accountSignature)
    || !verifyEd25519(Buffer.from(policy.statement.accountPublicKey, 'hex'), message, Buffer.from(policy.accountSignature, 'hex'))) {
    fail('ACCOUNT_SIGNATURE_INVALID', 'the governed account did not consent to this policy');
  }
  return deepFreeze(policy);
}

/** Hash único de um conjunto de políticas, para amarrar ledger, snapshot e gênese ao mesmo conjunto. */
function computePolicySetHash(policies) {
  const hashes = policies.map((policy) => policy.policyHash).sort(compareText);
  return sha3(DOMAIN_POLICY_SET, canonicalBytes(hashes)).toString('hex');
}

/** Um co-signatário autoriza um evento específico sob uma política específica. */
function createCoAuthorization(eventLike, policyLike, coSignerIdentity) {
  const policy = verifyAuthorityPolicy(policyLike);
  const event = normalizeAct(eventLike);
  event.assertValid({ expectedNetworkId: Number(event.networkId) });
  if (!coSignerIdentity || typeof coSignerIdentity.signBound !== 'function') {
    fail('CO_SIGNER_KEY_REQUIRED', 'createCoAuthorization needs the co-signer HybridIdentity');
  }
  const fingerprint = normalizePublicIdentity(coSignerIdentity.publicIdentity()).fingerprint;
  if (!policy.statement.coSigners.some((identity) => normalizePublicIdentity(identity).fingerprint === fingerprint)) {
    fail('NOT_A_CO_SIGNER', 'this identity is not a co-signer of the policy');
  }
  const eventId = event.id().toString('hex');
  return deepFreeze({
    schema: CO_AUTHORIZATION_SCHEMA,
    version: 1,
    policyHash: policy.policyHash,
    eventId,
    signerFingerprint: fingerprint,
    signature: jsonCopy(coSignerIdentity.signBound(coAuthorizationMessage(policy.policyHash, eventId)), 'co-authorization signature'),
  });
}

/**
 * Confere uma lista de co-autorizações para um evento. Exige ordem canônica (fingerprint crescente),
 * sem repetição e todas válidas: qualquer item inválido invalida a lista inteira.
 */
function verifyCoAuthorizations(eventIdHex, policy, list) {
  if (!Array.isArray(list)) return { ok: false, valid: 0, reason: 'a lista de co-autorizações não é um array' };
  if (list.length > policy.statement.coSigners.length) {
    return { ok: false, valid: 0, reason: 'mais co-autorizações do que co-signatários na política' };
  }
  const bySigner = new Map(policy.statement.coSigners.map((identity) => [normalizePublicIdentity(identity).fingerprint, identity]));
  let previous = null;
  for (const item of list) {
    try { exactKeys(item, ['schema', 'version', 'policyHash', 'eventId', 'signerFingerprint', 'signature'], 'co-authorization'); } catch {
      return { ok: false, valid: 0, reason: 'co-autorização fora do formato' };
    }
    if (item.schema !== CO_AUTHORIZATION_SCHEMA || item.version !== 1) return { ok: false, valid: 0, reason: 'versão de co-autorização desconhecida' };
    if (item.policyHash !== policy.policyHash) return { ok: false, valid: 0, reason: 'co-autorização feita para outra política' };
    if (item.eventId !== eventIdHex) return { ok: false, valid: 0, reason: 'co-autorização feita para outro evento' };
    if (previous !== null && compareText(previous, item.signerFingerprint) >= 0) {
      return { ok: false, valid: 0, reason: 'co-autorizações repetidas ou fora de ordem' };
    }
    previous = item.signerFingerprint;
    const identity = bySigner.get(item.signerFingerprint);
    if (!identity) return { ok: false, valid: 0, reason: 'assinante não é co-signatário desta política' };
    if (!verifyHybridBoundSignature(identity, coAuthorizationMessage(policy.policyHash, eventIdHex), item.signature)) {
      return { ok: false, valid: 0, reason: 'assinatura de co-autorização inválida' };
    }
  }
  return { ok: true, valid: list.length, reason: null };
}

function check(id, ok, status, detail) {
  return Object.freeze({ id, label: LABEL[id], ok, status, detail });
}

/**
 * Avalia V(e) = S ∧ ID ∧ C ∧ (P ∨ A) para uma transferência nativa.
 *   S  assinatura Ed25519 do evento confere com a chave do remetente
 *   ID a política vale para esta conta e esta chave
 *   C  raiz anterior, sequência e nonce batem com o estado atual
 *   P  valor dentro do limite autônomo, destinatário permitido e política no prazo
 *   A  k co-autorizações independentes, exigidas quando P não vale
 * Devolve um relatório; não lança erro por transferência rejeitada.
 */
function evaluateTransferLegitimacy(eventLike, { policy: policyLike, coAuthorizations = [], state, networkId } = {}) {
  const checks = [];
  let event = null;
  let policy = null;
  try {
    event = normalizeAct(eventLike);
    event.assertValid(networkId === undefined ? {} : { expectedNetworkId: Number(networkId) });
    checks.push(check(CHECK.SIGNATURE, true, 'VALIDA', 'a assinatura Ed25519 confere com a chave do remetente'));
  } catch (error) {
    checks.push(check(CHECK.SIGNATURE, false, 'INVALIDA', `assinatura ou formato inválido: ${error.message}`));
  }
  try {
    policy = verifyAuthorityPolicy(policyLike, networkId === undefined ? {} : { networkId });
    if (!event) throw new AuthorityGateError('NO_EVENT', 'evento ilegível');
    if (event.senderAddress !== policy.statement.account
      || event.senderPublicKey.toString('hex') !== policy.statement.accountPublicKey) {
      throw new AuthorityGateError('WRONG_ACCOUNT', 'a política não governa esta conta');
    }
    checks.push(check(CHECK.IDENTITY, true, 'VALIDA', 'política assinada pela autoridade originária e pela conta'));
  } catch (error) {
    checks.push(check(CHECK.IDENTITY, false, 'INVALIDA', error.message));
  }
  if (event && state) {
    const sameRoot = event.previousRoot.equals(state.root());
    const nextSequence = event.sequence === state.sequence + 1n;
    const nextNonce = event.nonce === state.getNonce(event.senderAddress) + 1n;
    const ok = sameRoot && nextSequence && nextNonce;
    checks.push(check(CHECK.TEMPORAL, ok, ok ? 'VALIDA' : 'INVALIDA', ok
      ? 'raiz anterior, sequência e nonce batem com o estado'
      : [!sameRoot && 'raiz anterior diferente', !nextSequence && 'sequência fora de ordem', !nextNonce && 'nonce fora de ordem']
        .filter(Boolean).join(', ')));
  } else {
    checks.push(check(CHECK.TEMPORAL, false, 'INVALIDA', 'estado do ledger não informado'));
  }
  let permitted = false;
  if (event && policy) {
    const reasons = [];
    const limit = BigInt(policy.statement.autonomousLimitAtomic);
    if (event.amountAtomic > limit) reasons.push(`valor ${event.amountAtomic} acima do limite autônomo ${limit}`);
    if (policy.statement.allowedReceivers.length && !policy.statement.allowedReceivers.includes(event.receiverAddress)) {
      reasons.push('destinatário fora da lista permitida');
    }
    if (policy.statement.validUntilSequence !== null && event.sequence > BigInt(policy.statement.validUntilSequence)) {
      reasons.push('autonomia da chave expirada');
    }
    permitted = reasons.length === 0;
    checks.push(check(CHECK.PERMISSION, permitted, permitted ? 'CONCEDIDA' : 'AUSENTE', permitted
      ? 'dentro do que a política deixa a chave da conta fazer sozinha'
      : reasons.join('; ')));
  } else {
    checks.push(check(CHECK.PERMISSION, false, 'AUSENTE', 'sem política válida'));
  }
  let independent = false;
  if (event && policy) {
    const verdict = verifyCoAuthorizations(event.id().toString('hex'), policy, coAuthorizations);
    const required = policy.statement.threshold;
    if (!verdict.ok) {
      checks.push(check(CHECK.INDEPENDENT, false, 'INVALIDA', verdict.reason));
    } else if (permitted && verdict.valid === 0) {
      independent = true;
      checks.push(check(CHECK.INDEPENDENT, true, 'DISPENSADA', 'não exigida dentro do limite autônomo'));
    } else if (verdict.valid >= required) {
      independent = true;
      checks.push(check(CHECK.INDEPENDENT, true, 'VALIDA', `${verdict.valid} de ${required} co-autorizações exigidas`));
    } else {
      checks.push(check(CHECK.INDEPENDENT, permitted, verdict.valid ? 'INSUFICIENTE' : 'AUSENTE',
        `${verdict.valid} de ${required} co-autorizações exigidas`));
      independent = permitted;
    }
  } else {
    checks.push(check(CHECK.INDEPENDENT, false, 'AUSENTE', 'sem política válida'));
  }
  const byId = Object.fromEntries(checks.map((item) => [item.id, item]));
  const accepted = byId[CHECK.SIGNATURE].ok && byId[CHECK.IDENTITY].ok && byId[CHECK.TEMPORAL].ok
    && byId[CHECK.INDEPENDENT].status !== 'INVALIDA'
    && (byId[CHECK.PERMISSION].ok || (byId[CHECK.INDEPENDENT].ok && byId[CHECK.INDEPENDENT].status === 'VALIDA'));
  const signatureButNotAuthorized = byId[CHECK.SIGNATURE].ok && !accepted;
  return deepFreeze({
    decision: accepted ? 'ACEITO' : 'REJEITADO',
    eventId: event ? event.id().toString('hex') : null,
    policyHash: policy ? policy.policyHash : null,
    checks,
    summary: accepted
      ? 'Evento aceito pela política de segurança.'
      : (signatureButNotAuthorized ? 'A assinatura é válida, mas a operação não está autorizada.' : 'Evento rejeitado.'),
    independentSatisfied: independent,
  });
}

module.exports = Object.freeze({
  POLICY_SCHEMA,
  CO_AUTHORIZATION_SCHEMA,
  MAX_CO_SIGNERS,
  CHECK,
  AuthorityGateError,
  createAuthorityPolicy,
  verifyAuthorityPolicy,
  computePolicySetHash,
  createCoAuthorization,
  verifyCoAuthorizations,
  evaluateTransferLegitimacy,
});
