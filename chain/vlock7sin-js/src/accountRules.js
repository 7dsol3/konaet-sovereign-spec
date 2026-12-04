'use strict';

// Regras de conta da rede v10 no consenso: o portão de legitimidade (políticas por conta,
// troca e revogação só com co-signatários, recuperação pela autoridade originária) e a
// Conta Merkle (saldos em endereços vq…, cada endereço gasta uma única vez).
// Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.

const { createHash } = require('node:crypto');
const gate = require('./authorityGate');
const merkle = require('./merkleAccount');
const { verifyHybridBoundSignature, normalizePublicIdentity } = require('./hybridCrypto');

const STATE_FORMAT = 'konaet-account-rules-state-v1';
const DOMAIN_RECOVERY = Buffer.from('KONAET/ACCOUNT-RECOVERY/v1\0', 'ascii');
const DOMAIN_INTENT = Buffer.from('KONAET/MERKLE-SPEND-INTENT/v1\0', 'ascii');
const MAX_OUTPUTS = 8;
const MAX_POLICIES = 10_000;
const MAX_MERKLE = 50_000;
const V7 = /^v7[a-z2-7]{32}$/;
const VQ = /^vq[a-z2-7]{52}$/;
const AMOUNT = /^[1-9][0-9]{0,38}$/;

class AccountRulesError extends Error {
  constructor(code, message) { super(message); this.name = 'AccountRulesError'; this.code = code; }
}
function fail(code, message) { throw new AccountRulesError(code, message); }
function sha3(...parts) { const hash = createHash('sha3-256'); for (const part of parts) hash.update(part); return hash.digest(); }
function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') { if (!Number.isSafeInteger(value)) fail('RULES_INVALID', 'non-integer number'); return String(value); }
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object') return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return fail('RULES_INVALID', `unsupported value ${typeof value}`);
}
const json = (value) => JSON.parse(JSON.stringify(value));
const deepFreeze = (value) => { if (value && typeof value === 'object') { Object.values(value).forEach(deepFreeze); Object.freeze(value); } return value; };
const isAddress = (value) => typeof value === 'string' && (V7.test(value) || VQ.test(value));

/** Mensagem que a autoridade originária e os co-signatários assinam para recuperar uma conta. */
function recoveryMessage({ networkId, account, receiver, policyHash, accountNonce }) {
  return Buffer.concat([DOMAIN_RECOVERY, Buffer.from(canonical({ networkId: String(networkId), account, receiver, policyHash, accountNonce: String(accountNonce) }))]);
}

/** Identificador que o gasto de uma Conta Merkle assina: rede, endereço, próximo endereço e saídas. */
function spendIntentId({ networkId, address, nextAddress, outputs }) {
  return sha3(DOMAIN_INTENT, Buffer.from(canonical({ networkId: String(networkId), address, nextAddress, outputs }))).toString('hex');
}

function normalizeOutputs(outputs) {
  if (!Array.isArray(outputs) || outputs.length > MAX_OUTPUTS) fail('MERKLE_OUTPUTS_INVALID', `0..${MAX_OUTPUTS} outputs`);
  return outputs.map((row) => {
    if (!row || typeof row !== 'object' || Object.keys(row).sort().join(',') !== 'amountAtomic,to' || !isAddress(row.to)
      || typeof row.amountAtomic !== 'string' || !AMOUNT.test(row.amountAtomic)) fail('MERKLE_OUTPUTS_INVALID', 'outputs need a v7/vq address and a positive amount');
    return { to: row.to, amountAtomic: row.amountAtomic };
  });
}

/**
 * Registro imutável das regras de conta. Cada transição devolve o novo registro e os
 * movimentos de saldo em contas v7 que o estado aplica ({ debit?, credit?, nonceBump? }).
 */
class AccountRules {
  #policies; #merkle; #spent; #digest = null;

  constructor({ policies = [], merkle: balances = [], spent = [] } = {}) {
    this.#policies = new Map(policies.map((policy) => [policy.statement.account, deepFreeze(json(policy))]));
    this.#merkle = new Map(balances.map(([address, amount]) => [address, BigInt(amount)]));
    this.#spent = new Set(spent);
    Object.freeze(this);
  }

  static empty() { return new AccountRules(); }

  policy(account) { return this.#policies.get(account) ?? null; }

  merkleBalance(address) { return this.#merkle.get(address) ?? 0n; }

  isSpent(address) { return this.#spent.has(address); }

  merkleTotal() { let total = 0n; for (const value of this.#merkle.values()) total += value; return total; }

  #with({ policies = this.#policies, balances = this.#merkle, spent = this.#spent }) {
    return new AccountRules({ policies: [...policies.values()], merkle: [...balances.entries()], spent: [...spent] });
  }

  #creditMerkle(balances, address, amount) {
    if (this.#spent.has(address)) fail('MERKLE_ADDRESS_SPENT', 'this Conta Merkle address was already spent');
    if (!balances.has(address) && balances.size >= MAX_MERKLE) fail('MERKLE_LIMIT', 'Conta Merkle limit reached');
    balances.set(address, (balances.get(address) ?? 0n) + amount);
  }

  /** Crédito vindo de fora (conversão ou depósito) para um endereço vq. */
  creditMerkle(address, amount) {
    if (!VQ.test(address)) fail('MERKLE_ADDRESS_INVALID', 'expected a vq address');
    const balances = new Map(this.#merkle);
    this.#creditMerkle(balances, address, amount);
    return this.#with({ balances });
  }

  /** Primeira política da conta: enviada pela própria conta, assinada pela autoridade originária e pela conta. */
  applyPolicySet({ sender, policy: input, networkId }) {
    if (this.#policies.has(sender)) fail('POLICY_EXISTS', 'the account already has a policy; replacing needs its co-signers');
    if (this.#policies.size >= MAX_POLICIES) fail('POLICY_LIMIT', 'policy limit reached');
    let policy;
    try { policy = gate.verifyAuthorityPolicy(input, { networkId: String(networkId) }); } catch (error) { fail('POLICY_INVALID', error.message); }
    if (policy.statement.account !== sender) fail('POLICY_WRONG_ACCOUNT', 'a policy is registered by the account it governs');
    const policies = new Map(this.#policies); policies.set(sender, policy);
    return { rules: this.#with({ policies }), moves: [] };
  }

  /** Troca ou revoga a política: exige as co-autorizações da política atual sobre este ato. */
  applyPolicyReplace({ eventId, account, policy: input, coAuthorizations, networkId }) {
    const current = this.#policies.get(account);
    if (!current) fail('POLICY_MISSING', 'the account has no policy');
    const verdict = gate.verifyCoAuthorizations(eventId, current, coAuthorizations ?? []);
    if (!verdict.ok || verdict.valid < current.statement.threshold) fail('POLICY_REPLACE_UNAUTHORIZED', `replacing a policy needs ${current.statement.threshold} co-authorizations`);
    const policies = new Map(this.#policies);
    if (input === null) policies.delete(account);
    else {
      let policy;
      try { policy = gate.verifyAuthorityPolicy(input, { networkId: String(networkId) }); } catch (error) { fail('POLICY_INVALID', error.message); }
      if (policy.statement.account !== account) fail('POLICY_WRONG_ACCOUNT', 'the new policy must govern the same account');
      policies.set(account, policy);
    }
    return { rules: this.#with({ policies }), moves: [] };
  }

  /** Recuperação: autoridade originária + co-signatários levam todo o saldo para outro endereço e invalidam o nonce atual. */
  applyRecover({ account, receiver, approvals, networkId, balance, accountNonce }) {
    const policy = this.#policies.get(account);
    if (!policy) fail('POLICY_MISSING', 'only governed accounts can be recovered');
    if (!isAddress(receiver) || receiver === account) fail('RECOVERY_INVALID', 'recovery needs another v7 or vq receiver');
    if (balance === 0n) fail('RECOVERY_EMPTY', 'nothing to recover');
    const message = recoveryMessage({ networkId, account, receiver, policyHash: policy.policyHash, accountNonce });
    if (!approvals || typeof approvals !== 'object' || Object.keys(approvals).sort().join(',') !== 'coSigners,root') fail('RECOVERY_UNAUTHORIZED', 'recovery approvals are malformed');
    if (!verifyHybridBoundSignature(policy.statement.rootAuthority, message, approvals.root)) fail('RECOVERY_UNAUTHORIZED', 'root authority signature is invalid');
    const bySigner = new Map(policy.statement.coSigners.map((identity) => [normalizePublicIdentity(identity).fingerprint, identity]));
    if (!Array.isArray(approvals.coSigners) || approvals.coSigners.length > bySigner.size) fail('RECOVERY_UNAUTHORIZED', 'invalid co-signer list');
    let previous = null;
    for (const envelope of approvals.coSigners) {
      const signer = envelope?.signerFingerprint;
      if (typeof signer !== 'string' || (previous !== null && previous >= signer) || !bySigner.has(signer)) fail('RECOVERY_UNAUTHORIZED', 'co-signers must be distinct listed identities, sorted');
      if (!verifyHybridBoundSignature(bySigner.get(signer), message, envelope)) fail('RECOVERY_UNAUTHORIZED', 'a co-signature is invalid');
      previous = signer;
    }
    if (approvals.coSigners.length < policy.statement.threshold) fail('RECOVERY_UNAUTHORIZED', `recovery needs ${policy.statement.threshold} co-signatures`);
    const balances = new Map(this.#merkle);
    const moves = [{ debit: account, amount: balance }, { nonceBump: account }];
    if (VQ.test(receiver)) this.#creditMerkle(balances, receiver, balance); else moves.push({ credit: receiver, amount: balance });
    return { rules: this.#with({ balances }), moves };
  }

  /** Depósito de uma conta v7 numa Conta Merkle. */
  applyMerkleDeposit({ sender, to, amountAtomic, senderBalance }) {
    if (this.#policies.has(sender)) fail('AUTHORITY_EXTENSION_UNSUPPORTED', 'governed accounts move value only by transfer or recovery');
    if (!VQ.test(to)) fail('MERKLE_ADDRESS_INVALID', 'deposits go to a vq address');
    if (typeof amountAtomic !== 'string' || !AMOUNT.test(amountAtomic)) fail('MERKLE_AMOUNT_INVALID', 'positive amount required');
    const amount = BigInt(amountAtomic);
    if (amount > senderBalance) fail('INSUFFICIENT_BALANCE', 'sender cannot fund the deposit');
    const balances = new Map(this.#merkle);
    this.#creditMerkle(balances, to, amount);
    return { rules: this.#with({ balances }), moves: [{ debit: sender, amount }] };
  }

  /** Gasto único de um endereço vq: saídas para v7/vq e o restante para o próximo endereço. */
  applyMerkleSpend({ spend, outputs: rawOutputs, networkId, sequence }) {
    const outputs = normalizeOutputs(rawOutputs);
    if (!spend || typeof spend !== 'object' || !VQ.test(spend.address) || !VQ.test(spend.nextAddress)) fail('MERKLE_SPEND_INVALID', 'spend must name vq addresses');
    if (this.#spent.has(spend.address)) fail('MERKLE_ADDRESS_SPENT', 'this Conta Merkle address was already spent');
    const intentId = spendIntentId({ networkId, address: spend.address, nextAddress: spend.nextAddress, outputs });
    try { merkle.verifySpend(spend, { eventId: intentId, sequence }); } catch (error) { fail(error.code ?? 'MERKLE_SPEND_INVALID', error.message); }
    const balance = this.#merkle.get(spend.address) ?? 0n;
    const total = outputs.reduce((sum, row) => sum + BigInt(row.amountAtomic), 0n);
    if (total > balance) fail('INSUFFICIENT_BALANCE', 'outputs exceed the Conta Merkle balance');
    if (outputs.some((row) => row.to === spend.address)) fail('ADDRESS_REUSE', 'a spend cannot pay its own address');
    const balances = new Map(this.#merkle);
    const spent = new Set(this.#spent);
    balances.delete(spend.address);
    spent.add(spend.address);
    // O endereço gasto nunca recebe: saídas para ele são recusadas e o próximo endereço é sempre outro.
    const moves = [];
    for (const row of outputs) {
      if (VQ.test(row.to)) this.#creditMerkle(balances, row.to, BigInt(row.amountAtomic));
      else moves.push({ credit: row.to, amount: BigInt(row.amountAtomic) });
    }
    if (balance - total > 0n) this.#creditMerkle(balances, spend.nextAddress, balance - total);
    return { rules: this.#with({ balances, spent }), moves, intentId };
  }

  snapshot() {
    return deepFreeze({
      format: STATE_FORMAT,
      policies: [...this.#policies.values()].sort((a, b) => (a.statement.account < b.statement.account ? -1 : 1)).map(json),
      merkle: [...this.#merkle.entries()].sort(([a], [b]) => (a < b ? -1 : 1)).map(([address, amount]) => ({ address, amountAtomic: amount.toString() })),
      spent: [...this.#spent].sort(),
    });
  }

  #compute() {
    if (!this.#digest) {
      const bytes = Buffer.from(canonical(this.snapshot()));
      this.#digest = { root: sha3(Buffer.from('KONAET/ACCOUNT-RULES/v1\0', 'ascii'), bytes), length: bytes.length };
    }
    return this.#digest;
  }

  root() { return Buffer.from(this.#compute().root); }

  byteLength() { return this.#compute().length; }

  static fromSnapshot(snapshot) {
    if (!snapshot || snapshot.format !== STATE_FORMAT || Object.keys(snapshot).sort().join(',') !== 'format,merkle,policies,spent'
      || !Array.isArray(snapshot.policies) || !Array.isArray(snapshot.merkle) || !Array.isArray(snapshot.spent)) fail('RULES_INVALID', 'invalid account rules snapshot');
    const policies = snapshot.policies.map((policy) => gate.verifyAuthorityPolicy(policy));
    for (const row of snapshot.merkle) {
      if (!row || !VQ.test(row.address) || !/^[0-9]+$/.test(row.amountAtomic)) fail('RULES_INVALID', 'invalid Conta Merkle balance');
    }
    if (!snapshot.spent.every((address) => VQ.test(address))) fail('RULES_INVALID', 'invalid spent address');
    const rules = new AccountRules({ policies, merkle: snapshot.merkle.map((row) => [row.address, row.amountAtomic]), spent: snapshot.spent });
    if (canonical(rules.snapshot()) !== canonical(snapshot)) fail('RULES_INVALID', 'account rules snapshot is not canonical');
    return rules;
  }
}

module.exports = Object.freeze({ STATE_FORMAT, MAX_OUTPUTS, AccountRules, AccountRulesError, recoveryMessage, spendIntentId });
