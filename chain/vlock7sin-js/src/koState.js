'use strict';
const { GlobalState, verifyInclusionProof, verifyAbsenceProof } = require('./state');
const { sha3, domainHash } = require('./crypto');
const { DOMAINS, LIMITS } = require('./constants');
const { BinaryWriter } = require('./codec');
const { normalizeAct, TransferEvent } = require('./event');
const { ContractEvent } = require('./contractEvent');
const { BtcEvent, KINDS: BTC_KINDS, BTC_KINDS: BITCOIN_KINDS } = require('./btcEvent');
const { AccountRules } = require('./accountRules');
const { ConversionRegistry, RESERVE_ADDRESS } = require('./btcConversion');
const { canonicalBytes, compareUtf8 } = require('./causalGraph');
const { runtime, auth } = require('./koProgramRuntime');
const { PROFILE, PROFILE_HASH, AUTHORIZED_PROFILE, AUTHORIZED_PROFILE_HASH, normalizeDeploymentPolicy, deploymentPolicyHash } = require('./koConsensusProfile');
const DOMAIN = Buffer.from('VLOCK7SIN/KO-STATE/v1\0', 'ascii');
const AUTHORIZED_DOMAIN = Buffer.from('VLOCK7SIN/KO-STATE/v2\0', 'ascii');
// v10: estado com a conversão BTC -> KoBTC -> SND (observador Bitcoin, abertura, lotes e reserva).
const CONVERSION_DOMAIN = Buffer.from('VLOCK7SIN/KO-STATE/v3-btc-conversion\0', 'ascii');
const CONVERSION_STATE_FORMAT = 'vlock7sin-ko-state-v3';
// v10: cada conta fica presa à impressão digital da sua identidade híbrida (Ed25519 + ML-DSA-65) na
// primeira transação. Depois disso, uma Ed25519 roubada com outra ML-DSA não assina pela conta.
function normalizeBindings(input) {
  if (input == null) return null;
  if (!Array.isArray(input) && !(input instanceof Map)) fail('Identity bindings must be a list.', 'HYBRID_BINDINGS_INVALID');
  const map = new Map();
  for (const row of input instanceof Map ? input.entries() : input) {
    const [address, fingerprint] = Array.isArray(row) ? row : [row?.address, row?.fingerprint];
    if (typeof address !== 'string' || !/^v7[a-z2-7]{32}$/.test(address) || typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(fingerprint)
      || map.has(address)) fail('Identity bindings must map unique v7 addresses to 64-hex fingerprints.', 'HYBRID_BINDINGS_INVALID');
    map.set(address, fingerprint);
  }
  return map;
}
function bindingsJson(map) { return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([address, fingerprint]) => ({ address, fingerprint })); }
function rulesOf(input) {
  if (input == null) return null;
  return input instanceof AccountRules ? input : AccountRules.fromSnapshot(input);
}
function conversionOf(input) {
  if (input == null) return null;
  return input instanceof ConversionRegistry ? input : ConversionRegistry.fromSnapshot(input);
}
const knownRecords = new WeakSet();
function fail(message, code = 'KO_CONSENSUS_STATE') { const error = Error(message); error.code = code; throw error; }
function exact(value, fields) { if (!value || typeof value !== 'object' || Array.isArray(value)
  || Object.keys(value).sort().join(',') !== [...fields].sort().join(',')) fail('Unexpected state snapshot fields.'); }
function freeze(value) { if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); } return value; }
function baseOptions(state) { return { networkId: state.networkId, suite: state.suite, sequence: state.sequence,
  balances: state.entries().map(row => [row.address, row.balance]), nonces: state.entries().map(row => [row.address, row.nonce]),
  parametersRoot: state.parametersRoot, identitiesRoot: state.identitiesRoot, replayRoot: state.replayRoot }; }
function contractRecord(input, networkId) {
  if (knownRecords.has(input)) {
    if (input.state.networkId !== String(networkId)) fail('Contract belongs to another network or source profile.');
    return input;
  }
  exact(input, ['artifact', 'state']);
  const artifact = runtime.validateContract(input.artifact), state = runtime.validateContractState(artifact, input.state);
  if (state.networkId !== String(networkId) || Buffer.byteLength(artifact.source) > PROFILE.sourceBytes) fail('Contract belongs to another network or source profile.');
  const record = freeze({ artifact, state }); knownRecords.add(record); return record;
}
class KoGlobalState extends GlobalState {
  #contracts; #receipts; #deploymentPolicy; #conversion; #bindings; #bindingsRoot = null; #rules; #executionCache = new WeakMap();
  constructor(options = {}) {
    super(options.baseState ? baseOptions(options.baseState) : options);
    this.#deploymentPolicy = options.deploymentPolicy == null ? null : normalizeDeploymentPolicy(options.deploymentPolicy);
    this.#conversion = conversionOf(options.conversion);
    if (this.#conversion && !this.#deploymentPolicy) fail('The conversion state extends the v9 contract admission state.');
    this.#bindings = normalizeBindings(options.identityBindings);
    if (Boolean(this.#bindings) !== Boolean(this.#conversion)) fail('The v10 state carries the conversion and the hybrid identity bindings together.');
    this.#rules = rulesOf(options.accountRules);
    if (Boolean(this.#rules) !== Boolean(this.#conversion)) fail('The v10 state carries the conversion and the account rules together.');
    const contracts = options.contracts ?? [];
    if (!Array.isArray(contracts) || contracts.length > PROFILE.contracts) fail('Contract count exceeds profile.');
    this.#contracts = new Map(); let previous = null;
    for (const input of contracts) {
      const record = contractRecord(input, this.networkId), id = record.state.contractId;
      if (previous !== null && previous >= id) fail('Contracts must be uniquely sorted.');
      previous = id; this.#contracts.set(id, record);
    }
    if (this.#deploymentPolicy) {
      const counts = new Map();
      for (const { state } of this.#contracts.values()) counts.set(state.deployer, (counts.get(state.deployer) ?? 0) + 1);
      for (const [deployer, count] of counts) {
        const quota = this.#deploymentPolicy.deployers.find(row => row.address === deployer)?.maxContracts ?? 0;
        if (count > quota) fail('Contract snapshot exceeds its genesis-authorized deployer quota.');
      }
    }
    this.#receipts = freeze(JSON.parse(JSON.stringify(options.receipts ?? [])));
    if (!Array.isArray(this.#receipts) || this.#receipts.length > LIMITS.NEXUS_COUNT) fail('Invalid receipt collection.');
    if (canonicalBytes(this.contracts()).length + canonicalBytes(this.#receipts).length + (this.#conversion?.byteLength() ?? 0) + (this.#rules?.byteLength() ?? 0) > PROFILE.stateBytes) fail('Contract state exceeds profile byte limit.');
  }
  get contractRuntimeHash() { return this.#deploymentPolicy ? AUTHORIZED_PROFILE_HASH : PROFILE_HASH; }
  get deploymentPolicy() { return this.#deploymentPolicy; }
  get conversion() { return this.#conversion; }
  get accountRules() { return this.#rules; }
  /** Saldo em SND de um endereço v7 (conta) ou vq (Conta Merkle). */
  balanceOf(address) { return /^vq/.test(address) ? (this.#rules?.merkleBalance(address) ?? 0n) : this.getBalance(address); }
  get identityBindings() { return this.#bindings ? new Map(this.#bindings) : null; }
  identityFingerprint(address) { return this.#bindings?.get(address) ?? null; }
  /** Recusa ato sem identidade híbrida ou com outra identidade que não a já ligada à conta. */
  assertIdentityBinding(address, fingerprint) {
    if (!this.#bindings) return;
    if (typeof fingerprint !== 'string' || !/^[0-9a-f]{64}$/.test(fingerprint)) fail('This network requires Ed25519 and ML-DSA-65 on every transaction.', 'HYBRID_AUTHORIZATION_REQUIRED');
    const bound = this.#bindings.get(address);
    if (bound && bound !== fingerprint) fail('This account is bound to another post-quantum identity.', 'HYBRID_IDENTITY_MISMATCH');
  }
  identityBindingsRoot() {
    if (!this.#bindings) return null;
    if (!this.#bindingsRoot) this.#bindingsRoot = sha3(Buffer.concat([Buffer.from('VLOCK7SIN/HYBRID-ACCOUNT-BINDINGS/v1\0'), canonicalBytes(bindingsJson(this.#bindings))]));
    return Buffer.from(this.#bindingsRoot);
  }
  contracts() { return Object.freeze([...this.#contracts.values()]); }
  contract(id) { return this.#contracts.get(id) ?? null; }
  receipts() { return this.#receipts; }
  contractsRoot() { return sha3(Buffer.concat([Buffer.from('VLOCK7SIN/KO-CONTRACTS/v1\0'), canonicalBytes(this.contracts().map(({ artifact, state }) =>
    ({ contractId: state.contractId, programSha256: artifact.programSha256, sourceSha256: artifact.sourceSha256, stateRoot: state.stateRoot })))])); }
  receiptsRoot() { return sha3(Buffer.concat([Buffer.from('VLOCK7SIN/KO-RECEIPTS/v1\0'), canonicalBytes(this.#receipts)])); }
  commitmentBytes() { return Buffer.concat([this.#conversion ? CONVERSION_DOMAIN : this.#deploymentPolicy ? AUTHORIZED_DOMAIN : DOMAIN, sha3(super.commitmentBytes()), this.contractsRoot(), this.receiptsRoot(),
    ...(this.#deploymentPolicy ? [Buffer.from(deploymentPolicyHash(this.#deploymentPolicy), 'hex')] : []), ...(this.#conversion ? [this.#conversion.root(), this.identityBindingsRoot(), this.#rules.root()] : [])]); }
  canonicalBytes() { return canonicalBytes(this.snapshot()); }
  #accounts() { return new GlobalState(baseOptions(this)); }
  clone() { return new KoGlobalState({ baseState: this, contracts: this.contracts(), receipts: this.#receipts, deploymentPolicy: this.#deploymentPolicy, conversion: this.#conversion, identityBindings: this.#bindings, accountRules: this.#rules }); }
  createInclusionProof(address) { return this.#wrapProof(this.#accounts().createInclusionProof(address)); }
  createAbsenceProof(address) { return this.#wrapProof(this.#accounts().createAbsenceProof(address)); }
  #wrapProof(accountProof) { return freeze({ format: this.#conversion ? 'vlock7sin-ko-account-proof-v3' : this.#deploymentPolicy ? 'vlock7sin-ko-account-proof-v2' : 'vlock7sin-ko-account-proof-v1', accountProof,
    ...(this.#deploymentPolicy ? { deploymentPolicyHash: deploymentPolicyHash(this.#deploymentPolicy) } : {}),
    ...(this.#conversion ? { conversionRoot: this.#conversion.root().toString('hex'), identityBindingsRoot: this.identityBindingsRoot().toString('hex'), accountRulesRoot: this.#rules.root().toString('hex') } : {}),
    contractsRoot: this.contractsRoot().toString('hex'), receiptsRoot: this.receiptsRoot().toString('hex'), stateRoot: this.root().toString('hex') }); }
  validateContractEvent(event) {
    if (!(event instanceof ContractEvent)) fail('Typed contract event required.');
    if (this.#executionCache.has(event)) return this.#executionCache.get(event);
    let receipt;
    if (event.kind === 'KONAET_KO_DEPLOY_V1') {
      if (this.#deploymentPolicy) {
        const quota = this.#deploymentPolicy.deployers.find(row => row.address === event.senderAddress)?.maxContracts ?? 0;
        if (!quota) fail('Deployer is not authorized by genesis.', 'KO_DEPLOYER_NOT_AUTHORIZED');
        const used = [...this.#contracts.values()].filter(record => record.state.deployer === event.senderAddress).length;
        if (used >= quota) fail('Genesis-authorized deployer quota exhausted.', 'KO_DEPLOYER_QUOTA_EXHAUSTED');
      }
      if (this.#contracts.has(event.contractId) || this.#contracts.size >= PROFILE.contracts) fail('Contract already deployed or count limit reached.');
      receipt = auth.deploySignedContract(event.artifact, event.envelope);
    } else {
      const record = this.contract(event.contractId); if (!record) fail('Contract not deployed.');
      receipt = auth.callSignedContract(record.artifact, record.state, event.envelope);
      if (receipt.readOnly) fail('Views are queried without consensus transactions.');
    }
    this.#executionCache.set(event, receipt);
    return receipt;
  }
  applyConstellation(eventLikes, context = undefined) {
    if (!Array.isArray(eventLikes) || !eventLikes.length || eventLikes.length > PROFILE.actsPerClosure) fail('Invalid closure event count.');
    const bindings = this.#bindings ? new Map(this.#bindings) : null;
    const events = eventLikes.map(normalizeAct).sort((a, b) => Buffer.compare(a.id(), b.id()));
    const resources = new Set(), ids = new Set(), receipts = [], contracts = new Map(this.#contracts), accounts = this.#accounts();
    let conversion = this.#conversion;
    let rules = this.#rules;
    let gas = 0;
    for (const event of events) {
      event.assertValid({ expectedNetworkId: this.networkId, expectedStateSuite: this.suite });
      if (!event.previousRoot.equals(this.root()) || event.sequence !== this.sequence + 1n || event.nonce !== this.getNonce(event.senderAddress) + 1n) fail('Event root, sequence or nonce mismatch.');
      const id = event.id().toString('hex'); if (ids.has(id)) fail('Duplicate event.'); ids.add(id);
      if (bindings) {
        const fingerprint = context?.fingerprints?.get(id);
        this.assertIdentityBinding(event.senderAddress, fingerprint);
        bindings.set(event.senderAddress, fingerprint);
      }
      const locks = event instanceof ContractEvent || event instanceof BtcEvent ? event.locks.write
        : [`account:${event.senderAddress}`, `account:${event.receiverAddress}`, `nonce:${event.senderAddress}`];
      for (const resource of locks) { if (resources.has(resource)) fail('Conflicting event resources.'); resources.add(resource); }
      if (event instanceof ContractEvent) {
        // Reserve the signed maximum before running; block work is bounded even
        // when every call is valid but computationally expensive.
        gas += event.envelope.payload.gasLimit; if (gas > PROFILE.gasPerClosure) fail('Closure gas reservation exceeds profile.');
        const receipt = this.validateContractEvent(event), artifact = event.artifact ?? this.contract(event.contractId).artifact;
        contracts.set(event.contractId, contractRecord({ artifact, state: receipt.state }, this.networkId));
        receipts.push({ eventId: id, contractId: event.contractId, caller: event.senderAddress,
          method: receipt.method ?? '$deploy', result: receipt.result ?? null, gasUsed: receipt.gasUsed, events: receipt.events ?? [],
          contractStateRoot: receipt.state.stateRoot });
      } else if (event instanceof BtcEvent && !BITCOIN_KINDS.includes(event.kind)) {
        if (!rules) fail('Account rules require a v10 genesis.', 'BTC_CONVERSION_NOT_ACTIVE');
        const result = applyRulesEvent(rules, event, { id, accounts, context, networkId: this.networkId, sequence: this.sequence + 1n });
        for (const move of result.moves) {
          if (move.debit) accounts.debit(move.debit, move.amount);
          if (move.credit) accounts.credit(move.credit, move.amount);
          if (move.nonceBump) accounts.setNonce(move.nonceBump, accounts.getNonce(move.nonceBump) + 1n);
        }
        rules = result.rules;
        receipts.push({ eventId: id, rule: event.kind, caller: event.senderAddress, ...(result.intentId ? { intentId: result.intentId } : {}) });
      } else if (event instanceof BtcEvent) {
        if (!conversion) fail('Bitcoin conversion requires a v10 genesis.', 'BTC_CONVERSION_NOT_ACTIVE');
        const result = applyBtcEvent(conversion, event, accounts.getBalance(RESERVE_ADDRESS));
        for (const credit of result.credits) {
          accounts.debit(RESERVE_ADDRESS, credit.amountAtomic);
          if (/^vq/.test(credit.address)) rules = rules.creditMerkle(credit.address, credit.amountAtomic);
          else accounts.credit(credit.address, credit.amountAtomic);
        }
        conversion = result.registry;
        receipts.push({ eventId: id, btc: event.kind, caller: event.senderAddress, ...(result.lot ? { outpoint: result.lot.outpoint,
          destination: result.lot.destination, sats: result.lot.sats.toString(), sndAtomic: result.lot.sndAtomic.toString() } : {}),
          ...(event.kind === BTC_KINDS.HEADERS ? { bitcoinTip: conversion.relay.best.hash, bitcoinHeight: conversion.relay.best.height } : {}),
          ...(event.kind === BTC_KINDS.OPEN ? { openingHeight: conversion.opening.height } : {}) });
      } else {
        if (!(event instanceof TransferEvent)) fail('Unsupported transaction type.');
        accounts.debit(event.senderAddress, event.amountAtomic); accounts.credit(event.receiverAddress, event.amountAtomic);
      }
      accounts.setNonce(event.senderAddress, event.nonce);
    }
    const writer = new BinaryWriter(LIMITS.RECORD_BYTES); writer.write(this.replayRoot).u16(events.length);
    for (const event of events) writer.write(event.id()).write(event.transitionTrace());
    const nextBase = new GlobalState({ ...baseOptions(accounts), sequence: this.sequence + 1n, replayRoot: domainHash(DOMAINS.REPLAY, writer.finish()) });
    return new KoGlobalState({ baseState: nextBase, contracts: [...contracts.values()].sort((a, b) => compareUtf8(a.state.contractId, b.state.contractId)), receipts, deploymentPolicy: this.#deploymentPolicy, conversion, identityBindings: bindings, accountRules: rules });
  }
  snapshot() { return freeze({ format: this.#conversion ? CONVERSION_STATE_FORMAT : this.#deploymentPolicy ? AUTHORIZED_PROFILE.stateFormat : PROFILE.stateFormat,
    ...(this.#deploymentPolicy ? { deploymentPolicy: this.#deploymentPolicy } : {}), ...(this.#conversion ? { conversion: this.#conversion.snapshot(), identityBindings: bindingsJson(this.#bindings), accountRules: this.#rules.snapshot() } : {}),
    accountState: this.#accounts().snapshot(), contracts: this.contracts(), receipts: this.#receipts,
    contractsRoot: this.contractsRoot().toString('hex'), receiptsRoot: this.receiptsRoot().toString('hex'), root: this.root().toString('hex') }); }
  static fromSnapshot(snapshot) {
    const converting = snapshot?.format === CONVERSION_STATE_FORMAT;
    const authorized = converting || snapshot?.format === AUTHORIZED_PROFILE.stateFormat;
    exact(snapshot, ['format', 'accountState', 'contracts', 'receipts', 'contractsRoot', 'receiptsRoot', 'root', ...(authorized ? ['deploymentPolicy'] : []), ...(converting ? ['conversion', 'identityBindings', 'accountRules'] : [])]);
    if ((!authorized && snapshot.format !== PROFILE.stateFormat) || snapshot.accountState?.format !== 'vlock7sin-state-js-v1') fail('Unsupported state snapshot.');
    const baseState = require('./ledger').stateFromSnapshot(snapshot.accountState); // eslint-disable-line global-require
    const state = new KoGlobalState({ baseState, contracts: snapshot.contracts, receipts: snapshot.receipts, deploymentPolicy: snapshot.deploymentPolicy,
      conversion: converting ? ConversionRegistry.fromSnapshot(snapshot.conversion) : null, identityBindings: converting ? snapshot.identityBindings : null,
      accountRules: converting ? AccountRules.fromSnapshot(snapshot.accountRules) : null });
    if (!canonicalBytes(state.snapshot()).equals(canonicalBytes(snapshot))) fail('State snapshot roots or canonical data differ.');
    return state;
  }
}
function verifyKoAccountProof(proof, expectedRoot) {
  try {
    const converting = proof?.format === 'vlock7sin-ko-account-proof-v3';
    const authorized = converting || proof?.format === 'vlock7sin-ko-account-proof-v2';
    exact(proof, ['format', 'accountProof', 'contractsRoot', 'receiptsRoot', 'stateRoot', ...(authorized ? ['deploymentPolicyHash'] : []), ...(converting ? ['conversionRoot', 'identityBindingsRoot', 'accountRulesRoot'] : [])]);
    if ((!authorized && proof.format !== 'vlock7sin-ko-account-proof-v1') || ![proof.contractsRoot, proof.receiptsRoot, proof.stateRoot, expectedRoot,
      ...(authorized ? [proof.deploymentPolicyHash] : []), ...(converting ? [proof.conversionRoot, proof.identityBindingsRoot, proof.accountRulesRoot] : [])].every(value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value))) return false;
    const valid = proof.accountProof.type === 'inclusion' ? verifyInclusionProof(proof.accountProof) : verifyAbsenceProof(proof.accountProof);
    const root = sha3(Buffer.concat([converting ? CONVERSION_DOMAIN : authorized ? AUTHORIZED_DOMAIN : DOMAIN, Buffer.from(proof.accountProof.stateRoot, 'hex'), Buffer.from(proof.contractsRoot, 'hex'), Buffer.from(proof.receiptsRoot, 'hex'),
      ...(authorized ? [Buffer.from(proof.deploymentPolicyHash, 'hex')] : []), ...(converting ? [Buffer.from(proof.conversionRoot, 'hex'), Buffer.from(proof.identityBindingsRoot, 'hex'), Buffer.from(proof.accountRulesRoot, 'hex')] : [])])).toString('hex');
    return valid && root === expectedRoot && root === proof.stateRoot;
  } catch { return false; }
}
/** Aplica uma transação da conversão ao registro e devolve o novo registro e os créditos da reserva. */
function applyBtcEvent(conversion, event, reserveBalance) {
  const { payload } = event;
  if (event.kind === BTC_KINDS.HEADERS) return conversion.applyHeaders(payload.headers);
  if (event.kind === BTC_KINDS.OPEN) return conversion.applyOpen(payload.ots, event.senderAddress);
  const result = event.kind === BTC_KINDS.CONVERT
    ? conversion.applyConvert({ tx: payload.tx, blockHash: payload.blockHash, branch: payload.branch, index: payload.index }, reserveBalance)
    : conversion.applyClaim(payload.outpoint, reserveBalance);
  if (result.lot.destination !== payload.destination) fail('The declared destination differs from the Bitcoin output.', 'CONVERSION_DESTINATION_MISMATCH');
  return result;
}
/** Aplica um ato das regras de conta (portão de legitimidade e Conta Merkle). */
function applyRulesEvent(rules, event, { id, accounts, context, networkId, sequence }) {
  const { payload } = event;
  if (event.kind === BTC_KINDS.POLICY_SET) return rules.applyPolicySet({ sender: event.senderAddress, policy: payload.policy, networkId });
  if (event.kind === BTC_KINDS.POLICY_REPLACE) {
    return rules.applyPolicyReplace({ eventId: id, account: payload.account, policy: payload.policy, coAuthorizations: context?.coAuthorizations?.get(id) ?? [], networkId });
  }
  if (event.kind === BTC_KINDS.RECOVER) {
    if (event.senderAddress === payload.account) fail('Recovery is sent by another account than the one recovered.', 'RECOVERY_INVALID');
    return rules.applyRecover({ account: payload.account, receiver: payload.receiver, approvals: payload.approvals, networkId,
      balance: accounts.getBalance(payload.account), accountNonce: accounts.getNonce(payload.account) });
  }
  if (event.kind === BTC_KINDS.MERKLE_DEPOSIT) {
    return rules.applyMerkleDeposit({ sender: event.senderAddress, to: payload.to, amountAtomic: payload.amountAtomic, senderBalance: accounts.getBalance(event.senderAddress) });
  }
  if (event.kind === BTC_KINDS.MERKLE_SPEND) return rules.applyMerkleSpend({ spend: payload.spend, outputs: payload.outputs, networkId, sequence });
  return fail('Unknown account rule.', 'RULES_INVALID');
}
module.exports = Object.freeze({ KoGlobalState, verifyKoAccountProof, CONVERSION_STATE_FORMAT });
