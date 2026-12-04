'use strict';

// Transações da conversão na rede v10: cabeçalhos do Bitcoin, abertura, conversão e
// pagamento da janela. Qualquer conta assina e envia; o valor vai sempre para o destino
// escrito no Bitcoin. Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.

const { createHash } = require('node:crypto');
const { encodeAddress, sign, verify } = require('./crypto');
const { ValidationError } = require('./errors');
const { RESERVE_ADDRESS } = require('./btcConversion');

const PREFIX = Buffer.from('VLOCK7SIN/BTC-EVENT/v1\n', 'ascii');
const FORMAT = 'vlock7sin-btc-event-v1';
const MAX_EVENT_BYTES = 64 * 1024 - 256;
const MAX_HEADERS = 300;

// Atos de extensão da v10. O formato guarda o nome histórico (btc-event) e também leva
// as regras de conta: política do portão, recuperação e Conta Merkle.
const KINDS = Object.freeze({
  HEADERS: 'KONAET_BTC_HEADERS_V1',
  OPEN: 'KONAET_BTC_OPEN_V1',
  CONVERT: 'KONAET_BTC_CONVERT_V1',
  CLAIM: 'KONAET_BTC_CLAIM_V1',
  POLICY_SET: 'KONAET_POLICY_SET_V1',
  POLICY_REPLACE: 'KONAET_POLICY_REPLACE_V1',
  RECOVER: 'KONAET_ACCOUNT_RECOVER_V1',
  MERKLE_DEPOSIT: 'KONAET_MERKLE_DEPOSIT_V1',
  MERKLE_SPEND: 'KONAET_MERKLE_SPEND_V1',
});
const BTC_KINDS = Object.freeze([KINDS.HEADERS, KINDS.OPEN, KINDS.CONVERT, KINDS.CLAIM]);

function check(value, message) { if (!value) throw new ValidationError(message); }
function freeze(value) { if (value && typeof value === 'object') { Object.values(value).forEach(freeze); Object.freeze(value); } return value; }
function decimal(value, label) { check(typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value) && BigInt(value) <= 0xffffffffffffffffn, `${label} must be a positive canonical u64`); return value; }
const hex = (value, pattern, label) => { check(typeof value === 'string' && pattern.test(value), `${label} is not canonical hex`); return value; };
const HASH = /^[0-9a-f]{64}$/;
const V7 = /^v7[a-z2-7]{32}$/;
const VQ = /^vq[a-z2-7]{52}$/;
const ANY = (value) => typeof value === 'string' && (V7.test(value) || VQ.test(value));
const lockFor = (address) => (VQ.test(address) ? `merkle:${address}` : `account:${address}`);
function jsonObject(value, label) {
  check(value && typeof value === 'object' && !Array.isArray(value), `${label} must be an object`);
  return JSON.parse(JSON.stringify(value));
}

function plainKeys(value, keys, label) {
  check(value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype && !Object.getOwnPropertySymbols(value).length, `${label} must be a plain object`);
  for (const descriptor of Object.values(Object.getOwnPropertyDescriptors(value))) check(descriptor.enumerable && Object.hasOwn(descriptor, 'value'), `${label} accessors are forbidden`);
  check(Object.keys(value).sort().join(',') === [...keys].sort().join(','), `unexpected ${label} fields`);
}

/** Copia o conteúdo de cada tipo na ordem fixa de campos (a codificação é canônica por construção). */
function normalizePayload(kind, payload) {
  if (kind === KINDS.HEADERS) {
    plainKeys(payload, ['headers'], 'headers payload');
    check(Array.isArray(payload.headers) && payload.headers.length >= 1 && payload.headers.length <= MAX_HEADERS, `1..${MAX_HEADERS} headers per event`);
    return { headers: payload.headers.map((row) => hex(row, /^[0-9a-f]{160}$/, 'header')) };
  }
  if (kind === KINDS.OPEN) {
    plainKeys(payload, ['ots'], 'opening payload');
    return { ots: hex(payload.ots, /^([0-9a-f]{2}){1,16384}$/, 'opening proof') };
  }
  if (kind === KINDS.CONVERT) {
    plainKeys(payload, ['tx', 'blockHash', 'branch', 'index', 'destination'], 'conversion payload');
    check(Array.isArray(payload.branch) && payload.branch.length <= 24, 'invalid Merkle branch');
    check(Number.isSafeInteger(payload.index) && payload.index >= 0 && payload.index < 2 ** 24, 'invalid transaction position');
    check(ANY(payload.destination), 'destination must be a v7 or vq address');
    return {
      tx: hex(payload.tx, /^([0-9a-f]{2}){60,50000}$/, 'transaction'),
      blockHash: hex(payload.blockHash, HASH, 'block hash'),
      branch: payload.branch.map((row) => hex(row, HASH, 'Merkle sibling')),
      index: payload.index,
      destination: payload.destination,
    };
  }
  if (kind === KINDS.CLAIM) {
    plainKeys(payload, ['outpoint', 'destination'], 'claim payload');
    check(typeof payload.outpoint === 'string' && /^[0-9a-f]{64}:(0|[1-9][0-9]{0,3})$/.test(payload.outpoint), 'invalid outpoint');
    check(ANY(payload.destination), 'destination must be a v7 or vq address');
    return { outpoint: payload.outpoint, destination: payload.destination };
  }
  if (kind === KINDS.POLICY_SET) {
    plainKeys(payload, ['policy'], 'policy payload');
    return { policy: jsonObject(payload.policy, 'policy') };
  }
  if (kind === KINDS.POLICY_REPLACE) {
    plainKeys(payload, ['account', 'policy'], 'policy replacement payload');
    check(V7.test(payload.account), 'account must be a v7 address');
    return { account: payload.account, policy: payload.policy === null ? null : jsonObject(payload.policy, 'policy') };
  }
  if (kind === KINDS.RECOVER) {
    plainKeys(payload, ['account', 'receiver', 'approvals'], 'recovery payload');
    check(V7.test(payload.account) && ANY(payload.receiver) && payload.receiver !== payload.account, 'recovery needs a v7 account and another receiver');
    return { account: payload.account, receiver: payload.receiver, approvals: jsonObject(payload.approvals, 'approvals') };
  }
  if (kind === KINDS.MERKLE_DEPOSIT) {
    plainKeys(payload, ['to', 'amountAtomic'], 'deposit payload');
    check(VQ.test(payload.to) && typeof payload.amountAtomic === 'string' && /^[1-9][0-9]{0,38}$/.test(payload.amountAtomic), 'deposit needs a vq address and a positive amount');
    return { to: payload.to, amountAtomic: payload.amountAtomic };
  }
  if (kind === KINDS.MERKLE_SPEND) {
    plainKeys(payload, ['spend', 'outputs'], 'Conta Merkle spend payload');
    const spend = jsonObject(payload.spend, 'spend');
    check(VQ.test(spend.address) && VQ.test(spend.nextAddress), 'spend must name vq addresses');
    check(Array.isArray(payload.outputs) && payload.outputs.length <= 8 && payload.outputs.every((row) => row && ANY(row.to)), 'up to 8 outputs to v7/vq addresses');
    return { spend, outputs: JSON.parse(JSON.stringify(payload.outputs)) };
  }
  throw new ValidationError('unknown Bitcoin conversion event kind');
}

class BtcEvent {
  #body; #signature;

  constructor(input) {
    plainKeys(input, ['kind', 'payload', 'networkId', 'publicKey', 'sequence', 'nonce', 'previousRoot', 'signature'], 'Bitcoin event');
    check(Object.values(KINDS).includes(input.kind), 'unknown Bitcoin conversion event kind');
    check(Number.isSafeInteger(input.networkId) && input.networkId >= 0 && input.networkId <= 0xffffffff, 'invalid network id');
    this.#body = freeze({
      kind: input.kind,
      payload: normalizePayload(input.kind, input.payload),
      networkId: input.networkId,
      publicKey: hex(input.publicKey, HASH, 'public key'),
      sequence: decimal(input.sequence, 'sequence'),
      nonce: decimal(input.nonce, 'nonce'),
      previousRoot: hex(input.previousRoot, HASH, 'previous root'),
    });
    check(typeof input.signature === 'string' && (input.signature === '' || /^[0-9a-f]{128}$/.test(input.signature)), 'canonical signature required');
    this.#signature = input.signature;
    check(this.unsignedBytes().length + 160 <= MAX_EVENT_BYTES, 'Bitcoin event exceeds byte limit');
    Object.freeze(this);
  }

  get format() { return FORMAT; }

  get kind() { return this.#body.kind; }

  get payload() { return this.#body.payload; }

  get networkId() { return this.#body.networkId; }

  get stateSuite() { return 1; }

  get sequence() { return BigInt(this.#body.sequence); }

  get nonce() { return BigInt(this.#body.nonce); }

  get previousRoot() { return Buffer.from(this.#body.previousRoot, 'hex'); }

  get senderPublicKey() { return Buffer.from(this.#body.publicKey, 'hex'); }

  get senderAddress() { return encodeAddress(this.senderPublicKey); }

  get nexuses() { return []; }

  get signed() { return this.#signature.length === 128; }

  /** Travas: a conversão trava o registro do Bitcoin; cada ato trava as contas e endereços que muda. */
  get locks() {
    const { payload } = this;
    const write = [`nonce:${this.senderAddress}`];
    if (BTC_KINDS.includes(this.kind)) write.push('btc:registry');
    if (this.kind === KINDS.CONVERT || this.kind === KINDS.CLAIM) write.push(`account:${RESERVE_ADDRESS}`, lockFor(payload.destination));
    if (this.kind === KINDS.POLICY_SET) write.push(`policy:${this.senderAddress}`, `account:${this.senderAddress}`);
    if (this.kind === KINDS.POLICY_REPLACE) write.push(`policy:${payload.account}`, `account:${payload.account}`);
    if (this.kind === KINDS.RECOVER) write.push(`policy:${payload.account}`, `account:${payload.account}`, `nonce:${payload.account}`, lockFor(payload.receiver));
    if (this.kind === KINDS.MERKLE_DEPOSIT) write.push(`account:${this.senderAddress}`, `merkle:${payload.to}`);
    if (this.kind === KINDS.MERKLE_SPEND) write.push(`merkle:${payload.spend.address}`, `merkle:${payload.spend.nextAddress}`, ...payload.outputs.map((row) => lockFor(row.to)));
    return Object.freeze({ write: Object.freeze([...new Set(write)]), read: Object.freeze([]) });
  }

  unsignedBytes() { return Buffer.concat([PREFIX, Buffer.from(JSON.stringify(this.#body))]); }

  canonicalBytes() {
    check(this.signed, 'signed Bitcoin event required');
    return Buffer.concat([PREFIX, Buffer.from(JSON.stringify({ ...this.#body, signature: this.#signature }))]);
  }

  transitionTrace() { return createHash('sha3-256').update('VLOCK7SIN/BTC-TRACE/v1\0').update(this.unsignedBytes()).digest(); }

  id() { return createHash('sha3-256').update('VLOCK7SIN/BTC-EVENT-ID/v1\0').update(this.canonicalBytes()).digest(); }

  sign(key) {
    const event = new BtcEvent({ ...this.#body, signature: sign(key, this.unsignedBytes()).toString('hex') });
    event.assertValid({ expectedNetworkId: this.networkId });
    return event;
  }

  assertValid({ expectedNetworkId = this.networkId, expectedStateSuite = 1 } = {}) {
    check(this.networkId === Number(expectedNetworkId) && expectedStateSuite === this.stateSuite, 'Bitcoin event network or state suite mismatch');
    check(this.signed && verify(this.senderPublicKey, this.unsignedBytes(), Buffer.from(this.#signature, 'hex')), 'invalid Bitcoin event signature');
    return this;
  }

  verify(options) { try { this.assertValid(options); return true; } catch { return false; } }

  toJSON() { return { format: FORMAT, ...this.#body, signature: this.#signature, id: this.signed ? this.id().toString('hex') : null }; }

  static decode(value) {
    const bytes = Buffer.from(value);
    check(bytes.length <= MAX_EVENT_BYTES && bytes.subarray(0, PREFIX.length).equals(PREFIX), 'invalid Bitcoin event wire format');
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(PREFIX.length));
    const event = new BtcEvent(JSON.parse(text));
    check(event.canonicalBytes().equals(bytes), 'noncanonical Bitcoin event wire encoding');
    return event;
  }
}

/** Monta uma transação da conversão ainda sem assinatura. */
function createBtcEvent({ kind, payload, networkId, publicKey, sequence, nonce, previousRoot }) {
  return new BtcEvent({
    kind, payload, networkId: Number(networkId), publicKey: Buffer.from(publicKey).toString('hex'),
    sequence: String(sequence), nonce: String(nonce), previousRoot: Buffer.from(previousRoot).toString('hex'), signature: '',
  });
}

module.exports = Object.freeze({ BtcEvent, PREFIX, FORMAT, KINDS, BTC_KINDS, MAX_HEADERS, createBtcEvent });
