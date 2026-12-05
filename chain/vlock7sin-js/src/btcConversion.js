'use strict';

// Conversão Konaet: o BTC encerra a forma antiga numa saída OP_RETURN com valor e o
// mesmo valor nasce na Konaet como um lote de KoBTC (recibo com origem aberta), que
// dá direito a SND da reserva de conversão. Ninguém guarda nem recebe o BTC.
// Regras em CONVERSAO-BTC.md. Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.

const { createHash } = require('node:crypto');
const { base32NoPadding } = require('./crypto');
const spv = require('./bitcoinSpv');
const ots = require('./otsProof');

const SCHEMA = 'konaet-btc-conversion-v1';
const STATE_FORMAT = 'konaet-btc-conversion-state-v1';
const OPENING_SCHEMA = 'konaet-btc-opening-v1';
const MARK = Buffer.from('KNTC', 'ascii');
const PAYLOAD_VERSION = 0x01;
const DESTINATION_V7 = 0x01;
const DESTINATION_MERKLE = 0x02;
const SATS_PER_BTC = 100_000_000n;
const MAX_LOTS = 5_000;
const MAX_U128 = (1n << 128n) - 1n;

class ConversionError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.name = 'ConversionError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

function fail(code, message, details) { throw new ConversionError(code, message, details); }

function sha3(...parts) { const hash = createHash('sha3-256'); for (const part of parts) hash.update(part); return hash.digest(); }

function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') { if (!Number.isSafeInteger(value)) fail('CONVERSION_INVALID', 'non-integer number'); return String(value); }
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object') return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  return fail('CONVERSION_INVALID', `unsupported value ${typeof value}`);
}

/** Conta da reserva: endereço v7 derivado de um texto fixo, sem chave pública que o produza. */
const RESERVE_ADDRESS = `v7${base32NoPadding(sha3(Buffer.from('KONAET/BTC-CONVERSION/RESERVE/v1\0', 'ascii')).subarray(0, 20))}`;

function exact(value, fields, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).sort().join(',') !== [...fields].sort().join(',')) {
    fail('CONVERSION_PARAMS_INVALID', `${label} must contain exactly ${fields.join(', ')}`);
  }
  return value;
}

function integer(value, label, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) fail('CONVERSION_PARAMS_INVALID', `${label} must be an integer in ${min}..${max}`);
  return value;
}

function atomic(value, label, min = 1n) {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,38})$/.test(value) || BigInt(value) < min || BigInt(value) > MAX_U128) {
    fail('CONVERSION_PARAMS_INVALID', `${label} must be a canonical decimal string`);
  }
  return value;
}

/** Normaliza os parâmetros da conversão fixados na gênese v10. */
function normalizeParams(input) {
  // `opener` é opcional: quando a gênese nomeia a conta que abre, só ela envia a abertura.
  // Sem ele, os parâmetros (e o paramsHash) ficam iguais aos das gêneses anteriores.
  exact(input, ['schema', 'bitcoinNetwork', 'checkpoint', 'relayWindow', 'confirmations', 'minimumSats', 'reserveAtomic', 'rate', 'genesisAccountsRoot',
    ...(input && Object.hasOwn(input, 'opener') ? ['opener'] : [])], 'conversion');
  if (input.opener !== undefined && (typeof input.opener !== 'string' || !/^v7[a-z2-7]{32}$/.test(input.opener))) {
    fail('CONVERSION_PARAMS_INVALID', 'opener must be a v7 address');
  }
  if (input.schema !== SCHEMA) fail('CONVERSION_PARAMS_INVALID', `schema must be ${SCHEMA}`);
  spv.NETWORKS[input.bitcoinNetwork] ?? fail('CONVERSION_PARAMS_INVALID', 'bitcoinNetwork must be mainnet, signet or regtest');
  const checkpoint = exact(input.checkpoint, ['height', 'header', 'periodStartTime', 'previousTimes'], 'checkpoint');
  const rate = input.rate;
  let normalizedRate;
  if (rate?.model === 'window') {
    exact(rate, ['model', 'startHeight', 'endHeight'], 'rate');
    integer(rate.startHeight, 'rate.startHeight', checkpoint.height + 1, 10_000_000);
    integer(rate.endHeight, 'rate.endHeight', rate.startHeight, rate.startHeight + 52_560);
    normalizedRate = { model: 'window', startHeight: rate.startHeight, endHeight: rate.endHeight };
  } else if (rate?.model === 'fixed') {
    exact(rate, ['model', 'sndAtomicPerBtc'], 'rate');
    normalizedRate = { model: 'fixed', sndAtomicPerBtc: atomic(rate.sndAtomicPerBtc, 'rate.sndAtomicPerBtc') };
  } else {
    fail('CONVERSION_PARAMS_INVALID', 'rate.model must be window or fixed');
  }
  if (typeof input.genesisAccountsRoot !== 'string' || !/^[0-9a-f]{64}$/.test(input.genesisAccountsRoot)) {
    fail('CONVERSION_PARAMS_INVALID', 'genesisAccountsRoot must be 64 lowercase hex');
  }
  const params = {
    schema: SCHEMA,
    bitcoinNetwork: input.bitcoinNetwork,
    checkpoint: {
      height: checkpoint.height, header: checkpoint.header, periodStartTime: checkpoint.periodStartTime, previousTimes: [...checkpoint.previousTimes],
    },
    relayWindow: integer(input.relayWindow, 'relayWindow', 144, 4_032),
    confirmations: integer(input.confirmations, 'confirmations', 1, 100),
    minimumSats: atomic(input.minimumSats, 'minimumSats'),
    reserveAtomic: atomic(input.reserveAtomic, 'reserveAtomic'),
    rate: normalizedRate,
    genesisAccountsRoot: input.genesisAccountsRoot,
    ...(input.opener !== undefined ? { opener: input.opener } : {}),
  };
  // O bloco de partida precisa ser um cabeçalho válido da rede escolhida.
  spv.BitcoinRelay.fromCheckpoint({ network: params.bitcoinNetwork, window: params.relayWindow, checkpoint: params.checkpoint });
  return deepFreeze(params);
}

function deepFreeze(value) { if (value && typeof value === 'object') { Object.values(value).forEach(deepFreeze); Object.freeze(value); } return value; }

function paramsHashOf(params) { return sha3(Buffer.from('KONAET/BTC-CONVERSION/PARAMS/v1\0', 'ascii'), Buffer.from(canonical(params))).toString('hex'); }

/** Bytes do arquivo que o fundador carimba no OpenTimestamps para abrir a rede. */
function openingFile(paramsHash) {
  if (typeof paramsHash !== 'string' || !/^[0-9a-f]{64}$/.test(paramsHash)) fail('CONVERSION_INVALID', 'paramsHash must be 64 lowercase hex');
  return Buffer.from(`${JSON.stringify({ schema: OPENING_SCHEMA, paramsHash })}\n`, 'utf8');
}

/** Monta os dados da saída de conversão: KNTC, versão, rede e destino Konaet. */
function encodePayload({ networkTag, destination }) {
  if (typeof networkTag !== 'string' || !/^[0-9a-f]{16}$/.test(networkTag)) fail('CONVERSION_INVALID', 'networkTag must be 16 lowercase hex');
  let type; let body;
  if (/^v7[a-z2-7]{32}$/.test(destination)) { type = DESTINATION_V7; body = base32Decode(destination.slice(2), 20); }
  else if (/^vq[a-z2-7]{52}$/.test(destination)) { type = DESTINATION_MERKLE; body = base32Decode(destination.slice(2), 32); }
  else fail('DESTINATION_INVALID', 'destination must be a v7 or vq Konaet address');
  return Buffer.concat([MARK, Buffer.from([PAYLOAD_VERSION]), Buffer.from(networkTag, 'hex'), Buffer.from([type]), body]);
}

/** Script completo da saída: OP_RETURN seguido de um único push direto. */
function outputScript(payload) {
  const data = Buffer.from(payload);
  if (data.length < 1 || data.length > 75) fail('CONVERSION_INVALID', 'payload must fit a direct push');
  return Buffer.concat([Buffer.from([0x6a, data.length]), data]);
}

function base32Decode(text, length) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let bits = 0; let value = 0; const out = [];
  for (const char of text) {
    const index = alphabet.indexOf(char);
    if (index < 0) fail('DESTINATION_INVALID', 'invalid base32');
    value = (value << 5) | index; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((value >>> bits) & 0xff); value &= (1 << bits) - 1; }
  }
  const bytes = Buffer.from(out);
  if (bytes.length !== length || value !== 0 || `${base32NoPadding(bytes)}` !== text) fail('DESTINATION_INVALID', 'non-canonical base32 address');
  return bytes;
}

/** Saídas OP_RETURN cujos dados começam com KNTC, em qualquer forma de push. */
function conversionCandidates(tx) {
  const found = [];
  for (const output of tx.outputs) {
    const script = output.script;
    if (script.length < 2 || script[0] !== 0x6a) continue;
    let start; let length;
    const op = script[1];
    if (op >= 1 && op <= 75) { start = 2; length = op; }
    else if (op === 0x4c && script.length >= 3) { start = 3; length = script[2]; }
    else if (op === 0x4d && script.length >= 4) { start = 4; length = script.readUInt16LE(2); }
    else continue;
    const data = script.subarray(start, start + length);
    if (data.length >= MARK.length && data.subarray(0, MARK.length).equals(MARK)) {
      found.push({ output, data, canonicalPush: op >= 1 && op <= 75 && script.length === 2 + length });
    }
  }
  return found;
}

function decodeConversionOutput(tx, networkTag) {
  const candidates = conversionCandidates(tx);
  if (candidates.length === 0) fail('CONVERSION_NOT_FOUND', 'transaction has no KNTC output');
  if (candidates.length > 1) fail('CONVERSION_AMBIGUOUS', 'transaction has more than one KNTC output');
  const [{ output, data, canonicalPush }] = candidates;
  if (!canonicalPush) fail('CONVERSION_AMBIGUOUS', 'KNTC output must use a single direct push');
  if (data.length < 14 || data[4] !== PAYLOAD_VERSION) fail('CONVERSION_INVALID', 'unknown KNTC payload version');
  if (data.subarray(5, 13).toString('hex') !== networkTag) fail('CONVERSION_WRONG_NETWORK', 'KNTC output belongs to another network');
  const type = data[13];
  if (type === DESTINATION_MERKLE && data.length === 46) {
    return Object.freeze({ vout: output.index, sats: output.value, destination: `vq${base32NoPadding(data.subarray(14, 46))}` });
  }
  if (type !== DESTINATION_V7 || data.length !== 34) fail('DESTINATION_INVALID', 'destination must be a 20-byte v7 or 32-byte vq address');
  return Object.freeze({ vout: output.index, sats: output.value, destination: `v7${base32NoPadding(data.subarray(14, 34))}` });
}

/** Bloco mais antigo da cadeia guardada que confirma a prova .ots com N confirmações. */
function confirmedAttestation(proof, relay, confirmations) {
  let chosen = null; let unconfirmed = false;
  for (const attestation of proof.attestations) {
    if (attestation.kind !== 'bitcoin') continue;
    const entry = relay.bestAt(attestation.height);
    if (!entry || entry.merkleRoot !== ots.attestedMerkleRoot(attestation)) continue;
    if (relay.confirmations(entry.hash) < confirmations) { unconfirmed = true; continue; }
    if (!chosen || entry.height < chosen.height) chosen = entry;
  }
  if (!chosen) fail(unconfirmed ? 'BTC_UNCONFIRMED' : 'OPENING_PROOF_INVALID', 'no confirmed Bitcoin attestation for the opening file in the stored chain');
  return chosen;
}

function lotJson(lot) {
  return {
    outpoint: lot.outpoint, txid: lot.txid, vout: lot.vout, height: lot.height, blockHash: lot.blockHash,
    sats: lot.sats.toString(10), destination: lot.destination, sndAtomic: lot.sndAtomic.toString(10), claimed: lot.claimed,
  };
}

/**
 * Estado da conversão guardado no estado da rede v10. Imutável: cada transição
 * devolve um novo registro e os créditos de SND que a rede aplica a partir da reserva.
 */
class ConversionRegistry {
  #params; #paramsHash; #relay; #opening; #lots; #windowSats; #root;

  constructor({ params, relay, opening, lots, windowSats }) {
    this.#params = normalizeParams(params);
    this.#paramsHash = paramsHashOf(this.#params);
    this.#relay = relay;
    this.#opening = opening ? Object.freeze({ ...opening }) : null;
    this.#lots = new Map(lots.map((lot) => [lot.outpoint, Object.freeze({ ...lot })]));
    this.#windowSats = windowSats;
    this.#root = null;
    Object.freeze(this);
  }

  static create(paramsInput) {
    const params = normalizeParams(paramsInput);
    const relay = spv.BitcoinRelay.fromCheckpoint({ network: params.bitcoinNetwork, window: params.relayWindow, checkpoint: params.checkpoint });
    return new ConversionRegistry({ params, relay, opening: null, lots: [], windowSats: 0n });
  }

  get params() { return this.#params; }

  get paramsHash() { return this.#paramsHash; }

  get networkTag() { return this.#paramsHash.slice(0, 16); }

  get relay() { return this.#relay; }

  get opening() { return this.#opening; }

  get opened() { return this.#opening !== null; }

  get windowSats() { return this.#windowSats; }

  get lotCount() { return this.#lots.size; }

  lot(outpoint) { return this.#lots.get(outpoint) ?? null; }

  lots() { return Object.freeze([...this.#lots.values()].sort((a, b) => (a.outpoint < b.outpoint ? -1 : 1))); }

  /** Saldo de KoBTC (satoshis convertidos) de um endereço: soma dos seus lotes. */
  kobtcBalance(address) {
    let total = 0n;
    for (const lot of this.#lots.values()) if (lot.destination === address) total += lot.sats;
    return total;
  }

  #with(changes) {
    return new ConversionRegistry({
      params: this.#params, relay: this.#relay, opening: this.#opening, lots: [...this.#lots.values()], windowSats: this.#windowSats, ...changes,
    });
  }

  #confirmedBlock(blockHash) {
    const entry = this.#relay.entry(blockHash);
    if (!entry || this.#relay.bestAt(entry.height)?.hash !== blockHash) fail('BTC_NOT_IN_BEST_CHAIN', 'block is not in the stored best chain');
    if (this.#relay.confirmations(blockHash) < this.#params.confirmations) fail('BTC_UNCONFIRMED', `block needs ${this.#params.confirmations} confirmations`);
    return entry;
  }

  /** Acrescenta cabeçalhos do Bitcoin ao observador. */
  applyHeaders(headers) {
    return Object.freeze({ registry: this.#with({ relay: this.#relay.addHeaders(headers) }), credits: Object.freeze([]) });
  }

  /**
   * Abre a rede com a prova .ots do arquivo de abertura confirmada num bloco do observador.
   * Se a gênese nomeia `opener`, só essa conta pode enviar a abertura.
   */
  applyOpen(otsHex, sender) {
    if (this.opened) fail('ALREADY_OPEN', 'the network is already open');
    if (this.#params.opener !== undefined && sender !== this.#params.opener) fail('OPENER_REQUIRED', 'only the opener named in the genesis opens the network');
    if (typeof otsHex !== 'string' || !/^([0-9a-f]{2})+$/.test(otsHex)) fail('OPENING_PROOF_INVALID', 'opening proof must be hex');
    if (otsHex.length / 2 > ots.MAX_PROOF_BYTES) fail('PROOF_TOO_LARGE', 'opening proof is too large');
    let proof;
    try { proof = ots.readProof(Buffer.from(otsHex, 'hex')); } catch (error) { fail('OPENING_PROOF_INVALID', error.message); }
    const digest = createHash('sha256').update(openingFile(this.#paramsHash)).digest('hex');
    if (proof.fileDigest !== digest) fail('OPENING_PROOF_INVALID', 'the proof is not for this network opening file');
    const chosen = confirmedAttestation(proof, this.#relay, this.#params.confirmations);
    const opening = { height: chosen.height, blockHash: chosen.hash, fileDigest: digest };
    return Object.freeze({ registry: this.#with({ opening }), credits: Object.freeze([]) });
  }

  /** Converte uma saída KNTC confirmada: cria o lote de KoBTC e, na taxa fixa, credita SND da reserva. */
  applyConvert({ tx: txHex, blockHash, branch, index }, reserveBalance) {
    if (!this.opened) fail('NETWORK_NOT_OPEN', 'the network is not open yet');
    if (typeof reserveBalance !== 'bigint' || reserveBalance < 0n) fail('CONVERSION_INVALID', 'reserve balance must be a bigint');
    const block = this.#confirmedBlock(blockHash);
    if (block.height <= this.#opening.height) fail('CONVERSION_BEFORE_OPENING', 'conversion block is not after the opening block');
    const tx = spv.parseTransaction(txHex);
    if (tx.strippedSize === 64) fail('BTC_TX_64_BYTES', '64-byte transactions are ambiguous with Merkle nodes');
    if (tx.coinbase) fail('BTC_COINBASE', 'coinbase transactions cannot convert');
    if (index === 0) fail('BTC_COINBASE', 'the first transaction of a block is the coinbase');
    if (spv.merkleRootFromBranch(tx.txid, branch, index) !== block.merkleRoot) fail('BTC_MERKLE_MISMATCH', 'Merkle branch does not lead to the block root');
    const output = decodeConversionOutput(tx, this.networkTag);
    if (output.sats < BigInt(this.#params.minimumSats)) fail('CONVERSION_BELOW_MINIMUM', `conversion needs at least ${this.#params.minimumSats} sats`);
    const outpoint = `${tx.txid}:${output.vout}`;
    if (this.#lots.has(outpoint)) fail('CONVERSION_REPLAY', 'this Bitcoin output was already converted');
    if (this.#lots.size >= MAX_LOTS) fail('CONVERSION_LIMIT', 'conversion lot limit reached');
    const rate = this.#params.rate;
    let sndAtomic = 0n; let claimed = false; let windowSats = this.#windowSats;
    if (rate.model === 'window') {
      if (block.height < rate.startHeight || block.height > rate.endHeight) fail('CONVERSION_OUTSIDE_WINDOW', 'conversion block is outside the window');
      windowSats += output.sats;
    } else {
      const due = (output.sats * BigInt(rate.sndAtomicPerBtc)) / SATS_PER_BTC;
      sndAtomic = due < reserveBalance ? due : reserveBalance;
      claimed = true;
    }
    const lot = {
      outpoint, txid: tx.txid, vout: output.vout, height: block.height, blockHash: block.hash,
      sats: output.sats, destination: output.destination, sndAtomic, claimed,
    };
    const credits = sndAtomic > 0n ? [Object.freeze({ address: lot.destination, amountAtomic: sndAtomic })] : [];
    return Object.freeze({ registry: this.#with({ lots: [...this.#lots.values(), lot], windowSats }), credits: Object.freeze(credits), lot: Object.freeze(lot) });
  }

  /** Na janela proporcional: depois que a janela fecha, cada lote recebe sua parte da reserva. */
  applyClaim(outpoint, reserveBalance) {
    const rate = this.#params.rate;
    if (rate.model !== 'window') fail('CLAIM_NOT_APPLICABLE', 'claims exist only in the window model');
    if (this.#relay.best.height - this.#params.relayWindow <= rate.endHeight) fail('CLAIM_TOO_EARLY', 'the conversion window is still accepting proofs');
    const lot = this.#lots.get(outpoint);
    if (!lot) fail('CONVERSION_NOT_FOUND', 'unknown conversion lot');
    if (lot.claimed) fail('CLAIM_REPLAY', 'this lot was already paid');
    const share = (BigInt(this.#params.reserveAtomic) * lot.sats) / this.#windowSats;
    if (share > reserveBalance) fail('RESERVE_EXHAUSTED', 'reserve cannot pay this lot');
    const paid = { ...lot, sndAtomic: share, claimed: true };
    const lots = [...this.#lots.values()].map((row) => (row.outpoint === outpoint ? paid : row));
    const credits = share > 0n ? [Object.freeze({ address: lot.destination, amountAtomic: share })] : [];
    return Object.freeze({ registry: this.#with({ lots }), credits: Object.freeze(credits), lot: Object.freeze(paid) });
  }

  snapshot() {
    return deepFreeze({
      format: STATE_FORMAT,
      params: JSON.parse(JSON.stringify(this.#params)),
      paramsHash: this.#paramsHash,
      relay: this.#relay.toJSON(),
      opening: this.#opening ? { ...this.#opening } : null,
      lots: this.lots().map(lotJson),
      windowSats: this.#windowSats.toString(10),
    });
  }

  #digest() {
    if (!this.#root) {
      const bytes = Buffer.from(canonical(this.snapshot()));
      this.#root = { hash: sha3(Buffer.from('KONAET/BTC-CONVERSION/STATE/v1\0', 'ascii'), bytes), length: bytes.length };
    }
    return this.#root;
  }

  root() { return Buffer.from(this.#digest().hash); }

  /** Tamanho da forma canônica do registro, contado no limite de bytes do estado. */
  byteLength() { return this.#digest().length; }

  static fromSnapshot(snapshot) {
    exact(snapshot, ['format', 'params', 'paramsHash', 'relay', 'opening', 'lots', 'windowSats'], 'conversion snapshot');
    if (snapshot.format !== STATE_FORMAT || !Array.isArray(snapshot.lots) || !/^[0-9]+$/.test(snapshot.windowSats)) fail('CONVERSION_INVALID', 'invalid conversion snapshot');
    const lots = snapshot.lots.map((row) => {
      exact(row, ['outpoint', 'txid', 'vout', 'height', 'blockHash', 'sats', 'destination', 'sndAtomic', 'claimed'], 'conversion lot');
      return { ...row, sats: BigInt(row.sats), sndAtomic: BigInt(row.sndAtomic) };
    });
    const registry = new ConversionRegistry({
      params: snapshot.params, relay: spv.BitcoinRelay.fromJSON(snapshot.relay), opening: snapshot.opening, lots, windowSats: BigInt(snapshot.windowSats),
    });
    if (canonical(registry.snapshot()) !== canonical(snapshot)) fail('CONVERSION_INVALID', 'conversion snapshot is not canonical');
    return registry;
  }
}

module.exports = Object.freeze({
  SCHEMA,
  STATE_FORMAT,
  OPENING_SCHEMA,
  RESERVE_ADDRESS,
  MAX_LOTS,
  ConversionError,
  ConversionRegistry,
  normalizeParams,
  paramsHashOf,
  openingFile,
  encodePayload,
  outputScript,
  decodeConversionOutput,
  confirmedAttestation,
  canonical,
});
