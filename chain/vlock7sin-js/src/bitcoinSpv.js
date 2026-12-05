'use strict';

// Observador Bitcoin da Konaet: lê transações e cabeçalhos do Bitcoin e confere,
// sem confiar em ninguém, prova de trabalho, ajuste de dificuldade, regra de tempo,
// ramo Merkle e a cadeia com mais trabalho. Determinístico: o mesmo estado e os
// mesmos bytes dão o mesmo resultado em qualquer nó.
// Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.

const { createHash } = require('node:crypto');

class BitcoinSpvError extends Error {
  constructor(code, message, details = undefined) {
    super(message);
    this.name = 'BitcoinSpvError';
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

function fail(code, message, details) { throw new BitcoinSpvError(code, message, details); }

const sha256 = (bytes) => createHash('sha256').update(bytes).digest();
const sha256d = (bytes) => sha256(sha256(bytes));
const displayHex = (internal) => Buffer.from(internal).reverse().toString('hex');

function internalHash(hex, label) {
  if (typeof hex !== 'string' || !/^[0-9a-f]{64}$/.test(hex)) fail('BTC_INVALID_HASH', `${label} must be 64 lowercase hex characters`);
  return Buffer.from(hex, 'hex').reverse();
}

function hexBytes(hex, label, maxBytes) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) fail('BTC_INVALID_HEX', `${label} must be lowercase hex`);
  if (hex.length / 2 > maxBytes) fail('PROOF_TOO_LARGE', `${label} exceeds ${maxBytes} bytes`);
  return Buffer.from(hex, 'hex');
}

const INTERVAL = 2016;
const TIMESPAN = 14 * 24 * 60 * 60;
const U256 = (1n << 256n) - 1n;

const NETWORKS = Object.freeze({
  mainnet: Object.freeze({
    name: 'mainnet', powLimit: (1n << 224n) - 1n, retarget: true, minVersion: 4,
  }),
  // Rede de teste pública do Bitcoin (signet padrão): mesmas regras de cabeçalho da mainnet,
  // com o limite de prova de trabalho da signet. As moedas não têm valor.
  signet: Object.freeze({
    name: 'signet', powLimit: 0x00000377aen << 216n, retarget: true, minVersion: 4,
  }),
  // Somente para testes: dificuldade mínima e sem ajuste, como o regtest do Bitcoin Core.
  regtest: Object.freeze({
    name: 'regtest', powLimit: (1n << 255n) - 1n, retarget: false, minVersion: 4,
  }),
});

function network(name) {
  const profile = NETWORKS[name];
  if (!profile) fail('BTC_UNKNOWN_NETWORK', 'Bitcoin network must be mainnet, signet or regtest');
  return profile;
}

/** Alvo de prova de trabalho a partir do campo compacto nBits (regras de SetCompact). */
function targetFromBits(bits) {
  if (!Number.isInteger(bits) || bits < 0 || bits > 0xffffffff) fail('BTC_INVALID_BITS', 'nBits must be a u32');
  const size = bits >>> 24;
  const word = bits & 0x007fffff;
  if (word !== 0 && (bits & 0x00800000) !== 0) fail('BTC_INVALID_BITS', 'negative target');
  if (word !== 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32))) fail('BTC_INVALID_BITS', 'target overflow');
  const target = size <= 3 ? BigInt(word >>> (8 * (3 - size))) : BigInt(word) << BigInt(8 * (size - 3));
  if (target === 0n) fail('BTC_INVALID_BITS', 'zero target');
  return target;
}

/** Codificação compacta de um alvo (regras de GetCompact). */
function bitsFromTarget(target) {
  if (typeof target !== 'bigint' || target <= 0n) fail('BTC_INVALID_TARGET', 'target must be a positive bigint');
  let size = Math.ceil(target.toString(16).length / 2);
  let compact = size <= 3 ? Number(target << BigInt(8 * (3 - size))) : Number(target >> BigInt(8 * (size - 3)));
  if (compact & 0x00800000) { compact >>>= 8; size += 1; }
  return (compact | (size << 24)) >>> 0;
}

function workFromTarget(target) { return (1n << 256n) / (target + 1n); }

function parseHeader(hex) {
  const bytes = hexBytes(hex, 'block header', 80);
  if (bytes.length !== 80) fail('BTC_INVALID_HEADER', 'block header must have 80 bytes');
  return Object.freeze({
    raw: hex,
    hash: displayHex(sha256d(bytes)),
    version: bytes.readInt32LE(0),
    prevHash: displayHex(bytes.subarray(4, 36)),
    merkleRoot: displayHex(bytes.subarray(36, 68)),
    time: bytes.readUInt32LE(68),
    bits: bytes.readUInt32LE(72),
    nonce: bytes.readUInt32LE(76),
  });
}

/** Confere o trabalho de um cabeçalho: alvo válido, dentro do limite da rede, hash abaixo do alvo. */
function checkProofOfWork(header, profile) {
  const target = targetFromBits(header.bits);
  if (target > profile.powLimit) fail('BTC_HEADERS_INVALID', `target above the ${profile.name} limit`);
  if (BigInt(`0x${header.hash}`) > target) fail('BTC_HEADERS_INVALID', 'block hash does not meet its target');
  return target;
}

/** nBits exigido para o bloco seguinte ao pai (ajuste a cada 2016 blocos na mainnet). */
function expectedBits(profile, parent) {
  const height = parent.height + 1;
  if (!profile.retarget || height % INTERVAL !== 0) return parent.bits;
  let actual = parent.time - parent.periodStartTime;
  if (actual < TIMESPAN / 4) actual = TIMESPAN / 4;
  if (actual > TIMESPAN * 4) actual = TIMESPAN * 4;
  // O Bitcoin Core multiplica num inteiro de 256 bits: o excesso é descartado antes da divisão.
  let target = ((targetFromBits(parent.bits) * BigInt(actual)) & U256) / BigInt(TIMESPAN);
  if (target > profile.powLimit) target = profile.powLimit;
  return bitsFromTarget(target);
}

function medianTimePast(times) {
  const sorted = [...times].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

class Reader {
  constructor(bytes) { this.bytes = bytes; this.at = 0; }
  take(length) {
    if (!Number.isSafeInteger(length) || length < 0 || this.at + length > this.bytes.length) fail('BTC_INVALID_TX', 'transaction ended early');
    const out = this.bytes.subarray(this.at, this.at + length); this.at += length; return out;
  }
  u8() { return this.take(1)[0]; }
  u32() { return this.take(4).readUInt32LE(0); }
  u64() { return this.take(8).readBigUInt64LE(0); }
  varint() {
    const first = this.u8();
    if (first < 0xfd) return first;
    if (first === 0xfd) { const v = this.take(2).readUInt16LE(0); if (v < 0xfd) fail('BTC_INVALID_TX', 'non-canonical varint'); return v; }
    if (first === 0xfe) { const v = this.u32(); if (v <= 0xffff) fail('BTC_INVALID_TX', 'non-canonical varint'); return v; }
    fail('BTC_INVALID_TX', 'varint too large');
  }
  varbytes() { return this.take(this.varint()); }
}

const MAX_TX_BYTES = 100_000;
const MAX_IO = 2_000;

/** Lê uma transação (com ou sem testemunha) e calcula o txid pela serialização sem testemunha. */
function parseTransaction(hex) {
  const bytes = hexBytes(hex, 'transaction', MAX_TX_BYTES);
  const reader = new Reader(bytes);
  const version = reader.take(4);
  let segwit = false;
  if (bytes.length > 6 && bytes[4] === 0x00) {
    if (bytes[5] !== 0x01) fail('BTC_INVALID_TX', 'unknown segwit flag');
    reader.take(2); segwit = true;
  }
  const inputsStart = reader.at;
  const inputCount = reader.varint();
  if (inputCount === 0 || inputCount > MAX_IO) fail('BTC_INVALID_TX', 'invalid input count');
  const inputs = [];
  for (let i = 0; i < inputCount; i += 1) {
    const prevTxid = displayHex(reader.take(32));
    const prevVout = reader.u32();
    reader.varbytes(); reader.u32();
    inputs.push(Object.freeze({ prevTxid, prevVout }));
  }
  const outputCount = reader.varint();
  if (outputCount === 0 || outputCount > MAX_IO) fail('BTC_INVALID_TX', 'invalid output count');
  const outputs = [];
  for (let i = 0; i < outputCount; i += 1) {
    const value = reader.u64();
    const script = Buffer.from(reader.varbytes());
    outputs.push(Object.freeze({ index: i, value, script }));
  }
  const outputsEnd = reader.at;
  if (segwit) {
    for (let i = 0; i < inputCount; i += 1) {
      const items = reader.varint();
      for (let j = 0; j < items; j += 1) reader.varbytes();
    }
  }
  const locktime = reader.take(4);
  if (reader.at !== bytes.length) fail('BTC_INVALID_TX', 'trailing bytes after transaction');
  const stripped = Buffer.concat([version, bytes.subarray(inputsStart, outputsEnd), locktime]);
  const coinbase = inputCount === 1 && inputs[0].prevTxid === '0'.repeat(64) && inputs[0].prevVout === 0xffffffff;
  return Object.freeze({
    txid: displayHex(sha256d(stripped)),
    strippedSize: stripped.length,
    coinbase,
    inputs: Object.freeze(inputs),
    outputs: Object.freeze(outputs),
  });
}

const MAX_BRANCH = 24;

/** Sobe pelo ramo Merkle a partir do txid e devolve a raiz (hashes em formato de exibição). */
function merkleRootFromBranch(txid, branch, index) {
  if (!Array.isArray(branch) || branch.length > MAX_BRANCH) fail('BTC_MERKLE_MISMATCH', 'invalid Merkle branch length');
  if (!Number.isSafeInteger(index) || index < 0) fail('BTC_MERKLE_MISMATCH', 'invalid transaction position');
  let hash = internalHash(txid, 'txid');
  let position = index;
  for (const sibling of branch) {
    const other = internalHash(sibling, 'Merkle sibling');
    hash = position % 2 === 1 ? sha256d(Buffer.concat([other, hash])) : sha256d(Buffer.concat([hash, other]));
    position = Math.floor(position / 2);
  }
  if (position !== 0) fail('BTC_MERKLE_MISMATCH', 'transaction position does not fit the branch');
  return displayHex(hash);
}

const MAX_HEADERS_PER_BATCH = 2_016;

function entryJson(entry) {
  return {
    hash: entry.hash, height: entry.height, prevHash: entry.prevHash, merkleRoot: entry.merkleRoot,
    time: entry.time, bits: entry.bits, chainWork: entry.chainWork.toString(10),
    periodStartTime: entry.periodStartTime, recentTimes: [...entry.recentTimes],
  };
}

function freezeEntry(entry) {
  return Object.freeze({ ...entry, recentTimes: Object.freeze([...entry.recentTimes]) });
}

/**
 * Cadeia de cabeçalhos do Bitcoin guardada no estado da Konaet. Imutável: cada
 * lote aceito devolve uma nova instância. Guarda uma janela recente de blocos
 * a partir de um bloco de partida fixado na gênese.
 */
class BitcoinRelay {
  #profile; #window; #entries; #best; #byHeight;

  constructor({ network: name, window, entries, best }) {
    this.#profile = network(name);
    if (!Number.isSafeInteger(window) || window < 144 || window > 4_032) fail('BTC_RELAY_INVALID', 'relay window must be 144..4032 blocks');
    this.#window = window;
    this.#entries = new Map(entries.map((entry) => [entry.hash, freezeEntry(entry)]));
    if (!this.#entries.has(best)) fail('BTC_RELAY_INVALID', 'relay best tip is missing');
    this.#best = this.#entries.get(best);
    this.#byHeight = null;
    Object.freeze(this);
  }

  /** Cria o observador a partir do bloco de partida: cabeçalho, início do período e os 10 tempos anteriores. */
  static fromCheckpoint({ network: name, window, checkpoint }) {
    const profile = network(name);
    if (!checkpoint || typeof checkpoint !== 'object') fail('BTC_RELAY_INVALID', 'checkpoint is required');
    const { height, header: raw, periodStartTime, previousTimes } = checkpoint;
    if (!Number.isSafeInteger(height) || height < 0) fail('BTC_RELAY_INVALID', 'checkpoint height must be a non-negative integer');
    const header = parseHeader(raw);
    const target = checkProofOfWork(header, profile);
    if (!Number.isSafeInteger(periodStartTime) || periodStartTime < 0 || periodStartTime > header.time) fail('BTC_RELAY_INVALID', 'invalid checkpoint period start');
    if (height % INTERVAL === 0 && periodStartTime !== header.time) fail('BTC_RELAY_INVALID', 'a retarget block starts its own period');
    if (!Array.isArray(previousTimes) || previousTimes.length !== 10
      || !previousTimes.every((t) => Number.isSafeInteger(t) && t >= 0 && t <= 0xffffffff)) {
      fail('BTC_RELAY_INVALID', 'checkpoint needs the 10 previous block times');
    }
    if (header.time <= medianTimePast(previousTimes)) fail('BTC_RELAY_INVALID', 'checkpoint time is not after its median time past');
    const entry = {
      hash: header.hash, height, prevHash: header.prevHash, merkleRoot: header.merkleRoot, time: header.time, bits: header.bits,
      chainWork: workFromTarget(target), periodStartTime, recentTimes: [...previousTimes, header.time],
    };
    return new BitcoinRelay({ network: name, window, entries: [entry], best: entry.hash });
  }

  get network() { return this.#profile.name; }

  get window() { return this.#window; }

  get best() { return this.#best; }

  get size() { return this.#entries.size; }

  entry(hash) { return this.#entries.get(hash) ?? null; }

  /** Bloco da cadeia com mais trabalho na altura pedida, ou null fora da janela guardada. */
  bestAt(height) {
    if (!this.#byHeight) {
      const map = new Map();
      for (let cursor = this.#best; cursor; cursor = this.#entries.get(cursor.prevHash)) map.set(cursor.height, cursor);
      this.#byHeight = map;
    }
    return this.#byHeight.get(height) ?? null;
  }

  /** Confirmações de um bloco na cadeia com mais trabalho (0 se não estiver nela). */
  confirmations(hash) {
    const entry = this.#entries.get(hash);
    if (!entry || this.bestAt(entry.height)?.hash !== hash) return 0;
    return this.#best.height - entry.height + 1;
  }

  /** Acrescenta cabeçalhos em sequência; o primeiro liga a um bloco guardado. */
  addHeaders(rawHeaders) {
    if (!Array.isArray(rawHeaders) || rawHeaders.length === 0 || rawHeaders.length > MAX_HEADERS_PER_BATCH) {
      fail('PROOF_TOO_LARGE', `header batch must have 1..${MAX_HEADERS_PER_BATCH} headers`);
    }
    const entries = new Map(this.#entries);
    let parent = null;
    let added = 0;
    for (const raw of rawHeaders) {
      const header = parseHeader(raw);
      const linked = parent && parent.hash === header.prevHash ? parent : entries.get(header.prevHash);
      if (!linked) fail('BTC_HEADERS_INVALID', 'header does not connect to the stored chain');
      if (parent && linked !== parent) fail('BTC_HEADERS_INVALID', 'headers in a batch must be consecutive');
      if (entries.has(header.hash)) fail('BTC_HEADERS_INVALID', 'header is already stored');
      if (header.version < this.#profile.minVersion) fail('BTC_HEADERS_INVALID', 'obsolete block version');
      if (header.bits !== expectedBits(this.#profile, linked)) fail('BTC_HEADERS_INVALID', 'wrong difficulty for this height');
      const target = checkProofOfWork(header, this.#profile);
      if (header.time <= medianTimePast(linked.recentTimes)) fail('BTC_HEADERS_INVALID', 'block time is not after the median time past');
      const height = linked.height + 1;
      const entry = freezeEntry({
        hash: header.hash, height, prevHash: header.prevHash, merkleRoot: header.merkleRoot, time: header.time, bits: header.bits,
        chainWork: linked.chainWork + workFromTarget(target),
        periodStartTime: height % INTERVAL === 0 ? header.time : linked.periodStartTime,
        recentTimes: [...linked.recentTimes, header.time].slice(-11),
      });
      entries.set(entry.hash, entry);
      parent = entry; added += 1;
    }
    let best = this.#best;
    for (const entry of entries.values()) if (entry.chainWork > best.chainWork) best = entry;
    const floor = best.height - this.#window;
    const kept = [...entries.values()].filter((entry) => entry.height >= floor || entry.hash === best.hash);
    if (kept.length > this.#window * 2) fail('BTC_RELAY_FULL', 'too many stored forks');
    if (added === 0) fail('BTC_HEADERS_INVALID', 'no new header');
    return new BitcoinRelay({ network: this.#profile.name, window: this.#window, entries: kept, best: best.hash });
  }

  toJSON() {
    return {
      network: this.#profile.name,
      window: this.#window,
      best: this.#best.hash,
      entries: [...this.#entries.values()].sort((a, b) => (a.hash < b.hash ? -1 : 1)).map(entryJson),
    };
  }

  static fromJSON(json) {
    if (!json || typeof json !== 'object' || !Array.isArray(json.entries)) fail('BTC_RELAY_INVALID', 'invalid relay snapshot');
    const entries = json.entries.map((row) => {
      const keys = Object.keys(row).sort().join(',');
      if (keys !== 'bits,chainWork,hash,height,merkleRoot,periodStartTime,prevHash,recentTimes,time') fail('BTC_RELAY_INVALID', 'invalid relay entry');
      if (!/^[0-9]+$/.test(row.chainWork)) fail('BTC_RELAY_INVALID', 'invalid chain work');
      return { ...row, chainWork: BigInt(row.chainWork), recentTimes: [...row.recentTimes] };
    });
    const relay = new BitcoinRelay({ network: json.network, window: json.window, entries, best: json.best });
    if (JSON.stringify(relay.toJSON()) !== JSON.stringify(json)) fail('BTC_RELAY_INVALID', 'non-canonical relay snapshot');
    return relay;
  }
}

module.exports = Object.freeze({
  BitcoinSpvError,
  BitcoinRelay,
  NETWORKS,
  INTERVAL,
  sha256,
  sha256d,
  displayHex,
  targetFromBits,
  bitsFromTarget,
  workFromTarget,
  expectedBits,
  medianTimePast,
  parseHeader,
  checkProofOfWork,
  parseTransaction,
  merkleRootFromBranch,
});
