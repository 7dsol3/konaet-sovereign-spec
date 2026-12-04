'use strict';

// Leitura de comprovantes OpenTimestamps (.ots) dentro do consenso: mesma regra do
// verificador da página da Autoria (docs/autoria-ots.mjs), em versão síncrona para o nó.
// Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.

const { createHash } = require('node:crypto');

const MAGIC = Buffer.concat([Buffer.from([0x00]), Buffer.from('OpenTimestamps'), Buffer.from([0x00, 0x00]),
  Buffer.from('Proof'), Buffer.from([0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94])]);
const BITCOIN = '0588960d73d71901';
const PENDING = '83dfe30d2ef90c8e';
const MAX_DEPTH = 256;
const MAX_PROOF_BYTES = 16_384;

class OtsProofError extends Error {
  constructor(message) { super(message); this.name = 'OtsProofError'; this.code = 'OTS_INVALID'; }
}

function fail(message) { throw new OtsProofError(message); }

class Reader {
  constructor(bytes) { this.bytes = bytes; this.at = 0; }
  byte() { if (this.at >= this.bytes.length) fail('proof ended early'); return this.bytes[this.at++]; }
  take(length) {
    if (length < 0 || this.at + length > this.bytes.length) fail('proof ended early');
    const out = this.bytes.subarray(this.at, this.at + length); this.at += length; return out;
  }
  varuint() {
    let value = 0; let shift = 0;
    for (;;) {
      const byte = this.byte();
      value += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) return value;
      shift += 7;
      if (shift > 49) fail('number too large in proof');
    }
  }
  varbytes(limit) { const length = this.varuint(); if (length > limit) fail('field too large in proof'); return this.take(length); }
}

function applyOp(tag, reader, message) {
  switch (tag) {
    case 0xf0: return Buffer.concat([message, reader.varbytes(4096)]);
    case 0xf1: return Buffer.concat([reader.varbytes(4096), message]);
    case 0xf2: return Buffer.from(message).reverse();
    case 0xf3: return Buffer.from(message.toString('hex'), 'ascii');
    case 0x08: return createHash('sha256').update(message).digest();
    default: return fail(`unsupported operation ${tag.toString(16)}`);
  }
}

function readTimestamp(reader, message, depth, out) {
  if (depth > MAX_DEPTH) fail('proof too deep');
  for (;;) {
    let tag = reader.byte();
    const branch = tag === 0xff;
    if (branch) tag = reader.byte();
    if (tag === 0x00) {
      const kind = reader.take(8).toString('hex');
      const payload = new Reader(reader.varbytes(8192));
      if (kind === BITCOIN) out.push(Object.freeze({ kind: 'bitcoin', height: payload.varuint(), message: Buffer.from(message) }));
      else if (kind === PENDING) out.push(Object.freeze({ kind: 'pending', message: Buffer.from(message) }));
      else out.push(Object.freeze({ kind: 'unknown', message: Buffer.from(message) }));
    } else {
      readTimestamp(reader, applyOp(tag, reader, message), depth + 1, out);
    }
    if (!branch) return;
  }
}

/** Lê um .ots de arquivo SHA-256 e devolve o hash do arquivo e as atestações com a mensagem atestada. */
function readProof(bytes) {
  const data = Buffer.from(bytes);
  if (data.length > MAX_PROOF_BYTES) fail('proof too large');
  const reader = new Reader(data);
  if (!reader.take(MAGIC.length).equals(MAGIC)) fail('not an OpenTimestamps proof');
  if (reader.varuint() !== 1) fail('unknown proof version');
  if (reader.byte() !== 0x08) fail('only SHA-256 file proofs are accepted');
  const fileDigest = reader.take(32);
  const attestations = [];
  readTimestamp(reader, fileDigest, 0, attestations);
  if (reader.at !== data.length) fail('trailing bytes in proof');
  return Object.freeze({ fileDigest: fileDigest.toString('hex'), attestations: Object.freeze(attestations) });
}

/** Raiz Merkle que o bloco atestado precisa ter, no formato de exibição dos cabeçalhos. */
function attestedMerkleRoot(attestation) { return Buffer.from(attestation.message).reverse().toString('hex'); }

module.exports = Object.freeze({ OtsProofError, readProof, attestedMerkleRoot, MAX_PROOF_BYTES });
