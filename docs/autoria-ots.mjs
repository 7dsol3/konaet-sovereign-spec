// Leitura e verificação de comprovantes OpenTimestamps (.ots), sem dependências.
// Funciona no navegador e no Node 20+ (crypto.subtle). Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.

const MAGIC = Uint8Array.from([0x00, ...new TextEncoder().encode('OpenTimestamps'), 0x00, 0x00,
  ...new TextEncoder().encode('Proof'), 0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94]);
const BITCOIN = '0588960d73d71901';
const PENDING = '83dfe30d2ef90c8e';
const MAX_DEPTH = 256;

export const toHex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
export const fromHex = text => Uint8Array.from(text.match(/../g) ?? [], pair => parseInt(pair, 16));

function fail(message) { throw Object.assign(new Error(message), { code: 'OTS_INVALID' }); }

async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
}

class Reader {
  constructor(bytes) { this.bytes = bytes; this.at = 0; }
  byte() { if (this.at >= this.bytes.length) fail('Comprovante terminou antes da hora.'); return this.bytes[this.at++]; }
  take(length) {
    if (length < 0 || this.at + length > this.bytes.length) fail('Comprovante terminou antes da hora.');
    const out = this.bytes.slice(this.at, this.at + length); this.at += length; return out;
  }
  varuint() {
    let value = 0, shift = 0;
    for (;;) {
      const byte = this.byte();
      value += (byte & 0x7f) * 2 ** shift;
      if (!(byte & 0x80)) return value;
      shift += 7;
      if (shift > 49) fail('Número grande demais no comprovante.');
    }
  }
  varbytes(limit) { const length = this.varuint(); if (length > limit) fail('Campo grande demais no comprovante.'); return this.take(length); }
}

function concat(a, b) { const out = new Uint8Array(a.length + b.length); out.set(a); out.set(b, a.length); return out; }

async function applyOp(tag, reader, message) {
  switch (tag) {
    case 0xf0: return concat(message, reader.varbytes(4096));
    case 0xf1: return concat(reader.varbytes(4096), message);
    case 0xf2: return Uint8Array.from(message).reverse();
    case 0xf3: return new TextEncoder().encode(toHex(message));
    case 0x08: return sha256(message);
    default: fail('Operação ' + tag.toString(16) + ' não suportada por este verificador.');
  }
}

async function readTimestamp(reader, message, depth, out) {
  if (depth > MAX_DEPTH) fail('Comprovante profundo demais.');
  for (;;) {
    let tag = reader.byte();
    const branch = tag === 0xff;
    if (branch) tag = reader.byte();
    if (tag === 0x00) {
      const kind = toHex(reader.take(8));
      const payload = new Reader(reader.varbytes(8192));
      if (kind === BITCOIN) out.push({ kind: 'bitcoin', height: payload.varuint(), message });
      else if (kind === PENDING) out.push({ kind: 'pending', uri: new TextDecoder().decode(payload.varbytes(1000)), message });
      else out.push({ kind: 'unknown', type: kind, message });
    } else {
      await readTimestamp(reader, await applyOp(tag, reader, message), depth + 1, out);
    }
    if (!branch) return;
  }
}

/** Lê um .ots e devolve o hash do arquivo e cada atestação com a mensagem que ela atesta. */
export async function readProof(bytes) {
  const reader = new Reader(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
  const magic = reader.take(MAGIC.length);
  if (toHex(magic) !== toHex(MAGIC)) fail('Isto não é um comprovante OpenTimestamps.');
  if (reader.varuint() !== 1) fail('Versão de comprovante desconhecida.');
  if (reader.byte() !== 0x08) fail('Só comprovantes de arquivos SHA-256 são aceitos aqui.');
  const fileDigest = reader.take(32);
  const attestations = [];
  await readTimestamp(reader, fileDigest, 0, attestations);
  if (reader.at !== reader.bytes.length) fail('Sobraram bytes no fim do comprovante.');
  return { fileDigest: toHex(fileDigest), attestations };
}

/** Raiz Merkle que o bloco precisa ter, no formato mostrado pelos exploradores de blocos. */
export function expectedMerkleRoot(attestation) {
  return toHex(Uint8Array.from(attestation.message).reverse());
}

export async function sha256Hex(bytes) { return toHex(await sha256(bytes)); }
