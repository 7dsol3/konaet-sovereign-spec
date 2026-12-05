'use strict';

// Ferramentas da rede de teste da conversão: carteira P2WPKH da signet, transações,
// prova de abertura, leitura do mempool.space e envio direto aos nós da signet.
// Só para BTC de teste: a carteira recusa qualquer rede que não seja signet ou regtest.

const crypto = require('node:crypto');
const net = require('node:net');
const dns = require('node:dns/promises');
const spv = require('../../chain/vlock7sin-js/src/bitcoinSpv');

const CURVE_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest();
const sha256d = (bytes) => sha256(sha256(bytes));

class BitcoinToolError extends Error {
  constructor(code, message) { super(message); this.name = 'BitcoinToolError'; this.code = code; }
}
const fail = (code, message) => { throw new BitcoinToolError(code, message); };

// ---------------------------------------------------------------- RIPEMD-160

const RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13];
const RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11];
const SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6];
const SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11];
const KL = [0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e];
const KR = [0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000];
const rotl = (x, n) => ((x << n) | (x >>> (32 - n))) | 0;
function f(j, x, y, z) {
  if (j < 16) return x ^ y ^ z;
  if (j < 32) return (x & y) | (~x & z);
  if (j < 48) return (x | ~y) ^ z;
  if (j < 64) return (x & z) | (y & ~z);
  return x ^ (y | ~z);
}

/** RIPEMD-160 em JavaScript, usado quando o Node não oferece o algoritmo. */
function ripemd160js(message) {
  const bytes = Buffer.from(message);
  const padded = Buffer.alloc(Math.ceil((bytes.length + 9) / 64) * 64);
  bytes.copy(padded); padded[bytes.length] = 0x80;
  padded.writeUInt32LE((bytes.length * 8) >>> 0, padded.length - 8);
  padded.writeUInt32LE(Math.floor(bytes.length / 0x20000000), padded.length - 4);
  const h = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  for (let offset = 0; offset < padded.length; offset += 64) {
    const x = Array.from({ length: 16 }, (_, i) => padded.readInt32LE(offset + i * 4));
    let [al, bl, cl, dl, el] = h; let [ar, br, cr, dr, er] = h;
    for (let j = 0; j < 80; j += 1) {
      let t = (rotl((al + f(j, bl, cl, dl) + x[RL[j]] + KL[j >> 4]) | 0, SL[j]) + el) | 0;
      al = el; el = dl; dl = rotl(cl, 10); cl = bl; bl = t;
      t = (rotl((ar + f(79 - j, br, cr, dr) + x[RR[j]] + KR[j >> 4]) | 0, SR[j]) + er) | 0;
      ar = er; er = dr; dr = rotl(cr, 10); cr = br; br = t;
    }
    const t = (h[1] + cl + dr) | 0;
    h[1] = (h[2] + dl + er) | 0; h[2] = (h[3] + el + ar) | 0; h[3] = (h[4] + al + br) | 0; h[4] = (h[0] + bl + cr) | 0; h[0] = t;
  }
  const out = Buffer.alloc(20);
  h.forEach((word, i) => out.writeInt32LE(word, i * 4));
  return out;
}

function ripemd160(bytes) {
  try { return crypto.createHash('ripemd160').update(bytes).digest(); } catch { return ripemd160js(bytes); }
}
const hash160 = (bytes) => ripemd160(sha256(bytes));

// ---------------------------------------------------------------- bech32 (BIP173, versão 0)

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function polymod(values) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i += 1) if ((top >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}
const hrpExpand = (hrp) => [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
function convertBits(data, from, to, pad) {
  let acc = 0; let bits = 0; const out = []; const max = (1 << to) - 1;
  for (const value of data) {
    acc = (acc << from) | value; bits += from;
    while (bits >= to) { bits -= to; out.push((acc >> bits) & max); }
  }
  if (pad && bits > 0) out.push((acc << (to - bits)) & max);
  else if (!pad && (bits >= from || ((acc << (to - bits)) & max))) fail('BECH32_INVALID', 'invalid padding');
  return out;
}

const BECH32M = 0x2bc830a3;

/** Endereço segwit: versão 0 em bech32 (BIP173), versão 1 (Taproot) em bech32m (BIP350). */
function segwitAddress(hrp, program, version = 0) {
  const data = [version, ...convertBits(program, 8, 5, true)];
  const mod = polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ (version === 0 ? 1 : BECH32M);
  const checksum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...data, ...checksum].map((d) => CHARSET[d]).join('')}`;
}

/** Lê um endereço segwit v0 (bech32) ou v1 (bech32m): devolve o prefixo, a versão e o programa. */
function decodeSegwitAddress(address) {
  if (typeof address !== 'string' || address.toLowerCase() !== address || address.length > 90) fail('BECH32_INVALID', 'address must be lowercase bech32');
  const at = address.lastIndexOf('1');
  if (at < 1 || address.length - at < 7) fail('BECH32_INVALID', 'invalid separator');
  const hrp = address.slice(0, at);
  const data = [...address.slice(at + 1)].map((c) => { const i = CHARSET.indexOf(c); if (i < 0) fail('BECH32_INVALID', 'invalid character'); return i; });
  const version = data[0];
  if (version > 1) fail('BECH32_INVALID', 'only segwit v0 and v1 addresses are used here');
  if (polymod([...hrpExpand(hrp), ...data]) !== (version === 0 ? 1 : BECH32M)) fail('BECH32_INVALID', 'invalid checksum');
  const program = Buffer.from(convertBits(data.slice(1, -6), 5, 8, false));
  if (version === 0 && program.length !== 20 && program.length !== 32) fail('BECH32_INVALID', 'invalid program length');
  if (version === 1 && program.length !== 32) fail('BECH32_INVALID', 'invalid taproot program length');
  return { hrp, version, program };
}

// ---------------------------------------------------------------- Schnorr e Taproot (BIP340/341)

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const G = [0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n, 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n];
const mod = (a, m = P) => { const r = a % m; return r >= 0n ? r : r + m; };
function power(base, exponent, m = P) {
  let result = 1n; base = mod(base, m);
  while (exponent > 0n) { if (exponent & 1n) result = (result * base) % m; base = (base * base) % m; exponent >>= 1n; }
  return result;
}
const invert = (a) => power(a, P - 2n);
// Pontos em coordenadas jacobianas (X, Y, Z); null é o ponto no infinito.
function jDouble(p) {
  if (!p || p[1] === 0n) return null;
  const [x, y, z] = p; const yy = (y * y) % P; const s = (4n * x * yy) % P; const m = (3n * x * x) % P;
  const x3 = mod(m * m - 2n * s); return [x3, mod(m * (s - x3) - 8n * yy * yy), (2n * y * z) % P];
}
function jAdd(p, q) {
  if (!p) return q; if (!q) return p;
  const z1z1 = (p[2] * p[2]) % P; const z2z2 = (q[2] * q[2]) % P;
  const u1 = (p[0] * z2z2) % P; const u2 = (q[0] * z1z1) % P;
  const s1 = (p[1] * q[2] * z2z2) % P; const s2 = (q[1] * p[2] * z1z1) % P;
  if (u1 === u2) return s1 === s2 ? jDouble(p) : null;
  const h = mod(u2 - u1); const r = mod(s2 - s1); const hh = (h * h) % P; const hhh = (h * hh) % P; const v = (u1 * hh) % P;
  const x3 = mod(r * r - hhh - 2n * v);
  return [x3, mod(r * (v - x3) - s1 * hhh), (p[2] * q[2] * h) % P];
}
function affine(p) { if (!p) return null; const zi = invert(p[2]); const zi2 = (zi * zi) % P; return [(p[0] * zi2) % P, (p[1] * zi2 * zi) % P]; }
function multiply(k, point = G) {
  let result = null; let addend = [point[0], point[1], 1n];
  for (let n = mod(k, CURVE_N); n > 0n; n >>= 1n) { if (n & 1n) result = jAdd(result, addend); addend = jDouble(addend); }
  return affine(result);
}
const add = (a, b) => affine(jAdd(a && [a[0], a[1], 1n], b && [b[0], b[1], 1n]));
const toBytes = (n) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex');
const toInt = (bytes) => BigInt(`0x${Buffer.from(bytes).toString('hex')}`);
function liftX(x) {
  if (x >= P) return null;
  const c = mod(x * x * x + 7n); const y = power(c, (P + 1n) / 4n);
  if ((y * y) % P !== c) return null;
  return [x, (y & 1n) === 0n ? y : P - y];
}
const TAG_CACHE = new Map();
function taggedHash(tag, ...parts) {
  if (!TAG_CACHE.has(tag)) TAG_CACHE.set(tag, sha256(Buffer.from(tag, 'utf8')));
  const t = TAG_CACHE.get(tag);
  return sha256(Buffer.concat([t, t, ...parts]));
}

/** Assinatura Schnorr BIP340 de uma mensagem de 32 bytes. */
function schnorrSign(message, secret, aux = crypto.randomBytes(32)) {
  let d = toInt(secret);
  if (d <= 0n || d >= CURVE_N) fail('KEY_INVALID', 'invalid secret key');
  const point = multiply(d);
  if (point[1] & 1n) d = CURVE_N - d;
  const px = toBytes(point[0]);
  const t = toBytes(d ^ toInt(taggedHash('BIP0340/aux', aux)));
  const k0 = mod(toInt(taggedHash('BIP0340/nonce', t, px, message)), CURVE_N);
  if (k0 === 0n) fail('KEY_INVALID', 'nonce is zero');
  const r = multiply(k0);
  const k = (r[1] & 1n) ? CURVE_N - k0 : k0;
  const rx = toBytes(r[0]);
  const e = mod(toInt(taggedHash('BIP0340/challenge', rx, px, message)), CURVE_N);
  const signature = Buffer.concat([rx, toBytes(mod(k + e * d, CURVE_N))]);
  if (!schnorrVerify(message, px, signature)) fail('KEY_INVALID', 'signature self-check failed');
  return signature;
}

function schnorrVerify(message, publicKey, signature) {
  const point = liftX(toInt(publicKey)); const r = toInt(signature.subarray(0, 32)); const s = toInt(signature.subarray(32));
  if (!point || r >= P || s >= CURVE_N) return false;
  const e = mod(toInt(taggedHash('BIP0340/challenge', signature.subarray(0, 32), publicKey, message)), CURVE_N);
  const rPoint = add(multiply(s), multiply(CURVE_N - e, point));
  return !!rPoint && (rPoint[1] & 1n) === 0n && rPoint[0] === r;
}

/** Chave Taproot só com o caminho da chave (sem árvore de scripts): chave de saída e segredo ajustado. */
function taprootKey(secret) {
  let d = toInt(secret);
  const internal = multiply(d);
  if (internal[1] & 1n) d = CURVE_N - d;
  const internalX = toBytes(internal[0]);
  const tweak = toInt(taggedHash('TapTweak', internalX));
  if (tweak >= CURVE_N) fail('KEY_INVALID', 'tweak out of range');
  const output = add(liftX(internal[0]), multiply(tweak));
  let tweaked = mod(d + tweak, CURVE_N);
  if (output[1] & 1n) tweaked = CURVE_N - tweaked;
  return { internalKey: internalX, outputKey: toBytes(output[0]), tweakedSecret: toBytes(tweaked) };
}

// ---------------------------------------------------------------- transações

function varint(n) {
  if (n < 0xfd) return Buffer.from([n]);
  if (n <= 0xffff) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = 0xfe; b.writeUInt32LE(n, 1); return b;
}
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const outpoint = (input) => Buffer.concat([Buffer.from(input.txid, 'hex').reverse(), u32(input.vout)]);
const outputBytes = (output) => Buffer.concat([u64(output.value), varint(output.script.length), output.script]);
const p2wpkhScript = (pubkeyHash) => Buffer.concat([Buffer.from([0x00, 0x14]), pubkeyHash]);
const p2trScript = (outputKey) => Buffer.concat([Buffer.from([0x51, 0x20]), outputKey]);
/** Script de saída de um endereço segwit v0 ou Taproot. */
function scriptForAddress(address) {
  const { version, program } = decodeSegwitAddress(address);
  return Buffer.concat([Buffer.from([version === 0 ? 0x00 : 0x51, program.length]), program]);
}

/** Pré-imagem BIP143 de uma entrada P2WPKH com SIGHASH_ALL (o sighash é o sha256d dela). */
function bip143Preimage(tx, index, pubkeyHash, amount) {
  const prevouts = sha256d(Buffer.concat(tx.inputs.map(outpoint)));
  const sequences = sha256d(Buffer.concat(tx.inputs.map((input) => u32(input.sequence))));
  const outputs = sha256d(Buffer.concat(tx.outputs.map(outputBytes)));
  const scriptCode = Buffer.concat([Buffer.from([0x19, 0x76, 0xa9, 0x14]), pubkeyHash, Buffer.from([0x88, 0xac])]);
  const input = tx.inputs[index];
  return Buffer.concat([u32(tx.version), prevouts, sequences, outpoint(input), scriptCode, u64(amount),
    u32(input.sequence), outputs, u32(tx.locktime), u32(1)]);
}

const sighashP2wpkh = (tx, index, pubkeyHash, amount) => sha256d(bip143Preimage(tx, index, pubkeyHash, amount));

/** Sighash BIP341 do caminho da chave com SIGHASH_DEFAULT; spent = [{ value, script }] de todas as entradas. */
function sighashTaproot(tx, index, spent) {
  const scripts = Buffer.concat(spent.map((row) => Buffer.concat([varint(row.script.length), row.script])));
  const message = Buffer.concat([Buffer.from([0x00, 0x00]), u32(tx.version), u32(tx.locktime),
    sha256(Buffer.concat(tx.inputs.map(outpoint))), sha256(Buffer.concat(spent.map((row) => u64(row.value)))), sha256(scripts),
    sha256(Buffer.concat(tx.inputs.map((input) => u32(input.sequence)))), sha256(Buffer.concat(tx.outputs.map(outputBytes))),
    Buffer.from([0x00]), u32(index)]);
  return taggedHash('TapSighash', message);
}

function derInteger(bytes) {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0 && bytes[start + 1] < 0x80) start += 1;
  let body = bytes.subarray(start);
  if (body[0] & 0x80) body = Buffer.concat([Buffer.from([0]), body]);
  return Buffer.concat([Buffer.from([0x02, body.length]), body]);
}

/**
 * Assinatura ECDSA DER com S baixo (regra de padrão do Bitcoin). O OpenSSL assina sha256 da
 * mensagem; com a mensagem sha256(pré-imagem), o resultado cobre sha256d(pré-imagem), o sighash.
 */
function signPreimage(privateKey, preimage) {
  const raw = crypto.sign('sha256', sha256(preimage), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  let s = BigInt(`0x${raw.subarray(32).toString('hex')}`);
  if (s > CURVE_N / 2n) s = CURVE_N - s;
  const body = Buffer.concat([derInteger(raw.subarray(0, 32)), derInteger(Buffer.from(s.toString(16).padStart(64, '0'), 'hex'))]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

function serialize(tx, witnesses = null) {
  const parts = [u32(tx.version)];
  if (witnesses) parts.push(Buffer.from([0x00, 0x01]));
  parts.push(varint(tx.inputs.length));
  for (const input of tx.inputs) parts.push(outpoint(input), varint(0), u32(input.sequence));
  parts.push(varint(tx.outputs.length), ...tx.outputs.map(outputBytes));
  if (witnesses) for (const items of witnesses) { parts.push(varint(items.length)); for (const item of items) parts.push(varint(item.length), item); }
  parts.push(u32(tx.locktime));
  return Buffer.concat(parts);
}

/** Serialização sem testemunha (a que forma o txid e entra na prova de abertura). */
function strippedTransaction(hex) {
  const bytes = Buffer.from(hex, 'hex');
  if (bytes.length < 10 || bytes[4] !== 0x00) return bytes.toString('hex');
  let at = 6;
  const readVarint = () => {
    const first = bytes[at]; at += 1;
    if (first < 0xfd) return first;
    if (first === 0xfd) { const v = bytes.readUInt16LE(at); at += 2; return v; }
    if (first === 0xfe) { const v = bytes.readUInt32LE(at); at += 4; return v; }
    fail('TX_INVALID', 'varint too large');
  };
  const start = at;
  const inputs = readVarint();
  for (let i = 0; i < inputs; i += 1) { at += 36; const script = readVarint(); at += script + 4; }
  const outputs = readVarint();
  for (let i = 0; i < outputs; i += 1) { at += 8; const script = readVarint(); at += script; }
  const end = at;
  const stripped = Buffer.concat([bytes.subarray(0, 4), bytes.subarray(start, end), bytes.subarray(bytes.length - 4)]);
  if (spv.parseTransaction(hex).txid !== Buffer.from(sha256d(stripped)).reverse().toString('hex')) fail('TX_INVALID', 'could not strip the witness');
  return stripped.toString('hex');
}

/** Carteira de teste P2WPKH: uma chave secp256k1 guardada no PC, endereço tb1q… */
class TestWallet {
  #key; #publicKey; #pubkeyHash; #taprootSecret;

  constructor(privateKey, { network = 'signet' } = {}) {
    if (!['signet', 'regtest'].includes(network)) fail('TEST_NETWORK_ONLY', 'this wallet only runs on signet or regtest');
    this.network = network;
    this.#key = privateKey;
    const jwk = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
    const x = Buffer.from(jwk.x, 'base64url'); const y = Buffer.from(jwk.y, 'base64url');
    this.#publicKey = Buffer.concat([Buffer.from([(y[31] & 1) ? 0x03 : 0x02]), x]);
    this.#pubkeyHash = hash160(this.#publicKey);
    const hrp = network === 'signet' ? 'tb' : 'bcrt';
    this.address = segwitAddress(hrp, this.#pubkeyHash);
    this.script = p2wpkhScript(this.#pubkeyHash);
    // A mesma chave também recebe em Taproot (tb1p…), para torneiras que só pagam nesse formato.
    const taproot = taprootKey(Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url'));
    this.#taprootSecret = taproot.tweakedSecret;
    this.taprootAddress = segwitAddress(hrp, taproot.outputKey, 1);
    this.taprootScript = p2trScript(taproot.outputKey);
    Object.freeze(this);
  }

  static generate(options) { return new TestWallet(crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).privateKey, options); }

  static fromPem(pem, options) { return new TestWallet(crypto.createPrivateKey(pem), options); }

  /** Chave privada a partir de 32 bytes (para os vetores de teste do BIP143). */
  static fromSecret(secretHex, options) {
    const der = Buffer.concat([Buffer.from('302e0201010420', 'hex'), Buffer.from(secretHex, 'hex'), Buffer.from('a00706052b8104000a', 'hex')]);
    return new TestWallet(crypto.createPrivateKey({ key: der, format: 'der', type: 'sec1' }), options);
  }

  toPem() { return this.#key.export({ type: 'pkcs8', format: 'pem' }); }

  get publicKey() { return Buffer.from(this.#publicKey); }

  get pubkeyHash() { return Buffer.from(this.#pubkeyHash); }

  /**
   * Monta e assina uma transação: as saídas pedidas e o troco de volta para a carteira.
   * utxos: [{ txid, vout, value, script? }] (valor em sats; script em hex, P2WPKH se ausente).
   * Taxa em sats por vbyte.
   */
  build({ utxos, outputs, feeRate = 2 }) {
    if (!Array.isArray(outputs) || outputs.length === 0) fail('TX_INVALID', 'at least one output is required');
    const wanted = outputs.reduce((sum, row) => sum + BigInt(row.value), 0n);
    const sorted = [...utxos].map((row) => {
      const script = row.script ? Buffer.from(row.script, 'hex') : this.script;
      if (!script.equals(this.script) && !script.equals(this.taprootScript)) fail('TX_INVALID', 'utxo does not belong to this wallet');
      return { ...row, value: BigInt(row.value), script };
    }).sort((a, b) => (a.value > b.value ? -1 : a.value < b.value ? 1 : 0));
    const outputVbytes = outputs.reduce((sum, row) => sum + 9 + row.script.length, 0);
    const chosen = []; let total = 0n;
    for (const utxo of sorted) {
      chosen.push(utxo); total += utxo.value;
      const fee = BigInt(Math.ceil((11 + chosen.length * 68 + outputVbytes + 31) * feeRate));
      if (total >= wanted + fee) break;
    }
    const vbytes = (withChange) => 11 + chosen.length * 68 + outputVbytes + (withChange ? 31 : 0);
    let fee = BigInt(Math.ceil(vbytes(true) * feeRate));
    if (total < wanted + fee) fail('INSUFFICIENT_FUNDS', `the test wallet has ${total} sats; it needs ${wanted + fee}`);
    let change = total - wanted - fee;
    const txOutputs = outputs.map((row) => ({ value: BigInt(row.value), script: Buffer.from(row.script) }));
    if (change >= 546n) txOutputs.push({ value: change, script: this.script });
    else { fee += change; change = 0n; }
    const tx = { version: 2, locktime: 0, inputs: chosen.map((row) => ({ txid: row.txid, vout: row.vout, sequence: 0xfffffffd })), outputs: txOutputs };
    const spent = chosen.map((row) => ({ value: row.value, script: row.script }));
    const witnesses = chosen.map((row, index) => (row.script.equals(this.taprootScript)
      ? [schnorrSign(sighashTaproot(tx, index, spent), this.#taprootSecret)]
      : [Buffer.concat([signPreimage(this.#key, bip143Preimage(tx, index, this.#pubkeyHash, row.value)), Buffer.from([0x01])]), this.publicKey]));
    const hex = serialize(tx, witnesses).toString('hex');
    const parsed = spv.parseTransaction(hex);
    return Object.freeze({ hex, txid: parsed.txid, fee, change, inputs: chosen.map((row) => `${row.txid}:${row.vout}`), burns: txOutputs.some((row) => row.script[0] === 0x6a && row.value > 0n) });
  }
}

// ---------------------------------------------------------------- prova de abertura

const OTS_MAGIC = Buffer.concat([Buffer.from([0x00]), Buffer.from('OpenTimestamps'), Buffer.from([0x00, 0x00]),
  Buffer.from('Proof'), Buffer.from([0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94])]);

/** Script da saída que carimba um hash de 32 bytes (OP_RETURN, valor zero). */
const stampScript = (digest) => Buffer.concat([Buffer.from([0x6a, 0x20]), Buffer.from(digest)]);

/**
 * Prova no formato .ots: do hash do arquivo até a raiz Merkle do bloco, pela transação que
 * o carimba e pelo ramo Merkle, com a atestação do Bitcoin na altura do bloco.
 */
function openingProof({ digest, txHex, branch, index, height }) {
  const tx = Buffer.from(strippedTransaction(txHex), 'hex');
  const at = tx.indexOf(digest);
  if (at < 0 || tx.indexOf(digest, at + 1) >= 0) fail('OPENING_PROOF_INVALID', 'the transaction must carry the opening hash exactly once');
  const parts = [OTS_MAGIC, Buffer.from([0x01, 0x08]), Buffer.from(digest)];
  const op = (tag, data) => parts.push(Buffer.from([tag]), ...(data ? [varint(data.length), data] : []));
  op(0xf1, tx.subarray(0, at)); op(0xf0, tx.subarray(at + digest.length)); op(0x08); op(0x08);
  let position = index;
  for (const sibling of branch) {
    op(position % 2 === 1 ? 0xf1 : 0xf0, Buffer.from(sibling, 'hex').reverse()); op(0x08); op(0x08);
    position = Math.floor(position / 2);
  }
  const payload = []; let value = height;
  do { let byte = value & 0x7f; value = Math.floor(value / 128); if (value) byte |= 0x80; payload.push(byte); } while (value);
  parts.push(Buffer.from([0x00]), Buffer.from('0588960d73d71901', 'hex'), varint(payload.length), Buffer.from(payload));
  return Buffer.concat(parts).toString('hex');
}

// ---------------------------------------------------------------- mempool.space (esplora)

/** Cabeçalho de 80 bytes a partir da linha de bloco do esplora, conferido pelo hash. */
function headerFromEsplora(row) {
  const out = Buffer.alloc(80);
  out.writeUInt32LE(row.version >>> 0, 0);
  Buffer.from(row.previousblockhash ?? '00'.repeat(32), 'hex').reverse().copy(out, 4);
  Buffer.from(row.merkle_root, 'hex').reverse().copy(out, 36);
  out.writeUInt32LE(row.timestamp >>> 0, 68);
  out.writeUInt32LE(row.bits >>> 0, 72);
  out.writeUInt32LE(row.nonce >>> 0, 76);
  const hex = out.toString('hex');
  if (spv.parseHeader(hex).hash !== row.id) fail('SOURCE_INVALID', `header of block ${row.height} does not match its hash`);
  return hex;
}

class EsploraSource {
  constructor({ base = 'https://mempool.space/signet/api', fetchImpl = globalThis.fetch, timeoutMs = 20000 } = {}) {
    this.base = base; this.fetch = fetchImpl; this.timeoutMs = timeoutMs;
  }

  async #get(path, type = 'json') {
    const response = await this.fetch(`${this.base}${path}`, { signal: AbortSignal.timeout(this.timeoutMs) });
    if (response.status === 404) return null;
    if (!response.ok) fail('SOURCE_UNAVAILABLE', `${path}: HTTP ${response.status}`);
    return type === 'json' ? response.json() : (await response.text()).trim();
  }

  async tipHeight() { return Number(await this.#get('/blocks/tip/height', 'text')); }

  /** Blocos de from até to (inclusive), em ordem, com cabeçalho e tempo. */
  async headers(from, to) {
    const rows = new Map();
    for (let start = to; start >= from; start -= 10) {
      for (const row of await this.#get(`/blocks/${start}`)) rows.set(row.height, row);
    }
    const out = [];
    for (let height = from; height <= to; height += 1) {
      const row = rows.get(height) ?? fail('SOURCE_INVALID', `missing block ${height}`);
      out.push({ height, hash: row.id, prevHash: row.previousblockhash, time: row.timestamp, header: headerFromEsplora(row) });
    }
    for (let i = 1; i < out.length; i += 1) if (out[i].prevHash !== out[i - 1].hash) fail('SOURCE_INVALID', 'source changed chain while reading');
    return out;
  }

  /** Bloco de partida da rede de teste: cabeçalho, início do período e os 10 tempos anteriores. */
  async checkpoint(height) {
    const rows = await this.headers(height - 10, height);
    const periodStart = height - (height % 2016);
    const start = periodStart === height ? rows[10] : (await this.headers(periodStart, periodStart))[0];
    return { height, header: rows[10].header, periodStartTime: start.time, previousTimes: rows.slice(0, 10).map((row) => row.time) };
  }

  async utxos(address) {
    const rows = await this.#get(`/address/${address}/utxo`) ?? [];
    return rows.map((row) => ({ txid: row.txid, vout: row.vout, value: BigInt(row.value), confirmed: row.status?.confirmed === true }));
  }

  async txHex(txid) { return this.#get(`/tx/${txid}/hex`, 'text'); }

  async txStatus(txid) {
    const status = await this.#get(`/tx/${txid}/status`);
    if (!status) return null;
    return { confirmed: status.confirmed === true, blockHash: status.block_hash ?? null, height: status.block_height ?? null };
  }

  async merkleProof(txid) {
    const proof = await this.#get(`/tx/${txid}/merkle-proof`);
    return proof ? { index: proof.pos, branch: proof.merkle, height: proof.block_height } : null;
  }

  /** Envio pela API (aceita só transações que não queimam valor). */
  async broadcast(hex) {
    const response = await this.fetch(`${this.base}/tx`, { method: 'POST', body: hex, signal: AbortSignal.timeout(this.timeoutMs) });
    const text = (await response.text()).trim();
    if (!response.ok) fail('BROADCAST_REFUSED', text.slice(0, 300));
    return text;
  }
}

// ---------------------------------------------------------------- envio P2P aos nós da signet

const SIGNET = Object.freeze({
  magic: '0a03cf40', port: 38333,
  seeds: ['seed.signet.bitcoin.sprovoost.nl', 'seed.signet.achownodes.xyz'],
});

function p2pMessage(magic, command, payload = Buffer.alloc(0)) {
  const name = Buffer.alloc(12); name.write(command, 'ascii');
  const length = Buffer.alloc(4); length.writeUInt32LE(payload.length);
  return Buffer.concat([Buffer.from(magic, 'hex'), name, length, sha256d(payload).subarray(0, 4), payload]);
}

function versionPayload() {
  const address = Buffer.concat([u64(0), Buffer.from('00000000000000000000ffff00000000', 'hex'), Buffer.from([0, 0])]);
  const agent = Buffer.from('/konaet-kobtc:1.16/', 'ascii');
  const time = Buffer.alloc(8); time.writeBigInt64LE(BigInt(Math.floor(Date.now() / 1000)));
  return Buffer.concat([u32(70016), u64(0), time, address, address, crypto.randomBytes(8), varint(agent.length), agent, u32(0), Buffer.from([1])]);
}

/** Abre uma conexão, faz o aperto de mão e entrega a transação; confirma com ping/pong. */
function sendToPeer({ host, port, magic, txHex, timeoutMs = 15000, connect = net.connect }) {
  return new Promise((resolve, reject) => {
    const socket = connect({ host, port });
    let buffer = Buffer.alloc(0); let sentTx = false; let done = false;
    const nonce = crypto.randomBytes(8);
    const finish = (error) => {
      if (done) return; done = true; clearTimeout(timer); socket.destroy();
      error ? reject(error) : resolve(host);
    };
    const timer = setTimeout(() => finish(new BitcoinToolError('PEER_TIMEOUT', `${host}: no answer`)), timeoutMs);
    socket.on('error', (error) => finish(error));
    socket.on('close', () => finish(new BitcoinToolError('PEER_CLOSED', `${host}: connection closed`)));
    socket.on('connect', () => socket.write(p2pMessage(magic, 'version', versionPayload())));
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 24) {
        if (buffer.subarray(0, 4).toString('hex') !== magic) { finish(new BitcoinToolError('PEER_INVALID', `${host}: wrong network`)); return; }
        const length = buffer.readUInt32LE(16);
        if (length > 4_000_000) { finish(new BitcoinToolError('PEER_INVALID', `${host}: message too large`)); return; }
        if (buffer.length < 24 + length) return;
        const command = buffer.subarray(4, 16).toString('ascii').replace(/\0+$/, '');
        const payload = buffer.subarray(24, 24 + length);
        buffer = buffer.subarray(24 + length);
        if (command === 'version') socket.write(p2pMessage(magic, 'verack'));
        else if (command === 'ping') socket.write(p2pMessage(magic, 'pong', payload));
        else if (command === 'verack' && !sentTx) {
          sentTx = true;
          socket.write(p2pMessage(magic, 'tx', Buffer.from(txHex, 'hex')));
          socket.write(p2pMessage(magic, 'ping', nonce));
        } else if (command === 'pong' && sentTx && payload.equals(nonce)) finish(null);
      }
    });
  });
}

/** Entrega a transação a alguns nós da signet encontrados pelas sementes de DNS. */
async function broadcastP2P(txHex, { network = SIGNET, peers = [], want = 3, resolve4 = dns.resolve4, connect = net.connect, timeoutMs = 15000 } = {}) {
  const candidates = [...peers];
  for (const seed of network.seeds) {
    try { candidates.push(...(await resolve4(seed))); } catch { /* semente fora do ar: tenta a próxima */ }
  }
  const unique = [...new Set(candidates)].sort(() => Math.random() - 0.5).slice(0, 12);
  if (unique.length === 0) fail('NO_PEERS', 'no signet peers found (DNS seeds unreachable)');
  const delivered = []; const errors = [];
  for (let i = 0; i < unique.length && delivered.length < want; i += 4) {
    const batch = unique.slice(i, i + 4).map((host) => {
      const [address, port] = host.includes(':') && !host.includes('::') ? host.split(':') : [host, network.port];
      return sendToPeer({ host: address, port: Number(port), magic: network.magic, txHex, timeoutMs, connect });
    });
    for (const result of await Promise.allSettled(batch)) {
      if (result.status === 'fulfilled') delivered.push(result.value); else errors.push(result.reason?.message ?? String(result.reason));
    }
  }
  if (delivered.length === 0) fail('BROADCAST_FAILED', `no signet peer accepted the connection: ${errors.slice(0, 3).join('; ')}`);
  return { delivered, errors };
}

module.exports = Object.freeze({
  BitcoinToolError, sha256, sha256d, ripemd160, ripemd160js, hash160, segwitAddress, decodeSegwitAddress,
  bip143Preimage, sighashP2wpkh, sighashTaproot, signPreimage, schnorrSign, schnorrVerify, taprootKey, taggedHash,
  p2trScript, scriptForAddress, serialize, strippedTransaction, p2wpkhScript, TestWallet, stampScript, openingProof,
  headerFromEsplora, EsploraSource, SIGNET, p2pMessage, sendToPeer, broadcastP2P,
});
