'use strict';

// Carteira Konaet v10: conta com assinatura híbrida (Ed25519 + ML-DSA-65), chaves cifradas com
// senha no próprio computador e envio pelo gateway público de um operador.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { crypto: vcrypto } = require('../../chain/vlock7sin-js/src');
const { createTransfer } = require('../../chain/vlock7sin-js/src/event');
const { createBtcEvent, KINDS } = require('../../chain/vlock7sin-js/src/btcEvent');
const { HybridIdentity } = require('../../chain/vlock7sin-js/src/hybridCrypto');
const { createHybridTransferAuthorization } = require('../../chain/vlock7sin-js/src/hybridTransferAuthorization');

const KEYSTORE = 'konaet.carteira.keystore.v1';
const SCRYPT = Object.freeze({ N: 1 << 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
const ATOMIC = 1_000_000_000n;
const V7 = /^v7[a-z2-7]{32}$/;
const VQ = /^vq[a-z2-7]{52}$/;

class CarteiraError extends Error {
  constructor(code, message = code) { super(message); this.name = 'CarteiraError'; this.code = code; }
}
const fail = (code, message) => { throw new CarteiraError(code, message); };

/** "250" ou "0,5" ou "0.5" → unidades atômicas (9 casas). */
function parseSnd(text) {
  const value = String(text ?? '').trim().replace(',', '.');
  const match = /^([0-9]{1,10})(?:\.([0-9]{1,9}))?$/.exec(value);
  if (!match) fail('AMOUNT_INVALID', 'use até 10 dígitos inteiros e 9 casas decimais');
  const atomic = BigInt(match[1]) * ATOMIC + BigInt((match[2] ?? '').padEnd(9, '0') || '0');
  if (atomic <= 0n) fail('AMOUNT_INVALID', 'o valor precisa ser maior que zero');
  return atomic;
}

function formatSnd(atomic) {
  const value = BigInt(atomic);
  const frac = (value % ATOMIC).toString().padStart(9, '0').replace(/0+$/, '');
  return `${value / ATOMIC}${frac ? `.${frac}` : ''}`;
}

function strongPassword(password) {
  if (typeof password !== 'string' || password.length < 10) fail('WEAK_PASSWORD', 'a senha precisa de pelo menos 10 caracteres');
}

function seal(secret, password, salt = crypto.randomBytes(16)) {
  const key = crypto.scryptSync(password.normalize('NFKC'), salt, 32, SCRYPT);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(secret), cipher.final()]);
  key.fill(0);
  return { kdf: { name: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: salt.toString('hex') },
    cipher: 'aes-256-gcm', iv: iv.toString('hex'), ciphertext: ciphertext.toString('hex'), tag: cipher.getAuthTag().toString('hex') };
}

function open(sealed, password) {
  const { kdf } = sealed;
  if (kdf.name !== 'scrypt' || kdf.N !== SCRYPT.N || kdf.r !== SCRYPT.r || kdf.p !== SCRYPT.p) fail('KEYSTORE_INVALID');
  const key = crypto.scryptSync(String(password).normalize('NFKC'), Buffer.from(kdf.salt, 'hex'), 32, SCRYPT);
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.iv, 'hex'));
    decipher.setAuthTag(Buffer.from(sealed.tag, 'hex'));
    return Buffer.concat([decipher.update(Buffer.from(sealed.ciphertext, 'hex')), decipher.final()]);
  } catch { fail('WRONG_PASSWORD', 'senha errada'); } finally { key.fill(0); }
}

const der = (key) => key.export({ type: 'pkcs8', format: 'der' });

/** Cria a conta: seed Ed25519 + ML-DSA-65 + ML-KEM-768, tudo cifrado num arquivo só. */
function createKeystore(file, password) {
  strongPassword(password);
  if (fs.existsSync(file)) fail('KEYSTORE_EXISTS', 'já existe uma conta nesta pasta');
  const seed = crypto.randomBytes(32);
  const mlDsa = crypto.generateKeyPairSync('ml-dsa-65').privateKey;
  const mlKem = crypto.generateKeyPairSync('ml-kem-768').privateKey;
  const secret = Buffer.from(JSON.stringify({ seed: seed.toString('hex'), mlDsa65: der(mlDsa).toString('hex'), mlKem768: der(mlKem).toString('hex') }));
  try {
    const identity = vcrypto.IdentityKeypair.fromSeed(seed);
    const keystore = { schema: KEYSTORE, address: identity.address(), createdAt: new Date().toISOString(), sealed: seal(secret, password) };
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    fs.writeFileSync(file, JSON.stringify(keystore, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    return keystore.address;
  } finally { seed.fill(0); secret.fill(0); }
}

/** Abre a conta com a senha; devolve a identidade Ed25519 e a híbrida. */
function unlockKeystore(file, password) {
  const keystore = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (keystore.schema !== KEYSTORE) fail('KEYSTORE_INVALID');
  const secret = open(keystore.sealed, password);
  try {
    const keys = JSON.parse(secret.toString('utf8'));
    const seed = Buffer.from(keys.seed, 'hex');
    let identity;
    try { identity = vcrypto.IdentityKeypair.fromSeed(seed); } finally { seed.fill(0); }
    if (identity.address() !== keystore.address) fail('KEYSTORE_INVALID', 'o arquivo da conta foi alterado');
    const key = (hex) => crypto.createPrivateKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'pkcs8' });
    const hybrid = new HybridIdentity({ ed25519PrivateKey: identity.privateKeyObject(), mlDsa65PrivateKey: key(keys.mlDsa65), mlKem768PrivateKey: key(keys.mlKem768) });
    return { identity, hybrid, address: keystore.address };
  } finally { secret.fill(0); }
}

/**
 * Envelope de envio v10: transferência para v7… ou depósito numa Conta Merkle vq…, sempre com a
 * autorização híbrida. status/account vêm do gateway (sequência, raiz e nonce atuais).
 */
function buildEnvelope({ identity, hybrid, genesis, status, account, to, amountAtomic, memo = '' }) {
  const amount = BigInt(amountAtomic);
  if (amount <= 0n) fail('AMOUNT_INVALID');
  if (BigInt(account.balanceAtomic) < amount) fail('INSUFFICIENT_BALANCE', 'saldo insuficiente');
  if (to === identity.address()) fail('SAME_ACCOUNT', 'o destino é a própria conta');
  const common = { networkId: Number(genesis.networkId), sequence: BigInt(status.sequence) + 1n, nonce: BigInt(account.nonce) + 1n,
    previousRoot: Buffer.from(status.root, 'hex') };
  let event;
  if (V7.test(to)) {
    event = createTransfer({ ...common, timestampMs: BigInt(Date.now()), amountAtomic: amount, senderPublicKey: identity.publicBytes(),
      receiverAddress: to, memo: String(memo).slice(0, 64) }, identity);
  } else if (VQ.test(to)) {
    event = createBtcEvent({ kind: KINDS.MERKLE_DEPOSIT, payload: { to, amountAtomic: amount.toString() }, publicKey: identity.publicBytes(), ...common }).sign(identity);
  } else fail('DESTINATION_INVALID', 'o destino precisa ser um endereço v7… ou vq…');
  return { eventBase64: event.canonicalBytes().toString('base64'), authorization: createHybridTransferAuthorization(event, hybrid),
    publicIdentity: hybrid.publicIdentity(), transactionId: event.id().toString('hex') };
}

/** Gateway público de um operador (HTTPS na internet, ou http://127.0.0.1 no próprio servidor). */
function gatewayClient(url, fetchImpl = globalThis.fetch) {
  const base = String(url).replace(/\/$/, '');
  const parsed = new URL(base);
  if (!(parsed.protocol === 'https:' || (parsed.protocol === 'http:' && ['127.0.0.1', 'localhost'].includes(parsed.hostname)))) {
    fail('GATEWAY_INVALID', 'o gateway precisa ser https (ou http local)');
  }
  async function get(route) {
    const response = await fetchImpl(`${base}${route}`, { signal: AbortSignal.timeout(15000) });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) fail(body.code ?? 'GATEWAY_UNAVAILABLE', `${route}: HTTP ${response.status}`);
    return body;
  }
  return {
    genesis: () => get('/api/genesis'),
    status: () => get('/api/status'),
    account: (address) => get(`/api/account/${address}`),
    bitcoin: () => get('/api/bitcoin'),
    async submit(envelope) {
      const { transactionId, ...wire } = envelope; void transactionId;
      const response = await fetchImpl(`${base}/api/transactions`, { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(wire), signal: AbortSignal.timeout(20000) });
      const body = await response.json().catch(() => ({}));
      if (response.status !== 202) fail(body.code ?? 'SUBMIT_REFUSED', `envio recusado: HTTP ${response.status}`);
      return body;
    },
  };
}

module.exports = { CarteiraError, KEYSTORE, parseSnd, formatSnd, createKeystore, unlockKeystore, buildEnvelope, gatewayClient };
