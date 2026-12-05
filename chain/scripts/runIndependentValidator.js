'use strict';

// One private testnet validator per operator. Never loads the production keyring or SQL.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { crypto: vcrypto, HybridIdentity } = require('../vlock7sin-js/src');
const { canonicalBytes } = require('../vlock7sin-js/src/causalGraph');
const { SovereignNode, validateGenesis, HYBRID_PROFILE } = require('../network/sovereign');
const { ContractEvent } = require('../vlock7sin-js/src/contractEvent');
const { decodeEvent } = require('../vlock7sin-js/src/event');
const { BtcEvent } = require('../vlock7sin-js/src/btcEvent');
const { conversionStatus } = require('../network/sovereign/conversionStatus');
const { startPeerHeartbeat } = require('./operatorHeartbeat');

function privateAddress(host) {
  if (net.isIP(host) !== 4) return false;
  const [a, b] = host.split('.').map(Number);
  return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/** Produção só com gênese v10 na mainnet; rede de teste nunca com a mainnet. */
function scopeMatchesGenesis(scope, genesis) {
  const mainnet = genesis.conversion?.bitcoinNetwork === 'mainnet';
  return scope === 'konaet-production' ? mainnet : !mainnet;
}

function validateShape(config) {
  const allowed = ['schema', 'scope', 'mutualTlsRequired', 'host', 'validatorId', 'genesisSha256',
    'port', 'statusPort', 'peers', 'genesisFile', 'seedFile', 'consensusIdentityFile',
    'caFile', 'certificateFile', 'tlsKeyFile', 'submitTokenFile', 'dataDirectory'];
  assert.ok(config && typeof config === 'object' && !Array.isArray(config), 'INVALID_CONFIG_OBJECT');
  assert.ok(Object.keys(config).every(key => allowed.includes(key)), 'UNEXPECTED_CONFIG_FIELD');
  assert.equal(config.schema, 'konaet.independent-validator.config.v1');
  assert.ok(['private-testnet-no-value', 'konaet-production'].includes(config.scope), 'UNSUPPORTED_SCOPE');
  assert.equal(config.mutualTlsRequired, true, 'MUTUAL_TLS_REQUIRED');
  assert.ok(privateAddress(config.host), 'PRIVATE_INTERFACE_REQUIRED');
  assert.match(config.validatorId, /^validator-[0-9]+$/);
  assert.match(config.genesisSha256, /^[a-f0-9]{64}$/);
  for (const field of ['port', 'statusPort']) assert.ok(Number.isSafeInteger(config[field]) && config[field] >= 1024 && config[field] <= 65535);
  assert.notEqual(config.port, config.statusPort);
  assert.ok(Array.isArray(config.peers) && config.peers.length >= 2 && config.peers.length <= 63);
  assert.equal(new Set(config.peers.map(row => row.validatorId)).size, config.peers.length);
  for (const row of config.peers) {
    assert.match(row.validatorId, /^validator-[0-9]+$/);
    assert.notEqual(row.validatorId, config.validatorId);
    const url = new URL(row.url);
    assert.equal(url.protocol, 'wss:', 'WSS_REQUIRED');
    assert.ok(privateAddress(url.hostname), 'PRIVATE_PEER_REQUIRED');
    assert.ok(Number.isSafeInteger(Number(url.port)) && Number(url.port) >= 1024 && Number(url.port) <= 65535, 'EXPLICIT_PEER_PORT_REQUIRED');
    assert.ok(!url.username && !url.password && !url.search && !url.hash && url.pathname === '/');
  }
  return config;
}

function readConfiguration(file) {
  const absolute = path.resolve(file), base = path.dirname(absolute);
  assert.ok(fs.statSync(absolute).size <= 65536);
  const config = validateShape(JSON.parse(fs.readFileSync(absolute, 'utf8')));
  function owned(relative, maximum) {
    assert.ok(typeof relative === 'string' && !path.isAbsolute(relative) && !relative.includes(':') && !relative.split(/[\\/]/).includes('..'));
    const target = path.resolve(base, relative);
    assert.ok(target.startsWith(base + path.sep), 'OPERATOR_DIRECTORY_REQUIRED');
    for (let cursor = target; cursor !== base; cursor = path.dirname(cursor)) {
      if (fs.existsSync(cursor)) assert.equal(fs.lstatSync(cursor).isSymbolicLink(), false, 'OPERATOR_SYMLINK_REFUSED');
    }
    if (maximum) assert.ok(fs.statSync(target).isFile() && fs.statSync(target).size <= maximum);
    return target;
  }
  const genesisBytes = fs.readFileSync(owned(config.genesisFile, 262144));
  assert.equal(crypto.createHash('sha256').update(genesisBytes).digest('hex'), config.genesisSha256);
  const genesis = validateGenesis(JSON.parse(genesisBytes.toString('utf8')));
  assert.ok(scopeMatchesGenesis(config.scope, genesis), 'SCOPE_GENESIS_MISMATCH');
  assert.ok(genesis.validators.some(row => row.id === config.validatorId));
  assert.equal(config.peers.length, genesis.validators.length - 1, 'COMPLETE_PEER_ROSTER_REQUIRED');
  assert.ok(config.peers.every(peer => genesis.validators.some(row => row.id === peer.validatorId)));
  const seedText = fs.readFileSync(owned(config.seedFile, 128), 'utf8').trim();
  assert.match(seedText, /^[a-f0-9]{64}$/);
  const seed = Buffer.from(seedText, 'hex');
  let identity;
  try { identity = vcrypto.IdentityKeypair.fromSeed(seed); } finally { seed.fill(0); }
  const validator = genesis.validators.find(row => row.id === config.validatorId);
  assert.equal(identity.publicBytes().toString('hex'), validator.publicKey);
  let consensusIdentity = null;
  if (genesis.consensusSignatureProfile === HYBRID_PROFILE) {
    assert.ok(typeof config.consensusIdentityFile === 'string', 'HYBRID_CONSENSUS_SECRET_REQUIRED');
    const secret = JSON.parse(fs.readFileSync(owned(config.consensusIdentityFile, 32768), 'utf8'));
    assert.deepEqual(Object.keys(secret).sort(), ['mlDsa65PrivateKeyPkcs8', 'mlKem768PrivateKeyPkcs8',
      'publicIdentityFingerprint', 'schema', 'validatorId'].sort(), 'INVALID_HYBRID_CONSENSUS_SECRET_FIELDS');
    assert.equal(secret.schema, 'konaet.operator-hybrid-consensus-secret.v1');
    assert.equal(secret.validatorId, config.validatorId);
    assert.equal(secret.publicIdentityFingerprint, validator.publicIdentity?.fingerprint);
    const privateKey = (text, label) => {
      assert.equal(typeof text, 'string', `${label}_REQUIRED`);
      const bytes = Buffer.from(text, 'base64');
      assert.ok(bytes.length > 0 && bytes.toString('base64') === text, `${label}_INVALID_BASE64`);
      try { return crypto.createPrivateKey({ key: bytes, format: 'der', type: 'pkcs8' }); }
      finally { bytes.fill(0); }
    };
    consensusIdentity = new HybridIdentity({
      ed25519PrivateKey: identity.privateKeyObject(),
      mlDsa65PrivateKey: privateKey(secret.mlDsa65PrivateKeyPkcs8, 'ML_DSA_65_PRIVATE_KEY'),
      mlKem768PrivateKey: privateKey(secret.mlKem768PrivateKeyPkcs8, 'ML_KEM_768_PRIVATE_KEY'),
    });
    assert.ok(canonicalBytes(consensusIdentity.publicIdentity()).equals(canonicalBytes(validator.publicIdentity)),
      'HYBRID_CONSENSUS_IDENTITY_MISMATCH');
  } else {
    assert.equal(config.consensusIdentityFile, undefined, 'UNEXPECTED_HYBRID_CONSENSUS_SECRET');
  }
  const tls = { ca: fs.readFileSync(owned(config.caFile, 16384)), cert: fs.readFileSync(owned(config.certificateFile, 16384)),
    key: fs.readFileSync(owned(config.tlsKeyFile, 16384)) };
  const cert = new crypto.X509Certificate(tls.cert), ca = new crypto.X509Certificate(tls.ca);
  assert.ok(cert.subject.split('\n').includes(`CN=${config.validatorId}`), 'CERTIFICATE_VALIDATOR_MISMATCH');
  assert.equal(cert.verify(ca.publicKey), true, 'CERTIFICATE_CA_MISMATCH');
  assert.equal(cert.checkPrivateKey(crypto.createPrivateKey(tls.key)), true, 'CERTIFICATE_KEY_MISMATCH');
  assert.ok(cert.checkIP(config.host), 'CERTIFICATE_INTERFACE_MISMATCH');
  assert.ok(Date.parse(cert.validFrom) <= Date.now() && Date.parse(cert.validTo) > Date.now(), 'CERTIFICATE_EXPIRED');
  assert.ok(ca.ca && !cert.ca && Date.parse(ca.validFrom) <= Date.now() && Date.parse(ca.validTo) > Date.now(), 'INVALID_CA_OR_LEAF');
  const submitToken = fs.readFileSync(owned(config.submitTokenFile, 128), 'utf8').trim();
  assert.match(submitToken, /^[a-f0-9]{64}$/);
  return { config, genesis, identity, consensusIdentity, tls, submitToken, dataDir: owned(config.dataDirectory), base };
}

function operatorReadiness(node, { closing = false, tlsExpiresAt, now = Date.now() } = {}) {
  const state = node.status();
  const connectedValidators = 1 + new Set(state.peers).size;
  const pendingTransactions = node.actBytes.size;
  const firstPending = pendingTransactions ? Math.min(...node.pendingSince.values()) : now;
  const pendingAgeMs = Math.max(0, now - firstPending);
  const stalledAfterMs = Math.max(60000, node.genesis.validators.length * node.roundTimeoutMs * 4);
  const expiresAt = Date.parse(tlsExpiresAt);
  const reason = closing ? 'STOPPING' : !Number.isFinite(expiresAt) || expiresAt - now <= 3600000
    ? 'CERTIFICATE_EXPIRING' : connectedValidators < node.genesis.threshold ? 'QUORUM_UNAVAILABLE'
      : pendingTransactions && pendingAgeMs >= stalledAfterMs ? 'CONSENSUS_STALLED' : 'READY';
  return { ready: reason === 'READY', reason, genesisId: state.genesisId, validatorId: state.validatorId,
    sequence: state.sequence, root: state.root, connectedValidators, requiredValidators: node.genesis.threshold,
    pendingTransactions, pendingAgeMs, tlsExpiresAt, localObservationOnly: true };
}

async function start(file) {
  const loaded = readConfiguration(file);
  const { config, genesis, identity, consensusIdentity, tls, dataDir, submitToken } = loaded;
  const node = new SovereignNode({ genesis, validatorId: config.validatorId, identity, consensusIdentity,
    dataDir, automaticConsensus: true, transportTls: tls });
  const errors = [];
  node.on('protocolError', () => { if (errors.length < 20) errors.push('PROTOCOL_ERROR'); });
  const connecting = new Set();
  let closing = false;
  const stopHeartbeat = startPeerHeartbeat(node.transport);
  const tlsExpiresAt = new Date(Math.min(...[tls.cert, tls.ca].map(pem => Date.parse(new crypto.X509Certificate(pem).validTo)))).toISOString();
  const readiness = () => operatorReadiness(node, { closing, tlsExpiresAt });
  const status = () => ({ schema: 'konaet.independent-validator-status.v1', scope: config.scope,
    validatorId: config.validatorId, genesisId: genesis.genesisId,
    hybridTransferAuthorizationRequired: node.ledger.requireHybridTransferAuthorization,
    hybridTransportSignatureRequired: node.transport.hybridTransportRequired,
    ...node.status(),
    allValidatorKeysLoaded: false, administrativeIndependenceVerified: false,
    publicNetwork: false, monetaryValue: config.scope === 'konaet-production', errors: [...errors] });
  let submitWindow = Date.now(), submissions = 0;
  const server = http.createServer({ maxHeaderSize: 8192, headersTimeout: 10000, requestTimeout: 15000,
    keepAliveTimeout: 2000, connectionsCheckingInterval: 1000 }, async (req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (req.method === 'GET' && req.url === '/genesis') { res.end(JSON.stringify(genesis)); return; }
    if (req.method === 'GET' && req.url === '/health/ready') {
      const health = readiness(); res.writeHead(health.ready ? 200 : 503).end(JSON.stringify(health)); return;
    }
    if (req.method === 'GET' && req.url === '/status') { res.end(JSON.stringify(status())); return; }
    if (req.method === 'GET' && /^\/account\/(v7[a-z2-7]{32}|vq[a-z2-7]{52})$/.test(req.url)) {
      const address = req.url.slice('/account/'.length), state = node.ledger.getState();
      const merkle = address.startsWith('vq');
      if (merkle && !state.conversion) { res.writeHead(404).end(JSON.stringify({ code: 'MERKLE_ACCOUNTS_NOT_ACTIVE' })); return; }
      res.end(JSON.stringify({ address, nonce: merkle ? null : state.getNonce(address).toString(), balanceAtomic: state.balanceOf(address).toString(),
        ...(state.conversion ? { kobtcSats: state.conversion.kobtcBalance(address).toString() } : {}),
        sequence: state.sequence.toString(), root: state.root().toString('hex') })); return;
    }
    if (req.method === 'GET' && node.genesis.conversion && /^\/bitcoin(\?hashes=[0-9a-f]{64}(,[0-9a-f]{64}){0,15})?$/.test(req.url)) {
      const query = req.url.includes('?') ? req.url.slice(req.url.indexOf('=') + 1).split(',') : [];
      res.end(JSON.stringify(conversionStatus(node, { hashes: query }))); return;
    }
    if (req.method === 'GET' && node.genesis.contractRuntime && /^\/contract\/[0-9a-f]{64}$/.test(req.url)) {
      const state = node.ledger.getState(), record = state.contract(req.url.slice('/contract/'.length));
      if (!record) { res.writeHead(404).end(JSON.stringify({ code: 'CONTRACT_NOT_FOUND' })); return; }
      res.end(JSON.stringify({ ...record, sequence: state.sequence.toString(), root: state.root().toString('hex') })); return;
    }
    if (req.method !== 'POST' || req.url !== '/submit') { res.writeHead(404).end(); return; }
    const provided = Buffer.from(String(req.headers.authorization || '').replace(/^Bearer /, ''));
    const expected = Buffer.from(submitToken);
    if (provided.length !== expected.length || !crypto.timingSafeEqual(provided, expected)) {
      req.resume(); res.writeHead(403).end(JSON.stringify({ code: 'OPERATOR_TOKEN_REQUIRED' })); return;
    }
    if (Date.now() - submitWindow > 60000) { submitWindow = Date.now(); submissions = 0; }
    if (++submissions > 10) { req.resume(); res.writeHead(429).end(); return; }
    const hybridRequired = node.ledger.requireHybridTransferAuthorization;
    const expectedContentType = hybridRequired ? 'application/json' : 'application/octet-stream';
    if (req.headers['content-type'] !== expectedContentType) { req.resume(); res.writeHead(415).end(); return; }
    try {
      const chunks = []; let bytes = 0;
      for await (const chunk of req) {
        bytes += chunk.length;
        // Na v10 uma prova de conversão leva a transação do Bitcoin inteira (até 50 KB) em base64.
        if (bytes > (node.genesis.conversion ? 262144 : 131072)) throw Error('TRANSFER_TOO_LARGE');
        chunks.push(chunk);
      }
      let transactionId;
      if (hybridRequired) {
        const envelope = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const keys = Object.keys(envelope).filter(key => key !== 'coAuthorizations').sort();
        assert.deepEqual(keys, ['authorization', 'eventBase64', 'publicIdentity'].sort());
        assert.ok(envelope.coAuthorizations === undefined || (Array.isArray(envelope.coAuthorizations) && envelope.coAuthorizations.length <= 16));
        assert.equal(typeof envelope.eventBase64, 'string');
        const eventBytes = Buffer.from(envelope.eventBase64, 'base64');
        assert.ok(eventBytes.length > 0 && eventBytes.toString('base64') === envelope.eventBase64);
        const options = { authorization: envelope.authorization, publicIdentity: envelope.publicIdentity,
          ...(envelope.coAuthorizations ? { coAuthorizations: envelope.coAuthorizations } : {}) };
        // Na v10, eventos de Bitcoin e de regras de conta também chegam com a autorização híbrida.
        const decoded = decodeEvent(eventBytes);
        transactionId = decoded instanceof BtcEvent ? node.submitBitcoin(decoded, options)
          : decoded instanceof ContractEvent ? node.submitContract(decoded, options)
            : node.submitTransfer(eventBytes, options);
      } else {
        const event = decodeEvent(Buffer.concat(chunks));
        transactionId = event instanceof ContractEvent ? node.submitContract(event) : node.submitTransfer(event);
      }
      res.writeHead(202).end(JSON.stringify({ accepted: true, transactionId, finalized: false }));
    } catch { if (!res.destroyed) res.writeHead(400).end(JSON.stringify({ code: 'INVALID_SIGNED_TRANSFER' })); }
  });
  server.maxConnections = 128;
  server.maxRequestsPerSocket = 100;
  server.setTimeout(15000, socket => socket.destroy());
  async function connect() {
    for (const peer of config.peers) {
      if (closing || connecting.has(peer.validatorId) || node.status().peers.includes(peer.validatorId)) continue;
      connecting.add(peer.validatorId);
      void node.connect(peer.url, peer.validatorId).catch(() => {}).finally(() => connecting.delete(peer.validatorId));
    }
  }
  let timer;
  async function close() {
    if (closing) return;
    closing = true; clearInterval(timer);
    stopHeartbeat();
    const force = setTimeout(() => server.closeAllConnections(), 5000); force.unref();
    try { await new Promise(resolve => server.close(resolve)); } finally { clearTimeout(force); }
    await node.close();
  }
  try {
    await node.start({ host: config.host, port: config.port });
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(config.statusPort, '127.0.0.1', resolve); });
    timer = setInterval(() => { void connect(); }, 5000);
    void connect();
    return { status, readiness, close };
  } catch (error) { await close(); throw error; }
}

if (require.main === module) {
  const [action, file] = process.argv.slice(2);
  (async () => {
    if (action === 'check') {
      const { config } = readConfiguration(file);
      console.log(JSON.stringify({ configuration: 'PASS', validatorId: config.validatorId, scope: config.scope, mutualTlsRequired: true,
        administrativeIndependenceVerified: false, started: false }));
    } else if (action === 'run') {
      const runtime = await start(file);
      console.log(JSON.stringify({ started: true, validatorId: runtime.status().validatorId, scope: runtime.status().scope }));
      for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => { void runtime.close().then(() => process.exit(0)); });
    } else throw Error('Usage: node scripts/runIndependentValidator.js check|run operator-config.json');
  })().catch(() => { console.error('INDEPENDENT_VALIDATOR_FAILED; inspect the operator configuration locally'); process.exitCode = 1; });
}

module.exports = { privateAddress, validateShape, scopeMatchesGenesis, readConfiguration, operatorReadiness, start };
