// KoBTC na signet: rede v10 de teste com quatro validadores no seu PC, observando a rede de
// teste pública do Bitcoin. Abre a rede pelo próprio Bitcoin, converte BTC de teste em KoBTC e
// SND e mostra tudo numa página local. As moedas da signet não têm valor; os números são provisórios.

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fork, spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { crypto: vcrypto, UNIT } = require('../chain/vlock7sin-js/src');
const { createGenesis, validateGenesis, CONVERSION_FORMAT, RESERVE_ADDRESS, HYBRID_PROFILE } = require('../chain/network/sovereign');
const conv = require('../chain/vlock7sin-js/src/btcConversion');
const spv = require('../chain/vlock7sin-js/src/bitcoinSpv');
const { createBtcEvent, KINDS } = require('../chain/vlock7sin-js/src/btcEvent');
const { HybridIdentity } = require('../chain/vlock7sin-js/src/hybridCrypto');
const { createHybridTransferAuthorization } = require('../chain/vlock7sin-js/src/hybridTransferAuthorization');
const { compileKoPolicy } = require('../chain/vlock7sin-js/src/koPolicy');
const { AUTHORIZED_PROFILE } = require('../chain/vlock7sin-js/src/koConsensusProfile');
const btc = require('./kobtc/bitcoin.cjs');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SND = 1_000_000_000n;

/** Números provisórios da rede de teste. Os da gênese de verdade são decisão do fundador. */
export const PROVISIONAL = Object.freeze({
  reserveAtomic: (100_000_000n * SND).toString(), // 100 milhões de SND na reserva da conversão
  sndAtomicPerBtc: (1_000_000n * SND).toString(), // 1 BTC de teste = 1.000.000 SND
  confirmations: 2,
  minimumSats: '10000',
  relayWindow: 144,
});
export const FAUCETS = Object.freeze(['https://tbv-faucet.testnet.babylonlabs.io', 'https://signetfaucet.com', 'https://alt.signetfaucet.com']);

function readSeedIdentity(file) {
  const seed = Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
  try { return vcrypto.IdentityKeypair.fromSeed(seed); } finally { seed.fill(0); }
}

function writeSecret(file, text) { fs.writeFileSync(file, text, { flag: 'wx', mode: 0o600 }); }

function hybridFor(dir, name, keypair) {
  const file = path.join(dir, `${name}.pq.json`);
  if (!fs.existsSync(file)) {
    const der = (type) => crypto.generateKeyPairSync(type).privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex');
    writeSecret(file, JSON.stringify({ mlDsa65: der('ml-dsa-65'), mlKem768: der('ml-kem-768') }));
  }
  const keys = JSON.parse(fs.readFileSync(file, 'utf8'));
  const key = (hex) => crypto.createPrivateKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'pkcs8' });
  return new HybridIdentity({ ed25519PrivateKey: keypair.privateKeyObject(), mlDsa65PrivateKey: key(keys.mlDsa65), mlKem768PrivateKey: key(keys.mlKem768) });
}

function readJson(file, fallback) { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } }
function writeJson(file, value) {
  const temp = `${file}.tmp`;
  fs.writeFileSync(temp, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(temp, file);
}

/** Envio padrão: transação que queima valor vai direto aos nós da signet; as outras, pela API. */
function defaultBroadcast(source) {
  return async (tx) => {
    if (tx.burns) return btc.broadcastP2P(tx.hex);
    try { await source.broadcast(tx.hex); return { delivered: ['mempool.space'] }; }
    catch { return btc.broadcastP2P(tx.hex); }
  };
}

export async function startKobtc({
  directory = path.join(root, '.konaet-kobtc-signet'), port = 0, network = 'signet', source = new btc.EsploraSource(),
  broadcast = null, pollMs = 20000, autoLoop = true, feeRate = 2, checkpointHeight = null,
} = {}) {
  if (!['signet', 'regtest'].includes(network)) throw Error('TEST_NETWORK_ONLY');
  const send = broadcast ?? defaultBroadcast(source);
  const dir = path.resolve(directory);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const lock = path.join(dir, 'kobtc.lock');
  try { fs.writeFileSync(lock, String(process.pid), { flag: 'wx', mode: 0o600 }); }
  catch (error) {
    if (error.code !== 'EEXIST') throw error;
    const pid = Number(fs.readFileSync(lock, 'utf8'));
    let alive = false;
    try { if (Number.isSafeInteger(pid) && pid > 0 && pid !== process.pid) { process.kill(pid, 0); alive = true; } } catch { alive = false; }
    if (alive) throw Error('KOBTC_ALREADY_RUNNING');
    fs.writeFileSync(lock, String(process.pid), { mode: 0o600 });
  }

  const logLines = [];
  const log = (text) => { logLines.push({ at: new Date().toISOString(), text }); if (logLines.length > 60) logLines.shift(); };
  const workers = [];
  let closed = false; let nextId = 1; let timer = null; let server = null; let origin = null;

  async function close() {
    if (closed) return; closed = true;
    if (timer) clearInterval(timer);
    if (server) await new Promise((resolve) => { server.closeAllConnections?.(); server.close(() => resolve()); });
    await Promise.all(workers.map((worker) => new Promise((resolve) => {
      if (worker.child.exitCode !== null) { resolve(); return; }
      const deadline = setTimeout(() => { worker.child.kill(); resolve(); }, 4000);
      worker.child.once('exit', () => { clearTimeout(deadline); resolve(); });
      if (worker.child.connected) worker.child.send({ id: nextId++, command: 'close' }); else worker.child.kill();
    })));
    try { if (fs.readFileSync(lock, 'utf8') === String(process.pid)) fs.unlinkSync(lock); } catch {}
  }

  try {
    // ------------------------------------------------ gênese v10 de teste e chaves locais
    const genesisFile = path.join(dir, 'genesis.json');
    if (!fs.existsSync(genesisFile)) {
      if (fs.readdirSync(dir).some((name) => name !== 'kobtc.lock')) throw Error('INCOMPLETE_KOBTC_DIRECTORY');
      const tip = await source.tipHeight();
      const height = checkpointHeight ?? tip - 2;
      const checkpoint = await source.checkpoint(height);
      const ids = {};
      for (const name of ['validator-0', 'validator-1', 'validator-2', 'validator-3', 'fundador', 'servico', 'voce']) {
        const seed = crypto.randomBytes(32);
        try { writeSecret(path.join(dir, `${name}.seed`), seed.toString('hex')); ids[name] = vcrypto.IdentityKeypair.fromSeed(seed); } finally { seed.fill(0); }
      }
      writeSecret(path.join(dir, 'carteira-teste.pem'), btc.TestWallet.generate({ network }).toPem());
      const reserve = BigInt(PROVISIONAL.reserveAtomic);
      const genesis = createGenesis({
        format: CONVERSION_FORMAT, contractRuntime: AUTHORIZED_PROFILE, networkId: crypto.randomInt(1_000_000, 0x7fffffff),
        createdAt: new Date().toISOString(), threshold: 3,
        nativePolicy: compileKoPolicy(fs.readFileSync(path.join(root, 'chain/contracts-ko/SindraRuntime.ko'), 'utf8')),
        deploymentPolicy: { schema: 'konaet.contract-deployment-policy.v1', deployers: [{ address: ids.fundador.address(), maxContracts: 1 }] },
        // Validadores híbridos: cada fechamento sai com Ed25519 + ML-DSA-65 de cada um.
        consensusSignatureProfile: HYBRID_PROFILE,
        validators: [0, 1, 2, 3].map((i) => ({ id: `validator-${i}`, publicKey: ids[`validator-${i}`].publicBytes(),
          publicIdentity: hybridFor(dir, `validator-${i}`, ids[`validator-${i}`]).publicIdentity() })),
        allocations: [{ address: ids.fundador.address(), amountAtomic: UNIT.initialSupplyAtomic - reserve }, { address: RESERVE_ADDRESS, amountAtomic: reserve }],
        parameters: { maxActs: 64, maxBytes: 262144, stateSyncChunk: 4, messageRateLimit: 512 },
        foundation: JSON.parse(fs.readFileSync(path.join(root, 'chain/network/sovereign/genesis-0.json'), 'utf8')),
        conversion: { schema: conv.SCHEMA, bitcoinNetwork: network, checkpoint, relayWindow: PROVISIONAL.relayWindow,
          confirmations: PROVISIONAL.confirmations, minimumSats: PROVISIONAL.minimumSats, reserveAtomic: PROVISIONAL.reserveAtomic,
          rate: { model: 'fixed', sndAtomicPerBtc: PROVISIONAL.sndAtomicPerBtc } },
      });
      fs.writeFileSync(genesisFile, JSON.stringify(genesis, null, 2) + '\n', { flag: 'wx' });
      log(`gênese de teste criada; Bitcoin observado a partir do bloco ${height}`);
    }
    const genesis = validateGenesis(JSON.parse(fs.readFileSync(genesisFile, 'utf8')));
    if (!genesis.conversion || genesis.conversion.bitcoinNetwork !== network) throw Error('KOBTC_NETWORK_MISMATCH');
    const params = genesis.conversion;
    const servico = readSeedIdentity(path.join(dir, 'servico.seed'));
    const voce = readSeedIdentity(path.join(dir, 'voce.seed'));
    const servicoHybrid = hybridFor(dir, 'servico', servico);
    const wallet = btc.TestWallet.fromPem(fs.readFileSync(path.join(dir, 'carteira-teste.pem'), 'utf8'), { network });
    const files = { conversions: path.join(dir, 'conversoes.json'), opening: path.join(dir, 'abertura.json'), spent: path.join(dir, 'gastos.json'), estado: path.join(dir, 'estado.json') };
    const conversions = readJson(files.conversions, []);
    const spent = new Set(readJson(files.spent, []));

    // ------------------------------------------------ quatro validadores
    for (let index = 0; index < 4; index += 1) {
      const child = fork(path.join(root, 'tools/validator-worker.cjs'), [dir, String(index)], { windowsHide: true, stdio: ['ignore', 'ignore', 'pipe', 'ipc'], execArgv: [] });
      const pending = new Map();
      child.stderr.on('data', () => {});
      child.on('message', (message) => { const item = pending.get(message.id); if (!item) return;
        pending.delete(message.id); clearTimeout(item.timer); message.error ? item.reject(Object.assign(Error(message.error), { code: message.error })) : item.resolve(message.result); });
      child.on('exit', () => { for (const item of pending.values()) { clearTimeout(item.timer); item.reject(Error('VALIDATOR_EXITED')); } pending.clear(); });
      const worker = { child, port: 0, request(command, body = {}) {
        return new Promise((resolve, reject) => {
          if (!child.connected) { reject(Error('VALIDATOR_OFFLINE')); return; }
          const id = nextId++; const t = setTimeout(() => { pending.delete(id); reject(Error('VALIDATOR_TIMEOUT')); }, 30000);
          pending.set(id, { resolve, reject, timer: t });
          child.send({ id, command, ...body }, (error) => { if (error) { clearTimeout(t); pending.delete(id); reject(error); } });
        });
      } };
      workers.push(worker);
      worker.port = (await worker.request('start')).port;
    }
    for (let a = 0; a < 4; a += 1) for (let b = a + 1; b < 4; b += 1) {
      await workers[a].request('connect', { url: `ws://127.0.0.1:${workers[b].port}`, validatorId: `validator-${b}` });
    }

    const btcStatus = (addresses = [], hashes = []) => workers[0].request('btc-status', { addresses, hashes });

    // ------------------------------------------------ envio de transações da conversão (uma por vez)
    let chain = Promise.resolve();
    function submitBtc(kind, payload) {
      const run = chain.then(async () => {
        const st = await btcStatus([servico.address()]);
        const sequence = BigInt(st.sequence) + 1n;
        const event = createBtcEvent({ kind, payload, networkId: genesis.networkId, publicKey: servico.publicBytes(), sequence,
          nonce: BigInt(st.accounts[0].nonce) + 1n, previousRoot: Buffer.from(st.root, 'hex') }).sign(servico);
        await workers[0].request('submit-btc', { base64: event.canonicalBytes().toString('base64'),
          authorization: createHybridTransferAuthorization(event, servicoHybrid), publicIdentity: servicoHybrid.publicIdentity() });
        await Promise.all(workers.map((worker) => worker.request('wait', { sequence: sequence.toString() })));
        return sequence;
      });
      chain = run.catch(() => {});
      return run;
    }

    // ------------------------------------------------ cabeçalhos do Bitcoin
    const info = { sourceTip: null, lastSync: null, lastError: null, opening: 'aguardando-fundos', walletConfirmed: '0', walletPending: '0' };

    async function syncHeaders() {
      const tip = await source.tipHeight(); info.sourceTip = tip;
      for (let round = 0; round < 40; round += 1) {
        const st = await btcStatus();
        const best = st.bitcoin.best;
        if (tip <= best.height) {
          const [row] = await source.headers(best.height, best.height);
          if (row.hash === best.hash) break;
        }
        let from = best.height + 1;
        let rows = tip >= from ? await source.headers(from, Math.min(tip, from + 299)) : [];
        if (rows.length === 0 || rows[0].prevHash !== best.hash) {
          // A fonte está noutra cadeia: volta até o último bloco em comum.
          const recent = st.bitcoin.recent;
          const theirs = await source.headers(recent[recent.length - 1].height, Math.min(tip, best.height));
          const common = recent.find((row) => theirs.find((other) => other.height === row.height)?.hash === row.hash);
          if (!common) throw Object.assign(Error('BITCOIN_REORG_TOO_DEEP'), { code: 'BITCOIN_REORG_TOO_DEEP' });
          from = common.height + 1;
          rows = await source.headers(from, Math.min(tip, from + 299));
          log(`Bitcoin mudou de cadeia depois do bloco ${common.height}; enviando o novo ramo`);
        }
        if (rows.length === 0) break;
        await submitBtc(KINDS.HEADERS, { headers: rows.map((row) => row.header) });
        log(`cabeçalhos ${rows[0].height}..${rows[rows.length - 1].height} confirmados pelos 4 validadores`);
      }
      info.lastSync = new Date().toISOString();
    }

    // ------------------------------------------------ carteira de teste
    // A carteira recebe em P2WPKH (tb1q…) e em Taproot (tb1p…); cada moeda leva o script dela.
    async function coins() {
      const rows = [];
      for (const [address, script] of [[wallet.address, wallet.script], [wallet.taprootAddress, wallet.taprootScript]]) {
        for (const row of await source.utxos(address)) rows.push({ ...row, script: script.toString('hex') });
      }
      return rows;
    }
    async function utxos() {
      return (await coins()).filter((row) => !spent.has(`${row.txid}:${row.vout}`));
    }
    async function pay(outputs) {
      const tx = wallet.build({ utxos: await utxos(), outputs, feeRate });
      const result = await send(tx);
      tx.inputs.forEach((row) => spent.add(row)); writeJson(files.spent, [...spent]);
      return { ...tx, delivered: result?.delivered ?? [] };
    }

    // ------------------------------------------------ abertura da rede pelo Bitcoin
    const paramsHash = conv.paramsHashOf(conv.normalizeParams(params));
    const openingDigest = btc.sha256(conv.openingFile(paramsHash));

    async function processOpening(st) {
      if (st.opened) { info.opening = 'aberta'; return; }
      let record = readJson(files.opening, null);
      if (!record) {
        const coins = await utxos();
        if (coins.length === 0) { info.opening = 'aguardando-fundos'; return; }
        const tx = await pay([{ value: 0n, script: btc.stampScript(openingDigest) }]);
        record = { txid: tx.txid, hex: tx.hex, sentAt: new Date().toISOString() };
        writeJson(files.opening, record);
        log(`abertura enviada ao Bitcoin: ${tx.txid}`);
      }
      const status = await source.txStatus(record.txid);
      if (!status?.confirmed) { info.opening = 'enviada'; return; }
      const confirmations = (await btcStatus([], [status.blockHash])).bitcoin.confirmations[status.blockHash];
      info.opening = `no bloco ${status.height} (${confirmations}/${params.confirmations} confirmações)`;
      if (confirmations < params.confirmations) return;
      const proof = await source.merkleProof(record.txid);
      const ots = btc.openingProof({ digest: openingDigest, txHex: record.hex, branch: proof.branch, index: proof.index, height: status.height });
      await submitBtc(KINDS.OPEN, { ots });
      info.opening = 'aberta';
      log(`rede aberta pelo bloco ${status.height} do Bitcoin`);
    }

    // ------------------------------------------------ conversões
    const saveConversions = () => writeJson(files.conversions, conversions);

    async function processConversions(st) {
      for (const row of conversions) {
        if (['convertida', 'recusada'].includes(row.state)) continue;
        const status = await source.txStatus(row.txid);
        if (!status) {
          row.state = 'enviada';
          const age = Date.now() - Date.parse(row.lastSent ?? row.createdAt);
          if (row.hex && age > 180_000) {
            try { await send({ hex: row.hex, burns: true }); row.lastSent = new Date().toISOString(); log(`conversão ${row.txid.slice(0, 12)}… reenviada`); }
            catch (error) { row.error = error.message; }
          }
          continue;
        }
        if (!status.confirmed) { row.state = 'na fila do Bitcoin'; continue; }
        const confirmations = (await btcStatus([], [status.blockHash])).bitcoin.confirmations[status.blockHash];
        row.height = status.height; row.confirmations = confirmations;
        row.state = `no bloco ${status.height} (${confirmations}/${params.confirmations})`;
        if (confirmations < params.confirmations || !st.opened) continue;
        const hex = row.hex ?? await source.txHex(row.txid);
        const proof = await source.merkleProof(row.txid);
        let decoded;
        try { decoded = conv.decodeConversionOutput(spv.parseTransaction(hex), st.networkTag); }
        catch (error) { row.state = 'recusada'; row.error = error.code ?? error.message; continue; }
        row.sats = decoded.sats.toString(); row.destination = decoded.destination;
        try {
          await submitBtc(KINDS.CONVERT, { tx: hex, blockHash: status.blockHash, branch: proof.branch, index: proof.index, destination: decoded.destination });
          row.state = 'convertida'; row.convertedAt = new Date().toISOString();
          log(`${decoded.sats} sats viraram KoBTC e SND para ${decoded.destination.slice(0, 10)}…`);
        } catch (error) {
          if (error.code === 'CONVERSION_REPLAY') { row.state = 'convertida'; continue; }
          if (['BTC_UNCONFIRMED', 'VALIDATOR_TIMEOUT', 'COMMIT_TIMEOUT'].includes(error.code)) { row.error = error.code; continue; }
          row.state = 'recusada'; row.error = error.code ?? error.message;
          log(`conversão ${row.txid.slice(0, 12)}… recusada: ${row.error}`);
        }
      }
      saveConversions();
    }

    // ------------------------------------------------ estado para a página e para o arquivo
    async function estado() {
      const st = await btcStatus([voce.address()]);
      const validators = await Promise.all(workers.map((worker) => worker.request('btc-status').catch(() => null)));
      const lots = st.lots;
      const rate = BigInt(params.rate.sndAtomicPerBtc);
      return {
        scope: `${network}-test-no-value`, monetaryValue: false, provisionalNumbers: true,
        version: JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version,
        network: { genesisId: genesis.genesisId, networkId: genesis.networkId, sequence: st.sequence, root: st.root,
          converged: validators.every((row) => row && row.root === st.root),
          validators: validators.map((row, i) => ({ id: `validator-${i}`, online: !!row, sequence: row?.sequence ?? null, peers: row?.peers ?? 0 })) },
        params: { bitcoinNetwork: params.bitcoinNetwork, checkpointHeight: params.checkpoint.height, confirmations: params.confirmations,
          minimumSats: params.minimumSats, sndAtomicPerBtc: params.rate.sndAtomicPerBtc, sndAtomicPerSat: (rate / 100_000_000n).toString(),
          reserveAtomic: params.reserveAtomic, paramsHash: st.paramsHash, networkTag: st.networkTag },
        bitcoin: { sourceTip: info.sourceTip, stored: st.bitcoin.best, lastSync: info.lastSync },
        opening: { state: info.opening, record: readJson(files.opening, null)?.txid ?? null, block: st.opening },
        opened: st.opened,
        wallet: { address: wallet.address, taprootAddress: wallet.taprootAddress, confirmedSats: info.walletConfirmed, pendingSats: info.walletPending, faucets: network === 'signet' ? FAUCETS : [] },
        account: { name: 'voce', address: voce.address(), sndAtomic: st.accounts[0].sndAtomic, kobtcSats: st.accounts[0].kobtcSats },
        reserveAtomic: st.reserveAtomic,
        externalOutput: { script: conv.outputScript(conv.encodePayload({ networkTag: st.networkTag, destination: voce.address() })).toString('hex') },
        conversions: conversions.map(({ hex, ...row }) => row).reverse(),
        lots, log: [...logLines].reverse(), lastError: info.lastError,
      };
    }

    let busy = false;
    async function tick() {
      if (busy || closed) return; busy = true;
      try {
        await syncHeaders();
        const st = await btcStatus();
        await processOpening(st);
        await processConversions(await btcStatus());
        const owned = await coins();
        info.walletConfirmed = owned.filter((row) => row.confirmed && !spent.has(`${row.txid}:${row.vout}`)).reduce((s, row) => s + row.value, 0n).toString();
        info.walletPending = owned.filter((row) => !row.confirmed && !spent.has(`${row.txid}:${row.vout}`)).reduce((s, row) => s + row.value, 0n).toString();
        info.lastError = null;
      } catch (error) {
        info.lastError = error.message === 'fetch failed' ? 'SEM_RESPOSTA_DO_MEMPOOL_SPACE' : (error.code ?? error.message);
        log(`aviso: ${info.lastError}`);
      } finally {
        busy = false;
        try { writeJson(files.estado, await estado()); } catch {}
      }
    }

    async function convert({ sats, destination = voce.address() }) {
      const st = await btcStatus();
      if (!st.opened) throw Object.assign(Error('OPENING_REQUIRED'), { code: 'OPENING_REQUIRED' });
      if (typeof sats !== 'string' || !/^[1-9][0-9]{0,15}$/.test(sats) || BigInt(sats) < BigInt(params.minimumSats)) throw Object.assign(Error('CONVERSION_BELOW_MINIMUM'), { code: 'CONVERSION_BELOW_MINIMUM' });
      const script = conv.outputScript(conv.encodePayload({ networkTag: st.networkTag, destination }));
      const tx = await pay([{ value: BigInt(sats), script }]);
      conversions.push({ txid: tx.txid, hex: tx.hex, sats, destination, state: 'enviada', createdAt: new Date().toISOString(), lastSent: new Date().toISOString(), delivered: tx.delivered.length });
      saveConversions();
      log(`conversão de ${sats} sats enviada ao Bitcoin: ${tx.txid}`);
      return { txid: tx.txid, fee: tx.fee.toString(), delivered: tx.delivered.length };
    }

    function follow(txid) {
      if (typeof txid !== 'string' || !/^[0-9a-f]{64}$/.test(txid)) throw Object.assign(Error('INVALID_TXID'), { code: 'INVALID_TXID' });
      if (!conversions.some((row) => row.txid === txid)) { conversions.push({ txid, external: true, state: 'enviada', createdAt: new Date().toISOString() }); saveConversions(); }
      return { txid };
    }

    // ------------------------------------------------ página local
    const token = crypto.randomBytes(32).toString('hex');
    server = http.createServer(async (req, res) => {
      res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
      const json = (status, body) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(body)); };
      if (req.headers.host !== new URL(origin).host) { req.resume(); json(403, { code: 'LOCAL_HOST_REQUIRED' }); return; }
      try {
        const assets = { '/': ['index.html', 'text/html; charset=utf-8'], '/app.js': ['app.js', 'application/javascript; charset=utf-8'], '/style.css': ['style.css', 'text/css; charset=utf-8'] };
        if (req.method === 'GET' && assets[req.url]) {
          const [name, type] = assets[req.url];
          let bytes = fs.readFileSync(path.join(root, 'tools/kobtc/pagina', name));
          if (name === 'index.html') bytes = Buffer.from(bytes.toString('utf8').replace('__CSRF_TOKEN__', token));
          res.writeHead(200, { 'Content-Type': type }); res.end(bytes); return;
        }
        if (req.method === 'GET' && req.url === '/api/estado') { json(200, await estado()); return; }
        if (req.method !== 'POST' || !['/api/converter', '/api/acompanhar', '/api/atualizar', '/api/encerrar'].includes(req.url)) { req.resume(); json(404, { code: 'NOT_FOUND' }); return; }
        if ((req.headers.origin && req.headers.origin !== origin) || req.headers['x-konaet-token'] !== token) { req.resume(); json(403, { code: 'LOCAL_SESSION_REQUIRED' }); return; }
        const chunks = []; let size = 0;
        for await (const chunk of req) { size += chunk.length; if (size > 4096) { json(413, { code: 'BODY_TOO_LARGE' }); return; } chunks.push(chunk); }
        const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
        if (req.url === '/api/encerrar') { json(200, { closed: true }); setTimeout(() => { void close().then(() => { if (app.exitOnClose) process.exit(0); }); }, 30); return; }
        if (req.url === '/api/atualizar') { void tick(); json(200, { started: true }); return; }
        if (req.url === '/api/acompanhar') { json(200, { accepted: true, ...follow(body.txid) }); void tick(); return; }
        const destination = body.destination ? String(body.destination) : undefined;
        json(200, { accepted: true, ...(await convert({ sats: String(body.sats), destination })) });
      } catch (error) { if (!res.writableEnded) json(422, { accepted: false, code: error.code || error.message }); }
    });
    server.headersTimeout = 5000; server.requestTimeout = 60000;
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); });
    origin = `http://127.0.0.1:${server.address().port}`;

    const app = { url: origin, directory: dir, wallet, voce: voce.address(), genesis, tick, convert, follow, estado, close, exitOnClose: false };
    if (autoLoop) { void tick(); timer = setInterval(() => { void tick(); }, pollMs); }
    return app;
  } catch (error) { await close(); throw error; }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const app = await startKobtc({ port: Number(process.env.KONAET_KOBTC_PORT ?? 7311),
      ...(process.env.KONAET_KOBTC_DATA ? { directory: process.env.KONAET_KOBTC_DATA } : {}) });
    app.exitOnClose = true;
    const version = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version;
    console.log(`\nKONAET ${version} · KoBTC na signet (BTC de teste, sem valor)\n\nPágina: ${app.url}\nCarteira de teste: ${app.wallet.address} (Taproot: ${app.wallet.taprootAddress})\nSua conta Konaet: ${app.voce}\nDados em ${app.directory}\nPressione Ctrl+C para encerrar.\n`);
    const stop = () => { void app.close().then(() => process.exit(0)); };
    process.on('SIGINT', stop); process.on('SIGTERM', stop);
    if (!process.argv.includes('--no-browser')) {
      const command = process.platform === 'win32' ? 'powershell.exe' : process.platform === 'darwin' ? 'open' : 'xdg-open';
      const args = process.platform === 'win32' ? ['-NoProfile', '-Command', `Start-Process -FilePath '${app.url}'`] : [app.url];
      spawn(command, args, { windowsHide: true, stdio: 'ignore' }).on('error', () => console.log(`Abra ${app.url} no navegador.`));
    }
  } catch (error) {
    const offline = error.message === 'fetch failed' || error.code === 'SOURCE_UNAVAILABLE';
    console.error(offline ? 'KoBTC: sem resposta do mempool.space (signet). Confira a internet e rode de novo.'
      : `KoBTC: ${error.code ?? error.message}\nSe outra janela do KoBTC estiver aberta, feche-a antes.`);
    process.exitCode = 1;
  }
}
