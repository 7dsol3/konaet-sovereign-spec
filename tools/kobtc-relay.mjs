// Serviço de cabeçalhos para operadores independentes da v10.
//
// Roda ao lado do validador de um operador e fala só com ele, pelo /submit com o token do
// operador. Lê o Bitcoin, envia os cabeçalhos, a abertura e as conversões que alguém pediu para
// acompanhar. Na taxa por janela, também paga cada lote quando a janela fecha. Não guarda carteira nem BTC: quem converte usa a própria carteira.
//
//   node tools/kobtc-relay.mjs identidade <pasta>          cria a conta do serviço (fica na pasta)
//   node tools/kobtc-relay.mjs carimbo <relay.json>        mostra o que gravar no Bitcoin para abrir a rede
//   node tools/kobtc-relay.mjs abrir <relay.json> <txid>   acompanha a transação do carimbo de abertura
//   node tools/kobtc-relay.mjs converter <relay.json> <txid>  acompanha uma conversão
//   node tools/kobtc-relay.mjs rodar <relay.json>          envia cabeçalhos e provas sem parar
//   node tools/kobtc-relay.mjs ponto-de-partida [altura] [mainnet|signet]   bloco de partida para o roster da gênese
//   node tools/kobtc-relay.mjs producao <relay.json>       confere a lista de produção (só na mainnet)
//
// Na mainnet, `carimbo` e `abrir` só andam com a lista de produção completa (producao.json na
// pasta do relay): parecer jurídico, relatório da auditoria, as autorizações dos operadores e a
// decisão do fundador, todos com sha256 conferido. Veja PRODUCAO.md.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { crypto: vcrypto } = require('../chain/vlock7sin-js/src');
const conv = require('../chain/vlock7sin-js/src/btcConversion');
const spv = require('../chain/vlock7sin-js/src/bitcoinSpv');
const { createBtcEvent, KINDS } = require('../chain/vlock7sin-js/src/btcEvent');
const { HybridIdentity } = require('../chain/vlock7sin-js/src/hybridCrypto');
const { createHybridTransferAuthorization } = require('../chain/vlock7sin-js/src/hybridTransferAuthorization');
const btc = require('./kobtc/bitcoin.cjs');

const SCHEMA = 'konaet.kobtc-relay.config.v1';
const fail = (code, message = code) => { throw Object.assign(new Error(message), { code }); };
const TXID = /^[0-9a-f]{64}$/;
const HASH = /^[0-9a-f]{64}$/;

export const PRODUCTION_CHECKLIST = 'konaet.producao.checklist.v1';
export const SOURCES = Object.freeze({ mainnet: 'https://mempool.space/api', signet: 'https://mempool.space/signet/api' });

/** Recusa a fonte que claramente é de outra rede (o SPV recusaria os cabeçalhos de qualquer jeito). */
export function sourceMatchesNetwork(base, network) {
  const url = new URL(base);
  const testPath = /\/(signet|testnet4?)(\/|$)/.test(url.pathname);
  const publicHost = ['mempool.space', 'blockstream.info'].includes(url.hostname);
  if (network === 'mainnet') return url.protocol === 'https:' && !testPath;
  if (network === 'signet') return !publicHost || /\/signet(\/|$)/.test(url.pathname);
  return !publicHost;
}

/**
 * Lista de produção: sem ela o relay não monta o carimbo nem envia a abertura na mainnet.
 * Cada evidência é um arquivo dentro da pasta do relay, com o sha256 anotado na lista.
 */
export function checkProductionChecklist(base, genesis) {
  const file = path.join(base, 'producao.json');
  if (!fs.existsSync(file)) fail('PRODUCTION_CHECKLIST_REQUIRED', 'falta producao.json na pasta do relay (veja PRODUCAO.md)');
  let list;
  try { list = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { fail('PRODUCTION_CHECKLIST_REQUIRED', 'producao.json não é JSON válido'); }
  const missing = [];
  if (list.schema !== PRODUCTION_CHECKLIST) missing.push(`schema ${PRODUCTION_CHECKLIST}`);
  const evidence = (label, row) => {
    if (!row || typeof row.arquivo !== 'string' || !HASH.test(row.sha256 ?? '')) { missing.push(`${label} (arquivo e sha256)`); return null; }
    const target = path.resolve(base, row.arquivo);
    if (!target.startsWith(base + path.sep) || !fs.existsSync(target)) { missing.push(`${label}: arquivo não encontrado na pasta do relay`); return null; }
    if (crypto.createHash('sha256').update(fs.readFileSync(target)).digest('hex') !== row.sha256) { missing.push(`${label}: sha256 não confere`); return null; }
    return row.sha256;
  };
  const legal = evidence('parecerJuridico', list.parecerJuridico);
  const audit = evidence('relatorioAuditoria', list.relatorioAuditoria);
  const operators = Array.isArray(list.autorizacoesOperadores) ? list.autorizacoesOperadores : [];
  const expected = Array.isArray(genesis.validators) ? genesis.validators.length : 4;
  if (operators.length !== expected) missing.push(`autorizacoesOperadores: ${expected} arquivos, um por operador`);
  const signed = operators.map((row, index) => evidence(`autorizacoesOperadores[${index}]`, row));
  if (new Set(signed.filter(Boolean)).size !== signed.filter(Boolean).length) missing.push('autorizacoesOperadores: arquivos repetidos');
  if (legal && legal === audit) missing.push('parecerJuridico e relatorioAuditoria são o mesmo arquivo');
  const decision = list.decisaoFundador;
  if (!decision || decision.genesisId !== genesis.genesisId) missing.push('decisaoFundador.genesisId igual ao da gênese do validador');
  if (decision?.abrirConversaoAoPublico !== true) missing.push('decisaoFundador.abrirConversaoAoPublico: true');
  if (typeof decision?.data !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(decision.data)) missing.push('decisaoFundador.data (AAAA-MM-DD)');
  if (missing.length) fail('PRODUCTION_CHECKLIST_REQUIRED', `faltando: ${missing.join('; ')}`);
  return { ok: true, genesisId: genesis.genesisId, parecerJuridico: legal, relatorioAuditoria: audit, autorizacoesOperadores: signed, data: decision.data };
}

/** Validador de um operador, pela interface HTTP local (loopback) do runIndependentValidator. */
export function validatorClient({ url, token, fetchImpl = globalThis.fetch }) {
  const base = String(url).replace(/\/$/, '');
  async function get(route) {
    const response = await fetchImpl(base + route, { signal: AbortSignal.timeout(15000) });
    if (!response.ok) fail('VALIDATOR_UNAVAILABLE', `${route}: HTTP ${response.status}`);
    return response.json();
  }
  return {
    genesis: () => get('/genesis'),
    status: () => get('/status'),
    account: (address) => get(`/account/${address}`),
    bitcoin: (hashes = []) => get(`/bitcoin${hashes.length ? `?hashes=${hashes.join(',')}` : ''}`),
    async submit(envelope) {
      const response = await fetchImpl(`${base}/submit`, { method: 'POST', body: JSON.stringify(envelope),
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(20000) });
      const body = await response.json().catch(() => ({}));
      if (response.status !== 202) fail(body.code ?? 'SUBMIT_REFUSED', `submit: HTTP ${response.status}`);
      return body;
    },
  };
}

/** Lê a conta do serviço: seed Ed25519 e chaves ML-DSA-65/ML-KEM-768, todas da pasta do operador. */
export function loadRelayIdentity(seedFile, hybridFile) {
  const seed = Buffer.from(fs.readFileSync(seedFile, 'utf8').trim(), 'hex');
  let identity;
  try { identity = vcrypto.IdentityKeypair.fromSeed(seed); } finally { seed.fill(0); }
  const keys = JSON.parse(fs.readFileSync(hybridFile, 'utf8'));
  const key = (hex) => crypto.createPrivateKey({ key: Buffer.from(hex, 'hex'), format: 'der', type: 'pkcs8' });
  const hybrid = new HybridIdentity({ ed25519PrivateKey: identity.privateKeyObject(), mlDsa65PrivateKey: key(keys.mlDsa65), mlKem768PrivateKey: key(keys.mlKem768) });
  return { identity, hybrid };
}

export function createRelayIdentity(directory) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const seedFile = path.join(directory, 'relay.seed'); const hybridFile = path.join(directory, 'relay.pq.json');
  const seed = crypto.randomBytes(32);
  try { fs.writeFileSync(seedFile, seed.toString('hex'), { flag: 'wx', mode: 0o600 }); } finally { seed.fill(0); }
  const der = (type) => crypto.generateKeyPairSync(type).privateKey.export({ type: 'pkcs8', format: 'der' }).toString('hex');
  fs.writeFileSync(hybridFile, JSON.stringify({ mlDsa65: der('ml-dsa-65'), mlKem768: der('ml-kem-768') }), { flag: 'wx', mode: 0o600 });
  return { seedFile, hybridFile, address: loadRelayIdentity(seedFile, hybridFile).identity.address() };
}

/**
 * O serviço: observa a fonte do Bitcoin e manda ao validador os cabeçalhos, a abertura e as
 * conversões acompanhadas. state = { opening: txid|null, conversions: [{ txid, state, ... }] }.
 */
export function createRelay({ validator, source, identity, hybrid, state = { opening: null, conversions: [] }, save = () => {}, log = () => {}, waitMs = 60000 }) {
  let genesis = null; let chain = Promise.resolve();

  async function waitFor(sequence) {
    const until = Date.now() + waitMs;
    while (Date.now() < until) {
      if (BigInt((await validator.status()).sequence) >= sequence) return;
      await new Promise((resolve) => setTimeout(resolve, 250));
    }
    fail('COMMIT_TIMEOUT', 'the validator did not finalize the event in time');
  }

  function submitBtc(kind, payload) {
    const run = chain.then(async () => {
      genesis ??= await validator.genesis();
      const status = await validator.status();
      const account = await validator.account(identity.address());
      const sequence = BigInt(status.sequence) + 1n;
      const event = createBtcEvent({ kind, payload, networkId: genesis.networkId, publicKey: identity.publicBytes(), sequence,
        nonce: BigInt(account.nonce) + 1n, previousRoot: Buffer.from(status.root, 'hex') }).sign(identity);
      await validator.submit({ eventBase64: event.canonicalBytes().toString('base64'),
        authorization: createHybridTransferAuthorization(event, hybrid), publicIdentity: hybrid.publicIdentity() });
      await waitFor(sequence);
      return sequence;
    });
    chain = run.catch(() => {});
    return run;
  }

  async function syncHeaders() {
    const tip = await source.tipHeight();
    for (let round = 0; round < 40; round += 1) {
      const st = await validator.bitcoin();
      const best = st.bitcoin.best;
      if (tip <= best.height) {
        const [row] = await source.headers(best.height, best.height);
        if (row.hash === best.hash) break;
      }
      let from = best.height + 1;
      let rows = tip >= from ? await source.headers(from, Math.min(tip, from + 299)) : [];
      if (rows.length === 0 || rows[0].prevHash !== best.hash) {
        const recent = st.bitcoin.recent;
        const theirs = await source.headers(recent[recent.length - 1].height, Math.min(tip, best.height));
        const common = recent.find((row) => theirs.find((other) => other.height === row.height)?.hash === row.hash);
        if (!common) fail('BITCOIN_REORG_TOO_DEEP');
        from = common.height + 1;
        rows = await source.headers(from, Math.min(tip, from + 299));
        log(`Bitcoin mudou de cadeia depois do bloco ${common.height}`);
      }
      if (rows.length === 0) break;
      await submitBtc(KINDS.HEADERS, { headers: rows.map((row) => row.header) });
      log(`cabeçalhos ${rows[0].height}..${rows[rows.length - 1].height} enviados`);
    }
    return tip;
  }

  async function confirmations(blockHash) {
    return (await validator.bitcoin([blockHash])).bitcoin.confirmations[blockHash];
  }

  async function openingDigest() {
    genesis ??= await validator.genesis();
    return btc.sha256(conv.openingFile(conv.paramsHashOf(conv.normalizeParams(genesis.conversion))));
  }

  async function processOpening() {
    const st = await validator.bitcoin();
    if (st.opened || !state.opening) return st.opened;
    const status = await source.txStatus(state.opening);
    if (!status?.confirmed) return false;
    if (await confirmations(status.blockHash) < genesis.conversion.confirmations) return false;
    const proof = await source.merkleProof(state.opening);
    const ots = btc.openingProof({ digest: await openingDigest(), txHex: await source.txHex(state.opening), branch: proof.branch, index: proof.index, height: status.height });
    await submitBtc(KINDS.OPEN, { ots });
    log(`rede aberta pelo bloco ${status.height} do Bitcoin`);
    return true;
  }

  async function processConversions() {
    const st = await validator.bitcoin();
    for (const row of state.conversions) {
      if (['convertida', 'recusada'].includes(row.state)) continue;
      const status = await source.txStatus(row.txid);
      if (!status?.confirmed) { row.state = status ? 'na fila do Bitcoin' : 'não encontrada'; continue; }
      const count = await confirmations(status.blockHash);
      row.height = status.height; row.state = `no bloco ${status.height} (${count}/${genesis.conversion.confirmations})`;
      if (count < genesis.conversion.confirmations || !st.opened) continue;
      const hex = await source.txHex(row.txid);
      let decoded;
      try { decoded = conv.decodeConversionOutput(spv.parseTransaction(hex), st.networkTag); }
      catch (error) { row.state = 'recusada'; row.error = error.code ?? error.message; continue; }
      const proof = await source.merkleProof(row.txid);
      try {
        await submitBtc(KINDS.CONVERT, { tx: hex, blockHash: status.blockHash, branch: proof.branch, index: proof.index, destination: decoded.destination });
        Object.assign(row, { state: 'convertida', sats: decoded.sats.toString(), destination: decoded.destination });
        log(`${decoded.sats} sats convertidos para ${decoded.destination}`);
      } catch (error) {
        if (error.code === 'COMMIT_TIMEOUT') { row.error = error.code; continue; }
        row.state = 'recusada'; row.error = error.code ?? error.message;
      }
    }
  }

  /** Taxa por janela: quando a janela fecha, cada lote recebe a parte dele da reserva (ato CLAIM). */
  async function processClaims() {
    const st = await validator.bitcoin();
    if (st.rate?.model !== 'window' || !st.rate.claimable) return 0;
    let paid = 0;
    for (const lot of st.lots.filter((row) => !row.claimed)) {
      try {
        await submitBtc(KINDS.CLAIM, { outpoint: lot.outpoint, destination: lot.destination });
        paid += 1;
        log(`lote ${lot.outpoint} recebeu a parte da reserva`);
      } catch (error) { log(`resgate de ${lot.outpoint} recusado: ${error.code ?? error.message}`); }
    }
    return paid;
  }

  async function tick() {
    genesis ??= await validator.genesis();
    if (!genesis.conversion) fail('BTC_CONVERSION_NOT_ACTIVE');
    const tip = await syncHeaders();
    await processOpening();
    await processConversions();
    await processClaims();
    save(state);
    return { tip };
  }

  function follow(txid, kind = 'conversion') {
    if (!TXID.test(txid)) fail('INVALID_TXID');
    if (kind === 'opening') state.opening = txid;
    else if (!state.conversions.some((row) => row.txid === txid)) state.conversions.push({ txid, state: 'acompanhando' });
    save(state);
  }

  return { tick, follow, openingDigest, submitBtc, state };
}

function readConfig(file) {
  const absolute = path.resolve(file); const base = path.dirname(absolute);
  const config = JSON.parse(fs.readFileSync(absolute, 'utf8'));
  if (config.schema !== SCHEMA) fail('RELAY_CONFIG_INVALID', `schema must be ${SCHEMA}`);
  const inside = (relative) => {
    const target = path.resolve(base, relative);
    if (!target.startsWith(base + path.sep)) fail('RELAY_CONFIG_INVALID', 'files must stay in the relay folder');
    return target;
  };
  const url = new URL(config.validator);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1') fail('RELAY_CONFIG_INVALID', 'the validator must be the local loopback status port');
  return { config, base, token: fs.readFileSync(inside(config.tokenFile), 'utf8').trim(),
    seedFile: inside(config.seedFile), hybridFile: inside(config.hybridFile), stateFile: inside(config.stateFile ?? 'relay-estado.json') };
}

async function openRelay(file, { production = false } = {}) {
  const { config, base, token, seedFile, hybridFile, stateFile } = readConfig(file);
  const { identity, hybrid } = loadRelayIdentity(seedFile, hybridFile);
  const validator = validatorClient({ url: config.validator, token });
  const genesis = await validator.genesis();
  const network = genesis.conversion?.bitcoinNetwork;
  if (!network) fail('CONVERSION_NOT_ENABLED', 'a gênese deste validador não tem conversão');
  const sourceBase = config.source ?? SOURCES[network];
  if (!sourceBase || !sourceMatchesNetwork(sourceBase, network)) fail('RELAY_SOURCE_NETWORK_MISMATCH', `a fonte ${sourceBase} não é da rede ${network}`);
  const checklist = production && network === 'mainnet' ? checkProductionChecklist(base, genesis) : null;
  if (production && genesis.conversion.opener !== undefined && genesis.conversion.opener !== identity.address()) {
    fail('OPENER_MISMATCH', `só a conta ${genesis.conversion.opener} abre esta rede; este relay é ${identity.address()}`);
  }
  const state = fs.existsSync(stateFile) ? JSON.parse(fs.readFileSync(stateFile, 'utf8')) : { opening: null, conversions: [] };
  const save = (value) => { fs.writeFileSync(`${stateFile}.tmp`, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 }); fs.renameSync(`${stateFile}.tmp`, stateFile); };
  const relay = createRelay({ validator, source: new btc.EsploraSource({ base: sourceBase }),
    identity, hybrid, state, save, log: (text) => console.log(`${new Date().toISOString()}  ${text}`) });
  return { relay, config, base, genesis, network, checklist };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [command, file, txid] = process.argv.slice(2);
  try {
    if (command === 'identidade') {
      const created = createRelayIdentity(path.resolve(file ?? '.'));
      console.log(JSON.stringify({ address: created.address, seedFile: created.seedFile, hybridFile: created.hybridFile, privateKeysLeaveThisMachine: false }, null, 2));
    } else if (command === 'ponto-de-partida') {
      const network = txid ?? 'signet';
      if (!SOURCES[network]) throw Object.assign(new Error('rede: mainnet ou signet'), { code: 'INVALID_NETWORK' });
      const source = new btc.EsploraSource({ base: SOURCES[network] });
      const height = file && file !== '0' ? Number(file) : (await source.tipHeight()) - 6;
      if (!Number.isSafeInteger(height) || height < 2016) throw Object.assign(new Error('altura inválida'), { code: 'INVALID_HEIGHT' });
      console.log(JSON.stringify(await source.checkpoint(height), null, 2));
    } else if (command === 'producao') {
      const { genesis, base, network } = await openRelay(file);
      if (network !== 'mainnet') throw Object.assign(new Error(`a gênese é da ${network}: a lista de produção é só da mainnet`), { code: 'NOT_PRODUCTION' });
      console.log(JSON.stringify(checkProductionChecklist(base, genesis), null, 2));
    } else if (command === 'carimbo') {
      const { relay, network } = await openRelay(file, { production: true });
      const digest = (await relay.openingDigest()).toString('hex');
      const flag = network === 'mainnet' ? '' : `-${network} `;
      console.log(`Grave este hash numa saída OP_RETURN (valor zero) da ${network}:\n  ${digest}\nNo Bitcoin Core: bitcoin-cli ${flag}send '[{"data":"${digest}"}]'\nDepois: node tools/kobtc-relay.mjs abrir ${file} <txid>`);
      if (network === 'mainnet') console.log('Atenção: na mainnet esta transação é definitiva e abre a conversão ao público.');
    } else if (command === 'abrir' || command === 'converter') {
      const { relay } = await openRelay(file, { production: command === 'abrir' });
      relay.follow(txid, command === 'abrir' ? 'opening' : 'conversion');
      console.log(`acompanhando ${txid}`);
    } else if (command === 'rodar') {
      const { relay, config } = await openRelay(file);
      const every = Math.max(10, Number(config.pollSeconds ?? 30)) * 1000;
      let busy = false;
      const tick = async () => {
        if (busy) return; busy = true;
        try { await relay.tick(); } catch (error) { console.error(`aviso: ${error.code ?? error.message}`); } finally { busy = false; }
      };
      await tick(); setInterval(tick, every);
    } else {
      console.error('uso: node tools/kobtc-relay.mjs identidade|ponto-de-partida|producao|carimbo|abrir|converter|rodar ...');
      process.exitCode = 2;
    }
  } catch (error) { console.error(`kobtc-relay: ${error.code ?? error.message}`); process.exitCode = 1; }
}
