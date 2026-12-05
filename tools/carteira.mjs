// Carteira Konaet v10: abre no navegador do seu computador (127.0.0.1), guarda a conta cifrada
// com a sua senha e envia SND pelo gateway público de um operador. As chaves nunca saem daqui.
//
//   npm run carteira                       pasta padrão: ~/.konaet-carteira
//   KONAET_CARTEIRA=<pasta> KONAET_GATEWAY=https://… npm run carteira

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const lib = require('./carteira/lib.cjs');
const conv = require('../chain/vlock7sin-js/src/btcConversion');
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const LOCK_AFTER_MS = 10 * 60 * 1000;

export async function startCarteira({ directory = path.join(os.homedir(), '.konaet-carteira'), gateway = null, port = 0, fetchImpl = globalThis.fetch } = {}) {
  const dir = path.resolve(directory);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const files = { keystore: path.join(dir, 'conta.json'), config: path.join(dir, 'config.json'), history: path.join(dir, 'historico.json') };
  const readJson = (file, fallback) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } };
  const writeJson = (file, value) => { fs.writeFileSync(`${file}.tmp`, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 }); fs.renameSync(`${file}.tmp`, file); };
  let gatewayUrl = gateway ?? readJson(files.config, {}).gateway ?? null;
  let session = null; let lockTimer = null;
  const history = readJson(files.history, []);
  const client = () => { if (!gatewayUrl) throw new lib.CarteiraError('GATEWAY_REQUIRED', 'informe o gateway de um operador'); return lib.gatewayClient(gatewayUrl, fetchImpl); };
  const lock = () => { session = null; clearTimeout(lockTimer); };
  const touch = () => { clearTimeout(lockTimer); lockTimer = setTimeout(lock, LOCK_AFTER_MS); lockTimer.unref?.(); };
  const address = () => readJson(files.keystore, null)?.address ?? null;

  async function estado() {
    const own = address();
    const result = { conta: own, desbloqueada: !!session, gateway: gatewayUrl, historico: [...history].reverse().slice(0, 50) };
    if (!gatewayUrl) return result;
    try {
      const status = await client().status();
      result.rede = { genesisId: status.genesisId, sequence: status.sequence, validadores: status.connectedValidators };
      if (own) {
        const account = await client().account(own);
        result.saldo = { snd: lib.formatSnd(account.balanceAtomic), atomic: account.balanceAtomic, kobtcSats: account.kobtcSats ?? '0', nonce: account.nonce };
        for (const row of history) if (row.state === 'enviada' && BigInt(account.nonce) >= BigInt(row.nonce)) row.state = 'confirmada';
      }
      try {
        const bitcoin = await client().bitcoin();
        result.conversao = { aberta: bitcoin.opened, rede: bitcoin.bitcoin.network, taxa: bitcoin.rate,
          ...(own ? { script: conv.outputScript(conv.encodePayload({ networkTag: bitcoin.networkTag, destination: own })).toString('hex') } : {}) };
      } catch { /* rede sem conversão */ }
    } catch (error) { result.erro = error.code ?? error.message; }
    return result;
  }

  async function enviar({ para, valor, memo }) {
    if (!session) throw new lib.CarteiraError('LOCKED', 'desbloqueie a carteira com a senha');
    touch();
    const amountAtomic = lib.parseSnd(valor);
    const api = client();
    const [genesis, status, account] = await Promise.all([api.genesis(), api.status(), api.account(session.address)]);
    const envelope = lib.buildEnvelope({ ...session, genesis, status, account, to: String(para ?? '').trim(), amountAtomic, memo });
    await api.submit(envelope);
    history.push({ txid: envelope.transactionId, para, valor: lib.formatSnd(amountAtomic), nonce: (BigInt(account.nonce) + 1n).toString(), at: new Date().toISOString(), state: 'enviada' });
    writeJson(files.history, history);
    return { transactionId: envelope.transactionId };
  }

  const token = crypto.randomBytes(32).toString('hex');
  let origin;
  const server = http.createServer(async (req, res) => {
    res.setHeader('Cache-Control', 'no-store'); res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
    const json = (status, body) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(body)); };
    if (req.headers.host !== new URL(origin).host) { req.resume(); json(403, { code: 'LOCAL_HOST_REQUIRED' }); return; }
    try {
      const assets = { '/': ['tools/carteira/pagina/index.html', 'text/html; charset=utf-8'], '/app.js': ['tools/carteira/pagina/app.js', 'application/javascript; charset=utf-8'],
        '/style.css': ['tools/kobtc/pagina/style.css', 'text/css; charset=utf-8'] };
      if (req.method === 'GET' && assets[req.url]) {
        const [file, type] = assets[req.url];
        let bytes = fs.readFileSync(path.join(root, file));
        if (req.url === '/') bytes = Buffer.from(bytes.toString('utf8').replace('__CSRF_TOKEN__', token));
        res.writeHead(200, { 'Content-Type': type }); res.end(bytes); return;
      }
      if (req.method === 'GET' && req.url === '/api/estado') { json(200, await estado()); return; }
      const routes = ['/api/criar', '/api/desbloquear', '/api/bloquear', '/api/enviar', '/api/gateway'];
      if (req.method !== 'POST' || !routes.includes(req.url)) { req.resume(); json(404, { code: 'NOT_FOUND' }); return; }
      if ((req.headers.origin && req.headers.origin !== origin) || req.headers['x-konaet-token'] !== token) { req.resume(); json(403, { code: 'LOCAL_SESSION_REQUIRED' }); return; }
      const chunks = []; let size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 4096) { json(413, { code: 'BODY_TOO_LARGE' }); return; } chunks.push(chunk); }
      const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      if (req.url === '/api/criar') { lib.createKeystore(files.keystore, body.senha); session = lib.unlockKeystore(files.keystore, body.senha); touch(); json(200, { conta: session.address }); return; }
      if (req.url === '/api/desbloquear') { session = lib.unlockKeystore(files.keystore, body.senha); touch(); json(200, { conta: session.address }); return; }
      if (req.url === '/api/bloquear') { lock(); json(200, { bloqueada: true }); return; }
      if (req.url === '/api/gateway') { lib.gatewayClient(body.url, fetchImpl); gatewayUrl = String(body.url).replace(/\/$/, ''); writeJson(files.config, { gateway: gatewayUrl }); json(200, { gateway: gatewayUrl }); return; }
      json(200, { aceita: true, ...(await enviar(body)) });
    } catch (error) { if (!res.writableEnded) json(422, { aceita: false, code: error.code ?? error.message }); }
  });
  server.headersTimeout = 5000; server.requestTimeout = 60000;
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); });
  origin = `http://127.0.0.1:${server.address().port}`;
  return { url: origin, directory: dir, estado, enviar, close: () => new Promise((resolve) => { lock(); server.closeAllConnections?.(); server.close(() => resolve()); }) };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const app = await startCarteira({ port: Number(process.env.KONAET_CARTEIRA_PORT ?? 7320),
      ...(process.env.KONAET_CARTEIRA ? { directory: process.env.KONAET_CARTEIRA } : {}), ...(process.env.KONAET_GATEWAY ? { gateway: process.env.KONAET_GATEWAY } : {}) });
    console.log(`\nCarteira Konaet v10\n\nPágina: ${app.url}\nConta guardada em ${app.directory} (cifrada com a sua senha)\nPressione Ctrl+C para encerrar.\n`);
    process.on('SIGINT', () => { void app.close().then(() => process.exit(0)); });
    if (!process.argv.includes('--no-browser')) {
      const command = process.platform === 'win32' ? 'powershell.exe' : process.platform === 'darwin' ? 'open' : 'xdg-open';
      const args = process.platform === 'win32' ? ['-NoProfile', '-Command', `Start-Process -FilePath '${app.url}'`] : [app.url];
      spawn(command, args, { windowsHide: true, stdio: 'ignore' }).on('error', () => console.log(`Abra ${app.url} no navegador.`));
    }
  } catch (error) { console.error(`Carteira: ${error.code ?? error.message}`); process.exitCode = 1; }
}
