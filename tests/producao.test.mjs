// Produção na mainnet (PRODUCAO.md): a gênese de produção só nasce na mainnet com as regras
// duras, o validador recusa misturar escopo e rede, e o carimbo de abertura só sai com a lista
// de produção completa. A rede de produção sobe com cabeçalhos reais da mainnet.

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { eventually, operators, MainnetFixture } from './operators-v10.mjs';
import { checkProductionChecklist, sourceMatchesNetwork, PRODUCTION_CHECKLIST, SOURCES, createRelay, createRelayIdentity, loadRelayIdentity, validatorClient } from '../tools/kobtc-relay.mjs';
import { startGateway } from '../tools/operator-gateway.mjs';

const require = createRequire(import.meta.url);
const { build } = require('../chain/scripts/buildIndependentGenesis');
const { scopeMatchesGenesis, readConfiguration } = require('../chain/scripts/runIndependentValidator');
const { CONVERSION_FORMAT } = require('../chain/network/sovereign');
const { KINDS } = require('../chain/vlock7sin-js/src/btcEvent');
const btc = require('../tools/kobtc/bitcoin.cjs');

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const run = promisify(execFile);
const sha = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');
const temp = (t, prefix) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
};

test('rede de produção: gênese na mainnet, validadores híbridos com escopo de produção e cabeçalhos reais', async (t) => {
  const net = await operators(t, { model: 'fixed', sndAtomicPerBtc: (1_000_000n * 1_000_000_000n).toString() }, { production: true });
  const { genesis, roster, statusPorts, relay, sameEverywhere, configs, tokens } = net;

  assert.equal(genesis.chainName, 'Konaet');
  assert.equal(genesis.conversion.bitcoinNetwork, 'mainnet');
  assert.equal(genesis.conversion.confirmations, 6);
  assert.match(genesis.conversion.opener, /^v7[a-z2-7]{32}$/, 'a gênese nomeia a conta que abre');
  assert.equal(genesis.consensusSignatureProfile, 'ED25519_AND_ML_DSA_65_V1');

  const status = await (await fetch(`http://127.0.0.1:${statusPorts[0]}/status`)).json();
  assert.equal(status.scope, 'konaet-production');
  assert.equal(status.monetaryValue, true);
  const before = await (await fetch(`http://127.0.0.1:${statusPorts[1]}/bitcoin`)).json();
  assert.equal(before.bitcoin.network, 'mainnet');
  assert.equal(before.bitcoin.best.height, 977748);
  assert.equal(before.opened, false);

  // O relay manda os cabeçalhos reais 977749..977770: os quatro validadores conferem a prova de trabalho.
  await relay.tick();
  await eventually(async () => (await sameEverywhere())?.every((row) => row.bitcoin.best.height === 977770), 'os quatro precisam chegar ao bloco 977770');

  // Um cabeçalho real adulterado (nonce trocado) não passa na prova de trabalho.
  const fixture = new MainnetFixture();
  const forged = Buffer.from(fixture.H[977749], 'hex'); forged[79] ^= 1;
  await assert.rejects(relay.submitBtc(KINDS.HEADERS, { headers: [forged.toString('hex')] }), (error) => error.code === 'INVALID_SIGNED_TRANSFER', 'cabeçalho sem prova de trabalho');

  // O gateway público repassa o escopo e marca o valor real.
  const gateway = await startGateway({ upstream: `http://127.0.0.1:${statusPorts[3]}`, submitToken: tokens[3] });
  t.after(() => gateway.close());
  const viaGateway = await (await fetch(`${gateway.url}/api/status`)).json();
  assert.equal(viaGateway.monetaryValue, true);
  const btcView = await (await fetch(`${gateway.url}/api/bitcoin`)).json();
  assert.equal(btcView.monetaryValue, true);
  assert.equal(btcView.bitcoin.network, 'mainnet');

  // A lista de produção usa a gênese que o validador serve.
  const served = await (await fetch(`http://127.0.0.1:${statusPorts[2]}/genesis`)).json();
  assert.equal(served.genesisId, genesis.genesisId);

  // O comando do carimbo, de verdade: sem a lista de produção ele não mostra o hash da abertura.
  const relayDir = path.join(net.base, 'relay');
  fs.writeFileSync(path.join(relayDir, 'operador.token'), tokens[2]);
  const relayConfig = path.join(relayDir, 'relay.json');
  fs.writeFileSync(relayConfig, JSON.stringify({ schema: 'konaet.kobtc-relay.config.v1', validator: `http://127.0.0.1:${statusPorts[2]}`,
    tokenFile: 'operador.token', seedFile: 'relay.seed', hybridFile: 'relay.pq.json', source: 'https://mempool.space/api' }));
  const cli = (...args) => run(process.execPath, [path.join(ROOT, 'tools/kobtc-relay.mjs'), ...args], { cwd: ROOT, timeout: 60000 })
    .then(({ stdout }) => ({ code: 0, stdout, stderr: '' }), (error) => ({ code: error.code, stdout: error.stdout, stderr: error.stderr }));
  const blocked = await cli('carimbo', relayConfig);
  assert.equal(blocked.code, 1);
  assert.match(blocked.stderr, /PRODUCTION_CHECKLIST_REQUIRED/);
  assert.doesNotMatch(blocked.stdout, /OP_RETURN/);
  const write = (name, text) => { fs.writeFileSync(path.join(relayDir, name), text); return { arquivo: name, sha256: sha(Buffer.from(text)) }; };
  fs.writeFileSync(path.join(relayDir, 'producao.json'), JSON.stringify({ schema: PRODUCTION_CHECKLIST,
    parecerJuridico: write('parecer.pdf', 'parecer'), relatorioAuditoria: write('auditoria.pdf', 'auditoria'),
    autorizacoesOperadores: [0, 1, 2, 3].map((i) => write(`operador-${i}.pdf`, `termo ${i}`)),
    decisaoFundador: { genesisId: genesis.genesisId, data: '2027-03-01', abrirConversaoAoPublico: true } }));
  assert.equal(JSON.parse((await cli('producao', relayConfig)).stdout).ok, true);
  const stamp = await cli('carimbo', relayConfig);
  assert.equal(stamp.code, 0, stamp.stderr);
  assert.match(stamp.stdout, /OP_RETURN \(valor zero\) da mainnet/);
  assert.match(stamp.stdout, /bitcoin-cli send/);
  assert.match(stamp.stdout, /definitiva/);
  // Fonte da signet numa gênese da mainnet: recusada antes de qualquer coisa.
  const signetConfig = path.join(relayDir, 'relay-signet.json');
  fs.writeFileSync(signetConfig, JSON.stringify({ ...JSON.parse(fs.readFileSync(relayConfig, 'utf8')), source: SOURCES.signet }));
  assert.match((await cli('rodar', signetConfig)).stderr, /RELAY_SOURCE_NETWORK_MISMATCH/);

  // Um operador não sobe a gênese de produção com o escopo de teste.
  const wrong = JSON.parse(fs.readFileSync(configs[0].file, 'utf8'));
  wrong.scope = 'private-testnet-no-value';
  const wrongFile = path.join(path.dirname(configs[0].file), 'operator-teste.json');
  fs.writeFileSync(wrongFile, JSON.stringify(wrong));
  assert.throws(() => readConfiguration(wrongFile), /SCOPE_GENESIS_MISMATCH/);
  assert.equal(roster.scope, 'konaet-production');
});

test('gênese de produção: só mainnet, 6 confirmações, mínimo de 10000 sats e formato v10', () => {
  const fixture = new MainnetFixture();
  const base = {
    scope: 'konaet-production', format: CONVERSION_FORMAT, networkId: 1,
    validators: Array.from({ length: 4 }, (_, i) => ({ id: `validator-${i}`, administratorId: `operador-${i}`, publicKey: 'a'.repeat(63) + i })),
  };
  const roster = (conversion, extra = {}) => ({ ...base, ...extra, contractRuntime: undefined, conversion });
  const conversion = { bitcoinNetwork: 'mainnet', checkpoint: fixture.checkpoint, relayWindow: 144, confirmations: 6, minimumSats: '10000', opener: 'v7' + 'a'.repeat(32) };

  // Antes de criar a gênese, o construtor recusa as regras fracas.
  const refuse = (input, code) => assert.throws(() => build(input), (error) => String(error.message).includes(code), code);
  const withRuntime = (input) => {
    const { AUTHORIZED_PROFILE } = require('../chain/vlock7sin-js/src/koConsensusProfile');
    return { ...input, contractRuntime: AUTHORIZED_PROFILE, nativePolicy: {}, deploymentPolicy: {} };
  };
  refuse(withRuntime(roster({ ...conversion, bitcoinNetwork: 'signet' })), 'PRODUCTION_REQUIRES_MAINNET');
  refuse(withRuntime(roster({ ...conversion, confirmations: 2 })), 'PRODUCTION_CONFIRMATIONS_AT_LEAST_6');
  refuse(withRuntime(roster({ ...conversion, minimumSats: '5000' })), 'PRODUCTION_MINIMUM_AT_LEAST_10000_SATS');
  refuse(withRuntime(roster({ ...conversion, opener: undefined })), 'PRODUCTION_OPENER_REQUIRED');
  refuse(withRuntime(roster({ ...conversion, opener: 'vq' + 'a'.repeat(40) })), 'PRODUCTION_OPENER_REQUIRED');
  refuse(withRuntime(roster(conversion, { scope: 'private-testnet-no-value' })), 'TEST_BITCOIN_NETWORK_ONLY');
  refuse(withRuntime(roster(conversion, { format: undefined })), 'PRODUCTION_REQUIRES_V10');
  refuse(withRuntime(roster(conversion, { scope: 'mainnet-sem-lista' })), 'UNSUPPORTED_SCOPE');

  // Escopo do validador: produção só com mainnet, teste nunca com mainnet.
  const mainnet = { conversion: { bitcoinNetwork: 'mainnet' } };
  const signet = { conversion: { bitcoinNetwork: 'signet' } };
  assert.equal(scopeMatchesGenesis('konaet-production', mainnet), true);
  assert.equal(scopeMatchesGenesis('konaet-production', signet), false);
  assert.equal(scopeMatchesGenesis('konaet-production', {}), false);
  assert.equal(scopeMatchesGenesis('private-testnet-no-value', mainnet), false);
  assert.equal(scopeMatchesGenesis('private-testnet-no-value', signet), true);
  assert.equal(scopeMatchesGenesis('private-testnet-no-value', {}), true);
});

test('abertura só pela conta nomeada na gênese: outra conta é recusada pelos quatro validadores', { timeout: 180000 }, async (t) => {
  const { base, bitcoin, relay, validator, wallet, coins, genesis, statusPorts, tokens, sameEverywhere } =
    await operators(t, { model: 'fixed', sndAtomicPerBtc: (1_000_000n * 1_000_000_000n).toString() }, { opener: true });
  const { identity: openerIdentity } = loadRelayIdentity(path.join(base, 'relay', 'relay.seed'), path.join(base, 'relay', 'relay.pq.json'));
  assert.equal(genesis.conversion.opener, openerIdentity.address());

  bitcoin.mine(3);
  bitcoin.fund(wallet.taprootScript, 1_000_000n); bitcoin.mine();
  const stamp = wallet.build({ utxos: await coins(), outputs: [{ value: 0n, script: btc.stampScript(await relay.openingDigest()) }] });
  bitcoin.accept(stamp.hex); bitcoin.mine(3);

  // Outra conta tem o carimbo certo e a prova certa, mas não é a nomeada: recusada na entrada.
  const otherFiles = createRelayIdentity(path.join(base, 'outro-relay'));
  const other = loadRelayIdentity(otherFiles.seedFile, otherFiles.hybridFile);
  const intruder = createRelay({ validator: validatorClient({ url: `http://127.0.0.1:${statusPorts[1]}`, token: tokens[1] }), source: bitcoin, ...other });
  intruder.follow(stamp.txid, 'opening');
  await assert.rejects(intruder.tick(), (error) => error.code === 'INVALID_SIGNED_TRANSFER');
  assert.ok((await sameEverywhere()).every((row) => row.opened === false), 'nenhum validador abriu');

  // A conta nomeada abre com a mesma prova.
  relay.follow(stamp.txid, 'opening');
  await relay.tick();
  await eventually(async () => (await sameEverywhere())?.every((row) => row.opened === true), 'a rede abre nos quatro');
  assert.equal((await validator.bitcoin()).opened, true);
});

test('lista de produção: o carimbo da mainnet só sai com parecer, auditoria, operadores e decisão conferidos', (t) => {
  const dir = temp(t, 'konaet-producao-');
  const genesis = { genesisId: 'c'.repeat(64), validators: [{}, {}, {}, {}] };
  const code = (error) => error.code === 'PRODUCTION_CHECKLIST_REQUIRED';
  assert.throws(() => checkProductionChecklist(dir, genesis), code);

  const write = (name, text) => { fs.writeFileSync(path.join(dir, name), text); return { arquivo: name, sha256: sha(Buffer.from(text)) }; };
  const list = {
    schema: PRODUCTION_CHECKLIST,
    parecerJuridico: write('parecer.pdf', 'parecer do advogado'),
    relatorioAuditoria: write('auditoria.pdf', 'relatorio final da auditoria'),
    autorizacoesOperadores: [0, 1, 2, 3].map((i) => write(`operador-${i}.pdf`, `termo assinado ${i}`)),
    decisaoFundador: { genesisId: genesis.genesisId, data: '2027-03-01', abrirConversaoAoPublico: true },
  };
  const save = (value) => fs.writeFileSync(path.join(dir, 'producao.json'), JSON.stringify(value));

  save(list);
  const ok = checkProductionChecklist(dir, genesis);
  assert.equal(ok.ok, true);
  assert.equal(ok.autorizacoesOperadores.length, 4);

  // Arquivo trocado depois de anotado: o hash não confere.
  fs.writeFileSync(path.join(dir, 'auditoria.pdf'), 'outro relatorio');
  assert.throws(() => checkProductionChecklist(dir, genesis), (error) => code(error) && /relatorioAuditoria: sha256/.test(error.message));
  list.relatorioAuditoria = write('auditoria.pdf', 'relatorio final da auditoria');

  const variants = [
    [{ ...list, autorizacoesOperadores: list.autorizacoesOperadores.slice(0, 3) }, /4 arquivos/],
    [{ ...list, autorizacoesOperadores: [list.autorizacoesOperadores[0], ...list.autorizacoesOperadores.slice(0, 3)] }, /repetidos/],
    [{ ...list, decisaoFundador: { ...list.decisaoFundador, genesisId: 'd'.repeat(64) } }, /genesisId/],
    [{ ...list, decisaoFundador: { ...list.decisaoFundador, abrirConversaoAoPublico: false } }, /abrirConversaoAoPublico/],
    [{ ...list, parecerJuridico: undefined }, /parecerJuridico/],
    [{ ...list, parecerJuridico: { arquivo: '../fora.pdf', sha256: 'e'.repeat(64) } }, /parecerJuridico: arquivo/],
    [{ ...list, parecerJuridico: list.relatorioAuditoria }, /mesmo arquivo/],
    [{ ...list, schema: 'outro' }, /schema/],
  ];
  for (const [value, message] of variants) {
    save(value);
    assert.throws(() => checkProductionChecklist(dir, genesis), (error) => code(error) && message.test(error.message), String(message));
  }
  save(list);
  assert.equal(checkProductionChecklist(dir, genesis).ok, true);
});

test('fonte do Bitcoin: o relay recusa a fonte de outra rede', () => {
  assert.equal(sourceMatchesNetwork(SOURCES.mainnet, 'mainnet'), true);
  assert.equal(sourceMatchesNetwork(SOURCES.signet, 'mainnet'), false);
  assert.equal(sourceMatchesNetwork('https://mempool.space/testnet4/api', 'mainnet'), false);
  assert.equal(sourceMatchesNetwork('http://mempool.space/api', 'mainnet'), false);
  assert.equal(sourceMatchesNetwork('https://esplora.meu-servidor.example/api', 'mainnet'), true);
  assert.equal(sourceMatchesNetwork(SOURCES.signet, 'signet'), true);
  assert.equal(sourceMatchesNetwork(SOURCES.mainnet, 'signet'), false);
  assert.equal(sourceMatchesNetwork('http://127.0.0.1:3002/api', 'signet'), true);
  assert.equal(sourceMatchesNetwork('http://127.0.0.1:3002/api', 'regtest'), true);
  assert.equal(sourceMatchesNetwork(SOURCES.mainnet, 'regtest'), false);
});
