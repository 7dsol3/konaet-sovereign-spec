import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { conferirRegistro, lerEvento, fromHex, toHex, enderecoDoCartorio } from '../docs/autoria-registro.mjs';
import { sha256Hex } from '../docs/autoria-ots.mjs';

const require = createRequire(import.meta.url);
const { decodeEvent } = require('../chain/vlock7sin-js/src/event.js');
const { PermissionedQuorum } = require('../chain/vlock7sin-js/src/quorum.js');
const { computeConstellationId } = require('../chain/vlock7sin-js/src/constellation.js');

const registroPath = new URL('../docs/autoria/registro-konaet.json', import.meta.url);
const otsPath = new URL('../docs/autoria/autoria-20261201-043932Z.txt.ots', import.meta.url);
const MANIFEST_SHA256 = '137394d312ca21fc689f5be31d40ce7c8a70626b7a711523b9a36e409292fef6';
const AUTOR = 'v7mdybuppm663pjvr3voborwy26jqkrsvm';
const carregar = () => JSON.parse(fs.readFileSync(registroPath, 'utf8'));
const otsSha256 = async () => sha256Hex(new Uint8Array(fs.readFileSync(otsPath)));
const falhas = resultado => resultado.passos.filter(item => !item.ok).map(item => item.chave);

test('o registro nativo Autoria Konaet confere passo a passo com o verificador da página', async () => {
  const registro = carregar();
  const resultado = await conferirRegistro(registro, { manifestoSha256: MANIFEST_SHA256, otsSha256: await otsSha256() });
  assert.deepEqual(falhas(resultado), []);
  assert.equal(resultado.ok, true);
  assert.deepEqual(resultado.passos.map(item => item.chave), ['evento', 'autor', 'assinatura', 'conteudo', 'cartorio', 'fechamento', 'quorum']);
  assert.equal(resultado.evento.remetente, AUTOR);
  assert.equal(resultado.evento.destino, enderecoDoCartorio());
  assert.ok(resultado.assinantes.length >= registro.rede.threshold);
});

test('o código dos nós aceita o mesmo evento e o mesmo certificado', async () => {
  const registro = carregar();
  const evento = decodeEvent(Buffer.from(registro.evento.bytes, 'hex'));
  assert.equal(evento.verify({ expectedNetworkId: Number(registro.rede.networkId) }), true);
  assert.equal(evento.id().toString('hex'), registro.evento.id);
  assert.equal(evento.senderAddress, AUTOR);
  assert.equal(evento.memo, registro.memo);
  assert.equal(toHex(lerEvento(fromHex(registro.evento.bytes)).rastro), evento.transitionTrace().toString('hex'));

  const quorum = new PermissionedQuorum({
    validators: Object.fromEntries(registro.rede.validadores.map(item => [item.id, item.publicKey])),
    threshold: registro.rede.threshold,
    networkId: registro.rede.networkId,
    protocolVersion: registro.rede.protocolVersion,
  });
  assert.equal(quorum.verifyCertificate(registro.fechamento.certificado), true);
  const declaracao = registro.fechamento.certificado.statement;
  assert.equal(computeConstellationId({
    networkId: declaracao.networkId, sequence: declaracao.sequence,
    previousRoot: declaracao.previousRoot, actIds: registro.fechamento.actIds,
  }), declaracao.constellationId);
});

test('qualquer alteração no registro derruba a conferência', async () => {
  const ots = await otsSha256();

  const memo = carregar();
  const bytes = fromHex(memo.evento.bytes);
  const posicao = toHex(bytes).indexOf(toHex(new TextEncoder().encode('@7dsolv'))) / 2;
  bytes[posicao + 1] ^= 1;
  memo.evento.bytes = toHex(bytes);
  const r1 = await conferirRegistro(memo, { manifestoSha256: MANIFEST_SHA256, otsSha256: ots });
  assert.equal(r1.ok, false);
  assert.ok(falhas(r1).includes('assinatura') && falhas(r1).includes('evento'));

  const voto = carregar();
  const assinatura = voto.fechamento.certificado.signatures[0];
  assinatura.signature = assinatura.signature.slice(0, -2) + (assinatura.signature.endsWith('00') ? '01' : '00');
  assert.deepEqual(falhas(await conferirRegistro(voto)), ['quorum']);

  const poucos = carregar();
  poucos.fechamento.certificado.signatures.pop();
  assert.deepEqual(falhas(await conferirRegistro(poucos)), ['quorum']);

  const outroManifesto = await conferirRegistro(carregar(), { manifestoSha256: '00'.repeat(32), otsSha256: ots });
  assert.deepEqual(falhas(outroManifesto), ['conteudo']);

  const outroFechamento = carregar();
  outroFechamento.fechamento.actIds = ['11'.repeat(32)];
  assert.deepEqual(falhas(await conferirRegistro(outroFechamento)), ['fechamento']);

  assert.throws(() => lerEvento(fromHex(carregar().evento.bytes).slice(0, 60)), /terminou antes/);
});
