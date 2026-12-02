import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { conferirGenese0, hashDaGenese } from '../docs/genese-0.mjs';
import { readProof } from '../docs/autoria-ots.mjs';

const require = createRequire(import.meta.url);
const { hashGenesis0 } = require('../chain/network/sovereign/Genesis0.js');
const bytes = fs.readFileSync(new URL('../docs/autoria/genesis-0.json', import.meta.url));
const registro = JSON.parse(bytes);
const autoria = JSON.parse(fs.readFileSync(new URL('../docs/autoria/registro-konaet.json', import.meta.url), 'utf8'));
const bloco = { hash: registro.bitcoin_not_before.hash, time: Date.parse('2026-12-02T13:01:20Z') / 1000 };

test('a página refaz o mesmo SHA3-512 dos nós e confere a Gênese 0 inteira', async () => {
  const { hash, signature, ...corpo } = registro;
  assert.equal(hashDaGenese(registro), hashGenesis0(corpo));
  const r = await conferirGenese0(registro, { chaveDaAutoria: autoria.autor.chavePublica, blocoBitcoin: bloco });
  assert.equal(r.ok, true, JSON.stringify(r.passos));
  assert.deepEqual(r.passos.map(p => p.chave), ['formato', 'conteudo', 'fundador', 'assinatura', 'autoria', 'bitcoin']);
});

test('a página recusa texto mudado, assinatura trocada, outro bloco do Bitcoin e data anterior ao bloco', async () => {
  const mudado = await conferirGenese0({ ...registro, message: 'The origin is for sale.' });
  assert.equal(mudado.ok, false); assert.equal(mudado.passos.find(p => p.chave === 'conteudo').ok, false);
  const assinatura = (registro.signature[0] === 'a' ? 'b' : 'a') + registro.signature.slice(1);
  assert.equal((await conferirGenese0({ ...registro, signature: assinatura })).passos.find(p => p.chave === 'assinatura').ok, false);
  assert.equal((await conferirGenese0(registro, { blocoBitcoin: { ...bloco, hash: '00'.repeat(32) } })).ok, false);
  assert.equal((await conferirGenese0(registro, { blocoBitcoin: { ...bloco, time: bloco.time + 86400 } })).ok, false);
  assert.equal((await conferirGenese0(registro, { chaveDaAutoria: '11'.repeat(32) })).ok, false);
  assert.equal((await conferirGenese0({ ...registro, extra: true })).ok, false);
});

test('o comprovante .ots é deste arquivo', async () => {
  const proof = await readProof(new Uint8Array(fs.readFileSync(new URL('../docs/autoria/genesis-0.json.ots', import.meta.url))));
  assert.equal(proof.fileDigest, crypto.createHash('sha256').update(bytes).digest('hex'));
  assert.ok(proof.attestations.length >= 3);
});
