import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { conferirSeloPq, hashDoSelo } from '../docs/genese-0-pq.mjs';
import { readProof, expectedMerkleRoot } from '../docs/autoria-ots.mjs';

const require = createRequire(import.meta.url);
const { crypto: vcrypto } = require('../chain/vlock7sin-js/src');
const { HybridIdentity } = require('../chain/vlock7sin-js/src/hybridCrypto');
const { sealGenesis0 } = require('../chain/network/sovereign/Genesis0.js');
const { sealGenesis0Pq, hashGenesis0Pq, verifyGenesis0Pq } = require('../chain/network/sovereign/Genesis0Pq.js');

const official = JSON.parse(fs.readFileSync(new URL('../chain/network/sovereign/genesis-0.json', import.meta.url), 'utf8'));
const founder = vcrypto.IdentityKeypair.generate();
const { hash: _h, signature: _s, ...body } = official;
const genesis = sealGenesis0({ ...body, founder: { address: founder.address(), public_key: founder.publicBytes().toString('hex') } }, founder);
const identity = new HybridIdentity({ ed25519PrivateKey: founder.privateKeyObject(),
  mlDsa65PrivateKey: crypto.generateKeyPairSync('ml-dsa-65').privateKey,
  mlKem768PrivateKey: crypto.generateKeyPairSync('ml-kem-768').privateKey });
const seal = JSON.parse(JSON.stringify(sealGenesis0Pq(genesis, identity, { createdAt: '2026-12-04T01:30:00.000Z',
  bitcoinNotBefore: { height: 978900, hash: 'ab'.repeat(32) } })));
const flip = (value) => { const bytes = Buffer.from(value, 'base64'); bytes[30] ^= 1; return bytes.toString('base64'); };

test('a página refaz o mesmo SHA3-512 dos nós e confere Ed25519 e ML-DSA-65 do selo', async () => {
  const { hash, signature, ...corpo } = seal;
  assert.equal(hashDoSelo(seal), hashGenesis0Pq(corpo, genesis));
  const r = await conferirSeloPq(seal, genesis);
  assert.equal(r.ok, true, JSON.stringify(r.passos));
  assert.deepEqual(r.passos.map(p => p.chave), ['formato', 'genese', 'conteudo', 'identidade', 'ed25519', 'mldsa']);
});

test('a página recusa ML-DSA-65 adulterada, Ed25519 adulterada, outra Gênese 0 e texto mudado', async () => {
  const ml = await conferirSeloPq({ ...seal, signature: { ...seal.signature, mlDsa65Signature: flip(seal.signature.mlDsa65Signature) } }, genesis);
  assert.equal(ml.ok, false); assert.equal(ml.passos.find(p => p.chave === 'mldsa').ok, false);
  assert.equal(ml.passos.find(p => p.chave === 'ed25519').ok, true, 'só a camada pós-quântica foi mexida');
  const ed = await conferirSeloPq({ ...seal, signature: { ...seal.signature, ed25519Signature: flip(seal.signature.ed25519Signature) } }, genesis);
  assert.equal(ed.passos.find(p => p.chave === 'ed25519').ok, false);
  assert.equal((await conferirSeloPq(seal, official)).passos.find(p => p.chave === 'genese').ok, false);
  assert.equal((await conferirSeloPq({ ...seal, statement: 'Outro texto.' }, genesis)).ok, false);
  assert.equal((await conferirSeloPq({ ...seal, created_at: '2026-12-05T00:00:00.000Z' }, genesis)).passos.find(p => p.chave === 'conteudo').ok, false);
});

test('selo oficial publicado, quando existir: nós e página concordam', { skip: !fs.existsSync(new URL('../docs/autoria/genesis-0-pq.json', import.meta.url)) }, async () => {
  const published = JSON.parse(fs.readFileSync(new URL('../docs/autoria/genesis-0-pq.json', import.meta.url), 'utf8'));
  verifyGenesis0Pq(published, official);
  const r = await conferirSeloPq(published, official);
  assert.equal(r.ok, true, JSON.stringify(r.passos));
});

test('o selo pós-quântico está gravado no Bitcoin nos blocos 978691, 978704 e 978715', async () => {
  const bytes = fs.readFileSync(new URL('../docs/autoria/genesis-0-pq.json', import.meta.url));
  const published = JSON.parse(bytes.toString('utf8'));
  const proof = await readProof(new Uint8Array(fs.readFileSync(new URL('../docs/autoria/genesis-0-pq.json.ots', import.meta.url))));
  assert.equal(proof.fileDigest, crypto.createHash('sha256').update(bytes).digest('hex'));
  const raizes = {
    978691: '9a74339959163c055347f2ea58c2af84751afafbd45c3a666156682bc3012a92',
    978704: '019d9b3587bb3f4baaf1482c69085a12496600397c4fd51a17d3bf110918b0c1',
    978715: '678e38989314605dd7d5ab6fae2dc303a31ec79198c01620975c96059cb3a5b0',
  };
  assert.equal(proof.attestations.filter(item => item.kind === 'pending').length, 0);
  const anchors = proof.attestations.filter(item => item.kind === 'bitcoin');
  assert.deepEqual([...new Set(anchors.map(item => item.height))].sort(), [978691, 978704, 978715]);
  for (const anchor of anchors) assert.equal(expectedMerkleRoot(anchor), raizes[anchor.height]);
  assert.ok(published.bitcoin_not_before.height < Math.min(...anchors.map(item => item.height)), 'a data fica presa entre dois blocos');
});
