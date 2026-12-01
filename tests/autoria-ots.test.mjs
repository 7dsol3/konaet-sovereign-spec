import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { readProof, expectedMerkleRoot, sha256Hex, fromHex } from '../docs/autoria-ots.mjs';

const proofPath = new URL('../docs/autoria/autoria-20261201-043932Z.txt.ots', import.meta.url);
const MANIFEST_SHA256 = '137394d312ca21fc689f5be31d40ce7c8a70626b7a711523b9a36e409292fef6';
// Raízes Merkle publicadas pelos blocos (formato dos exploradores).
const BLOCKS = {
  978283: '0af509a24165a00c6480faf50316cf72d3df1db53564b69f1b25e84e35a02ce4',
  978298: '9dae5e9f063aed76e999902cd54290d6b08d2eebbfc5c204c726406d95cb1ad2',
};

test('o comprovante de autoria leva o hash do manifesto às raízes Merkle dos blocos 978283 e 978298', async () => {
  const proof = await readProof(new Uint8Array(fs.readFileSync(proofPath)));
  assert.equal(proof.fileDigest, MANIFEST_SHA256);
  const anchors = proof.attestations.filter(item => item.kind === 'bitcoin');
  assert.deepEqual(anchors.map(item => item.height).sort(), [978283, 978298]);
  for (const anchor of anchors) assert.equal(expectedMerkleRoot(anchor), BLOCKS[anchor.height]);
});

test('o registro nativo está ancorado no Bitcoin nos blocos 978352, 978353 e 978363', async () => {
  const registro = new Uint8Array(fs.readFileSync(new URL('../docs/autoria/registro-konaet.json', import.meta.url)));
  const proof = await readProof(new Uint8Array(fs.readFileSync(new URL('../docs/autoria/registro-konaet.json.ots', import.meta.url))));
  assert.equal(proof.fileDigest, await sha256Hex(registro));
  assert.equal(proof.fileDigest, 'dbcae20b87c49446c6bff15b771e270029ed503357a744d28dc1bc49de6da0db');
  const raizes = {
    978352: '4d31e6fc9689159324eb91b8fe68ba3ce26d73d46e4d81a59a75cdbbe3d1426e',
    978353: 'e2eda2c712b3e33051f65e96570583efca28cf4509fdfc39298a7610b03339f4',
    978363: '569afed182df77d5a09efba237e630cf40e45d76e530ede1bd01fed77efe7b9c',
  };
  const anchors = proof.attestations.filter(item => item.kind === 'bitcoin');
  assert.deepEqual(anchors.map(item => item.height).sort(), [978352, 978353, 978363]);
  for (const anchor of anchors) assert.equal(expectedMerkleRoot(anchor), raizes[anchor.height]);
  assert.equal(proof.attestations.filter(item => item.kind === 'pending').length, 0);
});

test('o verificador recusa comprovante alterado e mede arquivos com SHA-256', async () => {
  const bytes = new Uint8Array(fs.readFileSync(proofPath));
  const changed = Uint8Array.from(bytes); changed[40] ^= 1;
  const proof = await readProof(changed);
  assert.notEqual(proof.fileDigest, MANIFEST_SHA256);
  for (const anchor of proof.attestations.filter(item => item.kind === 'bitcoin')) {
    assert.notEqual(expectedMerkleRoot(anchor), BLOCKS[anchor.height]);
  }
  await assert.rejects(readProof(bytes.slice(0, bytes.length - 3)), /terminou antes/);
  await assert.rejects(readProof(fromHex('00')), /Comprovante terminou|não é um comprovante/);
  assert.equal(await sha256Hex(new TextEncoder().encode('abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});
