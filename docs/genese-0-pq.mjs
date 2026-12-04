// Confere o selo pós-quântico da Gênese 0 no navegador (e no Node 24): refaz o SHA3-512, a impressão
// digital da identidade híbrida, e as duas assinaturas sobre os mesmos bytes: Ed25519 pela WebCrypto
// e ML-DSA-65 (FIPS 204) pelo verificador em vendor/post-quantum. Mesma codificação canônica dos nós.
// Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.
import { sha3_256, sha3_512 } from './vendor/hashes/sha3.js';
import { ml_dsa65 } from './vendor/post-quantum/ml-dsa65.js';
import { canonico, fromHex, toHex } from './autoria-registro.mjs';

const utf8 = new TextEncoder();
const DOMINIO_HASH = 'KONAET/GENESIS-0-PQ/v1\0';
const DOMINIO_ASSINATURA = 'KONAET/GENESIS-0-PQ/SIGNATURE/v1\0';
const DOMINIO_IDENTIDADE = 'VLOCK7SIN/HYBRID-IDENTITY/v1\0';
const DOMINIO_HIBRIDA = 'VLOCK7SIN/HYBRID-SIGNATURE/v2\0';
const PREFIXO_ED25519 = '302a300506032b6570032100';
const PREFIXO_ML_DSA_65 = '308207b2300b0609608648016503040312038207a100';
export const TEXTO_OFICIAL = 'A chave ML-DSA-65 desta identidade pertence ao fundador da KONAET. '
  + 'A mesma chave Ed25519 que assinou a Gênese 0 assina este selo junto com ela, '
  + 'para que a origem continue verificável depois dos computadores quânticos.';
const CAMPOS = ['schema', 'network', 'event', 'genesis_0', 'founder', 'post_quantum_identity', 'algorithms', 'statement',
  'created_at', 'bitcoin_not_before', 'hash', 'signature'];
const CAMPOS_IDENTIDADE = ['schema', 'version', 'policy', 'ed25519', 'mlDsa', 'mlKem', 'ed25519PublicKeyDer',
  'mlDsa65PublicKeyDer', 'mlKem768PublicKeyDer', 'fingerprint'];

function juntar(...partes) {
  const out = new Uint8Array(partes.reduce((total, parte) => total + parte.length, 0));
  let at = 0;
  for (const parte of partes) { out.set(parte, at); at += parte.length; }
  return out;
}
const base64 = texto => Uint8Array.from(atob(texto), c => c.charCodeAt(0));
const mesmasChaves = (valor, campos) => valor && typeof valor === 'object' && !Array.isArray(valor)
  && Object.keys(valor).sort().join(',') === [...campos].sort().join(',');
function u64(n) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; }

/** SHA3-512 do selo sem hash e sem assinatura, com o domínio do selo pós-quântico. */
export function hashDoSelo(selo) {
  const { hash, signature, ...corpo } = selo;
  return toHex(sha3_512(juntar(utf8.encode(DOMINIO_HASH), canonico(corpo))));
}

function digitalDaIdentidade(identidade) {
  const { fingerprint, ...declaracao } = identidade;
  return toHex(sha3_256(juntar(utf8.encode(DOMINIO_IDENTIDADE), canonico(declaracao))));
}

function chaveCrua(derBase64, prefixo, tamanho) {
  const der = base64(derBase64);
  if (der.length !== prefixo.length / 2 + tamanho || toHex(der.subarray(0, prefixo.length / 2)) !== prefixo) return null;
  return der.subarray(prefixo.length / 2);
}

async function ed25519(chave, assinatura, mensagem) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw Error('Este navegador não oferece criptografia (WebCrypto).');
  let key;
  try { key = await subtle.importKey('raw', chave, { name: 'Ed25519' }, false, ['verify']); }
  catch { throw Error('Este navegador ainda não confere assinaturas Ed25519. Use Chrome, Edge, Firefox ou Safari atualizados.'); }
  return subtle.verify({ name: 'Ed25519' }, key, assinatura, mensagem);
}

/**
 * Devolve cada passo conferido; `ok` só é verdadeiro se todos passarem.
 * `genese`: o registro da Gênese 0 já conferido pela página.
 */
export async function conferirSeloPq(selo, genese) {
  const passos = [];
  const passo = (chave, ok, texto) => { passos.push({ chave, ok, texto }); return ok; };
  const formato = mesmasChaves(selo, CAMPOS) && selo.schema === 'konaet-genesis-0-pq-seal-v1' && selo.network === 'KONAET'
    && selo.event === 'GENESIS_0_POST_QUANTUM_SEAL' && selo.statement === TEXTO_OFICIAL
    && mesmasChaves(selo.post_quantum_identity, CAMPOS_IDENTIDADE) && selo.post_quantum_identity.mlDsa === 'ml-dsa-65';
  passo('formato', formato, formato ? 'Selo pós-quântico da Gênese 0, com o texto oficial.' : 'O arquivo não tem o formato do selo pós-quântico.');
  if (!formato) return { ok: false, passos, hash: null };

  const aponta = selo.genesis_0?.hash === genese.hash && selo.genesis_0?.signature === genese.signature
    && selo.founder?.address === genese.founder.address && selo.founder?.public_key === genese.founder.public_key;
  passo('genese', aponta, aponta ? 'Aponta para esta Gênese 0: mesmo SHA3-512, mesma assinatura e mesmo fundador.'
    : 'O selo não é desta Gênese 0.');

  const hash = hashDoSelo(selo);
  passo('conteudo', hash === selo.hash, hash === selo.hash
    ? `SHA3-512 do selo refeito neste navegador: ${hash.slice(0, 24)}… igual ao registrado.` : 'O texto do selo foi alterado: o SHA3-512 não bate.');

  const identidade = selo.post_quantum_identity;
  const digital = digitalDaIdentidade(identidade);
  const edCru = chaveCrua(identidade.ed25519PublicKeyDer, PREFIXO_ED25519, 32);
  const mlCru = chaveCrua(identidade.mlDsa65PublicKeyDer, PREFIXO_ML_DSA_65, 1952);
  const mesmaChave = digital === identidade.fingerprint && edCru && toHex(edCru) === genese.founder.public_key && mlCru;
  passo('identidade', Boolean(mesmaChave), mesmaChave
    ? 'A identidade híbrida usa a mesma chave Ed25519 do fundador e uma chave ML-DSA-65 de 1952 bytes.'
    : 'A identidade híbrida não é a do fundador.');

  const assinatura = selo.signature ?? {};
  const mensagem = juntar(utf8.encode(DOMINIO_ASSINATURA), fromHex(selo.hash));
  const dados = juntar(utf8.encode(DOMINIO_HIBRIDA), fromHex(identidade.fingerprint), u64(mensagem.length), mensagem);
  const envelope = assinatura.signerFingerprint === identidade.fingerprint && assinatura.version === 2
    && assinatura.policy === 'ED25519_AND_ML_DSA_65_IDENTITY_BOUND_V2' && assinatura.messageSha3_512 === toHex(sha3_512(dados));

  let edOk = false, motivo = '';
  try { edOk = Boolean(mesmaChave && envelope) && await ed25519(edCru, base64(assinatura.ed25519Signature), dados); }
  catch (error) { motivo = error.message; }
  passo('ed25519', edOk, edOk ? 'Assinatura Ed25519 do fundador confere com o selo.' : (motivo || 'A assinatura Ed25519 NÃO confere.'));

  let mlOk = false;
  try { mlOk = Boolean(mesmaChave && envelope) && ml_dsa65.verify(base64(assinatura.mlDsa65Signature), dados, mlCru); }
  catch { mlOk = false; }
  passo('mldsa', mlOk, mlOk ? 'Assinatura ML-DSA-65 (FIPS 204, pós-quântica) confere com os mesmos bytes.' : 'A assinatura ML-DSA-65 NÃO confere.');

  return { ok: passos.every(item => item.ok), passos, hash };
}
