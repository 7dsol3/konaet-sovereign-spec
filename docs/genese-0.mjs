// Confere a Gênese 0 da KONAET no navegador (e no Node 24): refaz o SHA3-512 do registro,
// o endereço do fundador e a assinatura Ed25519. Mesma codificação canônica dos nós.
// Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.
import { sha3_512 } from './vendor/hashes/sha3.js';
import { canonico, enderecoDaChave, fromHex, toHex } from './autoria-registro.mjs';

const utf8 = new TextEncoder();
const DOMINIO_HASH = 'KONAET/GENESIS-0/v1\0';
const DOMINIO_ASSINATURA = 'KONAET/GENESIS-0/SIGNATURE/v1\0';
export const CAMPOS = Object.freeze(['schema', 'network', 'block', 'event', 'author', 'identity', 'principle', 'principle_pt',
  'message', 'manifesto', 'signed_as', 'hash_algorithm', 'signature_algorithm', 'previous_hash', 'created_at',
  'bitcoin_not_before', 'prior_evidence', 'founder', 'hash', 'signature']);

function juntar(...partes) {
  const out = new Uint8Array(partes.reduce((total, parte) => total + parte.length, 0));
  let at = 0;
  for (const parte of partes) { out.set(parte, at); at += parte.length; }
  return out;
}

/** SHA3-512 do registro sem hash e sem assinatura, com o domínio da Gênese 0. */
export function hashDaGenese(registro) {
  const { hash, signature, ...corpo } = registro;
  return toHex(sha3_512(juntar(utf8.encode(DOMINIO_HASH), canonico(corpo))));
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
 * `chaveDaAutoria`: chave pública do autor no registro Autoria Konaet (opcional).
 * `blocoBitcoin`: { hash, time } do bloco citado, lido de um explorador (opcional).
 */
export async function conferirGenese0(registro, { chaveDaAutoria = null, blocoBitcoin = null } = {}) {
  const passos = [];
  const passo = (chave, ok, texto) => { passos.push({ chave, ok, texto }); return ok; };
  const chaves = registro && typeof registro === 'object' ? Object.keys(registro).sort() : [];
  const formato = chaves.length === CAMPOS.length && [...CAMPOS].sort().every((campo, i) => campo === chaves[i])
    && registro.schema === 'konaet-genesis-0-v1' && registro.network === 'KONAET' && registro.block === 0
    && registro.event === 'GENESIS_CAUSAL' && registro.previous_hash === null && registro.hash_algorithm === 'SHA3-512'
    && registro.signature_algorithm === 'Ed25519';
  passo('formato', formato, formato ? 'Registro inaugural: rede KONAET, bloco 0, evento GENESIS_CAUSAL, sem bloco anterior.'
    : 'O arquivo não tem o formato da Gênese 0.');
  if (!formato) return { ok: false, passos, hash: null };

  const hash = hashDaGenese(registro);
  passo('conteudo', hash === registro.hash, hash === registro.hash
    ? `SHA3-512 refeito neste navegador: ${hash.slice(0, 24)}… igual ao registrado.` : 'O texto foi alterado: o SHA3-512 não bate.');

  let chave = null;
  try { chave = fromHex(registro.founder.public_key); } catch { chave = new Uint8Array(); }
  const endereco = chave.length === 32 ? enderecoDaChave(chave) : null;
  passo('fundador', endereco === registro.founder.address, endereco === registro.founder.address
    ? `O endereço ${endereco} sai da chave pública do fundador.` : 'O endereço do fundador não corresponde à chave pública.');

  let assinado = false, motivo = '';
  try {
    assinado = chave.length === 32 && /^[0-9a-f]{128}$/.test(registro.signature)
      && await ed25519(chave, fromHex(registro.signature), juntar(utf8.encode(DOMINIO_ASSINATURA), fromHex(registro.hash)));
  } catch (error) { motivo = error.message; }
  passo('assinatura', assinado, assinado ? 'Assinatura Ed25519 do fundador confere com o SHA3-512.' : (motivo || 'A assinatura do fundador NÃO confere.'));

  if (chaveDaAutoria) {
    const mesma = registro.founder.public_key === chaveDaAutoria;
    passo('autoria', mesma, mesma ? 'É a mesma chave que assinou a Autoria Konaet na rede.' : 'A chave não é a da Autoria Konaet.');
  }
  if (blocoBitcoin) {
    const criado = Date.parse(registro.created_at) / 1000;
    const ok = blocoBitcoin.hash === registro.bitcoin_not_before.hash && Number.isFinite(criado) && criado >= blocoBitcoin.time;
    passo('bitcoin', ok, ok ? `Não antes de: o hash do bloco ${registro.bitcoin_not_before.height} do Bitcoin está no registro, e ninguém conhecia esse hash antes do bloco existir.`
      : `O bloco ${registro.bitcoin_not_before.height} do Bitcoin não confere com o registro.`);
  }
  return { ok: passos.every(item => item.ok), passos, hash };
}
