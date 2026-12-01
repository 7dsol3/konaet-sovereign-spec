// Confere o registro "Autoria Konaet" gravado na rede Konaet.
// Sem servidor e sem dependências além do SHA3 já incluído na pasta vendor:
// decodifica o evento, refaz a assinatura do autor, o vínculo com o fechamento
// e o certificado do quórum de validadores.
import { sha3_256 } from './vendor/hashes/sha3.js';

const utf8 = new TextEncoder();
const ascii = text => utf8.encode(text);
const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';
const ED25519_SPKI = '302a300506032b6570032100';
const POLICY = 'PERMISSIONED_K_OF_N_V1';
const D = Object.freeze({
  identidade: 'VLOCK7SIN/IDENTITY/v0.1',
  rastro: 'VLOCK7SIN/TRACE/js-v1',
  evento: 'VLOCK7SIN/EVENT/js-v1',
  transicao: 'VLOCK7SIN/CONSTELLATION-TRANSITION/js-v1',
  constelacao: 'VLOCK7SIN/CONSTELLATION/v1\0',
  allowlist: 'VLOCK7SIN/PERMISSIONED-ALLOWLIST/v1\0',
  declaracao: 'VLOCK7SIN/CLOSURE-STATEMENT/v1\0',
  voto: 'VLOCK7SIN/PERMISSIONED-VOTE/v1\0',
  certificado: 'VLOCK7SIN/PERMISSIONED-CERTIFICATE/v1\0',
});
export const CARTORIO_DOMINIO = 'KONAET/CARTORIO/AUTORIA/v1';

export const toHex = bytes => Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
export function fromHex(text) {
  if (typeof text !== 'string' || !/^(?:[0-9a-f]{2})*$/.test(text)) throw Error('Hexadecimal inválido no registro.');
  return Uint8Array.from(text.match(/../g) ?? [], pair => parseInt(pair, 16));
}
function concat(...parts) {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}
function bigEndian(value, size) {
  const out = new Uint8Array(size);
  let rest = BigInt(value);
  for (let index = size - 1; index >= 0; index--) { out[index] = Number(rest & 0xffn); rest >>= 8n; }
  return out;
}
const sha3 = (...parts) => sha3_256(concat(...parts));
const igual = (a, b) => a.length === b.length && a.every((byte, index) => byte === b[index]);
const compararUtf8 = (a, b) => {
  const x = utf8.encode(a), y = utf8.encode(b);
  for (let index = 0; index < Math.min(x.length, y.length); index++) if (x[index] !== y[index]) return x[index] - y[index];
  return x.length - y.length;
};

function base32(bytes) {
  let value = 0, bits = 0, out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; out += BASE32[(value >>> bits) & 31]; value &= (1 << bits) - 1; }
  }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}
export const enderecoDaChave = chave => 'v7' + base32(sha3(ascii(D.identidade), chave).slice(0, 20));
export const enderecoDoCartorio = (dominio = CARTORIO_DOMINIO) => 'v7' + base32(sha3(ascii(dominio)).slice(0, 20));
const rastro = dados => sha3(ascii(D.rastro), bigEndian(dados.length, 8), dados);

// Mesma codificação canônica usada pelos nós para declarações e certificados.
function no(valor) {
  if (valor === null) return ['null'];
  switch (typeof valor) {
  case 'string': return ['string', valor];
  case 'boolean': return ['boolean', valor];
  case 'number':
    if (!Number.isFinite(valor) || Object.is(valor, -0)) throw Error('Número fora da codificação canônica.');
    return ['number', valor.toString(10)];
  case 'object':
    if (Array.isArray(valor)) return ['array', valor.map(no)];
    if (Object.getPrototypeOf(valor) !== Object.prototype) throw Error('Valor fora da codificação canônica.');
    return ['object', Object.keys(valor).sort(compararUtf8).map(chave => [chave, no(valor[chave])])];
  default: throw Error('Valor fora da codificação canônica.');
  }
}
export const canonico = valor => utf8.encode(JSON.stringify(no(valor)));
const resumo = (dominio, valor) => toHex(sha3(ascii(dominio), canonico(valor)));

export function lerEvento(bytes) {
  let at = 0;
  const ler = size => {
    if (at + size > bytes.length) throw Error('O evento terminou antes do esperado.');
    const out = bytes.subarray(at, at + size); at += size; return out;
  };
  const inteiro = size => ler(size).reduce((total, byte) => (total << 8n) | BigInt(byte), 0n);
  const variavel = () => ler(Number(inteiro(2)));
  if (!igual(ler(D.evento.length), ascii(D.evento)) || !igual(ler(4), ascii('V7SN'))) throw Error('Os bytes não são um evento da rede Konaet.');
  if (inteiro(1) !== 2n) throw Error('Registro não é um evento de transferência.');
  const formato = [...ler(3)].join('.'), protocolo = [...ler(3)].join('.');
  const evento = {
    formato, protocolo,
    flags: Number(inteiro(2)), networkId: String(inteiro(4)),
    cryptoSuite: Number(inteiro(2)), stateSuite: Number(inteiro(2)),
    sequencia: String(inteiro(8)), nonce: String(inteiro(8)), timestampMs: Number(inteiro(8)),
    quantiaAtomica: String(inteiro(16)),
    raizAnterior: toHex(ler(32)), chavePublica: ler(32),
  };
  const endereco = () => {
    const texto = new TextDecoder('utf-8', { fatal: true }).decode(variavel());
    if (!/^[\x20-\x7e]+$/.test(texto)) throw Error('Endereço fora do formato da rede.');
    return texto;
  };
  evento.remetente = endereco();
  evento.destino = endereco();
  const nexos = Number(inteiro(2));
  evento.nexos = Array.from({ length: nexos }, () => toHex(ler(32)));
  evento.memo = new TextDecoder('utf-8', { fatal: true }).decode(variavel());
  evento.semAssinatura = bytes.subarray(0, at);
  evento.assinatura = ler(64);
  const corpo = bytes.subarray(0, at);
  const soma = ler(16);
  if (at !== bytes.length) throw Error('Sobram bytes depois do evento.');
  evento.somaConfere = igual(soma, rastro(corpo).slice(0, 16));
  evento.id = toHex(rastro(bytes));
  evento.rastro = rastro(evento.semAssinatura);
  return evento;
}

async function ed25519(chave, assinatura, mensagem) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw Error('Este navegador não oferece criptografia (WebCrypto).');
  let key;
  try { key = await subtle.importKey('raw', chave, { name: 'Ed25519' }, false, ['verify']); }
  catch { throw Error('Este navegador ainda não confere assinaturas Ed25519. Use Chrome, Edge, Firefox ou Safari atualizados.'); }
  return subtle.verify({ name: 'Ed25519' }, key, assinatura, mensagem);
}

// Devolve cada passo conferido; `ok` só é verdadeiro se todos passarem.
export async function conferirRegistro(registro, { manifestoSha256 = null, otsSha256 = null } = {}) {
  const passos = [];
  const passo = (chave, ok, texto) => { passos.push({ chave, ok: Boolean(ok), texto }); return Boolean(ok); };
  const curto = valor => `${valor.slice(0, 8)}…${valor.slice(-4)}`;
  const { rede, autor, cartorio, fechamento } = registro;
  const certificado = fechamento.certificado, declaracao = certificado.statement;

  const evento = lerEvento(fromHex(registro.evento.bytes));
  passo('evento', evento.somaConfere && evento.id === registro.evento.id && evento.networkId === rede.networkId,
    `Evento íntegro: o id ${curto(evento.id)} é o hash dos bytes publicados, na rede ${evento.networkId}.`);

  const chave = toHex(evento.chavePublica);
  passo('autor', chave === autor.chavePublica && evento.remetente === autor.enderecoV7 && enderecoDaChave(evento.chavePublica) === evento.remetente,
    `Autor ${evento.remetente}: endereço calculado da chave pública ${curto(chave)}.`);

  let assinado = false, motivo = '';
  try { assinado = await ed25519(evento.chavePublica, evento.assinatura, evento.semAssinatura); } catch (error) { motivo = error.message; }
  passo('assinatura', assinado, assinado ? 'Assinatura Ed25519 do autor confere com os bytes do evento.' : (motivo || 'A assinatura do autor NÃO confere.'));

  const memoOk = evento.memo === registro.memo
    && evento.memo.startsWith(`KONAET-AUTORIA-v1 ${registro.nome} ${registro.identidade} `)
    && evento.memo.includes(`manifesto:${registro.autoria.manifestoSha256}`)
    && evento.memo.includes(`ots:${registro.autoria.otsSha256}`)
    && (!manifestoSha256 || registro.autoria.manifestoSha256 === manifestoSha256)
    && (!otsSha256 || registro.autoria.otsSha256 === otsSha256);
  passo('conteudo', memoOk, `A nota assinada traz ${registro.nome} ${registro.identidade}, o manifesto ${curto(registro.autoria.manifestoSha256)} e o comprovante do Bitcoin${otsSha256 ? ' desta página' : ''}.`);

  const cartorioCalculado = enderecoDoCartorio();
  passo('cartorio', evento.destino === cartorioCalculado && cartorio.enderecoV7 === cartorioCalculado && evento.quantiaAtomica === '1',
    `Destino ${cartorioCalculado}: o cartório Konaet, calculado do nome ${CARTORIO_DOMINIO}. Ninguém tem a chave dele.`);

  const ids = fechamento.actIds;
  const constelacao = resumo(D.constelacao, { networkId: declaracao.networkId, sequence: declaracao.sequence, previousRoot: declaracao.previousRoot, actIds: ids });
  const transicao = ids.length === 1 ? toHex(sha3(ascii(D.transicao), bigEndian(1, 2), evento.rastro)) : null;
  passo('fechamento', ids.includes(evento.id) && constelacao === declaracao.constellationId
    && transicao === declaracao.transitionTrace && declaracao.sequence === fechamento.sequencia
    && declaracao.previousRoot === fechamento.raizAnterior && declaracao.nextRoot === fechamento.raizNova,
  `O evento é o ato do fechamento ${declaracao.sequence}: constelação e transição recalculadas batem com o certificado.`);

  const validadores = [...rede.validadores].sort((a, b) => compararUtf8(a.id, b.id));
  const chaves = new Map(validadores.map(item => [item.id, fromHex(item.publicKey)]));
  const allowlistRoot = resumo(D.allowlist, {
    policy: POLICY, networkId: rede.networkId, protocolVersion: rede.protocolVersion, threshold: rede.threshold,
    validators: validadores.map(item => ({ id: item.id, publicKey: ED25519_SPKI + item.publicKey })),
  });
  const mensagem = concat(ascii(D.voto), canonico({ policy: POLICY, threshold: rede.threshold, validatorCount: validadores.length, allowlistRoot, statement: declaracao }));
  const assinantes = [];
  let anterior = null, ordemOk = true;
  for (const item of certificado.signatures) {
    if (anterior !== null && compararUtf8(anterior, item.signerId) >= 0) ordemOk = false;
    anterior = item.signerId;
    const chaveValidador = chaves.get(item.signerId);
    if (chaveValidador && await ed25519(chaveValidador, fromHex(item.signature), mensagem).catch(() => false)) assinantes.push(item.signerId);
  }
  const { id, ...semId } = certificado;
  const quorumOk = certificado.policy === POLICY && certificado.version === 1 && certificado.scope === 'permissioned-k-of-n'
    && certificado.threshold === rede.threshold && certificado.validatorCount === validadores.length
    && certificado.allowlistRoot === allowlistRoot && declaracao.networkId === rede.networkId
    && declaracao.protocolVersion === rede.protocolVersion
    && certificado.statementHash === resumo(D.declaracao, declaracao)
    && ordemOk && assinantes.length === certificado.signatures.length && assinantes.length >= rede.threshold
    && id === resumo(D.certificado, semId);
  passo('quorum', quorumOk, `${assinantes.length} de ${validadores.length} validadores assinaram o fechamento ${declaracao.sequence} (${assinantes.join(', ') || 'nenhum'}). Mínimo exigido: ${rede.threshold}.`);

  return { ok: passos.every(item => item.ok), passos, evento, assinantes, certificadoId: certificado.id };
}
