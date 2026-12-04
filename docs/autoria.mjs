import { readProof, expectedMerkleRoot, sha256Hex } from './autoria-ots.mjs';
import { conferirRegistro } from './autoria-registro.mjs';
import { conferirSeloPq } from './genese-0-pq.mjs';

const PROOF = 'autoria/autoria-20261201-043932Z.txt.ots';
const REGISTRO = 'autoria/registro-konaet.json';
const REGISTRO_OTS = 'autoria/registro-konaet.json.ots';
const GENESE = 'autoria/genesis-0.json';
const SELO_PQ = 'autoria/genesis-0-pq.json';
const EXPLORERS = ['https://blockstream.info/api', 'https://mempool.space/api'];
const $ = selector => document.querySelector(selector);
const brasilia = new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', dateStyle: 'short', timeStyle: 'medium' });
const brasiliaCurto = new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
let proof = null;

function show(title, message, failed = false) {
  $('#result-title').textContent = title; $('#message').textContent = message;
  $('.receipt-panel').dataset.state = failed ? 'error' : 'ok';
}

async function block(height) {
  let last = null;
  for (const base of EXPLORERS) {
    try {
      const hashResponse = await fetch(`${base}/block-height/${height}`);
      if (!hashResponse.ok) throw Error(`${base} respondeu ${hashResponse.status}`);
      const hash = (await hashResponse.text()).trim();
      if (!/^[0-9a-f]{64}$/.test(hash)) throw Error('hash de bloco inválido');
      const blockResponse = await fetch(`${base}/block/${hash}`);
      if (!blockResponse.ok) throw Error(`${base} respondeu ${blockResponse.status}`);
      const data = await blockResponse.json();
      return { hash, merkleRoot: String(data.merkle_root), time: Number(data.timestamp), source: new URL(base).host };
    } catch (error) { last = error; }
  }
  throw Error('Os exploradores de blocos (blockstream.info e mempool.space) não responderam. Tente de novo em instantes ou confira no OpenTimestamps.', { cause: last });
}

function row(text, ok) {
  const item = document.createElement('li');
  item.dataset.state = ok ? 'ok' : 'error';
  item.textContent = text;
  $('#blocks').append(item);
}

async function verify() {
  $('#verify').disabled = true; $('#blocks').replaceChildren();
  show('Conferindo…', 'Lendo o comprovante e consultando os blocos.');
  try {
    const response = await fetch(PROOF);
    if (!response.ok) throw Error('Não foi possível baixar o comprovante.');
    proof = await readProof(new Uint8Array(await response.arrayBuffer()));
    if (proof.fileDigest !== $('#registered').textContent.trim()) throw Error('O comprovante não é do hash registrado nesta página.');
    const anchors = proof.attestations.filter(item => item.kind === 'bitcoin').sort((a, b) => a.height - b.height);
    if (!anchors.length) throw Error('O comprovante ainda não tem atestação no Bitcoin.');
    const path = [];
    let confirmed = 0, first = null;
    for (const anchor of anchors) {
      const expected = expectedMerkleRoot(anchor);
      const found = await block(anchor.height);
      const ok = found.merkleRoot === expected;
      if (ok) { confirmed++; first ??= { height: anchor.height, time: found.time }; }
      row(`Bloco ${anchor.height} · ${brasilia.format(new Date(found.time * 1000))} · raiz Merkle ${ok ? 'confere' : 'NÃO confere'} (${found.source})`, ok);
      path.push({ bloco: anchor.height, hashDoBloco: found.hash, raizCalculada: expected, raizNoBlockchain: found.merkleRoot, fonte: found.source });
    }
    $('#checked').textContent = `${confirmed} de ${anchors.length}`;
    $('#detail').textContent = JSON.stringify({ sha256DoManifesto: proof.fileDigest, blocos: path,
      calendariosPendentes: proof.attestations.filter(item => item.kind === 'pending').map(item => item.uri) }, null, 2);
    if (!first || confirmed !== anchors.length) throw Error('Um bloco não confere com o comprovante.');
    $('#first').textContent = String(first.height);
    $('#when').textContent = brasiliaCurto.format(new Date(first.time * 1000));
    show('Confirmado no Bitcoin', `O manifesto ${proof.fileDigest.slice(0, 16)}… já existia no bloco ${first.height}. Cada passo do comprovante foi refeito neste navegador e chegou à raiz Merkle registrada no bloco.`);
  } catch (error) {
    show('Não foi possível confirmar', error.message, true);
  } finally { $('#verify').disabled = false; }
}

async function compare(event) {
  const file = event.target.files?.[0];
  const out = $('#file-result');
  if (!file) { out.textContent = ''; return; }
  out.dataset.state = ''; out.textContent = 'Calculando o SHA-256…';
  try {
    const digest = await sha256Hex(new Uint8Array(await file.arrayBuffer()));
    const ok = digest === $('#registered').textContent.trim();
    out.dataset.state = ok ? 'ok' : 'error';
    out.textContent = ok ? 'Este é o manifesto registrado no Bitcoin.' : `Arquivo diferente do registrado (SHA-256 ${digest.slice(0, 16)}…).`;
  } catch (error) { out.dataset.state = 'error'; out.textContent = 'Não foi possível ler o arquivo: ' + error.message; }
}

function nativeRow(text, ok) {
  const item = document.createElement('li');
  item.dataset.state = ok ? 'ok' : 'error';
  item.textContent = text;
  $('#native-steps').append(item);
}

async function verifyNative() {
  $('#native-verify').disabled = true; $('#native-steps').replaceChildren();
  const panel = $('.native-panel'); panel.dataset.state = 'ok';
  $('#native-title').textContent = 'Conferindo…';
  $('#native-message').textContent = 'Lendo o registro e refazendo as assinaturas.';
  try {
    const [registroResponse, proofResponse, anchorResponse] = await Promise.all([fetch(REGISTRO), fetch(PROOF), fetch(REGISTRO_OTS)]);
    if (!registroResponse.ok || !proofResponse.ok || !anchorResponse.ok) throw Error('Não foi possível baixar o registro.');
    const registroBytes = new Uint8Array(await registroResponse.arrayBuffer());
    const registro = JSON.parse(new TextDecoder().decode(registroBytes));
    if (registro.autor?.enderecoV7 !== $('#native-author').textContent.trim() || registro.evento?.id !== $('#native-event').textContent.trim()) {
      throw Error('O registro baixado não é o desta página.');
    }
    const otsSha256 = await sha256Hex(new Uint8Array(await proofResponse.arrayBuffer()));
    const resultado = await conferirRegistro(registro, { manifestoSha256: $('#registered').textContent.trim(), otsSha256 });
    for (const passo of resultado.passos) nativeRow(passo.texto, passo.ok);
    const registroSha256 = await sha256Hex(registroBytes);
    let anchored = null;
    try {
      const anchorProof = await readProof(new Uint8Array(await anchorResponse.arrayBuffer()));
      if (anchorProof.fileDigest !== registroSha256) throw Error('O comprovante do Bitcoin não é deste registro.');
      const points = anchorProof.attestations.filter(item => item.kind === 'bitcoin').sort((a, b) => a.height - b.height);
      if (!points.length) throw Error('O registro ainda não tem atestação no Bitcoin.');
      for (const point of points) {
        const found = await block(point.height);
        if (found.merkleRoot !== expectedMerkleRoot(point)) throw Error(`O bloco ${point.height} não confere com o comprovante do registro.`);
        anchored ??= { height: point.height, time: found.time, source: found.source };
      }
      if (String(anchored.height) !== $('#native-block').textContent.trim()) throw Error('O primeiro bloco do comprovante não é o desta página.');
      nativeRow(`Ancorado no Bitcoin: o registro já existia no bloco ${anchored.height} (${brasilia.format(new Date(anchored.time * 1000))}); ${points.length} de ${points.length} blocos conferidos (${anchored.source}).`, true);
    } catch (error) { anchored = null; nativeRow(error.message, false); }
    // Selo pós-quântico: a mesma chave do autor ligada a uma ML-DSA-65 pelo selo da Gênese 0.
    let selo = null;
    try {
      const [geneseResponse, seloResponse] = await Promise.all([fetch(GENESE), fetch(SELO_PQ)]);
      if (!geneseResponse.ok || !seloResponse.ok) throw Error('O selo pós-quântico da chave do autor não foi encontrado.');
      const [genese, seloPq] = await Promise.all([geneseResponse.json(), seloResponse.json()]);
      const conferido = await conferirSeloPq(seloPq, genese);
      const chaveAutor = registro.autor?.chavePublica;
      const mesma = conferido.ok && seloPq.founder?.public_key === chaveAutor && genese.founder?.public_key === chaveAutor;
      nativeRow(mesma
        ? `Selo pós-quântico: a chave do autor (${chaveAutor.slice(0, 8)}…) está ligada a uma chave ML-DSA-65 (FIPS 204) pelo selo da Gênese 0; Ed25519 e ML-DSA-65 conferidos neste navegador.`
        : 'O selo pós-quântico não confere com a chave do autor.', mesma);
      if (mesma) {
        selo = seloPq;
        const chip = document.createElement('span'); chip.textContent = 'ML-DSA-65 · selo pós-quântico';
        if (![...document.querySelectorAll('.features span')].some(item => item.textContent === chip.textContent)) $('.features')?.append(chip);
      }
    } catch (error) { nativeRow(error.message, false); }
    $('#native-detail').textContent = JSON.stringify({
      autor: resultado.evento.remetente, cartorio: resultado.evento.destino, nota: resultado.evento.memo,
      evento: registro.evento.id, fechamento: registro.fechamento.sequencia, certificado: resultado.certificadoId,
      validadores: resultado.assinantes, genese: registro.rede.genesisId, sha256DoComprovante: otsSha256,
      sha256DoRegistro: registroSha256, blocoBitcoin: anchored?.height ?? null,
      seloPosQuantico: selo ? { sha3_512: selo.hash, identidade: selo.post_quantum_identity.fingerprint } : null,
    }, null, 2);
    if (!resultado.ok || !anchored || !selo) throw Error('Um passo do registro não confere. Veja a lista abaixo.');
    $('#native-title').textContent = 'Confirmado na rede Konaet';
    $('#native-message').textContent = `A chave do endereço ${resultado.evento.remetente.slice(0, 9)}… assinou a autoria, ${resultado.assinantes.length} de ${registro.rede.validadores.length} validadores certificaram o fechamento ${registro.fechamento.sequencia} o registro está ancorado no bloco ${anchored.height} do Bitcoin e a chave do autor tem selo pós-quântico ML-DSA-65. Cada passo foi refeito neste navegador.`;
  } catch (error) {
    panel.dataset.state = 'error';
    $('#native-title').textContent = 'Não foi possível confirmar';
    $('#native-message').textContent = error.message;
  } finally { $('#native-verify').disabled = false; }
}

$('#verify').addEventListener('click', verify);
$('#native-verify').addEventListener('click', verifyNative);
$('#file').addEventListener('change', compare);
verify();
verifyNative();
