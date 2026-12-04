import { conferirGenese0 } from './genese-0.mjs';
import { readProof, expectedMerkleRoot, sha256Hex } from './autoria-ots.mjs';
import { conferirSeloPq } from './genese-0-pq.mjs';

const GENESE = 'autoria/genesis-0.json';
const GENESE_OTS = 'autoria/genesis-0.json.ots';
const AUTORIA = 'autoria/registro-konaet.json';
const SELO_PQ = 'autoria/genesis-0-pq.json';
const SELO_PQ_OTS = 'autoria/genesis-0-pq.json.ots';
const EXPLORERS = ['https://blockstream.info/api', 'https://mempool.space/api'];
const $ = selector => document.querySelector(selector);
const brasilia = new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', dateStyle: 'short', timeStyle: 'medium' });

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
  throw Error('Os exploradores de blocos (blockstream.info e mempool.space) não responderam. Tente de novo em instantes.', { cause: last });
}

function row(text, state, list = '#g-steps') {
  const item = document.createElement('li');
  item.dataset.state = state === true ? 'ok' : state === false ? 'error' : state;
  item.textContent = text;
  $(list).append(item);
}

/** Carimbo do OpenTimestamps: confirmado quando já tem bloco do Bitcoin; antes disso, aguardando. */
async function carimbo(bytes, otsBytes, esperado = Number(document.querySelector('#g-anchor')?.textContent)) {
  const proof = await readProof(otsBytes);
  if (proof.fileDigest !== await sha256Hex(bytes)) return { state: false, text: 'O comprovante .ots não é deste arquivo.' };
  const points = proof.attestations.filter(item => item.kind === 'bitcoin').sort((a, b) => a.height - b.height);
  const pending = proof.attestations.filter(item => item.kind === 'pending').map(item => new URL(item.uri).host);
  if (!points.length) {
    return { state: 'wait', pending, text: `Carimbo enviado a ${pending.length} calendários do OpenTimestamps; a confirmação no Bitcoin aparece aqui assim que entrar num bloco.` };
  }
  let first = null;
  for (const point of points) {
    const found = await block(point.height);
    if (found.merkleRoot !== expectedMerkleRoot(point)) return { state: false, text: `O bloco ${point.height} não confere com o comprovante.` };
    first ??= { height: point.height, time: found.time, source: found.source };
  }
  if (esperado && first.height !== esperado) return { state: false, text: `O comprovante aponta o bloco ${first.height}, não o ${esperado} desta página.` };
  return { state: true, first, text: `Gravado no Bitcoin: o arquivo já existia no bloco ${first.height} (${brasilia.format(new Date(first.time * 1000))}); ${points.length} de ${points.length} blocos conferidos (${first.source}).` };
}

/** Selo pós-quântico: Ed25519 + ML-DSA-65 sobre o hash da Gênese 0, datado pelo Bitcoin. */
async function verifyPq(registro) {
  const panel = $('.pq-check'); panel.dataset.state = 'ok'; $('#pq-steps').replaceChildren();
  try {
    const resposta = await fetch(SELO_PQ);
    if (resposta.status === 404) {
      $('#pq-title').textContent = 'Ainda não publicado';
      $('#pq-message').textContent = 'O fundador ainda não publicou o selo pós-quântico. A Gênese 0 acima continua conferida.';
      return;
    }
    if (!resposta.ok) throw Error('Não foi possível baixar o selo pós-quântico.');
    const bytes = new Uint8Array(await resposta.arrayBuffer());
    const selo = JSON.parse(new TextDecoder().decode(bytes));
    const resultado = await conferirSeloPq(selo, registro);
    for (const passo of resultado.passos) row(passo.texto, passo.ok, '#pq-steps');
    let blocoOk = false;
    try {
      const bloco = await block(selo.bitcoin_not_before.height);
      blocoOk = bloco.hash === selo.bitcoin_not_before.hash && Date.parse(selo.created_at) / 1000 >= bloco.time;
      row(blocoOk ? `Não antes de: o selo cita o hash do bloco ${selo.bitcoin_not_before.height} do Bitcoin, que ninguém conhecia antes de ele existir.`
        : `O bloco ${selo.bitcoin_not_before.height} do Bitcoin não confere com o selo.`, blocoOk, '#pq-steps');
    } catch (error) { row(error.message, false, '#pq-steps'); }
    const otsResposta = await fetch(SELO_PQ_OTS);
    const carimboPq = otsResposta.ok ? await carimbo(bytes, new Uint8Array(await otsResposta.arrayBuffer()), null)
      : { state: 'wait', text: 'O comprovante .ots do selo aparece aqui quando o Bitcoin confirmar.' };
    row(carimboPq.text, carimboPq.state, '#pq-steps');
    $('#pq-actions').hidden = false;
    if (!resultado.ok || !blocoOk || carimboPq.state === false) throw Error('Um passo do selo não confere. Veja a lista abaixo.');
    const chip = document.createElement('span'); chip.textContent = 'ML-DSA-65 · selo pós-quântico';
    if (![...document.querySelectorAll('.features span')].some(item => item.textContent === chip.textContent)) $('.features').append(chip);
    $('#pq-title').textContent = carimboPq.state === true ? 'Selado' : 'Selado · carimbo a caminho';
    $('#pq-message').textContent = 'A mesma chave Ed25519 da Gênese 0 e a chave ML-DSA-65 do fundador assinaram juntas o hash da Gênese 0. As duas assinaturas foram refeitas neste navegador.';
  } catch (error) {
    panel.dataset.state = 'error';
    $('#pq-title').textContent = 'Não foi possível confirmar o selo';
    $('#pq-message').textContent = error.message;
  }
}

async function verify() {
  $('#g-verify').disabled = true; $('#g-steps').replaceChildren();
  const panel = $('.genesis-check'); panel.dataset.state = 'ok';
  $('#g-title').textContent = 'Conferindo…';
  $('#g-message').textContent = 'Refazendo o hash, a assinatura e consultando o Bitcoin.';
  try {
    const [geneseResponse, otsResponse, autoriaResponse] = await Promise.all([fetch(GENESE), fetch(GENESE_OTS), fetch(AUTORIA)]);
    if (!geneseResponse.ok || !otsResponse.ok || !autoriaResponse.ok) throw Error('Não foi possível baixar a Gênese 0.');
    const bytes = new Uint8Array(await geneseResponse.arrayBuffer());
    const registro = JSON.parse(new TextDecoder().decode(bytes));
    if (registro.hash !== $('#g-hash').textContent.trim() || registro.founder?.address !== $('#g-founder').textContent.trim()) {
      throw Error('O arquivo baixado não é a Gênese 0 desta página.');
    }
    verifyPq(registro);
    const autoria = await autoriaResponse.json();
    let bitcoin = null, erroBitcoin = null;
    try { bitcoin = await block(registro.bitcoin_not_before.height); } catch (error) { erroBitcoin = error; }
    const resultado = await conferirGenese0(registro, { chaveDaAutoria: autoria.autor?.chavePublica, blocoBitcoin: bitcoin });
    for (const passo of resultado.passos) row(passo.texto, passo.ok);
    if (erroBitcoin) row(erroBitcoin.message, false);
    const selo = await carimbo(bytes, new Uint8Array(await otsResponse.arrayBuffer()));
    row(selo.text, selo.state);
    $('#g-detail').textContent = JSON.stringify({
      sha3_512: resultado.hash, fundador: registro.founder.address, chavePublica: registro.founder.public_key,
      assinadoEm: registro.created_at, naoAntesDe: { bloco: registro.bitcoin_not_before.height, hash: registro.bitcoin_not_before.hash,
        minerado: bitcoin ? new Date(bitcoin.time * 1000).toISOString() : null, fonte: bitcoin?.source ?? null },
      sha256DoArquivo: await sha256Hex(bytes), carimbo: selo.first ? { bloco: selo.first.height } : { calendarios: selo.pending ?? [] },
    }, null, 2);
    if (!resultado.ok || erroBitcoin || selo.state === false) throw Error('Um passo não confere. Veja a lista abaixo.');
    $('#g-title').textContent = selo.state === true ? 'Confirmado' : 'Confirmado · carimbo a caminho';
    $('#g-message').textContent = selo.state === true
      ? `O texto, o SHA3-512 e a assinatura do fundador conferem. A Gênese 0 foi escrita entre os blocos ${registro.bitcoin_not_before.height} e ${selo.first.height} do Bitcoin. Cada passo foi refeito neste navegador.`
      : `O texto, o SHA3-512 e a assinatura do fundador conferem, e a Gênese 0 não foi escrita antes do bloco ${registro.bitcoin_not_before.height} do Bitcoin. Cada passo foi refeito neste navegador.`;
  } catch (error) {
    panel.dataset.state = 'error';
    $('#g-title').textContent = 'Não foi possível confirmar';
    $('#g-message').textContent = error.message;
  } finally { $('#g-verify').disabled = false; }
}

$('#g-verify').addEventListener('click', verify);
verify();
