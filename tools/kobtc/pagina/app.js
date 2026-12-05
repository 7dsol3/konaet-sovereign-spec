'use strict';

const token = document.querySelector('meta[name="konaet-token"]').content;
const $ = (id) => document.getElementById(id);
let last = null;

function snd(atomic) {
  const value = BigInt(atomic ?? '0');
  const whole = value / 1000000000n; const frac = (value % 1000000000n).toString().padStart(9, '0').replace(/0+$/, '');
  return `${whole.toLocaleString('pt-BR')}${frac ? ',' + frac : ''} SND`;
}
function sats(value) {
  const n = BigInt(value ?? '0');
  const btc = `${n / 100000000n},${(n % 100000000n).toString().padStart(8, '0')}`;
  return `${n.toLocaleString('pt-BR')} sats (${btc} BTC de teste)`;
}
function text(element, value) { element.textContent = value; }
function el(tag, className, content) { const node = document.createElement(tag); if (className) node.className = className; if (content !== undefined) node.textContent = content; return node; }

async function post(url, body) {
  const response = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Konaet-Token': token }, body: JSON.stringify(body ?? {}) });
  const data = await response.json();
  if (!response.ok || data.accepted === false) throw new Error(data.code || 'ERRO');
  return data;
}

const messages = {
  OPENING_REQUIRED: 'A rede ainda não abriu. Espere o carimbo de abertura confirmar.',
  INSUFFICIENT_FUNDS: 'A carteira de teste não tem BTC suficiente para isso e a taxa.',
  CONVERSION_BELOW_MINIMUM: 'Abaixo do mínimo da conversão.',
  DESTINATION_INVALID: 'Destino inválido: use um endereço v7… ou vq….',
  BROADCAST_FAILED: 'Nenhum nó da signet respondeu. Confira a internet e tente de novo.',
  NO_PEERS: 'Não achei nós da signet (DNS). Confira a internet e tente de novo.',
  INVALID_TXID: 'txid inválido.',
};

function render(state) {
  last = state;
  text($('connection'), state.lastError ? `Aviso: ${state.lastError}` : 'Validadores ligados. Atualiza sozinho a cada poucos segundos.');
  $('connection').className = state.lastError ? 'state bad' : '';
  text($('heights'), `${state.bitcoin.stored.height} / ${state.bitcoin.sourceTip ?? '…'}`);
  text($('sequence'), state.network.sequence);
  text($('converged'), state.network.converged ? '4 de 4' : 'sincronizando');
  text($('conf-text'), String(state.params.confirmations));
  text($('minimum'), state.params.minimumSats);
  text($('wallet-address'), state.wallet.address);
  text($('wallet-taproot'), state.wallet.taprootAddress);
  text($('wallet-confirmed'), sats(state.wallet.confirmedSats));
  text($('wallet-pending'), sats(state.wallet.pendingSats));
  const faucets = $('faucets'); faucets.replaceChildren(el('span', '', 'Torneiras de BTC de teste: '));
  for (const url of state.wallet.faucets) { const a = el('a', '', url.replace('https://', '')); a.href = url; a.target = '_blank'; a.rel = 'noopener'; faucets.append(a); }
  text($('account-address'), state.account.address);
  text($('account-snd'), snd(state.account.sndAtomic));
  text($('account-kobtc'), sats(state.account.kobtcSats));
  text($('reserve'), snd(state.reserveAtomic));
  text($('external-script'), state.externalOutput.script);
  if (!$('destination').value) $('destination').value = state.account.address;
  text($('opening-text'), state.opened ? `Aberta no bloco ${state.opening.block?.height}` : `Carimbo: ${state.opening.state}`);
  const funded = BigInt(state.wallet.confirmedSats) + BigInt(state.wallet.pendingSats) > 0n || state.opened || state.opening.record;
  const converted = BigInt(state.account.kobtcSats) > 0n;
  const steps = [funded, state.opened, state.conversions.length > 0, converted];
  steps.forEach((done, i) => { $(`step-${i + 1}`).className = `step${done ? ' done' : (steps.slice(0, i).every(Boolean) ? ' now' : '')}`; });
  $('convert-button').disabled = !state.opened;
  updatePreview();

  const list = $('conversions');
  if (state.conversions.length === 0) list.replaceChildren(el('p', 'muted', 'Nenhuma conversão ainda.'));
  else list.replaceChildren(...state.conversions.map((row) => {
    const item = el('div', 'history-item');
    item.append(el('strong', '', row.sats ? sats(row.sats) : 'transação externa'), el('small', row.state === 'recusada' ? 'state bad' : 'state', row.state + (row.error ? ` · ${row.error}` : '')), el('code', '', `${row.txid}${row.destination ? ' → ' + row.destination : ''}`));
    return item;
  }));
  const lots = $('lots');
  if (state.lots.length === 0) lots.replaceChildren(el('p', 'muted', 'Nenhum lote ainda.'));
  else lots.replaceChildren(...state.lots.map((lot) => {
    const item = el('div', 'history-item');
    item.append(el('strong', '', `${sats(lot.sats)} → ${snd(lot.sndAtomic)}`), el('small', 'state', `bloco ${lot.height}`), el('code', '', `${lot.outpoint} → ${lot.destination}`));
    return item;
  }));
  $('validators').replaceChildren(...state.network.validators.map((row) => {
    const card = el('div', 'validator'); card.append(el('strong', '', row.id), el('p', row.online ? 'good' : '', row.online ? `fechamento ${row.sequence} · ${row.peers} pares` : 'fora do ar'));
    return card;
  }));
  text($('root'), state.network.root);
  $('log').replaceChildren(...state.log.map((line) => el('div', '', `${line.at.slice(11, 19)}  ${line.text}`)));
  text($('footer'), `Konaet ${state.version} · KoBTC na ${state.params.bitcoinNetwork} · Bitcoin observado desde o bloco ${state.params.checkpointHeight} · os dados ficam neste PC e voltam ao reabrir.`);
}

function updatePreview() {
  if (!last) return;
  const raw = $('sats').value.trim();
  if (!/^[1-9][0-9]{0,15}$/.test(raw)) { text($('preview'), 'Digite a quantidade em sats.'); return; }
  const amount = BigInt(raw);
  text($('preview'), `Vira ${sats(amount)} em KoBTC e ${snd(amount * BigInt(last.params.sndAtomicPerSat))} na conta de destino, depois de ${last.params.confirmations} confirmações.`);
}

async function refresh() {
  try { render(await (await fetch('/api/estado')).json()); }
  catch { text($('connection'), 'Sem resposta do KoBTC local. A janela do programa está aberta?'); }
}

$('sats').addEventListener('input', updatePreview);
$('convert').addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = $('convert-button'); button.disabled = true;
  text($('convert-result'), 'Assinando e entregando aos nós da signet…');
  try {
    const result = await post('/api/converter', { sats: $('sats').value.trim(), destination: $('destination').value.trim() });
    text($('convert-result'), `Enviada: ${result.txid} (taxa ${result.fee} sats, entregue a ${result.delivered} nós). Agora é esperar as confirmações.`);
  } catch (error) { text($('convert-result'), messages[error.message] ?? `Recusada: ${error.message}`); }
  finally { await refresh(); }
});
$('follow').addEventListener('submit', async (event) => {
  event.preventDefault();
  try { await post('/api/acompanhar', { txid: $('txid').value.trim() }); text($('follow-result'), 'A rede vai acompanhar essa transação.'); $('txid').value = ''; }
  catch (error) { text($('follow-result'), messages[error.message] ?? error.message); }
  await refresh();
});
$('refresh').addEventListener('click', async () => { await post('/api/atualizar').catch(() => {}); setTimeout(refresh, 1500); });
$('shutdown').addEventListener('click', async () => {
  if (!confirm('Encerrar o KoBTC? Os dados continuam salvos neste PC.')) return;
  await post('/api/encerrar').catch(() => {}); text($('connection'), 'Encerrado. Pode fechar esta aba.');
});
refresh();
setInterval(refresh, 5000);
