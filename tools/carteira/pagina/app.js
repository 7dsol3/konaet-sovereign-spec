'use strict';

const token = document.querySelector('meta[name="konaet-token"]').content;
const $ = (id) => document.getElementById(id);
const text = (id, value) => { $(id).textContent = value; };
const show = (id, visible) => { $(id).hidden = !visible; };
const messages = {
  WRONG_PASSWORD: 'Senha errada.', WEAK_PASSWORD: 'A senha precisa de pelo menos 10 caracteres.', LOCKED: 'Desbloqueie a carteira primeiro.',
  INSUFFICIENT_BALANCE: 'Saldo insuficiente.', AMOUNT_INVALID: 'Valor inválido (até 9 casas decimais).', DESTINATION_INVALID: 'Destino inválido: use v7… ou vq….',
  SAME_ACCOUNT: 'O destino é a sua própria conta.', TRANSACTION_REFUSED: 'A rede recusou o envio. Atualize e tente de novo.', GATEWAY_INVALID: 'O gateway precisa ser https.',
};

async function post(url, body) {
  const response = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Konaet-Token': token }, body: JSON.stringify(body ?? {}) });
  const data = await response.json();
  if (!response.ok || data.aceita === false) throw new Error(data.code || 'ERRO');
  return data;
}

function render(state) {
  text('connection', state.erro ? `Sem resposta do gateway: ${state.erro}` : state.rede ? `Rede ${state.rede.genesisId.slice(0, 12)}… · fechamento ${state.rede.sequence} · ${state.rede.validadores} validadores` : '');
  text('lock-state', state.desbloqueada ? 'desbloqueada' : 'bloqueada');
  show('setup-gateway', !state.gateway);
  show('setup-account', !!state.gateway && !state.conta);
  show('unlock', !!state.conta && !state.desbloqueada);
  show('account', !!state.conta);
  show('history-panel', !!state.conta);
  if (state.conta) {
    text('address', state.conta);
    text('snd', state.saldo ? `${state.saldo.snd} SND` : '—');
    text('kobtc', state.saldo ? `${BigInt(state.saldo.kobtcSats).toLocaleString('pt-BR')} sats` : '—');
    text('network', state.gateway);
    $('send-button').disabled = !state.desbloqueada;
  }
  show('convert', !!(state.conta && state.conversao));
  if (state.conversao) {
    text('convert-state', state.conversao.aberta
      ? `A conversão está aberta (${state.conversao.rede}). Inclua esta saída OP_RETURN, com o valor a queimar, numa transação da sua carteira de Bitcoin; depois peça a um operador para acompanhar o txid.`
      : 'A conversão ainda não abriu nesta rede. A saída abaixo só vale depois da abertura.');
    text('convert-script', state.conversao.script ?? '—');
  }
  const list = $('history');
  if (state.historico.length) list.replaceChildren(...state.historico.map((row) => {
    const item = document.createElement('div'); item.className = 'history-item';
    const strong = document.createElement('strong'); strong.textContent = `${row.valor} SND → ${row.para}`;
    const small = document.createElement('small'); small.className = 'state'; small.textContent = `${row.state} · ${row.at.slice(0, 16).replace('T', ' ')}`;
    const code = document.createElement('code'); code.textContent = row.txid;
    item.append(strong, small, code); return item;
  }));
}

async function refresh() {
  try { render(await (await fetch('/api/estado')).json()); } catch { text('connection', 'Sem resposta da carteira local.'); }
}

$('gateway-form').addEventListener('submit', async (event) => { event.preventDefault(); try { await post('/api/gateway', { url: $('gateway-url').value.trim() }); } catch (error) { text('connection', messages[error.message] ?? error.message); } refresh(); });
$('create-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if ($('create-password').value !== $('create-password-2').value) { text('connection', 'As duas senhas não são iguais.'); return; }
  try { await post('/api/criar', { senha: $('create-password').value }); $('create-password').value = ''; $('create-password-2').value = ''; } catch (error) { text('connection', messages[error.message] ?? error.message); }
  refresh();
});
$('unlock-form').addEventListener('submit', async (event) => { event.preventDefault(); try { await post('/api/desbloquear', { senha: $('unlock-password').value }); $('unlock-password').value = ''; } catch (error) { text('connection', messages[error.message] ?? error.message); } refresh(); });
$('lock').addEventListener('click', async () => { await post('/api/bloquear').catch(() => {}); refresh(); });
$('send-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  text('send-result', 'Assinando com Ed25519 + ML-DSA-65 e enviando…');
  try {
    const result = await post('/api/enviar', { para: $('to').value.trim(), valor: $('amount').value.trim(), memo: $('memo').value });
    text('send-result', `Enviado: ${result.transactionId}. Confirma em alguns segundos.`); $('amount').value = '';
  } catch (error) { text('send-result', messages[error.message] ?? `Recusado: ${error.message}`); }
  setTimeout(refresh, 1500);
});
refresh();
setInterval(refresh, 8000);
