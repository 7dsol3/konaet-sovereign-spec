import { compileKoPolicy, executeKoPolicy } from './policy-runtime.mjs';
const $ = selector => document.querySelector(selector);
let policy = null;
const contexts = {};
function show(title, message, failed = false) {
  $('#result-title').textContent = title; $('#message').textContent = message;
  $('.receipt-panel').dataset.state = failed ? 'error' : 'ok';
}
async function load(file) {
  const response = await fetch('examples/' + file);
  if (!response.ok) throw Error('Não foi possível carregar ' + file + '.');
  return response.text();
}
function reset() { policy = null; $('#run').disabled = true; $('#badge').textContent = 'Aguardando política'; $('#badge').classList.remove('ready'); }
function compile() {
  try {
    policy = compileKoPolicy($('#source').value.replace(/\r\n/g, '\n'));
    $('#program').textContent = policy.programSha256.slice(0, 12) + '…';
    $('#receipt').textContent = JSON.stringify(policy, null, 2);
    $('#badge').textContent = (policy.program.metadata.symbol ?? 'Política') + ' · pronta'; $('#badge').classList.add('ready'); $('#run').disabled = false;
    show('Política compilada', policy.program.rules.length + ' regra(s). Programa ' + policy.programSha256 + '.');
  } catch (error) { reset(); show('Fonte recusado', (error.code || 'ERRO') + ': ' + error.message, true); }
}
function run() {
  if (!policy) return;
  const phase = $('#phase').value, rules = policy.program.rules.filter(rule => rule.phase === phase);
  $('#rules').textContent = String(rules.length);
  try {
    const context = JSON.parse($('#context').value);
    if (!context || typeof context !== 'object' || Array.isArray(context)) throw Object.assign(Error('Use um objeto JSON.'), { code: 'KO_CONTEXT_INVALID' });
    executeKoPolicy(policy, phase, context);
    show('Regras aceitas', 'Todas as ' + rules.length + ' regra(s) da fase ' + phase + ' foram aceitas para este contexto.');
  } catch (error) { show('Regra recusada', (error.code || 'ERRO') + ': ' + error.message, true); }
}
$('#compile').addEventListener('click', compile);
$('#run').addEventListener('click', run);
$('#source').addEventListener('input', reset);
$('#phase').addEventListener('change', () => { $('#context').value = contexts[$('#phase').value] ?? '{}'; });
(async () => {
  try {
    $('#source').value = await load('SindraRuntime.ko');
    contexts.transfer = await load('ko-transfer-context.json'); contexts.closure = await load('ko-closure-context.json');
    $('#context').value = contexts.transfer; compile();
  } catch (error) { show('Exemplo indisponível', error.message, true); }
})();
