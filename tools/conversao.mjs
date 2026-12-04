// Ferramenta da conversão BTC -> KoBTC -> SND (CONVERSAO-BTC.md). Não assina, não envia
// nada e não toca em chaves: só monta bytes a partir da gênese v10 para conferência.
//
//   node tools/conversao.mjs abertura <genesis.json> <saida.json>
//       grava o arquivo de abertura, que o fundador carimba no OpenTimestamps
//   node tools/conversao.mjs saida <genesis.json> <endereco-v7>
//       mostra o script OP_RETURN da saída KNTC para esse destino
//
// Copyright 2026 Adilson Oliveira / 7dsol3. BUSL-1.1, see LICENSE.

import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { validateGenesis, stateFromGenesis } = require('../chain/network/sovereign');
const conv = require('../chain/vlock7sin-js/src/btcConversion');

function registryFrom(file) {
  if (!file || fs.statSync(file).size > 4 * 1024 * 1024) throw new Error('GENESIS_FILE_REQUIRED');
  const genesis = validateGenesis(JSON.parse(fs.readFileSync(file, 'utf8')));
  const registry = stateFromGenesis(genesis).conversion;
  if (!registry) throw new Error('V10_GENESIS_REQUIRED');
  return { genesis, registry };
}

try {
  const [command, genesisFile, target] = process.argv.slice(2);
  if (command === 'abertura') {
    if (!target) throw new Error('OUTPUT_FILE_REQUIRED');
    if (fs.existsSync(target)) throw new Error('OUTPUT_FILE_EXISTS');
    const { genesis, registry } = registryFrom(genesisFile);
    fs.writeFileSync(target, conv.openingFile(registry.paramsHash), { flag: 'wx' });
    console.log(JSON.stringify({ genesisId: genesis.genesisId, paramsHash: registry.paramsHash, arquivo: target,
      proximo: 'Carimbe este arquivo no OpenTimestamps. Com 6 confirmacoes no Bitcoin, envie a prova .ots no ato de abertura.' }, null, 2));
  } else if (command === 'saida') {
    const { registry } = registryFrom(genesisFile);
    // A Conta Merkle (vq...) ainda não está no consenso: uma saída para ela não converteria.
    if (!/^v7[a-z2-7]{32}$/.test(target ?? '')) throw Object.assign(new Error('destination must be a v7 address'), { code: 'DESTINATION_UNSUPPORTED' });
    const payload = conv.encodePayload({ networkTag: registry.networkTag, destination: target });
    const p = registry.params;
    console.log(JSON.stringify({
      destino: target,
      rede: registry.networkTag,
      scriptOpReturn: conv.outputScript(payload).toString('hex'),
      minimoSatoshis: p.minimumSats,
      confirmacoes: p.confirmations,
      taxa: p.rate,
      aviso: 'O BTC enviado nesta saida deixa de existir no Bitcoin e nao pode ser recuperado por ninguem. Voce recebe KoBTC, um recibo sem resgate, e SND conforme a genese. O SND pode valer zero.',
    }, null, 2));
  } else {
    throw new Error('USE: abertura <genesis.json> <saida.json> | saida <genesis.json> <endereco-v7>');
  }
} catch (error) {
  console.error(`RECUSADO ${error.code ?? ''} ${error.message}`.trim());
  process.exitCode = 1;
}
