'use strict';

// Estado da conversão visto por um nó: Bitcoin guardado, abertura, lotes e saldos.
// Usado pelo validador local da rede de teste e pelo validador de operador independente.

const { RESERVE_ADDRESS } = require('./SovereignGenesis');

const ADDRESS = /^(v7[a-z2-7]{32}|vq[a-z2-7]{52})$/;
const HASH = /^[0-9a-f]{64}$/;

/**
 * Taxa da gênese. Na janela proporcional, o preço do SND sai de quanto BTC foi queimado:
 * sats por SND = sats da janela ÷ SND da reserva. Antes de fechar, é o preço parcial.
 */
function rateStatus(params, conversion, relay) {
  const rate = params.rate;
  if (rate.model !== 'window') return { model: rate.model, sndAtomicPerBtc: rate.sndAtomicPerBtc };
  const windowSats = conversion.windowSats;
  const reserveSnd = BigInt(params.reserveAtomic) / 1_000_000_000n;
  const claimable = relay.best.height - params.relayWindow > rate.endHeight;
  // sats por SND com 8 casas: (sats × 10^8) ÷ SND, em texto, sem perder precisão.
  const scaled = reserveSnd > 0n ? (windowSats * 100_000_000n) / reserveSnd : 0n;
  return { model: 'window', startHeight: rate.startHeight, endHeight: rate.endHeight, windowSats: windowSats.toString(),
    open: relay.best.height <= rate.endHeight, claimable,
    satsPerSnd: `${scaled / 100_000_000n}.${(scaled % 100_000_000n).toString().padStart(8, '0')}` };
}

function conversionStatus(node, { addresses = [], hashes = [] } = {}) {
  const state = node.ledger.getState();
  const conversion = state.conversion;
  if (!conversion) throw Object.assign(new Error('BTC_CONVERSION_NOT_ACTIVE'), { code: 'BTC_CONVERSION_NOT_ACTIVE' });
  if (addresses.length > 16 || hashes.length > 16) throw Object.assign(new Error('TOO_MANY_QUERIES'), { code: 'TOO_MANY_QUERIES' });
  if (!addresses.every((row) => ADDRESS.test(row)) || !hashes.every((row) => HASH.test(row))) {
    throw Object.assign(new Error('INVALID_QUERY'), { code: 'INVALID_QUERY' });
  }
  const relay = conversion.relay;
  const snapshot = conversion.snapshot();
  const recent = [];
  for (let height = relay.best.height; height >= Math.max(0, relay.best.height - 11); height -= 1) {
    const entry = relay.bestAt(height);
    if (!entry) break;
    recent.push({ height, hash: entry.hash });
  }
  return {
    validatorId: node.validatorId, sequence: node.ledger.sequence.toString(10), root: node.ledger.root,
    peers: node.transport.status().peers.length, paramsHash: conversion.paramsHash, networkTag: conversion.networkTag,
    opened: conversion.opened, opening: snapshot.opening ?? null, lots: snapshot.lots,
    rate: rateStatus(node.genesis.conversion, conversion, relay),
    bitcoin: { network: relay.network, best: { height: relay.best.height, hash: relay.best.hash }, recent,
      confirmations: Object.fromEntries(hashes.map((hash) => [hash, relay.confirmations(hash)])) },
    reserveAtomic: state.getBalance(RESERVE_ADDRESS).toString(),
    accounts: addresses.map((address) => ({ address, sndAtomic: state.balanceOf(address).toString(),
      kobtcSats: conversion.kobtcBalance(address).toString(), nonce: address.startsWith('v7') ? state.getNonce(address).toString() : null })),
  };
}

module.exports = { conversionStatus };
