// Bitcoin de mentira para os testes da conversão: cadeia regtest de verdade (cabeçalhos com prova
// de trabalho mínima), mempool, moedas por endereço, status de transações e provas Merkle, no
// mesmo formato que o mempool.space devolve.

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const btc = require('../tools/kobtc/bitcoin.cjs');
const spv = require('../chain/vlock7sin-js/src/bitcoinSpv');
const R = require('../chain/vlock7sin-js/tests/helpers/bitcoinRegtest');

/** Bitcoin de mentira para o fluxo completo: cadeia regtest, mempool, moedas e provas Merkle. */
export class FakeBitcoin {
  constructor() {
    this.chain = new R.RegtestChain();
    this.byHeight = new Map([[this.chain.checkpoint.height, this.chain.blocks[0]]]);
    this.mempool = []; this.txs = new Map(); this.coins = new Map(); this.sent = [];
  }

  accept(hex) {
    const tx = spv.parseTransaction(hex);
    for (const input of tx.inputs) this.coins.delete(`${input.prevTxid}:${input.prevVout}`);
    for (const output of tx.outputs) if (output.script[0] !== 0x6a) this.coins.set(`${tx.txid}:${output.index}`, { txid: tx.txid, vout: output.index, value: output.value, script: output.script.toString('hex'), confirmed: false });
    this.mempool.push(hex); this.txs.set(tx.txid, { hex, block: null, index: null });
    return tx.txid;
  }

  fund(script, value) { return this.accept(R.transaction([{ value, script }])); }

  mine(count = 1) {
    for (let i = 0; i < count; i += 1) {
      const txs = this.mempool.splice(0);
      const block = this.chain.next({ txs });
      this.byHeight.set(block.height, block);
      block.txids.forEach((txid, index) => { const row = this.txs.get(txid); if (row) { row.block = block; row.index = index; } });
      for (const coin of this.coins.values()) if (this.txs.get(coin.txid)?.block) coin.confirmed = true;
    }
  }

  async tipHeight() { return this.chain.tip.height; }

  async headers(from, to) {
    const out = [];
    for (let height = from; height <= to; height += 1) {
      const block = this.byHeight.get(height); const h = spv.parseHeader(block.header);
      out.push({ height, hash: h.hash, prevHash: h.prevHash, time: h.time, header: block.header });
    }
    return out;
  }

  async checkpoint() { return this.chain.checkpoint; }

  async utxos(address) {
    const script = btc.scriptForAddress(address).toString('hex');
    return [...this.coins.values()].filter((coin) => coin.script === script).map(({ script: _, ...coin }) => coin);
  }

  async txHex(txid) { return this.txs.get(txid)?.hex ?? null; }

  async txStatus(txid) {
    const row = this.txs.get(txid);
    if (!row) return null;
    return row.block ? { confirmed: true, blockHash: row.block.hash, height: row.block.height } : { confirmed: false, blockHash: null, height: null };
  }

  async merkleProof(txid) { const row = this.txs.get(txid); return { index: row.index, branch: row.block.branches[row.index], height: row.block.height }; }

  async broadcast(tx) { this.sent.push(tx); this.accept(tx.hex); return { delivered: ['regtest'] }; }
}
