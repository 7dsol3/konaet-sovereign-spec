'use strict';

// Ferramentas de teste: cabeçalhos e transações do Bitcoin no perfil regtest
// (dificuldade mínima), para exercitar a conversão sem BTC de verdade.

const { createHash, randomBytes } = require('node:crypto');
const spv = require('../../src/bitcoinSpv');

const sha256d = (b) => createHash('sha256').update(createHash('sha256').update(b).digest()).digest();
const REGTEST_BITS = 0x207fffff;

function headerBytes({ prevHash, merkleRoot, time, bits = REGTEST_BITS, version = 0x20000000, nonce = 0 }) {
  const out = Buffer.alloc(80);
  out.writeInt32LE(version, 0);
  Buffer.from(prevHash, 'hex').reverse().copy(out, 4);
  Buffer.from(merkleRoot, 'hex').reverse().copy(out, 36);
  out.writeUInt32LE(time, 68);
  out.writeUInt32LE(bits >>> 0, 72);
  out.writeUInt32LE(nonce >>> 0, 76);
  return out;
}

/** Acha um nonce que cumpre o alvo do cabeçalho (rápido no regtest). */
function mine(fields) {
  const target = spv.targetFromBits(fields.bits ?? REGTEST_BITS);
  for (let nonce = 0; nonce < 1_000_000; nonce += 1) {
    const bytes = headerBytes({ ...fields, nonce });
    if (BigInt(`0x${Buffer.from(sha256d(bytes)).reverse().toString('hex')}`) <= target) return bytes.toString('hex');
  }
  throw new Error('could not mine');
}

/** Cabeçalho que NÃO cumpre o alvo (para testar a recusa). */
function unmined(fields) {
  const target = spv.targetFromBits(fields.bits ?? REGTEST_BITS);
  for (let nonce = 0; nonce < 1_000_000; nonce += 1) {
    const bytes = headerBytes({ ...fields, nonce });
    if (BigInt(`0x${Buffer.from(sha256d(bytes)).reverse().toString('hex')}`) > target) return bytes.toString('hex');
  }
  throw new Error('could not fail');
}

function varint(n) { return n < 0xfd ? Buffer.from([n]) : Buffer.from([0xfd, n & 0xff, n >> 8]); }

/** Transação sem testemunha com as saídas pedidas ({ value: bigint, script: Buffer }). */
function transaction(outputs, { coinbase = false, prevTxid = randomBytes(32).toString('hex') } = {}) {
  const input = coinbase
    ? Buffer.concat([Buffer.alloc(32), Buffer.from('ffffffff', 'hex'), varint(4), Buffer.from('03010203', 'hex'), Buffer.from('ffffffff', 'hex')])
    : Buffer.concat([Buffer.from(prevTxid, 'hex').reverse(), Buffer.alloc(4), varint(0), Buffer.from('ffffffff', 'hex')]);
  const outs = outputs.map(({ value, script }) => {
    const amount = Buffer.alloc(8); amount.writeBigUInt64LE(value);
    return Buffer.concat([amount, varint(script.length), script]);
  });
  return Buffer.concat([Buffer.from('02000000', 'hex'), varint(1), input, varint(outs.length), ...outs, Buffer.alloc(4)]).toString('hex');
}

const p2wpkh = () => Buffer.concat([Buffer.from([0x00, 0x14]), randomBytes(20)]);

/** Raiz Merkle e ramo de cada transação de um bloco (hashes em formato de exibição). */
function merkle(txids) {
  let level = txids.map((id) => Buffer.from(id, 'hex').reverse());
  const branches = txids.map(() => []);
  let positions = txids.map((_, i) => i);
  while (level.length > 1) {
    if (level.length % 2 === 1) level.push(level[level.length - 1]);
    positions = positions.map((pos, i) => {
      const sibling = level[pos ^ 1];
      branches[i].push(Buffer.from(sibling).reverse().toString('hex'));
      return pos >> 1;
    });
    const next = [];
    for (let i = 0; i < level.length; i += 2) next.push(sha256d(Buffer.concat([level[i], level[i + 1]])));
    level = next;
  }
  return { root: Buffer.from(level[0]).reverse().toString('hex'), branches };
}

/** Cadeia regtest: guarda os cabeçalhos e monta blocos com as transações pedidas. */
class RegtestChain {
  constructor({ height = 1000, time = 1_800_000_000 } = {}) {
    this.previousTimes = Array.from({ length: 10 }, (_, i) => time - 6000 + i * 600);
    this.blocks = [];
    const checkpoint = this.#block({ prevHash: '00'.repeat(32), time, txs: [transaction([{ value: 50n, script: p2wpkh() }], { coinbase: true })] });
    checkpoint.height = height;
    this.checkpoint = { height, header: checkpoint.header, periodStartTime: time - 6000, previousTimes: [...this.previousTimes] };
  }

  #block({ prevHash, time, txs }) {
    const txids = txs.map((hex) => spv.parseTransaction(hex).txid);
    const tree = merkle(txids);
    const header = mine({ prevHash, merkleRoot: tree.root, time });
    const block = { header, hash: spv.parseHeader(header).hash, time, txs, txids, branches: tree.branches };
    this.blocks.push(block);
    return block;
  }

  get tip() { return this.blocks[this.blocks.length - 1]; }

  /** Minera um bloco depois do topo (ou de outro bloco, para criar galhos). */
  next({ txs = [], parent = this.tip } = {}) {
    const coinbase = transaction([{ value: 50n, script: p2wpkh() }], { coinbase: true });
    const block = this.#block({ prevHash: parent.hash, time: parent.time + 600, txs: [coinbase, ...txs] });
    block.height = parent.height + 1;
    return block;
  }

  /** Prova de uma transação de um bloco. */
  proof(block, index) { return { tx: block.txs[index], blockHash: block.hash, branch: block.branches[index], index }; }
}

const OTS_MAGIC = Buffer.concat([Buffer.from([0x00]), Buffer.from('OpenTimestamps'), Buffer.from([0x00, 0x00]),
  Buffer.from('Proof'), Buffer.from([0x00, 0xbf, 0x89, 0xe2, 0xe8, 0x84, 0xe8, 0x92, 0x94])]);

/** Transação que carrega o hash de um arquivo numa saída OP_RETURN, como um calendário faria. */
function stampTransaction(digest) {
  return transaction([{ value: 0n, script: Buffer.concat([Buffer.from([0x6a, 0x20]), digest]) }, { value: 1000n, script: p2wpkh() }]);
}

/** Prova .ots do arquivo: do hash até a raiz Merkle do bloco, com a atestação do Bitcoin na altura dada. */
function otsProof({ digest, txHex, branch, index, height }) {
  const tx = Buffer.from(txHex, 'hex');
  const at = tx.indexOf(digest);
  const parts = [OTS_MAGIC, Buffer.from([0x01, 0x08]), digest];
  const op = (tag, data) => parts.push(Buffer.from([tag]), ...(data ? [varint(data.length), data] : []));
  op(0xf1, tx.subarray(0, at)); op(0xf0, tx.subarray(at + digest.length)); op(0x08); op(0x08);
  let position = index;
  for (const sibling of branch) {
    const other = Buffer.from(sibling, 'hex').reverse();
    op(position % 2 === 1 ? 0xf1 : 0xf0, other); op(0x08); op(0x08);
    position = Math.floor(position / 2);
  }
  const payload = []; let value = height;
  do { let byte = value & 0x7f; value = Math.floor(value / 128); if (value) byte |= 0x80; payload.push(byte); } while (value);
  parts.push(Buffer.from([0x00]), Buffer.from('0588960d73d71901', 'hex'), varint(payload.length), Buffer.from(payload));
  return Buffer.concat(parts).toString('hex');
}

module.exports = Object.freeze({ REGTEST_BITS, mine, unmined, headerBytes, transaction, p2wpkh, merkle, stampTransaction, otsProof, RegtestChain });
