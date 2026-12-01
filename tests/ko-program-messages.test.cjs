'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { compileContract, deployContract, callContract, contractAddress, usesMessages, executeTransaction, PROFILE } = require('../chain/ko-program/runtime');
const { ContractEvent } = require('../chain/vlock7sin-js/src/contractEvent');
const { signDeployment } = require('../chain/ko-program/auth');
const root = path.resolve(__dirname, '..');
const alice = 'v7' + 'b'.repeat(32), mallory = 'v7' + 'e'.repeat(32);

function contract(name, body, header = '') { return `contract ${name} v1\nruntime: ${PROFILE}\n${header}\n${body}\nend\n`; }
// The vault pays before clearing the balance: the exact ordering of The DAO.
const vaultSource = contract('Vault', `
fn deposit(amount: u128) -> u128 {
  require amount > 0;
  set balances[caller] = balances[caller] + amount;
  return balances[caller];
}
fn withdraw() -> u128 {
  let amount: u128 = balances[caller];
  require amount > 0;
  send caller -> onWithdraw(amount);
  set balances[caller] = 0;
  return amount;
}
view fn balanceOf(account: address) -> u128 { return balances[account]; }`, 'mapping balances: address => u128;');
const attackerSource = reenter => contract('Attacker', `
fn prepare(vault: address, amount: u128) -> bool {
  set target = vault;
  send vault -> deposit(amount);
  return true;
}
fn attack() -> bool {
  send target -> withdraw();
  return true;
}
fn onWithdraw(amount: u128) -> u128 {
  set received = received + amount;
  ${reenter ? 'send target -> withdraw();' : ''}
  return received;
}`, 'storage target: address = caller;\nstorage received: u128 = 0;');

function world(...sources) {
  return sources.map((source, index) => {
    const artifact = compileContract(source);
    return { artifact, state: deployContract(artifact, { caller: alice, networkId: '77', salt: String(index) }).state };
  });
}
function run(contracts, target, method, args = [], caller = mallory, gasLimit = 100000) {
  const entry = contracts.find(item => contractAddress(item.state.contractId) === target);
  const result = executeTransaction(contracts, { caller, contract: target, method, args, expectedRevision: entry.state.revision, gasLimit });
  for (const state of result.states) contracts.find(item => item.state.contractId === state.contractId).state = state;
  return result;
}

test('The DAO ordering cannot drain: the callback runs only after the balance is cleared', () => {
  const contracts = world(vaultSource, attackerSource(true));
  const vault = contractAddress(contracts[0].state.contractId), attacker = contractAddress(contracts[1].state.contractId);
  run(contracts, attacker, 'prepare', [vault, '50']);
  assert.equal(contracts[0].state.mappings.balances[0].key, attacker);
  const before = JSON.stringify(contracts.map(item => item.state));
  assert.throws(() => run(contracts, attacker, 'attack'), { code: 'KO_REQUIRE_FAILED' });
  assert.equal(JSON.stringify(contracts.map(item => item.state)), before);
});

test('without re-entry the same withdrawal pays once, in message order, with the contract as caller', () => {
  const contracts = world(vaultSource, attackerSource(false));
  const vault = contractAddress(contracts[0].state.contractId), attacker = contractAddress(contracts[1].state.contractId);
  run(contracts, attacker, 'prepare', [vault, '50']);
  const result = run(contracts, attacker, 'attack');
  assert.deepEqual(result.receipts.map(item => [item.method, item.caller, item.depth]),
    [['attack', mallory, 0], ['withdraw', attacker, 1], ['onWithdraw', vault, 2]]);
  assert.equal(contracts[1].state.storage.received, '50');
  assert.equal(executeTransaction(contracts, { caller: alice, contract: vault, method: 'balanceOf', args: [attacker], expectedRevision: contracts[0].state.revision }).result, '0');
  assert.throws(() => run(contracts, attacker, 'attack'), { code: 'KO_REQUIRE_FAILED' });
});

test('messages are typed, bounded and only reach state-changing functions of known contracts', () => {
  const ping = contract('Ping', `
fn loop(peer: address) -> u128 {
  send peer -> loop(self);
  set count = count + 1;
  return count;
}
fn burst(peer: address) -> u128 {
  repeat 16 { send peer -> loop(self); }
  send peer -> loop(self);
  return 0;
}
fn toView(peer: address) -> u128 { send peer -> read(); return 0; }
fn toAccount() -> u128 { send caller -> loop(self); return 0; }
fn wrongType(peer: address) -> u128 { send peer -> loop(7); return 0; }
view fn read() -> u128 { return count; }`, 'storage count: u128 = 0;');
  const contracts = world(ping, ping.replace('contract Ping v1', 'contract Pong v1'));
  const [a, b] = contracts.map(item => contractAddress(item.state.contractId));
  const before = JSON.stringify(contracts.map(item => item.state));
  assert.throws(() => run(contracts, a, 'loop', [b]), { code: 'KO_MESSAGE_DEPTH' });
  assert.throws(() => run(contracts, a, 'burst', [b]), { code: 'KO_MESSAGE_LIMIT' });
  assert.throws(() => run(contracts, a, 'toView', [b]), { code: 'KO_ENTRYPOINT_INVALID' });
  assert.throws(() => run(contracts, a, 'toAccount', [], mallory), { code: 'KO_CONTRACT_UNKNOWN' });
  assert.throws(() => run(contracts, a, 'wrongType', [b]), { code: 'KO_ADDRESS_INVALID' });
  assert.equal(JSON.stringify(contracts.map(item => item.state)), before);
  assert.throws(() => compileContract(contract('Bad', 'view fn peek(peer: address) -> u128 { send peer -> loop(self); return 0; }')), { code: 'KO_VIEW_EFFECT' });
  assert.throws(() => compileContract(contract('Bad', 'fn go() -> u128 { send 7 -> loop(); return 0; }')), { code: 'KO_TYPE_ERROR' });
  assert.throws(() => compileContract(contract('Bad', 'fn go(self: address) -> u128 { return 0; }')), { code: 'KO_NAME_INVALID' });
});

test('one transaction is atomic across contracts and shares a single gas budget', () => {
  const contracts = world(vaultSource, attackerSource(false));
  const vault = contractAddress(contracts[0].state.contractId), attacker = contractAddress(contracts[1].state.contractId);
  const before = JSON.stringify(contracts.map(item => item.state));
  assert.throws(() => run(contracts, attacker, 'prepare', [vault, '50'], mallory, 40), { code: 'KO_OUT_OF_GAS' });
  assert.equal(JSON.stringify(contracts.map(item => item.state)), before);
  const result = run(contracts, attacker, 'prepare', [vault, '50']);
  assert.equal(result.gasUsed, result.receipts.reduce((total, item) => total + item.gasUsed, 0));
});

test('single-contract calls, current consensus profiles and existing programs keep their behaviour', () => {
  const [single] = world(vaultSource);
  assert.equal(usesMessages(single.artifact), true);
  assert.throws(() => callContract(single.artifact, single.state, { caller: alice, method: 'withdraw', args: [], expectedRevision: '0' }), { code: 'KO_REQUIRE_FAILED' });
  const funded = callContract(single.artifact, single.state, { caller: alice, method: 'deposit', args: ['5'], expectedRevision: '0' }).state;
  assert.throws(() => callContract(single.artifact, funded, { caller: alice, method: 'withdraw', args: [], expectedRevision: '1' }), { code: 'KO_MESSAGES_UNSUPPORTED' });
  const key = require('node:crypto').generateKeyPairSync('ed25519').privateKey;
  const envelope = signDeployment(single.artifact, { networkId: '77', salt: '0', gasLimit: 10000 }, key);
  assert.throws(() => new ContractEvent({ envelope, source: vaultSource, sequence: '1', nonce: '1', previousRoot: '0'.repeat(64), signature: '' }),
    /contract messages require a consensus profile/);
  for (const file of ['Counter', 'RegistryToken', 'SocialReceiptRegistry', 'KonaetAsset']) {
    assert.equal(usesMessages(compileContract(fs.readFileSync(path.join(root, `chain/ko-program/examples/${file}.ko`), 'utf8'))), false);
  }
});
