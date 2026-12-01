'use strict';
// Classic smart-contract incidents rewritten in .ko. Each case records the
// mechanism that allowed the original loss and the .ko result for that mechanism.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const test = require('node:test');
const { compileContract, deployContract, callContract, PROFILE } = require('../chain/ko-program/runtime');
const { signDeployment, signCall, deploySignedContract, callSignedContract } = require('../chain/ko-program/auth');
const root = path.resolve(__dirname, '..');
const assetSource = fs.readFileSync(path.join(root, 'chain/ko-program/examples/KonaetAsset.ko'), 'utf8');
const alice = 'v7' + 'b'.repeat(32), bob = 'v7' + 'c'.repeat(32), attacker = 'v7' + 'e'.repeat(32);
const half = (1n << 127n).toString();

function contract(body, header = '') { return `contract Case v1\nruntime: ${PROFILE}\n${header}\n${body}\nend\n`; }
function deployed(source, caller = alice) {
  const artifact = compileContract(source);
  const fixture = { artifact, state: deployContract(artifact, { caller, networkId: '77' }).state };
  fixture.call = (method, args = [], from = alice, extra = {}) => {
    const receipt = callContract(artifact, fixture.state, { caller: from, method, args, expectedRevision: fixture.state.revision, ...extra });
    if (!receipt.readOnly) fixture.state = receipt.state;
    return receipt;
  };
  return fixture;
}
function rejected(source, code) { assert.throws(() => compileContract(source), { code }); }

const vault = contract(`
fn deposit(amount: u128) -> u128 {
  require amount > 0;
  set balances[caller] = balances[caller] + amount;
  return balances[caller];
}
fn withdraw() -> u128 {
  let amount: u128 = balances[caller];
  require amount > 0;
  set balances[caller] = 0;
  emit Withdrawn(caller, amount);
  return amount;
}
view fn balanceOf(account: address) -> u128 { return balances[account]; }`,
'mapping balances: address => u128;\nevent Withdrawn(account: address, amount: u128);');

test('The DAO (2016) reentrancy: no external call can run before the balance is cleared', () => {
  // The DAO sent funds to an attacker-controlled fallback before zeroing the balance.
  rejected(vault.replace('set balances[caller] = 0;', 'let paid: u128 = receiver(amount);\n  set balances[caller] = 0;'), 'KO_UNKNOWN_FUNCTION');
  rejected(vault.replace('set balances[caller] = 0;', 'let again: u128 = withdraw();\n  set balances[caller] = 0;'), 'KO_RECURSION_FORBIDDEN');
  rejected(contract('fn first() -> u128 { return second(); }\nfn second() -> u128 { return first(); }'), 'KO_RECURSION_FORBIDDEN');
  const fixture = deployed(vault); fixture.call('deposit', ['50'], attacker);
  assert.equal(fixture.call('withdraw', [], attacker).result, '50');
  assert.throws(() => fixture.call('withdraw', [], attacker), { code: 'KO_REQUIRE_FAILED' });
  assert.equal(fixture.call('balanceOf', [attacker]).result, '0');
});

test('BeautyChain BEC (2018) batch overflow: the multiplication is rejected and nothing is minted', () => {
  // BEC computed count * value with wrapping arithmetic; the product wrapped to zero.
  const bec = deployed(contract(`
fn batchTransfer(first: address, second: address, value: u128) -> u128 {
  let amount: u128 = 2 * value;
  require value > 0;
  require balances[caller] >= amount;
  set balances[caller] = balances[caller] - amount;
  set balances[first] = balances[first] + value;
  set balances[second] = balances[second] + value;
  return amount;
}
view fn balanceOf(account: address) -> u128 { return balances[account]; }`, 'mapping balances: address => u128;'));
  const before = JSON.stringify(bec.state);
  assert.throws(() => bec.call('batchTransfer', [alice, bob, half], attacker), { code: 'KO_OVERFLOW' });
  assert.equal(JSON.stringify(bec.state), before);
  assert.equal(bec.call('balanceOf', [alice]).result, '0');
});

test('Parity multisig (2017): no re-runnable initializer, delegatecall or self-destruct exists', () => {
  // Parity exposed initWallet through a shared library; a later call destroyed that library.
  rejected(contract('fn kill() -> u128 { selfdestruct; return 0; }'), 'KO_SYNTAX_ERROR');
  rejected(contract('fn forward() -> u128 { return delegatecall(1); }'), 'KO_UNKNOWN_FUNCTION');
  const asset = deployed(assetSource);
  for (const [method, args] of [['proposeOwner', [attacker]], ['acceptOwner', []], ['mint', [attacker, '1']], ['closeMinting', []]]) {
    assert.throws(() => asset.call(method, args, attacker), { code: 'KO_REQUIRE_FAILED' });
  }
  assert.equal(asset.call('currentOwner').result, alice);
  assert.equal(asset.artifact.program.storage.find(field => field.name === 'owner').initial.name, 'caller');
});

test('GovernMental (2016) unbounded loop: iteration counts are constants and work is metered', () => {
  // GovernMental needed to clear a growing array in one transaction and exceeded the block gas limit.
  rejected(contract('fn payout(count: u128) -> u128 { repeat count { require true; } return 0; }'), 'KO_LOOP_LIMIT');
  rejected(contract('fn payout() -> u128 { repeat 257 { require true; } return 0; }'), 'KO_LOOP_LIMIT');
  const bounded = deployed(contract('fn payout() -> u128 { repeat 256 { set rounds = rounds + 1; } return rounds; }', 'storage rounds: u128 = 0;'));
  assert.throws(() => bounded.call('payout', [], alice, { gasLimit: 500 }), { code: 'KO_OUT_OF_GAS' });
  assert.equal(bounded.state.storage.rounds, '0');
  const completed = bounded.call('payout', [], alice, { gasLimit: 100000 });
  assert.equal(completed.result, '256'); assert.ok(completed.gasUsed < 100000);
});

test('King of the Ether (2016) unchecked failure: any failed step reverts the whole call', () => {
  // A failed send was ignored and the contract continued as if the payment happened.
  const king = deployed(contract(`
fn claim(amount: u128) -> u128 {
  set throne = caller;
  set prize = prize + amount;
  emit Claimed(caller, amount);
  require amount > prize;
  return prize;
}`, 'storage throne: address = caller;\nstorage prize: u128 = 0;\nevent Claimed(account: address, amount: u128);'));
  const before = JSON.stringify(king.state);
  assert.throws(() => king.call('claim', ['5'], attacker), { code: 'KO_REQUIRE_FAILED' });
  assert.equal(JSON.stringify(king.state), before);
});

test('tx.origin phishing: authority comes only from the signing key of the direct caller', () => {
  rejected(contract('fn sweep() -> u128 { require origin == caller; return 0; }'), 'KO_UNKNOWN_NAME');
  rejected(contract('fn sweep() -> u128 { require tx.origin == caller; return 0; }'), 'KO_SYNTAX_ERROR');
});

test('Timestamp and block-hash randomness (SmartBillions, 2017): the language has no clock or entropy', () => {
  // Lotteries that read block data could be predicted or influenced by block producers.
  rejected(contract('fn draw() -> u128 { return now % 10; }'), 'KO_UNKNOWN_NAME');
  rejected(contract('fn draw() -> u128 { return block.timestamp % 10; }'), 'KO_SYNTAX_ERROR');
  rejected(contract('fn draw() -> u128 { return blockhash(1) % 10; }'), 'KO_UNKNOWN_FUNCTION');
  const lottery = deployed(contract('view fn draw(seed: u128) -> u128 { return seed % 10; }\nfn noop() -> u128 { return 0; }'));
  assert.deepEqual(lottery.call('draw', ['77']), lottery.call('draw', ['77']));
});

test('Replay after the ETH/ETC split (2016): signatures bind network, contract, root and revision', () => {
  // Before chain ids were signed, one transaction could be replayed on the other chain.
  const source = compileContract(fs.readFileSync(path.join(root, 'chain/ko-program/examples/Counter.ko'), 'utf8'));
  const key = crypto.generateKeyPairSync('ed25519').privateKey;
  const options = { networkId: '77', salt: '0', gasLimit: 10000 }, request = { method: 'increment', args: ['3'], gasLimit: 10000 };
  const main = deploySignedContract(source, signDeployment(source, options, key)).state;
  const other = deploySignedContract(source, signDeployment(source, { ...options, networkId: '78' }, key)).state;
  const signed = signCall(source, main, request, key);
  const next = callSignedContract(source, main, signed).state;
  assert.throws(() => callSignedContract(source, other, signed), { code: 'KO_NETWORK_MISMATCH' });
  assert.throws(() => callSignedContract(source, next, signed), { code: 'KO_STALE_STATE' });
});

test('Short address attack (2017): arguments must be canonical and typed', () => {
  // Truncated addresses were padded by the ABI decoder, shifting the amount.
  const asset = deployed(assetSource); asset.call('mint', [alice, '1000']);
  for (const malformed of ['v7' + 'c'.repeat(31), 'v7' + 'c'.repeat(33), '0x' + 'c'.repeat(40), 'V7' + 'c'.repeat(32)]) {
    assert.throws(() => asset.call('transfer', [malformed, '10']), { code: 'KO_ADDRESS_INVALID' });
  }
  for (const amount of ['010', '-1', '1e3', '340282366920938463463374607431768211456']) {
    assert.throws(() => asset.call('transfer', [bob, amount]), error => ['KO_VALUE_INVALID', 'KO_OVERFLOW'].includes(error.code));
  }
});

test('ERC-20 approval race and unlimited approvals: KNP-002 has no third-party spending', () => {
  // approve/transferFrom let an approved spender front-run allowance changes or drain unlimited grants.
  const asset = deployed(assetSource); asset.call('mint', [alice, '1000']);
  const names = asset.artifact.program.functions.map(fn => fn.name.toLowerCase());
  for (const name of ['approve', 'transferfrom', 'allowance', 'permit']) assert.equal(names.includes(name), false);
  assert.throws(() => asset.call('transfer', [attacker, '1'], attacker), { code: 'KO_REQUIRE_FAILED' });
  assert.equal(asset.call('balanceOf', [alice]).result, '1000');
});

test('Transfers to the null address and unlimited minting are refused', () => {
  const asset = deployed(assetSource), nobody = 'v7' + 'a'.repeat(32);
  assert.throws(() => asset.call('mint', [nobody, '1']), { code: 'KO_REQUIRE_FAILED' });
  asset.call('mint', [alice, '1000000000000000000']);
  assert.throws(() => asset.call('mint', [alice, '1']), { code: 'KO_REQUIRE_FAILED' });
  assert.throws(() => asset.call('transfer', [nobody, '1']), { code: 'KO_REQUIRE_FAILED' });
});
