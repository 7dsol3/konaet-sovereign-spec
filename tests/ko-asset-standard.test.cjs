'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { compileContract, deployContract, callContract } = require('../chain/ko-program/runtime');
const { checkStandard, KNP_002 } = require('../chain/ko-program/standards');
const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, 'chain/ko-program/examples/KonaetAsset.ko'), 'utf8');
const alice = 'v7' + 'b'.repeat(32), bob = 'v7' + 'c'.repeat(32), carol = 'v7' + 'd'.repeat(32), nobody = 'v7' + 'a'.repeat(32);

function asset() {
  const artifact = compileContract(source);
  const fixture = { artifact, state: deployContract(artifact, { caller: alice, networkId: '77' }).state };
  fixture.call = (method, args = [], caller = alice) => {
    const receipt = callContract(artifact, fixture.state, { caller, method, args, expectedRevision: fixture.state.revision });
    if (!receipt.readOnly) fixture.state = receipt.state;
    return receipt;
  };
  fixture.read = (method, args = []) => fixture.call(method, args).result;
  return fixture;
}

test('KNP-002 reference asset conforms and the browser copy is identical', () => {
  const result = checkStandard(compileContract(source));
  assert.equal(result.standard, 'KNP-002'); assert.equal(result.conforms, true);
  assert.equal(fs.readFileSync(path.join(root, 'docs/examples/KonaetAsset.ko'), 'utf8'), source);
});

test('KNP-002 rejects missing functions, wrong types and any third-party spending entrypoint', () => {
  const missing = source.replace(/view fn currentOwner\(\)[^}]*}\n/, '');
  assert.throws(() => checkStandard(compileContract(missing)), error => error.code === 'KO_STANDARD_MISMATCH' && /currentOwner/.test(error.message));
  const retyped = source.replace('view fn decimals() -> u128', 'view fn decimals() -> bool').replace('return assetDecimals;', 'return mintingOpen;');
  assert.throws(() => checkStandard(compileContract(retyped)), /decimals must return u128/);
  for (const name of ['approve', 'transferFrom', 'TransferFrom', 'permit']) {
    const extended = source.replace('\nend\n', `\nfn ${name}(spender: address, amount: u128) -> bool {\n  require spender != caller;\n  require amount > 0;\n  return true;\n}\nend\n`);
    assert.throws(() => checkStandard(compileContract(extended)), new RegExp(`forbidden third-party spending entrypoint ${name}`));
  }
  assert.equal(KNP_002.functions.length, 12);
});

test('issuance respects the fixed cap and stops for everyone after closeMinting', () => {
  const fixture = asset();
  assert.equal(fixture.read('maxSupply'), '1000000000000000000'); assert.equal(fixture.read('decimals'), '9');
  fixture.call('mint', [alice, '999999999999999999']);
  assert.throws(() => fixture.call('mint', [alice, '2']), { code: 'KO_REQUIRE_FAILED' });
  fixture.call('mint', [bob, '1']); assert.equal(fixture.read('totalSupply'), '1000000000000000000');
  assert.throws(() => fixture.call('mint', [bob, '1'], bob), { code: 'KO_REQUIRE_FAILED' });
  const closed = fixture.call('closeMinting');
  assert.deepEqual(closed.events, [{ name: 'MintingClosed', values: ['1000000000000000000'] }]);
  assert.equal(fixture.read('mintingIsOpen'), false);
  fixture.call('burn', ['10']);
  assert.throws(() => fixture.call('mint', [alice, '1']), { code: 'KO_REQUIRE_FAILED' });
  assert.throws(() => fixture.call('closeMinting'), { code: 'KO_REQUIRE_FAILED' });
});

test('transfers and burns are exact, atomic and refuse the null address, self and zero amounts', () => {
  const fixture = asset(); fixture.call('mint', [alice, '100']);
  const moved = fixture.call('transfer', [bob, '30']);
  assert.deepEqual(moved.events, [{ name: 'Transfer', values: [alice, bob, '30'] }]);
  for (const args of [[nobody, '1'], [alice, '1'], [bob, '0'], [bob, '71']]) {
    const before = JSON.stringify(fixture.state);
    assert.throws(() => fixture.call('transfer', args), { code: 'KO_REQUIRE_FAILED' });
    assert.equal(JSON.stringify(fixture.state), before);
  }
  assert.throws(() => fixture.call('mint', [nobody, '1']), { code: 'KO_REQUIRE_FAILED' });
  fixture.call('burn', ['5'], bob);
  assert.equal(fixture.read('balanceOf', [bob]), '25'); assert.equal(fixture.read('totalSupply'), '95');
  assert.throws(() => fixture.call('burn', ['26'], bob), { code: 'KO_REQUIRE_FAILED' });
});

test('ownership moves only in two steps and only to the address that accepts it', () => {
  const fixture = asset();
  assert.throws(() => fixture.call('proposeOwner', [bob], bob), { code: 'KO_REQUIRE_FAILED' });
  assert.throws(() => fixture.call('acceptOwner', [], bob), { code: 'KO_REQUIRE_FAILED' });
  assert.throws(() => fixture.call('proposeOwner', [nobody]), { code: 'KO_REQUIRE_FAILED' });
  fixture.call('proposeOwner', [bob]);
  assert.equal(fixture.read('currentOwner'), alice);
  assert.throws(() => fixture.call('acceptOwner', [], carol), { code: 'KO_REQUIRE_FAILED' });
  const accepted = fixture.call('acceptOwner', [], bob);
  assert.deepEqual(accepted.events, [{ name: 'OwnerAccepted', values: [alice, bob] }]);
  assert.equal(fixture.read('currentOwner'), bob);
  assert.throws(() => fixture.call('mint', [alice, '1']), { code: 'KO_REQUIRE_FAILED' });
  fixture.call('mint', [carol, '1'], bob);
  assert.throws(() => fixture.call('acceptOwner', [], bob), { code: 'KO_REQUIRE_FAILED' });
});

test('no public entrypoint lets another account reduce a holder balance', () => {
  const fixture = asset(); fixture.call('mint', [alice, '1000']);
  const values = { address: [alice, bob, carol, nobody], u128: ['0', '1', '999', '1000', '340282366920938463463374607431768211455'], bool: [true, false] };
  const program = fixture.artifact.program;
  let attempts = 0;
  for (const fn of program.functions.filter(item => !item.internal && !item.view)) {
    const combinations = fn.args.reduce((rows, arg) => rows.flatMap(row => values[arg.type].map(value => [...row, value])), [[]]);
    for (const args of combinations) {
      for (const attacker of [bob, carol]) {
        attempts++;
        try { fixture.call(fn.name, args, attacker); } catch (error) { assert.match(error.code, /^KO_/); }
        assert.equal(fixture.read('balanceOf', [alice]), '1000', `${attacker} via ${fn.name}(${args.join(',')})`);
      }
    }
  }
  assert.ok(attempts > 60);
});
