import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import * as browser from '../docs/policy-runtime.mjs';

const require = createRequire(import.meta.url);
const node = require('../chain/vlock7sin-js/src/koPolicy.js');
const read = file => fs.readFileSync(new URL('../' + file, import.meta.url), 'utf8');

test('the browser rules page runs the same policy program as Node without a hosted service', () => {
  for (const [copy, original] of [['docs/examples/SindraRuntime.ko', 'runtime/SindraRuntime.ko'],
    ['docs/examples/ko-transfer-context.json', 'examples/ko-transfer-context.json'], ['docs/examples/ko-closure-context.json', 'examples/ko-closure-context.json']]) {
    assert.equal(read(copy), read(original), copy);
  }
  const source = read('runtime/SindraRuntime.ko');
  const inBrowser = browser.compileKoPolicy(source), inNode = node.compileKoPolicy(source);
  assert.equal(inBrowser.programSha256, inNode.programSha256); assert.equal(inBrowser.sourceSha256, inNode.sourceSha256);
  const transfer = JSON.parse(read('examples/ko-transfer-context.json'));
  assert.equal(browser.executeKoPolicy(inBrowser, 'transfer', transfer), true);
  assert.equal(browser.executeKoPolicy(inBrowser, 'closure', JSON.parse(read('examples/ko-closure-context.json'))), true);
  assert.throws(() => browser.executeKoPolicy(inBrowser, 'transfer', { ...transfer, 'transfer.amountAtomic': '0' }), { code: 'KO_RULE_REJECTED' });
  const page = read('docs/regras.html') + read('docs/index.html');
  assert.doesNotMatch(page, /chatgpt|<script(?![^>]*src="(?:regras|studio)\.mjs")/i);
  assert.match(read('docs/regras.html'), /script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'/);
});
