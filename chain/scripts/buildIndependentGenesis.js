'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { createGenesis, HYBRID_PROFILE, HYBRID_TRANSFER_PROFILE, HYBRID_TRANSPORT_PROFILE,
  HYBRID_BINARY_TRANSPORT_PROFILE, CONVERSION_FORMAT } = require('../network/sovereign');
const { AUTHORIZED_PROFILE } = require('../vlock7sin-js/src/koConsensusProfile');

// Escopos: a rede de teste fica na signet (ou regtest); a produção fica na mainnet do Bitcoin.
// Na produção a gênese só nasce com as regras mais duras; a conversão só começa quando o
// fundador grava o carimbo de abertura no Bitcoin (tools/kobtc-relay.mjs carimbo).
const SCOPES = Object.freeze({ 'private-testnet-no-value': ['signet', 'regtest'], 'konaet-production': ['mainnet'] });
const PRODUCTION = 'konaet-production';

function buildConversion(roster) {
  assert.deepEqual(roster.contractRuntime, AUTHORIZED_PROFILE, 'V10_AUTHORIZED_RUNTIME_REQUIRED');
  assert.ok(roster.nativePolicy && roster.deploymentPolicy, 'V10_POLICIES_REQUIRED');
  assert.ok(roster.conversion && typeof roster.conversion === 'object', 'V10_CONVERSION_REQUIRED');
  const production = roster.scope === PRODUCTION;
  assert.ok(SCOPES[roster.scope].includes(roster.conversion.bitcoinNetwork), production ? 'PRODUCTION_REQUIRES_MAINNET' : 'TEST_BITCOIN_NETWORK_ONLY');
  if (production) {
    assert.ok(Number.isSafeInteger(roster.conversion.confirmations) && roster.conversion.confirmations >= 6, 'PRODUCTION_CONFIRMATIONS_AT_LEAST_6');
    assert.ok(BigInt(roster.conversion.minimumSats) >= 10000n, 'PRODUCTION_MINIMUM_AT_LEAST_10000_SATS');
    assert.ok(Number.isSafeInteger(roster.conversion.relayWindow) && roster.conversion.relayWindow >= 144, 'PRODUCTION_RELAY_WINDOW_AT_LEAST_144');
    // Só a conta do fundador (a do relay dele) envia a abertura: ninguém mais abre a conversão.
    assert.ok(typeof roster.conversion.opener === 'string' && /^v7[a-z2-7]{32}$/.test(roster.conversion.opener), 'PRODUCTION_OPENER_REQUIRED');
  }
  // Os validadores da v10 fecham com Ed25519 + ML-DSA-65: a rede inteira fica pós-quântica.
  assert.equal(roster.consensusSignatureProfile, HYBRID_PROFILE, 'V10_HYBRID_VALIDATORS_REQUIRED');
  for (const row of roster.validators) assert.ok(row.publicIdentity && typeof row.publicIdentity === 'object', 'HYBRID_PUBLIC_IDENTITY_REQUIRED');
  assert.equal(roster.transportSignatureProfile, undefined, 'V10_TRANSPORT_PROFILE_UNSUPPORTED');
  const foundation = roster.foundation ?? JSON.parse(fs.readFileSync(path.join(__dirname, '../network/sovereign/genesis-0.json'), 'utf8'));
  return createGenesis({ chainName: production ? 'Konaet' : 'Konaet private independent testnet no value', format: CONVERSION_FORMAT,
    networkId: roster.networkId, createdAt: roster.createdAt, threshold: 3,
    consensusSignatureProfile: HYBRID_PROFILE,
    contractRuntime: roster.contractRuntime, nativePolicy: roster.nativePolicy, deploymentPolicy: roster.deploymentPolicy,
    validators: roster.validators.map(row => ({ id: row.id, publicKey: row.publicKey, publicIdentity: row.publicIdentity })),
    allocations: roster.allocations, parameters: roster.parameters, foundation, conversion: roster.conversion });
}

function build(roster) {
  assert.ok(Object.hasOwn(SCOPES, roster.scope ?? ''), 'UNSUPPORTED_SCOPE');
  if (roster.scope === PRODUCTION) assert.equal(roster.format, CONVERSION_FORMAT, 'PRODUCTION_REQUIRES_V10');
  assert.ok(Number.isSafeInteger(roster.networkId) && roster.networkId > 0 && roster.networkId <= 0xffffffff);
  assert.equal(roster.validators.length, 4, 'INITIAL_PROFILE_REQUIRES_FOUR_VALIDATORS');
  assert.equal(new Set(roster.validators.map(row => row.administratorId)).size, 4, 'FOUR_CLAIMED_ADMINISTRATORS_REQUIRED');
  for (const row of roster.validators) {
    assert.match(row.publicKey, /^[a-f0-9]{64}$/);
    assert.match(row.administratorId, /^[a-zA-Z0-9._-]{3,80}$/);
  }
  if (roster.format === CONVERSION_FORMAT) return buildConversion(roster);
  const hybridTransfers = roster.transferAuthorizationProfile === HYBRID_TRANSFER_PROFILE;
  const hybridTransport = [HYBRID_TRANSPORT_PROFILE, HYBRID_BINARY_TRANSPORT_PROFILE]
    .includes(roster.transportSignatureProfile);
  if (roster.transferAuthorizationProfile !== undefined && !hybridTransfers) {
    throw new Error('UNSUPPORTED_TRANSFER_AUTHORIZATION_PROFILE');
  }
  if (roster.transportSignatureProfile !== undefined && !hybridTransport) {
    throw new Error('UNSUPPORTED_TRANSPORT_SIGNATURE_PROFILE');
  }
  if (hybridTransport) assert.equal(hybridTransfers, true, 'HYBRID_TRANSFER_PROFILE_REQUIRED');
  if (hybridTransfers) {
    assert.equal(roster.consensusSignatureProfile, HYBRID_PROFILE, 'HYBRID_CONSENSUS_PROFILE_REQUIRED');
    for (const row of roster.validators) assert.ok(row.publicIdentity && typeof row.publicIdentity === 'object', 'HYBRID_PUBLIC_IDENTITY_REQUIRED');
  }
  return createGenesis({ chainName: 'Konaet private independent testnet no value',
    networkId: roster.networkId, createdAt: roster.createdAt, threshold: 3,
    ...(hybridTransfers ? { consensusSignatureProfile: HYBRID_PROFILE, transferAuthorizationProfile: HYBRID_TRANSFER_PROFILE } : {}),
    ...(hybridTransport ? { transportSignatureProfile: roster.transportSignatureProfile } : {}),
    ...(roster.nativePolicy ? { nativePolicy: roster.nativePolicy } : {}),
    ...(roster.contractRuntime ? { contractRuntime: roster.contractRuntime } : {}),
    ...(roster.deploymentPolicy ? { deploymentPolicy: roster.deploymentPolicy } : {}),
    validators: roster.validators.map(row => ({ id: row.id, publicKey: row.publicKey,
      ...(hybridTransfers ? { publicIdentity: row.publicIdentity } : {}) })),
    allocations: roster.allocations, parameters: roster.parameters });
}

if (require.main === module) {
  try {
    const [input, output] = process.argv.slice(2);
    assert.ok(input && output && fs.statSync(input).size <= 65536, 'PUBLIC_ROSTER_AND_NEW_OUTPUT_REQUIRED');
    const genesis = build(JSON.parse(fs.readFileSync(input, 'utf8')));
    const bytes = Buffer.from(JSON.stringify(genesis, null, 2) + '\n');
    fs.writeFileSync(output, bytes, { flag: 'wx' });
    console.log(JSON.stringify({ genesisId: genesis.genesisId,
      genesisSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
      scope: genesis.conversion?.bitcoinNetwork === 'mainnet' ? PRODUCTION : 'private-testnet-no-value', independentOperatorsVerified: false, privateKeysRead: false }));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { build, SCOPES, PRODUCTION };
