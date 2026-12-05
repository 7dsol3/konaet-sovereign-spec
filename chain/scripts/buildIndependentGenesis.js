'use strict';
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { createGenesis, HYBRID_PROFILE, HYBRID_TRANSFER_PROFILE, HYBRID_TRANSPORT_PROFILE,
  HYBRID_BINARY_TRANSPORT_PROFILE, CONVERSION_FORMAT } = require('../network/sovereign');
const { AUTHORIZED_PROFILE } = require('../vlock7sin-js/src/koConsensusProfile');

// Gênese v10 (conversão BTC → KoBTC → SND) para operadores independentes. Só redes de teste:
// a conversão com BTC de verdade continua fechada até a revisão externa e o parecer jurídico.
function buildConversion(roster) {
  assert.deepEqual(roster.contractRuntime, AUTHORIZED_PROFILE, 'V10_AUTHORIZED_RUNTIME_REQUIRED');
  assert.ok(roster.nativePolicy && roster.deploymentPolicy, 'V10_POLICIES_REQUIRED');
  assert.ok(roster.conversion && typeof roster.conversion === 'object', 'V10_CONVERSION_REQUIRED');
  assert.ok(['signet', 'regtest'].includes(roster.conversion.bitcoinNetwork), 'TEST_BITCOIN_NETWORK_ONLY');
  // Os validadores da v10 fecham com Ed25519 + ML-DSA-65: a rede inteira fica pós-quântica.
  assert.equal(roster.consensusSignatureProfile, HYBRID_PROFILE, 'V10_HYBRID_VALIDATORS_REQUIRED');
  for (const row of roster.validators) assert.ok(row.publicIdentity && typeof row.publicIdentity === 'object', 'HYBRID_PUBLIC_IDENTITY_REQUIRED');
  assert.equal(roster.transportSignatureProfile, undefined, 'V10_TRANSPORT_PROFILE_UNSUPPORTED');
  const foundation = roster.foundation ?? JSON.parse(fs.readFileSync(path.join(__dirname, '../network/sovereign/genesis-0.json'), 'utf8'));
  return createGenesis({ chainName: 'Konaet private independent testnet no value', format: CONVERSION_FORMAT,
    networkId: roster.networkId, createdAt: roster.createdAt, threshold: 3,
    consensusSignatureProfile: HYBRID_PROFILE,
    contractRuntime: roster.contractRuntime, nativePolicy: roster.nativePolicy, deploymentPolicy: roster.deploymentPolicy,
    validators: roster.validators.map(row => ({ id: row.id, publicKey: row.publicKey, publicIdentity: row.publicIdentity })),
    allocations: roster.allocations, parameters: roster.parameters, foundation, conversion: roster.conversion });
}

function build(roster) {
  assert.equal(roster.scope, 'private-testnet-no-value');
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
      scope: 'private-testnet-no-value', independentOperatorsVerified: false, privateKeysRead: false }));
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { build };
