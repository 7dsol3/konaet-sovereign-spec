'use strict';
// Interface conformance for Konaet .ko standards. A conforming program has the
// required public functions and events with exact types, and no entrypoint
// that lets one account spend another account's balance.
const { validateContract, KoProgramError } = require('./runtime');

const KNP_002 = Object.freeze({
  id: 'KNP-002',
  name: 'Ativo nativo .ko',
  functions: Object.freeze([
    ['transfer', false, [['recipient', 'address'], ['amount', 'u128']], 'u128'],
    ['mint', false, [['recipient', 'address'], ['amount', 'u128']], 'u128'],
    ['closeMinting', false, [], 'u128'],
    ['burn', false, [['amount', 'u128']], 'u128'],
    ['proposeOwner', false, [['candidate', 'address']], 'bool'],
    ['acceptOwner', false, [], 'bool'],
    ['balanceOf', true, [['account', 'address']], 'u128'],
    ['totalSupply', true, [], 'u128'],
    ['maxSupply', true, [], 'u128'],
    ['decimals', true, [], 'u128'],
    ['mintingIsOpen', true, [], 'bool'],
    ['currentOwner', true, [], 'address'],
  ]),
  events: Object.freeze([
    ['Transfer', [['sender', 'address'], ['recipient', 'address'], ['amount', 'u128']]],
    ['Minted', [['recipient', 'address'], ['amount', 'u128']]],
    ['Burned', [['holder', 'address'], ['amount', 'u128']]],
    ['MintingClosed', [['finalSupply', 'u128']]],
    ['OwnerProposed', [['current', 'address'], ['proposed', 'address']]],
    ['OwnerAccepted', [['previous', 'address'], ['current', 'address']]],
  ]),
  // Third-party spending is the approval model whose races and unlimited
  // grants caused ERC-20 losses. KNP-002 does not admit it in any spelling.
  forbidden: Object.freeze(['approve', 'transferFrom', 'increaseAllowance', 'decreaseAllowance', 'allowance', 'permit', 'operatorSend']),
});

function signature(args) { return args.map(([name, type]) => `${name}:${type}`).join(','); }

function checkStandard(input, standard = KNP_002) {
  const artifact = validateContract(input), program = artifact.program, problems = [];
  const functions = new Map(program.functions.map(fn => [fn.name, fn]));
  for (const [name, view, args, returns] of standard.functions) {
    const fn = functions.get(name);
    if (!fn || fn.internal) { problems.push(`missing public function ${name}`); continue; }
    if (fn.view !== view) problems.push(`${name} must ${view ? '' : 'not '}be a view`);
    if (signature(fn.args.map(arg => [arg.name, arg.type])) !== signature(args)) problems.push(`${name} has parameters (${signature(fn.args.map(arg => [arg.name, arg.type]))})`);
    if (fn.returns !== returns) problems.push(`${name} must return ${returns}`);
  }
  const events = new Map(program.events.map(event => [event.name, event]));
  for (const [name, fields] of standard.events) {
    const event = events.get(name);
    if (!event) problems.push(`missing event ${name}`);
    else if (signature(event.fields.map(field => [field.name, field.type])) !== signature(fields)) problems.push(`event ${name} has fields (${signature(event.fields.map(field => [field.name, field.type]))})`);
  }
  const lowered = standard.forbidden.map(name => name.toLowerCase());
  for (const fn of program.functions) if (!fn.internal && lowered.includes(fn.name.toLowerCase())) problems.push(`forbidden third-party spending entrypoint ${fn.name}`);
  if (problems.length) throw Object.assign(new KoProgramError('KO_STANDARD_MISMATCH', `${standard.id}: ${problems.join('; ')}`), { problems });
  return Object.freeze({ standard: standard.id, contract: program.contract, programSha256: artifact.programSha256, conforms: true });
}

module.exports = Object.freeze({ KNP_002, checkStandard });
