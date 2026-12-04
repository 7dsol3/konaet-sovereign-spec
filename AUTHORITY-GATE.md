# Portão de legitimidade — assinatura válida não é autorização

Uma chave roubada assina tão bem quanto a chave do dono. Por isso, numa conta
governada, o ledger não pergunta só se a assinatura confere. Ele também confere
quem autorizou aquela operação.

## Como funciona

A conta governada tem uma **política** com duas assinaturas:

- **Autoridade originária:** uma identidade híbrida Ed25519 + ML-DSA-65 que fica
  fora do uso diário. Ela define os limites.
- **A própria conta:** a chave Ed25519 que assina as transferências consente
  com esses limites.

A chave da conta passa a ser **autoridade derivada**. Ela move sozinha só o que
a política permite: até um valor, para destinatários de uma lista e até uma
sequência. Fora disso, a transferência precisa de **k co-autorizações**, cada
uma de um co-signatário diferente, como um celular, uma chave física ou outra
pessoa. Cada co-autorização é uma assinatura híbrida presa ao id exato do evento
e ao hash da política. Não serve para outro evento, outro destinatário ou outra
política.

A política proíbe que a chave da conta seja raiz ou co-signatária, e que dois
co-signatários compartilhem chave Ed25519 ou ML-DSA-65.

## V(e), peça por peça

| Peça | O que o ledger confere | Onde |
|---|---|---|
| S | Assinatura Ed25519 do evento | `event.assertValid` |
| ID | A política vale para esta conta e esta chave e foi assinada pela raiz e pela conta | `authorityGate.verifyAuthorityPolicy` |
| C | Raiz anterior, sequência e nonce batem com o estado | `evaluateTransferLegitimacy` |
| P | Valor no limite, destinatário permitido, autonomia no prazo | `evaluateTransferLegitimacy` |
| A | k co-autorizações válidas quando P não vale | `authorityGate.verifyCoAuthorizations` |
| Q | Quórum 3 de 4 no fechamento | `quorum.js` (já existia) |

Regra: aceito quando S, ID e C valem, e P vale ou A vale.

O ledger aplica o portão em quatro pontos:

1. **Entrada:** `submitAct` e `submitActs`.
2. **Fechamento:** `commitPrepared` avalia de novo contra o estado anterior ao bloco.
3. **Recuperação pelo WAL:** um bloco sem as co-autorizações é recusado.
4. **Snapshot:** amarrado ao hash do conjunto de políticas.

## Uso

```js
const { VlockLedger, createAuthorityPolicy, createCoAuthorization } = require('./chain/vlock7sin-js/src');

const policy = createAuthorityPolicy({
  networkId, accountKeypair, rootIdentity,
  coSigners: [celular.publicIdentity(), chaveFisica.publicIdentity(), advogado.publicIdentity()],
  threshold: 2,
  autonomousLimitAtomic: 1000n,
});
const ledger = new VlockLedger({ state, authorityPolicies: [policy] });

ledger.submitAct(pequena);                    // dentro do limite: passa sozinha
ledger.submitAct(grande, { coAuthorizations: [
  createCoAuthorization(grande, policy, celular),
  createCoAuthorization(grande, policy, advogado),
].sort((a, b) => Buffer.compare(Buffer.from(a.signerFingerprint), Buffer.from(b.signerFingerprint))) });
```

`ledger.evaluateAuthority(evento, coAutorizacoes)` devolve o mesmo relatório que
o ledger usa para decidir. Ele traz as linhas Assinatura criptográfica,
Identidade digital, Coerência temporal, Permissão para transferência e
Autorização independente, e a decisão ACEITO ou REJEITADO, para carteira ou painel.

Contas sem política se comportam exatamente como antes.

## O que ainda não faz

- **I (integridade do ambiente):** não é verificado. Só pela assinatura, um
  validador não tem como saber se o aparelho que assinou estava limpo. A
  co-autorização num segundo aparelho cobre o caso da chave roubada sem
  depender disso.
- **Rede soberana:** na v10 (1.15), a política é registrada por ato e guardada
  no estado, a troca e a revogação exigem os co-signatários, há recuperação, e
  o nó transporta as co-autorizações. Ver [REGRAS-DE-CONTA.md](REGRAS-DE-CONTA.md).
  Na v9, nenhuma conta é governada.
- **Contratos `.ko`:** chamadas de contrato vindas de conta governada são
  recusadas nesta versão.

## Testes

```
node --test chain/vlock7sin-js/tests/authority-gate.test.js
```

São 11 ataques. Entre eles estão a chave da conta roubada, uma co-autorização
reaproveitada em outro evento, uma co-autorização repetida e uma política
reescrita. Também testam a mudança de um único bit só no ML-DSA-65 ou só no
Ed25519, um WAL sem as co-autorizações e um snapshot rodado sem a política.
