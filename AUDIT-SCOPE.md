# Escopo para auditoria externa

**Edição 1.10.0**

Este documento reúne o que um auditor independente precisa para avaliar a
Konaet: componentes, como reproduzir, o modelo de ameaça e os limites já
declarados. A integridade de cada arquivo está em
[publication-manifest.json](publication-manifest.json).

## Componentes em escopo

| Prioridade | Componente | Arquivos |
|---|---|---|
| 1 | Interpretador de contratos, mensagens e limites | [runtime.js](chain/ko-program/runtime.js) |
| 1 | Envelopes Ed25519 e híbridos, endereço híbrido | [auth.js](chain/ko-program/auth.js), [messages.js](chain/ko-program/messages.js), [hybridCrypto.js](chain/vlock7sin-js/src/hybridCrypto.js) |
| 1 | Journal com replay e política fixada | [store.js](chain/ko-program/store.js), [cli.js](chain/ko-program/cli.js) |
| 1 | Estado de contratos no consenso v7/v8 | [koState.js](chain/vlock7sin-js/src/koState.js), [contractEvent.js](chain/vlock7sin-js/src/contractEvent.js), [koConsensusProfile.js](chain/vlock7sin-js/src/koConsensusProfile.js) |
| 2 | Padrão KNP-002 | [standards.js](chain/ko-program/standards.js), [KonaetAsset.ko](chain/ko-program/examples/KonaetAsset.ko) |
| 2 | Perfil de regras ASSERT_V1 | [koPolicy.js](chain/vlock7sin-js/src/koPolicy.js) |
| 2 | Nó, quórum, transporte e WAL | `chain/network/sovereign/`, `chain/vlock7sin-js/src/` |
| 3 | Páginas do navegador geradas do runtime | `docs/`, [build-program-browser.mjs](tools/build-program-browser.mjs) |

## Reproduzir

Node.js 24.22.2 ou superior da série 24:

```sh
npm ci --ignore-scripts
npm test
npm run attacks
npm run verify
node tools/build-program-browser.mjs --check
```

## Propriedades que devem valer

1. Nenhuma chamada altera estado de contrato sem envelope válido quando a
   implantação é assinada; com implantação híbrida, só envelopes híbridos.
2. Um envelope não é aceito em outra rede, contrato, raiz, revisão, função,
   argumento ou limite de execução.
3. Nenhum contrato executa enquanto outro está no meio da execução; falha em
   qualquer mensagem desfaz todos os contratos da transação.
4. Aritmética `u128` nunca dá a volta; laços e trabalho são limitados.
5. O mesmo fonte produz o mesmo programa e o mesmo hash no Node e no navegador.
6. Um contrato KNP-002 não permite que uma conta reduza o saldo de outra.
7. Recuperação do journal reproduz exatamente os recibos gravados.

## Fora de escopo nesta edição

- Operação pública de validadores e resistência contra operadores
  independentes mal-intencionados; o quórum atual roda sob uma administração.
- Custódia de chaves no computador do usuário.
- Ativação de assinaturas híbridas e mensagens no consenso, que exige nova gênese.
- Serviços hospedados de terceiros.

## Relato e recompensa

Relatos seguem [SECURITY.md](SECURITY.md#relatar-problemas). A severidade usa
o impacto sobre as propriedades acima:

| Severidade | Exemplo |
|---|---|
| Crítica | Alterar estado ou saldo sem assinatura válida; quebrar a atomicidade entre contratos |
| Alta | Replay aceito em outra rede, contrato ou revisão; aceitar envelope clássico num journal híbrido |
| Média | Divergência entre Node e navegador; trabalho acima do orçamento declarado |
| Baixa | Mensagens de erro incorretas ou limites documentados de forma imprecisa |

Os valores de recompensa por severidade são publicados pelo mantenedor nesta
seção antes de cada rodada de auditoria.
