# Escopo para auditoria externa

**Edição 1.17.0 · gênese v10 (conversão BTC → KoBTC → SND)**

Este documento reúne o que um auditor independente precisa para avaliar a Konaet antes de
abrir a conversão ao público. Cobre os componentes, como reproduzir, as propriedades que devem
valer, o modelo de ameaça e os limites já declarados. A integridade de cada arquivo está em
[publication-manifest.json](publication-manifest.json).

A conversão hoje roda só com BTC de teste (signet). Desde a 1.21 as ferramentas de produção
estão prontas ([PRODUCAO.md](PRODUCAO.md)), mas a abertura na mainnet exige o relatório desta
auditoria e o parecer jurídico na lista de produção, e só a conta de abertura do fundador abre.

## Componentes em escopo

São cerca de 8.800 linhas de JavaScript (Node.js 24), sem dependências de terceiros além do
`ws` incluído em `vendor/`. A criptografia vem do OpenSSL do Node: Ed25519, ML-DSA-65,
ML-KEM-768, SHA-2, SHA-3 e secp256k1.

| Prioridade | Componente | Arquivos | Linhas |
| --- | --- | --- | --- |
| 1 | Observador Bitcoin: cabeçalhos, prova de trabalho, ajuste de dificuldade, tempo mediano, transação, ramo Merkle | [bitcoinSpv.js](chain/vlock7sin-js/src/bitcoinSpv.js) | 372 |
| 1 | Conversão: parâmetros, abertura por OpenTimestamps, saída `KNTC`, lotes de KoBTC, taxa, reserva | [btcConversion.js](chain/vlock7sin-js/src/btcConversion.js), [otsProof.js](chain/vlock7sin-js/src/otsProof.js), [btcEvent.js](chain/vlock7sin-js/src/btcEvent.js) | 700 |
| 1 | Estado e transição: créditos, conservação da oferta, ligação de identidade, regras de conta | [koState.js](chain/vlock7sin-js/src/koState.js), [accountRules.js](chain/vlock7sin-js/src/accountRules.js), [state.js](chain/vlock7sin-js/src/state.js) | 1.209 |
| 1 | Autorização: assinatura híbrida Ed25519 + ML-DSA-65, portão de legitimidade, Conta Merkle | [hybridCrypto.js](chain/vlock7sin-js/src/hybridCrypto.js), [hybridTransferAuthorization.js](chain/vlock7sin-js/src/hybridTransferAuthorization.js), [authorityGate.js](chain/vlock7sin-js/src/authorityGate.js), [merkleAccount.js](chain/vlock7sin-js/src/merkleAccount.js) | 1.192 |
| 1 | Gênese v10 e roster de operadores | [SovereignGenesis.js](chain/network/sovereign/SovereignGenesis.js), [buildIndependentGenesis.js](chain/scripts/buildIndependentGenesis.js) | 592 |
| 2 | Ledger, grafo causal, decodificação de eventos | [ledger.js](chain/vlock7sin-js/src/ledger.js), [koCausalGraph.js](chain/vlock7sin-js/src/koCausalGraph.js), [event.js](chain/vlock7sin-js/src/event.js) | 2.116 |
| 2 | Nó, quórum, transporte, WAL e validador de operador | [SovereignNode.js](chain/network/sovereign/SovereignNode.js), [runIndependentValidator.js](chain/scripts/runIndependentValidator.js), [conversionStatus.js](chain/network/sovereign/conversionStatus.js) | 1.385 |
| 3 | Serviço de cabeçalhos e ferramenta da signet (fora do consenso) | [kobtc-relay.mjs](tools/kobtc-relay.mjs), [kobtc-signet.mjs](tools/kobtc-signet.mjs), [bitcoin.cjs](tools/kobtc/bitcoin.cjs) | 1.280 |
| 3 | Interpretador de contratos `.ko` (escopo da edição 1.10, ainda válido) | `chain/ko-program/`, [koPolicy.js](chain/vlock7sin-js/src/koPolicy.js) | — |

## Reproduzir

Node.js 24.22.2 ou superior da série 24:

```sh
npm ci --ignore-scripts
npm test
npm run attacks
npm run verify
```

`npm test` roda cerca de 300 testes, incluindo:

- quatro validadores locais com a conversão completa;
- quatro operadores independentes com mTLS de verdade (`tests/operator-v10-network.test.mjs`);
- cabeçalhos reais da mainnet e da signet como fixtures;
- vetores oficiais de BIP143, BIP173, BIP340, BIP341 e BIP350 na carteira de teste.

## Propriedades que devem valer

1. **Oferta fixa:** a soma das contas `v7…`, das Contas Merkle e da reserva é sempre 1.000.000.000 SND. Nenhum evento cria ou destrói SND.
2. **Conversão única:** cada saída do Bitcoin converte no máximo uma vez, em qualquer ordem de eventos e depois de qualquer reinício.
3. **Bitcoin de verdade:** um lote só nasce de uma transação num bloco da cadeia com mais trabalho conhecida a partir do bloco de partida, com as confirmações da gênese. Cabeçalhos seguem as regras do Bitcoin Core: prova de trabalho, ajuste a cada 2016 blocos, tempo mediano e versão mínima.
4. **Abertura antes de tudo:** nenhuma conversão vale antes da abertura, nem de bloco anterior ou igual ao da abertura.
5. **Sem replay entre redes:** a saída `KNTC` leva a etiqueta da rede (8 bytes do hash dos parâmetros), e todo evento leva a rede e a raiz anterior.
6. **KoBTC não se move:** o KoBTC é um registro e não tem transferência.
7. **Identidade presa:** cada conta fica presa à identidade híbrida da primeira transação. Uma Ed25519 roubada com outra ML-DSA-65 é recusada.
8. **Portão:** a política de uma conta só afrouxa ou some com as co-autorizações da política atual. A recuperação exige a autoridade originária e os co-signatários, e invalida o nonce pendente.
9. **Conta Merkle:** cada endereço `vq…` gasta uma vez, e as saídas ficam presas à assinatura.
10. **Determinismo:** os validadores honestos chegam à mesma raiz de estado, e a recuperação pelo WAL reproduz a mesma raiz.

## Modelo de ameaça

| Atacante | Pode | Não deve conseguir |
| --- | --- | --- |
| Fonte de cabeçalhos mentirosa | Deixar de enviar blocos ou enviar uma cadeia mais curta | Inventar blocos, trocar a cadeia por uma com menos trabalho, creditar sem prova |
| Quem converte | Enviar transações malformadas, de 64 bytes, coinbase, repetidas ou de outra rede | Receber SND sem queimar BTC, ou receber duas vezes |
| Ladrão de uma chave | Assinar com a chave roubada | Mover acima do limite do portão, trocar a política, enganar a ligação híbrida |
| Um validador malicioso (de 4) | Recusar, atrasar ou enviar propostas inválidas | Finalizar sozinho, divergir a raiz dos honestos |
| Operador de rede | Ver e atrasar o tráfego da malha | Entrar na malha sem certificado da CA dos operadores |

## Limites já declarados

- **Assinatura dos validadores:** redes v10 novas fecham com Ed25519 + ML-DSA-65 (3 de 4). Uma v10 criada antes da 1.20 continua só com Ed25519.
- **Fonte dos cabeçalhos:** o observador confia na cadeia com mais trabalho a partir do bloco de partida. A disponibilidade depende de algum serviço de cabeçalhos enviar os blocos.
- **Independência dos operadores:** fica declarada no roster, não verificada.
- **Carteira da ferramenta da signet:** é uma carteira de teste com a chave no disco, e recusa a mainnet.
- **Números da gênese de produção:** ainda não foram definidos (reserva, taxa, confirmações, bloco de partida).

## Fora de escopo nesta edição

- A abertura pública em si (decisão do fundador, depois desta auditoria).
- Custódia de chaves no computador do usuário.
- Serviços hospedados de terceiros (mempool.space, torneiras da signet).
- Questões jurídicas e regulatórias.

## O que esperamos da auditoria

- Relatório com cada achado, severidade, caminho de reprodução e correção sugerida.
- Revisão das correções e nova rodada dos testes.
- Parecer sobre as dez propriedades acima: quais ficam demonstradas e quais não.

## Pedido de proposta (texto para enviar)

> Konaet is an open-source native network (JavaScript, Node.js 24, ~8,800 lines in scope)
> whose v10 genesis converts burned bitcoin into its native asset through an in-consensus
> Bitcoin header observer (SPV), an OpenTimestamps-anchored opening and hybrid Ed25519 +
> ML-DSA-65 transfer authorization. We request a fixed-price proposal for a security review of
> the Priority 1 and 2 components listed in AUDIT-SCOPE.md, at commit `<commit>` of
> github.com/7dsol3/konaet-sovereign-spec, with a report and a fix review. The conversion is
> testnet-only (signet) until this review is complete.

## Relato e recompensa

Relatos seguem [SECURITY.md](SECURITY.md#relatar-problemas). A severidade usa o impacto sobre
as propriedades acima:

| Severidade | Exemplo |
| --- | --- |
| Crítica | Criar SND, converter duas vezes, creditar sem BTC queimado, mover saldo sem assinatura válida |
| Alta | Replay entre redes, burlar o portão ou a ligação híbrida, divergir a raiz entre validadores honestos |
| Média | Travar a rede com um evento válido, aceitar cabeçalho fora das regras sem crédito indevido |
| Baixa | Mensagens de erro incorretas ou limites documentados de forma imprecisa |

Os valores de recompensa por severidade são publicados pelo mantenedor nesta seção antes de
cada rodada de auditoria.
