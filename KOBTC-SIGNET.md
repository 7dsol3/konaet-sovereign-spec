# KoBTC na signet: a conversão rodando com BTC de teste

`tools/kobtc-signet.mjs` põe a conversão BTC → KoBTC → SND para rodar de ponta a ponta no seu PC.
O Bitcoin usado é o da **signet**, a rede de teste pública do Bitcoin: as moedas são de graça e
não têm valor.

- **Rede Konaet:** quatro validadores VLOCK7SIN na gênese v10, com a assinatura híbrida
  obrigatória e as regras de conta da 1.15.
- **Bitcoin observado:** os cabeçalhos da signet entram pelo consenso (perfil `signet` do
  observador, com o ajuste de dificuldade a cada 2016 blocos).
- **Abertura:** a rede abre por um carimbo no próprio Bitcoin.
- **Conversão:** o BTC queimado numa saída `KNTC` vira um lote de KoBTC e SND na conta de destino.

Os números desta gênese são **provisórios**, só para o teste. Os da gênese de verdade (reserva,
taxa, confirmações, bloco de partida) continuam sendo decisão do fundador.

| Parâmetro de teste | Valor |
| --- | --- |
| Reserva da conversão | 100.000.000 SND |
| Taxa | 1 BTC de teste = 1.000.000 SND (1 sat = 0,01 SND) |
| Confirmações | 2 |
| Mínimo | 10.000 sats |
| Janela de cabeçalhos | 144 blocos |

## Como rodar no Windows

1. Rode `RODAR-KOBTC.bat` (no pacote da rede de teste) ou, com o Node 24 instalado,
   `npm run kobtc` na pasta do projeto. O lançador procura o Node 24. Se não achar, ele baixa a
   versão oficial de nodejs.org e confere o SHA-256 publicado antes de usar.
2. A página abre em `http://127.0.0.1:7311`. Ela mostra os dois endereços da carteira de
   teste, `tb1q…` (P2WPKH) e `tb1p…` (Taproot), ambos da mesma chave.
3. Peça BTC de teste numa torneira da signet. A da Babylon (tbv-faucet.testnet.babylonlabs.io)
   só paga em Taproot, então use o `tb1p…`. Outras, como signetfaucet.com, aceitam os dois.
4. Com os fundos, o programa grava o carimbo de abertura no Bitcoin sozinho. Depois de
   2 confirmações, os validadores abrem a rede pelo bloco do Bitcoin.
5. Digite a quantidade em sats e clique em **Assinar e queimar na saída KNTC**. Depois de
   2 confirmações, a conta recebe o KoBTC e o SND.

Os dados ficam na pasta `.konaet-kobtc-signet` (ou na pasta de `KONAET_KOBTC_DATA`) e voltam
ao reabrir: a gênese, as chaves de teste, o WAL dos validadores e o histórico.

## Por que o envio vai direto aos nós da signet

Um nó do Bitcoin Core com a configuração padrão recusa, pela API `sendrawtransaction`, uma
transação que queima valor numa saída OP_RETURN (`maxburnamount` = 0). O mempool.space usa essa
API, então recusa a conversão. A regra fica só na API: pela rede P2P, a transação é padrão e
segue para os mineradores.

Por isso, o programa entrega a conversão direto a alguns nós da signet, achados pelas sementes
de DNS da rede. Ele faz o aperto de mão do protocolo, envia a transação e confirma com
`ping`/`pong`. O carimbo de abertura não queima valor e vai pela API normal.

Para converter de outra carteira, a página mostra o script da saída `KNTC` da sua conta. No
Bitcoin Core, envie com `sendrawtransaction <hex> 0 <valor queimado>` e cole o txid em
**Acompanhar**.

## O que fica conferido

| Parte | Como |
| --- | --- |
| Cabeçalhos da signet | Prova de trabalho, ligação e ajuste de dificuldade conferidos por cada validador (16 cabeçalhos reais nos testes, com o ajuste do bloco 332640) |
| Fonte de dados (mempool.space) | Cada cabeçalho é remontado e conferido pelo próprio hash. Os validadores aceitam só o que cumpre as regras do Bitcoin |
| Abertura | Prova `.ots` do hash do arquivo de abertura até a raiz Merkle de um bloco guardado, com 2 confirmações |
| Conversão | Transação, ramo Merkle, saída `KNTC` da rede, destino declarado e confirmações, conferidos no consenso |
| Carteira de teste | RIPEMD-160, bech32 (BIP173) e sighash P2WPKH (BIP143) contra os vetores oficiais; assinatura conferida pela pré-imagem, com S baixo |
| Carteira Taproot | Schnorr BIP340 contra os vetores oficiais; chave de saída BIP341, bech32m (BIP350) e sighash do caminho da chave; gasto misto Taproot + P2WPKH conferido também com a biblioteca embit |
| Envio P2P | Aperto de mão, transação e `ping`/`pong` contra um nó de teste |
| Ponta a ponta | Fundos, carimbo, abertura, conversão, recusa sem `KNTC`, página com sessão e reinício, numa cadeia regtest (`tests/kobtc-signet.test.mjs`) |

## Primeira execução real (5 de dezembro de 2026)

Rodou no Windows do fundador, com BTC de teste da signet. Todas as transações podem ser
conferidas em mempool.space/signet.

| Passo | Resultado |
| --- | --- |
| Rede | Gênese de teste `969265477fdeeae6…`, etiqueta `18409784d0c70d45`, Bitcoin observado desde o bloco 333764 |
| Fundos | 0,025 BTC de teste da torneira da Babylon no endereço Taproot da carteira |
| Carimbo de abertura | Tx `3cf049af6f2307209e5556f45b65d5057d821225263b0dcf8ceef3bb14e17164`, gastando a moeda Taproot (assinatura Schnorr aceita pela rede), no bloco 333779 |
| Rede aberta | Pelos 4 validadores, com 2 confirmações do bloco 333779 |
| Conversão | Tx `dc624796c207c56d16497d95d0c6abbb47e436252f52f5b18582e0223cb561b0`: 100.000 sats na saída `KNTC`, entregue a 4 nós da signet por P2P, propagada pela rede e minerada no bloco 333784 |
| Crédito | 100.000 sats em KoBTC e 1.000 SND na conta `v7xju4wstxzpjq3kadipy6k7rwba4jwbbo`; reserva de 100.000.000 para 99.999.000 SND |
| Consenso | Fechamento 13, os 4 validadores na mesma raiz `24f02f92aeecac9c…` |

## Limites

- Os quatro validadores rodam no mesmo PC: isso mostra o consenso funcionando, mas não tem a
  independência de uma rede com operadores diferentes.
- A carteira de teste confia no mempool.space para saber suas moedas e o estado das
  transações. Isso só afeta a carteira, não o consenso: os validadores conferem cada prova
  pelos cabeçalhos.
- A carteira recusa qualquer rede que não seja signet ou regtest.
- A conversão na mainnet abre ao público só pelo [roteiro de produção](PRODUCAO.md), com a
  revisão externa e a orientação jurídica registradas na lista de produção.
