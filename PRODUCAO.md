# Produção na mainnet

**Edição 1.21.0 · gênese v10 (conversão BTC → KoBTC → SND)**

Esta edição traz tudo o que a Konaet precisa para rodar com BTC de verdade, na mainnet do
Bitcoin. A rede de produção tem escopo próprio, regras mais duras e uma conta de abertura
nomeada na gênese. A conversão não abre sozinha. Ela começa quando o fundador grava o
carimbo de abertura no Bitcoin e a conta dele envia a abertura. O comando do carimbo só
anda com a lista de produção completa.

> **Aviso.** Na mainnet a conversão não tem volta. O BTC convertido deixa de existir no
> Bitcoin e ninguém consegue recuperá-lo, nem a Konaet. O KoBTC não tem resgate e o SND
> pode valer zero. A lista de produção registra o parecer jurídico e a auditoria externa
> antes da abertura.

## O que muda na produção

| | Rede de teste | Produção |
| --- | --- | --- |
| Escopo (`scope`) | `private-testnet-no-value` | `konaet-production` |
| Bitcoin | signet ou regtest | mainnet |
| Confirmações | a partir de 1 | 6 ou mais |
| Mínimo por conversão | livre | 10.000 sats ou mais |
| Quem envia a abertura | qualquer conta, ou a `opener` se houver | só a conta `opener` nomeada na gênese |
| Validadores | Ed25519 + ML-DSA-65, 3 de 4 | Ed25519 + ML-DSA-65, 3 de 4 |
| Nome da rede | Konaet private independent testnet no value | Konaet |
| `monetaryValue` no status e no gateway | `false` | `true` |
| Carimbo de abertura | livre | só com `producao.json` completo |

O gerador de gênese recusa uma produção fora dessas regras: `PRODUCTION_REQUIRES_MAINNET`,
`PRODUCTION_CONFIRMATIONS_AT_LEAST_6`, `PRODUCTION_MINIMUM_AT_LEAST_10000_SATS`,
`PRODUCTION_OPENER_REQUIRED` e `PRODUCTION_REQUIRES_V10`. O escopo de teste com a mainnet
continua recusado (`TEST_BITCOIN_NETWORK_ONLY`). O validador recusa subir uma gênese da
mainnet com o escopo de teste, e o contrário também (`SCOPE_GENESIS_MISMATCH`).

## O que é regra de consenso e o que é procedimento

**Os quatro validadores conferem** (consenso, na gênese e em cada fechamento):

- cabeçalhos da mainnet com prova de trabalho, ajuste de dificuldade e tempo mediano;
- confirmações, mínimo, reserva e taxa fixados na gênese;
- abertura só pela conta `opener`. Uma prova certa enviada por outra conta é recusada
  (`OPENER_REQUIRED`), inclusive pela conta do fundador que recebeu as alocações;
- assinatura híbrida em toda transação de conta e em todo voto de fechamento.

**As ferramentas conferem** (procedimento, antes de agir):

- a lista de produção (`producao.json`) antes do `carimbo` e do `abrir` na mainnet;
- a conta do relay igual à `opener` da gênese (`OPENER_MISMATCH`);
- a fonte do Bitcoin da mesma rede da gênese (`RELAY_SOURCE_NETWORK_MISMATCH`).

Quem mudar a ferramenta pula a lista, mas continua sem conseguir abrir a rede: a abertura
precisa da chave da conta `opener`, que fica só no computador do fundador.

## Roteiro

### 1. Antes do código

- **Advogado:** parecer sobre a conversão no Brasil e nos países onde ela será oferecida.
- **Auditoria externa:** contratada pelo [escopo de auditoria](AUDIT-SCOPE.md), com as
  correções feitas e revisadas.
- **Operadores:** quatro administradores diferentes, cada um com a
  [autorização de operador](AUTORIZACAO-OPERADOR.md) assinada.
- **Números da gênese:** reserva, taxa (fixa ou janela), confirmações, mínimo, janela do
  observador, bloco de partida, `networkId`, `createdAt` e alocações.

### 2. O fundador cria a conta de abertura

No computador do fundador, numa pasta que só ele usa:

```sh
node tools/kobtc-relay.mjs identidade C:\konaet-abertura
```

O endereço `v7…` que aparece é a `opener` da gênese. A seed (`relay.seed`) e a chave
ML-DSA-65 (`relay.pq.json`) não saem dessa pasta.

### 3. Cada operador cria a identidade de produção

```sh
node chain/scripts/createOperatorIdentity.js ~/konaet-operador validator-0 konaet-production
```

Envie ao coordenador só o `validator-N.public.json`.

### 4. O coordenador monta a gênese de produção

Bloco de partida da mainnet (por padrão, 6 abaixo do topo):

```sh
node tools/kobtc-relay.mjs ponto-de-partida 0 mainnet > checkpoint.json
```

Para escolher a altura, troque o `0` pela altura desejada. O `roster.json` é o mesmo de
[OPERADORES-V10.md](OPERADORES-V10.md#2-o-coordenador-monta-a-gênese-v10), com estas diferenças:

```json
{
  "scope": "konaet-production",
  "format": "konaet-sovereign-genesis-v10-btc-conversion",
  "consensusSignatureProfile": "ED25519_AND_ML_DSA_65_V1",
  "conversion": { "schema": "konaet-btc-conversion-v1", "bitcoinNetwork": "mainnet", "checkpoint": "(checkpoint.json)",
    "relayWindow": 144, "confirmations": 6, "minimumSats": "10000", "reserveAtomic": "…",
    "rate": { "model": "fixed", "sndAtomicPerBtc": "…" },
    "opener": "v7… (conta de abertura do fundador)" }
}
```

```sh
node chain/scripts/buildIndependentGenesis.js roster.json genesis.json
```

A saída mostra `"scope": "konaet-production"`. Publique o `roster.json`, o `genesis.json`,
o `genesisId` e o `genesisSha256`. Cada operador refaz e confere a mesma gênese, byte a byte.

### 5. Os operadores sobem os validadores

No `operator-config.json`, `"scope": "konaet-production"`. Depois:

```sh
node chain/scripts/runIndependentValidator.js check operator-config.json
node chain/scripts/runIndependentValidator.js run operator-config.json
```

O `/status` mostra `scope: konaet-production` e `monetaryValue: true`.

### 6. Serviços de cabeçalhos

Como na rede de teste, com a fonte da mainnet (o padrão quando a gênese é da mainnet):

```json
{
  "schema": "konaet.kobtc-relay.config.v1",
  "validator": "http://127.0.0.1:9201",
  "tokenFile": "submit.token",
  "seedFile": "relay.seed",
  "hybridFile": "relay.pq.json",
  "source": "https://mempool.space/api",
  "pollSeconds": 30
}
```

Uma fonte própria (esplora no seu servidor) também serve. O relay recusa uma fonte da
signet ou da testnet numa gênese da mainnet.

### 7. A lista de produção

Na pasta do relay do fundador (a da conta de abertura), copie os arquivos e crie o
`producao.json`:

```json
{
  "schema": "konaet.producao.checklist.v1",
  "parecerJuridico": { "arquivo": "parecer.pdf", "sha256": "…" },
  "relatorioAuditoria": { "arquivo": "auditoria.pdf", "sha256": "…" },
  "autorizacoesOperadores": [
    { "arquivo": "operador-0.pdf", "sha256": "…" },
    { "arquivo": "operador-1.pdf", "sha256": "…" },
    { "arquivo": "operador-2.pdf", "sha256": "…" },
    { "arquivo": "operador-3.pdf", "sha256": "…" }
  ],
  "decisaoFundador": { "genesisId": "…", "data": "AAAA-MM-DD", "abrirConversaoAoPublico": true }
}
```

O sha256 de cada arquivo sai de `certutil -hashfile parecer.pdf SHA256` no Windows ou de
`sha256sum parecer.pdf` no Linux. Para conferir:

```sh
node tools/kobtc-relay.mjs producao C:\konaet-abertura\relay.json
```

O comando lista o que falta: arquivo ausente, hash que não confere, arquivos repetidos,
`genesisId` diferente do validador ou decisão sem `abrirConversaoAoPublico: true`.

### 8. O carimbo de abertura

```sh
node tools/kobtc-relay.mjs carimbo C:\konaet-abertura\relay.json
```

Com a lista completa, o comando mostra o hash da abertura. Grave esse hash numa saída
OP_RETURN de valor zero na mainnet, com a sua própria carteira, por exemplo:

```sh
bitcoin-cli send '[{"data":"<hash>"}]'
```

A taxa dessa transação sai da sua carteira. Depois:

```sh
node tools/kobtc-relay.mjs abrir C:\konaet-abertura\relay.json <txid>
node tools/kobtc-relay.mjs rodar C:\konaet-abertura\relay.json
```

Com 6 confirmações, o relay manda a prova e os quatro validadores abrem a rede. Daí em
diante, qualquer pessoa converte com a própria carteira (veja
[OPERADORES-V10.md](OPERADORES-V10.md#6-converter)). Um nó Bitcoin Core com configuração
padrão só envia a saída `KNTC` com o limite de queima liberado
(`sendrawtransaction <hex> 0 <valor>`).

## O que fica conferido

`tests/producao.test.mjs`:

- **Rede de produção:** quatro validadores híbridos com escopo `konaet-production` sobem uma
  gênese da mainnet com bloco de partida real (977748). O relay manda 22 cabeçalhos reais
  da mainnet (977749 a 977770) e os quatro chegam ao mesmo bloco. Um cabeçalho real com o
  nonce trocado é recusado. O `/status` e o gateway mostram `monetaryValue: true`.
- **Carimbo pela linha de comando:** sem `producao.json`, o `carimbo` sai com
  `PRODUCTION_CHECKLIST_REQUIRED` e não mostra o hash. Com a lista completa, mostra o hash e
  o comando da mainnet. Uma fonte da signet é recusada.
- **Escopo:** o validador recusa a gênese da mainnet com o escopo de teste.
- **Gênese:** recusa signet, menos de 6 confirmações, mínimo abaixo de 10.000 sats, sem
  `opener` e fora da v10.
- **Abertura:** com quatro operadores e mTLS, outra conta com o carimbo e a prova certos é
  recusada pelos quatro validadores; a conta `opener` abre com a mesma prova.
- **Lista:** arquivo trocado depois de anotado, operadores faltando ou repetidos, `genesisId`
  errado, decisão sem abertura, arquivo fora da pasta, parecer igual à auditoria e schema
  errado são recusados.

`chain/vlock7sin-js/tests/btc-conversion.test.js` confere a regra do `opener` no ledger: outra
conta e a do fundador são recusadas, o `opener` entra na identidade da gênese, e uma gênese
sem `opener` continua como antes.

## Limites

- A lista confere arquivos e hashes, não o conteúdo do parecer nem do relatório.
- A independência dos operadores continua declarada no roster, não verificada pelo código.
- A carteira da ferramenta da signet recusa a mainnet. Na mainnet, quem converte usa a própria
  carteira de Bitcoin.
- Os números da gênese de produção são decisão do fundador e não estão no código.
- Uma gênese v10 de teste criada antes da 1.21 não tem `opener`: nela qualquer conta abre.
