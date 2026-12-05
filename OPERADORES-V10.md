# Rede v10 com operadores independentes

Este guia põe a conversão BTC → KoBTC → SND para rodar com **quatro operadores diferentes**,
cada um na própria máquina, com a própria chave e o próprio certificado. Este guia é a rede de
teste (signet, sem valor): com o escopo de teste, o gerador de gênese recusa a mainnet
(`TEST_BITCOIN_NETWORK_ONLY`). A produção na mainnet segue o mesmo caminho, com escopo e regras
próprios, em [PRODUCAO.md](PRODUCAO.md).

| Papel | Quem | O que guarda |
| --- | --- | --- |
| Coordenador | O fundador | O roster público (chaves públicas e números da gênese) |
| Operador 0 a 3 | Quatro administradores diferentes | A própria seed, chave TLS, token de envio e WAL |
| Serviço de cabeçalhos | Qualquer operador (pode haver mais de um) | Uma conta própria, sem saldo e sem BTC |
| Quem converte | Qualquer pessoa | A própria carteira de BTC e a própria conta Konaet |

Nenhum arquivo privado passa de uma máquina para outra. O coordenador só recebe chaves
públicas. Cada operador assina antes a [autorização de operador](AUTORIZACAO-OPERADOR.md),
que é a licença para rodar um validador.

## 1. Cada operador cria a identidade

Node.js 24.22.2 ou superior da série 24, uma cópia conferida desta versão e:

```sh
npm ci --ignore-scripts
mkdir -p ~/konaet-operador && node chain/scripts/createOperatorIdentity.js ~/konaet-operador validator-0
```

Use o número do seu operador (`validator-0` a `validator-3`). O comando cria a seed Ed25519, o
segredo ML-DSA-65 do validador (`validator-N.consensus.secret.json`) e a parte pública. Envie ao
coordenador **só** o arquivo `validator-N.public.json`. A seed e os segredos ficam na sua pasta.
No `operator-config.json`, aponte `seedFile` e `consensusIdentityFile` para esses arquivos.

Gere também o certificado da malha (CN = `validator-N`, SAN = o IP privado ou da VPN), assinado
pela CA combinada entre os operadores. O passo a passo está em
[deploy/validator/README.md](deploy/validator/README.md).

## 2. O coordenador monta a gênese v10

Pegue o bloco de partida da signet (por padrão, 6 blocos abaixo do topo):

```sh
node tools/kobtc-relay.mjs ponto-de-partida > checkpoint.json
```

Monte o `roster.json` com as quatro chaves públicas, os números da gênese e o bloco de partida:

```json
{
  "scope": "private-testnet-no-value",
  "format": "konaet-sovereign-genesis-v10-btc-conversion",
  "consensusSignatureProfile": "ED25519_AND_ML_DSA_65_V1",
  "networkId": 77991234,
  "createdAt": "2026-12-05T00:00:00.000Z",
  "contractRuntime": "(AUTHORIZED_PROFILE de chain/vlock7sin-js/src/koConsensusProfile.js)",
  "nativePolicy": "(compileKoPolicy de chain/contracts-ko/SindraRuntime.ko)",
  "deploymentPolicy": { "schema": "konaet.contract-deployment-policy.v1", "deployers": [{ "address": "v7…", "maxContracts": 1 }] },
  "validators": [{ "id": "validator-0", "administratorId": "operador-a", "publicKey": "…", "publicIdentity": { "…": "de validator-0.public.json" } }],
  "allocations": [{ "address": "v7… (fundador)", "amountAtomic": "…" }, { "address": "(RESERVE_ADDRESS)", "amountAtomic": "…" }],
  "conversion": { "schema": "konaet-btc-conversion-v1", "bitcoinNetwork": "signet", "checkpoint": "(checkpoint.json)",
    "relayWindow": 144, "confirmations": 2, "minimumSats": "10000", "reserveAtomic": "…",
    "rate": { "model": "fixed", "sndAtomicPerBtc": "…" } }
}
```

Os quatro `administratorId` têm de ser diferentes, e cada validador entra com a `publicIdentity`
híbrida (o gerador recusa a v10 sem ela: `V10_HYBRID_VALIDATORS_REQUIRED`). A soma das alocações é 1.000.000.000 SND, e a
reserva precisa estar alocada no endereço sem chave da conversão. Depois:

```sh
node chain/scripts/buildIndependentGenesis.js roster.json genesis.json
```

Publique o `roster.json`, o `genesis.json`, o `genesisId` e o `genesisSha256`. Cada operador
roda o mesmo comando sobre o mesmo roster e confere que sai a mesma gênese, byte a byte.

## 3. Cada operador sobe o validador

O `operator-config.json` é o mesmo da [rede de operadores](deploy/validator/README.md), com a
gênese v10. Os peers precisam estar em IP privado ou de VPN, com mTLS obrigatório.

```sh
node chain/scripts/runIndependentValidator.js check operator-config.json
node chain/scripts/runIndependentValidator.js run operator-config.json
```

Na v10, a interface local do validador (loopback) acrescenta:

| Rota | O que devolve |
| --- | --- |
| `GET /bitcoin` | Bitcoin guardado (altura, hash, últimos 12 blocos), abertura, lotes de KoBTC, reserva e taxa (na janela, o preço descoberto em sats por SND) |
| `GET /bitcoin?hashes=h1,h2` | O mesmo, com as confirmações desses blocos |
| `GET /account/v7…` ou `/account/vq…` | Saldo de SND, KoBTC e nonce |
| `POST /submit` | Eventos de Bitcoin, de regras de conta e transferências, com a autorização híbrida |

## 4. O serviço de cabeçalhos

Roda ao lado de um validador e fala só com ele, pelo token do operador. Não tem carteira.

```sh
node tools/kobtc-relay.mjs identidade ~/konaet-relay
```

Crie `~/konaet-relay/relay.json`, com o token do seu validador copiado para `submit.token` na
mesma pasta:

```json
{
  "schema": "konaet.kobtc-relay.config.v1",
  "validator": "http://127.0.0.1:9201",
  "tokenFile": "submit.token",
  "seedFile": "relay.seed",
  "hybridFile": "relay.pq.json",
  "source": "https://mempool.space/signet/api",
  "pollSeconds": 30
}
```

```sh
node tools/kobtc-relay.mjs rodar ~/konaet-relay/relay.json
```

Cada cabeçalho é conferido pelos quatro validadores (prova de trabalho, ajuste de dificuldade,
tempo mediano). Uma fonte mentirosa não consegue inventar blocos; no máximo, deixa de enviar.
Por isso vale ter mais de um serviço, em operadores diferentes.

## 5. Abrir a rede

```sh
node tools/kobtc-relay.mjs carimbo ~/konaet-relay/relay.json
```

O comando mostra o hash da abertura. Grave esse hash numa saída OP_RETURN de valor zero na
signet, por exemplo com `bitcoin-cli -signet send '[{"data":"<hash>"}]'`. Depois:

```sh
node tools/kobtc-relay.mjs abrir ~/konaet-relay/relay.json <txid>
```

Com as confirmações da gênese, o serviço manda a prova e os quatro validadores abrem a rede.
Se a gênese tiver `opener`, só o relay com essa conta envia a abertura.

## 6. Converter

Quem converte monta, com a própria carteira, uma transação com a saída `KNTC` (o valor a
queimar vai nessa saída). O script da saída aparece na página do [KoBTC na signet](KOBTC-SIGNET.md)
ou sai de `encodePayload` e `outputScript` em `btcConversion.js`. Nós com configuração padrão só
aceitam enviar com o limite de queima liberado (`sendrawtransaction <hex> 0 <valor>`). Depois:

```sh
node tools/kobtc-relay.mjs converter ~/konaet-relay/relay.json <txid>
```

## O que fica conferido

`tests/operator-v10-network.test.mjs` sobe quatro validadores independentes, com pastas, chaves e
certificados próprios e mTLS de verdade, sobre uma cadeia Bitcoin regtest. Nele:

- **Gênese:** o mesmo roster dá a mesma gênese, e um roster de teste com a mainnet é recusado.
- **Token:** o token de outro operador é recusado no `/submit`.
- **Cabeçalhos e abertura:** os cabeçalhos chegam iguais aos quatro. A rede só abre com 2 confirmações.
- **Conversão:** 250.000 sats viram KoBTC e 2.500 SND nos quatro validadores. Uma transação sem `KNTC` é recusada. A mesma conversão enviada de novo é recusada na entrada.
- **Reinício:** dois validadores reiniciam pelo WAL e voltam na mesma raiz. O serviço continua mandando cabeçalhos.

## Limites

- A independência dos administradores é declarada no roster, não verificada pelo código.
- A interface local do validador e o `/submit` ficam em loopback. Para abrir envios ao público,
  use o [gateway](GATEWAY.md) com autenticação e limites.
- O código ainda não passou por auditoria externa ([AUDIT-SCOPE.md](AUDIT-SCOPE.md)).
