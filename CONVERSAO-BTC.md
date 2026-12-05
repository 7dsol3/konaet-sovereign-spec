# Conversão BTC → KoBTC → SND (gênese v10)

Na conversão, o BTC encerra a forma antiga no Bitcoin e o mesmo valor nasce na
Konaet como um lote de **KoBTC**, um recibo com origem conferível. O KoBTC dá
direito a **SND** da reserva de conversão, numa taxa travada na gênese.

Não existe reserva de BTC nem custódia. O BTC vai para uma saída que nenhum
script consegue gastar. A Konaet não altera o Bitcoin: se a forma antiga
continuasse gastável, o mesmo valor existiria duas vezes. Ninguém recebe o BTC,
nem o fundador.

> **Aviso.** A conversão não tem volta. O BTC convertido deixa de existir no
> Bitcoin e ninguém consegue recuperá-lo, nem a Konaet. O KoBTC não tem resgate
> e o SND pode valer zero. Esta edição traz o protocolo e os testes. Abrir a
> conversão na mainnet do Bitcoin para o público depende de revisão externa e
> de orientação jurídica, registradas na [lista de produção](PRODUCAO.md).

```mermaid
flowchart LR
  A[Carteira Bitcoin: saída OP_RETURN com valor e destino] --> B[Bloco do Bitcoin + N confirmações]
  B --> C[Observador Bitcoin no estado da rede]
  C --> D{Validadores VLOCK7SIN: prova válida?}
  D -- sim --> E[Lote de KoBTC com origem]
  E --> F[SND da reserva de conversão]
  D -- não --> G[Recusado: nada muda]
```

## O que entra na gênese v10

A v10 (`konaet-sovereign-genesis-v10-btc-conversion`, protocolo
`0.8.0-sovereign-btc-conversion.1`) é a v9 com a Gênese 0, mais a
[assinatura híbrida obrigatória](ASSINATURA-HIBRIDA.md) em toda transação de
conta, inclusive nos atos da conversão, e o campo `conversion`:

| Campo | Conteúdo |
| --- | --- |
| `bitcoinNetwork` | `mainnet` (regras reais), `signet` ou `regtest` (só para testes) |
| `checkpoint` | bloco de partida do observador: altura, cabeçalho de 80 bytes, início do período de dificuldade e os 10 tempos anteriores |
| `relayWindow` | quantos blocos recentes o observador guarda (144 a 4032) |
| `confirmations` | confirmações exigidas (1 a 100) |
| `minimumSats` | valor mínimo por conversão |
| `reserveAtomic` | SND da reserva, alocado na conta da reserva |
| `rate` | `window` (janela proporcional, blocos `startHeight` a `endHeight`) ou `fixed` (`sndAtomicPerBtc`) |
| `genesisAccountsRoot` | raiz das contas iniciais, calculada pelo construtor da gênese |
| `opener` (opcional) | conta `v7…` que envia a abertura; sem ele, qualquer conta abre. Obrigatório na [produção](PRODUCAO.md) |

A reserva fica no endereço `RESERVE_ADDRESS`, derivado do texto fixo
`KONAET/BTC-CONVERSION/RESERVE/v1`. Nenhuma chave pública produz esse endereço,
então ninguém assina saídas dele: só o ato de conversão tira SND dali. A soma
de toda a oferta continua exatamente 1.000.000.000 SND.

O hash dos parâmetros (`paramsHash`) entra no `parametersRoot` da gênese. Os
oito primeiros bytes dele são o identificador da rede na saída do Bitcoin.

## A saída de conversão no Bitcoin

Uma saída `OP_RETURN` com valor, num único push direto:

| Campo | Bytes | Conteúdo |
| --- | --- | --- |
| Marca | 4 | `KNTC` em ASCII |
| Versão | 1 | `0x01` |
| Rede | 8 | primeiros 8 bytes do `paramsHash` |
| Tipo de destino | 1 | `0x01` = endereço `v7…` (20 bytes); `0x02` = Conta Merkle `vq…` (32 bytes) |
| Destino | 20 ou 32 | bytes do endereço Konaet |

São 34 ou 46 bytes, abaixo do limite antigo de 80 bytes de dados. Com destino
`vq…` (1.15), o SND entra direto na Conta Merkle. Uma
transação com duas saídas `KNTC`, ou com `KNTC` em push não direto, é recusada
inteira (`CONVERSION_AMBIGUOUS`).

O Bitcoin Core recusa enviar saídas impossíveis de gastar com valor, a não ser
que o usuário aumente o parâmetro `maxburnamount` do `sendrawtransaction`. Essa
trava contra queima por engano é bem-vinda.

`node tools/conversao.mjs saida <genesis.json> <endereço-v7>` mostra o script
da saída para um destino. A ferramenta não assina e não envia nada.

## Observador Bitcoin no estado

A rede guarda os cabeçalhos do Bitcoin no próprio estado
(`chain/vlock7sin-js/src/bitcoinSpv.js`). Assim qualquer nó, inclusive um que
entra depois ou refaz o histórico pelo WAL, chega ao mesmo resultado sem
consultar explorador nem API.

Cada cabeçalho novo precisa:

1. ligar a um bloco guardado e ter altura seguinte;
2. ter o `nBits` exigido, com o ajuste de dificuldade a cada 2.016 blocos na mainnet;
3. ter o hash abaixo do alvo, e o alvo abaixo do limite da rede;
4. ter tempo maior que a mediana dos 11 blocos anteriores;
5. ter versão 4 ou maior.

A cadeia que vale é a com mais trabalho acumulado. Blocos mais antigos que a
janela são descartados. Os cabeçalhos chegam pelo ato `KONAET_BTC_HEADERS_V1`
(até 300 por ato). Qualquer conta pode enviá-los, porque cada um precisa de
prova de trabalho real.

## Abertura da rede

A rede v10 nasce fechada.

1. `node tools/conversao.mjs abertura <genesis.json> abertura.json` grava o
   arquivo de abertura: `{"schema":"konaet-btc-opening-v1","paramsHash":"…"}`.
2. O fundador carimba esse arquivo no OpenTimestamps.
3. Com o carimbo confirmado e os cabeçalhos no observador, qualquer conta envia
   o ato `KONAET_BTC_OPEN_V1` com a prova `.ots`.
4. Os validadores conferem que as operações da prova levam o hash do arquivo
   até a raiz Merkle de um bloco da cadeia com mais trabalho, com N confirmações.
5. A rede abre, e a altura desse bloco fica gravada. Só convertem transações em
   blocos acima dela. A abertura acontece uma vez (`ALREADY_OPEN`).

## Conversão e KoBTC

O ato `KONAET_BTC_CONVERT_V1` leva a transação, o hash do bloco, o ramo Merkle,
a posição e o destino declarado. Cada validador confere:

1. o bloco está na cadeia com mais trabalho, com N confirmações, depois da abertura;
2. o txid refeito sem testemunha sobe pelo ramo Merkle até a raiz do cabeçalho;
3. a transação não tem 64 bytes sem testemunha e não é a do minerador;
4. há exatamente uma saída `KNTC` válida, da rede certa, acima do mínimo;
5. o destino declarado é o escrito no Bitcoin;
6. o par (txid, saída) nunca foi convertido.

Cada conversão cria um lote: origem (txid e saída), bloco, satoshis, destino e
SND recebido. 1 satoshi = 1 unidade atômica de KoBTC (8 casas). O KoBTC não se
transfere: é o certificado do BTC convertido, preso ao endereço de destino.
Quem envia o ato não ganha nada; copiar a prova de outra pessoa não desvia o
valor.

## Taxa KoBTC → SND

- **Janela proporcional (`window`).** Conversões em blocos de `startHeight` a
  `endHeight` acumulam KoBTC. O SND só sai depois que o observador passa de
  `endHeight + relayWindow`, quando nenhuma prova da janela cabe mais. Então
  cada lote recebe, pelo ato `KONAET_BTC_CLAIM_V1`,
  `floor(reserva × sats do lote / sats da janela)`. A sobra da divisão inteira
  fica na reserva.
- **Taxa fixa (`fixed`).** O SND sai na hora:
  `floor(sats × sndAtomicPerBtc / 100.000.000)`, limitado ao que resta na
  reserva. Quando a reserva acaba, o lote de KoBTC continua registrado e recebe
  só o que restava.

O registro guarda até 5.000 lotes por rede.

Na janela, o preço do SND é descoberto por quem converte, não fixado pelo fundador:
`sats por SND = sats queimados na janela ÷ SND da reserva`. O validador mostra esse número em
`GET /bitcoin` (campo `rate.satsPerSnd`) enquanto a janela recebe provas, e o serviço de
cabeçalhos manda o `KONAET_BTC_CLAIM_V1` de cada lote quando ela fecha.

## Ataques testados

`chain/vlock7sin-js/tests/btc-conversion.test.js` e
`tests/btc-conversion-network.test.cjs`:

| Ataque | Resultado |
| --- | --- |
| Cadeia de cabeçalhos sem trabalho, fora de ordem, que não liga ou com tempo antigo | `BTC_HEADERS_INVALID` |
| Dificuldade antiga num bloco de ajuste (bloco real 977760) | `BTC_HEADERS_INVALID` |
| Bloco fora da cadeia com mais trabalho ou ainda não visto | `BTC_NOT_IN_BEST_CHAIN` |
| N − 1 confirmações | `BTC_UNCONFIRMED` |
| Ramo Merkle com um bit trocado ou posição errada | `BTC_MERKLE_MISMATCH` |
| Transação de 64 bytes | `BTC_TX_64_BYTES` |
| Transação do minerador | `BTC_COINBASE` |
| Mesma saída duas vezes, inclusive depois de reiniciar | `CONVERSION_REPLAY` |
| Queima de outra rede | `CONVERSION_WRONG_NETWORK` |
| Duas saídas `KNTC` ou push não direto | `CONVERSION_AMBIGUOUS` |
| Terceiro troca o destino | `CONVERSION_DESTINATION_MISMATCH` |
| Valor abaixo do mínimo | `CONVERSION_BELOW_MINIMUM` |
| Queima antes da abertura / rede fechada / segunda abertura | `CONVERSION_BEFORE_OPENING` / `NETWORK_NOT_OPEN` / `ALREADY_OPEN` |
| Prova `.ots` de outro arquivo | `OPENING_PROOF_INVALID` |
| Pagamento antes da janela fechar / duas vezes | `CLAIM_TOO_EARLY` / `CLAIM_REPLAY` |
| Lote gigante de cabeçalhos | `PROOF_TOO_LARGE` |
| Rede v9 recebendo ato da conversão | `BTC_CONVERSION_NOT_ACTIVE` |

Com dados reais da mainnet (`chain/vlock7sin-js/tests/fixtures/bitcoin-mainnet.json`,
60 cabeçalhos), os testes refazem o ajuste de dificuldade do bloco 977760,
conferem ramos Merkle de duas transações do bloco 978691 e confirmam a prova
`.ots` do selo pós-quântico nesse bloco, pela mesma regra da abertura.

Na rede de quatro validadores, cabeçalhos, abertura e conversão passam pelo
consenso com certificado de 3 dos 4. Um validador que entra depois recebe o
estado v10 pela sincronização, e um nó reiniciado refaz o mesmo estado pelo WAL.

## Rede de teste

O observador também aceita a `signet`, a rede de teste pública do Bitcoin. A conversão roda
de ponta a ponta com BTC de teste em [KOBTC-SIGNET.md](KOBTC-SIGNET.md).

## Limites desta edição

- A conversão roda no código e nos testes. Nenhuma rede v10 pública foi criada:
  a gênese de verdade depende das decisões do fundador (tamanho da reserva,
  parte do fundador, modelo de taxa, janela e bloco de partida) e das chaves dele.
- O observador segue as regras de consenso da mainnet para cabeçalhos. Ele não
  usa relógio local (regra das 2 horas), porque o resultado precisa ser igual em
  todos os nós. Reorganizações mais fundas que N depois de uma conversão aceita
  não desfazem a conversão; por isso N deve ser conservador.
- O perfil aceita `mainnet` e `signet`. A testnet4 não está no perfil; o `regtest` existe
  só para os testes.
- Redes v10 criadas antes da 1.20 fecham com validadores só Ed25519. As novas fecham com
  Ed25519 + ML-DSA-65 (ver [ASSINATURA-HIBRIDA.md](ASSINATURA-HIBRIDA.md#validadores-híbridos)).
