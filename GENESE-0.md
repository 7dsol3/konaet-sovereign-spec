# Gênese 0 da KONAET

> **The origin is not for sale.**
> Sovereignty Beyond Value · Soberania além do valor

O dinheiro representa valor. A propriedade representa posse. A KONAET
estabelece um princípio anterior a ambos: a soberania verificável da
existência, da autoria e da causalidade. Antes de qualquer ativo, existe uma
origem. Antes de qualquer consenso, existe um acontecimento. A origem não está
à venda.

*7dsolv | KONAET Genesis 0*

## O registro

O Bitcoin guardou uma manchete de jornal no seu bloco 0. A KONAET guarda um
registro inaugural assinado, com hash, data e vínculo com as provas de autoria
anteriores. Arquivo: [`docs/autoria/genesis-0.json`](docs/autoria/genesis-0.json).

| | |
|---|---|
| Rede · bloco · evento | KONAET · 0 · `GENESIS_CAUSAL` |
| Autor | Adilson Oliveira (7dsolv) |
| Fundador | `v7mdybuppm663pjvr3voborwy26jqkrsvm`, a mesma chave da [Autoria Konaet](AUTORIA.md) |
| Assinado em | 2026-12-02 13:37:22.575 UTC (10:37:22 em Brasília) |
| Bloco anterior | nenhum (`previous_hash: null`) |
| Não antes de | bloco 978470 do Bitcoin, `000000000000000000011f4a919652f9ab74ad05d3dc252f550576adfca6a712` |
| SHA3-512 | `3b1b686a22492bd6852ff15b82bea7d9b8c0cd6f86eb4ab6933d2b3175749634` `0f109c527108142082653bf7f8524a2e1b2c20da6abee1913d220131eb3f8554` |
| Assinatura | Ed25519 da chave do fundador |
| Não depois de | bloco 978481 do Bitcoin (2026-12-02 14:05:07 UTC), também no 978495, pelo OpenTimestamps: [`genesis-0.json.ots`](docs/autoria/genesis-0.json.ots) |

A assinatura foi feita no computador do fundador; a chave não saiu de lá.

## Como o hash e a assinatura são feitos

1. Tira `hash` e `signature` do registro.
2. Codifica o resto com a codificação canônica dos nós
   (`canonicalBytes` em [causalGraph.js](chain/vlock7sin-js/src/causalGraph.js)).
3. `hash = SHA3-512("KONAET/GENESIS-0/v1\0" || bytes canônicos)`.
4. `signature = Ed25519(chave do fundador, "KONAET/GENESIS-0/SIGNATURE/v1\0" || hash)`.
5. O endereço `v7…` é derivado da chave pública, como todo endereço da rede.

Implementação: [Genesis0.js](chain/network/sovereign/Genesis0.js). Versão para
navegador: [genese-0.mjs](docs/genese-0.mjs).

## A data, presa ao Bitcoin dos dois lados

- **Não antes de:** o registro contém o hash do bloco 978470, que ninguém
  conhecia antes de o bloco ser minerado (2026-12-02 13:01:20 UTC).
- **Não depois de:** o arquivo foi carimbado pelo OpenTimestamps e entrou no
  bloco 978481 (2026-12-02 14:05:07 UTC; raiz Merkle
  `38c92d4b24be59fee669f237bcc3e6b4654c2f621589b3e2c9431975297168af`) e no
  978495. O registro já existia nesse momento.

A Gênese 0 foi escrita entre 10:01 e 11:05 de 2 de dezembro de 2026, em
Brasília, e isso se confere só com o Bitcoin.

## Na rede: gênese v9

A partir da 1.11.0, a gênese `konaet-sovereign-genesis-v9-foundation` carrega
o campo `foundation` com este registro. A gênese v9 mantém as regras da v8
(permissões de implantação, contratos `.ko`) e só é aceita se o registro for
exatamente a Gênese 0 oficial: texto, hash e assinatura do fundador. Uma rede
com outra origem, sem origem ou com o texto alterado é recusada pelos nós
(`GENESIS0_NOT_OFFICIAL`, `GENESIS0_REQUIRED`, `GENESIS0_INVALID`). O registro
oficial está fixado em
[chain/network/sovereign/genesis-0.json](chain/network/sovereign/genesis-0.json).
Como o registro faz parte do corpo da gênese, ele entra no `genesisId` de toda
rede v9. As redes novas do console já nascem na v9.

## Conferir

No navegador: [Gênese 0](https://7dsol3.github.io/konaet-sovereign-spec/genese.html).
A página refaz o SHA3-512, o endereço e a assinatura do fundador, compara a
chave com a da Autoria Konaet, consulta o bloco 978470 em blockstream.info ou
mempool.space e lê o comprovante do OpenTimestamps.

Sem a página, com Node 24:

```sh
node -e "const g=require('./chain/network/sovereign/Genesis0.js');console.log(g.verifyGenesis0(require('./docs/autoria/genesis-0.json')).hash)"
```

Carimbo, com o cliente oficial do OpenTimestamps:

```sh
ots verify docs/autoria/genesis-0.json.ots -f docs/autoria/genesis-0.json
```

## Limite da prova

A assinatura prova que a chave do fundador assinou este texto. Ela não prova,
sozinha, identidade civil nem titularidade jurídica: isso fica com o registro de
marca e os contratos. A data independente de qualquer pessoa é a do Bitcoin.
