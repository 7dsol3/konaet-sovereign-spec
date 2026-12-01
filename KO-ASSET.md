# Ativo nativo .ko · KNP-002

**Edição 1.10.0 · perfil KONAET_KO_PROGRAM_V1**

KNP-002 define a interface de um ativo emitido por contrato `.ko`. É o padrão
próprio da Konaet para unidades de contrato; não é uma extensão do ERC-20.
A implementação de referência é [KonaetAsset.ko](chain/ko-program/examples/KonaetAsset.ko)
e o verificador de conformidade é [standards.js](chain/ko-program/standards.js).

As unidades de um contrato KNP-002 vivem no estado desse contrato. Elas não
são SND, NAET, KWRK ou KACT e não alteram o ledger SND.

## Interface obrigatória

| Função | Tipo | Comportamento |
|---|---|---|
| `transfer(recipient: address, amount: u128) -> u128` | escrita | Move do chamador para o destinatário. Recusa quantia zero, o próprio chamador e o endereço nulo |
| `mint(recipient: address, amount: u128) -> u128` | escrita | Só o dono, só com emissão aberta e sem passar de `maxSupply` |
| `closeMinting() -> u128` | escrita | Só o dono; encerra a emissão para sempre |
| `burn(amount: u128) -> u128` | escrita | O titular destrói unidades próprias e reduz a oferta |
| `proposeOwner(candidate: address) -> bool` | escrita | Só o dono; indica o próximo dono |
| `acceptOwner() -> bool` | escrita | Só o endereço indicado conclui a troca |
| `balanceOf(account: address) -> u128` | consulta | Saldo |
| `totalSupply() -> u128` | consulta | Oferta atual |
| `maxSupply() -> u128` | consulta | Teto fixado no código do contrato |
| `decimals() -> u128` | consulta | Casas decimais de exibição |
| `mintingIsOpen() -> bool` | consulta | Se ainda há emissão |
| `currentOwner() -> address` | consulta | Dono atual |

Eventos: `Transfer`, `Minted`, `Burned`, `MintingClosed`, `OwnerProposed` e
`OwnerAccepted`, com os campos tipados da implementação de referência.

**Proibido:** qualquer entrada de gasto por terceiros, como `approve`,
`transferFrom`, `allowance`, `increaseAllowance`, `decreaseAllowance`, `permit`
ou `operatorSend`. O verificador recusa esses nomes em qualquer combinação
de maiúsculas.

## Diferenças em relação ao ERC-20

| Tema | ERC-20 | KNP-002 |
|---|---|---|
| Gasto por terceiros | `approve` + `transferFrom`, com a corrida conhecida e aprovações ilimitadas | Não existe; só o titular move o próprio saldo |
| Teto de emissão | Não faz parte do padrão | `maxSupply` fixado no código, cujo hash identifica o contrato |
| Fim da emissão | Não faz parte do padrão | `closeMinting` irreversível |
| Troca de dono | Fora do padrão; costuma ser em uma etapa | Duas etapas; o novo dono precisa aceitar |
| Endereço nulo | Transferência para `0x0` costuma ser aceita | Recusada em transferência, emissão e troca de dono |
| Aritmética | Depende da versão do compilador | Inteiros exatos `u128`; estouro sempre desfaz a chamada |
| Assinatura | ECDSA secp256k1 | Ed25519 ou Ed25519 + ML-DSA-65 ([pós-quântica](KO-PROGRAM.md#assinatura-pós-quântica-ed25519--ml-dsa-65)) |

Sem `approve`, um contrato não puxa unidades de uma carteira. Para pagar um
contrato, o titular envia as unidades; com [mensagens entre contratos](KO-PROGRAM.md#mensagens-entre-contratos-sem-reentrância)
o contrato que recebeu pode responder na mesma transação.

## Verificar

```sh
node --test tests/ko-asset-standard.test.cjs
```

Os testes conferem a interface, o teto, o encerramento da emissão, as recusas,
a troca de dono em duas etapas e uma varredura de todas as funções públicas
com argumentos de borda chamadas por contas sem direito: nenhuma reduz o saldo
de outro titular.

## Limites deste perfil

O perfil `PROGRAM_V1` aceita até 4.096 entradas de mapas por contrato, então
um ativo KNP-002 atende até esse número de titulares com saldo. O Studio usa
o mesmo arquivo em [docs/examples/KonaetAsset.ko](docs/examples/KonaetAsset.ko).
