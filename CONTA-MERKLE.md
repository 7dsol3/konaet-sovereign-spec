# Conta Merkle — o endereço é uma raiz de regras

Na Conta Merkle, o endereço não é o hash de uma chave. É o hash da raiz Merkle
de várias **regras de gasto**, cada uma pós-quântica desde o primeiro dia.

| Folha | Regra | Por quê |
|---|---|---|
| `HYBRID` | Ed25519 + ML-DSA-65 (FIPS 204), as duas obrigatórias | Uso do dia a dia |
| `SLH_DSA` | SLH-DSA (FIPS 205), feita só de funções de hash | Outra família matemática: se os reticulados do ML-DSA caírem, esta folha continua de pé |
| `GATE` | k co-signatários híbridos, só a partir de uma sequência | Recuperação e valor alto, com prazo, no mesmo espírito do [portão de legitimidade](AUTHORITY-GATE.md) |

## Como funciona

- **Endereço `vq…`:** `SHA3-256("KONAET/MERKLE-ACCOUNT/ADDRESS/v1\0" || raiz)`,
  com 32 bytes. São 52 caracteres base32 depois do `vq`, contra 20 bytes do
  `v7`, para ter margem contra busca quântica.
- **Árvore:** folhas e nós usam domínios separados, os pares são ordenados e a
  conta tem no máximo 16 folhas (4 níveis). A mesma lista de folhas, em
  qualquer ordem, dá o mesmo endereço.
- **Gasto:** revela só a folha usada e o caminho até a raiz. As outras chaves
  continuam fora da vista.
- **Chave que não volta:** todo gasto assina também o **próximo endereço**. A
  chave exposta no gasto não protege mais saldo, porque o que sobra vai para
  uma raiz nova que ninguém viu.
- **O que a assinatura cobre:** a conta, o próximo endereço, o id do evento e o
  hash da folha. Trocar qualquer um deles derruba a assinatura.

## Comparação com a BIP 360 do Bitcoin

A BIP 360 cria a saída Pay-to-Merkle-Root e tira o gasto pela chave do
Taproot. As assinaturas pós-quânticas ficam para propostas seguintes. Aqui a
raiz Merkle já nasce com as regras pós-quânticas dentro, com duas famílias
diferentes e rotação obrigatória. A ideia de base é a mesma, a de compromissos
Merkle. A diferença é que uma rede pequena consegue entregar tudo de uma vez.

## Estado

O módulo é [merkleAccount.js](chain/vlock7sin-js/src/merkleAccount.js), com
testes de ataque em
[merkle-account.test.js](chain/vlock7sin-js/tests/merkle-account.test.js).
Os ataques testados são:

- mexer só no ML-DSA-65 ou só no Ed25519;
- adulterar a assinatura SLH-DSA;
- trocar a folha por uma do invasor;
- caminho falso ou longo demais;
- nó interno apresentado como folha;
- trocar o próximo endereço depois de assinar;
- reusar a raiz;
- usar a assinatura em outro evento;
- co-assinatura repetida ou de fora;
- portão antes do prazo.

Na **v10** (1.15), a Conta Merkle está no consenso: depósito, gasto único por
endereço com as saídas assinadas, e conversão BTC direto para `vq…`. Ver
[REGRAS-DE-CONTA.md](REGRAS-DE-CONTA.md). A v9 continua com endereços `v7` e
transferências Ed25519.
