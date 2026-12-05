# Carteira Konaet v10

A carteira roda no seu computador e abre no navegador em `http://127.0.0.1:7320`. Com ela você:

- cria a sua conta Konaet;
- vê o saldo de SND e de KoBTC;
- envia SND para uma conta `v7…` ou para uma [Conta Merkle](CONTA-MERKLE.md) `vq…`;
- pega a saída `KNTC` da sua conta para converter BTC.

Cada envio sai com a [assinatura híbrida](ASSINATURA-HIBRIDA.md) (Ed25519 + ML-DSA-65) e
chega à rede pelo [gateway](GATEWAY.md) público de um operador.

## Como usar

```sh
npm run carteira
```

1. Na primeira vez, informe o endereço do gateway de um operador (https://…).
2. Crie a conta com uma senha de pelo menos 10 caracteres.
3. Guarde uma cópia do arquivo `conta.json` da pasta da carteira (`~/.konaet-carteira`, ou a
   pasta de `KONAET_CARTEIRA`). Sem o arquivo **e** a senha, ninguém abre a conta, nem você.
4. Para enviar, desbloqueie com a senha, informe o destino e o valor em SND (até 9 casas
   decimais) e clique em **Assinar e enviar**.

A carteira se bloqueia sozinha depois de 10 minutos sem uso.

## Como a chave fica guardada

| Parte | Como |
| --- | --- |
| Chaves | Seed Ed25519, chave ML-DSA-65 e chave ML-KEM-768, geradas no seu computador |
| Arquivo | `conta.json`, com o endereço em claro e as chaves cifradas |
| Cifra | AES-256-GCM, com a chave derivada da senha por scrypt (N = 2^17, r = 8, p = 1) |
| Na memória | Só enquanto a carteira está desbloqueada |
| Na rede | Só a chave pública e as assinaturas |

A página local só aceita pedidos de `127.0.0.1` com o token da sessão, e não carrega nada de
fora (política de conteúdo `'self'`).

## O que fica conferido

`tests/carteira.test.mjs` sobe quatro operadores independentes com mTLS e um gateway na frente
do operador 0. Nele:

- **Conta:** senha fraca é recusada, e o arquivo da conta não tem chave em texto puro.
- **Recebimento:** o fundador manda 1.000 SND para a carteira, com a assinatura híbrida.
- **Bloqueio:** carteira bloqueada não envia, e senha errada não abre.
- **Envios:** 250,5 SND vão para uma conta `v7…` e 10 SND para uma Conta Merkle. Os quatro
  validadores fecham na mesma raiz. Saldo insuficiente e destino inválido são recusados.
- **Reinício:** ao reabrir, a carteira começa bloqueada e com o histórico.

## Limites

- A carteira envia por um gateway só. Se ele estiver fora do ar, troque pelo de outro operador.
- Políticas do [portão de legitimidade](AUTHORITY-GATE.md) e gastos da Conta Merkle ainda
  são feitos pelas ferramentas de linha de comando, não pela página.
- A conversão de BTC usa a sua carteira de Bitcoin. Esta carteira só mostra a saída `KNTC` da
  sua conta.
