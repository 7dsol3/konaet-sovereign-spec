# Regras de conta no consenso da v10

A partir da 1.15, o [portão de legitimidade](AUTHORITY-GATE.md) e a
[Conta Merkle](CONTA-MERKLE.md) fazem parte do estado da rede v10. Valem em
todos os validadores, entram na raiz do estado e sobrevivem ao WAL, à
sincronização e ao reinício. Todos os atos abaixo também exigem a
[assinatura híbrida](ASSINATURA-HIBRIDA.md) de quem envia.

## Portão de legitimidade

| Ato | Quem envia | Regra |
| --- | --- | --- |
| `KONAET_POLICY_SET_V1` | a própria conta | primeira política; assinada pela autoridade originária e pela conta |
| Transferência acima do limite | a própria conta | exige k co-autorizações, de aparelhos independentes, presas ao ato |
| `KONAET_POLICY_REPLACE_V1` | qualquer conta | troca ou revoga (`policy: null`) só com k co-autorizações da política **atual** |
| `KONAET_ACCOUNT_RECOVER_V1` | outra conta | autoridade originária + k co-signatários levam todo o saldo para outro endereço |

- **Registro único:** registrar de novo para escapar do portão é recusado
  (`POLICY_EXISTS`).
- **Chave roubada:** quem tem só as chaves da conta, mesmo as duas, move apenas
  o que a política deixa sem co-autorização (limite, lista de destinos, prazo).
  Não troca nem revoga a política sem os co-signatários.
- **Recuperação:** as aprovações assinam a rede, a conta, o destino, o hash da
  política e o nonce atual da conta. A recuperação aumenta esse nonce, então
  qualquer transação pendente deixada pelo ladrão deixa de valer, e as mesmas
  aprovações não servem de novo.
- **Transporte:** as co-autorizações viajam na mensagem da transação, na
  proposta de fechamento, no registro do WAL e na sincronização.
- **Limites desta versão:** conta governada não chama contrato `.ko` e não
  deposita em Conta Merkle (`AUTHORITY_EXTENSION_UNSUPPORTED`). Ela move valor
  por transferência ou por recuperação.

## Conta Merkle

| Ato | Regra |
| --- | --- |
| `KONAET_MERKLE_DEPOSIT_V1` | uma conta `v7…` deposita SND num endereço `vq…` |
| `KONAET_MERKLE_SPEND_V1` | o endereço `vq…` gasta uma única vez: saídas para `v7…`/`vq…` e o restante para o próximo endereço |
| Conversão BTC → `vq…` | o tipo de destino `0x02` da saída `KNTC` passa a valer: o SND entra direto na Conta Merkle |

- **O que o gasto assina:** a folha usada assina rede, endereço, próximo
  endereço e a lista de saídas. Trocar uma saída depois da assinatura é
  recusado (`WRONG_EVENT`). Qualquer conta pode enviar o gasto, porque ele não
  desvia nada.
- **Gasto único:** o endereço gasto fica registrado. Ele não gasta de novo nem
  recebe depósito, conversão ou saída (`MERKLE_ADDRESS_SPENT`).
- **Folhas:** valem as três da Conta Merkle: identidade híbrida, SLH-DSA (só
  hash) e portão com k co-signatários e prazo em sequência da rede.

## Transição das contas existentes

A v10 é uma rede nova; a v9 não muda. Na v10, as contas `v7…` (alocações da
gênese e destinos da conversão) seguem três caminhos, à escolha de cada dono:

1. **Continuar como está:** a conta fica presa à identidade híbrida da primeira
   transação.
2. **Registrar uma política:** a partir daí, valores acima do limite exigem
   co-autorização, e a recuperação fica disponível.
3. **Mudar para uma Conta Merkle:** depositar num endereço `vq…`, que só mostra
   a chave usada no momento do gasto.

## Testes

`chain/vlock7sin-js/tests/account-rules-v10.test.js` e
`tests/btc-conversion-network.test.cjs`:

| Tentativa | Resultado |
| --- | --- |
| Política registrada por outra conta | `POLICY_WRONG_ACCOUNT` |
| Transferência acima do limite com 0 ou 1 de 2 co-autorizações | `AUTHORITY_REJECTED` |
| Registrar de novo para afrouxar | `POLICY_EXISTS` |
| Revogar ou afrouxar só com a chave da conta, ou com co-autorizações insuficientes | `POLICY_REPLACE_UNAUTHORIZED` |
| Recuperação sem a autoridade originária, com co-signatários insuficientes ou enviada pela própria conta | `RECOVERY_UNAUTHORIZED` / `RECOVERY_INVALID` |
| Transação pendente do ladrão depois da recuperação | recusada (nonce) |
| Aprovações de recuperação usadas de novo | recusadas |
| Gasto Merkle com saídas trocadas, assinatura de outra chave ou acima do saldo | `WRONG_EVENT` / `BAD_SIGNATURE` / `INSUFFICIENT_BALANCE` |
| Segundo gasto ou depósito num endereço gasto | `MERKLE_ADDRESS_SPENT` |
| Conta governada depositando em Conta Merkle | `AUTHORITY_EXTENSION_UNSUPPORTED` |

Na rede de quatro validadores, a conta registra a política, uma transferência
acima do limite fecha com duas co-autorizações enviadas por outro nó, e a
política chega ao validador atrasado e ao nó reiniciado. A oferta total de
1.000.000.000 SND é conferida somando contas `v7…` e Contas Merkle.

## Ainda fora

- Redes v10 criadas antes da 1.20 fecham com validadores só Ed25519; as novas, com
  Ed25519 + ML-DSA-65.
- A integridade do aparelho (o "I" do portão) não é verificável pela
  assinatura; a co-autorização num segundo aparelho cobre a chave roubada sem
  depender disso.
