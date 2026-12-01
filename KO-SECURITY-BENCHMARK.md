# Ataques conhecidos reescritos em .ko

**Edição 1.10.0 · perfil KONAET_KO_PROGRAM_V1**

Cada caso abaixo reproduz em `.ko` o mecanismo que permitiu um incidente
conhecido em contratos Solidity e registra o que o runtime Konaet faz com ele.
Todos os casos são testes executáveis; qualquer pessoa confere com:

```sh
npm run attacks
```

O comando roda [tests/ko-attack-benchmark.test.cjs](tests/ko-attack-benchmark.test.cjs)
e, junto do restante da suíte, [tests/ko-program-messages.test.cjs](tests/ko-program-messages.test.cjs)
e [tests/ko-asset-standard.test.cjs](tests/ko-asset-standard.test.cjs).

| Incidente | Ano | Mecanismo original | Resultado no .ko |
|---|---|---|---|
| The DAO | 2016 | Pagamento a um contrato externo antes de zerar o saldo; o contrato chamado reentrava em `withdraw` | Sem chamada externa síncrona: a fonte não compila (`KO_UNKNOWN_FUNCTION`). Recursão direta ou cruzada é recusada (`KO_RECURSION_FORBIDDEN`). Com mensagens entre contratos, o retorno só roda depois do saldo zerado e a transação inteira é desfeita |
| BeautyChain (BEC) | 2018 | `count * value` com aritmética que dava a volta; o produto virava zero e passava na checagem de saldo | O produto é recusado (`KO_OVERFLOW`) e o estado fica intacto |
| Parity multisig | 2017 | Inicializador público numa biblioteca compartilhada e destruição dessa biblioteca | Não existe `delegatecall` nem `selfdestruct`; o dono é fixado na implantação e só muda em duas etapas |
| GovernMental | 2016 | Laço sobre uma lista crescente que passou do limite de gas do bloco | Repetições só com constante até 256 (`KO_LOOP_LIMIT`); o trabalho é medido e o excesso desfaz a chamada |
| King of the Ether | 2016 | Falha de envio ignorada; o contrato seguia como se tivesse pago | Qualquer passo que falha desfaz estado e eventos da chamada |
| `tx.origin` | — | Autorização pela origem da transação permitia phishing por contrato intermediário | Só existe `caller`, derivado da chave que assinou; `origin` e `tx.origin` não existem |
| SmartBillions e loterias por bloco | 2017 | Aleatoriedade lida de dados do bloco, previsível ou influenciável | A linguagem não tem relógio, hash de bloco nem entropia; mesma entrada, mesmo resultado |
| Divisão ETH/ETC | 2016 | Transação assinada numa rede reaproveitada na outra | A assinatura vincula rede, contrato, raiz e revisão (`KO_NETWORK_MISMATCH`, `KO_STALE_STATE`) |
| Endereço curto | 2017 | Endereço truncado completado pelo decodificador deslocava a quantia | Endereço e quantidade precisam ser canônicos (`KO_ADDRESS_INVALID`, `KO_VALUE_INVALID`) |
| Corrida de `approve` do ERC-20 | 2016 | Gastador autorizado se antecipava à troca de limite; aprovações ilimitadas drenavam carteiras | O padrão [KNP-002](KO-ASSET.md) não tem gasto por terceiros; o verificador recusa `approve`, `transferFrom` e afins |
| Envio para o endereço nulo e emissão sem teto | — | Tokens perdidos em `0x0`; emissão acima do anunciado | KNP-002 recusa o endereço nulo, tem teto fixo no código e emissão que pode ser encerrada para sempre |

## O que estes testes não provam

- Um contrato `.ko` ainda pode ter erro de lógica escrito pelo autor. A
  linguagem elimina classes inteiras de falha; ela não revisa a regra de
  negócio.
- Segurança de chave privada, custódia e operação dos validadores ficam fora
  do contrato.
- O quórum atual roda em processos sob a mesma administração. Resistência
  contra validadores independentes mal-intencionados exige a rede pública
  descrita em [DEPLOYMENT.md](DEPLOYMENT.md).
- Solidity 0.8 também recusa estouro aritmético por padrão; no caso BEC a
  diferença é a ausência de qualquer modo sem checagem.
- As restrições têm custo: sem chamada síncrona entre contratos, sem laços
  variáveis e com limites de estado menores que os da EVM.

Comparar linguagens exige olhar os dois lados. Este documento registra o
lado verificável hoje: os mecanismos desses incidentes não passam pelo
runtime `.ko`.
