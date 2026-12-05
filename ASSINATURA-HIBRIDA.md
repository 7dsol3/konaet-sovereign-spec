# Assinatura híbrida obrigatória na gênese v10

Na rede v10, toda transação de conta leva duas assinaturas sobre os mesmos
bytes: **Ed25519** e **ML-DSA-65** ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).
Isso vale para transferências, contratos `.ko` e atos da conversão BTC →
KoBTC → SND. E cada conta fica presa à identidade híbrida com que assinou pela
primeira vez.

## Validadores híbridos

Na v10 criada a partir da 1.20, cada validador vota com a mesma política das contas:
`ED25519_AND_ML_DSA_65_V1`. O certificado de cada fechamento junta os votos de pelo menos 3
dos 4 validadores, e cada voto só vale com as duas assinaturas certas. O teste dos operadores
independentes lê o WAL de um validador e confere todos os certificados. Uma ML-DSA-65
adulterada, mesmo com a Ed25519 certa, é recusada.

## Tamanho das assinaturas

Medido com a implementação do OpenSSL no Node.js 24, a mesma que a rede usa:

| Algoritmo | Assinatura | Chave pública | Pós-quântica |
| --- | --- | --- | --- |
| Ed25519 | 64 bytes | 32 bytes | Não |
| ML-DSA-44 | 2.420 bytes | 1.312 bytes | Sim |
| ML-DSA-65 | 3.309 bytes | 1.952 bytes | Sim |
| **KONAET híbrida (Ed25519 + ML-DSA-65)** | **3.373 bytes** | **1.984 bytes** | **Sim** |
| ML-DSA-87 | 4.627 bytes | 2.592 bytes | Sim |
| SLH-DSA-SHA2-256s | 29.792 bytes | 64 bytes | Sim |

A Konaet usa a ML-DSA-65 (nível 3 do NIST, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
junto com a Ed25519. Uma transação só vale com as duas, então continua segura enquanto uma
delas resistir. A SLH-DSA (só funções de hash, FIPS 205) é uma das folhas possíveis da
[Conta Merkle](CONTA-MERKLE.md), onde o tamanho pesa menos que a segurança de longo prazo.

## Regras de consenso

1. A gênese v10 exige o perfil `HYBRID_TRANSFER_PROFILE`. Uma v10 sem ele é
   recusada (`CONVERSION_HYBRID_REQUIRED`), e o ledger de um estado v10 liga a
   exigência sozinho: nenhuma configuração a desliga.
2. A autorização (`vlock7sin-hybrid-transfer-authorization-v1`, política
   `ED25519_AND_ML_DSA_65_IDENTITY_BOUND_V2`) assina os bytes canônicos do ato,
   que já contêm a rede, a conta remetente, o nonce, a sequência e a raiz
   anterior. A assinatura também se prende à impressão digital da identidade.
3. O Ed25519 da identidade híbrida precisa ser a própria chave da conta.
4. O estado guarda, para cada conta, a impressão digital da identidade com que
   ela assinou a primeira vez. Essa ligação entra na raiz do estado, no
   snapshot, na sincronização e no WAL. Depois disso, qualquer identidade
   diferente é recusada (`HYBRID_IDENTITY_MISMATCH`).

## Por que a ligação é necessária

Sem a ligação, quem obtivesse só a Ed25519 de uma conta (roubo hoje, ou um
computador quântico no futuro) poderia gerar uma ML-DSA-65 nova e assinar as
duas metades. A assinatura conferiria e a conta seria levada. Com a ligação, a
ML-DSA-65 que vale é a da primeira transação, feita quando a Ed25519 ainda era
segura.

## Testes

`chain/vlock7sin-js/tests/hybrid-v10.test.js` e
`tests/btc-conversion-network.test.cjs`:

| Tentativa | Resultado |
| --- | --- |
| Transação sem a autorização híbrida | `HYBRID_AUTHORIZATION_REQUIRED` |
| ML-DSA-65 adulterada, Ed25519 adulterada, ML-DSA-65 vazia ou ausente | `INVALID_HYBRID_AUTHORIZATION` |
| Autorização de outra transação | `INVALID_HYBRID_AUTHORIZATION` |
| Identidade híbrida com a Ed25519 de outra conta | recusada ao criar |
| Ed25519 da conta com uma ML-DSA-65 nova | `HYBRID_IDENTITY_MISMATCH` |
| A mesma transação de novo | recusada |
| Transação e autorização levadas a outra rede v10 | recusadas |
| Contrato `.ko` sem a autorização híbrida | `HYBRID_AUTHORIZATION_REQUIRED` |

Na rede de quatro validadores, a ligação chega igual a todos, ao validador que
entra depois e ao nó reiniciado. A prova de conta (`vlock7sin-ko-account-proof-v3`)
inclui a raiz das ligações.

## O que isso ainda não garante

- **Validadores de redes v10 antigas.** Desde a 1.20, as redes v10 novas fecham com
  validadores híbridos: cada voto leva Ed25519 (64 bytes) e ML-DSA-65 (3.309 bytes), e o
  certificado precisa de 3 dos 4. O gerador de gênese dos operadores e o KoBTC já criam redes
  assim. Uma gênese v10 criada antes, com validadores só Ed25519, continua valendo como foi
  criada: a gênese não muda depois de nascer.
- **Primeira transação.** A ligação é feita na primeira transação da conta. Ela
  protege enquanto essa primeira assinatura acontece com a Ed25519 ainda
  segura. Uma conta que nunca transacionou guarda a chave pública escondida
  pelo endereço até o primeiro gasto.
- **Aparelho comprometido.** Se as duas chaves ficam no mesmo aparelho e ele é
  invadido, o atacante tem as duas. A assinatura híbrida protege contra a
  quebra matemática da Ed25519, não contra o roubo do aparelho. Para isso
  servem autorização independente, limites, revogação e recuperação: o
  [portão de legitimidade](AUTHORITY-GATE.md) e a [Conta Merkle](CONTA-MERKLE.md),
  no consenso da v10 desde a 1.15 ([REGRAS-DE-CONTA.md](REGRAS-DE-CONTA.md)).
- **Rede v9.** A v9 continua só com Ed25519. A assinatura híbrida vale para as
  redes criadas com a gênese v10.
