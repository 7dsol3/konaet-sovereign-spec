<img width="1536" height="1024" alt="O puzzle do dia — Konaet .ko" src="assets/puzzle-do-dia.png" />

<div align="center">
  <img src="assets/konaet-native-cover.svg" width="100%" alt="Konaet Soberana — tecnologia com identidade própria">

  <p><a href="ECOSYSTEM.md">Ecossistema Konaet</a> · <a href="https://7dsol3.github.io/konaet-sovereign-spec/">.ko Studio</a> · <a href="https://7dsol3.github.io/konaet-sovereign-spec/regras.html">Regras .ko</a> · <a href="https://7dsol3.github.io/konaet-sovereign-spec/genese.html">Gênese 0</a> · <a href="https://7dsol3.github.io/konaet-sovereign-spec/autoria.html">Autoria no Bitcoin</a> · <a href="KO-PROGRAM.md">Criar contratos</a> · <a href="https://wa.me/message/43CXZJ7NW2FPDO">Projetos e parcerias</a></p>
</div>

# Konaet Soberana

[KONAET: integração com o laboratório científico e o bot](ecosystem/README.md)
· [BTC Lab: testes e puzzles públicos com checkpoint local](btc-lab/README.md)

**Blockchain.com · coin-definitions:** a Konaet Native Chain (SND) foi
proposta no catálogo de ativos da Blockchain.com, validada pelo `check.sh` do próprio
repositório: [PR #599](https://github.com/blockchain/coin-definitions/pull/599).

**Native Chain · Console 1.21.0 · .ko Studio · Gênese v10**

![Trilha registrada dos três projetos, calculada e renderizada em MATLAB.](assets/konaet-ecosystem.gif)

[Execução verificada de 11/11/2026](https://github.com/7dsol3/konaet-sovereign-spec/actions/runs/43059464257):
59 verificações de bytes/procedência, 52 contratos Git, 19 testes do ativador e
finalização do compromisso em quatro processos validadores. [Dados e eventos](evidence/ecosystem-2026-11-11/ecosystem-report.json).
Animação de uma execução registrada; autenticação de App real e bancada física
não fazem parte desse ensaio. A versão 1.9 acrescenta validação causal ligada
a arquivos/fontes e um builder isolado para o BTC Lab importado.

Nós VLOCK7SIN, transações assinadas, consenso por quórum, sincronização,
persistência WAL e regras nativas `.ko`. Esta edição publica o código dos nós
e um console que inicia quatro processos validadores no seu computador.

[.ko Studio online](https://7dsol3.github.io/konaet-sovereign-spec/) ·
[Baixar para Windows](https://github.com/7dsol3/konaet-sovereign-spec/releases/latest/download/Konaet-Console-Windows-x64.zip) ·
[Releases](https://github.com/7dsol3/konaet-sovereign-spec/releases)

![Mapa de alto nível: regras .ko, validação, VLOCK7SIN e estado; Money DNA e ativos com identidades próprias.](assets/konaet-architecture.svg)

## Edição 1.21: produção na mainnet

- **[Produção na mainnet](PRODUCAO.md):** escopo `konaet-production`, só com a mainnet do
  Bitcoin, 6 confirmações ou mais, mínimo de 10.000 sats e validadores Ed25519 + ML-DSA-65.
  O status e o gateway passam a mostrar `monetaryValue: true`.
- **Conta de abertura na gênese (`opener`):** os quatro validadores só aceitam a abertura
  enviada por essa conta. Na produção ela é obrigatória e fica no computador do fundador.
- **Lista de produção:** na mainnet, o carimbo de abertura só sai com o parecer jurídico, o
  relatório da auditoria, as quatro autorizações de operador e a decisão do fundador, todos
  com sha256 conferido. Testado com quatro validadores e cabeçalhos reais da mainnet.

## Edição 1.20: validadores pós-quânticos

- **[Validadores híbridos na v10](ASSINATURA-HIBRIDA.md#validadores-híbridos):** cada voto de
  fechamento leva Ed25519 + ML-DSA-65, e o certificado precisa de 3 dos 4. Com isso, contas,
  transações e fechamentos da rede inteira ficam com assinatura pós-quântica.
- O gerador de gênese dos operadores exige validadores híbridos na v10, e o KoBTC cria redes
  novas assim. Testado com quatro operadores independentes, conferindo os certificados no WAL.

## Edição 1.19: carteira v10

- **[Carteira Konaet](CARTEIRA.md)** (`npm run carteira`): cria a conta com assinatura híbrida
  (Ed25519 + ML-DSA-65), guarda as chaves cifradas com a sua senha (scrypt + AES-256-GCM), mostra
  SND e KoBTC e envia para contas `v7…` e Contas Merkle `vq…` pelo gateway de um operador.
- **Gateway na v10:** aceita o envelope com a autorização híbrida, contas `vq…` e `GET /api/bitcoin`.
- Testada com quatro operadores independentes, mTLS e o gateway na frente.

## Edição 1.18: preço do SND pela janela e assinaturas medidas

- **Preço descoberto:** na taxa por janela, `GET /bitcoin` mostra quantos sats custou cada SND
  (BTC queimado na janela ÷ SND da reserva), e o serviço de cabeçalhos paga cada lote quando a
  janela fecha. Testado com quatro operadores independentes.
- **[Tamanho das assinaturas](ASSINATURA-HIBRIDA.md#tamanho-das-assinaturas)** medido: Ed25519
  64 bytes, KONAET híbrida 3.373 bytes, ML-DSA-87 4.627 bytes, SLH-DSA-256s 29.792 bytes.
- **[Autorização de operador](AUTORIZACAO-OPERADOR.md):** modelo da licença para rodar um
  validador.
- Ações do CI atualizadas (checkout, setup-node, upload/download-artifact, setup-dotnet).

## Edição 1.17: operadores independentes e pacote de auditoria

- **[Rede v10 com operadores independentes](OPERADORES-V10.md):** o gerador de gênese monta a v10
  a partir do roster público, o validador de operador aceita eventos de Bitcoin pelo `/submit` e
  mostra `/bitcoin`. O serviço de cabeçalhos (`npm run kobtc-relay`) fala só com o validador do
  próprio operador e não guarda carteira.
- **[Escopo da auditoria](AUDIT-SCOPE.md)** atualizado para a v10: componentes, dez propriedades,
  modelo de ameaça e o texto do pedido de proposta.

## Edição 1.16: KoBTC rodando com BTC de teste

- **[KoBTC na signet](KOBTC-SIGNET.md):** `npm run kobtc` sobe quatro validadores v10 no seu PC,
  observando a signet (a rede de teste pública do Bitcoin). A rede abre por um carimbo no
  próprio Bitcoin, e o BTC de teste queimado numa saída `KNTC` vira KoBTC e SND na sua conta.
- **Perfil `signet` no observador:** testado com cabeçalhos reais, incluindo o ajuste de
  dificuldade do bloco 332640.
- **Carteira de teste e envio direto aos nós da signet:** a API padrão dos nós recusa
  transações que queimam valor.

## Edição 1.15: portão de legitimidade e Conta Merkle no consenso

- **[Regras de conta na v10](REGRAS-DE-CONTA.md):** a conta registra a sua
  política; acima do limite, a transferência exige co-autorizações de aparelhos
  independentes; trocar ou revogar exige os co-signatários; a autoridade
  originária com os co-signatários recupera o saldo e invalida o nonce do ladrão.
- **Conta Merkle no estado:** depósito, gasto único por endereço com as saídas
  assinadas, e conversão BTC direto para `vq…`.

## Edição 1.14: assinatura híbrida obrigatória

- **[Ed25519 + ML-DSA-65 em toda transação da v10](ASSINATURA-HIBRIDA.md):**
  transferências, contratos e conversão levam as duas assinaturas sobre os
  mesmos bytes, presas à rede, à conta e ao nonce.
- **Conta presa à sua chave pós-quântica:** o estado guarda a identidade híbrida
  da primeira transação de cada conta. Uma Ed25519 roubada com outra ML-DSA-65
  é recusada. Desde a 1.20, os validadores também fecham com Ed25519 + ML-DSA-65.

## Edição 1.13: conversão BTC → KoBTC → SND

- **[Conversão](CONVERSAO-BTC.md):** o BTC encerra a forma antiga numa saída
  `OP_RETURN` com valor, que ninguém consegue gastar, e o mesmo valor nasce na
  Konaet como KoBTC, um recibo com origem conferível. O KoBTC dá direito a SND
  da reserva de conversão, sem custódia: ninguém recebe o BTC.
- **Observador Bitcoin no consenso:** a rede guarda os cabeçalhos do Bitcoin no
  estado e confere prova de trabalho, ajuste de dificuldade e cadeia com mais
  trabalho. Testado com 60 cabeçalhos reais da mainnet.
- **Gênese v10:** nasce fechada e abre quando o Bitcoin confirma a prova `.ots`
  do arquivo de abertura. Quatro validadores convertem, sincronizam e refazem o
  estado pelo WAL nos testes. A conversão no Bitcoin real espera revisão externa.

## Edição 1.12: selo pós-quântico e portão de legitimidade

- **[Selo pós-quântico da Gênese 0](GENESE-0.md#selo-pós-quântico):** a mesma
  chave Ed25519 do fundador e uma chave ML-DSA-65 (FIPS 204) assinam juntas o
  hash da Gênese 0, datado pelo Bitcoin. A página confere as duas assinaturas
  no navegador.
- **[Portão de legitimidade](AUTHORITY-GATE.md):** numa conta governada,
  assinatura válida não basta. Acima do limite da política, a transferência
  precisa de co-autorizações híbridas de aparelhos independentes; uma chave
  roubada sozinha é recusada pelo ledger.
- **[Conta Merkle](CONTA-MERKLE.md)** (1.12.1): o endereço `vq…` é a raiz
  Merkle de regras pós-quânticas (Ed25519 + ML-DSA-65, SLH-DSA e portão com
  prazo); o gasto revela só a regra usada e já assina o próximo endereço.

## Edição 1.10: ataques conhecidos, ativo próprio e assinatura pós-quântica

- **[Ataques conhecidos reescritos em .ko](KO-SECURITY-BENCHMARK.md):** The DAO,
  BEC, Parity, GovernMental, King of the Ether, `tx.origin`, aleatoriedade por
  bloco, replay ETH/ETC, endereço curto e corrida do `approve`, cada um como
  teste executável (`npm run attacks`).
- **[KNP-002](KO-ASSET.md):** padrão de ativo `.ko` sem gasto por terceiros,
  com teto fixo no código, emissão encerrável e troca de dono em duas etapas.
- **[Ed25519 + ML-DSA-65 nos contratos](KO-PROGRAM.md#assinatura-pós-quântica-ed25519--ml-dsa-65):**
  implantação e chamadas com as duas assinaturas, endereço híbrido próprio e
  política fixada no journal.
- **[Mensagens entre contratos](KO-PROGRAM.md#mensagens-entre-contratos-sem-reentrância):**
  chamadas enfileiradas, entregues só depois que o contrato atual termina,
  numa transação atômica.
- **[Regras .ko no navegador](https://7dsol3.github.io/konaet-sovereign-spec/regras.html):**
  o interpretador de políticas roda na página, sem servidor externo.

As assinaturas híbridas e as mensagens funcionam no runtime, na CLI e no
journal. Os perfis de consenso v7 e v8 continuam como estão e recusam esses
dois recursos até uma nova gênese. [Escopo para auditoria externa](AUDIT-SCOPE.md).

## Contratos .ko com estado e assinatura

O perfil **KONAET_KO_PROGRAM_V1** executa funções tipadas, storage, mapas,
eventos e chamadas internas, com inteiros `u128`, orçamento e rollback.
Chamadas Ed25519 vinculam o programa, o contrato, a rede e o estado ao pedido.
O journal Node revalida assinaturas e reproduz as transições ao recuperar.

Abra o **[.ko Studio](https://7dsol3.github.io/konaet-sovereign-spec/)**,
crie uma instância de `Counter.ko` e execute `increment` com `["7"]`.
O Studio roda no navegador e exporta recibos que o Node verifica e reproduz.
[Guia completo, exemplos e chave cifrada](KO-PROGRAM.md).

```mermaid
flowchart LR
  A["Fonte .ko"] --> B[Compilar e tipar]
  B --> C[Assinar Ed25519]
  C --> D[Verificar identidade e estado]
  D --> E[Executar com orçamento]
  E --> F[Estado, eventos e recibo]
```

Na **gênese v7**, esse perfil participa de transações tipadas de implantação
e chamada. Cada validador executa o programa; contas, contratos e recibos
entram na raiz antes do voto e da persistência. O console roda quatro
processos e exporta recibos com certificado de quórum.
[Usar contratos no consenso](KO-CONSENSUS.md).

Novas redes do console usam a **gênese v9**, que carrega a [Gênese 0](GENESE-0.md)
da KONAET. Ela mantém as regras da v8: permissões de implantação e cotas
por participante ficam comprometidas na gênese e na raiz do estado. Uma conta
não autorizada não ocupa o catálogo de contratos. Redes v7 existentes mantêm
suas regras e seus dados; não há migração automática de saldos ou gênese.
[Recuperação, capacidade e mudanças da edição 1.7](RECOVERY.md).

A edição 1.8.1 retoma automaticamente trabalho pendente quando o quórum
volta a se conectar. A homologação inclui VMs separadas com mTLS de ponta
a ponta, perda de quórum e recuperação de processo interrompido.
[Roteiro e critérios verificáveis](REMOTE-VALIDATION.md).

**Homologação de uma hora concluída:** quatro VMs Ubuntu, 415 transferências,
138 chamadas `.ko`, 554 fechamentos e a mesma raiz final. O roteiro incluiu
perda/retorno do quórum e SIGKILL com recuperação do estado.
[Resultados, relatos assinados e reprodução](VALIDATION-RESULTS.md).

![Execução real de uma hora: disponibilidade dos quatro processos, sequência finalizada e pico de memória observado.](assets/remote-endurance.svg)

Ao conferir um certificado recebido, fixe a identidade da rede com
`--genesis-id` e, quando disponível, a raiz anterior com `--previous-root`.
Essas referências devem vir de um canal confiável independente do recibo.
[Assinaturas, certificados e referências de confiança](KO-CONSENSUS.md#usar-no-console).

O Studio público executa a VM no navegador. O console Windows/Node executa
o consenso na sua instância local. Os saldos existentes da instalação
principal Konaet não são migrados para esses exemplos.

## Correções de inicialização

A edição 1.8.1 corrige uma corrida na criação concorrente do journal e a
reserva de portas dos testes mTLS. A verificação da publicação passa a
exigir os checks mais recentes, incluindo resultados de tags, sem aceitar
uma aprovação antiga no lugar de uma falha posterior.
[Causas, regressões e escopo da revisão](AUDIT-1.8.1.md).

## Integração em várias linguagens

O **[Konaet Polyglot Receipt Kit](polyglot/README.md)** prepara e confere
compromissos para `.ko` em **C, C++, C#, Python, Rust, Perl, Go e Node.js**,
com entrada Shell e especificação Wikitext/TeX. Os clientes preservam os
256 bits do compromisso em dois argumentos `u128`, sem arredondamento.

O harness compara vetores canônicos, rejeita entradas malformadas e envia
o resultado de cada cliente ao contrato real em quatro processos
validadores. A finalização é conferida pelo verificador Node do consenso.
Os clientes não contêm chaves ou privilégios de operador.

**Nove jobs aprovados no Linux**, com vetores comuns, limites de entrada
e registros `.ko` finalizados. Os certificados arquivados são conferidos
novamente por `npm run verify`. [Matriz e reprodução](polyglot/RESULTS.md).

## Recibos da rede social

`SocialReceiptRegistry.ko` recebe compromissos criptográficos de eventos
autorizados. O documento e seu salt ficam fora da cadeia; os validadores
executam o registro e produzem um certificado verificável. O SDK confere
gênese, contrato, assinatura, transição e inclusão do compromisso.
[Integração e proteção dos dados](SOCIAL-RECEIPTS.md).

As distribuições novas são construídas, testadas e assinadas pelo
[workflow de release](.github/workflows/signed-release.yml). O arquivo
`.sigstore.json` permite conferir a identidade de origem do pacote:

```sh
gh attestation verify Konaet-Console-Windows-x64.zip --repo 7dsol3/konaet-sovereign-spec --signer-workflow 7dsol3/konaet-sovereign-spec/.github/workflows/signed-release.yml
```

## Operação e entrada HTTPS

O [gateway](GATEWAY.md) consulta gênese, contas e contratos e encaminha
eventos já assinados para um operador. A chave de assinatura permanece
com quem envia a transação. Há limites de tamanho, tempo, concorrência e
requisições; o token privado do operador fica no servidor.

O gateway inicia em modo de leitura. Ative submissões somente atrás de
uma entrada autenticada. Consulte a [instalação do serviço Linux](deploy/validator/README.md)
para manter o processo do validador ativo, reiniciar em falhas e preservar
seu WAL. A prontidão verifica conectividade suficiente para quórum,
trabalho pendente e expiração de certificados. A malha supervisiona os
peers com ping/pong e encerra conexões que deixam de responder.

O teste de integração executa quatro operadores com mTLS, passa implantação
e chamada `.ko` pelo gateway, confere certificados e testa perda de quórum
e recuperação. O ensaio ocorre em loopback; os hosts externos continuam
dependendo da instalação pelos operadores.

## Identidade do ecossistema

| Ativo | Papel |
|---|---|
| <img src="assets/snd.svg" width="26" height="26" alt=""> **SINDRA · SND** | Unidade da gênese VLOCK7SIN, com política .ko e nove casas decimais |
| <img src="assets/naet.svg" width="26" height="26" alt=""> **NAET** | Unidade do ledger da aplicação Konaet |
| <img src="assets/kwrk.svg" width="26" height="26" alt=""> **Konaet Work · KWRK** | Unidade de trabalho do ecossistema |
| <img src="assets/kact.svg" width="26" height="26" alt=""> **Konaet Actum · KACT** | Unidade ligada à execução contabilizada pela aplicação |

**Money DNA:** `8.888.888.888.888` unidades simbólicas de referência da
política, com significado distinto de saldo financeiro ou cotação.
[Conheça as identidades e os fluxos](ECOSYSTEM.md).

## Seu primeiro projeto .ko

```sh
npm ci --ignore-scripts
npm run ko -- init minha-politica
npm run ko -- run minha-politica/SindraRuntime.ko minha-politica/transfer.json
npm run ko -- online minha-politica/SindraRuntime.ko minha-politica/transfer.json
```

O projeto inclui fonte, contexto de transferência e contexto de fechamento.
[Guia com exemplos, artefatos compilados e integração](KO-QUICKSTART.md).

## Usar no Windows

1. Baixe **Konaet-Console-Windows-x64.zip** nos assets da release atual.
2. Clique com o botão direito → **Extrair tudo**.
3. Abra a pasta extraída e dê dois cliques em **Iniciar-Konaet.bat**.

O navegador abre o console. Envie SND de teste entre Alice e Bob, acompanhe
os quatro processos, os fechamentos, a raiz e o histórico. O console também
compila e executa `.ko`. Use **Encerrar console** para parar os validadores.
Ao abrir novamente, a rede recupera os dados do WAL.

Em **Contratos .ko no consenso**, implante `Counter.ko` ou `RegistryToken.ko`,
execute funções e exporte o certificado. Confira-o com
`node tools/verify-contract-receipt.cjs RECEIPT.json`.

O ZIP inclui Node.js: não precisa instalar Node, npm ou configurar um roster.
As chaves de demonstração são geradas na primeira execução, dentro de
`.konaet-console-v7/`. Os saldos de demonstração não têm valor monetário e são
separados dos saldos da sua carteira Konaet.

O download automático **Source code (zip)** do GitHub é o código-fonte.
O aplicativo pronto para Windows é o asset **Konaet-Console-Windows-x64.zip**.

## Executar pelo código — Windows, Linux e macOS

Com Node.js 24.22.2 ou superior da série 24:

```sh
git clone https://github.com/7dsol3/konaet-sovereign-spec.git
cd konaet-sovereign-spec
npm ci --ignore-scripts
npm start
```

A única dependência é a cópia de runtime da biblioteca WebSocket `ws`, incluída
em `vendor/ws` com licença MIT. `npm ci` instala essa cópia local.
Para usar sem abrir o navegador automaticamente:

```sh
node tools/console.mjs --no-browser
```

## O que roda

| Componente | Código | Comportamento |
|---|---|---|
| Nó VLOCK7SIN | [SovereignNode.js](chain/network/sovereign/SovereignNode.js) | Recebe eventos, troca votos, finaliza por quórum e sincroniza peers |
| Ledger | [ledger.js](chain/vlock7sin-js/src/ledger.js) | Confere assinatura, saldo, nonce, estado e política `.ko` |
| Runtime `.ko` | [koPolicy.js](chain/vlock7sin-js/src/koPolicy.js) | Compila e executa nove regras padrão com inteiros exatos |
| Programas `.ko` | [runtime.js](chain/ko-program/runtime.js) | Compila funções, storage, mapas e eventos com orçamento e rollback |
| Chamadas assinadas | [auth.js](chain/ko-program/auth.js) | Ed25519, endereço derivado da chave, domínio e proteção contra replay de escritas |
| Journal de contratos | [store.js](chain/ko-program/store.js) | Persistência exclusiva e replay autenticado |
| Consenso de contratos v7 | [koState.js](chain/vlock7sin-js/src/koState.js) | Estado e recibos comprometidos na raiz, execução em cada validador e replay WAL |
| Evento de contrato | [contractEvent.js](chain/vlock7sin-js/src/contractEvent.js) | Envelope e assinatura externa vinculam programa, rede, nonce e raiz global |
| Gênese v9 | [SovereignGenesis.js](chain/network/sovereign/SovereignGenesis.js) | Vincula fonte, programa `.ko` e a Gênese 0 à identidade da rede |
| Gênese 0 | [Genesis0.js](chain/network/sovereign/Genesis0.js) | Registro inaugural: SHA3-512, assinatura do fundador e bloco do Bitcoin |
| Persistência | [persistence.js](chain/vlock7sin-js/src/persistence.js) | WAL, snapshots e recuperação do estado |
| Console | [console.mjs](tools/console.mjs) | Interface HTTP local, transferências assinadas e quatro processos |
| Operador | [runIndependentValidator.js](chain/scripts/runIndependentValidator.js) | Identidade individual, mTLS e configuração de malha privada |

O console online executa políticas sobre o contexto informado. O console
Windows executa também os nós e as transferências da sua própria rede local.
Operadores em outras máquinas usam o [guia de operação](DEPLOYMENT.md).

## Testar o funcionamento

```sh
npm test
npm run verify
```

O teste de integração inicia quatro processos distintos, envia transações
assinadas, verifica convergência, rejeita gasto sem saldo, encerra os processos
e recupera os mesmos saldos e raiz depois de reiniciar. Também testa o bloqueio
de requisições sem autorização local e a aplicação de `.ko`.
O CI executa os testes em Windows e Linux.
`npm run verify` também confere versões dos pacotes, manifesto e links
relativos da documentação, incluindo as imagens HTML no README.
Depois de editar um arquivo distribuído, execute `npm run manifest` e
`npm run verify` antes de publicar.

## Executar `.ko` pela linha de comando

```sh
npm run ko -- compile runtime/SindraRuntime.ko
npm run ko -- run runtime/SindraRuntime.ko examples/ko-transfer-context.json
npm run ko -- online runtime/SindraRuntime.ko examples/ko-transfer-context.json
```

O comando `online` executa na API pública e confere o hash do programa
retornado. [Formato, contexto e comandos](KO-RUNTIME.md).

## Gênese 0

> **The origin is not for sale.** Sovereignty Beyond Value · Soberania além do valor

O bloco 0 da KONAET carrega um registro inaugural, não uma manchete: o
princípio da rede, o autor Adilson Oliveira (7dsolv), o hash SHA3-512 do texto,
a assinatura da chave do fundador e o hash do bloco 978470 do Bitcoin, que prova
que o registro não foi escrito antes dele. O arquivo foi carimbado pelo
OpenTimestamps e entrou no bloco 978481: a origem fica presa entre dois blocos
do Bitcoin. Toda gênese v9 é obrigada a carregar exatamente este registro.
[Conferir no navegador](https://7dsol3.github.io/konaet-sovereign-spec/genese.html)
· [Registro e detalhes](GENESE-0.md)

## Autoria registrada no Bitcoin

O código do ecossistema Konaet, de Adilson Oliveira, está registrado no
Bitcoin desde o bloco 978283 (01/12/2026, 02:37 em Brasília): 183.592 arquivos
resumidos em um manifesto de SHA-256 `137394d3…fef6`, carimbado pelo
OpenTimestamps. O código e o manifesto não foram publicados.
A mesma autoria está gravada na rede Konaet como **Autoria Konaet · @7dsolv**,
assinada pela chave do endereço `v7mdybuppm663pjvr3voborwy26jqkrsvm` e
certificada pelos validadores no fechamento 4. O próprio registro também está
ancorado no bloco 978352 do Bitcoin.
[Conferir no navegador](https://7dsol3.github.io/konaet-sovereign-spec/autoria.html)
· [Comprovante e detalhes](AUTORIA.md)

## Licença e uso comercial

A partir da 1.10.0, este repositório é distribuído sob a
[Business Source License 1.1](LICENSE), de Adilson Oliveira (7dsol3).

- **Livre, sem contrato:** ler, estudar, compilar, testar, avaliar,
  conferir recibos, provas, assinaturas e vetores de conformidade, e fazer
  pesquisa de segurança relatada conforme [SECURITY.md](SECURITY.md).
- **Exige licença comercial do autor:** qualquer outro uso em produção,
  inclusive operar rede, nó, validador ou runtime de contratos baseado neste
  código, ou oferecê-lo dentro de produto ou serviço para terceiros.
- Cada versão passa para a GPL 2.0 ou posterior na data de mudança indicada
  em [LICENSE](LICENSE), no máximo quatro anos depois de publicada. A 1.10.0
  muda em 01/12/2030. Versões até a 1.9 continuam sob ISC.
- Componentes de terceiros mantêm suas licenças, listadas em [NOTICE](NOTICE).

Contato para licenças e parcerias: [7dsol3](https://github.com/7dsol3) ou
[Projetos e parcerias](https://wa.me/message/43CXZJ7NW2FPDO).

## Documentação

- [Operação e separação entre demonstração e rede pública](DEPLOYMENT.md)
- [Comece com .ko](KO-QUICKSTART.md)
- [Ecossistema, ativos e Money DNA](ECOSYSTEM.md)
- [Runtime .ko e formato da política](KO-RUNTIME.md)
- [Nomenclatura Konaet](NOMENCLATURE.md)
- [Perfil de evento assinado](PROTOCOL.md)
- [Portão de legitimidade: assinatura válida não é autorização](AUTHORITY-GATE.md)
- [Conta Merkle: endereço como raiz de regras pós-quânticas](CONTA-MERKLE.md)
- [Testes, resultados e escopo](EVIDENCE.md)
- [Segurança](SECURITY.md), [licença BUSL 1.1](LICENSE) e [componentes de terceiros](NOTICE)

O manifesto de distribuição confere a integridade dos arquivos publicados.
Consulte a [arquitetura e os recursos da Konaet](COMPARISON.md) para acompanhar
o caminho do fonte `.ko` até a execução pelos validadores.

Projeto de [7dsol3](https://github.com/7dsol3). As edições anteriores permanecem
nas tags.
