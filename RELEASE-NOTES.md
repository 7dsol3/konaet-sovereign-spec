KONAET 1.21.0 / Produção na mainnet

- **Escopo de produção** (`PRODUCAO.md`): `buildIndependentGenesis` aceita `konaet-production`
  só com a mainnet, `confirmations` ≥ 6, `minimumSats` ≥ 10000, `opener` e formato v10. O nome
  da rede é `Konaet`. O escopo de teste continua recusando a mainnet.
- **Validador:** aceita os dois escopos e recusa misturar escopo e rede (`SCOPE_GENESIS_MISMATCH`).
  O status mostra o escopo e `monetaryValue: true` na produção; o gateway repassa.
- **`opener` na conversão (consenso):** campo opcional da v10. Com ele, só essa conta envia a
  abertura (`OPENER_REQUIRED`). Sem ele, os parâmetros e o `paramsHash` das gêneses anteriores
  não mudam.
- **Relay:** comando `producao`; `carimbo` e `abrir` exigem a lista de produção na mainnet
  (`PRODUCTION_CHECKLIST_REQUIRED`) e a conta `opener` (`OPENER_MISMATCH`). Fonte padrão pela
  rede da gênese; fonte de outra rede é recusada. `ponto-de-partida [altura] [mainnet|signet]`.
- `createOperatorIdentity` aceita o escopo como terceiro argumento.
- Testes: `tests/producao.test.mjs` (rede de produção com 22 cabeçalhos reais da mainnet, linha
  de comando do carimbo, abertura só pelo `opener` com quatro operadores e mTLS, lista e fonte)
  e o teste do `opener` no ledger.

KONAET 1.20.0 / Validadores pós-quânticos na v10

- **Validadores híbridos:** a gênese v10 aceita `consensusSignatureProfile`
  `ED25519_AND_ML_DSA_65_V1`. Cada voto de fechamento leva Ed25519 (64 bytes) + ML-DSA-65
  (3.309 bytes), e o certificado junta 3 dos 4 validadores.
- `buildIndependentGenesis` exige validadores híbridos na v10 (`V10_HYBRID_VALIDATORS_REQUIRED`);
  o validador de operador usa o segredo de `createOperatorIdentity`.
- O KoBTC cria redes novas com validadores híbridos; o validador local carrega a chave ML-DSA-65.
  Redes v10 antigas, com validadores Ed25519, continuam como foram criadas.
- O teste dos operadores independentes confere todos os certificados no WAL e recusa uma
  ML-DSA-65 adulterada com a Ed25519 certa.

KONAET 1.19.0 / Carteira v10 e gateway com assinatura híbrida

- **Carteira** (`tools/carteira.mjs`, `npm run carteira`, `CARTEIRA.md`): conta criada no
  computador do usuário, chaves cifradas com senha (scrypt N=2^17 + AES-256-GCM), bloqueio
  automático, envio de SND para `v7…` (transferência) e `vq…` (depósito em Conta Merkle) com a
  autorização híbrida, saldo de SND e KoBTC, saída `KNTC` da própria conta e histórico.
- **Gateway** (`tools/operator-gateway.mjs`): envelope JSON v10 até 256 KiB, conferido antes de
  repassar; contas `vq…`; `GET /api/bitcoin` com campos limitados.
- Teste de ponta a ponta com quatro operadores independentes e o gateway
  (`tests/carteira.test.mjs`); montagem dos operadores compartilhada em `tests/operators-v10.mjs`.

KONAET 1.18.0 / Preço do SND pela janela, assinaturas medidas e autorização de operador

- **Taxa por janela nas ferramentas:** `GET /bitcoin` mostra a taxa e, na janela, os sats
  queimados e o preço descoberto (`rate.satsPerSnd`). O serviço de cabeçalhos manda o
  `KONAET_BTC_CLAIM_V1` de cada lote quando a janela fecha. Teste com quatro operadores: duas
  conversões de 300.000 e 100.000 sats recebem 3/4 e 1/4 da reserva.
- **Tabela de assinaturas** medida no Node.js 24 (`ASSINATURA-HIBRIDA.md`).
- **`AUTORIZACAO-OPERADOR.md`:** modelo de licença para operador de validador (BUSL).
- `CONVERSAO-BTC.md`: o perfil aceita mainnet e signet.
- Ações do GitHub atualizadas pelos SHAs propostos: checkout, setup-node, upload-artifact,
  download-artifact e setup-dotnet.

KONAET 1.17.0 / Operadores independentes na v10 e pacote de auditoria

- **Gênese v10 para operadores independentes** (`chain/scripts/buildIndependentGenesis.js`):
  o roster público com `format` v10 gera a gênese da conversão. Só redes de teste
  (`TEST_BITCOIN_NETWORK_ONLY` para a mainnet).
- **Validador de operador na v10** (`runIndependentValidator.js`): eventos de Bitcoin e de regras
  de conta pelo `/submit` com a autorização híbrida (e co-autorizações), `GET /bitcoin` e contas
  `vq…` em `/account`.
- **Serviço de cabeçalhos** (`tools/kobtc-relay.mjs`, `npm run kobtc-relay`): conta própria,
  sem carteira. Envia cabeçalhos, abre a rede pelo txid do carimbo e converte pelo txid.
- **Teste com quatro operadores independentes e mTLS de verdade**
  (`tests/operator-v10-network.test.mjs`): abertura, conversão, recusas e reinício.
- **Guia dos operadores** (`OPERADORES-V10.md`) e **escopo da auditoria** para a v10
  (`AUDIT-SCOPE.md`).

KONAET 1.16.0 / KoBTC rodando com BTC de teste na signet

- **KoBTC na signet** (`KOBTC-SIGNET.md`, `tools/kobtc-signet.mjs`, `npm run kobtc`): quatro
  validadores v10 no PC observam a signet, abrem a rede por um carimbo no Bitcoin e convertem
  BTC de teste em KoBTC e SND, com página local, estado salvo e reinício pelo WAL.
- **Perfil `signet` no observador Bitcoin** (`bitcoinSpv.js`): limite de prova de trabalho da
  signet e o ajuste de dificuldade com a multiplicação de 256 bits do Bitcoin Core. Testado com
  16 cabeçalhos reais e uma prova Merkle real (`btc-signet.test.js`).
- **Carteira de teste P2WPKH e Taproot** (`tools/kobtc/bitcoin.cjs`): recusa a mainnet;
  RIPEMD-160, bech32/bech32m, BIP143, Schnorr BIP340 e sighash BIP341 conferidos contra os
  vetores oficiais; prova de abertura `.ots` montada a partir da transação do carimbo.
- **Envio P2P aos nós da signet:** a API `sendrawtransaction` recusa queima de valor
  (`maxburnamount`), e a rede P2P aceita.
- **Primeira conversão real na signet:** carimbo de abertura no bloco 333779 e 100.000 sats
  convertidos no bloco 333784 (tx `dc624796…`), creditados como KoBTC e 1.000 SND pelos 4
  validadores (detalhes em `KOBTC-SIGNET.md`).
- O validador ganhou os comandos `submit-btc` e `btc-status`.
- Números da gênese de teste provisórios: 100 milhões de SND na reserva, 1 BTC de teste =
  1.000.000 SND, 2 confirmações.

KONAET 1.15.0 / Portão de legitimidade e Conta Merkle no consenso da v10

- **Regras de conta no estado** (`REGRAS-DE-CONTA.md`,
  `chain/vlock7sin-js/src/accountRules.js`): políticas do portão registradas
  pela própria conta (`KONAET_POLICY_SET_V1`), troca e revogação só com as
  co-autorizações da política atual (`KONAET_POLICY_REPLACE_V1`) e recuperação
  pela autoridade originária com os co-signatários
  (`KONAET_ACCOUNT_RECOVER_V1`), que leva o saldo e aumenta o nonce da conta.
- **Conta Merkle no estado:** depósito (`KONAET_MERKLE_DEPOSIT_V1`) e gasto único
  por endereço (`KONAET_MERKLE_SPEND_V1`), com as saídas presas à assinatura da
  folha. A conversão BTC aceita destino `vq…`.
- O ledger da v10 lê a política do estado; o nó transporta as co-autorizações na
  mensagem da transação, na proposta, no registro do fechamento e na
  sincronização. A raiz das regras entra no estado e na prova de conta v3.
- Testes novos: `chain/vlock7sin-js/tests/account-rules-v10.test.js`; a rede de
  quatro validadores passa a registrar política e fechar transferência
  co-autorizada.
- Ainda fora: assinatura híbrida dos validadores.

KONAET 1.14.0 / Assinatura híbrida obrigatória na v10

- **Gênese v10 exige o perfil híbrido** (`ASSINATURA-HIBRIDA.md`): toda
  transação de conta (transferência, contrato `.ko`, conversão) leva Ed25519 e
  ML-DSA-65 (FIPS 204) sobre os bytes canônicos do ato, que contêm rede, conta
  e nonce. O ledger de um estado v10 liga a exigência sozinho.
- **Ligação conta → identidade híbrida no estado:** a primeira transação de
  cada conta grava a impressão digital da identidade; outra identidade é
  recusada (`HYBRID_IDENTITY_MISMATCH`). A ligação entra na raiz do estado, no
  snapshot, na sincronização, no WAL e na prova de conta v3.
- Correções: a autorização híbrida confere a rede do próprio evento; eventos de
  contrato e de conversão aceitam a verificação sem rede explícita.
- Testes novos: `chain/vlock7sin-js/tests/hybrid-v10.test.js`; os testes da
  conversão e da rede de quatro validadores passam a assinar com as duas chaves.
- Ainda fora: assinatura híbrida dos validadores, portão de legitimidade e
  Conta Merkle no consenso.

KONAET 1.13.0 / Conversão BTC → KoBTC → SND e gênese v10

- **Conversão** (`CONVERSAO-BTC.md`): saída `OP_RETURN` com valor e dados
  `KNTC` (versão, rede e destino `v7…`). O BTC deixa de existir no Bitcoin; a
  rede cria um lote de KoBTC com origem (txid, saída, bloco) e paga SND da
  reserva sem chave `RESERVE_ADDRESS`. Taxa por janela proporcional ou fixa.
  KoBTC não se transfere nem tem resgate. A oferta total continua 1 bilhão.
- **Observador Bitcoin** (`chain/vlock7sin-js/src/bitcoinSpv.js`): cabeçalhos
  no estado da rede, prova de trabalho, ajuste de dificuldade a cada 2.016
  blocos, regra de tempo, cadeia com mais trabalho e ramo Merkle com txid sem
  testemunha. Recusa transação de 64 bytes e a do minerador.
- **Gênese v10** (`konaet-sovereign-genesis-v10-btc-conversion`, protocolo
  `0.8.0-sovereign-btc-conversion.1`): v9 com a Gênese 0 mais os parâmetros da
  conversão. Nasce fechada e abre com a prova `.ots` do arquivo de abertura
  confirmada num bloco do observador. Tipo novo de ato `vlock7sin-btc-event-v1`
  (cabeçalhos, abertura, conversão, pagamento), aceito pelo ledger, pelo WAL,
  pela sincronização e pelo nó. A v9 não muda.
- `tools/conversao.mjs`: grava o arquivo de abertura e mostra o script da saída
  `KNTC` de um destino, sem assinar nem enviar nada.
- Testes novos: `chain/vlock7sin-js/tests/btc-conversion.test.js` (ataques e 60
  cabeçalhos reais da mainnet, com o ajuste do bloco 977760 e a prova do selo
  no bloco 978691) e `tests/btc-conversion-network.test.cjs` (quatro validadores).
- Nenhuma rede v10 pública foi criada. A conversão no Bitcoin real espera
  revisão externa e orientação jurídica.

KONAET 1.12.2 / Selo pós-quântico gravado no Bitcoin

- O carimbo do selo pós-quântico (`docs/autoria/genesis-0-pq.json.ots`) foi
  confirmado no Bitcoin: bloco 978691 (2026-12-04 02:03:38 UTC) pelos
  calendários alice e bob do OpenTimestamps, bloco 978704 pelo catallaxy e
  bloco 978715 pelo eternitywall. Com o bloco 978685 citado no próprio selo, a
  ligação entre a chave Ed25519 da Gênese 0 e a chave ML-DSA-65 do fundador
  fica presa entre dois blocos do Bitcoin.
- A página da Gênese 0 passa a mostrar o selo como "Selado", com "Gravado no
  Bitcoin: bloco 978691", e confere a raiz Merkle de cada bloco.
- Teste novo com as raízes Merkle dos blocos 978691, 978704 e 978715.

KONAET 1.12.1 / Conta Merkle e selo na página da Autoria

- **Conta Merkle** (`CONTA-MERKLE.md`): endereço `vq…` de 32 bytes, hash da raiz
  Merkle de regras de gasto. Folhas Ed25519 + ML-DSA-65 (FIPS 204), SLH-DSA
  (FIPS 205, só hash) e portão com k co-signatários e prazo. O gasto revela só
  a folha usada e assina o próximo endereço; reusar a raiz é recusado. Módulo
  `chain/vlock7sin-js/src/merkleAccount.js`, ainda fora do consenso da v9.
- A página da Autoria ganha o passo "Selo pós-quântico": a chave do autor é a
  mesma ligada à ML-DSA-65 pelo selo da Gênese 0, conferido no navegador.
- Teste novo: `chain/vlock7sin-js/tests/merkle-account.test.js`.

KONAET 1.12.0 / Selo pós-quântico e portão de legitimidade

- **Selo pós-quântico da Gênese 0** (`docs/autoria/genesis-0-pq.json`): a mesma
  chave Ed25519 da Gênese 0 e uma chave ML-DSA-65 (FIPS 204) do fundador
  assinam juntas o hash SHA3-512 da Gênese 0. A identidade híbrida traz também
  ML-KEM-768 (FIPS 203). O selo cita um bloco do Bitcoin e foi carimbado pelo
  OpenTimestamps. Assinado no computador do fundador. A Gênese 0 e o
  `genesisId` da v9 não mudam. SHA3-512 `f6700e09…ecef`, não antes do bloco 978685 do Bitcoin.
- A página da Gênese 0 ganha o painel *03 / Selo pós-quântico*: refaz o
  SHA3-512, a impressão digital da identidade, a assinatura Ed25519 pela
  WebCrypto e a ML-DSA-65 pelo verificador de noble-post-quantum (MIT).
- `npm run verify` confere a Gênese 0 e o selo.
- **Portão de legitimidade** no ledger (`AUTHORITY-GATE.md`): política por
  conta assinada pela autoridade originária e pela própria conta; acima do
  limite autônomo, k co-autorizações Ed25519 + ML-DSA-65 presas ao evento. O
  ledger confere na entrada, no fechamento, no WAL e no snapshot. Contas sem
  política seguem como antes. A rede soberana ainda não lê políticas da gênese.
- Testes novos: `chain/vlock7sin-js/tests/authority-gate.test.js`,
  `tests/genesis0-pq.test.cjs` e `tests/genese-0-pq-browser.test.mjs`.

KONAET 1.11.1 / Gênese 0 gravada no Bitcoin

- O carimbo da Gênese 0 (`docs/autoria/genesis-0.json.ots`) foi confirmado no
  Bitcoin: bloco 978481 (2026-12-02 14:05:07 UTC) pelos calendários alice e bob
  do OpenTimestamps, e bloco 978495 pelo finney. Com o bloco 978470 citado no
  próprio registro, a origem fica presa entre dois blocos do Bitcoin.
- A página da Gênese 0 mostra "Não depois de: bloco 978481", confere a raiz
  Merkle de cada bloco e recusa comprovante que aponte outro bloco.
- Teste novo com as raízes Merkle dos blocos 978481 e 978495.

KONAET 1.11.0 / Gênese 0 e gênese v9

- **Gênese 0**: registro inaugural da KONAET em `docs/autoria/genesis-0.json`.
  Princípio *Sovereignty Beyond Value*, mensagem *The origin is not for sale.*,
  manifesto do fundador, autor Adilson Oliveira (7dsolv), hash SHA3-512 e
  assinatura Ed25519 da chave do fundador (a mesma da Autoria Konaet), feita no
  computador dele. Cita o hash do bloco 978470 do Bitcoin (não antes de) e as
  provas de autoria anteriores. Carimbado pelo OpenTimestamps.
- **Gênese v9** (`konaet-sovereign-genesis-v9-foundation`): regras da v8 mais o
  campo `foundation`. Os nós só aceitam a Gênese 0 oficial, fixada em
  `chain/network/sovereign/genesis-0.json`; origem diferente, ausente ou
  alterada é recusada. Redes novas do console nascem na v9. Redes v8 existentes
  continuam válidas.
- Página `docs/genese.html`: refaz no navegador o SHA3-512, o endereço e a
  assinatura do fundador, compara a chave com a da Autoria Konaet, consulta o
  bloco 978470 e lê o carimbo.
- Módulos `chain/network/sovereign/Genesis0.js` e `docs/genese-0.mjs`; testes
  `tests/genesis-0.test.cjs` e `tests/genese-0-browser.test.mjs`. Documento
  `GENESE-0.md`.

KONAET 1.10.3 / registro nativo ancorado no Bitcoin

- O registro `docs/autoria/registro-konaet.json` foi carimbado pelo
  OpenTimestamps e confirmado nos blocos 978352, 978353 e 978363 do Bitcoin
  (o primeiro em 01/12/2026, 13:28 em Brasília). Comprovante em
  `docs/autoria/registro-konaet.json.ots`.
- A seção *04 / Rede Konaet* de `docs/autoria.html` ganha o passo "Ancorado no
  Bitcoin": confere que o comprovante é do registro publicado e que cada
  bloco tem a raiz Merkle esperada.
- Teste novo em `tests/autoria-ots.test.mjs`.

KONAET 1.10.2 / Autoria Konaet gravada na rede Konaet

- Registro nativo **Autoria Konaet · @7dsolv** no fechamento 4 da rede Konaet:
  evento assinado pela chave do endereço `v7mdybuppm663pjvr3voborwy26jqkrsvm`,
  enviado ao cartório `v7g3rlqcivmtx5qzfafxvztuck6gxeffum` e certificado por
  3 de 4 validadores. A nota cita o manifesto, o comprovante `.ots` e os blocos
  978283 e 978298. Registro em `docs/autoria/registro-konaet.json`.
- Seção *04 / Rede Konaet* em `docs/autoria.html`: refaz no navegador o evento,
  a assinatura do autor, os endereços, o vínculo com o fechamento e o
  certificado do quórum.
- Verificador `docs/autoria-registro.mjs`, coberto por
  `tests/autoria-registro.test.mjs`, que também confere o registro com o código
  dos nós.

KONAET 1.10.1 / autoria registrada no Bitcoin

- Autoria do ecossistema Konaet registrada no Bitcoin pelo OpenTimestamps:
  manifesto de 183.592 arquivos com SHA-256 `137394d3…fef6`, atestado nos
  blocos 978283 e 978298. Código e manifesto não publicados. Ver `AUTORIA.md`.
- Página `docs/autoria.html`: lê o comprovante `.ots`, refaz cada passo no
  navegador e compara com a raiz Merkle do bloco em blockstream.info ou
  mempool.space; também compara um arquivo local com o hash registrado.
- Verificador sem dependências em `docs/autoria-ots.mjs`, coberto por
  `tests/autoria-ots.test.mjs`.

KONAET 1.10.0 / ataques conhecidos, KNP-002 e contratos pós-quânticos
=====================================================================

- Onze incidentes conhecidos de contratos Solidity reescritos em `.ko` como
  testes executáveis (`npm run attacks`): The DAO, BEC, Parity, GovernMental,
  King of the Ether, `tx.origin`, aleatoriedade por bloco, replay ETH/ETC,
  endereço curto, corrida do `approve` e envio ao endereço nulo.
- KNP-002: padrão de ativo `.ko` sem gasto por terceiros, com teto fixo no
  código, emissão encerrável e troca de dono em duas etapas. Verificador de
  conformidade e implementação de referência `KonaetAsset.ko`.
- Envelopes híbridos Ed25519 + ML-DSA-65 para implantação e chamadas, com
  endereço em domínio próprio, chaves cifradas (`keygen-hybrid`) e política
  fixada no journal.
- Mensagens entre contratos com `send` e `self`, entregues depois da chamada
  atual, em transação atômica com orçamento único (`executeTransaction`).
- Regras `ASSERT_V1` executadas no navegador pelo mesmo interpretador do Node.
  `ko online` passa a exigir um serviço próprio em `KONAET_KO_ENDPOINT`.
- Escopo para auditoria externa em `AUDIT-SCOPE.md`.
- Licença: a partir desta versão, Business Source License 1.1. Ler, testar,
  verificar recibos e pesquisar segurança continuam livres; uso comercial em
  produção exige licença do autor. Versões até a 1.9 seguem sob ISC.
  Componentes de terceiros listados em `NOTICE`.

Programas sem `send` mantêm o mesmo hash e o mesmo comportamento. Os perfis
de consenso v7 e v8 recusam envelopes híbridos e contratos com mensagens;
ativá-los no consenso exige uma nova gênese. Redes, saldos e contratos
existentes não são migrados.

KONAET 1.9.0 / integração verificável e builds isolados
====================================================

- Ponte MATLAB liga artefatos dos três projetos por SHA-256, revisões Git,
  contexto de execução e eventos causais. O finalizador exige referência de
  confiança independente e recusa vetores válidos de outra execução.
- O harness original finaliza o compromisso em quatro processos, numa cópia
  isolada da revisão commitada, sem alterar os vetores do checkout.
- BTC Lab importado permanece byte a byte. Seu builder operacional usa SDK
  .NET 10.0.404, fontes explícitas e inventário exato. Imports por diretório,
  response files automáticos e fontes NuGet externas ficam desativados.
- Estado local v2 separado do v1; sessões de puzzle não rodam em runners.
- GIF e PNG MATLAB de uma execução real do protocolo acompanham os eventos,
  dados e certificado. A demonstração não é telemetria ao vivo.
- Integração passa a fazer parte dos checks obrigatórios da main. Transporte
  Ubuntu usa somente mirrors sondados; Dependabot e ownership foram ativados.

A evidência arquivada inclui 59 verificações do adaptador, 52 contratos Git e
19 testes do ativador, além da finalização. Os 187 testes do runtime, os nove
clientes polyglot, regressões de build e checkpoint possuem checks separados.
Esses números medem contratos de software, não acurácia universal.

O ZIP continua construído e testado pelo workflow de release, com atestação
Sigstore. O SDK .NET é pré-requisito separado para o worker local. Nenhuma
chave de App, chave de operador ou solução privada de puzzle é distribuída.

As redes, gêneses, saldos e contratos existentes não são migrados. A operação
permanente da rede, avaliação independente e hardware físico continuam
requerendo implantação e ensaios próprios.

Correções preservadas da edição 1.8.1
-----------------------------------

- Corrige uma corrida entre readdir e lstat na implantação concorrente do journal:
  o temporário de outro inicializador pode desaparecer sem causar ENOENT indevido.
- Mantém a exclusividade da implantação e a recusa de entradas não regulares.
- Reserva portas dos fixtures até a inicialização dos operadores mTLS, evitando
  a janela de colisão observada em uma execução Linux da tag 1.8.0.
- A conferência de prontidão exige o resultado mais recente de cada check
  obrigatório; uma aprovação antiga não encobre uma falha posterior.
- CI Windows/Linux inclui 12 rodadas de implantação com dois escritores.
- Kit multilíngue, contratos, gêneses, formatos e saldos mantidos.
- Windows ZIP construído e testado pelo GitHub Actions, com proveniência
  Sigstore assinada pela identidade do workflow e bundle para conferência.
- main protegida por pull request, CI Windows/Linux, bloqueio de force push
  e exclusão, com as regras também aplicadas aos administradores.

As redes e os saldos existentes mantêm suas regras. A homologação remota de
uma hora permanece publicada com seus relatos assinados. Hospedagem da
rede social e dos validadores é uma ativação operacional separada.
