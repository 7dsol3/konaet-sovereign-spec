# Autoria registrada no Bitcoin e na rede Konaet

A [Gênese 0](GENESE-0.md) da KONAET, assinada em 2 de dezembro de 2026, cita
estas provas de autoria e é assinada pela mesma chave.

**Ecossistema Konaet · Adilson Oliveira (7dsolv / 7dsol3)**

Em 1º de dezembro de 2026, o código do ecossistema Konaet foi resumido em um
manifesto: uma linha com o SHA-256 de cada arquivo, mais o nome do autor e a
data. O SHA-256 desse manifesto foi carimbado no Bitcoin pelo OpenTimestamps.
O manifesto e o código não foram publicados.

| | |
|---|---|
| Autor | Adilson Oliveira (7dsolv / 7dsol3) |
| Manifesto gerado em | 2026-12-01 04:39:32 UTC (01:39:32 em Brasília) |
| Conteúdo | 183.592 arquivos do ecossistema Konaet |
| SHA-256 do manifesto | `137394d312ca21fc689f5be31d40ce7c8a70626b7a711523b9a36e409292fef6` |
| Primeiro bloco | 978283, minerado em 2026-12-01 05:37:54 UTC (02:37:54 em Brasília) |
| Segundo bloco | 978298, minerado em 2026-12-01 07:07:54 UTC (04:07:54 em Brasília) |
| Comprovante | [autoria-20261201-043932Z.txt.ots](docs/autoria/autoria-20261201-043932Z.txt.ots) |

## Conferir

1. **Na página:** [7dsol3.github.io/konaet-sovereign-spec/autoria.html](https://7dsol3.github.io/konaet-sovereign-spec/autoria.html)
   lê o comprovante, refaz cada passo no navegador e compara o resultado com o
   bloco consultado em blockstream.info (ou mempool.space, se o primeiro não
   responder).
2. **No OpenTimestamps:** baixe o [comprovante](docs/autoria/autoria-20261201-043932Z.txt.ots)
   e arraste em [opentimestamps.org](https://opentimestamps.org/).
3. **À mão, em qualquer explorador de blocos:** o bloco 978283 tem raiz Merkle
   `0af509a24165a00c6480faf50316cf72d3df1db53564b69f1b25e84e35a02ce4` e o bloco
   978298 tem `9dae5e9f063aed76e999902cd54290d6b08d2eebbfc5c204c726406d95cb1ad2`.
   O comprovante leva do SHA-256 do manifesto até essas raízes usando só
   SHA-256 e concatenação de bytes.

O teste `tests/autoria-ots.test.mjs` lê o mesmo comprovante com o verificador
da página ([docs/autoria-ots.mjs](docs/autoria-ots.mjs)) e confere o hash e as
duas raízes.

## Registro nativo na rede Konaet

Depois do carimbo no Bitcoin, a autoria foi gravada na própria rede Konaet
como **Autoria Konaet · @7dsolv**: um evento assinado pela chave do endereço
do autor, enviado ao cartório Konaet e certificado pelos validadores.

| | |
|---|---|
| Autor | `v7mdybuppm663pjvr3voborwy26jqkrsvm` (chave pública `c823abdb…4660`) |
| Cartório Konaet | `v7g3rlqcivmtx5qzfafxvztuck6gxeffum`, calculado de `KONAET/CARTORIO/AUTORIA/v1`; ninguém tem a chave dele |
| Nota assinada | `KONAET-AUTORIA-v1 Autoria Konaet @7dsolv manifesto:137394d3…fef6 ots:da58f2e4…3f53 btc:978283,978298` |
| Evento | `6674348537f395d29086e98954d5090549881c7cbb5c10603619466686cf2eea` |
| Fechamento | 4, certificado por 3 de 4 validadores (gênese `e9c142e0…463c`) |
| Gravado em | 2026-12-01 14:24:45 UTC (11:24:45 em Brasília) |
| No Bitcoin | blocos 978352, 978353 e 978363; o primeiro às 16:28:51 UTC (13:28 em Brasília) |
| Registro | [registro-konaet.json](docs/autoria/registro-konaet.json) e o comprovante [registro-konaet.json.ots](docs/autoria/registro-konaet.json.ots) |

A nota cita o SHA-256 do manifesto, o SHA-256 do comprovante `.ots` e os dois
blocos. Por isso o registro nativo só pode ter sido gravado depois deles. O
próprio registro (`registro-konaet.json`, SHA-256 `dbcae20b…a0db`) também foi
carimbado pelo OpenTimestamps e entrou no bloco 978352: a data dele também não
depende de ninguém.

Para conferir:

1. **Na página:** a seção *04 / Rede Konaet* de
   [autoria.html](https://7dsol3.github.io/konaet-sovereign-spec/autoria.html)
   decodifica o evento, confere a assinatura Ed25519 do autor, calcula o
   endereço do autor e o do cartório, liga o evento ao fechamento 4 pela
   constelação e pela transição, e confere a assinatura de cada validador no
   certificado. Usa só SHA3-256 e a criptografia do próprio navegador. Por
   fim, lê o comprovante do registro e confere as raízes Merkle dos blocos.
2. **Com o código dos nós:** o teste `tests/autoria-registro.test.mjs` passa o
   mesmo registro pelo verificador da página
   ([docs/autoria-registro.mjs](docs/autoria-registro.mjs)) e pelo código da
   rede (`decodeEvent` e `PermissionedQuorum.verifyCertificate`), e mostra que
   mudar um byte da nota, uma assinatura ou a lista de atos derruba a
   conferência.

## O que a prova mostra

- Um manifesto com este SHA-256 já existia quando o bloco 978283 foi minerado.
  Não dá para criar depois outro arquivo com o mesmo hash, nem mudar a data sem
  reescrever o Bitcoin.
- O manifesto fica com o autor. Para provar a origem de um arquivo, ele
  apresenta o manifesto (que bate com o hash acima) e o arquivo (que bate com a
  linha dele no manifesto).
- O registro na rede Konaet mostra que a chave do endereço do autor assinou
  esta autoria e que os validadores certificaram o fechamento. A data que não
  depende de ninguém é a do Bitcoin.
- Nenhum código, nome de projeto ou nome de arquivo foi publicado.
- A prova registra a existência e a data; o uso do código continua regido pela
  [licença](LICENSE).
