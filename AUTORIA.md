# Autoria registrada no Bitcoin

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

## O que a prova mostra

- Um manifesto com este SHA-256 já existia quando o bloco 978283 foi minerado.
  Não dá para criar depois outro arquivo com o mesmo hash, nem mudar a data sem
  reescrever o Bitcoin.
- O manifesto fica com o autor. Para provar a origem de um arquivo, ele
  apresenta o manifesto (que bate com o hash acima) e o arquivo (que bate com a
  linha dele no manifesto).
- Nenhum código, nome de projeto ou nome de arquivo foi publicado.
- A prova registra a existência e a data; o uso do código continua regido pela
  [licença](LICENSE).
