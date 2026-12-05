# Autorização de operador de validador

**Modelo. Revise com o advogado antes de assinar.**

A [licença](LICENSE) da Konaet (Business Source License 1.1) não permite rodar um nó ou
validador sem licença comercial do autor. Este termo é essa licença, limitada a um validador
de uma rede Konaet. Preencha, assine e guarde uma via com cada operador.

---

**Licenciante:** Adilson Oliveira (7dsol3), autor da Konaet.

**Operador:** ______________________________ (nome ou razão social, documento, contato).

**Rede:** gênese `genesisId` ______________________________, `genesisSha256`
______________________________, validador `validator-__`.

### 1. O que fica autorizado

O operador pode instalar e rodar **um** validador da rede acima, com o código publicado pelo
licenciante em github.com/7dsol3/konaet-sovereign-spec. Pode também rodar o serviço de
cabeçalhos (`tools/kobtc-relay.mjs`) e o gateway (`tools/operator-gateway.mjs`) ligados a esse
validador.

### 2. Condições

1. **Código:** usar só versões publicadas pelo licenciante, sem mudar regras de consenso.
2. **Chaves:** gerar e guardar as próprias chaves na própria máquina, sem compartilhar com
   ninguém, nem com o licenciante.
3. **Uso:** não oferecer o código, nem produto ou serviço baseado nele, a terceiros. Não rodar
   outra rede com o mesmo código.
4. **Segurança:** relatar falhas e incidentes ao licenciante, como está em
   [SECURITY.md](SECURITY.md), sem divulgar antes da correção.
5. **Nome:** usar "Konaet" só para dizer que opera um validador da rede, sem falar em nome do
   projeto.
6. **Lei:** cumprir as leis do lugar onde o validador roda.

### 3. O que não está incluído

- O operador não recebe SND, participação ou pagamento por este termo. Remuneração, se houver,
  fica em acordo separado.
- O operador não tem custódia de fundos de ninguém. O validador confere e assina fechamentos,
  sem guardar BTC nem chaves de usuários.

### 4. Prazo e saída

Vale por 12 meses e renova sozinho por períodos iguais. Qualquer parte pode encerrar com aviso
de 30 dias. O licenciante pode encerrar na hora se uma condição do item 2 for descumprida.
Encerrado o termo, o operador desliga o validador e apaga a seed dele.

### 5. Responsabilidade

O software é fornecido como está, sem garantia, como diz a licença. Cada parte responde pelos
próprios atos. O operador responde pela segurança da própria máquina e das próprias chaves.

### 6. Foro

Lei brasileira. Foro da comarca de ______________________________.

Local e data: ______________________________

Licenciante: ______________________________ Operador: ______________________________
