# Escudo Pós-Quântico — onde está a criptografia que vai vencer

> **⚠️ Projeto de portfólio, v0.1.** A demo analisa um projeto **fictício** ([exemplos/loja-ficticia](exemplos/loja-ficticia)).
> O Escudo é um scanner estático: ele **não prova segurança**, não substitui auditoria, não quebra criptografia e
> não atesta conformidade.

## A dor

RSA, curvas elípticas (ECDSA, ECDH, Ed25519, X25519) e Diffie-Hellman podem ser quebrados por um computador quântico
grande o bastante. A versão final da **NIST IR 8547** (outubro de 2026) marca todos esses algoritmos como obsoletos
depois de **2030** e proibidos depois de **2035** nas normas do NIST, qualquer que seja o tamanho da chave.

O problema prático vem antes do prazo: **ninguém sabe onde essa criptografia está**. Ela aparece no JWT do login, na
assinatura do webhook, no nginx, no SSH do deploy, no certificado que vale até 2032 e na configuração do agente que
chama ferramentas. E o tráfego gravado hoje pode ser decifrado depois ("colher agora, decifrar depois"). O Escudo
faz o primeiro passo: **inventário com arquivo e linha, prioridade e plano**.

## Demo

**Painel, sem instalar nada:** [`docs/index.html`](docs/index.html), com o inventário em
[`docs/cbom.json`](docs/cbom.json) e [`docs/inventario.md`](docs/inventario.md) e o plano em
[`docs/plano.md`](docs/plano.md).

Na "Loja Fictícia", o Escudo encontrou:

| | |
|---|---|
| Arquivos analisados | 15 |
| Achados | **30**: 21 vulneráveis ao quântico, 4 fracos já hoje, 4 já pós-quânticos, 1 a conferir |
| Inventário | **24 ativos**: 11 P1, 8 P2, 1 P3, 4 OK |
| Arquivo de armadilhas (`falsos_positivos.py`) | **0 achados**, 1 linha suprimida de propósito |

**Alguns achados:**
- JWT `RS256` no login e `ES256` no serviço de notificações; o verificador ainda aceita `alg: none` (P1, fraco hoje).
- Webhook assinado com ECDSA P-256 e cofre de pagamentos com RSA-OAEP (dados em repouso: P1).
- nginx com TLS 1.0/1.1 e suítes ECDHE/DHE; SSH sem troca de chaves híbrida.
- Certificado RSA-2048 lido do arquivo e **válido até 2032** (P1).
- ECDH em Node.js e Java, ECDSA em Go.
- **Já pós-quânticos:** o painel interno com `X25519MLKEM768`, ML-KEM-768 e ML-DSA-65.

Todos os números acima são conferidos por teste (`tests/test_demo_cli_tls.py`).

## Como rodar

```bash
python -m venv .venv && source .venv/bin/activate && pip install -e ".[dev]"   # Windows: .venv\Scripts\activate
escudo escanear CAMINHO/DO/PROJETO --saida reports/meu-projeto        # local, sem rede
pytest
```

- `escudo demo` regera `docs/` a partir do projeto fictício.
- **No CI:** `escudo escanear . --falhar-em P1` sai com código 1 se houver ativo P1. Use para barrar **novo** uso
  vulnerável.
- **Supressão:** uma linha com `escudo: ignorar` é suprimida e **contada** no relatório. O próprio Escudo usa isso em
  duas linhas que só identificam o tipo de uma chave.
- **Checagem TLS (opcional):** `escudo tls HOST --porta 443 --autorizado` faz **uma** conexão TLS comum, com
  validação de certificado ligada e timeout de até 10 s. Sem `--autorizado`, recusa. Ela não varre portas, não tenta
  downgrade e não desliga validação.

## O que detecta

| Área | Exemplos de regra |
|---|---|
| Python | `rsa.generate_private_key`, `padding.OAEP`, `ec.ECDSA`, `ec.ECDH`, Ed25519/X25519, DH, DSA, `hashlib.md5/sha1` |
| JavaScript/TypeScript | `generateKeyPair('rsa'/'ec'/'ed25519'/'x25519')`, `createECDH`, `createDiffieHellman`, WebCrypto `RSA-OAEP`/`ECDSA`/`ECDH` |
| Java / Go | `KeyPairGenerator`/`KeyAgreement`/`Signature.getInstance("RSA"/"EC"/…)`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/ed25519` |
| JWT | `RS*`, `PS*`, `ES*`, `EdDSA` em código ou configuração; `alg: none` |
| TLS | TLS 1.0/1.1/SSLv3, suítes ECDHE/DHE/RSA, curvas configuradas (`ssl_ecdh_curve`, `Groups`), referência a certificado |
| SSH | chaves `ssh-rsa`/`ecdsa`/`ed25519` em `authorized_keys`/`.pub`; `KexAlgorithms` sem `mlkem768x25519`/`sntrup761x25519` |
| PEM | certificados X.509 e chaves públicas **lidos** (algoritmo, tamanho, validade além de 2030); chave privada **só sinalizada, nunca lida** |
| Já pós-quântico | ML-KEM, `X25519MLKEM768`, ML-DSA, SLH-DSA |

## Inventário, prioridade e plano

- **CBOM simplificado** (`cbom.json`): formato próprio, **inspirado** no CycloneDX CBOM e **não compatível** com ele.
  Cada ativo traz algoritmo, uso provável, risco, prioridade, esforço, substituto e cada ocorrência (arquivo:linha:regra).
- **Prioridades:**
  - **P1:** troca de chaves vulnerável, fraqueza de hoje, chave privada no repositório ou certificado válido além de
    2030;
  - **P2:** assinaturas vulneráveis;
  - **P3:** conferir manualmente;
  - **OK:** já pós-quântico.
- **Substitutos:** ML-KEM (FIPS 203) para troca de chaves; ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205) para assinatura.
- **Plano em 5 fases:**
  0. inventário e responsáveis;
  1. corrigir o que já é fraco;
  2. troca de chaves híbrida (`X25519MLKEM768` em TLS 1.3; o OpenSSL 3.5+ já oferece por padrão);
  3. cripto-agilidade e assinaturas;
  4. testes de interoperabilidade e corte até 2030, com desligamento antes de 2035.

  O plano diz quais ativos entram em cada fase.

## O que NÃO detecta (limites honestos)

- **Criptografia fora do código versionado:** dentro de bibliotecas e dependências, binários, serviços de nuvem, HSMs,
  bancos de dados ou imagens de contêiner.
- **Usos indiretos:** criptografia feita por um framework sem aparecer no código (ex.: TLS do servidor de aplicação
  configurado fora do repositório).
- **Contexto:** o scanner não diferencia "usar o algoritmo" de "comparar o tipo"; por isso existe a supressão. O "uso
  provável" é inferido pelo caminho do arquivo e pode errar.
- **Linguagens:** só Python, JS/TS, Java/Kotlin, Go e arquivos de configuração comuns. Arquivos `.md` e `.txt` não são
  lidos.
- **Checagem TLS:** o módulo `ssl` do Python **não mostra o grupo de troca de chaves negociado**. Por isso ela não
  afirma se `X25519MLKEM768` foi usado e indica o comando `openssl s_client -groups X25519MLKEM768` para conferir.
- **Prazos:** a NIST IR 8547 é referência dos EUA; o Escudo **não afirma obrigação legal no Brasil** nem conformidade
  com norma alguma.
- **Testes:** as regras e a demo foram escritas pelo mesmo autor. Os testes cobrem as regras e armadilhas óbvias, não
  a variedade de código real.

## Segurança do próprio projeto

- Nenhum segredo no repositório: a demo tem só a parte **pública** de certificado e chaves, gerada por
  `scripts/gerar_material_publico_demo.py`, que descarta as privadas. Há teste que falha se aparecer `PRIVATE KEY`
  em `exemplos/`.
- Nenhum dado real e nenhum cliente: a Loja Fictícia usa domínios `.invalid`.
- **CI:** gitleaks, ruff, pytest, geração da demo e **autoanálise**. O Escudo roda sobre o próprio código e falha se
  aparecer criptografia vulnerável P2 ou mais alta.

## Relação com a Bancada e o Balcão

- A [Bancada](https://github.com/demorojao/bancada-agentes) testa se um agente resiste a ataques.
- O [Balcão](https://github.com/demorojao/balcao-atendimento) atende clientes no WhatsApp com webhooks assinados,
  pagamentos e aprovação humana.
- **O elo:** um agente "seguro" ainda depende de criptografia, como TLS até as ferramentas, assinatura de webhook e
  tokens. Se ela não puder ser trocada, o agente vence junto. O Escudo mostra onde está essa dependência. Os três são
  demos de portfólio, sem clientes reais.

## Roadmap (nada aqui está pronto, exceto a v0.1)

- **v0.2:** saída compatível com CycloneDX CBOM; mais linguagens (C#, Rust); análise de `package.json` e
  `requirements.txt` para bibliotecas criptográficas.
- **v0.3:** checagem TLS que identifica o grupo negociado (via `openssl s_client` opcional); integração como
  pre-commit.

## Licença

MIT. Projeto de portfólio de João Vitor Joukoski da Cruz.
