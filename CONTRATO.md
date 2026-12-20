# Contrato do Escudo Pós-Quântico v0.1

> **Honestidade sobre a ordem:** este contrato foi escrito **depois** da v0.1. O escopo veio do pedido do João, mas
> só foi formalizado aqui durante a auditoria do código publicado (20/12/2026). Daqui para frente, mudanças de escopo
> começam por este arquivo.

## 1. Problema, público e risco

- **Problema:** RSA, ECC (ECDSA, ECDH, Ed25519, X25519), DH e DSA serão quebráveis por um computador quântico
  grande. A NIST IR 8547 (final, out/2026) os marca como obsoletos após 2030 e proibidos após 2035 nas normas do NIST.
  Ninguém sabe onde essa criptografia está nos sistemas.
- **Público:**
  - (a) dono ou gestor que precisa saber se site, API, webhook e agente dependem dela;
  - (b) pessoa de segurança ou dev que precisa de inventário e plano verificáveis.
- **Risco do próprio produto:** dar falsa sensação de segurança ("o scanner não achou nada, então está tudo bem").
  A mitigação é ter limites explícitos no README, no relatório e no CLI.

## 2. Escopo v0.1

- **Dentro:**
  - scanner estático local (Python, JS/TS, Java/Kotlin, Go, JWT, TLS, SSH, PEM);
  - CBOM simplificado em JSON e Markdown;
  - plano em fases;
  - relatório HTML;
  - checagem TLS opcional de um endpoint;
  - demo fictícia, testes e CI.
- **Fora:**
  - varredura de rede ou de portas;
  - análise de binários e dependências;
  - nuvem e HSM;
  - correção automática de código;
  - compatibilidade com CycloneDX;
  - interface web;
  - qualquer afirmação de conformidade ou obrigação legal.

## 3. Critérios de aceite (cada um com evidência automática)

| Critério | Evidência |
|---|---|
| Cada regra encontra o exemplo positivo e não dispara nas armadilhas óbvias | `tests/test_regras.py` |
| Diretivas que **desligam** algoritmos (`-SSLv3`, `!RSA`) não viram achado | `test_auditoria_falsos_positivos_corrigidos` |
| Chave privada nunca é lida; certificado e chave pública são | `test_chave_publica_e_chave_privada_sem_ler_o_conteudo` |
| Scanner não usa rede, não segue link simbólico e não altera arquivos | `test_escanear_nao_usa_rede`, `test_nao_segue_link_simbolico`, `test_escanear_nao_altera_arquivos` |
| HTML escapa nome de arquivo, trecho e nome do projeto | `test_html_escapa_nome_de_arquivo_trecho_e_projeto` |
| Checagem TLS só com `--autorizado`, um endereço, validação ligada, recusa link-local/metadados | `tests/test_demo_cli_tls.py` |
| Números da demo no README = execução | `test_demo_tem_os_achados_esperados` + passo do CI que compara `docs/` |
| Funciona no Python 3.11 (mínimo declarado) e 3.13 | matriz do CI |

## 4. Dados e fronteiras de confiança

- **Entrada não confiável:** todo arquivo da pasta analisada (nomes de arquivo e conteúdo podem ser maliciosos).
  Tratamento: o conteúdo só é lido como texto e nunca executado nem importado; links simbólicos são ignorados;
  arquivos acima de 1 MB e binários são pulados; toda saída HTML passa por `html.escape`.
- **Material sensível:** chaves privadas. Só o cabeçalho é usado; o conteúdo não é lido nem copiado para relatório.
  Sequências base64 longas são cortadas dos trechos.
- **Rede:** só a checagem TLS, com opt-in explícito. O host vem do próprio usuário na linha de comando; não há
  servidor nem entrada remota.
- **Saídas:** arquivos locais em `--saida`. `reports/` é ignorado pelo Git.

## 5. Arquitetura (simples)

`regras.py` (dados) → `scanner.py` (percorre e aplica) + `pem.py` (lê certificados e chaves públicas) →
`cbom.py` (agrupa e prioriza) → `plano.py` (fases) → `relatorio.py` (HTML) → `cli.py`.
`tls.py` é isolado e só é importado pelo subcomando `tls`.

## 6. Invariantes

1. O scanner é **somente leitura** e **sem rede**.
2. O conteúdo de chave privada **nunca** é lido.
3. A checagem TLS **nunca** desliga a validação de certificado ou de nome e nunca conecta sem `--autorizado`.
4. O HTML gerado nunca contém texto do projeto analisado sem escape.
5. O `docs/` versionado é sempre exatamente a saída de `escudo demo` (o CI compara).

## 7. Modelo de ameaças básico

| Ameaça | Mitigação |
|---|---|
| Repositório analisado com nome de arquivo ou código que injeta HTML/JS no relatório | `html.escape` em todo campo; teste de XSS |
| Link simbólico apontando para fora da pasta (ler `/etc`, chaves do usuário) | links ignorados; teste |
| Arquivo gigante ou binário para travar o scanner | limite de 1 MB; detecção de binário |
| Vazamento de segredo pelo relatório | chave privada não lida; base64 longo cortado; gitleaks no CI |
| Uso da checagem TLS para alcançar metadados de nuvem ou varrer | opt-in; um endereço, uma conexão; link-local/multicast recusados; sem varredura |
| Falsa sensação de segurança | limites no README e no relatório; prioridade e "uso provável" descritos como inferência |
| Dependência vulnerável | `pip-audit` no CI |

## 8. Rollback

A ferramenta não modifica os projetos analisados, então não há estado para desfazer neles.
- **Para voltar uma versão do Escudo:** `git revert <commit>` (ou instalar o commit anterior com
  `pip install git+https://github.com/demorojao/escudo-pos-quantico@<hash>`).
- **Para descartar uma análise:** apague a pasta de `--saida`.

## 9. OWASP — o que se aplica a esta CLI e demo estática

| Item | Aplica? | Situação |
|---|---|---|
| Controle de acesso / autenticação / sessão | não | CLI local, sem usuários nem servidor |
| Segredos fora do repositório | sim | nenhum segredo; `.gitignore` para chaves e `.env`; gitleaks; teste contra `PRIVATE KEY` na demo |
| Validação de entrada / injeção | sim | arquivos tratados como texto; host/porta/timeout validados; nada é executado; sem shell |
| XSS | sim | escape em todo o HTML gerado; teste |
| CSRF / CORS / headers HTTP / rate limit | não | não há servidor web; `docs/` é estático e sem formulários |
| SSRF | parcial | host vem do próprio usuário (sem atacante remoto), mas link-local/metadados são recusados |
| Criptografia | sim | TLS com validação ligada; a ferramenta não implementa criptografia própria |
| Erros e logs sem vazamento | sim | erros curtos com o tipo da exceção; trechos sem base64 longo; sem log de conteúdo de chave |
| Upload / webhook | não | não recebe arquivos pela rede |
| Dependências vulneráveis | sim | `pip-audit` no CI; dependência única de execução (`cryptography`) |
