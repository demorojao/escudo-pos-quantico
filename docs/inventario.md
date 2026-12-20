# Inventário criptográfico — Loja Fictícia (demo)

15 arquivos analisados · 30 achados · 24 ativos

| ID | Algoritmo | Uso | Risco | Prioridade | Esforço | Ocorrências | Substituto |
|---|---|---|---|---|---|---|---|
| CRIPTO-001 | ECDH | dados em repouso | vulneravel_quantico | P1 | médio | 1 | ML-KEM-768 (FIPS 203); em TLS 1.3, o grupo híbrido X25519MLKEM768 |
| CRIPTO-002 | ECDH | troca de chaves | vulneravel_quantico | P1 | médio | 1 | ML-KEM-768 (FIPS 203); em TLS 1.3, o grupo híbrido X25519MLKEM768 |
| CRIPTO-003 | ECDH (X25519:prime256v1) | transporte (TLS) | vulneravel_quantico | P1 | baixo | 1 | Colocar X25519MLKEM768 primeiro, mantendo X25519 como fallback |
| CRIPTO-004 | ECDH/DH (SSH) | acesso SSH | vulneravel_quantico | P1 | baixo | 1 | mlkem768x25519-sha256 (OpenSSH 9.9+) ou sntrup761x25519-sha512 |
| CRIPTO-005 | ECDHE/DHE/RSA (TLS 1.2) | transporte (TLS) | vulneravel_quantico | P1 | baixo | 1 | TLS 1.3 com grupo híbrido X25519MLKEM768 (OpenSSL 3.5+) |
| CRIPTO-006 | MD5/SHA-1 | dados em repouso | fraco_classico | P1 | médio | 1 | SHA-256 ou SHA-3 |
| CRIPTO-007 | RSA | dados em repouso | vulneravel_quantico | P1 | médio | 1 | ML-KEM-768 (FIPS 203); em TLS 1.3, o grupo híbrido X25519MLKEM768 |
| CRIPTO-008 | RSA | certificado X.509 | vulneravel_quantico | P1 | alto | 1 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir |
| CRIPTO-009 | TLS < 1.2 | agente / integração de ferramentas | fraco_classico | P1 | baixo | 1 | Mínimo TLS 1.2, preferencialmente só TLS 1.3 |
| CRIPTO-010 | TLS < 1.2 | transporte (TLS) | fraco_classico | P1 | baixo | 1 | Mínimo TLS 1.2, preferencialmente só TLS 1.3 |
| CRIPTO-011 | none | assinatura / autenticação | fraco_classico | P1 | médio | 1 | Remover "none" e fixar o algoritmo esperado no verificador |
| CRIPTO-012 | ECDSA | assinatura de webhooks | vulneravel_quantico | P2 | médio | 3 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir |
| CRIPTO-013 | ECDSA | assinatura / autenticação | vulneravel_quantico | P2 | alto | 3 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir; para JWT, acompanhar a padronização de ML-DSA em JOSE |
| CRIPTO-014 | RSA | autenticação / tokens | vulneravel_quantico | P2 | alto | 3 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir |
| CRIPTO-015 | ECDSA | agente / integração de ferramentas | vulneravel_quantico | P2 | alto | 1 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir; para JWT, acompanhar a padronização de ML-DSA em JOSE |
| CRIPTO-016 | Ed25519 | acesso SSH | vulneravel_quantico | P2 | baixo | 1 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir |
| CRIPTO-017 | Ed25519 | assinatura / autenticação | vulneravel_quantico | P2 | médio | 1 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir |
| CRIPTO-018 | RSA | acesso SSH | vulneravel_quantico | P2 | baixo | 1 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir |
| CRIPTO-019 | RSA | dados em repouso | vulneravel_quantico | P2 | médio | 1 | ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir |
| CRIPTO-020 | certificado X.509 | transporte (TLS) | informativo | P3 | baixo | 1 | Conferir o algoritmo da chave do certificado (o Escudo analisa .pem/.crt no repositório) |
| CRIPTO-021 | ML-DSA/SLH-DSA | assinatura / autenticação | pos_quantico | OK | médio | 1 | — |
| CRIPTO-022 | ML-KEM | troca de chaves | pos_quantico | OK | médio | 1 | — |
| CRIPTO-023 | X25519MLKEM768 (híbrido) | agente / integração de ferramentas | pos_quantico | OK | baixo | 1 | Colocar X25519MLKEM768 primeiro, mantendo X25519 como fallback |
| CRIPTO-024 | X25519MLKEM768 (híbrido) | transporte (TLS) | pos_quantico | OK | baixo | 1 | Colocar X25519MLKEM768 primeiro, mantendo X25519 como fallback |

## Onde aparece

### CRIPTO-001 — ECDH (P1: troca de chaves/cifra vulnerável: tráfego gravado hoje pode ser decifrado no futuro)
- `servicos/backup/Cofre.java:13` [JAVA-JCA] return KeyAgreement.getInstance("ECDH");

### CRIPTO-002 — ECDH (P1: troca de chaves/cifra vulnerável: tráfego gravado hoje pode ser decifrado no futuro)
- `servicos/notificacoes/canal.js:5` [JS-ECDH] const ecdh = crypto.createECDH('prime256v1');

### CRIPTO-003 — ECDH (X25519:prime256v1) (P1: troca de chaves/cifra vulnerável: tráfego gravado hoje pode ser decifrado no futuro)
- `infra/nginx/loja.conf:9` [TLS-GRUPOS] ssl_ecdh_curve      X25519:prime256v1;

### CRIPTO-004 — ECDH/DH (SSH) (P1: troca de chaves/cifra vulnerável: tráfego gravado hoje pode ser decifrado no futuro)
- `infra/ssh/sshd_config:4` [SSH-KEX] KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256

### CRIPTO-005 — ECDHE/DHE/RSA (TLS 1.2) (P1: troca de chaves/cifra vulnerável: tráfego gravado hoje pode ser decifrado no futuro)
- `infra/nginx/loja.conf:8` [TLS-CIFRAS-CLASSICAS] ssl_ciphers         ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384;

### CRIPTO-006 — MD5/SHA-1 (P1: fraco hoje, mesmo sem computador quântico)
- `api/pagamentos/cofre.py:15` [PY-HASH-FRACO] return hashlib.sha1(pedido_id.encode()).hexdigest()

### CRIPTO-007 — RSA (P1: troca de chaves/cifra vulnerável: tráfego gravado hoje pode ser decifrado no futuro)
- `api/pagamentos/cofre.py:10` [PY-RSA-OAEP] oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

### CRIPTO-008 — RSA (P1: certificado válido além de 2030, quando RSA/ECC passam a ser obsoletos (NIST IR 8547))
- `certs/api.crt:1` [PEM-CERTIFICADO] certificado RSA-2048, assinatura com sha256, válido até 01/01/2032 (além de 2030)

### CRIPTO-009 — TLS < 1.2 (P1: fraco hoje, mesmo sem computador quântico)
- `agente/config.yaml:9` [TLS-PROTOCOLO-FRACO] tls_min_version: TLSv1.1

### CRIPTO-010 — TLS < 1.2 (P1: fraco hoje, mesmo sem computador quântico)
- `infra/nginx/loja.conf:7` [TLS-PROTOCOLO-FRACO] ssl_protocols       TLSv1 TLSv1.1 TLSv1.2;

### CRIPTO-011 — none (P1: fraco hoje, mesmo sem computador quântico)
- `servicos/notificacoes/canal.js:13` [JWT-NONE] return jwt.verify(token, chave, { algorithms: ['ES256', 'none'] });

### CRIPTO-012 — ECDSA (P2: assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547))
- `api/webhooks/assinatura.py:6` [PY-ECDSA] CHAVE_WEBHOOK = ec.generate_private_key(ec.SECP256R1())
- `api/webhooks/assinatura.py:10` [PY-ECDSA] return CHAVE_WEBHOOK.sign(corpo, ec.ECDSA(hashes.SHA256()))
- `chaves/webhook_publica.pem:1` [PEM-CHAVE-PUBLICA] chave pública curva secp256r1

### CRIPTO-013 — ECDSA (P2: assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547))
- `servicos/notificacoes/canal.js:9` [JWT-ASSIMETRICO] return jwt.sign({ sub: parceiroId }, chave, { algorithm: 'ES256' });
- `servicos/notificacoes/canal.js:13` [JWT-ASSIMETRICO] return jwt.verify(token, chave, { algorithms: ['ES256', 'none'] });
- `servicos/relatorios/main.go:5` [GO-IMPORT] "crypto/ecdsa"

### CRIPTO-014 — RSA (P2: assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547))
- `api/auth/tokens.py:6` [PY-RSA-CHAVE] CHAVE_SESSAO = rsa.generate_private_key(public_exponent=65537, key_size=2048)
- `api/auth/tokens.py:10` [JWT-ASSIMETRICO] return jwt.encode({"sub": usuario_id}, CHAVE_SESSAO, algorithm="RS256")
- `api/auth/tokens.py:14` [JWT-ASSIMETRICO] return jwt.decode(token, CHAVE_SESSAO.public_key(), algorithms=["RS256"])

### CRIPTO-015 — ECDSA (P2: assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547))
- `agente/config.yaml:5` [JWT-ASSIMETRICO] algorithm: ES256          # assinatura dos eventos enviados ao painel

### CRIPTO-016 — Ed25519 (P2: assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547))
- `infra/ssh/authorized_keys:2` [SSH-CHAVE-PUBLICA] ssh-ed25519 […] ana@notebook-ficticio

### CRIPTO-017 — Ed25519 (P2: assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547))
- `servicos/notificacoes/canal.js:6` [JS-PAR-DE-CHAVES] const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');

### CRIPTO-018 — RSA (P2: assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547))
- `infra/ssh/authorized_keys:1` [SSH-CHAVE-PUBLICA] ssh-rsa […] deploy@ci-ficticio

### CRIPTO-019 — RSA (P2: assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547))
- `servicos/backup/Cofre.java:9` [JAVA-JCA] return KeyPairGenerator.getInstance("RSA");

### CRIPTO-020 — certificado X.509 (P3: referência a conferir manualmente)
- `infra/nginx/loja.conf:6` [TLS-CERTIFICADO-REF] ssl_certificate     /etc/ssl/loja/api.crt;

### CRIPTO-021 — ML-DSA/SLH-DSA (OK: já usa algoritmo pós-quântico/híbrido)
- `api/futuro_pq.py:6` [PQ-ASSINATURA] ASSINADOR = oqs.Signature("ML-DSA-65")

### CRIPTO-022 — ML-KEM (OK: já usa algoritmo pós-quântico/híbrido)
- `api/futuro_pq.py:5` [PQ-KEM] KEM = oqs.KeyEncapsulation("ML-KEM-768")

### CRIPTO-023 — X25519MLKEM768 (híbrido) (OK: já usa algoritmo pós-quântico/híbrido)
- `agente/config.yaml:12` [TLS-GRUPOS] ecdh_curve: X25519MLKEM768:X25519

### CRIPTO-024 — X25519MLKEM768 (híbrido) (OK: já usa algoritmo pós-quântico/híbrido)
- `infra/nginx/interno.conf:7` [TLS-GRUPOS] ssl_conf_command Groups X25519MLKEM768:X25519;
