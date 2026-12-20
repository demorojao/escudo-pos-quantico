# Plano de migração pós-quântica

Prazos de referência: NIST IR 8547 (final, out/2026) — RSA/ECC/DH obsoletos após 2030 e proibidos após 2035.
Referência norte-americana; não é obrigação legal no Brasil.

## Fase 0 — Inventário e responsáveis (agora)

Saber onde está cada uso de criptografia e quem responde por ele.

- Rodar o Escudo em todos os repositórios e configurações
- Confirmar a finalidade de cada ativo com o time
- Marcar dados com sigilo longo (ex.: documentos, saúde, contratos): eles mandam na urgência
- Rodar o scanner no CI para impedir NOVO uso de algoritmo vulnerável

Ativos: CRIPTO-001, CRIPTO-002, CRIPTO-003, CRIPTO-004, CRIPTO-005, CRIPTO-006, CRIPTO-007, CRIPTO-008, CRIPTO-009, CRIPTO-010, CRIPTO-011, CRIPTO-012, CRIPTO-013, CRIPTO-014, CRIPTO-015, CRIPTO-016, CRIPTO-017, CRIPTO-018, CRIPTO-019, CRIPTO-020

## Fase 1 — Corrigir o que já é fraco hoje (imediato)

Remover fraquezas que não dependem de computador quântico.

- Tirar chaves privadas do repositório e rotacioná-las
- Desligar TLS 1.0/1.1 e JWT com alg "none"
- Trocar MD5/SHA-1 por SHA-256 ou SHA-3

Ativos: CRIPTO-006, CRIPTO-009, CRIPTO-010, CRIPTO-011

## Fase 2 — Troca de chaves híbrida (2027)

Proteger o tráfego contra 'colher agora, decifrar depois'.

- TLS 1.3 com grupo X25519MLKEM768 primeiro e X25519 como fallback (OpenSSL 3.5+ já oferece por padrão)
- SSH: mlkem768x25519-sha256 ou sntrup761x25519-sha512 em KexAlgorithms
- Em código: trocar ECDH/X25519/RSA-OAEP por ML-KEM (FIPS 203) em biblioteca auditada, em modo híbrido
- Dados em repouso cifrados com RSA: recifrar com chave simétrica protegida por ML-KEM

Ativos: CRIPTO-001, CRIPTO-002, CRIPTO-003, CRIPTO-004, CRIPTO-005, CRIPTO-007

## Fase 3 — Cripto-agilidade e assinaturas (2027–2029)

Trocar assinaturas sem quebrar quem verifica.

- Tirar o algoritmo do código: configuração + identificador de chave (kid)
- JWT, webhooks e assinaturas internas: planejar ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com assinatura dupla durante a transição
- Certificados com validade além de 2030: encurtar validade e acompanhar a oferta de certificados PQC pelas CAs
- Chaves SSH de pessoas e de deploy: inventariar e rotacionar com prazo

Ativos: CRIPTO-008, CRIPTO-012, CRIPTO-013, CRIPTO-014, CRIPTO-015, CRIPTO-016, CRIPTO-017, CRIPTO-018, CRIPTO-019

## Fase 4 — Testes de interoperabilidade e corte (até o fim de 2030)

Garantir que clientes antigos não quebrem e desligar o legado.

- Testar handshake com clientes reais (apps, parceiros, webhooks de terceiros)
- Medir latência e tamanho de handshake/assinatura
- Monitorar fallback para algoritmos clássicos
- Definir data de desligamento antes de 2035 (proibição no NIST IR 8547)

Ativos: CRIPTO-001, CRIPTO-002, CRIPTO-003, CRIPTO-004, CRIPTO-005, CRIPTO-007, CRIPTO-008, CRIPTO-012, CRIPTO-013, CRIPTO-014, CRIPTO-015, CRIPTO-016, CRIPTO-017, CRIPTO-018, CRIPTO-019
