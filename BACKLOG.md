# Backlog de manutenção e hardening (NÃO está pronto)

Separado do que a v0.1 já entrega. Cada item diz por que importa.

## Detecção
- [ ] Algoritmo vindo de variável (`algorithm=ALG`, `jwt.encode(..., algorithm=cfg.alg)`): hoje é falso negativo.
- [ ] Mais formas de import e alias (`import cryptography.hazmat.primitives.asymmetric.rsa as r`).
- [ ] `requirements.txt`, `package.json`, `go.mod`: apontar bibliotecas criptográficas usadas.
- [ ] C#, Rust, PHP; Terraform/Kubernetes (TLS de load balancer e ingress).
- [ ] Conjunto de avaliação com repositórios públicos reais, rotulado por outra pessoa, para medir precisão e
      revocação de verdade.

## Saída e integração
- [ ] Exportar CycloneDX CBOM de verdade (validado contra o schema).
- [ ] Hook de pre-commit e GitHub Action pronta para outros repositórios.
- [ ] Linha de base: aceitar os achados atuais e falhar só em achado novo.

## Checagem TLS
- [ ] Mostrar o grupo de troca de chaves negociado (o módulo `ssl` do Python não expõe; avaliar `openssl s_client`
      opcional).
- [ ] Parâmetro para checar uma lista de endpoints próprios, com limite de taxa.

## Processo e cadeia de suprimentos
- [ ] Fixar as GitHub Actions por hash de commit em vez de tag (`@v4`).
- [ ] Publicar a tag `v0.1.0` e versões assinadas.
- [ ] Limite superior de versão para `cryptography` e atualização via Dependabot.
- [ ] Ativar GitHub Pages e conferir `docs/index.html` em navegador real (acessibilidade e contraste).

## Validação
- [ ] Testar com 2 ou 3 pessoas de segurança ou dev em projetos reais delas (com permissão) e registrar falso
      positivo e negativo.
- [ ] Revisão 72h e 30 dias depois da publicação: issues, uso, achados contestados.
