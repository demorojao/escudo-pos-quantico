# Loja Fictícia — projeto de DEMONSTRAÇÃO

Este diretório **não é um sistema real** e não pertence a ninguém. Ele foi escrito para o Escudo Pós-Quântico
ter usos de criptografia de verdade para encontrar: JWT com RS256/ES256, assinatura de webhook com ECDSA,
cofre com RSA-OAEP, ECDH em Node.js, nginx com TLS antigo, SSH, um certificado RSA válido até 2032 e alguns
usos que já são pós-quânticos.

- O código não roda como sistema: é só material para a análise estática.
- Nenhum segredo: o certificado, a chave pública e as chaves SSH são só a parte **pública**, gerados por
  `scripts/gerar_material_publico_demo.py` (as chaves privadas foram descartadas na geração).
- Domínios usam o sufixo reservado `.invalid`.
- `falsos_positivos.py` contém armadilhas que o scanner **não** deve apontar.
