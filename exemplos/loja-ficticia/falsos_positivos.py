"""DEMO FICTÍCIA — armadilhas: nada aqui deve virar achado (exceto a linha suprimida, que é contada à parte).

Este texto cita RSA, ECDSA e Diffie-Hellman em prosa, sem usar nenhuma API.
"""

parsear_ursa = "a ursa parseia o rsa_id do cadastro"  # palavras parecidas, sem API
# rsa.generate_private_key(public_exponent=65537, key_size=2048)  -> comentário, não é uso
algoritmo_hash = "HS256"  # JWT simétrico: não é vulnerável ao quântico como RSA/ECC
grupos = {"Groups": "atendentes"}  # palavra "Groups" sem curva nenhuma
legado = ec.generate_private_key(ec.SECP256R1())  # escudo: ignorar  (aceito pela equipe até 2027)
