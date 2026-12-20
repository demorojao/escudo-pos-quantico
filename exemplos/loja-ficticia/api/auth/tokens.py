"""DEMO FICTÍCIA — emissão de tokens de sessão da Loja Fictícia."""

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

CHAVE_SESSAO = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def emitir(usuario_id: str) -> str:
    return jwt.encode({"sub": usuario_id}, CHAVE_SESSAO, algorithm="RS256")


def validar(token: str) -> dict:
    return jwt.decode(token, CHAVE_SESSAO.public_key(), algorithms=["RS256"])
