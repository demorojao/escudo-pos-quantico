"""DEMO FICTÍCIA — cofre de dados de pagamento (cifra RSA-OAEP de dados em repouso)."""

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def guardar(chave_publica, dado: bytes) -> bytes:
    oaep = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return chave_publica.encrypt(dado, oaep)


def chave_idempotencia(pedido_id: str) -> str:
    return hashlib.sha1(pedido_id.encode()).hexdigest()
