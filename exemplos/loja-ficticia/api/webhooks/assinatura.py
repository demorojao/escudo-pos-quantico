"""DEMO FICTÍCIA — assinatura dos webhooks enviados aos parceiros."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

CHAVE_WEBHOOK = ec.generate_private_key(ec.SECP256R1())


def assinar(corpo: bytes) -> bytes:
    return CHAVE_WEBHOOK.sign(corpo, ec.ECDSA(hashes.SHA256()))
