"""DEMO FICTÍCIA — protótipo de canal interno já pós-quântico (biblioteca liboqs-python)."""

import oqs

KEM = oqs.KeyEncapsulation("ML-KEM-768")
ASSINADOR = oqs.Signature("ML-DSA-65")
