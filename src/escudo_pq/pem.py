"""Análise de blocos PEM: certificados X.509 e chaves públicas são LIDOS (algoritmo, tamanho, validade);
chaves privadas NUNCA são lidas — só o cabeçalho é usado para avisar que há segredo no repositório."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from escudo_pq.regras import ASSINATURA, CHAVE, TROCA

_INICIO, _FIM = "-----BEGIN ", "-----END "
_BLOCO = re.compile(re.escape(_INICIO) + r"([A-Z0-9 ]+)-----\s.*?" + re.escape(_FIM) + r"\1-----", re.DOTALL)
_CABECALHO = re.compile(re.escape(_INICIO) + r"([A-Z0-9 ]+)-----")
LIMITE_2030 = datetime(2030, 12, 31, 23, 59, 59, tzinfo=UTC)


@dataclass(frozen=True)
class AchadoPEM:
    linha: int
    algoritmo: str
    primitiva: str
    risco: str
    regra: str
    detalhe: str
    validade_apos_2030: bool = False


def descrever_chave(chave: object) -> tuple[str, str, str]:
    """(algoritmo, primitiva, detalhe) da chave pública."""
    if isinstance(chave, rsa.RSAPublicKey):
        return "RSA", ASSINATURA, f"RSA-{chave.key_size}"
    if isinstance(chave, ec.EllipticCurvePublicKey):
        return "ECDSA", ASSINATURA, f"curva {chave.curve.name}"
    if isinstance(chave, ed25519.Ed25519PublicKey):  # escudo: ignorar (só identifica o tipo da chave lida)
        return "Ed25519", ASSINATURA, "Ed25519"
    if isinstance(chave, ed448.Ed448PublicKey):
        return "Ed448", ASSINATURA, "Ed448"
    if isinstance(chave, dsa.DSAPublicKey):
        return "DSA", ASSINATURA, f"DSA-{chave.key_size}"
    if isinstance(chave, x25519.X25519PublicKey | x448.X448PublicKey):  # escudo: ignorar (só identifica o tipo)
        return "X25519", TROCA, type(chave).__name__
    if isinstance(chave, dh.DHPublicKey):
        return "DH", TROCA, f"DH-{chave.key_size}"
    return "desconhecido", CHAVE, type(chave).__name__


def analisar(texto: str) -> list[AchadoPEM]:
    achados: list[AchadoPEM] = []
    for m in _CABECALHO.finditer(texto):
        tipo = m.group(1).strip()
        linha = texto.count("\n", 0, m.start()) + 1
        if "PRIVATE KEY" in tipo:
            alg = tipo.replace("PRIVATE KEY", "").replace("ENCRYPTED", "").strip() or "PKCS#8 (não lido)"
            achados.append(AchadoPEM(linha, alg, CHAVE, "segredo_exposto", "PEM-CHAVE-PRIVADA",
                                     "chave privada versionada: remova do repositório e troque a chave (conteúdo não lido)"))
    for m in _BLOCO.finditer(texto):
        tipo = m.group(1).strip()
        linha = texto.count("\n", 0, m.start()) + 1
        bloco = m.group(0).encode()
        try:
            if tipo == "CERTIFICATE":
                cert = x509.load_pem_x509_certificate(bloco)
                alg, prim, det = descrever_chave(cert.public_key())
                fim = cert.not_valid_after_utc
                hash_ = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "—"
                apos = fim > LIMITE_2030
                achados.append(AchadoPEM(linha, alg, ASSINATURA, "vulneravel_quantico", "PEM-CERTIFICADO",
                                         f"certificado {det}, assinatura com {hash_}, válido até {fim:%d/%m/%Y}"
                                         + (" (além de 2030)" if apos else ""), apos))
            elif tipo == "PUBLIC KEY":
                alg, prim, det = descrever_chave(load_pem_public_key(bloco))
                achados.append(AchadoPEM(linha, alg, prim, "vulneravel_quantico", "PEM-CHAVE-PUBLICA", f"chave pública {det}"))
        except (ValueError, UnsupportedAlgorithm) as exc:
            achados.append(AchadoPEM(linha, "ilegível", CHAVE, "informativo", "PEM-ILEGIVEL",
                                     f"bloco {tipo} não pôde ser lido ({type(exc).__name__})"))
    return achados
