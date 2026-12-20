"""Gera o material PÚBLICO da demo (certificado, chave pública e chaves SSH públicas).

As chaves privadas existem só na memória durante a execução e são descartadas: nada secreto é gravado.
Uso: python scripts/gerar_material_publico_demo.py
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

DEMO = Path(__file__).resolve().parents[1] / "exemplos" / "loja-ficticia"


def certificado_rsa() -> bytes:
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.loja-ficticia.invalid"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Loja Ficticia (DEMO)")])
    cert = (x509.CertificateBuilder().subject_name(nome).issuer_name(nome).public_key(chave.public_key())
            .serial_number(20261220).not_valid_before(datetime(2026, 1, 1, tzinfo=UTC))
            .not_valid_after(datetime(2032, 1, 1, tzinfo=UTC))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.loja-ficticia.invalid")]), critical=False)
            .sign(chave, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


def publica_ec() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def ssh_publica(chave, comentario: str) -> str:  # type: ignore[no-untyped-def]
    linha = chave.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    return f"{linha} {comentario}"


def main() -> None:
    (DEMO / "certs").mkdir(parents=True, exist_ok=True)
    (DEMO / "chaves").mkdir(parents=True, exist_ok=True)
    (DEMO / "infra" / "ssh").mkdir(parents=True, exist_ok=True)
    (DEMO / "certs" / "api.crt").write_bytes(certificado_rsa())
    (DEMO / "chaves" / "webhook_publica.pem").write_bytes(publica_ec())
    linhas = [ssh_publica(rsa.generate_private_key(public_exponent=65537, key_size=3072), "deploy@ci-ficticio"),
              ssh_publica(ed25519.Ed25519PrivateKey.generate(), "ana@notebook-ficticio")]
    (DEMO / "infra" / "ssh" / "authorized_keys").write_text("\n".join(linhas) + "\n", encoding="utf-8")
    print("material público da demo gerado (chaves privadas descartadas)")


if __name__ == "__main__":
    main()
