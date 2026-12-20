"""Checagem OPCIONAL de UM endpoint TLS — só roda com --autorizado na linha de comando.

O que faz: UMA conexão TLS comum (como um navegador), com validação de certificado LIGADA e timeout curto;
lê versão do TLS, suíte negociada e a chave do certificado.
O que NÃO faz: varredura de portas, várias tentativas, downgrade, desligar validação, ou qualquer bypass.

Limite: o módulo ssl do Python não expõe o GRUPO de troca de chaves negociado, então esta checagem NÃO
consegue afirmar se X25519MLKEM768 foi usado. O resultado traz o comando openssl para conferir isso.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field

from cryptography import x509

from escudo_pq.pem import LIMITE_2030, descrever_chave

_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")
TIMEOUT_MAXIMO = 10.0


class ErroTLS(RuntimeError):
    pass


@dataclass
class ResultadoTLS:
    host: str
    porta: int
    versao: str
    cifra: str
    chave_certificado: str
    detalhe_certificado: str
    validade_apos_2030: bool
    observacoes: list[str] = field(default_factory=list)


def _validar_alvo(host: str, porta: int, timeout: float) -> None:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST.match(host):
            raise ErroTLS(f"host inválido: {host!r}") from None
    if not 1 <= porta <= 65535:
        raise ErroTLS(f"porta inválida: {porta}")
    if not 0 < timeout <= TIMEOUT_MAXIMO:
        raise ErroTLS(f"timeout deve ficar entre 0 e {TIMEOUT_MAXIMO:.0f} segundos")


def verificar(host: str, porta: int = 443, timeout: float = 5.0, cafile: str | None = None) -> ResultadoTLS:
    _validar_alvo(host, porta, timeout)
    contexto = ssl.create_default_context(cafile=cafile)  # validação de certificado e de nome LIGADAS
    try:
        with socket.create_connection((host, porta), timeout=timeout) as bruto:
            with contexto.wrap_socket(bruto, server_hostname=host) as s:
                versao = s.version() or "?"
                cifra = (s.cipher() or ("?",))[0]
                der = s.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        raise ErroTLS(f"certificado não verificado ({exc.verify_message}); o Escudo não desliga a validação") from exc
    except (OSError, ssl.SSLError) as exc:
        raise ErroTLS(f"não foi possível conectar com TLS em {host}:{porta} ({type(exc).__name__})") from exc
    if not der:
        raise ErroTLS("o servidor não apresentou certificado")
    cert = x509.load_der_x509_certificate(der)
    alg, _, detalhe = descrever_chave(cert.public_key())
    fim = cert.not_valid_after_utc
    obs = [f"chave do certificado {detalhe}: vulnerável a computador quântico (assinatura) — planejar ML-DSA/SLH-DSA"]
    if versao != "TLSv1.3":
        obs.append(f"{versao}: só há troca de chaves clássica; o grupo híbrido X25519MLKEM768 exige TLS 1.3")
    else:
        obs.append("TLS 1.3 negociado; o grupo de troca de chaves não é visível por aqui. Confira com: "
                   f"openssl s_client -groups X25519MLKEM768 -connect {host}:{porta} (OpenSSL 3.5+)")
    if fim > LIMITE_2030:
        obs.append(f"certificado válido até {fim:%d/%m/%Y}, além de 2030")
    return ResultadoTLS(host, porta, versao, cifra, alg, f"{detalhe}, válido até {fim:%d/%m/%Y}", fim > LIMITE_2030, obs)
