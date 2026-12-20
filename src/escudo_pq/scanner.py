"""Scanner estático LOCAL: percorre uma pasta, aplica as regras linha a linha e analisa blocos PEM.

Não acessa rede, não executa código do projeto analisado e não lê o conteúdo de chaves privadas.
Linhas de comentário são ignoradas; uma linha com o marcador `escudo: ignorar` é suprimida (e contada).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from escudo_pq import pem
from escudo_pq.regras import (
    ASSINATURA,
    CIFRA_ASSIM,
    GRUPO_JS,
    PQ_SSH,
    PQ_TLS,
    PRIMITIVA_DE,
    REGRAS,
    TROCA,
    Regra,
    substituto_de,
)

IGNORAR_PASTAS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache",
                  ".pytest_cache", ".ruff_cache", "vendor", "target"}
EXTENSOES_PEM = {".pem", ".crt", ".cer", ".pub", ".key"}
MARCADOR_SUPRESSAO = "escudo: ignorar"
LIMITE_BYTES = 1_000_000
_COMENTARIO = re.compile(r"^\s*(#|//|/\*|\*|;|--)")
_BASE64_LONGO = re.compile(r"[A-Za-z0-9+/=]{40,}")
_CURVAS = re.compile(r"(?i)x25519|x448|prime256v1|secp\d+|p-?256|p-?384|p-?521|mlkem|kyber|ffdhe")


@dataclass(frozen=True)
class Achado:
    regra: str
    titulo: str
    arquivo: str
    linha: int
    algoritmo: str
    primitiva: str
    risco: str
    substituto: str
    trecho: str
    detalhe: str = ""
    validade_apos_2030: bool = False


@dataclass
class ResultadoScan:
    raiz: str
    arquivos_analisados: int = 0
    arquivos_ignorados: int = 0
    linhas_suprimidas: int = 0
    achados: list[Achado] = field(default_factory=list)


def _elegivel(caminho: Path) -> bool:
    nome = caminho.name.lower()
    if nome in {"authorized_keys", "known_hosts", "sshd_config", "ssh_config", "dockerfile"} or nome.startswith(".env"):
        return True
    return caminho.suffix.lower() in EXTENSOES_PEM or any(caminho.suffix.lower() in (r.extensoes or ()) for r in REGRAS)


def _aplica(regra: Regra, caminho: Path) -> bool:
    nome = caminho.name.lower()
    if regra.nomes_arquivo:
        return nome in regra.nomes_arquivo or (regra.id == "SSH-CHAVE-PUBLICA" and caminho.suffix.lower() == ".pub")
    sufixo = ".env" if nome.startswith(".env") else caminho.suffix.lower()
    return regra.extensoes is None or sufixo in regra.extensoes


def _resolver(regra: Regra, m: re.Match[str]) -> tuple[str, str, str, str] | None:
    """Preenche algoritmo/primitiva/risco/substituto das regras genéricas. None = descartar (falso positivo)."""
    alg, prim, risco, subst = regra.algoritmo, regra.primitiva, regra.risco, regra.substituto
    if regra.id in ("TLS-PROTOCOLO-FRACO", "TLS-CIFRAS-CLASSICAS") and not _habilitado(regra.id, m.string):
        return None  # ex.: "SSLProtocol all -SSLv3 -TLSv1" ou "ssl_ciphers HIGH:!RSA" DESLIGAM o algoritmo
    if regra.id == "PY-IMPORT-PRIMITIVA":
        alg = {"rsa": "RSA", "ec": "ECDSA", "dsa": "DSA", "dh": "DH", "ed25519": "Ed25519", "x25519": "X25519"}[m.group(1)]
    elif regra.id == "JS-PAR-DE-CHAVES":
        alg = GRUPO_JS[m.group(2).lower()]
    elif regra.id == "JS-WEBCRYPTO":
        alg = GRUPO_JS[m.group(1).lower()]
        if m.group(1).upper() == "RSA-OAEP":
            prim = CIFRA_ASSIM
    elif regra.id == "JAVA-JCA":
        bruto = m.group(2).lower()
        alg = {"ec": "ECDSA", "dh": "DH", "diffiehellman": "DH"}.get(bruto, GRUPO_JS.get(bruto, bruto.upper()))
        if m.group(1) == "KeyAgreement":
            alg = "ECDH" if alg == "ECDSA" else alg
    elif regra.id == "GO-IMPORT":
        alg = {"rsa": "RSA", "ecdsa": "ECDSA", "ecdh": "ECDH", "ed25519": "Ed25519", "dsa": "DSA"}[m.group(1)]
    elif regra.id == "JWT-ASSIMETRICO":
        familia = (m.group(3) or "").upper()  # None quando o algoritmo é EdDSA
        alg = {"RS": "RSA", "PS": "RSA", "ES": "ECDSA"}.get(familia, "Ed25519")
    elif regra.id == "SSH-CHAVE-PUBLICA":
        alg = {"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "Ed25519"}.get(m.group(1), "ECDSA")
    elif regra.id == "TLS-GRUPOS":
        valor = m.group(2).strip()
        if not _CURVAS.search(valor):
            return None
        hibrido = bool(PQ_TLS.search(valor))
        alg = "X25519MLKEM768 (híbrido)" if hibrido else f"ECDH ({valor[:40]})"
        risco = "pos_quantico" if hibrido else "vulneravel_quantico"
        prim = TROCA
    elif regra.id == "SSH-KEX":
        hibrido = bool(PQ_SSH.search(m.group(1)))
        alg = "SSH KEX híbrido" if hibrido else "ECDH/DH (SSH)"
        risco = "pos_quantico" if hibrido else "vulneravel_quantico"
    if prim.startswith("{"):
        prim = PRIMITIVA_DE.get(alg, ASSINATURA)
    if not subst:
        subst = substituto_de(prim)
    return alg, prim, risco, subst


_DIRETIVA = re.compile(r"(?i)\b(ssl_protocols|SSLProtocol|MinProtocol|min_version|tls_min_version|minimum_tls_version|"
                      r"ssl_ciphers|SSLCipherSuite|CipherString|cipher_suites)\b[\"']?\s*[:=]?\s*(.*)")
_PROTOCOLO_FRACO = re.compile(r"(?i)^(SSLv3|TLSv1|TLSv1[.]?0|TLSv1[.]?1|TLS1_[01]|tls1[.][01])$")
_TROCA_CLASSICA = re.compile(r"(?i)(^|[-_])(ECDHE|DHE|RSA)([-_]|$)")


def _habilitado(regra_id: str, linha: str) -> bool:
    """Só conta tokens LIGADOS: em Apache/OpenSSL, '-SSLv3' e '!RSA' significam desligado."""
    m = _DIRETIVA.search(linha)
    if not m:
        return True
    valor = m.group(2).split("#")[0]
    tokens = [t.lstrip("+") for t in re.split(r"[\s:,;\[\]'\"]+", valor) if t and not t.startswith(("-", "!"))]
    if regra_id == "TLS-PROTOCOLO-FRACO":
        return any(_PROTOCOLO_FRACO.match(t) for t in tokens)
    return any(_TROCA_CLASSICA.search(t) for t in tokens)


def _trecho(linha: str) -> str:
    return _BASE64_LONGO.sub("[…]", linha.strip())[:160]


def escanear_texto(texto: str, caminho: Path, relativo: str, resultado: ResultadoScan) -> None:
    regras = [r for r in REGRAS if _aplica(r, caminho)]
    for n, linha in enumerate(texto.splitlines(), start=1):
        if MARCADOR_SUPRESSAO in linha:
            resultado.linhas_suprimidas += 1
            continue
        if _COMENTARIO.match(linha) or "-----BEGIN" in linha:
            continue
        pq_na_linha = False
        for regra in regras:
            m = regra.padrao.search(linha)
            if not m:
                continue
            resolvido = _resolver(regra, m)
            if resolvido is None:
                continue
            alg, prim, risco, subst = resolvido
            if risco == "pos_quantico":
                if pq_na_linha:  # ex.: "Groups X25519MLKEM768" casa TLS-GRUPOS e PQ-KEM: conta uma vez
                    continue
                pq_na_linha = True
            resultado.achados.append(Achado(regra.id, regra.titulo, relativo, n, alg, prim, risco, subst, _trecho(linha)))
    if caminho.suffix.lower() in EXTENSOES_PEM or "-----BEGIN" in texto:
        for a in pem.analisar(texto):
            subst = substituto_de(a.primitiva) if a.risco == "vulneravel_quantico" else (
                "Remover do repositório e rotacionar a chave" if a.risco == "segredo_exposto" else "—")
            resultado.achados.append(Achado(a.regra, a.detalhe.split(",")[0], relativo, a.linha, a.algoritmo, a.primitiva,
                                            a.risco, subst, f"bloco PEM na linha {a.linha}", a.detalhe, a.validade_apos_2030))


def escanear(raiz: Path) -> ResultadoScan:
    if not raiz.is_dir():
        raise NotADirectoryError(f"pasta não encontrada: {raiz}")
    resultado = ResultadoScan(raiz=raiz.name)
    for pasta, subpastas, arquivos in os.walk(raiz):
        subpastas[:] = sorted(s for s in subpastas if s not in IGNORAR_PASTAS)
        for nome in sorted(arquivos):
            caminho = Path(pasta) / nome
            if caminho.is_symlink() or not _elegivel(caminho):
                continue
            try:
                if caminho.stat().st_size > LIMITE_BYTES:
                    resultado.arquivos_ignorados += 1
                    continue
                bruto = caminho.read_bytes()
            except OSError:
                resultado.arquivos_ignorados += 1
                continue
            if b"\x00" in bruto[:4096]:  # binário
                resultado.arquivos_ignorados += 1
                continue
            resultado.arquivos_analisados += 1
            escanear_texto(bruto.decode("utf-8", errors="replace"), caminho, caminho.relative_to(raiz).as_posix(), resultado)
    resultado.achados.sort(key=lambda a: (a.arquivo, a.linha, a.regra))
    return resultado
