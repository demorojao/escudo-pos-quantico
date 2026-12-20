"""Regras do scanner: cada uma liga um padrão de código/configuração a um algoritmo e a um risco.

Riscos:
  vulneravel_quantico — criptografia de chave pública quebrável pelo algoritmo de Shor (RSA, ECC, DH, DSA)
  fraco_classico      — já é fraco HOJE, sem computador quântico (TLS 1.0/1.1, JWT "none", MD5/SHA-1)
  segredo_exposto     — chave privada dentro do repositório
  pos_quantico        — já usa ML-KEM / ML-DSA / SLH-DSA (bom sinal)
  informativo         — referência que precisa de verificação manual (ex.: caminho de certificado)

As regras procuram USO de API ou configuração, não a palavra solta "RSA", para reduzir falso positivo.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

PYTHON = frozenset({".py"})
JS = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"})
JAVA = frozenset({".java", ".kt"})
GO = frozenset({".go"})
CODIGO = PYTHON | JS | JAVA | GO
CONFIG = frozenset({".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json", ".env", ".properties"})
TUDO = CODIGO | CONFIG

TROCA = "troca_de_chaves"
ASSINATURA = "assinatura"
CIFRA_ASSIM = "cifra_assimetrica"
TLS = "configuracao_tls"
HASH = "hash"
CHAVE = "material_de_chave"

SUBSTITUTO_TROCA = "ML-KEM-768 (FIPS 203); em TLS 1.3, o grupo híbrido X25519MLKEM768"
SUBSTITUTO_ASSINATURA = "ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), com período híbrido/dual onde o ecossistema exigir"


@dataclass(frozen=True)
class Regra:
    id: str
    titulo: str
    algoritmo: str
    primitiva: str
    risco: str
    padrao: re.Pattern[str]
    extensoes: frozenset[str] | None  # None = qualquer arquivo de texto analisado
    substituto: str
    nomes_arquivo: frozenset[str] = field(default_factory=frozenset)  # ex.: authorized_keys


def _r(p: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(p, flags)


REGRAS: list[Regra] = [
    # ---------------- Python (cryptography, pycryptodome, PyJWT, paramiko)
    Regra("PY-RSA-CHAVE", "Geração/uso de chave RSA em Python", "RSA", ASSINATURA, "vulneravel_quantico",
          _r(r"\brsa\.generate_private_key\s*\(|\bRSA\.(generate|import_key|importKey)\s*\(|\bparamiko\.RSAKey\b"),
          PYTHON, SUBSTITUTO_ASSINATURA),
    Regra("PY-RSA-OAEP", "Cifra RSA-OAEP / PKCS#1 v1.5 (transporte de chave)", "RSA", CIFRA_ASSIM, "vulneravel_quantico",
          _r(r"\bpadding\.OAEP\s*\(|\bPKCS1_OAEP\.new\s*\(|\bPKCS1_v1_5\.new\s*\("), PYTHON, SUBSTITUTO_TROCA),
    Regra("PY-ECDSA", "Chave/assinatura de curva elíptica (ECDSA) em Python", "ECDSA", ASSINATURA, "vulneravel_quantico",
          _r(r"\bec\.generate_private_key\s*\(|\bec\.ECDSA\s*\(|\bec\.SECP(256R1|384R1|521R1|256K1)\b|\bECC\.generate\s*\("),
          PYTHON, SUBSTITUTO_ASSINATURA),
    Regra("PY-ECDH", "Troca de chaves ECDH em Python", "ECDH", TROCA, "vulneravel_quantico",
          _r(r"\bec\.ECDH\s*\("), PYTHON, SUBSTITUTO_TROCA),
    Regra("PY-ED25519", "Assinatura Ed25519 em Python", "Ed25519", ASSINATURA, "vulneravel_quantico",
          _r(r"\bEd25519PrivateKey\b|\bEd25519PublicKey\b|\bnacl\.signing\.SigningKey\b"), PYTHON, SUBSTITUTO_ASSINATURA),
    Regra("PY-X25519", "Troca de chaves X25519 em Python", "X25519", TROCA, "vulneravel_quantico",
          _r(r"\bX25519PrivateKey\b|\bX25519PublicKey\b|\bnacl\.public\.(PrivateKey|Box)\b"), PYTHON, SUBSTITUTO_TROCA),
    Regra("PY-DH", "Diffie-Hellman clássico em Python", "DH", TROCA, "vulneravel_quantico",
          _r(r"\bdh\.generate_parameters\s*\(|\bDHParameterNumbers\s*\("), PYTHON, SUBSTITUTO_TROCA),
    Regra("PY-DSA", "Assinatura DSA em Python", "DSA", ASSINATURA, "vulneravel_quantico",
          _r(r"\bdsa\.generate_private_key\s*\(|\bDSA\.generate\s*\("), PYTHON, SUBSTITUTO_ASSINATURA),
    Regra("PY-HASH-FRACO", "Hash fraco (MD5/SHA-1) em Python", "MD5/SHA-1", HASH, "fraco_classico",
          _r(r"\bhashlib\.(md5|sha1)\s*\(|\bhashes\.(MD5|SHA1)\s*\(|\bhashlib\.new\s*\(\s*['\"](md5|sha1)['\"]"), PYTHON,
          "SHA-256 ou SHA-3"),
    Regra("PY-IMPORT-PRIMITIVA", "Import direto de primitiva clássica (cryptography)", "{grupo}", "{primitiva}",
          "vulneravel_quantico",
          _r(r"\bfrom\s+cryptography\.hazmat\.primitives\.asymmetric\.(rsa|ec|dsa|dh|ed25519|x25519)\s+import\b"), PYTHON, ""),

    # ---------------- JavaScript / TypeScript (node:crypto, WebCrypto, jsonwebtoken)
    Regra("JS-PAR-DE-CHAVES", "generateKeyPair com algoritmo clássico (Node.js)", "{grupo}", "{primitiva}",
          "vulneravel_quantico",
          _r(r"generateKeyPair(Sync)?\s*\(\s*['\"](rsa|rsa-pss|ec|ed25519|ed448|x25519|x448|dh|dsa)['\"]"), JS, ""),
    Regra("JS-ECDH", "createECDH (Node.js)", "ECDH", TROCA, "vulneravel_quantico", _r(r"\bcreateECDH\s*\("), JS,
          SUBSTITUTO_TROCA),
    Regra("JS-DH", "createDiffieHellman (Node.js)", "DH", TROCA, "vulneravel_quantico",
          _r(r"\bcreateDiffieHellman(Group)?\s*\("), JS, SUBSTITUTO_TROCA),
    Regra("JS-WEBCRYPTO", "Algoritmo clássico na WebCrypto", "{grupo}", "{primitiva}", "vulneravel_quantico",
          _r(r"name\s*:\s*['\"](RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH|Ed25519|X25519)['\"]"), JS, ""),
    Regra("JS-HASH-FRACO", "Hash fraco (MD5/SHA-1) em Node.js", "MD5/SHA-1", HASH, "fraco_classico",
          _r(r"createHash\s*\(\s*['\"](md5|sha1)['\"]"), JS, "SHA-256 ou SHA-3"),

    # ---------------- Java / Kotlin / Go
    Regra("JAVA-JCA", "Algoritmo clássico na JCA (Java)", "{grupo}", "{primitiva}", "vulneravel_quantico",
          _r(r"(KeyPairGenerator|KeyAgreement|Signature|KeyFactory)\.getInstance\s*\(\s*\"(RSA|EC|DSA|DH|DiffieHellman|ECDH|"
             r"Ed25519|X25519|SHA256withRSA|SHA256withECDSA|SHA384withECDSA)\""), JAVA, ""),
    Regra("GO-IMPORT", "Pacote de criptografia clássica (Go)", "{grupo}", "{primitiva}", "vulneravel_quantico",
          _r(r"\"crypto/(rsa|ecdsa|ecdh|ed25519|dsa)\""), GO, ""),

    # ---------------- JWT (código e configuração)
    Regra("JWT-ASSIMETRICO", "JWT assinado com RSA/ECDSA/EdDSA", "{grupo}", ASSINATURA, "vulneravel_quantico",
          _r(r"""(?i)\balg(orithm)?s?\b["']?\s*[:=]\s*\[?\s*["']?\b((RS|PS|ES)(256|384|512)|EdDSA)\b"""), TUDO,
          SUBSTITUTO_ASSINATURA + "; para JWT, acompanhar a padronização de ML-DSA em JOSE"),
    Regra("JWT-NONE", "JWT aceitando alg \"none\" (sem assinatura)", "none", ASSINATURA, "fraco_classico",
          _r(r"""(?i)\balg(orithm)?s?\b["']?\s*[:=]\s*\[?\s*(?:["']?[\w.-]+["']?\s*,\s*)*["']?none\b(?![\w-])"""), TUDO,
          "Remover \"none\" e fixar o algoritmo esperado no verificador"),

    # ---------------- TLS (nginx, Apache, OpenSSL, YAML)
    Regra("TLS-PROTOCOLO-FRACO", "TLS 1.0/1.1 ou SSLv3 habilitado", "TLS < 1.2", TLS, "fraco_classico",
          _r(r"(?i)\b(ssl_protocols|SSLProtocol|MinProtocol|min_version|tls_min_version|minimum_tls_version)\b[^\n#]*"
             r"\b(SSLv3|TLSv1(?![.]?[23])|TLSv1[.]?0|TLSv1[.]?1|TLS1_[01]|tls1[.][01])\b"), TUDO,
          "Mínimo TLS 1.2, preferencialmente só TLS 1.3"),
    Regra("TLS-CIFRAS-CLASSICAS", "Suítes TLS 1.2 com troca ECDHE/DHE/RSA", "ECDHE/DHE/RSA (TLS 1.2)", TROCA,
          "vulneravel_quantico",
          _r(r"(?i)\b(ssl_ciphers|SSLCipherSuite|CipherString|cipher_suites)\b[^\n#]*\b(ECDHE|DHE|RSA)\b"), TUDO,
          "TLS 1.3 com grupo híbrido X25519MLKEM768 (OpenSSL 3.5+)"),
    Regra("TLS-GRUPOS", "Grupos/curvas de troca de chaves TLS configurados", "{grupo}", TROCA, "{risco}",
          _r(r"(?i)\b(ssl_ecdh_curve|ssl_conf_command\s+Groups|Groups|Curves|ecdh_curve)\b\s*[:=]?\s*([A-Za-z0-9_:\-,\s]+)"),
          TUDO, "Colocar X25519MLKEM768 primeiro, mantendo X25519 como fallback"),
    Regra("TLS-CERTIFICADO-REF", "Certificado TLS referenciado na configuração", "certificado X.509", CHAVE, "informativo",
          _r(r"(?i)\b(ssl_certificate|SSLCertificateFile|tls_cert_file|cert_file)\b\s*[:=]?\s*(\S+)"), TUDO,
          "Conferir o algoritmo da chave do certificado (o Escudo analisa .pem/.crt no repositório)"),

    # ---------------- SSH
    Regra("SSH-CHAVE-PUBLICA", "Chave pública SSH clássica", "{grupo}", ASSINATURA, "vulneravel_quantico",
          _r(r"^\s*(?:[^\s]+\s+)?(ssh-rsa|ssh-dss|ecdsa-sha2-nistp\d+|ssh-ed25519)\s+AAAA"), None, SUBSTITUTO_ASSINATURA,
          frozenset({"authorized_keys", "known_hosts"})),
    Regra("SSH-KEX", "Algoritmos de troca de chaves SSH", "{grupo}", TROCA, "{risco}",
          _r(r"^\s*KexAlgorithms\s+(\S+)"), None, "mlkem768x25519-sha256 (OpenSSH 9.9+) ou sntrup761x25519-sha512",
          frozenset({"sshd_config", "ssh_config"})),

    # ---------------- Já pós-quântico (bom sinal)
    Regra("PQ-KEM", "Troca de chaves pós-quântica/híbrida", "ML-KEM", TROCA, "pos_quantico",
          _r(r"(?i)\b(ML-?KEM-?(512|768|1024)|X25519MLKEM768|SecP256r1MLKEM768|mlkem768x25519|Kyber(512|768|1024))\b"),
          TUDO, "—"),
    Regra("PQ-ASSINATURA", "Assinatura pós-quântica", "ML-DSA/SLH-DSA", ASSINATURA, "pos_quantico",
          _r(r"(?i)\b(ML-?DSA-?(44|65|87)|SLH-?DSA[\w-]*|Dilithium[235]|SPHINCS\+?)\b"), TUDO, "—"),
]

# Material PEM (certificados, chaves) é tratado por escudo_pq.pem, que olha o bloco inteiro, não uma linha.

GRUPO_JS = {"rsa": "RSA", "rsa-pss": "RSA", "ec": "ECDSA", "ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519",
            "x448": "X448", "dh": "DH", "dsa": "DSA", "rsa-oaep": "RSA", "rsassa-pkcs1-v1_5": "RSA", "ecdsa": "ECDSA",
            "ecdh": "ECDH", "ec_java": "ECDSA", "diffiehellman": "DH", "sha256withrsa": "RSA",
            "sha256withecdsa": "ECDSA", "sha384withecdsa": "ECDSA"}
PRIMITIVA_DE = {"RSA": ASSINATURA, "ECDSA": ASSINATURA, "Ed25519": ASSINATURA, "Ed448": ASSINATURA, "DSA": ASSINATURA,
                "X25519": TROCA, "X448": TROCA, "DH": TROCA, "ECDH": TROCA}
PQ_TLS = re.compile(r"(?i)mlkem|kyber")
PQ_SSH = re.compile(r"(?i)mlkem768x25519|sntrup761x25519")


def substituto_de(primitiva: str) -> str:
    return SUBSTITUTO_TROCA if primitiva in (TROCA, CIFRA_ASSIM) else SUBSTITUTO_ASSINATURA
