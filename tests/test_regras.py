"""Cada regra com um exemplo que DEVE casar, e armadilhas óbvias que NÃO devem."""

from pathlib import Path

import pytest

from escudo_pq.scanner import ResultadoScan, escanear, escanear_texto


def _achados(nome: str, texto: str):
    r = ResultadoScan(raiz="t")
    escanear_texto(texto, Path(nome), nome, r)
    return r


POSITIVOS = [
    ("a.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)", "PY-RSA-CHAVE", "RSA", "vulneravel_quantico"),
    ("a.py", "c = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)", "PY-RSA-OAEP",
     "RSA", "vulneravel_quantico"),
    ("a.py", "k = ec.generate_private_key(ec.SECP384R1())", "PY-ECDSA", "ECDSA", "vulneravel_quantico"),
    ("a.py", "s = k.exchange(ec.ECDH(), outra)", "PY-ECDH", "ECDH", "vulneravel_quantico"),
    ("a.py", "k = Ed25519PrivateKey.generate()", "PY-ED25519", "Ed25519", "vulneravel_quantico"),
    ("a.py", "k = X25519PrivateKey.generate()", "PY-X25519", "X25519", "vulneravel_quantico"),
    ("a.py", "p = dh.generate_parameters(generator=2, key_size=2048)", "PY-DH", "DH", "vulneravel_quantico"),
    ("a.py", "k = dsa.generate_private_key(key_size=2048)", "PY-DSA", "DSA", "vulneravel_quantico"),
    ("a.py", "h = hashlib.md5(b'x').hexdigest()", "PY-HASH-FRACO", "MD5/SHA-1", "fraco_classico"),
    ("a.js", "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })", "JS-PAR-DE-CHAVES", "RSA", "vulneravel_quantico"),
    ("a.ts", "crypto.generateKeyPair('x25519', cb)", "JS-PAR-DE-CHAVES", "X25519", "vulneravel_quantico"),
    ("a.js", "const e = crypto.createECDH('secp256k1')", "JS-ECDH", "ECDH", "vulneravel_quantico"),
    ("a.js", "crypto.createDiffieHellman(2048)", "JS-DH", "DH", "vulneravel_quantico"),
    ("a.js", "subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])", "JS-WEBCRYPTO", "ECDSA",
     "vulneravel_quantico"),
    ("a.js", "crypto.createHash('sha1')", "JS-HASH-FRACO", "MD5/SHA-1", "fraco_classico"),
    ("A.java", 'Signature.getInstance("SHA256withECDSA")', "JAVA-JCA", "ECDSA", "vulneravel_quantico"),
    ("A.java", 'KeyAgreement.getInstance("DH")', "JAVA-JCA", "DH", "vulneravel_quantico"),
    ("a.go", '\t"crypto/ed25519"', "GO-IMPORT", "Ed25519", "vulneravel_quantico"),
    ("a.py", 'jwt.encode(p, k, algorithm="PS512")', "JWT-ASSIMETRICO", "RSA", "vulneravel_quantico"),
    ("c.yaml", "algorithm: EdDSA", "JWT-ASSIMETRICO", "Ed25519", "vulneravel_quantico"),
    ("a.js", "jwt.verify(t, k, { algorithms: ['HS256', 'none'] })", "JWT-NONE", "none", "fraco_classico"),
    ("n.conf", "ssl_protocols TLSv1.1 TLSv1.2;", "TLS-PROTOCOLO-FRACO", "TLS < 1.2", "fraco_classico"),
    ("n.conf", "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;", "TLS-CIFRAS-CLASSICAS", "ECDHE/DHE/RSA (TLS 1.2)",
     "vulneravel_quantico"),
    ("n.conf", "ssl_ecdh_curve secp384r1;", "TLS-GRUPOS", "ECDH (secp384r1)", "vulneravel_quantico"),
    ("n.conf", "ssl_conf_command Groups X25519MLKEM768:X25519;", "TLS-GRUPOS", "X25519MLKEM768 (híbrido)", "pos_quantico"),
    ("authorized_keys", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ== deploy", "SSH-CHAVE-PUBLICA", "RSA", "vulneravel_quantico"),
    ("id_demo.pub", "ecdsa-sha2-nistp256 AAAAE2VjZHNh x", "SSH-CHAVE-PUBLICA", "ECDSA", "vulneravel_quantico"),
    ("sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256", "SSH-KEX", "SSH KEX híbrido", "pos_quantico"),
    ("a.py", 'kem = oqs.KeyEncapsulation("ML-KEM-1024")', "PQ-KEM", "ML-KEM", "pos_quantico"),
    ("a.py", 'sig = oqs.Signature("SLH-DSA-SHA2-128s")', "PQ-ASSINATURA", "ML-DSA/SLH-DSA", "pos_quantico"),
]


@pytest.mark.parametrize(("nome", "linha", "regra", "algoritmo", "risco"), POSITIVOS)
def test_regra_encontra(nome: str, linha: str, regra: str, algoritmo: str, risco: str) -> None:
    achados = _achados(nome, linha).achados
    assert achados, f"nenhum achado para: {linha}"
    a = next((x for x in achados if x.regra == regra), None)
    assert a is not None, [x.regra for x in achados]
    assert (a.algoritmo, a.risco) == (algoritmo, risco)


NEGATIVOS = [
    ("a.py", "# rsa.generate_private_key(public_exponent=65537)"),  # comentário
    ("a.js", "// crypto.createECDH('prime256v1')"),  # comentário
    ("a.py", 'nome = "a ursa parseia o rsa_id"'),  # palavra parecida
    ("a.py", '"""Este módulo fala de RSA e ECDSA em prosa."""'),  # prosa
    ("a.py", 'algoritmo_hash = "HS256"'),  # JWT simétrico
    ("a.py", 'jwt.encode(p, segredo, algorithm="HS256")'),  # JWT simétrico
    ("a.py", "oaep_label = None  # padding.OAEP sem parênteses de chamada"),
    ("c.yaml", "Groups: atendentes, gerentes"),  # 'Groups' sem curva
    ("n.conf", "ssl_protocols TLSv1.2 TLSv1.3;"),  # TLS moderno
    ("a.py", "legado = ec.generate_private_key(ec.SECP256R1())  # escudo: ignorar"),  # suprimido
    ("a.py", "c = padding.OAEP  # referência sem uso"),
]


@pytest.mark.parametrize(("nome", "linha"), NEGATIVOS)
def test_falso_positivo_obvio_nao_vira_achado(nome: str, linha: str) -> None:
    assert _achados(nome, linha).achados == []


def test_supressao_e_contada() -> None:
    r = _achados("a.py", "x = rsa.generate_private_key(65537, 2048)  # escudo: ignorar")
    assert r.achados == [] and r.linhas_suprimidas == 1


def test_markdown_e_pastas_ignoradas_nao_sao_lidas(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("Use rsa.generate_private_key(...) para gerar", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text("crypto.createECDH('x')", encoding="utf-8")
    (tmp_path / "binario.py").write_bytes(b"\x00\x01rsa.generate_private_key(")
    r = escanear(tmp_path)
    assert r.achados == [] and r.arquivos_analisados == 0 and r.arquivos_ignorados == 1


def test_trecho_nao_carrega_base64_longo() -> None:
    a = _achados("authorized_keys", "ssh-ed25519 " + "A" * 4 + "C3NzaC1lZDI1NTE5AAAAI" * 3 + " x").achados[0]
    assert "[…]" in a.trecho and "C3NzaC1lZDI1NTE5AAAAIC3Nza" not in a.trecho


def test_pasta_inexistente() -> None:
    with pytest.raises(NotADirectoryError):
        escanear(Path("/nao/existe/escudo"))


# ------------------------------------------------------------------ achados da auditoria do código publicado


@pytest.mark.parametrize(("nome", "linha"), [
    ("apache.conf", "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1"),  # '-' DESLIGA o protocolo
    ("apache.conf", "SSLProtocol all -SSLv3"),
    ("n.conf", "ssl_ciphers HIGH:!aNULL:!MD5:!RSA;"),  # '!' DESLIGA a suíte
    ("a.py", "algorithm = 'HS256'; modo = 'none'"),  # 'none' fora da lista de algoritmos
    ("c.yaml", "algorithms: [HS256, nonetheless]"),
])
def test_auditoria_falsos_positivos_corrigidos(nome: str, linha: str) -> None:
    assert _achados(nome, linha).achados == []


@pytest.mark.parametrize(("nome", "linha", "regra"), [
    ("apache.conf", "SSLProtocol +TLSv1.1 +TLSv1.2", "TLS-PROTOCOLO-FRACO"),  # '+' LIGA
    ("c.yaml", "alg: none", "JWT-NONE"),  # sem aspas, comum em YAML
    ("c.yaml", "algorithms: [RS256, none]", "JWT-NONE"),
    ("a.py", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key", "PY-IMPORT-PRIMITIVA"),
    ("a.py", "h = hashlib.new('md5')", "PY-HASH-FRACO"),
])
def test_auditoria_falsos_negativos_corrigidos(nome: str, linha: str, regra: str) -> None:
    assert regra in [a.regra for a in _achados(nome, linha).achados]


def test_nao_segue_link_simbolico(tmp_path: Path) -> None:
    fora = tmp_path / "fora"
    fora.mkdir()
    (fora / "segredo.py").write_text("k = rsa.generate_private_key(65537, 2048)\n", encoding="utf-8")
    alvo = tmp_path / "alvo"
    alvo.mkdir()
    (alvo / "link.py").symlink_to(fora / "segredo.py")
    (alvo / "pasta").symlink_to(fora, target_is_directory=True)
    assert escanear(alvo).achados == []


def test_escanear_nao_usa_rede(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    import socket

    def proibido(*a, **k):  # type: ignore[no-untyped-def]
        raise AssertionError("o scanner tentou abrir conexão de rede")

    monkeypatch.setattr(socket, "socket", proibido)
    monkeypatch.setattr(socket, "create_connection", proibido)
    from escudo_pq.cli import DEMO

    assert len(escanear(DEMO).achados) == 30


def test_escanear_nao_altera_arquivos(tmp_path: Path) -> None:
    import hashlib

    from escudo_pq.cli import DEMO

    def impressao() -> dict[str, str]:
        return {p.as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in DEMO.rglob("*") if p.is_file()}

    antes = impressao()
    escanear(DEMO)
    assert impressao() == antes
