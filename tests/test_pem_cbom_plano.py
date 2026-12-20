import json
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from escudo_pq import cbom, pem, plano
from escudo_pq.scanner import escanear

INICIO, FIM = "-----BEGIN ", "-----END "  # montado em partes para não parecer segredo a varredores


def _cert(chave, ate: datetime) -> str:  # type: ignore[no-untyped-def]
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "teste.invalid")])
    c = (x509.CertificateBuilder().subject_name(nome).issuer_name(nome).public_key(chave.public_key()).serial_number(1)
         .not_valid_before(datetime(2026, 1, 1, tzinfo=UTC)).not_valid_after(ate).sign(chave, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.PEM).decode()


def test_certificado_rsa_lido_com_tamanho_e_validade_apos_2030() -> None:
    texto = _cert(rsa.generate_private_key(public_exponent=65537, key_size=3072), datetime(2031, 6, 1, tzinfo=UTC))
    a = pem.analisar(texto)[0]
    assert (a.regra, a.algoritmo, a.validade_apos_2030) == ("PEM-CERTIFICADO", "RSA", True)
    assert "RSA-3072" in a.detalhe and "01/06/2031" in a.detalhe


def test_certificado_ec_ate_2029_nao_e_marcado_apos_2030() -> None:
    a = pem.analisar(_cert(ec.generate_private_key(ec.SECP384R1()), datetime(2029, 1, 1, tzinfo=UTC)))[0]
    assert a.algoritmo == "ECDSA" and not a.validade_apos_2030 and "secp384r1" in a.detalhe


def test_chave_publica_e_chave_privada_sem_ler_o_conteudo() -> None:
    publica = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    privada_falsa = f"{INICIO}RSA PRIVATE KEY-----\nconteudo-que-nao-deve-ser-lido\n{FIM}RSA PRIVATE KEY-----\n"
    achados = pem.analisar(publica + privada_falsa)
    regras = {a.regra: a for a in achados}
    assert regras["PEM-CHAVE-PUBLICA"].algoritmo == "ECDSA"
    assert regras["PEM-CHAVE-PRIVADA"].risco == "segredo_exposto" and regras["PEM-CHAVE-PRIVADA"].algoritmo == "RSA"
    assert all("conteudo-que-nao" not in a.detalhe for a in achados)


def test_pem_corrompido_vira_informativo() -> None:
    corrompido = f"{INICIO}CERTIFICATE-----\nAAAA\n{FIM}CERTIFICATE-----\n"
    assert pem.analisar(corrompido)[0].regra == "PEM-ILEGIVEL"


def _inventario(tmp_path: Path, arquivos: dict[str, str]):
    for nome, texto in arquivos.items():
        caminho = tmp_path / nome
        caminho.parent.mkdir(parents=True, exist_ok=True)
        caminho.write_text(texto, encoding="utf-8")
    r = escanear(tmp_path)
    return r, cbom.montar(r)


def test_prioridades(tmp_path: Path) -> None:
    r, ativos = _inventario(tmp_path, {
        "tls/nginx.conf": "ssl_ecdh_curve X25519;\nssl_protocols TLSv1.1;\n",
        "auth/token.py": 'jwt.encode(p, k, algorithm="ES256")\n',
        "pq.py": 'k = oqs.KeyEncapsulation("ML-KEM-768")\n',
        "certs/api.crt": _cert(rsa.generate_private_key(public_exponent=65537, key_size=2048), datetime(2033, 1, 1, tzinfo=UTC)),
    })
    por_alg = {(a.algoritmo, a.finalidade_provavel[0]): a for a in ativos}
    assert por_alg[("ECDH (X25519)", "transporte (TLS)")].prioridade == "P1"  # troca de chaves
    assert por_alg[("TLS < 1.2", "transporte (TLS)")].prioridade == "P1"  # fraco hoje
    assert por_alg[("ECDSA", "autenticação / tokens")].prioridade == "P2"  # assinatura
    assert por_alg[("ECDSA", "autenticação / tokens")].esforco == "alto"  # JWT depende de clientes
    assert por_alg[("RSA", "certificado X.509")].prioridade == "P1"  # válido além de 2030
    assert por_alg[("ML-KEM", "troca de chaves")].prioridade == "OK"
    assert [a.id for a in ativos] == [f"CRIPTO-{i:03d}" for i in range(1, len(ativos) + 1)]
    assert ativos[0].prioridade == "P1" and ativos[-1].prioridade == "OK"  # ordenado por prioridade


def test_cbom_json_e_markdown(tmp_path: Path) -> None:
    r, ativos = _inventario(tmp_path, {"a.py": "k = rsa.generate_private_key(65537, 2048)\n"})
    doc = json.loads(cbom.para_json(r, ativos, "teste", "hoje"))
    assert doc["formato"].startswith("escudo-cbom-simplificado/0.1") and "não compatível" in doc["formato"]
    o = doc["ativos"][0]["ocorrencias"][0]
    assert (o["arquivo"], o["linha"], o["regra"]) == ("a.py", 1, "PY-RSA-CHAVE")
    assert "ML-DSA" in doc["ativos"][0]["substituto"]
    assert "| CRIPTO-001 | RSA |" in cbom.para_markdown(r, ativos, "teste")


def test_plano_coloca_cada_ativo_na_fase_certa(tmp_path: Path) -> None:
    r, ativos = _inventario(tmp_path, {
        "n.conf": "ssl_ecdh_curve X25519;\nssl_protocols TLSv1;\n",
        "a.py": 'jwt.encode(p, k, algorithm="RS256")\nk = oqs.Signature("ML-DSA-65")\n',
    })
    fases = {f.numero: f for f in plano.montar(ativos)}
    ids = {a.algoritmo: a.id for a in ativos}
    assert ids["ECDH (X25519)"] in fases[2].ativos  # troca de chaves -> híbrido
    assert ids["RSA"] in fases[3].ativos and ids["RSA"] not in fases[2].ativos  # assinatura
    assert ids["TLS < 1.2"] in fases[1].ativos  # fraco hoje
    assert ids["ML-DSA/SLH-DSA"] not in fases[0].ativos  # já pós-quântico fica fora do trabalho
    md = plano.para_markdown(list(fases.values()))
    assert "X25519MLKEM768" in md and "2030" in md and "2035" in md and "não é obrigação legal no Brasil" in md


def test_html_escapa_nome_de_arquivo_trecho_e_projeto(tmp_path: Path) -> None:
    from escudo_pq.cli import main

    alvo = tmp_path / "alvo"
    alvo.mkdir()
    (alvo / "<img src=x onerror=alert(1)>.py").write_text(
        "k = rsa.generate_private_key(65537, 2048)  # <script>alert(2)</script>\n", encoding="utf-8")
    assert main(["escanear", str(alvo), "--saida", str(tmp_path / "saida"), "--projeto", "<b onclick=x>p</b>"]) == 0
    html = (tmp_path / "saida" / "index.html").read_text(encoding="utf-8")
    assert "<script>alert" not in html and "<img src=x" not in html and "<b onclick" not in html
    assert "&lt;script&gt;" in html and "&lt;img src=x" in html
