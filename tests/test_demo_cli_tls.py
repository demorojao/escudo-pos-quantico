import ipaddress
import socket
import ssl
import threading
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from escudo_pq import cbom
from escudo_pq.cli import DEMO, main
from escudo_pq.scanner import escanear
from escudo_pq.tls import ErroTLS, verificar

RAIZ = Path(__file__).resolve().parents[1]

# ------------------------------------------------------------------ demo


def test_demo_tem_os_achados_esperados() -> None:
    r = escanear(DEMO)
    assert r.arquivos_analisados == 15 and r.linhas_suprimidas == 1
    assert len(r.achados) == 30
    assert Counter(a.risco for a in r.achados) == {"vulneravel_quantico": 21, "fraco_classico": 4, "pos_quantico": 4,
                                                   "informativo": 1}
    regras = Counter(a.regra for a in r.achados)
    for regra in ("PY-RSA-CHAVE", "PY-RSA-OAEP", "PY-ECDSA", "JS-ECDH", "JWT-NONE", "TLS-PROTOCOLO-FRACO", "PEM-CERTIFICADO",
                  "SSH-CHAVE-PUBLICA", "SSH-KEX", "JAVA-JCA", "GO-IMPORT", "PQ-KEM", "PQ-ASSINATURA"):
        assert regras[regra] >= 1, regra
    ativos = cbom.montar(r)
    assert len(ativos) == 24 and Counter(a.prioridade for a in ativos) == {"P1": 11, "P2": 8, "P3": 1, "OK": 4}


def test_arquivo_de_armadilhas_nao_gera_achado() -> None:
    assert [a for a in escanear(DEMO).achados if a.arquivo == "falsos_positivos.py"] == []


def test_demo_nao_contem_chave_privada() -> None:
    for caminho in DEMO.rglob("*"):
        if caminho.is_file():
            assert "PRIVATE KEY-----" not in caminho.read_text(encoding="utf-8", errors="ignore"), caminho


def test_docs_versionado_e_o_que_a_demo_gera(tmp_path: Path) -> None:
    assert main(["demo", "--saida", str(tmp_path)]) == 0
    for nome in ("index.html", "cbom.json", "inventario.md", "plano.md"):
        assert (tmp_path / nome).read_text(encoding="utf-8") == (RAIZ / "docs" / nome).read_text(encoding="utf-8"), nome
    html = (tmp_path / "index.html").read_text(encoding="utf-8")
    assert "FICTÍCIO" in html and "CRIPTO-001" in html and "X25519MLKEM768" in html


def test_falhar_em_p1_para_ci(tmp_path: Path) -> None:
    assert main(["escanear", str(DEMO), "--saida", str(tmp_path / "a"), "--falhar-em", "P1"]) == 1
    limpo = tmp_path / "limpo"
    limpo.mkdir()
    (limpo / "ok.py").write_text('kem = oqs.KeyEncapsulation("ML-KEM-768")\n', encoding="utf-8")
    assert main(["escanear", str(limpo), "--saida", str(tmp_path / "b"), "--falhar-em", "P2"]) == 0
    assert main(["escanear", str(tmp_path / "nao-existe")]) == 2

# ------------------------------------------------------------------ TLS (servidor local, sem rede externa)


def test_tls_exige_autorizacao_explicita(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["tls", "localhost"]) == 2
    assert "--autorizado" in capsys.readouterr().err


@pytest.mark.parametrize(("host", "porta", "timeout"), [("host com espaço", 443, 5), ("-x.com", 443, 5),
                                                         ("ok.invalid", 0, 5), ("ok.invalid", 443, 60)])
def test_tls_valida_alvo_antes_de_conectar(host: str, porta: int, timeout: float) -> None:
    with pytest.raises(ErroTLS):
        verificar(host, porta, timeout)


@pytest.fixture
def servidor_tls(tmp_path: Path):
    chave = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nome = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder().subject_name(nome).issuer_name(nome).public_key(chave.public_key()).serial_number(7)
            .not_valid_before(datetime(2026, 1, 1, tzinfo=UTC)).not_valid_after(datetime(2031, 6, 1, tzinfo=UTC))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(chave, hashes.SHA256()))
    crt, key = tmp_path / "srv.crt", tmp_path / "srv.key"  # temporários do teste, apagados pelo pytest
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(chave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    sock = socket.create_server(("127.0.0.1", 0))
    porta = sock.getsockname()[1]

    def atender() -> None:
        for _ in range(2):
            try:
                conn, _ = sock.accept()
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except (OSError, ssl.SSLError):
                continue

    t = threading.Thread(target=atender, daemon=True)
    t.start()
    yield porta, str(crt)
    sock.close()


def test_tls_local_le_versao_e_certificado(servidor_tls) -> None:  # type: ignore[no-untyped-def]
    porta, ca = servidor_tls
    r = verificar("127.0.0.1", porta, timeout=3, cafile=ca)
    assert r.versao == "TLSv1.3" and r.chave_certificado == "RSA" and r.validade_apos_2030
    assert any("não é visível" in o for o in r.observacoes)  # limite documentado: grupo negociado


def test_tls_nao_desliga_validacao_de_certificado(servidor_tls) -> None:  # type: ignore[no-untyped-def]
    porta, _ = servidor_tls
    with pytest.raises(ErroTLS, match="não desliga a validação"):
        verificar("127.0.0.1", porta, timeout=3)  # sem a CA do teste: certificado autoassinado é recusado


# ------------------------------------------------------------------ achados da auditoria (checagem TLS)


def test_tls_cafile_inexistente_vira_erro_claro(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["tls", "localhost", "--autorizado", "--cafile", "/nao/existe/ca.pem"]) == 2
    assert "--cafile" in capsys.readouterr().err


@pytest.mark.parametrize("ip", ["169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1"])
def test_tls_recusa_metadados_link_local_e_afins_sem_conectar(ip: str, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    def proibido(*a, **k):  # type: ignore[no-untyped-def]
        raise AssertionError("não deveria abrir conexão")

    monkeypatch.setattr(socket, "create_connection", proibido)
    with pytest.raises(ErroTLS, match="recusado"):
        verificar(ip, 443, timeout=2)


def test_tls_conecta_a_um_unico_endereco(monkeypatch, servidor_tls) -> None:  # type: ignore[no-untyped-def]
    porta, ca = servidor_tls
    chamadas: list[tuple] = []
    original = socket.create_connection

    def contando(endereco, *a, **k):  # type: ignore[no-untyped-def]
        chamadas.append(endereco)
        return original(endereco, *a, **k)

    monkeypatch.setattr(socket, "create_connection", contando)
    verificar("127.0.0.1", porta, timeout=3, cafile=ca)
    assert len(chamadas) == 1
