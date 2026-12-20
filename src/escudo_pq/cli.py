"""Linha de comando do Escudo Pós-Quântico.

    escudo escanear PASTA [--saida DIR] [--falhar-em P1|P2]   inventário local, sem rede
    escudo demo                                               escaneia o projeto fictício e gera docs/
    escudo tls HOST [--porta 443] --autorizado                UMA conexão TLS, opcional e explícita
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from escudo_pq import cbom, plano, relatorio
from escudo_pq.scanner import escanear

RAIZ = Path(__file__).resolve().parents[2]
DEMO = RAIZ / "exemplos" / "loja-ficticia"
DATA_DEMO = "20/12/2026 (data fixa da demo)"
AVISO_DEMO = ("DEMO: o projeto analisado (exemplos/loja-ficticia) é FICTÍCIO, foi escrito para ter usos de criptografia "
              "de verdade para o scanner encontrar e não pertence a ninguém. Nenhum segredo real: certificado e chaves "
              "são só a parte PÚBLICA, gerados para a demo.")
AVISO_REAL = ("Inventário gerado por análise estática local. Não prova segurança, não substitui auditoria e não atesta "
              "conformidade; confira cada achado.")


def gerar_saidas(pasta: Path, saida: Path, projeto: str, aviso: str, gerado_em: str):  # type: ignore[no-untyped-def]
    resultado = escanear(pasta)
    ativos = cbom.montar(resultado)
    fases = plano.montar(ativos)
    saida.mkdir(parents=True, exist_ok=True)
    (saida / "cbom.json").write_text(cbom.para_json(resultado, ativos, projeto, gerado_em) + "\n", encoding="utf-8")
    (saida / "inventario.md").write_text(cbom.para_markdown(resultado, ativos, projeto), encoding="utf-8")
    (saida / "plano.md").write_text(plano.para_markdown(fases), encoding="utf-8")
    (saida / "index.html").write_text(relatorio.gerar_html(resultado, ativos, fases, projeto, aviso, gerado_em),
                                      encoding="utf-8")
    return resultado, ativos


def _imprimir(resultado, ativos, saida: Path) -> None:  # type: ignore[no-untyped-def]
    r = cbom.resumo(resultado, ativos)
    print(f"{r['arquivos_analisados']} arquivos · {r['achados']} achados {r['achados_por_risco']} · "
          f"{r['ativos']} ativos {r['ativos_por_prioridade']} -> {saida}/index.html")


def cmd_escanear(args: argparse.Namespace) -> int:
    try:
        resultado, ativos = gerar_saidas(args.pasta, args.saida, args.projeto or args.pasta.resolve().name, AVISO_REAL,
                                         datetime.now(UTC).strftime("%d/%m/%Y %H:%M UTC"))
    except NotADirectoryError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    _imprimir(resultado, ativos, args.saida)
    if args.falhar_em:
        limite = cbom.ORDEM_PRIORIDADE[args.falhar_em]
        graves = [a for a in ativos if cbom.ORDEM_PRIORIDADE[a.prioridade] <= limite]
        if graves:
            print(f"FALHOU: {len(graves)} ativo(s) com prioridade {args.falhar_em} ou mais alta", file=sys.stderr)
            return 1
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    resultado, ativos = gerar_saidas(DEMO, args.saida, "Loja Fictícia (demo)", AVISO_DEMO, DATA_DEMO)
    _imprimir(resultado, ativos, args.saida)
    return 0


def cmd_tls(args: argparse.Namespace) -> int:
    if not args.autorizado:
        print("recusado: a checagem TLS abre uma conexão com um servidor de terceiros. Rode só em endpoints que você "
              "administra ou tem autorização para testar, e confirme com --autorizado.", file=sys.stderr)
        return 2
    from escudo_pq.tls import ErroTLS, verificar

    try:
        r = verificar(args.host, args.porta, args.timeout, args.cafile)
    except ErroTLS as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2
    print(f"{r.host}:{r.porta} · {r.versao} · {r.cifra} · certificado {r.chave_certificado} ({r.detalhe_certificado})")
    for o in r.observacoes:
        print(f"  - {o}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="escudo", description="Escudo Pós-Quântico v0.1 — inventário de criptografia")
    sub = p.add_subparsers(dest="comando", required=True)
    e = sub.add_parser("escanear", help="analisa uma pasta local (sem rede)")
    e.add_argument("pasta", type=Path)
    e.add_argument("--saida", type=Path, default=Path("reports/escudo"))
    e.add_argument("--projeto")
    e.add_argument("--falhar-em", choices=["P1", "P2"], help="sai com código 1 se houver ativo nessa prioridade (para CI)")
    e.set_defaults(func=cmd_escanear)
    d = sub.add_parser("demo", help="escaneia o projeto fictício e gera docs/")
    d.add_argument("--saida", type=Path, default=RAIZ / "docs")
    d.set_defaults(func=cmd_demo)
    t = sub.add_parser("tls", help="UMA conexão TLS a um endpoint autorizado (opcional)")
    t.add_argument("host")
    t.add_argument("--porta", type=int, default=443)
    t.add_argument("--timeout", type=float, default=5.0)
    t.add_argument("--cafile", help="CA adicional (ex.: ambiente interno)")
    t.add_argument("--autorizado", action="store_true", help="confirmo que administro ou posso testar este endpoint")
    t.set_defaults(func=cmd_tls)
    args = p.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
