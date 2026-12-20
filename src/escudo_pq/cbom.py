"""Inventário criptográfico (CBOM SIMPLIFICADO): agrupa achados por algoritmo + uso provável e define prioridade e esforço.

Formato próprio, INSPIRADO no CycloneDX CBOM — não é compatível com ele na v0.1.

Prioridade (regra explícita, testada):
  P1 — corrigir já: fraqueza clássica, chave privada no repositório, TROCA DE CHAVES vulnerável
       (dados capturados hoje podem ser decifrados no futuro: "colher agora, decifrar depois"),
       ou certificado válido além de 2030.
  P2 — planejar até 2030: assinaturas vulneráveis (autenticação, JWT, webhooks, SSH).
  P3 — acompanhar: referências que só precisam de conferência manual.
  OK — já pós-quântico.

Esforço: configuração (TLS/SSH) = baixo; código = médio; JWT/certificados (dependem de clientes e CAs) = alto.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass, field

from escudo_pq.regras import CIFRA_ASSIM, TROCA
from escudo_pq.scanner import Achado, ResultadoScan

FORMATO = "escudo-cbom-simplificado/0.1 (inspirado no CycloneDX CBOM; não compatível)"
ORDEM_PRIORIDADE = {"P1": 0, "P2": 1, "P3": 2, "OK": 3}
ORDEM_ESFORCO = {"baixo": 0, "médio": 1, "alto": 2}
DICAS_FINALIDADE = [  # a ordem importa: a primeira dica que casar com o caminho vence
    (("ssh", "authorized_keys", "known_hosts"), "acesso SSH"),
    (("cert", ".crt"), "certificado X.509"),
    (("webhook",), "assinatura de webhooks"),
    (("jwt", "auth", "token", "login", "sessao"), "autenticação / tokens"),
    (("nginx", "tls", "ssl", "https", "apache"), "transporte (TLS)"),
    (("agente", "agent", "mcp"), "agente / integração de ferramentas"),
    (("backup", "cofre", "vault", "segredo"), "dados em repouso"),
    (("pagamento", "pix", "psp"), "pagamentos"),
]


@dataclass
class Ocorrencia:
    arquivo: str
    linha: int
    regra: str
    trecho: str
    detalhe: str = ""


@dataclass
class Ativo:
    id: str
    algoritmo: str
    primitiva: str
    risco: str
    prioridade: str
    esforco: str
    substituto: str
    justificativa: str
    finalidade_provavel: list[str] = field(default_factory=list)
    ocorrencias: list[Ocorrencia] = field(default_factory=list)


def finalidade(arquivo: str, primitiva: str) -> str:
    caminho = arquivo.lower()
    for chaves, rotulo in DICAS_FINALIDADE:
        if any(c in caminho for c in chaves):
            return rotulo
    return {TROCA: "troca de chaves", CIFRA_ASSIM: "cifra / transporte de chave"}.get(primitiva, "assinatura / autenticação")


def prioridade(a: Achado) -> tuple[str, str]:
    if a.risco == "pos_quantico":
        return "OK", "já usa algoritmo pós-quântico/híbrido"
    if a.risco == "fraco_classico":
        return "P1", "fraco hoje, mesmo sem computador quântico"
    if a.risco == "segredo_exposto":
        return "P1", "chave privada no repositório: vazamento independe do quântico"
    if a.risco == "informativo":
        return "P3", "referência a conferir manualmente"
    if a.primitiva in (TROCA, CIFRA_ASSIM):
        return "P1", "troca de chaves/cifra vulnerável: tráfego gravado hoje pode ser decifrado no futuro"
    if a.validade_apos_2030:
        return "P1", "certificado válido além de 2030, quando RSA/ECC passam a ser obsoletos (NIST IR 8547)"
    return "P2", "assinatura vulnerável: obsoleta após 2030 e proibida após 2035 (NIST IR 8547)"


def esforco(a: Achado) -> str:
    if a.regra.startswith(("TLS-", "SSH-")) or a.risco == "segredo_exposto":
        return "baixo"
    if a.regra in {"JWT-ASSIMETRICO", "PEM-CERTIFICADO"}:
        return "alto"
    return "médio"


def montar(resultado: ResultadoScan) -> list[Ativo]:
    ativos: dict[tuple[str, str, str, str], Ativo] = {}
    for a in resultado.achados:
        f = finalidade(a.arquivo, a.primitiva)
        chave = (a.algoritmo, a.primitiva, a.risco, f)  # mesmo algoritmo em usos diferentes = ativos diferentes
        prio, porque = prioridade(a)
        if chave not in ativos:
            ativos[chave] = Ativo(id="", algoritmo=a.algoritmo, primitiva=a.primitiva, risco=a.risco, prioridade=prio,
                                  esforco=esforco(a), substituto=a.substituto, justificativa=porque)
        ativo = ativos[chave]
        if ORDEM_PRIORIDADE[prio] < ORDEM_PRIORIDADE[ativo.prioridade]:
            ativo.prioridade, ativo.justificativa = prio, porque
        if ORDEM_ESFORCO[esforco(a)] > ORDEM_ESFORCO[ativo.esforco]:
            ativo.esforco = esforco(a)
        if f not in ativo.finalidade_provavel:
            ativo.finalidade_provavel.append(f)
        ativo.ocorrencias.append(Ocorrencia(a.arquivo, a.linha, a.regra, a.trecho, a.detalhe))
    ordenados = sorted(ativos.values(), key=lambda x: (ORDEM_PRIORIDADE[x.prioridade], -len(x.ocorrencias), x.algoritmo))
    for i, ativo in enumerate(ordenados, start=1):
        ativo.id = f"CRIPTO-{i:03d}"
    return ordenados


def resumo(resultado: ResultadoScan, ativos: list[Ativo]) -> dict[str, object]:
    return {
        "arquivos_analisados": resultado.arquivos_analisados,
        "arquivos_ignorados": resultado.arquivos_ignorados,
        "linhas_suprimidas": resultado.linhas_suprimidas,
        "achados": len(resultado.achados),
        "achados_por_risco": dict(Counter(a.risco for a in resultado.achados)),
        "ativos": len(ativos),
        "ativos_por_prioridade": dict(Counter(a.prioridade for a in ativos)),
    }


def para_json(resultado: ResultadoScan, ativos: list[Ativo], projeto: str, gerado_em: str) -> str:
    doc = {"formato": FORMATO, "ferramenta": "escudo-pos-quantico 0.1.0", "projeto": projeto, "gerado_em": gerado_em,
           "resumo": resumo(resultado, ativos), "ativos": [asdict(a) for a in ativos]}
    return json.dumps(doc, ensure_ascii=False, indent=2)


def para_markdown(resultado: ResultadoScan, ativos: list[Ativo], projeto: str) -> str:
    r = resumo(resultado, ativos)
    linhas = [f"# Inventário criptográfico — {projeto}", "",
              f"{r['arquivos_analisados']} arquivos analisados · {r['achados']} achados · {r['ativos']} ativos", "",
              "| ID | Algoritmo | Uso | Risco | Prioridade | Esforço | Ocorrências | Substituto |",
              "|---|---|---|---|---|---|---|---|"]
    for a in ativos:
        linhas.append(f"| {a.id} | {a.algoritmo} | {', '.join(a.finalidade_provavel)} | {a.risco} | {a.prioridade} | "
                      f"{a.esforco} | {len(a.ocorrencias)} | {a.substituto} |")
    linhas += ["", "## Onde aparece", ""]
    for a in ativos:
        linhas.append(f"### {a.id} — {a.algoritmo} ({a.prioridade}: {a.justificativa})")
        linhas += [f"- `{o.arquivo}:{o.linha}` [{o.regra}] {o.detalhe or o.trecho}" for o in a.ocorrencias]
        linhas.append("")
    return "\n".join(linhas)
