"""Plano de migração em fases, montado a partir do inventário (cada ativo cai em uma ou mais fases).

Referência de prazos: NIST IR 8547 (versão final, outubro de 2026) — algoritmos de chave pública vulneráveis
ao quântico ficam OBSOLETOS (deprecated) depois de 2030 e PROIBIDOS (disallowed) depois de 2035 nas normas do
NIST. É uma referência dos EUA; o plano não afirma obrigação legal no Brasil.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from escudo_pq.cbom import Ativo
from escudo_pq.regras import ASSINATURA, CIFRA_ASSIM, TROCA


@dataclass
class Fase:
    numero: int
    nome: str
    quando: str
    objetivo: str
    acoes: list[str]
    ativos: list[str] = field(default_factory=list)


def montar(ativos: list[Ativo]) -> list[Fase]:
    def ids(cond) -> list[str]:  # type: ignore[no-untyped-def]
        return [a.id for a in ativos if cond(a)]

    vulneraveis = lambda a: a.risco == "vulneravel_quantico"  # noqa: E731
    return [
        Fase(0, "Inventário e responsáveis", "agora",
             "Saber onde está cada uso de criptografia e quem responde por ele.",
             ["Rodar o Escudo em todos os repositórios e configurações", "Confirmar a finalidade de cada ativo com o time",
              "Marcar dados com sigilo longo (ex.: documentos, saúde, contratos): eles mandam na urgência",
              "Rodar o scanner no CI para impedir NOVO uso de algoritmo vulnerável"],
             ids(lambda a: a.prioridade != "OK")),
        Fase(1, "Corrigir o que já é fraco hoje", "imediato",
             "Remover fraquezas que não dependem de computador quântico.",
             ["Tirar chaves privadas do repositório e rotacioná-las", "Desligar TLS 1.0/1.1 e JWT com alg \"none\"",
              "Trocar MD5/SHA-1 por SHA-256 ou SHA-3"],
             ids(lambda a: a.risco in {"fraco_classico", "segredo_exposto"})),
        Fase(2, "Troca de chaves híbrida", "2027",
             "Proteger o tráfego contra 'colher agora, decifrar depois'.",
             ["TLS 1.3 com grupo X25519MLKEM768 primeiro e X25519 como fallback (OpenSSL 3.5+ já oferece por padrão)",
              "SSH: mlkem768x25519-sha256 ou sntrup761x25519-sha512 em KexAlgorithms",
              "Em código: trocar ECDH/X25519/RSA-OAEP por ML-KEM (FIPS 203) em biblioteca auditada, em modo híbrido",
              "Dados em repouso cifrados com RSA: recifrar com chave simétrica protegida por ML-KEM"],
             ids(lambda a: vulneraveis(a) and a.primitiva in (TROCA, CIFRA_ASSIM))),
        Fase(3, "Cripto-agilidade e assinaturas", "2027–2029",
             "Trocar assinaturas sem quebrar quem verifica.",
             ["Tirar o algoritmo do código: configuração + identificador de chave (kid)",
              "JWT, webhooks e assinaturas internas: planejar ML-DSA (FIPS 204) ou SLH-DSA (FIPS 205), "
              "com assinatura dupla durante a transição",
              "Certificados com validade além de 2030: encurtar validade e acompanhar a oferta de certificados PQC pelas CAs",
              "Chaves SSH de pessoas e de deploy: inventariar e rotacionar com prazo"],
             ids(lambda a: vulneraveis(a) and a.primitiva == ASSINATURA)),
        Fase(4, "Testes de interoperabilidade e corte", "até o fim de 2030",
             "Garantir que clientes antigos não quebrem e desligar o legado.",
             ["Testar handshake com clientes reais (apps, parceiros, webhooks de terceiros)",
              "Medir latência e tamanho de handshake/assinatura", "Monitorar fallback para algoritmos clássicos",
              "Definir data de desligamento antes de 2035 (proibição no NIST IR 8547)"],
             ids(vulneraveis)),
    ]


def para_markdown(fases: list[Fase]) -> str:
    linhas = ["# Plano de migração pós-quântica", "",
              "Prazos de referência: NIST IR 8547 (final, out/2026) — RSA/ECC/DH obsoletos após 2030 e proibidos após 2035.",
              "Referência norte-americana; não é obrigação legal no Brasil.", ""]
    for f in fases:
        linhas += [f"## Fase {f.numero} — {f.nome} ({f.quando})", "", f.objetivo, ""]
        linhas += [f"- {a}" for a in f.acoes]
        linhas += ["", f"Ativos: {', '.join(f.ativos) if f.ativos else 'nenhum no inventário'}", ""]
    return "\n".join(linhas)
