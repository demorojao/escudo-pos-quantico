"""Relatório visual (HTML autocontido) do inventário e do plano."""

from __future__ import annotations

from collections import Counter
from html import escape

from escudo_pq.cbom import Ativo, resumo
from escudo_pq.plano import Fase
from escudo_pq.scanner import ResultadoScan

NOMES_RISCO = {"vulneravel_quantico": "vulnerável ao quântico", "fraco_classico": "fraco hoje",
               "segredo_exposto": "segredo exposto", "pos_quantico": "pós-quântico", "informativo": "conferir"}
CLASSE_PRIORIDADE = {"P1": "p1", "P2": "p2", "P3": "p3", "OK": "ok"}

_CSS = """
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f3f5f8;
color:#18202e;line-height:1.45}main{max-width:1200px;margin:0 auto;padding:28px 18px}h1{font-size:25px;margin:0}
h2{font-size:18px;margin:30px 0 10px}.sub{color:#59647a;font-size:13px;margin:4px 0 14px}
.aviso{background:#fff6dc;border:1px solid #eed38a;border-radius:8px;padding:10px 14px;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
.card{background:#fff;border:1px solid #dfe4ec;border-radius:10px;padding:14px}.rot{font-size:11px;text-transform:uppercase;
letter-spacing:.05em;color:#59647a}.val{font-size:27px;font-weight:650;margin-top:4px}.nota{font-size:12px;color:#59647a}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dfe4ec;font-size:13px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #edf0f5;vertical-align:top}th{background:#edf1f7}
.tag{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600}
.p1{background:#fde2df;color:#8e1b10}.p2{background:#ffecc7;color:#7a4b00}.p3{background:#e7ecf4;color:#3b4a63}
.ok{background:#d9f2e3;color:#13603a}code{font-size:12px;background:#edf1f7;padding:1px 4px;border-radius:4px}
.fases{display:grid;grid-template-columns:repeat(auto-fit,minmax(215px,1fr));gap:12px}.fase h3{margin:0 0 4px;font-size:15px}
.quando{font-size:12px;font-weight:600;color:#2453a6}.fase ul{padding-left:18px;margin:6px 0;font-size:13px}
.barra{height:10px;border-radius:5px;background:#edf1f7;overflow:hidden;display:flex}.barra span{display:block;height:100%}
"""


def _tag(prioridade: str) -> str:
    return f"<span class='tag {CLASSE_PRIORIDADE[prioridade]}'>{prioridade}</span>"


def gerar_html(resultado: ResultadoScan, ativos: list[Ativo], fases: list[Fase], projeto: str, aviso: str,
               gerado_em: str) -> str:
    r = resumo(resultado, ativos)
    por_risco = Counter(a.risco for a in resultado.achados)
    por_prio = Counter(a.prioridade for a in ativos)
    cards = [
        ("Arquivos analisados", str(r["arquivos_analisados"]), f"{r['linhas_suprimidas']} linha(s) suprimida(s) com marcador"),
        ("Achados", str(r["achados"]), f"{r['ativos']} ativos no inventário"),
        ("Vulneráveis ao quântico", str(por_risco.get("vulneravel_quantico", 0)), "RSA, ECC, DH, DSA"),
        ("Fracos hoje", str(por_risco.get("fraco_classico", 0)), "TLS antigo, JWT none, MD5/SHA-1"),
        ("Já pós-quânticos", str(por_risco.get("pos_quantico", 0)), "ML-KEM / ML-DSA / híbridos"),
        ("Ativos P1", str(por_prio.get("P1", 0)), "corrigir primeiro"),
    ]
    cards_html = "".join(f"<div class='card'><div class='rot'>{escape(t)}</div><div class='val'>{escape(v)}</div>"
                         f"<div class='nota'>{escape(n)}</div></div>" for t, v, n in cards)
    total = max(1, len(ativos))
    cores = {"P1": "#d64232", "P2": "#e6a11f", "P3": "#8a99b3", "OK": "#2f9a5f"}
    barra = "".join(f"<span style='width:{por_prio.get(p, 0) / total * 100:.1f}%;background:{c}' title='{p}'></span>"
                    for p, c in cores.items())

    linhas_ativos = "".join(
        f"<tr><td><code>{a.id}</code></td><td><b>{escape(a.algoritmo)}</b><br>"
        f"<span class='nota'>{escape(a.primitiva)}</span></td>"
        f"<td>{escape(', '.join(a.finalidade_provavel))}</td><td>{escape(NOMES_RISCO[a.risco])}</td><td>{_tag(a.prioridade)}"
        f"<div class='nota'>{escape(a.justificativa)}</div></td><td>{escape(a.esforco)}</td><td>{len(a.ocorrencias)}</td>"
        f"<td>{escape(a.substituto)}</td></tr>" for a in ativos)
    linhas_achados = "".join(
        f"<tr><td><code>{escape(o.arquivo)}:{o.linha}</code></td><td>{escape(o.regra)}</td><td>{escape(a.id)}</td>"
        f"<td>{escape(o.detalhe or o.trecho)}</td></tr>" for a in ativos for o in a.ocorrencias)
    fases_html = "".join(
        f"<div class='card fase'><div class='quando'>{escape(f.quando)}</div><h3>Fase {f.numero} — {escape(f.nome)}</h3>"
        f"<div class='nota'>{escape(f.objetivo)}</div><ul>{''.join(f'<li>{escape(x)}</li>' for x in f.acoes)}</ul>"
        f"<div class='nota'>Ativos: {escape(', '.join(f.ativos) or 'nenhum')}</div></div>" for f in fases)

    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Escudo Pós-Quântico — {escape(projeto)}</title><style>{_CSS}</style></head><body><main>
<h1>Escudo Pós-Quântico — {escape(projeto)}</h1>
<div class="sub">Inventário de criptografia vulnerável ao quântico · gerado em {escape(gerado_em)}
· escudo-pos-quantico 0.1.0</div>
<div class="aviso">{escape(aviso)}</div>
<h2>Resumo</h2><div class="grid">{cards_html}</div>
<h2>Prioridades do inventário</h2><div class="barra">{barra}</div>
<p class="nota">P1 = corrigir primeiro (troca de chaves vulnerável, fraquezas de hoje, segredo exposto, certificado além de 2030);
P2 = assinaturas a migrar até 2030; P3 = conferir; OK = já pós-quântico.</p>
<h2>Inventário (CBOM simplificado)</h2>
<table><tr><th>ID</th><th>Algoritmo</th><th>Uso provável</th><th>Risco</th><th>Prioridade</th><th>Esforço</th><th>Ocorr.</th>
<th>Substituto</th></tr>{linhas_ativos}</table>
<h2>Plano de migração</h2>
<p class="nota">Prazos de referência: NIST IR 8547 (final, out/2026) — RSA, ECC e DH obsoletos após 2030 e proibidos após 2035
nas normas do NIST. Referência dos EUA, não obrigação legal no Brasil.</p><div class="fases">{fases_html}</div>
<h2>Onde cada achado está</h2>
<table><tr><th>Arquivo:linha</th><th>Regra</th><th>Ativo</th><th>Trecho / detalhe</th></tr>{linhas_achados}</table>
<h2>Limites</h2>
<p class="nota">Scanner estático por regras: encontra usos explícitos de API e configuração; não vê criptografia dentro de
bibliotecas, binários, serviços de nuvem ou dependências não versionadas, e pode errar o uso provável. Não prova segurança,
não substitui auditoria, não quebra criptografia e não atesta conformidade.</p>
</main></body></html>
"""
