#!/usr/bin/env python3
"""Análise de sensibilidade à regra de pontuação na amostra do OWASP Benchmark (análise posterior ao protocolo).

No protocolo, as ferramentas SAST são pontuadas pelo scorecard oficial (mapeamento regra -> CWE do Benchmark e
comparação exata com a CWE da categoria), e os LLMs, pela regra hierárquica (CWE da categoria, filhas e pais
diretos; cwes_aceitas_owasp.csv). Esta análise aplica o mesmo critério às duas abordagens, nos dois sentidos:
  1. regra hierárquica para todos: o CodeQL security-extended é pontuado pelas CWEs dos seus alertas (marcadores
     external/cwe do SARIF) com o mesmo conjunto aceito dos LLMs; compara-se, caso a caso, com o scorecard oficial;
  2. correspondência exata para todos: os LLMs só acertam quando citam exatamente a CWE da categoria (em H, quando
     um alerta mantido tem exatamente essa CWE), como no scorecard oficial do CodeQL.
Para cada sentido, repete o teste de McNemar das RQ1 e RQ2 no OWASP Benchmark (8 testes, Holm dentro da família).
Saída: resultados/sensibilidade_regra.csv

Uso (a partir de experimento/): python3 -I scripts/sensibilidade_regra.py resultados
"""
import csv, glob, json, os, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "llm"))
sys.path.insert(0, os.path.join(RAIZ, "scripts"))
import pontuar_llm as P  # noqa: E402
import estatistica as E  # noqa: E402

CWE_CATEGORIA = {"cmdi": 78, "crypto": 327, "hash": 328, "ldapi": 90, "pathtraver": 22, "securecookie": 614,
                 "sqli": 89, "trustbound": 501, "weakrand": 330, "xpathi": 643, "xss": 79}


def holm(ps):
    ordem = sorted(range(len(ps)), key=lambda i: ps[i])
    aj, maximo = [0.0] * len(ps), 0.0
    for pos, i in enumerate(ordem):
        maximo = max(maximo, min(1.0, (len(ps) - pos) * ps[i]))
        aj[i] = maximo
    return aj


def main(pasta):
    os.chdir(RAIZ)
    unidades = {k: v for k, v in P.gabaritos().items() if k[0] == "owasp"}
    chaves = sorted(unidades)
    gab = {k[1]: (unidades[k]["estrato"], unidades[k]["vulneravel"]) for k in chaves}
    oficial = {}
    for linha in open(E.SCORECARD_CODEQL, encoding="utf-8"):
        if not linha.startswith("#"):
            c = [x.strip() for x in linha.split(",")]
            if c[0] in gab:
                oficial[c[0]] = c[4] == "true"
    exata = {k: {CWE_CATEGORIA[unidades[k]["estrato"]]} for k in chaves}

    registros = {}
    for arq in sorted(glob.glob(os.path.join("saidas_brutas", "llm", "*", "*.jsonl"))):
        modelo = os.path.basename(os.path.dirname(arq)).replace("__", "/")
        cond = os.path.basename(arq)[0]
        ult = {}
        for l in open(arq, encoding="utf-8"):
            r = json.loads(l)
            if r["corpus"] == "owasp":
                ult[(r["corpus"], r["unidade"], r["repeticao"])] = r
        registros[(modelo, cond)] = ult

    alertas = {}
    for (m, c), ult in registros.items():
        if c == "H":
            for (corpus, u, _), r in ult.items():
                alertas[(corpus, u)] = r["alertas"]
    hier_codeql = {k[1]: any(P.cwes_alerta(a) & unidades[k]["aceitas"] for a in alertas.get(k, [])) for k in chaves}
    exata_codeql = {k[1]: any(P.cwes_alerta(a) & exata[k] for a in alertas.get(k, [])) for k in chaves}
    dif_hier = sum(hier_codeql[u] != oficial[u] for u in oficial)
    dif_exata = sum(exata_codeql[u] != oficial[u] for u in oficial)

    def decisao(ult, aceitas_por_chave):
        out = {}
        for k in chaves:
            votos = 0
            for rep in (1, 2, 3):
                r = ult.get((*k, rep))
                votos += P.marcada(r, {**unidades[k], "aceitas": aceitas_por_chave[k]})
            out[k[1]] = votos >= 2
        return out

    linhas = [{"analise": "CodeQL: regra hierárquica x scorecard oficial", "modelo": "CodeQL security-extended",
               "condicao": "S", "J_principal": round(E.j_de(oficial, gab, list(gab)), 4),
               "J_alternativa": round(E.j_de(hier_codeql, gab, list(gab)), 4), "casos_com_decisao_diferente": dif_hier},
              {"analise": "CodeQL: correspondência exata pelos marcadores do SARIF x scorecard oficial",
               "modelo": "CodeQL security-extended", "condicao": "S", "J_principal": round(E.j_de(oficial, gab, list(gab)), 4),
               "J_alternativa": round(E.j_de(exata_codeql, gab, list(gab)), 4), "casos_com_decisao_diferente": dif_exata}]
    testes = []
    for (modelo, cond), ult in sorted(registros.items()):
        principal = decisao(ult, {k: unidades[k]["aceitas"] for k in chaves})
        alternativa = decisao(ult, exata)
        linhas.append({"analise": "LLM: correspondência exata x regra hierárquica", "modelo": modelo, "condicao": cond,
                       "J_principal": round(E.j_de(principal, gab, list(gab)), 4),
                       "J_alternativa": round(E.j_de(alternativa, gab, list(gab)), 4),
                       "casos_com_decisao_diferente": sum(principal[u] != alternativa[u] for u in gab)})
        for regra, dec_llm, dec_s in (("hierarquica_para_todos", principal, hier_codeql),
                                      ("exata_para_todos", alternativa, oficial)):
            r = E.comparar(dec_llm, dec_s, gab)
            testes.append({"regra": regra, "rq": "RQ1" if cond == "L" else "RQ2", "modelo": modelo, "condicao": cond, **r})
    for regra in ("hierarquica_para_todos", "exata_para_todos"):
        fam = [t for t in testes if t["regra"] == regra]
        for t, p in zip(fam, holm([t["p"] for t in fam])):
            t["p_holm"] = p
    with open(os.path.join(pasta, "sensibilidade_regra.csv"), "w", newline="", encoding="utf-8") as f:
        campos = ["analise", "modelo", "condicao", "J_principal", "J_alternativa", "casos_com_decisao_diferente"]
        w = csv.DictWriter(f, fieldnames=campos); w.writeheader(); w.writerows(linhas)
    with open(os.path.join(pasta, "sensibilidade_regra_mcnemar.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(testes[0])); w.writeheader()
        w.writerows({k: (round(v, 6) if isinstance(v, float) else v) for k, v in t.items()} for t in testes)
    for l in linhas:
        print(l)
    for t in testes:
        print(f"{t['regra']:24} {t['rq']} {t['modelo']:30} J {t['J_A']:.3f} x {t['J_B']:.3f} dif {t['dif_J']:+.3f} "
              f"[{t['dif_J_IC95_inf']:+.3f}; {t['dif_J_IC95_sup']:+.3f}] p_holm={t['p_holm']:.3g}")


if __name__ == "__main__":
    main(os.path.abspath(sys.argv[1]))
