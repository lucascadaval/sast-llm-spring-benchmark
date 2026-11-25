#!/usr/bin/env python3
"""Unidades com algum achado de qualquer CWE (análise posterior ao protocolo).

A regra de acerto (Metodologia) só conta os achados com CWE aceita para a categoria da unidade. Quem usa a
ferramenta ou o LLM, porém, recebe todos os achados emitidos. Esta análise conta, para cada classe de unidade
(vulnerável ou não vulnerável), quantas unidades receberam algum achado de qualquer CWE, ao lado da contagem pela
regra de acerto. Um achado de outra CWE numa unidade não vulnerável não é necessariamente um alarme falso: o
gabarito só diz respeito à categoria da unidade, e o achado pode apontar um problema real fora dela.

  - LLMs, condição L, nos dois conjuntos: unidade com ao menos um achado numa resposta válida, pela maioria das
    3 repetições (como na decisão principal) e em ao menos uma repetição;
  - CodeQL security-extended, amostra do OWASP Benchmark (a ferramenta de referência das comparações): unidade
    com ao menos um alerta no arquivo do caso, lido do SARIF bruto; a contagem pela regra vem do scorecard oficial;
  - ferramentas SAST no conjunto Spring Boot: unidade com ao menos um alerta (spring_decisoes.csv, gerado por
    pontuar_spring.py); para o SpotBugs com FindSecurityBugs, também sem a regra informativa SPRING_ENDPOINT,
    que marca todo método de controlador como ponto de entrada.
Saída: resultados/alarmes_qualquer_achado.csv

Uso (a partir de experimento/): python3 -I scripts/alarmes_qualquer_achado.py resultados
"""
import csv, glob, json, os, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "llm"))
import pontuar_llm as P  # noqa: E402

SARIF_CODEQL = os.path.join("pontuacao", "results_novos", "Benchmark_1.2-codeql-v2.27.4-java-security-extended.sarif")
SCORECARD_CODEQL = os.path.join("pontuacao", "scorecard", "Benchmark_v1.2_Scorecard_for_CodeQL_v2.27.4-java-security.csv")
INFORMATIVAS = {"SPRING_ENDPOINT"}


def linha(abordagem, condicao, corpus, vulneravel, chaves, pela_regra, qualquer, alguma_rep=None):
    sel = [ch for ch in chaves if ch[2] == vulneravel]
    return {"abordagem": abordagem, "condicao": condicao, "corpus": corpus,
            "classe": "vulneravel" if vulneravel else "nao_vulneravel", "n": len(sel),
            "com_achado_da_categoria": sum(pela_regra[ch] for ch in sel),
            "com_qualquer_achado": sum(qualquer[ch] for ch in sel),
            "com_qualquer_achado_em_alguma_repeticao": "" if alguma_rep is None else sum(alguma_rep[ch] for ch in sel)}


def main(pasta):
    os.chdir(RAIZ)
    unidades = P.gabaritos()
    saida = []

    for arquivo in sorted(glob.glob(os.path.join("saidas_brutas", "llm", "*", "L.jsonl"))):
        modelo = os.path.basename(os.path.dirname(arquivo)).replace("__", "/")
        ultimo = {}
        for texto in open(arquivo, encoding="utf-8"):
            r = json.loads(texto)
            ultimo[(r["corpus"], r["unidade"], r["repeticao"])] = r
        reps = sorted({k[2] for k in ultimo})
        for corpus in ("owasp", "spring"):
            chaves = [(c, u, unidades[(c, u)]["vulneravel"]) for (c, u) in sorted(unidades) if c == corpus]
            regra, algum = {}, {}
            for ch in chaves:
                regs = [ultimo.get((ch[0], ch[1], rep)) for rep in reps]
                regra[ch] = [P.marcada(r, unidades[(ch[0], ch[1])]) for r in regs]
                algum[ch] = [bool(r and r["status"] == "ok" and r["resposta"]["findings"]) for r in regs]
            maioria = lambda v: sum(v) * 2 > len(v)  # noqa: E731
            for vuln in (True, False):
                saida.append(linha(modelo, "L", corpus, vuln, chaves, {ch: maioria(v) for ch, v in regra.items()},
                                   {ch: maioria(v) for ch, v in algum.items()}, {ch: any(v) for ch, v in algum.items()}))

    amostra = {k[1] for k in unidades if k[0] == "owasp"}
    alertas = {}
    for run in json.load(open(SARIF_CODEQL, encoding="utf-8"))["runs"]:
        for res in run.get("results", []):
            for loc in res.get("locations", [])[:1]:
                nome = os.path.basename(loc["physicalLocation"]["artifactLocation"]["uri"]).removesuffix(".java")
                if nome in amostra:
                    alertas[nome] = alertas.get(nome, 0) + 1
    oficial = {}
    for texto in open(SCORECARD_CODEQL, encoding="utf-8"):
        if not texto.startswith("#"):
            campos = [c.strip() for c in texto.split(",")]
            oficial[campos[0]] = campos[4] == "true"
    chaves = [("owasp", u, unidades[("owasp", u)]["vulneravel"]) for u in sorted(amostra)]
    for vuln in (True, False):
        saida.append(linha("CodeQL security-extended", "S", "owasp", vuln, chaves,
                           {ch: oficial[ch[1]] for ch in chaves}, {ch: ch[1] in alertas for ch in chaves}))

    decisoes = list(csv.DictReader(open(os.path.join(pasta, "spring_decisoes.csv"), encoding="utf-8")))
    for ferramenta in sorted({d["ferramenta"] for d in decisoes}):
        for sem_informativas in ((False, True) if ferramenta.startswith("SpotBugs") else (False,)):
            chaves, regra, algum = [], {}, {}
            for d in decisoes:
                if d["ferramenta"] != ferramenta:
                    continue
                ch = ("spring", d["unidade"], d["vulneravel"] == "true")
                outros = [o for o in d["outros_alertas"].split(";") if o]
                if sem_informativas:
                    outros = [o for o in outros if o.split("(")[0] not in INFORMATIVAS]
                chaves.append(ch)
                regra[ch] = d["detectado"] == "true"
                algum[ch] = regra[ch] or bool(outros)
            nome = ferramenta + (" (sem SPRING_ENDPOINT)" if sem_informativas else "")
            for vuln in (True, False):
                saida.append(linha(nome, "S", "spring", vuln, chaves, regra, algum))

    os.makedirs(pasta, exist_ok=True)
    with open(os.path.join(pasta, "alarmes_qualquer_achado.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(saida[0]))
        w.writeheader()
        w.writerows(saida)
    for s in saida:
        print(f"{s['abordagem']:44} {s['condicao']} {s['corpus']:6} {s['classe']:14} n={s['n']:3} "
              f"categoria={s['com_achado_da_categoria']:3} qualquer={s['com_qualquer_achado']:3} "
              f"alguma_rep={s['com_qualquer_achado_em_alguma_repeticao']}")


if __name__ == "__main__":
    main(sys.argv[1])
