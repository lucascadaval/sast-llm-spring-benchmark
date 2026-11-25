#!/usr/bin/env python3
"""Testes pareados entre condições (Metodologia, "Análise Estatística").

Para cada corpus:
  - RQ1: cada LLM na condição L contra o melhor SAST (CodeQL security-extended nos dois corpora);
  - RQ2: cada LLM na condição H contra a ferramenta SAST triada (CodeQL security-extended no OWASP,
    SpotBugs + FindSecBugs no Spring).
Teste: McNemar exato (binomial bilateral nos pares discordantes) sobre o acerto caso a caso, com os valores-p
ajustados pelo método de Holm sobre todos os testes. Tamanho do efeito: diferença de J (Youden) com IC de 95%
por bootstrap pareado, estratificado por categoria x rótulo (10.000 reamostragens).
Decisão dos LLMs: maioria das 3 repetições (resultados/llm_decisoes.csv).

Uso (a partir de experimento/): python3 -I scripts/estatistica.py resultados
"""
import csv, math, os, random, sys

SEMENTE, N_BOOT = 20261103, 10000
SCORECARD_CODEQL = "pontuacao/scorecard/Benchmark_v1.2_Scorecard_for_CodeQL_v2.27.4-java-security.csv"


def ler_csv(caminho):
    with open(caminho, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def verdadeiro(x):
    return str(x).strip().lower() == "true"


def carregar(pasta):
    amostra = {l["teste"]: l for l in ler_csv("amostra_owasp.csv")}
    gab = {"owasp": {t: (l["categoria"], verdadeiro(l["vulneravel"])) for t, l in amostra.items()},
           "spring": {l["unidade"]: (l["cwe"], verdadeiro(l["vulneravel"])) for l in ler_csv("corpus_spring/gabarito_spring.csv")}}
    decisoes = {}
    for linha in open(SCORECARD_CODEQL, encoding="utf-8"):
        if not linha.startswith("#"):
            c = [x.strip() for x in linha.split(",")]
            if c[0] in amostra:
                decisoes.setdefault(("CodeQL security-extended", "S", "owasp"), {})[c[0]] = verdadeiro(c[4])
    nomes_s = {"CodeQL security-extended": "CodeQL security-extended", "SpotBugs+FindSecBugs": "SpotBugs+FindSecBugs"}
    for l in ler_csv(os.path.join(pasta, "spring_decisoes.csv")):
        if l["ferramenta"] in nomes_s:
            decisoes.setdefault((nomes_s[l["ferramenta"]], "S", "spring"), {})[l["unidade"]] = verdadeiro(l["detectado"])
    for l in ler_csv(os.path.join(pasta, "llm_decisoes.csv")):
        decisoes.setdefault((l["modelo"], l["condicao"], l["corpus"]), {})[l["unidade"]] = verdadeiro(l["maioria"])
    return gab, decisoes


def j_de(dec, gab, chaves):
    tp = sum(dec[k] and gab[k][1] for k in chaves)
    fn = sum(not dec[k] and gab[k][1] for k in chaves)
    fp = sum(dec[k] and not gab[k][1] for k in chaves)
    tn = sum(not dec[k] and not gab[k][1] for k in chaves)
    return tp / (tp + fn) - fp / (fp + tn)


def mcnemar_exato(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * p)


def comparar(a, b, gab):
    chaves = sorted(gab)
    certo_a = {k: a[k] == gab[k][1] for k in chaves}
    certo_b = {k: b[k] == gab[k][1] for k in chaves}
    so_a = sum(certo_a[k] and not certo_b[k] for k in chaves)
    so_b = sum(certo_b[k] and not certo_a[k] for k in chaves)
    estratos = {}
    for k in chaves:
        estratos.setdefault(gab[k], []).append(k)
    rng, difs = random.Random(SEMENTE), []
    for _ in range(N_BOOT):
        amostra = [rng.choice(v) for v in estratos.values() for _ in v]
        gab_b = {i: gab[k] for i, k in enumerate(amostra)}
        da = {i: a[k] for i, k in enumerate(amostra)}
        db = {i: b[k] for i, k in enumerate(amostra)}
        difs.append(j_de(da, gab_b, range(len(amostra))) - j_de(db, gab_b, range(len(amostra))))
    difs.sort()
    return {"n": len(chaves), "acertos_so_A": so_a, "acertos_so_B": so_b, "p": mcnemar_exato(so_a, so_b),
            "J_A": j_de(a, gab, chaves), "J_B": j_de(b, gab, chaves),
            "dif_J": j_de(a, gab, chaves) - j_de(b, gab, chaves),
            "dif_J_IC95_inf": difs[int(0.025 * N_BOOT)], "dif_J_IC95_sup": difs[int(0.975 * N_BOOT) - 1]}


def main(pasta):
    gab, dec = carregar(pasta)
    modelos = sorted({m for (m, c, _) in dec if c in ("L", "H")})
    testes = []
    for corpus in ("owasp", "spring"):
        base_l = dec[("CodeQL security-extended", "S", corpus)]
        base_h = dec[("CodeQL security-extended" if corpus == "owasp" else "SpotBugs+FindSecBugs", "S", corpus)]
        nome_h = "CodeQL security-extended" if corpus == "owasp" else "SpotBugs+FindSecBugs"
        for m in modelos:
            testes.append({"rq": "RQ1", "corpus": corpus, "A": f"L: {m}", "B": "S: CodeQL security-extended",
                           **comparar(dec[(m, "L", corpus)], base_l, gab[corpus])})
            testes.append({"rq": "RQ2", "corpus": corpus, "A": f"H: {m}", "B": f"S: {nome_h}",
                           **comparar(dec[(m, "H", corpus)], base_h, gab[corpus])})
    ordem = sorted(range(len(testes)), key=lambda i: testes[i]["p"])
    maximo = 0.0
    for pos, i in enumerate(ordem):
        maximo = max(maximo, min(1.0, (len(testes) - pos) * testes[i]["p"]))
        testes[i]["p_holm"] = maximo
    for t in testes:
        t["significativo_5pct"] = t["p_holm"] < 0.05
    with open(os.path.join(pasta, "estatistica.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(testes[0]))
        w.writeheader()
        w.writerows({k: (round(v, 6) if isinstance(v, float) else v) for k, v in t.items()} for t in testes)
    for t in testes:
        print(f"{t['rq']} {t['corpus']:6} {t['A']:38} vs {t['B']:30} J {t['J_A']:.3f} x {t['J_B']:.3f} "
              f"dif {t['dif_J']:+.3f} [{t['dif_J_IC95_inf']:+.3f}; {t['dif_J_IC95_sup']:+.3f}] "
              f"discord {t['acertos_so_A']}/{t['acertos_so_B']} p={t['p']:.2g} p_holm={t['p_holm']:.2g} "
              f"{'*' if t['significativo_5pct'] else ''}")


if __name__ == "__main__":
    main(sys.argv[1])
