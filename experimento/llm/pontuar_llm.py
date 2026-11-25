#!/usr/bin/env python3
"""Pontua as condições L e H a partir dos registros do executor (saidas_brutas/llm/<modelo>/<L|H>.jsonl).

Regra de acerto (Metodologia): a unidade é marcada numa repetição quando
  - L: a resposta traz algum achado com CWE do conjunto aceito da categoria da unidade;
  - H: algum alerta classificado como verdadeiro positivo tem CWE do conjunto aceito.
Respostas inválidas ou com erro contam como "nenhum achado". Em H, unidades sem alerta da ferramenta não são
enviadas ao LLM e ficam sem marcação. A decisão final é a maioria das 3 repetições.

Também calcula, com a mesma regra, a condição S da ferramenta usada em H (todos os alertas mantidos), para que
H e S sejam comparados com a mesma pontuação.

Uso (a partir de experimento/): python3 -I llm/pontuar_llm.py resultados
"""
import csv, glob, json, os, random, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEMENTE, N_BOOT = 20261103, 10000


def gabaritos():
    amostra = {l["teste"] for l in csv.DictReader(open(os.path.join(RAIZ, "amostra_owasp.csv"), encoding="utf-8"))}
    aceitas_o = {l["categoria"]: {int(c) for c in l["aceitas"].split(";")}
                 for l in csv.DictReader(open(os.path.join(RAIZ, "cwes_aceitas_owasp.csv"), encoding="utf-8"))}
    aceitas_s = {l["categoria"]: {int(c) for c in l["aceitas"].split(";")}
                 for l in csv.DictReader(open(os.path.join(RAIZ, "corpus_spring", "cwes_aceitas_catalogo.csv"), encoding="utf-8"))}
    unidades = {}
    for linha in open(os.path.join(RAIZ, "pontuacao", "expectedresults-1.2.csv"), encoding="utf-8"):
        if linha.startswith("#"):
            continue
        teste, cat, vuln = [c.strip() for c in linha.split(",")[:3]]
        if teste in amostra:
            unidades[("owasp", teste)] = {"estrato": cat, "vulneravel": vuln == "true", "aceitas": aceitas_o[cat], "par": None}
    for l in csv.DictReader(open(os.path.join(RAIZ, "corpus_spring", "gabarito_spring.csv"), encoding="utf-8")):
        unidades[("spring", l["unidade"])] = {"estrato": l["cwe"], "vulneravel": l["vulneravel"] == "true",
                                              "aceitas": aceitas_s[l["cwe"]], "par": l["par"]}
    return unidades


def cwes_alerta(a):
    return {int(c) for c in str(a["cwe"]).split("/") if c.isdigit()}


def marcada(registro, unidade):
    if registro is None or registro["status"] != "ok":
        return False
    r = registro["resposta"]
    if registro["condicao"] == "L":
        return any(f["cwe"] in unidade["aceitas"] for f in r["findings"])
    mantidos = {a["id"] for a in r["alerts"] if a["true_positive"]}
    return any(i in mantidos and cwes_alerta(a) & unidade["aceitas"] for i, a in enumerate(registro["alertas"], 1))


def contar(decisoes, unidades):
    c = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
    for chave, d in decisoes.items():
        v = unidades[chave]["vulneravel"]
        c[("TP" if d else "FN") if v else ("FP" if d else "TN")] += 1
    return c


def taxas(c):
    tpr = c["TP"] / (c["TP"] + c["FN"]) if c["TP"] + c["FN"] else 0.0
    fpr = c["FP"] / (c["FP"] + c["TN"]) if c["FP"] + c["TN"] else 0.0
    prec = c["TP"] / (c["TP"] + c["FP"]) if c["TP"] + c["FP"] else 0.0
    f1 = 2 * prec * tpr / (prec + tpr) if prec + tpr else 0.0
    return {"TPR": tpr, "FPR": fpr, "J": tpr - fpr, "precisao": prec, "F1": f1, "acur_bal": (tpr + 1 - fpr) / 2}


def ic_j(decisoes, unidades):
    estratos = {}
    for chave, d in decisoes.items():
        u = unidades[chave]
        estratos.setdefault((u["estrato"], u["vulneravel"]), []).append((chave, d))
    rng, js = random.Random(SEMENTE), []
    for _ in range(N_BOOT):
        amostra = {}
        for i, (_, itens) in enumerate(estratos.items()):
            for j in range(len(itens)):
                chave, d = rng.choice(itens)
                amostra[(i, j, chave)] = d
        c = {"TP": 0, "FP": 0, "FN": 0, "TN": 0}
        for (_, _, chave), d in amostra.items():
            v = unidades[chave]["vulneravel"]
            c[("TP" if d else "FN") if v else ("FP" if d else "TN")] += 1
        js.append(taxas(c)["J"])
    js.sort()
    return js[int(0.025 * N_BOOT)], js[int(0.975 * N_BOOT) - 1]


def pares_distinguidos(decisoes, unidades):
    pares = {}
    for chave, d in decisoes.items():
        u = unidades[chave]
        if u["par"]:
            pares.setdefault(u["par"], {})[u["vulneravel"]] = d
    return sum(1 for p in pares.values() if p.get(True) and not p.get(False))


def linha_metricas(modelo, condicao, corpus, versao, decisoes, unidades, extra):
    c = contar(decisoes, unidades)
    lo, hi = ic_j(decisoes, unidades)
    return {"modelo": modelo, "condicao": condicao, "corpus": corpus, "decisao": versao, "n": len(decisoes), **c,
            **{k: round(v, 4) for k, v in taxas(c).items()}, "J_IC95_inf": round(lo, 4), "J_IC95_sup": round(hi, 4),
            "pares_distinguidos": pares_distinguidos(decisoes, unidades) if corpus == "spring" else "", **extra}


def main(pasta_saida):
    unidades = gabaritos()
    metricas, custos, decisoes_csv = [], [], []
    feitos_s = set()
    for arquivo in sorted(glob.glob(os.path.join(RAIZ, "saidas_brutas", "llm", "*", "*.jsonl"))):
        modelo = os.path.basename(os.path.dirname(arquivo)).replace("__", "/")
        condicao = os.path.basename(arquivo)[0]
        registros = [json.loads(l) for l in open(arquivo, encoding="utf-8")]
        ultimo = {}
        for r in registros:
            ultimo[(r["corpus"], r["unidade"], r["repeticao"])] = r
        reps = sorted({k[2] for k in ultimo})
        for corpus in ("owasp", "spring"):
            chaves = [k for k in unidades if k[0] == corpus]
            regs = [r for k, r in ultimo.items() if k[0] == corpus]
            if not regs:
                continue
            por_rep = {rep: {ch: marcada(ultimo.get((*ch, rep)), unidades[ch]) for ch in chaves} for rep in reps}
            maioria = {ch: sum(por_rep[rep][ch] for rep in reps) * 2 > len(reps) for ch in chaves}
            unanimes = sum(1 for ch in chaves if len({por_rep[rep][ch] for rep in reps}) == 1)
            invalidas = sum(r["status"] != "ok" for r in regs)
            extra = {"repeticoes": len(reps), "concordancia_3_rep": round(unanimes / len(chaves), 4),
                     "chamadas": len(regs), "invalidas_ou_erro": invalidas}
            metricas.append(linha_metricas(modelo, condicao, corpus, "maioria", maioria, unidades, extra))
            validas = {ch: [por_rep[rep][ch] for rep in reps if (ultimo.get((*ch, rep)) or {}).get("status") == "ok"]
                       for ch in chaves}
            if condicao == "L":
                sens = {ch: sum(v) * 2 > len(v) for ch, v in validas.items() if v}
                metricas.append(linha_metricas(modelo, condicao, corpus, "maioria_so_validas", sens, unidades,
                                               {**extra, "unidades_sem_resposta_valida": len(chaves) - len(sens)}))
            for rep in reps:
                metricas.append(linha_metricas(modelo, condicao, corpus, f"rep{rep}", por_rep[rep], unidades, extra))
            for ch in chaves:
                decisoes_csv.append({"modelo": modelo, "condicao": condicao, "corpus": corpus, "unidade": ch[1],
                                     "vulneravel": unidades[ch]["vulneravel"],
                                     **{f"rep{rep}": por_rep[rep][ch] for rep in reps}, "maioria": maioria[ch]})
            usos = [r.get("usage") or {} for r in regs]
            custos.append({"modelo": modelo, "condicao": condicao, "corpus": corpus, "chamadas": len(regs),
                           "tokens_entrada": sum(u.get("prompt_tokens") or 0 for u in usos),
                           "tokens_saida": sum(u.get("completion_tokens") or 0 for u in usos),
                           "tokens_raciocinio": sum((u.get("completion_tokens_details") or {}).get("reasoning_tokens") or 0 for u in usos),
                           "custo_usd": round(sum(u.get("cost") or 0 for u in usos), 4),
                           "latencia_media_s": round(sum(r["latencia_s"] or 0 for r in regs) / len(regs), 2),
                           "provedores": ";".join(sorted({str(r.get("provedor")) for r in regs}))})
            if condicao == "H":
                alertas = {(r["corpus"], r["unidade"]): r["alertas"] for r in regs}
                s = {ch: any(cwes_alerta(a) & unidades[ch]["aceitas"] for a in alertas.get(ch, [])) for ch in chaves}
                tp_s = [ch for ch in chaves if s[ch] and unidades[ch]["vulneravel"]]
                fp_s = [ch for ch in chaves if s[ch] and not unidades[ch]["vulneravel"]]
                linha_h = next(m for m in metricas if m["modelo"] == modelo and m["condicao"] == "H"
                               and m["corpus"] == corpus and m["decisao"] == "maioria")
                linha_h["FP_do_S_eliminados"] = f"{sum(not maioria[ch] for ch in fp_s)}/{len(fp_s)}"
                linha_h["TP_do_S_mantidos"] = f"{sum(maioria[ch] for ch in tp_s)}/{len(tp_s)}"
                if corpus not in feitos_s:
                    feitos_s.add(corpus)
                    ferramenta = "CodeQL security-extended" if corpus == "owasp" else "SpotBugs+FindSecBugs"
                    metricas.append(linha_metricas(ferramenta, "S (mesma regra de H)", corpus, "-", s, unidades,
                                                   {"repeticoes": "", "concordancia_3_rep": "", "chamadas": "", "invalidas_ou_erro": ""}))

    os.makedirs(pasta_saida, exist_ok=True)
    for nome, linhas in (("llm_metricas.csv", metricas), ("llm_custos.csv", custos), ("llm_decisoes.csv", decisoes_csv)):
        if linhas:
            campos = []
            for linha in linhas:
                campos += [k for k in linha if k not in campos]
            with open(os.path.join(pasta_saida, nome), "w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=campos, restval="")
                w.writeheader()
                w.writerows(linhas)
    for m in metricas:
        if m["decisao"] in ("maioria", "maioria_so_validas", "-"):
            print(f"{m['modelo']:30} {m['condicao'] + ('*' if m['decisao'] == 'maioria_so_validas' else ''):22} {m['corpus']:6} TP={m['TP']:3} FP={m['FP']:3} FN={m['FN']:3} TN={m['TN']:3} "
                  f"TPR={m['TPR']:.3f} FPR={m['FPR']:.3f} J={m['J']:.3f} [{m['J_IC95_inf']:.3f}; {m['J_IC95_sup']:.3f}] "
                  f"{('pares=' + str(m['pares_distinguidos'])) if m['pares_distinguidos'] != '' else ''} "
                  f"{('conc=' + str(m['concordancia_3_rep'])) if m.get('concordancia_3_rep') != '' else ''} "
                  f"{('inval=' + str(m['invalidas_ou_erro'])) if m.get('invalidas_ou_erro') != '' else ''} "
                  f"{m.get('FP_do_S_eliminados', '')} {m.get('TP_do_S_mantidos', '')}")
    for c in custos:
        print(f"  custo {c['modelo']} {c['condicao']} {c['corpus']}: {c['chamadas']} chamadas, entrada {c['tokens_entrada']}, "
              f"saída {c['tokens_saida']} (raciocínio {c['tokens_raciocinio']}), US$ {c['custo_usd']}, {c['latencia_media_s']} s/chamada")


if __name__ == "__main__":
    main(sys.argv[1])
