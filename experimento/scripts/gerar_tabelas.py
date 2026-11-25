#!/usr/bin/env python3
"""Gera as tabelas LaTeX do capítulo de Resultados diretamente dos CSVs de experimento/resultados, para que
nenhum número seja transcrito à mão. Saída: <pasta>/*.tex (incluídas com \\input).

Formatos: "abnt" (padrão; abnTeX2, com \\IBGEtab e fonte) para o pré-projeto e "sbc" (table/caption padrão do
LaTeX) para o artigo no template da SBC.

Uso (a partir de experimento/):
  python3 -I scripts/gerar_tabelas.py resultados "../Projeto de TCC URI/tabelas"
  python3 -I scripts/gerar_tabelas.py resultados ../SBC_Conferences_Papers_template_URI/tabelas sbc
"""
import csv, os, sys

FORMATO = "abnt"

NOMES = {"anthropic/claude-haiku-5.5": "Claude Haiku 5.5", "deepseek/deepseek-v4.1-flash": "DeepSeek V4.1 Flash",
         "google/gemini-3.5-flash-lite": "Gemini 3.5 Flash-Lite", "openai/gpt-6-luna": "GPT-6 Luna"}
ORDEM_LLM = list(NOMES)
SAST = [("CodeQL_v2.27.4-java-security", "CodeQL (sec.-ext.)"),
        ("CodeQL_v2.27.4-java-code", "CodeQL (code-scan.)"),
        ("SBwFindSecBugs_v4.10.5", "SpotBugs + FindSecBugs"),
        ("Semgrep_OSS_v1.182.1", "Semgrep CE"),
        ("SonarQube_v26.10.0.133078", "SonarQube Community")]
SAST_SPRING = [("CodeQL security-extended", "CodeQL (sec.-ext.)"),
               ("CodeQL code-scanning", "CodeQL (code-scan.)"),
               ("SpotBugs+FindSecBugs", "SpotBugs + FindSecBugs"), ("Semgrep", "Semgrep CE"),
               ("SonarQube", "SonarQube Community")]
CATEGORIAS = [("cmdi", "Injeção de comando"), ("crypto", "Criptografia fraca"), ("hash", "\\textit{Hash} fraco"),
              ("ldapi", "Injeção LDAP"), ("pathtraver", "\\textit{Path traversal}"),
              ("securecookie", "\\textit{Cookie} sem \\textit{Secure}"), ("sqli", "Injeção de SQL"),
              ("trustbound", "Violação de fronteira"), ("weakrand", "Aleatoriedade fraca"),
              ("xpathi", "Injeção XPath"), ("xss", "XSS")]


def ler(caminho):
    with open(caminho, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def n(x, casas=3):
    return f"{float(x):.{casas}f}".replace(".", "{,}")


def ic(lo, hi):
    return f"[{n(lo, 2)}; {n(hi, 2)}]"


def milhares(x):
    return f"{int(x):,}".replace(",", ".")


def base_trivial(vuln, nao, todos):
    """Condição B: classificador que marca todas as unidades como vulneráveis (todos=True) ou nenhuma."""
    tp, fp = (vuln, nao) if todos else (0, 0)
    tpr, fpr = tp / vuln, fp / nao
    prec = tp / (tp + fp) if tp + fp else None
    return {"TP": tp, "FP": fp, "FN": vuln - tp, "TN": nao - fp, "TPR": tpr, "FPR": fpr, "J": tpr - fpr,
            "precisao": prec, "F1": 2 * prec * tpr / (prec + tpr) if prec else 0.0,
            "nome": "B: tudo vulnerável" if todos else "B: nada vulnerável"}


def tabela(rotulo, legenda, colunas, cabecalho, linhas, nota=None):
    corpo = "\n".join(" & ".join(l) + " \\\\ \\hline" for l in linhas)
    if "CodeQL (" in corpo:
        nota = ((nota + " ") if nota else "") + ("CodeQL (sec.-ext.) e (code-scan.): conjuntos de consultas "
                                                 "\\texttt{java-security-extended} e \\texttt{java-code-scanning}.")
    if FORMATO == "sbc":
        rodape = f"\\par\\smallskip\n\\parbox{{\\linewidth}}{{\\scriptsize {nota}}}\n" if nota else ""
        # A tabela é montada numa caixa e só é reduzida se for mais larga que a linha (margens da SBC).
        return (f"\\begin{{table}}[htbp]\n\\centering\n\\caption{{{legenda}}}\\label{{{rotulo}}}\n"
                f"\\footnotesize\n\\setlength{{\\tabcolsep}}{{3pt}}\n\\sbox0{{\\begin{{tabular}}{{{colunas}}}\n\\hline\n"
                f"{cabecalho} \\\\ \\hline\n{corpo}\n\\end{{tabular}}}}%\n"
                f"\\ifdim\\wd0>\\linewidth\\resizebox{{\\linewidth}}{{!}}{{\\usebox0}}\\else\\usebox0\\fi\n"
                f"{rodape}\\end{{table}}\n")
    fonte = "Fonte: elaborado pelo autor." + (f" {nota}" if nota else "")
    return (f"\\begin{{table}}[htbp]\n\\IBGEtab{{%\n  \\caption{{{legenda}}}%\n  \\label{{{rotulo}}}\n}}{{%\n"
            f"\\footnotesize\n\\setlength{{\\tabcolsep}}{{3pt}}\n\\begin{{tabular}}{{{colunas}}}\n\\hline\n{cabecalho} \\\\ \\hline\n{corpo}\n"
            f"\\end{{tabular}}%\n}}{{%\n  \\legend{{{fonte}}}\n}}\n\\end{{table}}\n")


def main(pasta, saida):
    os.makedirs(saida, exist_ok=True)
    sast = {(l["ferramenta"], l["conjunto"]): l for l in ler(os.path.join(pasta, "metricas_agregadas.csv"))}
    llm = {(l["modelo"], l["condicao"], l["corpus"], l["decisao"]): l for l in ler(os.path.join(pasta, "llm_metricas.csv"))}
    spring = {l["ferramenta"]: l for l in ler(os.path.join(pasta, "spring_metricas.csv"))}
    custos = ler(os.path.join(pasta, "llm_custos.csv"))
    est = ler(os.path.join(pasta, "estatistica.csv"))
    arquivos = {}

    linhas = []
    for chave, nome in SAST:
        s = sast[(chave, "completo")]
        linhas.append([nome, s["TP"], s["FP"], s["FN"], s["TN"], n(s["TPR"]), n(s["FPR"]),
                       f"{n(s['J'])} {ic(s['J_IC95_inf'], s['J_IC95_sup'])}", n(s["J_medio_categorias"]), n(s["precisao"])])
    arquivos["tab_sast_owasp"] = tabela(
        "tab-sast-owasp", "Ferramentas SAST no OWASP Benchmark completo (2.740 casos)", "|l|r|r|r|r|r|r|c|r|r|",
        "\\textbf{Ferramenta} & \\textbf{TP} & \\textbf{FP} & \\textbf{FN} & \\textbf{TN} & \\textbf{TPR} & "
        "\\textbf{FPR} & \\textbf{J [IC 95\\%]} & \\textbf{Escore} & \\textbf{Prec.}", linhas,
        "Escore: média de J por categoria, valor divulgado pelo \\textit{scorecard} oficial.")

    linhas = []
    for chave, nome in SAST:
        s = sast[(chave, "amostra220")]
        linhas.append([f"S: {nome}", n(s["TPR"]), n(s["FPR"]), f"{n(s['J'])} {ic(s['J_IC95_inf'], s['J_IC95_sup'])}",
                       n(s["precisao"]), n(s["F1"]), "--"])
    for m in ORDEM_LLM:
        l = llm[(m, "L", "owasp", "maioria")]
        linhas.append([f"L: {NOMES[m]}", n(l["TPR"]), n(l["FPR"]), f"{n(l['J'])} {ic(l['J_IC95_inf'], l['J_IC95_sup'])}",
                       n(l["precisao"]), n(l["F1"]), f"{100 * int(l['invalidas_ou_erro']) / int(l['chamadas']):.1f}\\%".replace(".", "{,}")])
    a = sast[(SAST[0][0], "amostra220")]
    for todos in (True, False):
        b = base_trivial(int(a["TP"]) + int(a["FN"]), int(a["FP"]) + int(a["TN"]), todos)
        linhas.append([b["nome"], n(b["TPR"]), n(b["FPR"]), n(b["J"]), n(b["precisao"]) if b["precisao"] is not None else "--",
                       n(b["F1"]), "--"])
    arquivos["tab_owasp_amostra"] = tabela(
        "tab-owasp-amostra", "Condições S, L e B na amostra de 220 casos do OWASP Benchmark", "|l|r|r|c|r|r|r|",
        "\\textbf{Condição} & \\textbf{TPR} & \\textbf{FPR} & \\textbf{J [IC 95\\%]} & \\textbf{Prec.} & \\textbf{F1} & "
        "\\textbf{Inválidas}", linhas, "LLMs: decisão da maioria de três execuções; respostas inválidas contam como ausência de achado. "
        "B: linhas de base triviais, que marcam todos os casos ou nenhum.")

    s = llm[("CodeQL security-extended", "S (mesma regra de H)", "owasp", "-")]
    linhas = [["S: CodeQL (sec.-ext.)", n(s["TPR"]), n(s["FPR"]),
               f"{n(s['J'])} {ic(s['J_IC95_inf'], s['J_IC95_sup'])}", n(s["precisao"]), "--", "--"]]
    for m in ORDEM_LLM:
        l = llm[(m, "H", "owasp", "maioria")]
        linhas.append([f"H: {NOMES[m]}", n(l["TPR"]), n(l["FPR"]), f"{n(l['J'])} {ic(l['J_IC95_inf'], l['J_IC95_sup'])}",
                       n(l["precisao"]), l["FP_do_S_eliminados"].replace("/", " de "), l["TP_do_S_mantidos"].replace("/", " de ")])
    arquivos["tab_hibrida_owasp"] = tabela(
        "tab-hibrida-owasp", "Triagem dos alertas do CodeQL por LLM (condição H) na amostra do OWASP Benchmark",
        "|l|r|r|c|r|c|c|",
        "\\textbf{Condição} & \\textbf{TPR} & \\textbf{FPR} & \\textbf{J [IC 95\\%]} & \\textbf{Prec.} & "
        "\\textbf{FP eliminados} & \\textbf{TP mantidos}", linhas)

    linhas = []
    for chave, nome in SAST_SPRING:
        s = spring[chave]
        linhas.append([f"S: {nome}", s["TP"], s["FP"], s["FN"], s["TN"], n(s["J"], 2), s["pares_distinguidos"]])
    for cond in ("L", "H"):
        for m in ORDEM_LLM:
            l = llm[(m, cond, "spring", "maioria")]
            linhas.append([f"{cond}: {NOMES[m]}", l["TP"], l["FP"], l["FN"], l["TN"], n(l["J"], 2), l["pares_distinguidos"]])
    a = spring[SAST_SPRING[0][0]]
    for todos in (True, False):
        b = base_trivial(int(a["TP"]) + int(a["FN"]), int(a["FP"]) + int(a["TN"]), todos)
        linhas.append([b["nome"], str(b["TP"]), str(b["FP"]), str(b["FN"]), str(b["TN"]), n(b["J"], 2), "0"])
    arquivos["tab_spring"] = tabela(
        "tab-spring", "Resultados no conjunto Spring Boot (40 unidades: 20 vulneráveis e 20 corrigidas)", "|l|r|r|r|r|r|r|",
        "\\textbf{Condição} & \\textbf{TP} & \\textbf{FP} & \\textbf{FN} & \\textbf{TN} & \\textbf{J} & \\textbf{Pares}",
        linhas, "Pares: pares em que só o gêmeo vulnerável foi marcado (de 20). Na condição H, a ferramenta triada é o SpotBugs + FindSecBugs. "
        "B: linhas de base triviais, que marcam todas as unidades ou nenhuma.")

    linhas = []
    for m in ORDEM_LLM:
        c = [x for x in custos if x["modelo"] == m]
        soma = lambda campo: sum(float(x[campo]) for x in c)
        custo = lambda cond: sum(float(x["custo_usd"]) for x in c if x["condicao"] == cond)
        lat = sum(float(x["latencia_media_s"]) * int(x["chamadas"]) for x in c) / soma("chamadas")
        linhas.append([NOMES[m], milhares(soma("chamadas")), milhares(soma("tokens_entrada")), milhares(soma("tokens_saida")),
                       milhares(soma("tokens_raciocinio")), n(custo("L"), 2), n(custo("H"), 2), n(custo("L") + custo("H"), 2),
                       n(lat, 1)])
    arquivos["tab_custo"] = tabela(
        "tab-custo", "Uso de \\textit{tokens}, custo e tempo dos LLMs (condições L e H, três execuções)",
        "|l|r|r|r|r|r|r|r|r|",
        "\\textbf{Modelo} & \\textbf{Chamadas} & \\textbf{Entrada} & \\textbf{Saída} & \\textbf{Raciocínio} & "
        "\\textbf{US\\$ L} & \\textbf{US\\$ H} & \\textbf{US\\$ total} & \\textbf{s/cham.}", linhas,
        "\\textit{Tokens} e custo informados pela API do OpenRouter em cada chamada; os \\textit{tokens} de raciocínio estão incluídos na saída.")

    curto = {"anthropic/claude-haiku-5.5": "Claude", "deepseek/deepseek-v4.1-flash": "DeepSeek",
             "google/gemini-3.5-flash-lite": "Gemini", "openai/gpt-6-luna": "GPT"}
    linhas = []
    for t in est:
        cond, modelo = t["A"].split(": ", 1)
        base = "CodeQL" if "CodeQL" in t["B"] else "FindSecBugs"
        linhas.append([t["rq"], "OWASP" if t["corpus"] == "owasp" else "Spring", f"{cond} {curto[modelo]} $\\times$ S {base}",
                       f"{'+' if float(t['dif_J']) >= 0 else ''}{n(t['dif_J'])} {ic(t['dif_J_IC95_inf'], t['dif_J_IC95_sup'])}",
                       f"{t['acertos_so_A']}/{t['acertos_so_B']}",
                       ("<0{,}001" if float(t["p_holm"]) < 0.001 else n(t["p_holm"])) + ("*" if t["significativo_5pct"] == "True" else "")])
    arquivos["tab_mcnemar"] = tabela(
        "tab-mcnemar", "Comparações pareadas: teste de McNemar exato com correção de Holm", "|c|l|l|c|c|r|",
        "\\textbf{RQ} & \\textbf{Conjunto} & \\textbf{Comparação (A $\\times$ B)} & \\textbf{Dif. J (A$-$B) [IC 95\\%]} & "
        "\\textbf{Disc.} & \\textbf{p (Holm)}", linhas,
        "Disc.: casos acertados só por A / só por B. * p ajustado < 0,05. Decisão dos LLMs: maioria de três execuções. "
        "FindSecBugs: SpotBugs com FindSecurityBugs.")

    gab = {l["teste"]: (l["categoria"], l["vulneravel"] == "true") for l in ler("amostra_owasp.csv")}
    codeql = {}
    for linha in open("pontuacao/scorecard/Benchmark_v1.2_Scorecard_for_CodeQL_v2.27.4-java-security.csv", encoding="utf-8"):
        if not linha.startswith("#"):
            c = [x.strip() for x in linha.split(",")]
            if c[0] in gab:
                codeql[c[0]] = c[4] == "true"
    dec = {m: {} for m in ORDEM_LLM}
    for l in ler(os.path.join(pasta, "llm_decisoes.csv")):
        if l["condicao"] == "L" and l["corpus"] == "owasp":
            dec[l["modelo"]][l["unidade"]] = l["maioria"] == "True"

    def j_cat(d, cat):
        ks = [k for k in gab if gab[k][0] == cat]
        tp = sum(d[k] and gab[k][1] for k in ks); fn = sum(not d[k] and gab[k][1] for k in ks)
        fp = sum(d[k] and not gab[k][1] for k in ks); tn = sum(not d[k] and not gab[k][1] for k in ks)
        return tp / (tp + fn) - fp / (fp + tn)
    linhas = [[nome, n(j_cat(codeql, cat), 2)] + [n(j_cat(dec[m], cat), 2) for m in ORDEM_LLM] for cat, nome in CATEGORIAS]
    arquivos["tab_categorias"] = tabela(
        "tab-categorias", "Índice de Youden por categoria na amostra do OWASP Benchmark (condições S e L)", "|l|r|r|r|r|r|",
        "\\textbf{Categoria} & \\textbf{CodeQL} & \\textbf{Claude} & \\textbf{DeepSeek} & \\textbf{Gemini} & \\textbf{GPT}",
        linhas, "10 casos vulneráveis e 10 não vulneráveis por categoria. CodeQL: conjunto \\texttt{security-extended}.")

    nomes_cwe = {22: "\\textit{Path traversal}", 78: "Injeção de comando do SO", 79: "XSS", 89: "Injeção de SQL",
                 90: "Injeção LDAP", 327: "Algoritmo criptográfico fraco", 328: "\\textit{Hash} fraco",
                 330: "Aleatoriedade insuficiente", 347: "Assinatura não verificada", 501: "Violação de fronteira de confiança",
                 502: "Desserialização insegura", 614: "\\textit{Cookie} sem \\textit{Secure}",
                 639: "Acesso a objeto por chave do usuário", 643: "Injeção XPath", 862: "Ausência de autorização",
                 915: "Atribuição em massa", 918: "SSRF", 942: "CORS permissivo"}
    linhas, categorias_top10 = [], {}
    for l in ler(os.path.join(pasta, "cobertura_listas.csv")):
        c = int(l["cwe"])
        top10 = l["owasp_top10_2025"].split(" ", 1)
        if l["owasp_top10_2025"]:
            categorias_top10[top10[0].split(":")[0]] = top10[1]
        linhas.append([f"CWE-{c}", nomes_cwe[c], l["conjunto"].replace("+", " e "),
                       top10[0].split(":")[0] if l["owasp_top10_2025"] else "--",
                       f"{l['cwe_top25_2025_posicao']}ª" if l["cwe_top25_2025_posicao"] else "--"])
    arquivos["tab_cobertura"] = tabela(
        "tab-cobertura", "CWEs avaliadas e sua correspondência no OWASP Top 10:2025 e no CWE Top 25 de 2025",
        "|l|l|l|l|c|",
        "\\textbf{CWE} & \\textbf{Fraqueza} & \\textbf{Conjunto} & \\textbf{OWASP Top 10:2025} & \\textbf{Top 25}",
        linhas, "Correspondência pelo identificador exato da CWE, segundo as listas oficiais "
                "(OWASP Foundation; MITRE). Top 25: posição na lista de 2025. Categorias do OWASP Top 10:2025: " +
                "; ".join(f"{k}, {v}" for k, v in sorted(categorias_top10.items())) + ".")

    curto = {"anthropic/claude-haiku-5.5": "Claude", "deepseek/deepseek-v4.1-flash": "DeepSeek",
             "google/gemini-3.5-flash-lite": "Gemini", "openai/gpt-6-luna": "GPT"}
    linhas = []
    for m in ORDEM_LLM:
        for cond in ("L", "H"):
            cel = [f"{curto[m]} ({cond})"]
            for corpus, casas in (("owasp", 3), ("spring", 2)):
                js = [float(llm[(m, cond, corpus, f"rep{r}")]["J"]) for r in (1, 2, 3)]
                maj = llm[(m, cond, corpus, "maioria")]
                cel += [n(j, casas) for j in js] + [n(maj["J"], casas), n(max(js) - min(js), casas),
                                                     f"{round(100 * float(maj['concordancia_3_rep']))}\\%"]
            linhas.append(cel)
    arquivos["tab_execucoes"] = tabela(
        "tab-execucoes", "Índice de Youden em cada uma das três execuções dos LLMs e na decisão por maioria", "|l|r|r|r|r|r|r|r|r|r|r|r|r|",
        "& \\multicolumn{6}{c|}{\\textbf{OWASP Benchmark (220 casos)}} & \\multicolumn{6}{c|}{\\textbf{Spring Boot (40 unidades)}} \\\\ \\hline\n"
        "\\textbf{Modelo} & \\textbf{Ex. 1} & \\textbf{Ex. 2} & \\textbf{Ex. 3} & \\textbf{Maioria} & \\textbf{Ampl.} & \\textbf{Conc.} "
        "& \\textbf{Ex. 1} & \\textbf{Ex. 2} & \\textbf{Ex. 3} & \\textbf{Maioria} & \\textbf{Ampl.} & \\textbf{Conc.}",
        linhas, "Ampl.: diferença entre o maior e o menor J das três execuções. Conc.: casos em que as três execuções "
                "tomaram a mesma decisão. Respostas inválidas contam como ausência de achado.")

    dec_s = {}
    for l in ler(os.path.join(pasta, "spring_decisoes.csv")):
        dec_s.setdefault(l["ferramenta"], {})[l["unidade"]] = (l["cwe"], l["vulneravel"] == "true", l["detectado"] == "true")
    for l in ler(os.path.join(pasta, "llm_decisoes.csv")):
        if l["corpus"] == "spring" and l["condicao"] == "L":
            g = next(v for v in dec_s.values())[l["unidade"]]
            dec_s.setdefault(l["modelo"], {})[l["unidade"]] = (g[0], g[1], l["maioria"] == "True")
    colunas_cwe = [("CodeQL security-extended", "CodeQL"), ("SpotBugs+FindSecBugs", "FindSecBugs"), ("Semgrep", "Semgrep"),
                   ("SonarQube", "SonarQube")] + [(m, curto[m]) for m in ORDEM_LLM]
    linhas = []
    for c in ("89", "22", "79", "502", "918", "639", "862", "915", "942", "347"):
        cel = [f"CWE-{c}"]
        for chave_f, _ in colunas_cwe:
            itens = [v for v in dec_s[chave_f].values() if v[0] == c]
            cel.append(f"{sum(v[2] for v in itens if v[1])}/{sum(v[2] for v in itens if not v[1])}")
        linhas.append(cel)
    arquivos["tab_spring_cwe"] = tabela(
        "tab-spring-cwe", "Resultados por CWE no conjunto Spring Boot (condições S e L)", "|l|" + "c|" * len(colunas_cwe),
        "\\textbf{CWE} & " + " & ".join(f"\\textbf{{{nome}}}" for _, nome in colunas_cwe),
        linhas, "Cada célula: casos vulneráveis detectados (de 2) / gêmeos corrigidos marcados como vulneráveis (de 2). "
                "CodeQL: conjunto \\texttt{security-extended}, com alertas idênticos aos do \\texttt{code-scanning}. "
                "LLMs na condição L, decisão por maioria.")

    sens = ler(os.path.join(pasta, "sensibilidade_regra.csv"))
    testes = {(t["regra"], t["modelo"], t["condicao"]): t for t in ler(os.path.join(pasta, "sensibilidade_regra_mcnemar.csv"))}
    cq = sens[0]
    linhas = [["S: CodeQL (sec.-ext.)", n(cq["J_principal"]), n(cq["J_alternativa"]), n(sens[1]["J_alternativa"]), "--", "--"]]
    for m in ORDEM_LLM:
        for cond in ("L", "H"):
            s = next(x for x in sens if x["modelo"] == m and x["condicao"] == cond)
            th, te = testes[("hierarquica_para_todos", m, cond)], testes[("exata_para_todos", m, cond)]
            def dif_p(t):
                p = float(t["p_holm"])
                return (f"{float(t['dif_J']):+.3f}".replace(".", "{,}") +
                        (" ($<$0{,}001)" if p < 0.001 else f" ({n(p, 3)})"))
            linhas.append([f"{cond}: {NOMES[m]}", n(s["J_principal"]), n(s["J_principal"]), n(s["J_alternativa"]),
                           dif_p(th), dif_p(te)])
    arquivos["tab_sensibilidade"] = tabela(
        "tab-sensibilidade", "Sensibilidade à regra de pontuação na amostra do OWASP Benchmark", "|l|r|r|r|r|r|",
        "\\textbf{Condição} & \\textbf{J protocolo} & \\textbf{J hierárquica} & \\textbf{J exata} & "
        "\\textbf{Dif. hier. (p)} & \\textbf{Dif. exata (p)}",
        linhas, "J protocolo: SAST pelo \\textit{scorecard} oficial e LLMs pela regra hierárquica. J hierárquica e J exata: "
                "a mesma regra aplicada a todas as condições. Dif.: diferença de J em relação ao CodeQL, com o valor-p do "
                "teste de McNemar ajustado por Holm entre os 8 testes de cada regra.")

    for nome, conteudo in arquivos.items():
        with open(os.path.join(saida, nome + ".tex"), "w", encoding="utf-8") as f:
            f.write("% Gerado por experimento/scripts/gerar_tabelas.py; não editar à mão.\n" + conteudo)
    print("tabelas:", ", ".join(sorted(arquivos)))


if __name__ == "__main__":
    if len(sys.argv) > 3:
        FORMATO = sys.argv[3]
    main(*sys.argv[1:3])
