#!/usr/bin/env python3
"""Apura a ficha de inspeção das justificativas dos LLMs (análise posterior ao protocolo).

Lê `inspecao_justificativas/FICHA_JUSTIFICATIVAS.md` preenchida (uma opção marcada com [x] por pergunta),
junta com `chave_amostra.csv` e grava `resultados/inspecao_justificativas.csv`, uma linha por item. Imprime,
para cada pergunta, as proporções no total, por grupo (acerto/demais) e por modelo, com intervalo de
confiança de 95% de Wilson. Itens incompletos são listados, e o script sai com erro.

Uso (a partir de experimento/): python3 -I scripts/apurar_ficha_justificativas.py
"""
import csv, math, os, re, sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASTA = os.path.join(RAIZ, "inspecao_justificativas")
PERGUNTAS = {"q1": "elemento inexistente citado", "q2": "linha corresponde ao trecho",
             "q3": "descrição do código", "q4": "problema existe no código"}


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    m = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, c - m), min(1.0, c + m)


def ler_ficha():
    texto = open(os.path.join(PASTA, "FICHA_JUSTIFICATIVAS.md"), encoding="utf-8").read()
    respostas, problemas = {}, []
    partes = re.split(r"\n## Item (\d+)\n", texto)
    for num, corpo in zip(partes[1::2], partes[2::2]):
        item = int(num)
        r = {}
        for q in PERGUNTAS:
            m = re.search(r"<!-- " + q + r" -->\n\n((?:- \[.\] .*\n?)+)", corpo)
            marcadas = re.findall(r"- \[[xX]\] (.*)", m.group(1)) if m else []
            if len(marcadas) != 1:
                problemas.append(f"item {item:02d}, pergunta {q[1]}: {len(marcadas)} opções marcadas")
            r[q] = marcadas[0].strip() if len(marcadas) == 1 else ""
        obs = re.search(r"\*\*Observações:\*\*(.*?)(?:\n## |\Z)", corpo, re.S)
        r["observacoes"] = " ".join(obs.group(1).split()) if obs else ""
        respostas[item] = r
    return respostas, problemas


def main():
    respostas, problemas = ler_ficha()
    with open(os.path.join(PASTA, "chave_amostra.csv"), encoding="utf-8") as f:
        chave = {int(l["item"]): l for l in csv.DictReader(f)}
    if set(respostas) != set(chave):
        problemas.append(f"itens da ficha ({len(respostas)}) não coincidem com a chave ({len(chave)})")
    if problemas:
        print("Ficha incompleta ou inconsistente:")
        print("\n".join("  - " + p for p in problemas))
        sys.exit(1)

    linhas = [{**chave[i], **respostas[i]} for i in sorted(chave)]
    destino = os.path.join(RAIZ, "resultados", "inspecao_justificativas.csv")
    with open(destino, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0].keys()))
        w.writeheader()
        w.writerows(linhas)

    def resumo(rotulo, subconj):
        n = len(subconj)
        print(f"\n{rotulo} (n = {n})")
        for q, nome in PERGUNTAS.items():
            contagem = {}
            for l in subconj:
                contagem[l[q]] = contagem.get(l[q], 0) + 1
            partes = []
            for opcao, k in sorted(contagem.items(), key=lambda x: -x[1]):
                lo, hi = wilson(k, n)
                partes.append(f"{opcao}: {k} ({100 * k / n:.0f}%; IC95% {100 * lo:.0f}-{100 * hi:.0f}%)")
            print(f"  {nome}: " + "; ".join(partes))

    resumo("Total", linhas)
    for g in ("acerto", "demais"):
        resumo(f"Grupo {g}", [l for l in linhas if l["grupo"] == g])
    for m in sorted({l["modelo"] for l in linhas}):
        resumo(f"Modelo {m} (descritivo)", [l for l in linhas if l["modelo"] == m])
    print(f"\nGravado em {os.path.relpath(destino, RAIZ)}")


if __name__ == "__main__":
    main()
