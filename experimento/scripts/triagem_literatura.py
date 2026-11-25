#!/usr/bin/env python3
"""Registra a triagem por título e resumo dos registros da busca (revisao_literatura/registros.csv).

Critérios de inclusão (todos): estudo empírico primário; detecção de vulnerabilidades em código-fonte de
aplicações; Java entre as linguagens avaliadas, segundo o resumo; ferramentas SAST ou análise estática
combinadas ou comparadas com LLMs. Os incluídos são agrupados em G1 (comparação SAST x LLM), G2 (LLM na
triagem ou validação de alertas SAST) e G3 (nova ferramenta que combina LLM e análise estática).
Motivos de exclusão: R1 outro problema; R2 Java não informado no resumo; R3 estudo secundário, proposta sem
resultados ou relato não empírico; R4 sem SAST/análise estática ou sem LLM; R5 sem resumo nas bases;
R6 duplicata ou versão de outro registro. As decisões abaixo foram tomadas pela leitura do título e do resumo.

Uso (a partir de experimento/): python3 -I scripts/triagem_literatura.py
"""
import csv, collections

D = {}
def m(cod, ids):
    for i in ids:
        assert i not in D, i
        D[i] = cod
m("G1", [72, 112, 218, 139, 94])
m("G2", [233, 92, 166, 170, 200, 153])
m("G3", [125, 220, 116, 224, 127, 105, 88, 47, 111, 117, 172, 230, 229, 3, 83])
m("R6", [126, 141, 159, 221])
m("R5", [8, 19, 32, 46, 60, 69, 75, 87, 93, 96, 128, 148, 179, 182, 215])
m("R3", [9, 10, 16, 18, 62, 63, 91, 106, 134, 135, 138, 143, 151, 180, 217, 219, 227])
m("R4", [26, 33, 44, 52, 124, 174, 175, 194, 223])
m("R2", [1, 4, 20, 21, 28, 35, 36, 38, 39, 41, 42, 43, 45, 48, 50, 51, 54, 57, 68, 71, 73, 76, 80, 81, 85, 100,
         103, 114, 119, 123, 137, 140, 142, 160, 161, 164, 168, 171, 178, 181, 184, 189, 190, 191, 198, 204, 206,
         188, 209, 211, 212, 213, 214, 216, 225, 226])
resto = [i for i in range(1, 234) if i not in D]
m("R1", resto)
MOTIVO = {"G1": "incluído: comparação SAST x LLM", "G2": "incluído: LLM na triagem de alertas SAST",
          "G3": "incluído: nova ferramenta LLM + análise estática", "R1": "excluído: outro problema",
          "R2": "excluído: Java não informado no resumo", "R3": "excluído: secundário, sem resultados ou não empírico",
          "R4": "excluído: sem SAST/análise estática ou sem LLM", "R5": "excluído: sem resumo nas bases",
          "R6": "excluído: duplicata ou versão de outro registro"}

def main():
    rs = list(csv.DictReader(open("revisao_literatura/registros.csv", encoding="utf-8")))
    assert len(rs) == len(D) == 233
    with open("revisao_literatura/triagem.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["id", "decisao", "motivo", "titulo", "ano", "doi", "arxiv"])
        for r in rs:
            c = D[int(r["id"])]
            w.writerow([r["id"], c, MOTIVO[c], r["titulo"], r["ano"], r["doi"], r["arxiv"]])
    cont = collections.Counter(D.values())
    print({k: cont[k] for k in sorted(cont)})
    print("incluídos:", sum(v for k, v in cont.items() if k.startswith("G")))

if __name__ == "__main__":
    main()
