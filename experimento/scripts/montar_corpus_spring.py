#!/usr/bin/env python3
"""Monta as aplicações A e B do corpus Spring e o gabarito a partir de corpus_spring/pares e corpus_spring/comum.

Cada par (ex.: 89a) tem um gêmeo vulnerável e um corrigido com o mesmo caminho de arquivo. Nos pares "a",
o vulnerável vai para a aplicação A e o corrigido para a B; nos pares "b", o inverso. Assim cada aplicação
tem uma unidade vulnerável e uma corrigida por CWE, e o nome do arquivo não revela o rótulo.

Uso: python3 montar_corpus_spring.py corpus_spring
"""
import csv, os, shutil, sys


def copiar_arvore(origem, destino):
    for raiz, _, arquivos in os.walk(origem):
        for nome in arquivos:
            if nome.startswith("."):
                continue
            src = os.path.join(raiz, nome)
            dst = os.path.join(destino, os.path.relpath(src, origem))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)


def main(base):
    apps = {"A": os.path.join(base, "app-a"), "B": os.path.join(base, "app-b")}
    for app, pasta in apps.items():
        shutil.rmtree(pasta, ignore_errors=True)
        copiar_arvore(os.path.join(base, "comum"), pasta)
        pom = os.path.join(pasta, "pom.xml")
        with open(pom, encoding="utf-8") as f:
            texto = f.read().replace("@ARTIFACT@", "loja-" + app.lower())
        with open(pom, "w", encoding="utf-8") as f:
            f.write(texto)

    linhas = []
    for par in sorted(os.listdir(os.path.join(base, "pares")), key=lambda p: (int(p[:-1]), p[-1])):
        cwe, variante = par[:-1], par[-1]
        destino_vuln = "A" if variante == "a" else "B"
        for rotulo in ("vulneravel", "corrigido"):
            app = destino_vuln if rotulo == "vulneravel" else ("B" if destino_vuln == "A" else "A")
            origem = os.path.join(base, "pares", par, rotulo)
            for raiz, _, arquivos in os.walk(origem):
                for nome in arquivos:
                    rel = os.path.relpath(os.path.join(raiz, nome), origem)
                    dst = os.path.join(apps[app], rel)
                    if os.path.exists(dst):
                        sys.exit(f"conflito: {rel} já existe na aplicação {app}")
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copy2(os.path.join(raiz, nome), dst)
                    linhas.append({"unidade": f"{app}:{rel}", "aplicacao": app, "arquivo": rel, "cwe": cwe,
                                   "par": par, "vulneravel": "true" if rotulo == "vulneravel" else "false"})

    with open(os.path.join(base, "gabarito_spring.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(linhas[0]))
        w.writeheader()
        w.writerows(linhas)
    for app in apps:
        n = [l for l in linhas if l["aplicacao"] == app]
        print(f"aplicação {app}: {len(n)} unidades, {sum(l['vulneravel'] == 'true' for l in n)} vulneráveis")


if __name__ == "__main__":
    main(sys.argv[1])
