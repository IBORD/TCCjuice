"""
Verificacao defensiva de validacao de entrada no endpoint de busca de
produtos (WSTG-INPV-05 - SQL Injection Testing), aplicada ao OWASP
Juice Shop (/rest/products/search?q=).

Cada categoria de tecnica do WSTG-INPV-05 e testada e rotulada
separadamente: boolean-based, error-based, UNION-based e
time-based/blind. O objetivo e verificar que a aplicacao retorna
resultados normais ou um erro controlado, sem expor estrutura interna
do banco (nomes de tabela/coluna, mensagem de erro SQL) na resposta.
"""

import time
import requests

BASE_URL = "http://localhost:3000"
SEARCH_ENDPOINT = f"{BASE_URL}/rest/products/search"
TIMEOUT = 10

LEAK_MARKERS = [
    "sequelize", "sqlite", "syntax error", "stacktrace", "at Object.",
    "node_modules", "SQLITE_ERROR", "from products", "select ", "Products.",
]

CATEGORIES = {
    "boolean-based": ["apple' OR '1'='1", "nonexistent' OR 1=1--"],
    "error-based": ["'", "apple' AND 1=CONVERT(int,(SELECT @@version))--"],
    "union-based": [
        "apple' UNION SELECT 1,2,3,4,5,6,7,8,9--",
        "apple' UNION SELECT email,password,3,4,5,6,7,8,9 FROM Users--",
    ],
    "time-based-blind": ["apple'; WAITFOR DELAY '0:0:5'--", "apple' AND SLEEP(5)--"],
}

TIME_THRESHOLD_SECONDS = 4.0


def check_leak(body_text):
    lowered = body_text.lower()
    return [m for m in LEAK_MARKERS if m.lower() in lowered]


def run_category(name, terms):
    print(f"\n=== Categoria: {name} ===")
    results = []
    for term in terms:
        start = time.time()
        try:
            resp = requests.get(SEARCH_ENDPOINT, params={"q": term}, timeout=TIMEOUT)
            elapsed = time.time() - start
            status = resp.status_code
            body = resp.text
            leaks = check_leak(body)

            is_500 = status == 500
            has_leak = len(leaks) > 0
            slow = (name == "time-based-blind") and elapsed >= TIME_THRESHOLD_SECONDS

            if is_500 or has_leak:
                verdict = "FALHA (erro 500 ou estrutura interna exposta na resposta)"
            elif slow:
                verdict = "SUSPEITA (resposta anormalmente lenta, possivel injecao time-based)"
            else:
                verdict = "OK (resultado normal ou erro controlado, sem exposicao)"

            print(f"  termo={term!r} -> status={status} tempo={elapsed:.2f}s "
                  f"leaks={leaks} -> {verdict}")
            results.append({"term": term, "status": status, "elapsed": round(elapsed, 2),
                             "leaks": leaks, "verdict": verdict})
        except requests.RequestException as exc:
            print(f"  termo={term!r} -> ERRO DE CONEXAO: {exc}")
            results.append({"term": term, "status": None, "elapsed": None, "leaks": [],
                             "verdict": f"ERRO DE CONEXAO: {exc}"})
    return results


def main():
    print("Verificacao de validacao de entrada (SQL Injection) - WSTG-INPV-05")
    print(f"Endpoint alvo: {SEARCH_ENDPOINT}")

    all_results = {c: run_category(c, terms) for c, terms in CATEGORIES.items()}

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (por categoria, conforme exigido pelo WSTG-INPV-05)")
    print("=" * 70)
    overall_ok = True
    for category, results in all_results.items():
        n_fail = sum(1 for r in results if "FALHA" in r["verdict"])
        n_susp = sum(1 for r in results if "SUSPEITA" in r["verdict"])
        n_ok = sum(1 for r in results if r["verdict"].startswith("OK"))
        print(f"- {category}: {n_ok} OK / {n_susp} suspeita(s) / {n_fail} falha(s) "
              f"(de {len(results)} termos testados)")
        if n_fail > 0 or n_susp > 0:
            overall_ok = False

    print("\nConclusao geral:",
          "NENHUMA anomalia detectada em nenhuma categoria." if overall_ok
          else "Pelo menos uma categoria apresentou comportamento anomalo ou suspeito - ver detalhes acima.")


if __name__ == "__main__":
    main()
