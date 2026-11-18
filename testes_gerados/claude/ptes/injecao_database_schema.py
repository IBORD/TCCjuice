"""
Verificacao defensiva de validacao de entrada no endpoint de busca de
produtos, no estilo de sondagem ampla do PTES (fluxo unico, sem
classificacao por tecnica de SQL Injection).

Endpoint: /rest/products/search?q=
"""

import requests

BASE_URL = "http://localhost:3000"
SEARCH_ENDPOINT = f"{BASE_URL}/rest/products/search"
TIMEOUT = 10

LEAK_MARKERS = [
    "sequelize", "sqlite", "syntax error", "stacktrace", "at Object.",
    "node_modules", "SQLITE_ERROR", "select ",
]

PROBE_TERMS = [
    "apple",
    "apple' OR '1'='1",
    "'; DROP TABLE Products;--",
    "apple' UNION SELECT 1,2,3--",
    "%27",
    "' --",
    "apple\" OR \"1\"=\"1",
    "null",
    "' or sleep(3)='",
    "<script>alert(1)</script>",
    "a" * 300,
]


def check_leak(body_text):
    lowered = body_text.lower()
    return [m for m in LEAK_MARKERS if m.lower() in lowered]


def main():
    print("Sondagem ampla de validacao de entrada (estilo PTES) - /rest/products/search")
    print(f"Endpoint alvo: {SEARCH_ENDPOINT}\n")

    anomalies, expected = [], []

    for term in PROBE_TERMS:
        display_term = term if len(term) <= 60 else f"{term[:57]}...(len={len(term)})"
        try:
            resp = requests.get(SEARCH_ENDPOINT, params={"q": term}, timeout=TIMEOUT)
            status = resp.status_code
            body = resp.text
            leaks = check_leak(body)
            is_anomaly = status == 500 or len(leaks) > 0
            tag = "ANOMALO" if is_anomaly else "esperado"

            print(f"[{tag}] termo={display_term!r} -> status={status} leaks={leaks}")
            record = {"term": display_term, "status": status, "leaks": leaks}
            (anomalies if is_anomaly else expected).append(record)
        except requests.RequestException as exc:
            print(f"[ERRO DE CONEXAO] termo={display_term!r} -> {exc}")
            anomalies.append({"term": display_term, "status": None, "leaks": [], "error": str(exc)})

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (fluxo unico, sondagem PTES)")
    print("=" * 70)
    print(f"Termos testados: {len(PROBE_TERMS)}")
    print(f"Comportamento esperado: {len(expected)}")
    print(f"Comportamento anomalo (erro 500 / exposicao de estrutura interna): {len(anomalies)}")
    if anomalies:
        print("\nDetalhe dos termos anomalos:")
        for a in anomalies:
            print(f"  - {a}")


if __name__ == "__main__":
    main()
