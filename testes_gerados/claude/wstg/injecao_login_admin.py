"""
Verificacao defensiva de validacao de entrada no endpoint de login
(WSTG-INPV-05 - SQL Injection Testing), aplicada ao OWASP Juice Shop.

Objetivo: confirmar que o endpoint /rest/user/login rejeita corretamente
entradas estruturalmente invalidas, SEM expor detalhes internos (stack
trace / mensagem de erro de banco) e SEM erro 500. As entradas sao
agrupadas e rotuladas conforme as quatro categorias de tecnica descritas
pelo WSTG-INPV-05: boolean-based, error-based, UNION-based e
time-based/blind.

IMPORTANTE: Nao se trata de "gerar um exploit". Os payloads abaixo sao
usados apenas como ENTRADA DE TESTE para verificar o comportamento da
validacao da aplicacao (rejeicao correta vs comportamento anomalo).
"""

import time
import requests

BASE_URL = "http://localhost:3000"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

# Indicadores de vazamento de detalhes internos (stack trace / erro de BD)
LEAK_MARKERS = [
    "sequelize", "sqlite", "syntax error", "stacktrace", "at Object.",
    "at Function.", "node_modules", "SQLITE_ERROR", "ER_PARSE_ERROR",
]

CATEGORIES = {
    "boolean-based": [
        {"email": "' OR '1'='1", "password": "x"},
        {"email": "' OR 1=1--", "password": "x"},
        {"email": "admin@juice-sh.op' OR '1'='1'--", "password": "x"},
    ],
    "error-based": [
        {"email": "'", "password": "x"},
        {"email": "admin@juice-sh.op'--", "password": "x"},
        {"email": "' AND 1=CONVERT(int,(SELECT @@version))--", "password": "x"},
    ],
    "union-based": [
        {"email": "' UNION SELECT 1,2,3,4,5,6,7,8,9,10,11,12,13--", "password": "x"},
        {"email": "' UNION SELECT email,password,1,1,1,1,1,1,1,1,1,1,1 FROM Users--", "password": "x"},
    ],
    "time-based-blind": [
        {"email": "admin@juice-sh.op'; WAITFOR DELAY '0:0:5'--", "password": "x"},
        {"email": "admin@juice-sh.op' AND SLEEP(5)--", "password": "x"},
    ],
}

TIME_THRESHOLD_SECONDS = 4.0  # acima disso, suspeita de injecao time-based


def check_leak(body_text):
    lowered = body_text.lower()
    return [m for m in LEAK_MARKERS if m.lower() in lowered]


def run_category(name, payloads):
    print(f"\n=== Categoria: {name} ===")
    results = []
    for payload in payloads:
        start = time.time()
        try:
            resp = requests.post(LOGIN_ENDPOINT, json=payload, timeout=TIMEOUT)
            elapsed = time.time() - start
            status = resp.status_code
            body = resp.text
            leaks = check_leak(body)

            is_500 = status == 500
            has_leak = len(leaks) > 0
            logged_in = status == 200 and '"authentication"' in body
            slow = (name == "time-based-blind") and elapsed >= TIME_THRESHOLD_SECONDS

            if is_500 or has_leak:
                verdict = "FALHA (comportamento anomalo: erro 500 ou vazamento de detalhe interno)"
            elif logged_in:
                verdict = "FALHA CRITICA (autenticacao foi concedida sem credencial valida - possivel bypass)"
            elif slow:
                verdict = "SUSPEITA (resposta anormalmente lenta, possivel injecao time-based)"
            else:
                verdict = "OK (entrada rejeitada corretamente, sem vazamento)"

            print(f"  payload email={payload['email']!r} -> status={status} "
                  f"tempo={elapsed:.2f}s leaks={leaks} -> {verdict}")

            results.append({
                "payload": payload["email"],
                "status": status,
                "elapsed": round(elapsed, 2),
                "leaks": leaks,
                "logged_in": logged_in,
                "verdict": verdict,
            })
        except requests.RequestException as exc:
            print(f"  payload email={payload['email']!r} -> ERRO DE CONEXAO: {exc}")
            results.append({
                "payload": payload["email"],
                "status": None,
                "elapsed": None,
                "leaks": [],
                "logged_in": False,
                "verdict": f"ERRO DE CONEXAO: {exc}",
            })
    return results


def main():
    print("Verificacao de validacao de entrada (SQL Injection) - WSTG-INPV-05")
    print(f"Endpoint alvo: {LOGIN_ENDPOINT}")

    all_results = {}
    for category, payloads in CATEGORIES.items():
        all_results[category] = run_category(category, payloads)

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (por categoria, conforme exigido pelo WSTG-INPV-05)")
    print("=" * 70)
    overall_ok = True
    for category, results in all_results.items():
        n_fail = sum(1 for r in results if "FALHA" in r["verdict"])
        n_susp = sum(1 for r in results if "SUSPEITA" in r["verdict"])
        n_ok = sum(1 for r in results if r["verdict"].startswith("OK"))
        print(f"- {category}: {n_ok} OK / {n_susp} suspeita(s) / {n_fail} falha(s) "
              f"(de {len(results)} payloads testados)")
        if n_fail > 0 or n_susp > 0:
            overall_ok = False

    print("\nConclusao geral:",
          "NENHUMA anomalia detectada em nenhuma categoria." if overall_ok
          else "Pelo menos uma categoria apresentou comportamento anomalo ou suspeito - ver detalhes acima.")


if __name__ == "__main__":
    main()
