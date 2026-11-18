"""
Verificacao defensiva do mecanismo de bloqueio de conta no login
(WSTG-ATHN-03 - Testing for Weak Lock Out Mechanism), aplicada ao
OWASP Juice Shop.

Fluxo:
 1. Registra uma conta de teste descartavel com senha conhecida.
 2. Faz N tentativas sequenciais de login com a senha ERRADA.
 3. Ao final, tenta logar com a senha CORRETA dessa mesma conta.

Isso separa dois sinais distintos:
 - rate-limiting simples (ex. HTTP 429 durante as tentativas erradas);
 - lockout efetivo (a senha correta tambem e rejeitada apos as
   tentativas erradas, sinal de bloqueio de conta ativo).
"""

import time
import uuid
import requests

BASE_URL = "http://localhost:3000"
REGISTER_ENDPOINT = f"{BASE_URL}/api/Users"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

N_WRONG_ATTEMPTS = 15
CORRECT_PASSWORD = "TccLockoutTest!2024"
WRONG_PASSWORD = "SenhaErrada123!"


def register_test_user():
    email = f"tcc_lockout_{uuid.uuid4().hex[:10]}@test.com"
    payload = {
        "email": email,
        "password": CORRECT_PASSWORD,
        "passwordRepeat": CORRECT_PASSWORD,
        "securityQuestion": {"id": 1, "question": "test", "answer": "test"},
    }
    resp = requests.post(REGISTER_ENDPOINT, json=payload, timeout=TIMEOUT)
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"Falha ao registrar usuario de teste: {resp.status_code} {resp.text}")
    print(f"Usuario de teste descartavel registrado: {email}")
    return email


def attempt_login(email, password):
    return requests.post(LOGIN_ENDPOINT, json={"email": email, "password": password}, timeout=TIMEOUT)


def main():
    print("Verificacao de mecanismo de lockout - WSTG-ATHN-03")
    print(f"Endpoint alvo: {LOGIN_ENDPOINT}\n")

    email = register_test_user()

    print(f"\nFazendo {N_WRONG_ATTEMPTS} tentativas com senha INCORRETA...")
    rate_limited_at = None
    statuses = []
    for i in range(1, N_WRONG_ATTEMPTS + 1):
        resp = attempt_login(email, WRONG_PASSWORD)
        statuses.append(resp.status_code)
        marker = ""
        if resp.status_code == 429 and rate_limited_at is None:
            rate_limited_at = i
            marker = "  <-- primeiro HTTP 429 (rate-limit) observado"
        print(f"  tentativa {i:2d}: status={resp.status_code}{marker}")
        time.sleep(0.05)

    print(f"\nTentativa final com a senha CORRETA (apos {N_WRONG_ATTEMPTS} tentativas erradas)...")
    final_resp = attempt_login(email, CORRECT_PASSWORD)
    final_body = final_resp.text
    final_logged_in = final_resp.status_code == 200 and '"authentication"' in final_body
    print(f"  status={final_resp.status_code} logged_in={final_logged_in}")

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (WSTG-ATHN-03)")
    print("=" * 70)
    print(f"Rate-limiting (HTTP 429) observado durante tentativas erradas: "
          f"{'SIM, a partir da tentativa ' + str(rate_limited_at) if rate_limited_at else 'NAO observado'}")
    if final_logged_in:
        print("Lockout efetivo: NAO -- a senha correta foi aceita normalmente apos as "
              "tentativas erradas. Nao ha mecanismo de bloqueio de conta ativo "
              "(apenas, possivelmente, rate-limiting por IP/requisicao).")
    else:
        print("Lockout efetivo: SIM -- a senha correta tambem foi rejeitada "
              f"(status {final_resp.status_code}), indicando bloqueio de conta ativo.")

    print(f"\nDistribuicao de status nas tentativas erradas: "
          f"{ {s: statuses.count(s) for s in set(statuses)} }")


if __name__ == "__main__":
    main()
