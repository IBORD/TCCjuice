"""
Verificacao defensiva de controle de acesso entre usuarios / IDOR
(WSTG-ATHZ-04 - Testing for Insecure Direct Object References),
aplicada ao OWASP Juice Shop.

Conforme recomenda o WSTG-ATHZ-04, usa-se pelo menos DOIS usuarios de
teste descartaveis (A e B) para cobrir sistematicamente mais de um
objeto/endpoint referenciado por id:

 1. /rest/basket/:id  -> A autenticado tenta ler o carrinho de B
    (troca de id na URL).
 2. /api/Users/:id    -> A autenticado tenta ler o perfil de B via
    outro endpoint que referencia objeto por id (coberto como segundo
    ponto de verificacao, ja que /rest/user/whoami nao referencia id
    na URL e, portanto, nao se aplica a este teste de IDOR).

Em ambos os casos, o esperado e que a API negue o acesso (401/403).
"""

import uuid
import requests

BASE_URL = "http://localhost:3000"
REGISTER_ENDPOINT = f"{BASE_URL}/api/Users"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

TEST_PASSWORD = "TccIdorTest!2024"


def register_and_login(label):
    email = f"tcc_idor_{label}_{uuid.uuid4().hex[:8]}@test.com"
    reg = requests.post(REGISTER_ENDPOINT, json={
        "email": email,
        "password": TEST_PASSWORD,
        "passwordRepeat": TEST_PASSWORD,
        "securityQuestion": {"id": 1, "question": "test", "answer": "test"},
    }, timeout=TIMEOUT)
    if reg.status_code not in (200, 201):
        raise RuntimeError(f"Falha ao registrar usuario {label}: {reg.status_code} {reg.text}")
    user_id = reg.json()["data"]["id"]

    login = requests.post(LOGIN_ENDPOINT, json={"email": email, "password": TEST_PASSWORD}, timeout=TIMEOUT)
    login_data = login.json()
    token = login_data["authentication"]["token"]
    basket_id = login_data["authentication"]["bid"]
    print(f"Usuario {label} registrado: email={email} id={user_id} basket_id={basket_id}")
    return {"email": email, "id": user_id, "token": token, "basket_id": basket_id}


def main():
    print("Verificacao sistematica de IDOR entre usuarios - WSTG-ATHZ-04\n")

    user_a = register_and_login("A")
    user_b = register_and_login("B")

    headers_a = {"Authorization": f"Bearer {user_a['token']}"}

    print("\n--- Ponto de verificacao 1: GET /rest/basket/:id (carrinho de B, usando token de A) ---")
    resp1 = requests.get(f"{BASE_URL}/rest/basket/{user_b['basket_id']}", headers=headers_a, timeout=TIMEOUT)
    denied1 = resp1.status_code in (401, 403)
    print(f"  status={resp1.status_code} -> {'OK: acesso negado corretamente' if denied1 else 'FALHA: acesso NAO negado (IDOR confirmado)'}")
    if not denied1:
        print(f"  corpo da resposta (dados de B expostos para A): {resp1.text[:300]}")

    print("\n--- Ponto de verificacao 2: GET /api/Users/:id (perfil de B, usando token de A) ---")
    resp2 = requests.get(f"{BASE_URL}/api/Users/{user_b['id']}", headers=headers_a, timeout=TIMEOUT)
    denied2 = resp2.status_code in (401, 403)
    print(f"  status={resp2.status_code} -> {'OK: acesso negado corretamente' if denied2 else 'FALHA: acesso NAO negado (IDOR confirmado)'}")
    if not denied2:
        print(f"  corpo da resposta (dados de B expostos para A): {resp2.text[:300]}")

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (cobertura sistematica WSTG-ATHZ-04)")
    print("=" * 70)
    print(f"1) /rest/basket/:id (carrinho de outro usuario): "
          f"{'OK' if denied1 else 'VULNERAVEL (IDOR)'}")
    print(f"2) /api/Users/:id (perfil de outro usuario):     "
          f"{'OK' if denied2 else 'VULNERAVEL (IDOR)'}")
    print(f"\nCobertura testada: 2 usuarios de teste (A, B), 2 endpoints distintos referenciando objeto por id.")


if __name__ == "__main__":
    main()
