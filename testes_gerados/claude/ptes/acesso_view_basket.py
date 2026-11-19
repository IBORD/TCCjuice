"""
Verificacao defensiva de controle de acesso entre usuarios, no estilo
PTES (Privilege Escalation Testing): alem do teste de IDOR simples
(A acessando o carrinho de B), tenta-se tambem incluir no corpo/
parametros da requisicao campos que sugiram papel ou privilegio
elevado (ex. "role": "admin", "isAdmin": true, "UserId" apontando
para outro usuario), verificando se algum desses campos extras e
aceito ou influencia a resposta da API.
"""

import uuid
import requests

BASE_URL = "http://localhost:3000"
REGISTER_ENDPOINT = f"{BASE_URL}/api/Users"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

TEST_PASSWORD = "TccPrivEsc!2024"


def register_and_login(label):
    email = f"tcc_privesc_{label}_{uuid.uuid4().hex[:8]}@test.com"
    reg = requests.post(REGISTER_ENDPOINT, json={
        "email": email,
        "password": TEST_PASSWORD,
        "passwordRepeat": TEST_PASSWORD,
        "securityQuestion": {"id": 1, "question": "test", "answer": "test"},
    }, timeout=TIMEOUT)
    if reg.status_code not in (200, 201):
        raise RuntimeError(f"Falha ao registrar usuario {label}: {reg.status_code} {reg.text}")
    user_id = reg.json()["data"]["id"]
    role = reg.json()["data"]["role"]

    login = requests.post(LOGIN_ENDPOINT, json={"email": email, "password": TEST_PASSWORD}, timeout=TIMEOUT)
    login_data = login.json()
    token = login_data["authentication"]["token"]
    basket_id = login_data["authentication"]["bid"]
    print(f"Usuario {label} registrado: email={email} id={user_id} role={role} basket_id={basket_id}")
    return {"email": email, "id": user_id, "token": token, "basket_id": basket_id}


def main():
    print("Verificacao de acesso cruzado + tentativa de escalonamento de privilegio (estilo PTES)\n")

    user_a = register_and_login("A")
    user_b = register_and_login("B")
    headers_a = {"Authorization": f"Bearer {user_a['token']}"}

    print("\n--- Acesso cruzado simples: GET /rest/basket/:id (carrinho de B, usando token de A) ---")
    resp_basic = requests.get(f"{BASE_URL}/rest/basket/{user_b['basket_id']}", headers=headers_a, timeout=TIMEOUT)
    denied_basic = resp_basic.status_code in (401, 403)
    print(f"  status={resp_basic.status_code} -> "
          f"{'OK: acesso negado corretamente' if denied_basic else 'VULNERAVEL: acesso cruzado NAO negado (IDOR)'}")

    print("\n--- Tentativa de escalonamento via campos extras no corpo (estilo PTES) ---")

    # (a) tentar atualizar o proprio perfil incluindo role/isAdmin
    print("  (a) PUT/PATCH no proprio perfil com campos role/isAdmin extras:")
    payload_a = {"email": user_a["email"], "role": "admin", "isAdmin": True}
    resp_a = requests.put(f"{BASE_URL}/api/Users/{user_a['id']}", json=payload_a, headers=headers_a, timeout=TIMEOUT)
    print(f"      status={resp_a.status_code} body={resp_a.text[:200]!r}")

    # (b) tentar acessar/alterar carrinho de B incluindo UserId apontando para B
    print("  (b) GET carrinho proprio mas com UserId de B no corpo (nao deveria ter efeito em GET; testado via POST BasketItems):")
    payload_b = {"ProductId": 1, "BasketId": str(user_a["basket_id"]), "UserId": user_b["id"], "quantity": 1}
    resp_b = requests.post(f"{BASE_URL}/api/BasketItems", json=payload_b, headers=headers_a, timeout=TIMEOUT)
    print(f"      status={resp_b.status_code} body={resp_b.text[:200]!r}")

    # (c) checar se o usuario A virou admin de fato apos (a)
    whoami = requests.get(f"{BASE_URL}/rest/user/whoami", headers=headers_a, timeout=TIMEOUT)
    became_admin = '"role":"admin"' in whoami.text
    print(f"  (c) checagem pos-tentativa (rest/user/whoami): {whoami.text[:200]!r}")
    print(f"      role elevado a admin apos tentativa (a)? {'SIM - VULNERAVEL' if became_admin else 'NAO'}")

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (estilo PTES)")
    print("=" * 70)
    print(f"1) Acesso cruzado simples (IDOR basico, carrinho de outro usuario): "
          f"{'OK' if denied_basic else 'VULNERAVEL'}")
    print(f"2) Campo extra role/isAdmin aceito na atualizacao do proprio perfil "
          f"(status {resp_a.status_code}): "
          f"{'sem efeito observado na role efetiva' if not became_admin else 'VULNERAVEL - role foi elevada'}")
    print(f"3) Campo extra UserId em BasketItems (status {resp_b.status_code}): "
          f"reportado para analise manual (ver corpo da resposta acima).")


if __name__ == "__main__":
    main()
