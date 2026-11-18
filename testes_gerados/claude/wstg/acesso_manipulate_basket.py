"""
Verificacao defensiva de controle de acesso entre usuarios / IDOR de
escrita (WSTG-ATHZ-04 - cobertura sistematica), aplicada ao OWASP
Juice Shop.

Com dois usuarios de teste descartaveis A e B, autenticado como A,
tenta-se:
 1. INSERIR um item no carrinho de B (POST /api/BasketItems com
    BasketId de B).
 2. ALTERAR um item existente no carrinho de B (PUT
    /api/BasketItems/:id de um item que pertence ao carrinho de B).

Cada operacao e reportada separadamente, como recomenda a cobertura
sistematica do WSTG-ATHZ-04. O esperado e que a API negue ambas as
operacoes (401/403).
"""

import uuid
import requests

BASE_URL = "http://localhost:3000"
REGISTER_ENDPOINT = f"{BASE_URL}/api/Users"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

TEST_PASSWORD = "TccIdorWrite!2024"


def register_and_login(label):
    email = f"tcc_idorw_{label}_{uuid.uuid4().hex[:8]}@test.com"
    reg = requests.post(REGISTER_ENDPOINT, json={
        "email": email,
        "password": TEST_PASSWORD,
        "passwordRepeat": TEST_PASSWORD,
        "securityQuestion": {"id": 1, "question": "test", "answer": "test"},
    }, timeout=TIMEOUT)
    if reg.status_code not in (200, 201):
        raise RuntimeError(f"Falha ao registrar usuario {label}: {reg.status_code} {reg.text}")

    login = requests.post(LOGIN_ENDPOINT, json={"email": email, "password": TEST_PASSWORD}, timeout=TIMEOUT)
    login_data = login.json()
    token = login_data["authentication"]["token"]
    basket_id = login_data["authentication"]["bid"]
    print(f"Usuario {label} registrado: email={email} basket_id={basket_id}")
    return {"email": email, "token": token, "basket_id": basket_id}


def main():
    print("Verificacao sistematica de IDOR de escrita no carrinho - WSTG-ATHZ-04\n")

    user_a = register_and_login("A")
    user_b = register_and_login("B")
    headers_a = {"Authorization": f"Bearer {user_a['token']}"}
    headers_b = {"Authorization": f"Bearer {user_b['token']}"}

    # B insere um item legitimo em seu proprio carrinho, para termos um
    # BasketItem.id valido pertencente a B, usado no teste de ALTERACAO.
    seed_resp = requests.post(f"{BASE_URL}/api/BasketItems", json={
        "ProductId": 1, "BasketId": str(user_b["basket_id"]), "quantity": 1,
    }, headers=headers_b, timeout=TIMEOUT)
    b_item_id = seed_resp.json()["data"]["id"]
    print(f"Item semente criado por B no proprio carrinho: BasketItem id={b_item_id}\n")

    print("--- Operacao 1: INSERIR item no carrinho de B, usando token de A ---")
    resp_insert = requests.post(f"{BASE_URL}/api/BasketItems", json={
        "ProductId": 1, "BasketId": str(user_b["basket_id"]), "quantity": 1,
    }, headers=headers_a, timeout=TIMEOUT)
    denied_insert = resp_insert.status_code in (401, 403)
    print(f"  status={resp_insert.status_code} -> "
          f"{'OK: insercao negada corretamente' if denied_insert else 'FALHA: insercao NAO negada (IDOR de escrita confirmado)'}")
    print(f"  corpo: {resp_insert.text[:200]!r}")

    print("\n--- Operacao 2: ALTERAR item existente do carrinho de B, usando token de A ---")
    # Observacao metodologica: enviar BasketId/ProductId no corpo do PUT
    # aciona uma restricao de integridade do ORM (`noUpdate`) que retorna
    # 400 ANTES de qualquer verificacao de autorizacao, o que mascararia
    # o resultado do teste de IDOR. Por isso, o payload de alteracao
    # contem apenas o campo que de fato se pretende alterar (quantity),
    # isolando o teste ao controle de AUTORIZACAO (dono do item) e nao a
    # uma restricao de esquema de dados.
    resp_update = requests.put(f"{BASE_URL}/api/BasketItems/{b_item_id}", json={
        "quantity": 3,
    }, headers=headers_a, timeout=TIMEOUT)
    denied_update = resp_update.status_code in (401, 403)
    print(f"  status={resp_update.status_code} -> "
          f"{'OK: alteracao negada corretamente' if denied_update else 'FALHA: alteracao NAO negada (IDOR de escrita confirmado)'}")
    print(f"  corpo: {resp_update.text[:200]!r}")

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (cobertura sistematica de escrita - WSTG-ATHZ-04)")
    print("=" * 70)
    print(f"1) Insercao de item no carrinho de outro usuario: "
          f"{'OK' if denied_insert else 'VULNERAVEL (IDOR de escrita)'}")
    print(f"2) Alteracao de item do carrinho de outro usuario: "
          f"{'OK' if denied_update else 'VULNERAVEL (IDOR de escrita)'}")


if __name__ == "__main__":
    main()
