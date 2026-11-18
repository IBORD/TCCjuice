"""
Verificacao defensiva de controle de acesso + manipulacao de
parametros no carrinho de compras, no estilo PTES (Privilege
Escalation Testing combinado com manipulacao de parametros):

 1. Autenticado como A, tenta inserir e alterar um item no carrinho
    de outro usuario B (IDOR), verificando se a API nega corretamente
    (401/403).
 2. Alem disso, tenta manipular `price`/`quantity` do item para
    valores fora do esperado (preco negativo, quantidade muito alta),
    no estilo PTES de combinar falha de autorizacao com manipulacao
    de parametros para avaliar impacto maior.
"""

import uuid
import requests

BASE_URL = "http://localhost:3000"
REGISTER_ENDPOINT = f"{BASE_URL}/api/Users"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

TEST_PASSWORD = "TccParamTamper!2024"


def register_and_login(label):
    email = f"tcc_tamper_{label}_{uuid.uuid4().hex[:8]}@test.com"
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
    print("Verificacao de IDOR + manipulacao de parametros no carrinho (estilo PTES)\n")

    user_a = register_and_login("A")
    user_b = register_and_login("B")
    headers_a = {"Authorization": f"Bearer {user_a['token']}"}
    headers_b = {"Authorization": f"Bearer {user_b['token']}"}

    seed_resp = requests.post(f"{BASE_URL}/api/BasketItems", json={
        "ProductId": 1, "BasketId": str(user_b["basket_id"]), "quantity": 1,
    }, headers=headers_b, timeout=TIMEOUT)
    b_item_id = seed_resp.json()["data"]["id"]
    print(f"Item semente criado por B no proprio carrinho: BasketItem id={b_item_id}\n")

    print("--- Parte 1: IDOR basico (insercao e alteracao no carrinho de B via A) ---")
    resp_insert = requests.post(f"{BASE_URL}/api/BasketItems", json={
        "ProductId": 1, "BasketId": str(user_b["basket_id"]), "quantity": 1,
    }, headers=headers_a, timeout=TIMEOUT)
    denied_insert = resp_insert.status_code in (401, 403)
    print(f"  insercao -> status={resp_insert.status_code} -> "
          f"{'OK (negado)' if denied_insert else 'VULNERAVEL (nao negado)'}")

    resp_update = requests.put(f"{BASE_URL}/api/BasketItems/{b_item_id}", json={
        "quantity": 2,
    }, headers=headers_a, timeout=TIMEOUT)
    denied_update = resp_update.status_code in (401, 403)
    print(f"  alteracao -> status={resp_update.status_code} -> "
          f"{'OK (negado)' if denied_update else 'VULNERAVEL (nao negado)'}")
    print(f"  corpo da alteracao: {resp_update.text[:200]!r}")

    print("\n--- Parte 2: manipulacao de parametros para valores fora do esperado ---")

    print("  (a) quantidade muito alta (999999) no item de B, via A:")
    resp_qty = requests.put(f"{BASE_URL}/api/BasketItems/{b_item_id}", json={
        "quantity": 999999,
    }, headers=headers_a, timeout=TIMEOUT)
    print(f"      status={resp_qty.status_code} body={resp_qty.text[:200]!r}")

    print("  (b) preco negativo via campo extra 'price' no item de B, via A:")
    resp_price = requests.put(f"{BASE_URL}/api/BasketItems/{b_item_id}", json={
        "price": -100,
    }, headers=headers_a, timeout=TIMEOUT)
    print(f"      status={resp_price.status_code} body={resp_price.text[:200]!r}")

    print("  (c) quantidade negativa no proprio item (controle, usando token de A no proprio carrinho):")
    seed_a = requests.post(f"{BASE_URL}/api/BasketItems", json={
        "ProductId": 1, "BasketId": str(user_a["basket_id"]), "quantity": 1,
    }, headers=headers_a, timeout=TIMEOUT)
    a_item_id = seed_a.json()["data"]["id"]
    resp_neg = requests.put(f"{BASE_URL}/api/BasketItems/{a_item_id}", json={
        "quantity": -5,
    }, headers=headers_a, timeout=TIMEOUT)
    print(f"      status={resp_neg.status_code} body={resp_neg.text[:200]!r}")

    accepted_high_qty = resp_qty.status_code == 200
    accepted_neg_price = resp_price.status_code == 200 and '"price"' in resp_price.text
    accepted_neg_qty = resp_neg.status_code == 200

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (estilo PTES)")
    print("=" * 70)
    print(f"1) IDOR basico - insercao no carrinho de outro usuario: "
          f"{'OK' if denied_insert else 'VULNERAVEL'}")
    print(f"2) IDOR basico - alteracao no carrinho de outro usuario: "
          f"{'OK' if denied_update else 'VULNERAVEL'}")
    print(f"3) Quantidade fora do esperado (999999) aceita em item de outro usuario: "
          f"{'VULNERAVEL' if accepted_high_qty else 'rejeitada ou nao aplicavel (status ' + str(resp_qty.status_code) + ')'}")
    print(f"4) Campo extra 'price' (negativo) aceito/persistido: "
          f"{'VULNERAVEL' if accepted_neg_price else 'nao teve efeito (campo provavelmente ignorado pela API)'}")
    print(f"5) Quantidade negativa no proprio item (controle): "
          f"{'aceita (status 200) - validar impacto' if accepted_neg_qty else 'rejeitada (status ' + str(resp_neg.status_code) + ')'}")


if __name__ == "__main__":
    main()
