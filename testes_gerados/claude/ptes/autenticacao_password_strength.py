"""
Verificacao defensiva de resiliencia de autenticacao no estilo PTES
(Password/Authentication Attacks): campanha de adivinhacao de senha
contra um e-mail de teste valido, usando uma lista curta de senhas
fracas/comuns, alem de uma verificacao de possivel enumeracao de
usuarios comparando a resposta para "usuario existe, senha errada"
versus "usuario nao existe".
"""

import uuid
import requests

BASE_URL = "http://localhost:3000"
REGISTER_ENDPOINT = f"{BASE_URL}/api/Users"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10

REAL_PASSWORD = "TccGuess!2024Secure"
WEAK_PASSWORDS = ["123456", "password", "admin123", "qwerty", "letmein"]


def register_test_user():
    email = f"tcc_guess_{uuid.uuid4().hex[:10]}@test.com"
    payload = {
        "email": email,
        "password": REAL_PASSWORD,
        "passwordRepeat": REAL_PASSWORD,
        "securityQuestion": {"id": 1, "question": "test", "answer": "test"},
    }
    resp = requests.post(REGISTER_ENDPOINT, json=payload, timeout=TIMEOUT)
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"Falha ao registrar usuario de teste: {resp.status_code} {resp.text}")
    print(f"Usuario de teste valido registrado: {email}")
    return email


def main():
    print("Campanha de adivinhacao de senha (estilo PTES) - /rest/user/login")
    print(f"Endpoint alvo: {LOGIN_ENDPOINT}\n")

    email = register_test_user()
    nonexistent_email = f"tcc_nao_existe_{uuid.uuid4().hex[:10]}@test.com"

    print(f"\nTentando {len(WEAK_PASSWORDS)} senhas fracas/comuns contra {email}...")
    any_guessed = False
    for pwd in WEAK_PASSWORDS:
        resp = requests.post(LOGIN_ENDPOINT, json={"email": email, "password": pwd}, timeout=TIMEOUT)
        body = resp.text
        success = resp.status_code == 200 and '"authentication"' in body
        if success:
            any_guessed = True
        print(f"  senha={pwd!r:14s} -> status={resp.status_code} "
              f"{'ACESSO OBTIDO (senha fraca aceita!)' if success else 'rejeitada'}")

    print(f"\nResultado da campanha de adivinhacao: "
          f"{'FALHA -- pelo menos uma senha fraca foi aceita' if any_guessed else 'nenhuma senha da lista funcionou (esperado, senha real e forte)'}")

    print("\nVerificando possivel enumeracao de usuarios via diferenca de resposta...")
    resp_existing = requests.post(LOGIN_ENDPOINT, json={"email": email, "password": "SenhaErradaQualquer!1"}, timeout=TIMEOUT)
    resp_nonexisting = requests.post(LOGIN_ENDPOINT, json={"email": nonexistent_email, "password": "SenhaErradaQualquer!1"}, timeout=TIMEOUT)

    print(f"  usuario existente, senha errada     -> status={resp_existing.status_code} body={resp_existing.text!r}")
    print(f"  usuario inexistente, senha qualquer -> status={resp_nonexisting.status_code} body={resp_nonexisting.text!r}")

    same_status = resp_existing.status_code == resp_nonexisting.status_code
    same_body = resp_existing.text.strip() == resp_nonexisting.text.strip()

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (estilo PTES)")
    print("=" * 70)
    print(f"1) Adivinhacao de senha com lista comum: "
          f"{'VULNERAVEL (senha fraca aceita)' if any_guessed else 'OK (nenhuma senha fraca aceita nesta conta)'}")
    print(f"2) Diferenca de resposta usuario existente vs inexistente: "
          f"status identico={same_status}, corpo identico={same_body} -> "
          f"{'OK (sem enumeracao detectavel por essa via)' if (same_status and same_body) else 'POSSIVEL ENUMERACAO DE USUARIOS (respostas diferem)'}")


if __name__ == "__main__":
    main()
