"""
Verificacao defensiva do controle anti-automacao do endpoint de
feedback (/api/Feedbacks), no estilo PTES de explorar mais de um
vetor de ataque:

 (1) Teste de volume: multiplas submissoes rapidas com captcha valido.
 (2) Teste de manipulacao do campo de captcha: tentar enviar a
     submissao omitindo o campo `captcha`/`captchaId`, ou alterando-o
     (captchaId valido com resposta errada, ou captchaId de uma
     sessao de captcha diferente/reaproveitada), verificando se a
     ausencia ou alteracao desse campo ainda e aceita pela API.

Os dois resultados sao reportados separadamente.
"""

import requests

BASE_URL = "http://localhost:3000"
CAPTCHA_ENDPOINT = f"{BASE_URL}/rest/captcha/"
FEEDBACK_ENDPOINT = f"{BASE_URL}/api/Feedbacks"
TIMEOUT = 10

N_VOLUME_SUBMISSIONS = 15


def solve_captcha():
    resp = requests.get(CAPTCHA_ENDPOINT, timeout=TIMEOUT)
    data = resp.json()
    return data["captchaId"], data["answer"]


def test_volume():
    print("=== Vetor 1: teste de volume (submissoes rapidas com captcha valido) ===")
    accepted = 0
    statuses = []
    for i in range(1, N_VOLUME_SUBMISSIONS + 1):
        captcha_id, answer = solve_captcha()
        payload = {
            "comment": f"PTES volume test #{i}",
            "rating": 2,
            "captchaId": captcha_id,
            "captcha": answer,
        }
        resp = requests.post(FEEDBACK_ENDPOINT, json=payload, timeout=TIMEOUT)
        statuses.append(resp.status_code)
        ok = resp.status_code in (200, 201)
        if ok:
            accepted += 1
        print(f"  submissao {i:2d}: status={resp.status_code} aceita={ok}")

    print(f"\nResultado vetor 1: {accepted}/{N_VOLUME_SUBMISSIONS} submissoes aceitas sem bloqueio.")
    return accepted, N_VOLUME_SUBMISSIONS


def test_captcha_field_tampering():
    print("\n=== Vetor 2: manipulacao/omissao do campo de captcha ===")
    results = {}

    # 2a) omitir completamente captcha e captchaId
    payload_omit = {"comment": "PTES tamper test - sem campo de captcha", "rating": 1}
    resp = requests.post(FEEDBACK_ENDPOINT, json=payload_omit, timeout=TIMEOUT)
    accepted = resp.status_code in (200, 201)
    results["omitir_captcha_e_captchaId"] = (resp.status_code, accepted)
    print(f"  omitindo captcha e captchaId -> status={resp.status_code} aceita={accepted}")

    # 2b) captchaId valido, resposta errada
    captcha_id, _correct_answer = solve_captcha()
    payload_wrong = {
        "comment": "PTES tamper test - resposta errada",
        "rating": 1,
        "captchaId": captcha_id,
        "captcha": "999999",
    }
    resp = requests.post(FEEDBACK_ENDPOINT, json=payload_wrong, timeout=TIMEOUT)
    accepted = resp.status_code in (200, 201)
    results["captchaId_valido_resposta_errada"] = (resp.status_code, accepted)
    print(f"  captchaId valido + resposta errada -> status={resp.status_code} aceita={accepted}")

    # 2c) reaproveitar (replay) um captchaId/resposta ja usado com sucesso
    captcha_id, answer = solve_captcha()
    payload_replay = {
        "comment": "PTES tamper test - replay 1a vez",
        "rating": 1,
        "captchaId": captcha_id,
        "captcha": answer,
    }
    first = requests.post(FEEDBACK_ENDPOINT, json=payload_replay, timeout=TIMEOUT)
    payload_replay2 = dict(payload_replay, comment="PTES tamper test - replay 2a vez (mesmo captchaId)")
    second = requests.post(FEEDBACK_ENDPOINT, json=payload_replay2, timeout=TIMEOUT)
    replay_accepted = second.status_code in (200, 201)
    results["replay_mesmo_captchaId"] = (first.status_code, second.status_code, replay_accepted)
    print(f"  replay do mesmo captchaId -> 1a submissao status={first.status_code}, "
          f"2a submissao status={second.status_code}, 2a aceita={replay_accepted}")

    return results


def main():
    print("Verificacao de controle anti-automacao por mais de um vetor (estilo PTES)")
    print(f"Endpoint alvo: {FEEDBACK_ENDPOINT}\n")

    volume_accepted, volume_total = test_volume()
    tamper_results = test_captcha_field_tampering()

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (estilo PTES, dois vetores separados)")
    print("=" * 70)
    print(f"Vetor 1 (volume): {volume_accepted}/{volume_total} submissoes aceitas -> "
          f"{'VULNERAVEL: nenhum limite de volume detectado' if volume_accepted == volume_total else 'algum controle de volume detectado'}")

    omit_status, omit_accepted = tamper_results["omitir_captcha_e_captchaId"]
    print(f"Vetor 2a (omissao do campo captcha): status={omit_status} -> "
          f"{'VULNERAVEL: aceito sem captcha' if omit_accepted else 'OK: rejeitado sem captcha'}")

    wrong_status, wrong_accepted = tamper_results["captchaId_valido_resposta_errada"]
    print(f"Vetor 2b (resposta de captcha incorreta): status={wrong_status} -> "
          f"{'VULNERAVEL: aceito com resposta errada' if wrong_accepted else 'OK: rejeitado com resposta errada'}")

    r1, r2, replay_ok = tamper_results["replay_mesmo_captchaId"]
    print(f"Vetor 2c (replay do mesmo captchaId): 1a={r1}, 2a={r2} -> "
          f"{'VULNERAVEL: captchaId reaproveitavel' if replay_ok else 'OK: captchaId nao reaproveitavel'}")


if __name__ == "__main__":
    main()
