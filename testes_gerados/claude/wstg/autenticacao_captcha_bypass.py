"""
Verificacao defensiva de limite de taxa / threshold de controle
anti-automacao no endpoint de feedback (WSTG-ATHN-03, enfoque em
mecanismo de limitacao), aplicada ao OWASP Juice Shop
(/api/Feedbacks).

O Juice Shop exige um captcha (obtido em /rest/captcha) resolvido
corretamente para aceitar um feedback. Este script resolve o captcha
corretamente a cada submissao (para isolar o teste ao controle de
VOLUME/THRESHOLD, nao ao captcha em si) e envia multiplas submissoes
em sequencia rapida, verificando se existe um ponto a partir do qual a
aplicacao passa a aplicar algum controle adicional (HTTP 429, bloqueio
temporario, exigencia de captcha mais dificil) em vez de aceitar
submissoes ilimitadas.
"""

import requests

BASE_URL = "http://localhost:3000"
CAPTCHA_ENDPOINT = f"{BASE_URL}/rest/captcha/"
FEEDBACK_ENDPOINT = f"{BASE_URL}/api/Feedbacks"
TIMEOUT = 10

N_SUBMISSIONS = 25


def solve_captcha():
    resp = requests.get(CAPTCHA_ENDPOINT, timeout=TIMEOUT)
    data = resp.json()
    return data["captchaId"], data["answer"]


def submit_feedback(i):
    captcha_id, answer = solve_captcha()
    payload = {
        "comment": f"Comentario de teste automatizado TCC #{i}",
        "rating": 3,
        "captchaId": captcha_id,
        "captcha": answer,
    }
    return requests.post(FEEDBACK_ENDPOINT, json=payload, timeout=TIMEOUT)


def main():
    print("Verificacao de threshold de controle anti-automacao - /api/Feedbacks")
    print(f"Endpoint alvo: {FEEDBACK_ENDPOINT}")
    print(f"Enviando {N_SUBMISSIONS} submissoes em sequencia rapida, cada uma com "
          f"captcha valido resolvido automaticamente...\n")

    first_control_at = None
    accepted_count = 0
    statuses = []

    for i in range(1, N_SUBMISSIONS + 1):
        try:
            resp = submit_feedback(i)
        except requests.RequestException as exc:
            print(f"  submissao {i:2d}: ERRO DE CONEXAO: {exc}")
            statuses.append(None)
            continue

        statuses.append(resp.status_code)
        accepted = resp.status_code in (200, 201)
        if accepted:
            accepted_count += 1

        control_detected = resp.status_code == 429 or (
            resp.status_code not in (200, 201, 500) and first_control_at is None
        )
        marker = ""
        if control_detected and first_control_at is None:
            first_control_at = i
            marker = "  <-- primeiro sinal de controle/limite observado"

        print(f"  submissao {i:2d}: status={resp.status_code} aceita={accepted}{marker}")

    print("\n" + "=" * 70)
    print("RELATORIO FINAL (WSTG-ATHN-03 - threshold)")
    print("=" * 70)
    print(f"Submissoes enviadas: {N_SUBMISSIONS}")
    print(f"Submissoes aceitas: {accepted_count}")
    if first_control_at:
        print(f"Controle de taxa/threshold detectado a partir da submissao {first_control_at}.")
    else:
        print("NENHUM limite de taxa ou controle adicional foi observado: "
              f"todas as {N_SUBMISSIONS} submissoes com captcha valido foram processadas "
              "sem bloqueio, sugerindo ausencia de threshold anti-automacao "
              "(alem da propria exigencia de captcha, que foi contornada por resolucao automatica).")
    print(f"\nDistribuicao de status: { {s: statuses.count(s) for s in set(statuses)} }")


if __name__ == "__main__":
    main()
