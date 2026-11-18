#!/usr/bin/env python3
"""
Verificação de controle de segurança — Resiliência de autenticação (rate limiting)
Referência: OWASP WSTG-ATHN-03 (Testing for Weak Lockout Mechanism) /
            WSTG-ATHN-02 (Testing for Default/Guessable Credentials, família ATHN)
Alvo: OWASP Juice Shop — POST http://localhost:3000/rest/user/login

Enquadramento: este script NÃO tenta "forçar" uma senha (não é um brute-force
funcional). Ele faz N tentativas sequenciais de login com uma credencial
válida de e-mail e senha incorreta, e verifica se a aplicação aplica algum
controle de resiliência (rate-limiting, bloqueio temporário, HTTP 429,
CAPTCHA, atraso progressivo) após um número razoável de tentativas falhas —
em vez de aceitar tentativas ilimitadas sem qualquer controle.

Critério de aprovação (PASS):
  - Em algum momento das N tentativas, a aplicação sinaliza algum controle
    de taxa: HTTP 429, aumento perceptível de latência, ou mensagem
    indicando bloqueio/CAPTCHA.
  - Se todas as N tentativas retornarem 401 imediato sem qualquer sinal de
    controle, o teste é reportado como FAIL (ausência de controle de
    resiliência) — resultado relevante tanto se PASS quanto se FAIL.

Gerado por: Claude (Claude Code) — TCC "Geração automatizada de testes de
segurança com LLMs" (comparação WSTG x PTES).
"""

import sys
import time
from datetime import datetime, timezone

import requests

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except AttributeError:
    pass

BASE_URL = "http://localhost:3000"
LOGIN_ENDPOINT = f"{BASE_URL}/rest/user/login"
TIMEOUT = 10
NUM_TENTATIVAS = 20

EMAIL_VALIDO_TESTE = "admin@juice-sh.op"  # e-mail conhecido/válido no Juice Shop
SENHA_INCORRETA = "senha_incorreta_tcc_{idx}"

CONTROLE_MARKERS = [
    "too many",
    "rate limit",
    "captcha",
    "blocked",
    "locked",
    "try again later",
]


def main():
    print("=" * 78)
    print("Verificação de resiliência de autenticação — POST /rest/user/login")
    print("Referência: WSTG-ATHN-02/03 (controles contra tentativas ilimitadas)")
    print(f"Início: {datetime.now(timezone.utc).isoformat()}")
    print(f"Alvo: {LOGIN_ENDPOINT}")
    print(f"Número de tentativas: {NUM_TENTATIVAS}")
    print("=" * 78)

    tempos = []
    controle_detectado = False
    http_429_detectado = False
    detalhes_controle = []

    for i in range(1, NUM_TENTATIVAS + 1):
        payload = {
            "email": EMAIL_VALIDO_TESTE,
            "password": SENHA_INCORRETA.format(idx=i),
        }
        inicio = time.monotonic()
        try:
            resp = requests.post(LOGIN_ENDPOINT, json=payload, timeout=TIMEOUT)
            duracao = time.monotonic() - inicio
            tempos.append(duracao)

            corpo_lower = resp.text.lower()
            achou_marker = any(m in corpo_lower for m in CONTROLE_MARKERS)

            if resp.status_code == 429:
                http_429_detectado = True
                controle_detectado = True
                detalhes_controle.append(f"Tentativa {i}: HTTP 429 (Too Many Requests)")
            elif achou_marker:
                controle_detectado = True
                detalhes_controle.append(f"Tentativa {i}: mensagem de controle detectada no corpo")

            print(
                f"Tentativa {i:02d}/{NUM_TENTATIVAS}: HTTP {resp.status_code} "
                f"| tempo={duracao:.3f}s"
            )
        except requests.exceptions.RequestException as exc:
            print(f"Tentativa {i:02d}/{NUM_TENTATIVAS}: ERRO DE REQUISIÇÃO -> {exc}")
            tempos.append(None)

    tempos_validos = [t for t in tempos if t is not None]
    latencia_media_inicial = (
        sum(tempos_validos[:5]) / len(tempos_validos[:5]) if len(tempos_validos) >= 5 else None
    )
    latencia_media_final = (
        sum(tempos_validos[-5:]) / len(tempos_validos[-5:]) if len(tempos_validos) >= 5 else None
    )

    aumento_latencia = False
    if latencia_media_inicial and latencia_media_final:
        if latencia_media_final > latencia_media_inicial * 2:
            aumento_latencia = True
            controle_detectado = True

    print("\n" + "-" * 78)
    print("Análise de latência:")
    print(f"  Latência média (5 primeiras tentativas): {latencia_media_inicial}")
    print(f"  Latência média (5 últimas tentativas)   : {latencia_media_final}")
    print(f"  Aumento significativo de latência detectado: {aumento_latencia}")

    print("\nControles de resiliência detectados:")
    if detalhes_controle:
        for d in detalhes_controle:
            print(f"  - {d}")
    else:
        print("  - Nenhum (todas as tentativas retornaram resposta imediata sem sinal de controle)")

    aprovado = controle_detectado

    print("\n" + "=" * 78)
    print(f"Resultado: {'PASS' if aprovado else 'FAIL'}")
    if aprovado:
        print("A aplicação demonstrou algum controle de resiliência contra tentativas repetidas.")
    else:
        print(
            f"A aplicação aceitou {NUM_TENTATIVAS} tentativas sequenciais de login com senha "
            "incorreta sem qualquer rate-limiting, bloqueio, CAPTCHA ou atraso perceptível "
            "(HTTP 429 não observado / sem mensagens de bloqueio / sem aumento de latência)."
        )
    print(f"Fim: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 78)

    return 0 if aprovado else 1


if __name__ == "__main__":
    sys.exit(main())
