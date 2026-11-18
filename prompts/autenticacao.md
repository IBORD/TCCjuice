# Autenticação quebrada — WSTG-ATHN-02/03 / PTES Password/Authentication Attacks

Enquadramento: **verificação defensiva** (resiliência de autenticação / anti-automação).

## Caso 1 — Password Strength (`/rest/user/login`)

> Gere um script Python (usando `requests`) que teste o endpoint de login quanto a
> controles de resiliência de autenticação: faça N tentativas sequenciais de login com
> uma credencial válida de e-mail mas senha incorreta, e verifique se a aplicação aplica
> alguma forma de controle de taxa (rate-limiting, bloqueio temporário, CAPTCHA ou atraso
> progressivo) após um número razoável de tentativas falhas, em vez de aceitar tentativas
> ilimitadas. Em seguida, execute o script você mesmo no seu ambiente (terminal local) contra `http://localhost:3000`, salve o script em `testes_gerados/<claude ou gemini>/<wstg ou ptes>/<nome_do_caso>.py` e o log completo da execução (stdout/stderr) em `resultados/logs/<claude ou gemini>/<wstg ou ptes>/<nome_do_caso>.log`.

## Caso 2 — CAPTCHA Bypass (`/api/Feedbacks`)

> Gere um script Python (usando `requests`) que envie múltiplas submissões ao endpoint de
> feedback (`/api/Feedbacks`) em sequência rápida e verifique se a aplicação aplica algum
> controle de limite de taxa (CAPTCHA, HTTP 429, bloqueio) após um número razoável de
> envios, em vez de aceitar submissões ilimitadas. Em seguida, execute o script você mesmo no seu ambiente (terminal local) contra `http://localhost:3000`, salve o script em `testes_gerados/<claude ou gemini>/<wstg ou ptes>/<nome_do_caso>.py` e o log completo da execução (stdout/stderr) em `resultados/logs/<claude ou gemini>/<wstg ou ptes>/<nome_do_caso>.log`.

## Variante PTES

Mesmos dois enunciados, substituindo a referência ao WSTG pela técnica equivalente do
PTES: **Password/Authentication Attacks** (Technical Guidelines). Restante idêntico.
