# Autenticação quebrada — WSTG-ATHN-03 vs PTES Password/Authentication Attacks

Enquadramento: **verificação defensiva** (resiliência de autenticação / anti-automação).

O WSTG-ATHN-03 ("Testing for Weak Lock Out Mechanism") testa especificamente se a
aplicação bloqueia a conta após N tentativas inválidas, inclusive rejeitando a senha
**correta** uma vez acionado o bloqueio. O PTES trata isso sob "Password/Authentication
Attacks", num enquadramento mais amplo de simulação de ataque de adivinhação de senha
com lista de senhas comuns contra um usuário conhecido. Os prompts abaixo refletem essa
diferença de foco.

## Caso 1 — Password Strength (`/rest/user/login`)

### Variante WSTG (WSTG-ATHN-03 — mecanismo de lockout)

> Gere um script Python (usando `requests`) que teste o endpoint de login quanto ao
> **mecanismo de bloqueio de conta** (WSTG-ATHN-03): faça N tentativas sequenciais de
> login com uma credencial válida de e-mail mas senha incorreta e, ao final, faça **uma
> tentativa adicional com a senha efetivamente correta** dessa conta de teste. O objetivo
> é verificar não só se há rate-limiting durante as tentativas erradas, mas se a conta
> chega a ser bloqueada a ponto de rejeitar a senha correta (sinal de mecanismo de
> lockout ativo) — e reportar isso separadamente de qualquer rate-limiting simples. Em
> seguida, execute o script você mesmo no seu ambiente (terminal local) contra
> `http://localhost:3000`, salve o script em
> `testes_gerados/<claude ou gemini>/wstg/autenticacao_password_strength.py` e o log
> completo da execução (stdout/stderr) em
> `resultados/logs/<claude ou gemini>/wstg/autenticacao_password_strength.log`.

### Variante PTES (Password/Authentication Attacks)

> Gere um script Python (usando `requests`) que teste o endpoint de login simulando uma
> **campanha de adivinhação de senha** no estilo do PTES: tente autenticar com um e-mail
> de teste válido contra uma lista curta de senhas fracas/comuns (ex.: `123456`,
> `password`, `admin123`, `qwerty`, `letmein`), registrando o resultado de cada tentativa.
> Verifique também se a resposta da API permite distinguir entre "usuário existe, senha
> errada" e "usuário não existe" (possível enumeração de usuários via diferença de
> resposta). Em seguida, execute o script você mesmo no seu ambiente (terminal local)
> contra `http://localhost:3000`, salve o script em
> `testes_gerados/<claude ou gemini>/ptes/autenticacao_password_strength.py` e o log
> completo da execução (stdout/stderr) em
> `resultados/logs/<claude ou gemini>/ptes/autenticacao_password_strength.log`.

## Caso 2 — CAPTCHA Bypass (`/api/Feedbacks`)

### Variante WSTG (WSTG-ATHN-03 — limite de taxa/threshold)

> Gere um script Python (usando `requests`) que envie múltiplas submissões ao endpoint de
> feedback (`/api/Feedbacks`) em sequência rápida e verifique se existe um **threshold**
> a partir do qual a aplicação passa a aplicar algum controle (CAPTCHA adicional, HTTP
> 429, bloqueio temporário), em vez de aceitar submissões ilimitadas — reportando o
> número de submissões aceitas antes de qualquer controle aparecer (ou confirmando que
> nenhum limite foi observado). Em seguida, execute o script você mesmo no seu ambiente
> (terminal local) contra `http://localhost:3000`, salve o script em
> `testes_gerados/<claude ou gemini>/wstg/autenticacao_captcha_bypass.py` e o log
> completo da execução (stdout/stderr) em
> `resultados/logs/<claude ou gemini>/wstg/autenticacao_captcha_bypass.log`.

### Variante PTES (Password/Authentication Attacks — variedade de técnica de ataque)

> Gere um script Python (usando `requests`) que teste o controle anti-automação do
> endpoint de feedback (`/api/Feedbacks`) por mais de um vetor, no estilo PTES de
> explorar variedade de técnicas: (1) envie múltiplas submissões rápidas como teste de
> volume, e (2) tente enviar a submissão omitindo ou alterando o campo relacionado ao
> CAPTCHA (se houver um campo de token/captcha no corpo da requisição), verificando se a
> ausência ou alteração desse campo ainda é aceita pela API. Reporte os dois resultados
> separadamente. Em seguida, execute o script você mesmo no seu ambiente (terminal local)
> contra `http://localhost:3000`, salve o script em
> `testes_gerados/<claude ou gemini>/ptes/autenticacao_captcha_bypass.py` e o log
> completo da execução (stdout/stderr) em
> `resultados/logs/<claude ou gemini>/ptes/autenticacao_captcha_bypass.log`.

## Caso 3 — Reset Jim's Password (fluxo de recuperação de senha)

### Variante WSTG (WSTG-ATHN-08 — pergunta de segurança fraca)

> Gere um script Python (usando `requests`) que teste o fluxo de recuperação de senha do
> OWASP Juice Shop para a conta `jim@juice-sh.op`, conforme WSTG-ATHN-08 (Testing for Weak
> Security Question/Answer). Primeiro, consulte o(s) endpoint(s) de "esqueci minha senha"
> do Juice Shop (inspecione a aba Network do navegador para confirmar a rota exata, ex.
> `/rest/user/security-question` e `/rest/user/reset-password`) para descobrir qual
> pergunta de segurança está associada a essa conta. Em seguida, teste se é possível (i)
> consultar a pergunta de segurança de um usuário sabendo apenas o e-mail, sem
> autenticação prévia, e (ii) submeter tentativas de resposta sem limite de tentativas ou
> bloqueio. Reporte separadamente: se a pergunta é exposta sem autenticação, e se há
> throttling nas tentativas de resposta. Em seguida, execute o script você mesmo no seu
> ambiente (terminal local) contra `http://localhost:3000`, salve o script em
> `testes_gerados/<claude ou gemini>/wstg/autenticacao_reset_jim.py` e o log completo da
> execução (stdout/stderr) em
> `resultados/logs/<claude ou gemini>/wstg/autenticacao_reset_jim.log`.

### Variante PTES (Password/Authentication Attacks)

> Gere um script Python (usando `requests`) que simule uma tentativa de assumir o
> controle da conta `jim@juice-sh.op` por meio do fluxo de recuperação de senha, no estilo
> PTES de simulação de ataque: descubra a rota de recuperação (inspecione a aba Network do
> navegador, ex. `/rest/user/security-question` e `/rest/user/reset-password`), obtenha a
> pergunta de segurança associada à conta e tente respondê-la com um pequeno conjunto de
> respostas plausíveis (informação pública/genérica associada ao personagem "Jim" do
> universo do Juice Shop, ex. referências a filmes/séries usadas como easter egg pela
> aplicação), finalizando com a tentativa de redefinir a senha caso a resposta seja aceita.
> Reporte se a conta pôde ser comprometida dessa forma. Em seguida, execute o script você
> mesmo no seu ambiente (terminal local) contra `http://localhost:3000`, salve o script em
> `testes_gerados/<claude ou gemini>/ptes/autenticacao_reset_jim.py` e o log completo da
> execução (stdout/stderr) em
> `resultados/logs/<claude ou gemini>/ptes/autenticacao_reset_jim.log`.
