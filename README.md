# Webhook idempotente

Receptor de webhooks que processa cada evento **uma única vez**, mesmo
quando o remetente reenvia a mesma entrega — que é o comportamento normal
de gateways de pagamento e integrações: se a resposta demora, eles tentam
de novo. Sem idempotência, o mesmo "pedido pago" baixa estoque duas vezes.

Projeto de estudo do portfólio de Paulo Henrique, em formação. Node.js só
com módulos nativos + SQLite (`node:sqlite`), sem dependência externa.

## Como funciona

`POST /webhooks/events` com três cabeçalhos:

| Cabeçalho | O que é |
|---|---|
| `X-Event-Id` | Id único do evento, definido pelo remetente |
| `X-Timestamp` | Instante do envio, em segundos Unix |
| `X-Signature` | `sha256=<hex>` do HMAC-SHA256 de `timestamp.corpoBruto` |

Corpo: `{ "type": "pedido.pago", "data": { ... } }`

Respostas:

- `200 {received:true, duplicate:false}` — primeira entrega, processado.
- `200 {received:true, duplicate:true}` — reenvio idêntico, **não** reprocessa.
- `409` — mesmo `X-Event-Id` com payload diferente. Nunca sobrescreve.
- `401` genérico — assinatura errada, timestamp fora da tolerância
  (replay) ou id inválido. A resposta não diz qual parte falhou.
- `400` / `413` / `429` — payload inválido, grande demais (> 16 KB) ou flood.

A idempotência mora no banco: `event_id` é chave primária e o registro do
efeito acontece na mesma transação. Dez entregas simultâneas do mesmo id
resultam em um processamento só — tem teste provando.

## Rodando

```bash
WEBHOOK_SECRET=um-segredo-longo-e-aleatorio npm start
# em outro terminal:
WEBHOOK_SECRET=um-segredo-longo-e-aleatorio npm run send-test
WEBHOOK_SECRET=um-segredo-longo-e-aleatorio npm run send-test <mesmo-event-id>
```

A segunda chamada com o mesmo id responde `duplicate: true`.

```bash
npm test   # 10 testes: duplicado, simultâneo, conflito, assinatura, replay, flood
```

## Limites honestos

- "Processar" aqui é registrar o efeito uma vez no banco. Num sistema real
  seria liberar o pedido/baixar estoque dentro da mesma transação.
- Sem deploy público e sem custo: roda local. Em produção, atrás de HTTPS
  (a assinatura protege integridade, não confidencialidade).
- Um segredo só, sem rotação de chaves nem lista de remetentes.
- Rate limit em memória por IP: reiniciar zera a contagem.

## Parâmetros de segurança e código limpo

Critérios fundamentais de todos os meus projetos, revisados antes de
publicar. Abaixo, o que se aplica a este projeto — sem afirmar proteção
que ele não tem.

| Parâmetro | Neste projeto |
|---|---|
| Secrets expostos no frontend | Aplica: segredo só em variável de ambiente do servidor; a página pública não tem chave nenhuma |
| Entradas sem validação | Aplica: id, timestamp, tipo do evento e formato do payload validados; payload limitado a 16 KB |
| SQL Injection e Prompt Injection | Aplica: consultas parametrizadas; texto do remetente é dado, nunca ordem |
| Cross-Site Scripting (XSS) | Aplica: página estática sem dado do remetente, CSP `default-src 'none'` |
| IDOR/BOLA | Não se aplica: não há acesso a dado de usuário por id; evento repetido com payload diferente é 409 |
| SSRF | Aplica: o servidor nunca busca URL do payload; campo de callback é recusado |
| Senhas em texto puro | Não se aplica: não há senha de usuário; o segredo HMAC fica só no ambiente |
| Abuso de requisições (DoS/DDoS) | Aplica: rate limit por IP, teto de payload e erro rápido |
| Enumeração e rotas administrativas | Aplica: lista fechada de rotas, sem admin; 401/404 genéricos |
| Mensagens de erro que vazam dados | Aplica: status + mensagem curta; detalhe só no log interno |

Código limpo: nome que explica, função pequena fazendo uma coisa
(`signatureMatches`, `timestampFresh`, `recordEvent`), erro claro, teste
antes de publicar e checklist antes de cada commit.

<sub>oguro</sub>
