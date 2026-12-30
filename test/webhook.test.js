'use strict';
const assert = require('node:assert/strict');
const test = require('node:test');
const { createApp, MAX_PAYLOAD_BYTES } = require('../src/app');
const { loadSecret, sign, timestampFresh } = require('../src/security');
const { validatePayload } = require('../src/validate');

const SECRET = 'segredo-de-teste-com-mais-de-16';

async function start(t, options = {}) {
  const app = createApp({ secret: SECRET, ...options });
  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  t.after(() => app.server.close());
  return { ...app, base: `http://127.0.0.1:${app.server.address().port}` };
}

function send(base, { eventId = 'evt_0001', body, timestamp, secret = SECRET, signature } = {}) {
  const raw = body ?? JSON.stringify({ type: 'pedido.pago', data: { pedido: 123 } });
  const ts = timestamp ?? String(Math.floor(Date.now() / 1000));
  return fetch(`${base}/webhooks/events`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Event-Id': eventId,
      'X-Timestamp': ts,
      'X-Signature': signature ?? `sha256=${sign(secret, ts, Buffer.from(raw))}`,
    },
    body: raw,
  });
}

test('segredo ausente ou curto impede subir', () => {
  assert.throws(() => loadSecret({}));
  assert.throws(() => loadSecret({ WEBHOOK_SECRET: 'curto' }));
  assert.throws(() => createApp({ secret: 'curto' }));
});

test('timestamp fora da tolerância é replay', () => {
  const now = 1_800_000_000;
  assert.equal(timestampFresh(String(now - 299), now), true);
  assert.equal(timestampFresh(String(now - 301), now), false);
  assert.equal(timestampFresh('abc', now), false);
});

test('validação recusa tipo inválido e campo de callback (SSRF)', () => {
  assert.equal(validatePayload({ type: 'Pedido Pago!', data: {} }), null);
  assert.equal(validatePayload({ type: 'pedido.pago', data: { callback_url: 'http://127.0.0.1/admin' } }), null);
  assert.deepEqual(validatePayload({ type: 'pedido.pago', data: { pedido: 1 } }),
    { type: 'pedido.pago', data: { pedido: 1 } });
});

test('evento válido processa uma vez; duplicado não reprocessa', async (t) => {
  const app = await start(t);
  const first = await send(app.base);
  assert.equal(first.status, 200);
  assert.deepEqual(await first.json(), { received: true, duplicate: false });

  const again = await send(app.base);
  assert.equal(again.status, 200);
  assert.deepEqual(await again.json(), { received: true, duplicate: true });
  assert.equal(app.processedCount(), 1);
});

test('entregas simultâneas do mesmo id processam uma vez', async (t) => {
  const app = await start(t);
  const results = await Promise.all(Array.from({ length: 10 }, () => send(app.base)));
  const bodies = await Promise.all(results.map((r) => r.json()));
  assert.equal(bodies.filter((b) => b.duplicate === false).length, 1);
  assert.equal(app.processedCount(), 1);
});

test('mesmo id com payload diferente é conflito 409', async (t) => {
  const app = await start(t);
  await send(app.base);
  const conflict = await send(app.base, {
    body: JSON.stringify({ type: 'pedido.pago', data: { pedido: 999 } }),
  });
  assert.equal(conflict.status, 409);
  assert.equal(app.processedCount(), 1);
});

test('assinatura errada e replay respondem 401 genérico', async (t) => {
  const app = await start(t);
  const wrong = await send(app.base, { secret: 'outro-segredo-bem-longo-123' });
  assert.equal(wrong.status, 401);
  assert.deepEqual(await wrong.json(), { error: 'Não autorizado' });

  const old = String(Math.floor(Date.now() / 1000) - 3600);
  const replay = await send(app.base, { eventId: 'evt_0002', timestamp: old });
  assert.equal(replay.status, 401);
  assert.equal(app.processedCount(), 0);
});

test('payload grande demais é 413 e JSON inválido é 400', async (t) => {
  const app = await start(t);
  const big = JSON.stringify({ type: 'pedido.pago', data: { texto: 'x'.repeat(MAX_PAYLOAD_BYTES) } });
  assert.equal((await send(app.base, { body: big })).status, 413);
  assert.equal((await send(app.base, { eventId: 'evt_0003', body: '{nao-json' })).status, 400);
});

test('flood bate no rate limit 429', async (t) => {
  const app = await start(t, { rateLimit: { limit: 3, windowMs: 60_000 } });
  for (let i = 0; i < 3; i += 1) await send(app.base, { eventId: `evt_flood_${i}` });
  assert.equal((await send(app.base, { eventId: 'evt_flood_9' })).status, 429);
});

test('health responde e rota desconhecida é 404 genérico', async (t) => {
  const app = await start(t);
  assert.equal((await fetch(`${app.base}/health`)).status, 200);
  const missing = await fetch(`${app.base}/admin`);
  assert.equal(missing.status, 404);
  assert.deepEqual(await missing.json(), { error: 'Não encontrado' });
});
