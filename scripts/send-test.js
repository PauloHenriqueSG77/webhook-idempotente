'use strict';
// Envia um evento de teste assinado para o receptor local.
// Uso: WEBHOOK_SECRET=... node scripts/send-test.js [event-id]
const { loadSecret, sign } = require('../src/security');

async function main() {
  const secret = loadSecret();
  const eventId = process.argv[2] || `evt_${Date.now()}`;
  const body = JSON.stringify({ type: 'pedido.pago', data: { pedido: 123, valor: 49.9 } });
  const timestamp = String(Math.floor(Date.now() / 1000));
  const res = await fetch(process.env.WEBHOOK_URL || 'http://127.0.0.1:3000/webhooks/events', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Event-Id': eventId,
      'X-Timestamp': timestamp,
      'X-Signature': `sha256=${sign(secret, timestamp, Buffer.from(body))}`,
    },
    body,
  });
  console.log(res.status, await res.text());
  console.log('Reenvie com o mesmo event-id para ver duplicate: true');
}
main().catch((err) => { console.error(err.message); process.exit(1); });
