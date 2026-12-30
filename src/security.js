'use strict';
const crypto = require('node:crypto');

// O segredo vem só do ambiente. Nunca vai para o frontend nem para o repo.
function loadSecret(env = process.env) {
  const secret = env.WEBHOOK_SECRET || '';
  if (secret.length < 16) {
    throw new Error('WEBHOOK_SECRET ausente ou curto demais (mínimo 16 caracteres)');
  }
  return secret;
}

// Assinatura sobre "timestamp.corpoBruto": amarra o instante ao conteúdo,
// então trocar qualquer um dos dois invalida a assinatura.
function sign(secret, timestamp, rawBody) {
  return crypto.createHmac('sha256', secret)
    .update(`${timestamp}.`).update(rawBody).digest('hex');
}

function signatureMatches(secret, timestamp, rawBody, provided) {
  if (typeof provided !== 'string') return false;
  const match = /^sha256=([0-9a-f]{64})$/.exec(provided.trim());
  if (!match) return false;
  const expected = Buffer.from(sign(secret, timestamp, rawBody), 'hex');
  const given = Buffer.from(match[1], 'hex');
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}

// Anti-replay: evento velho (ou do futuro além da tolerância) é recusado,
// mesmo com assinatura válida capturada de uma entrega anterior.
function timestampFresh(timestamp, nowSeconds, toleranceSeconds = 300) {
  if (!/^\d{1,12}$/.test(String(timestamp))) return false;
  const ts = Number(timestamp);
  return Math.abs(nowSeconds - ts) <= toleranceSeconds;
}

function payloadHash(rawBody) {
  return crypto.createHash('sha256').update(rawBody).digest('hex');
}

module.exports = { loadSecret, sign, signatureMatches, timestampFresh, payloadHash };
