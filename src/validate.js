'use strict';

// Validação de entrada: tipo, formato e tamanho antes de qualquer regra.
const EVENT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/;
const EVENT_TYPE = /^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$/;

function validEventId(value) {
  return typeof value === 'string' && EVENT_ID.test(value);
}

// Corpo esperado: { "type": "pedido.pago", "data": { ... } }
// Sem SSRF: o servidor nunca busca URL vinda do payload. Campo de callback
// é recusado em vez de seguido — não existe superfície para requisição
// indevida pelo servidor.
function validatePayload(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
  const { type, data } = payload;
  if (typeof type !== 'string' || type.length > 80 || !EVENT_TYPE.test(type)) return null;
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
  if ('callback_url' in data || 'callbackUrl' in data || 'url' in payload) return null;
  return { type, data };
}

module.exports = { validEventId, validatePayload };
