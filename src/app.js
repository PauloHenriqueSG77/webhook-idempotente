'use strict';
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { openDatabase, recordEvent, processedCount } = require('./db');
const { signatureMatches, timestampFresh, payloadHash } = require('./security');
const { validEventId, validatePayload } = require('./validate');

const MAX_PAYLOAD_BYTES = 16 * 1024;
const PUBLIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/styles.css': ['styles.css', 'text/css; charset=utf-8'],
};

// Erro genérico para fora: status + mensagem curta. Detalhe (qual campo,
// qual regra) fica só no log interno, sem vazar dado para o remetente.
function sendJson(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'no-store',
  });
  res.end(text);
}

function createRateLimiter({ limit = 60, windowMs = 60_000 } = {}) {
  const hits = new Map();
  return function allow(key, now = Date.now()) {
    const recent = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (recent.length >= limit) { hits.set(key, recent); return false; }
    recent.push(now);
    hits.set(key, recent);
    return true;
  };
}

function createApp({ secret, dbPath = ':memory:', rateLimit, toleranceSeconds = 300 } = {}) {
  if (!secret || secret.length < 16) throw new Error('segredo de webhook inválido');
  const db = openDatabase(dbPath);
  const allow = createRateLimiter(rateLimit);

  async function handleWebhook(req, res) {
    if (!allow(req.socket.remoteAddress || 'unknown')) {
      return sendJson(res, 429, { error: 'Muitas requisições' });
    }
    if (!String(req.headers['content-type'] || '').startsWith('application/json')) {
      return sendJson(res, 400, { error: 'Requisição inválida' });
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of req) {
      size += chunk.length;
      if (size > MAX_PAYLOAD_BYTES) {
        return sendJson(res, 413, { error: 'Payload grande demais' });
      }
      chunks.push(chunk);
    }
    const rawBody = Buffer.concat(chunks);
    const eventId = req.headers['x-event-id'];
    const timestamp = req.headers['x-timestamp'];
    const signature = req.headers['x-signature'];
    const nowSeconds = Math.floor(Date.now() / 1000);

    // Mesma resposta genérica para id inválido, timestamp velho (replay) e
    // assinatura errada: não ensina ao atacante qual parte ele acertou.
    if (!validEventId(eventId)
      || !timestampFresh(timestamp, nowSeconds, toleranceSeconds)
      || !signatureMatches(secret, timestamp, rawBody, signature)) {
      return sendJson(res, 401, { error: 'Não autorizado' });
    }

    let payload;
    try { payload = JSON.parse(rawBody.toString('utf8')); } catch {
      return sendJson(res, 400, { error: 'Requisição inválida' });
    }
    const valid = validatePayload(payload);
    if (!valid) return sendJson(res, 400, { error: 'Requisição inválida' });

    const result = recordEvent(db, {
      eventId, type: valid.type, hash: payloadHash(rawBody), now: nowSeconds,
    });
    if (result === 'conflict') return sendJson(res, 409, { error: 'Conflito de evento' });
    return sendJson(res, 200, { received: true, duplicate: result === 'duplicate' });
  }

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    if (req.method === 'POST' && url.pathname === '/webhooks/events') {
      handleWebhook(req, res).catch((err) => {
        console.error('webhook:', err.message);
        if (!res.headersSent) sendJson(res, 500, { error: 'Erro interno' });
      });
      return;
    }
    if (req.method === 'GET' && url.pathname === '/health') {
      return sendJson(res, 200, { ok: true });
    }
    // Lista fechada de arquivos públicos: sem rota administrativa,
    // sem enumeração de caminhos.
    const file = req.method === 'GET' && PUBLIC_FILES[url.pathname];
    if (file) {
      const [name, type] = file;
      res.writeHead(200, {
        'Content-Type': type,
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; style-src 'self'",
      });
      return res.end(fs.readFileSync(path.join(__dirname, '..', 'public', name)));
    }
    return sendJson(res, 404, { error: 'Não encontrado' });
  });

  return { server, db, processedCount: () => processedCount(db) };
}

module.exports = { createApp, MAX_PAYLOAD_BYTES };
