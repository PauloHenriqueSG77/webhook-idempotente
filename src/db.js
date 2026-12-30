'use strict';
const { DatabaseSync } = require('node:sqlite');

// SQLite com consultas parametrizadas: nenhum valor do remetente entra
// concatenado no SQL (sem SQL Injection).
function openDatabase(dbPath) {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    CREATE TABLE IF NOT EXISTS events (
      event_id TEXT PRIMARY KEY,
      type TEXT NOT NULL,
      payload_hash TEXT NOT NULL,
      received_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS processed (
      event_id TEXT PRIMARY KEY REFERENCES events(event_id),
      processed_at INTEGER NOT NULL
    );
  `);
  return db;
}

// Idempotência: o event_id é a chave primária. A primeira entrega grava e
// processa; a repetição com o mesmo payload não processa de novo; o mesmo
// id com payload diferente é conflito (409), nunca sobrescreve.
function recordEvent(db, { eventId, type, hash, now }) {
  const existing = db.prepare('SELECT payload_hash FROM events WHERE event_id = ?').get(eventId);
  if (existing) {
    return existing.payload_hash === hash ? 'duplicate' : 'conflict';
  }
  db.exec('BEGIN');
  try {
    db.prepare('INSERT INTO events (event_id, type, payload_hash, received_at) VALUES (?, ?, ?, ?)')
      .run(eventId, type, hash, now);
    // "Processar" aqui é registrar o efeito uma única vez. Num sistema real
    // seria baixar estoque, liberar pedido etc., dentro da mesma transação.
    db.prepare('INSERT INTO processed (event_id, processed_at) VALUES (?, ?)').run(eventId, now);
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    // Corrida entre duas entregas simultâneas do mesmo id: quem perdeu
    // relê e responde como duplicado/conflito, sem processar duas vezes.
    const raced = db.prepare('SELECT payload_hash FROM events WHERE event_id = ?').get(eventId);
    if (raced) return raced.payload_hash === hash ? 'duplicate' : 'conflict';
    throw err;
  }
  return 'processed';
}

function processedCount(db) {
  return db.prepare('SELECT COUNT(*) AS n FROM processed').get().n;
}

module.exports = { openDatabase, recordEvent, processedCount };
