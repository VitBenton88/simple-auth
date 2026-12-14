import dbs from '../db.js';

const { logsDb } = dbs;

// Audit-log writes are best-effort: a broken logs DB shouldn't block the
// auth flow that triggered this call, so failures here are swallowed
// (logged to stderr) rather than propagated. Reads deliberately do NOT do
// this — see getAll()/getById() below — since callers need to be able to
// tell "no logs" apart from "the logs DB is broken".

// Values for create()'s `success` argument.
export const LOG_SUCCESS = 1;
export const LOG_FAILURE = 0;

const stmtCreate = logsDb.prepare('INSERT INTO logs (email, success, message) VALUES (?, ?, ?)');
const stmtGetAll = logsDb.prepare('SELECT * FROM logs ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?');
const stmtCount = logsDb.prepare('SELECT COUNT(*) AS count FROM logs');
const stmtGetById = logsDb.prepare('SELECT * FROM logs WHERE id = ?');

/**
 * Appends an audit-log entry. Never throws (see above).
 * @param {string|number} email  The actor: an email, or a user id if unknown.
 * @param {0|1} success          LOG_SUCCESS or LOG_FAILURE.
 * @param {string} message
 */
export function create(email, success, message) {
  try {
    stmtCreate.run(email, success, message);
  } catch (e) {
    console.error('Log creation failed: ', e.message);
  }
}

export function getAll(limit = 50, offset = 0) {
  return stmtGetAll.all(limit, offset);
}

export function count() {
  return stmtCount.get().count;
}

export function getById(id) {
  return stmtGetById.get(id);
}
