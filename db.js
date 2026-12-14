import Database from 'better-sqlite3';

const usersDbPath = process.env.USERS_DB_PATH || 'users.db';
const logsDbPath = process.env.LOGS_DB_PATH || 'logs.db';

const logsDb = new Database(logsDbPath);
const usersDb = new Database(usersDbPath);

// WAL lets reads and writes proceed concurrently instead of blocking each
// other under the default rollback-journal mode; busy_timeout makes a
// connection retry briefly on SQLITE_BUSY instead of failing immediately
// if another process/connection is mid-write.
for (const db of [logsDb, usersDb]) {
  db.pragma('journal_mode = WAL');
  db.pragma('busy_timeout = 5000');
}

logsDb.prepare(`
  CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT,
    success INTEGER NOT NULL CHECK (success IN (0, 1)),
    timestamp TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    message TEXT
  )
`).run();

// Supports ORDER BY timestamp DESC, id DESC in services/logging.js getAll()
// without a full table scan as the logs table grows.
logsDb.prepare('CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs(timestamp DESC, id DESC)').run();

usersDb.prepare(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    created TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
  )
`).run();

// Migration: existing databases created before token-versioning was added
// won't have this column, since CREATE TABLE IF NOT EXISTS is a no-op on
// an already-existing table.
const userColumns = usersDb.prepare('PRAGMA table_info(users)').all().map((c) => c.name);

if (!userColumns.includes('token_version')) {
  usersDb.prepare('ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 0').run();
}

// Admin status is stored per row (synced from ADMIN_EMAILS at startup by
// services/users.js syncAdmins()) rather than derived from the user's
// current email on each request, since users can change their own email.
if (!userColumns.includes('is_admin')) {
  usersDb.prepare('ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_admin IN (0, 1))').run();
}

// Normalize any pre-existing 'YYYY-MM-DD HH:MM:SS' timestamps to ISO 8601
// 'YYYY-MM-DDTHH:MM:SSZ' so clients can parse them with new Date() cross-browser.
usersDb.prepare(`
  UPDATE users SET created = strftime('%Y-%m-%dT%H:%M:%SZ', created)
  WHERE created NOT LIKE '%T%'
`).run();

logsDb.prepare(`
  UPDATE logs SET timestamp = strftime('%Y-%m-%dT%H:%M:%SZ', timestamp)
  WHERE timestamp NOT LIKE '%T%'
`).run();

export function closeDb() {
  usersDb.close();
  logsDb.close();
}

export default { logsDb, usersDb };