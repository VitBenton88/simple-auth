import dbs from '../db.js';
import { hashPassword } from './helpers.js';
import { ConflictError, NotFoundError } from './errors.js';

const { usersDb } = dbs;

// register()/updateEmailById() assume email/password have already been
// shape-validated (see validation.js) — that happens once, in routes/*.js,
// rather than being re-checked here. Calling these directly (e.g. importing
// this service into another project without going through the HTTP routes)
// with malformed input will throw rather than return a clean validation
// error.

const stmtGetAll = usersDb.prepare('SELECT id, email, created FROM users ORDER BY id LIMIT ? OFFSET ?');
const stmtCount = usersDb.prepare('SELECT COUNT(*) AS count FROM users');
const stmtGetById = usersDb.prepare('SELECT id, email, created FROM users WHERE id = ?');
const stmtInsert = usersDb.prepare('INSERT INTO users (email, hash, salt) VALUES (?, ?, ?) RETURNING id, email, created');
const stmtGetAuthByEmail = usersDb.prepare(
  'SELECT id, email, hash, salt, token_version FROM users WHERE email = ?'
);
const stmtGetAuthById = usersDb.prepare('SELECT id, email, created, is_admin, token_version FROM users WHERE id = ?');
// Changing the email bumps token_version, retiring every refresh token
// issued under the old address.
const stmtUpdateEmail = usersDb.prepare(
  'UPDATE users SET email = ?, token_version = token_version + 1 WHERE id = ? RETURNING id, email, created'
);
// A new password retires every token issued under the old one.
const stmtUpdatePassword = usersDb.prepare(
  'UPDATE users SET hash = ?, salt = ?, token_version = token_version + 1 WHERE id = ?'
);
const stmtClearAdmins = usersDb.prepare('UPDATE users SET is_admin = 0');
const stmtSetAdmin = usersDb.prepare('UPDATE users SET is_admin = 1 WHERE email = ?');
const stmtDelete = usersDb.prepare('DELETE FROM users WHERE id = ?');
const stmtGetTokenVersion = usersDb.prepare('SELECT token_version FROM users WHERE id = ?');
const stmtBumpTokenVersion = usersDb.prepare('UPDATE users SET token_version = token_version + 1 WHERE id = ? RETURNING token_version');

export function getAll(limit = 50, offset = 0) {
  return stmtGetAll.all(limit, offset);
}

export function count() {
  return stmtCount.get().count;
}

export function getById(id) {
  return stmtGetById.get(id);
}

// Like getById(), but includes the fields authentication needs. Not for
// returning to clients.
export function getAuthById(id) {
  return stmtGetAuthById.get(id);
}

// Includes the password hash and salt: for services/auth.js login() only.
export function getAuthRecordByEmail(email) {
  return stmtGetAuthByEmail.get(email.toLowerCase());
}

// ADMIN_EMAILS, lowercased. Read fresh on each call (it's a short list).
export function getAdminEmails() {
  return (process.env.ADMIN_EMAILS || '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
}

export function isAdminEmail(email) {
  return getAdminEmails().includes(email.toLowerCase());
}

// Makes the is_admin column match ADMIN_EMAILS: listed accounts that
// already exist are promoted, everyone else is demoted. Run at startup.
// Accounts registered (or renamed) into a listed address afterwards are
// not promoted until the next sync, and the routes refuse to let
// non-admins claim a listed address at all.
export const syncAdmins = usersDb.transaction(() => {
  stmtClearAdmins.run();
  for (const email of getAdminEmails()) {
    stmtSetAdmin.run(email);
  }
});

export async function register(email, password) {
  const normalizedEmail = email.toLowerCase();
  const { salt, hash } = await hashPassword(password);

  try {
    const user = stmtInsert.get(normalizedEmail, hash, salt);

    console.log(`User "${normalizedEmail}" registered.`);

    return user;
  } catch (e) {
    console.error('Registration failed:', e.message);

    if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      throw new ConflictError('A user with that email already exists.');
    }

    throw new Error('Registration failed.', { cause: e });
  }
}

export function updateEmailById(id, newEmail) {
  let updatedUser;

  try {
    updatedUser = stmtUpdateEmail.get(newEmail.toLowerCase(), id);
  } catch (e) {
    console.error('Email update failed:', e.message);

    if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      throw new ConflictError('That email is already in use.');
    }

    throw new Error('Email update failed.', { cause: e });
  }

  if (!updatedUser) {
    throw new NotFoundError(`No user found with id "${id}".`);
  }

  return updatedUser;
}

export function deleteById(id) {
  let info;

  try {
    info = stmtDelete.run(id);
  } catch (e) {
    console.error('Deletion failed:', e.message);
    throw new Error('User deletion failed.', { cause: e });
  }

  if (info.changes === 0) {
    throw new NotFoundError(`No user found with id "${id}".`);
  }

  console.log(`User with id "${id}" deleted.`);
}

export async function updatePasswordById(id, newPassword) {
  const { salt, hash } = await hashPassword(newPassword);
  const info = stmtUpdatePassword.run(hash, salt, id);

  if (info.changes === 0) {
    throw new NotFoundError(`No user found with id "${id}".`);
  }
}

export function getTokenVersion(id) {
  const row = stmtGetTokenVersion.get(id);
  return row ? row.token_version : null;
}

export function bumpTokenVersion(id) {
  const row = stmtBumpTokenVersion.get(id);
  return row ? row.token_version : null;
}
