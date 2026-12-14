import { app } from '../app.js';
import { syncAdmins } from '../services/users.js';

export const PASSWORD = 'a-strong-password';

export function uniqueEmail(label) {
  return `${label}-${Date.now()}-${Math.random().toString(36).slice(2)}@example.com`;
}

export function startServer() {
  const server = app.listen(0);
  const { port } = server.address();
  return { server, base: `http://localhost:${port}` };
}

export function extractCookie(res, name) {
  const setCookie = res.headers.get('set-cookie');
  const match = setCookie?.match(new RegExp(`${name}=([^;]+)`));
  return match?.[1];
}

// Logs in over HTTP and returns both halves of the token pair.
export async function login(base, email, password = PASSWORD) {
  const res = await fetch(`${base}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const { accessToken } = await res.json();
  return { accessToken, refreshToken: extractCookie(res, 'refreshToken') };
}

export function authHeaders(accessToken, extra = {}) {
  return { Authorization: `Bearer ${accessToken}`, ...extra };
}

// Sets an env var for the duration of a test; the returned function puts
// back the original value, deleting the var if it was originally unset
// (assigning undefined would store the string "undefined").
export function setEnv(name, value) {
  const original = process.env[name];
  process.env[name] = value;
  return () => {
    if (original === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = original;
    }
  };
}

// Admin status lives in the users table and is synced from ADMIN_EMAILS
// (normally once at startup). Tests list the email and re-sync; the
// returned function undoes both.
export function grantAdmin(email) {
  const restoreEnv = setEnv('ADMIN_EMAILS', email);
  syncAdmins();
  return () => {
    restoreEnv();
    syncAdmins();
  };
}
