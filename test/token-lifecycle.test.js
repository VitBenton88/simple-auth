import { test } from 'node:test';
import assert from 'node:assert/strict';
import { register } from '../services/users.js';
import { getAll as getAllLogs } from '../services/logging.js';
import {
  PASSWORD, authHeaders, extractCookie, login, startServer, uniqueEmail,
} from './helpers.js';

function refresh(base, refreshToken) {
  return fetch(`${base}/auth/refresh`, {
    method: 'POST',
    headers: { Cookie: `refreshToken=${refreshToken}` },
  });
}

function logout(base, refreshToken) {
  return fetch(`${base}/auth/logout`, {
    method: 'POST',
    headers: { Cookie: `refreshToken=${refreshToken}` },
  });
}

test('reusing a rotated refresh token revokes the whole token family', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('reuse');
  await register(email, PASSWORD);

  try {
    const { refreshToken: original } = await login(base, email);
    const firstRefresh = await refresh(base, original);
    assert.equal(firstRefresh.status, 200);
    const rotated = extractCookie(firstRefresh, 'refreshToken');

    // Someone replays the spent token: rejected, and treated as theft.
    assert.equal((await refresh(base, original)).status, 401);

    // So the token the legitimate holder (or the thief) got from rotation
    // is now dead too.
    assert.equal((await refresh(base, rotated)).status, 401);

    const reuseLog = getAllLogs(200).find((l) => l.email === email && /reuse/i.test(l.message));
    assert.ok(reuseLog, 'expected a refresh-token reuse audit entry');
  } finally {
    server.close();
  }
});

test('logging out with a stale refresh token does not revoke the current session', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('stale-logout');
  await register(email, PASSWORD);

  try {
    const { refreshToken: original } = await login(base, email);
    const rotated = extractCookie(await refresh(base, original), 'refreshToken');

    // Replaying an old token at /logout must not be a way to force-logout
    // the user (it's also not treated as reuse: logout only ever revokes).
    assert.equal((await logout(base, original)).status, 200);

    assert.equal((await refresh(base, rotated)).status, 200);
  } finally {
    server.close();
  }
});

test('an access token stops working once its session is logged out', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('access-after-logout');
  await register(email, PASSWORD);

  try {
    const { accessToken, refreshToken } = await login(base, email);
    assert.equal((await fetch(`${base}/auth/me`, { headers: authHeaders(accessToken) })).status, 200);

    await logout(base, refreshToken);

    assert.equal((await fetch(`${base}/auth/me`, { headers: authHeaders(accessToken) })).status, 401);
  } finally {
    server.close();
  }
});

test('a JSON-object refresh cookie is rejected cleanly, not with a 500', async () => {
  const { server, base } = startServer();
  // cookie-parser decodes "j:"-prefixed values into objects.
  const objectCookie = `j:${encodeURIComponent('{"a":1}')}`;

  try {
    assert.equal((await refresh(base, objectCookie)).status, 401);
    assert.equal((await logout(base, objectCookie)).status, 200);
  } finally {
    server.close();
  }
});

test('the refresh cookie is HttpOnly, SameSite=Strict and scoped to /auth', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('cookie-attrs');
  await register(email, PASSWORD);

  try {
    const res = await fetch(`${base}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: PASSWORD }),
    });
    const attributes = res.headers.get('set-cookie').split(';').slice(1).map((a) => a.trim().toLowerCase());

    assert.ok(attributes.includes('httponly'));
    assert.ok(attributes.includes('samesite=strict'));
    assert.ok(attributes.includes('path=/auth'));
  } finally {
    server.close();
  }
});
