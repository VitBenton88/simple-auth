// Limiter-heavy tests live here, in their own file (and so their own
// process), so the counts they burn through don't spill into other tests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { register } from '../services/users.js';
import { createTokenPair } from '../services/jwt.js';
import {
  PASSWORD, extractCookie, startServer, uniqueEmail,
} from './helpers.js';

function postJson(url, body) {
  return fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

test('registration allows 20 attempts per window, then answers 429 with a JSON error', async () => {
  const { server, base } = startServer();

  try {
    for (let i = 0; i < 20; i++) {
      const res = await postJson(`${base}/users`, { email: uniqueEmail(`ratelimit-${i}`), password: PASSWORD });
      assert.equal(res.status, 201, `attempt ${i + 1}`);
    }

    // The legacy alias shares the same limiter.
    const limited = await postJson(`${base}/users/create`, { email: uniqueEmail('ratelimit-21'), password: PASSWORD });
    assert.equal(limited.status, 429);
    assert.match((await limited.json()).error, /too many registration attempts/i);
  } finally {
    server.close();
  }
});

test('login allows 10 failed attempts per window; successful logins do not count', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('login-limit');
  await register(email, PASSWORD);

  try {
    for (let i = 0; i < 5; i++) {
      assert.equal((await postJson(`${base}/auth/login`, { email, password: PASSWORD })).status, 200);
    }

    for (let i = 0; i < 10; i++) {
      const res = await postJson(`${base}/auth/login`, { email, password: 'wrong-password' });
      assert.equal(res.status, 401, `failed attempt ${i + 1}`);
    }

    const limited = await postJson(`${base}/auth/login`, { email, password: PASSWORD });
    assert.equal(limited.status, 429);
    assert.match((await limited.json()).error, /too many login attempts/i);
  } finally {
    server.close();
  }
});

test('refresh allows 30 attempts per window, then answers 429', async () => {
  const { server, base } = startServer();
  const user = await register(uniqueEmail('refresh-limit'), PASSWORD);

  try {
    // Minted directly: the login limiter is already spent by the test above.
    let { refreshToken } = createTokenPair(user.id, 0);

    for (let i = 0; i < 30; i++) {
      const res = await fetch(`${base}/auth/refresh`, {
        method: 'POST',
        headers: { Cookie: `refreshToken=${refreshToken}` },
      });
      assert.equal(res.status, 200, `refresh ${i + 1}`);
      refreshToken = extractCookie(res, 'refreshToken');
    }

    const limited = await fetch(`${base}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: `refreshToken=${refreshToken}` },
    });
    assert.equal(limited.status, 429);
  } finally {
    server.close();
  }
});
