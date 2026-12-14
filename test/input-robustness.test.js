import { test } from 'node:test';
import assert from 'node:assert/strict';
import { register } from '../services/users.js';
import { count as countLogs } from '../services/logging.js';
import {
  PASSWORD, authHeaders, login, startServer, uniqueEmail,
} from './helpers.js';

function postJson(url, body, headers = {}) {
  return fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
  });
}

test('an array email is rejected with 400 on login and registration', async () => {
  const { server, base } = startServer();

  try {
    const arrayEmail = ['someone@example.com'];
    assert.equal((await postJson(`${base}/auth/login`, { email: arrayEmail, password: PASSWORD })).status, 400);
    assert.equal((await postJson(`${base}/users`, { email: arrayEmail, password: PASSWORD })).status, 400);
  } finally {
    server.close();
  }
});

test('an array email is rejected with 400 on email change', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('array-update');
  const user = await register(email, PASSWORD);

  try {
    const { accessToken } = await login(base, email);
    const res = await fetch(`${base}/users/${user.id}`, {
      method: 'PATCH',
      headers: authHeaders(accessToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ email: [uniqueEmail('x')], currentPassword: PASSWORD }),
    });
    assert.equal(res.status, 400);
  } finally {
    server.close();
  }
});

test('requests with no body get 400, not 500', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('no-body');
  const user = await register(email, PASSWORD);

  try {
    const { accessToken } = await login(base, email);

    assert.equal((await fetch(`${base}/auth/login`, { method: 'POST' })).status, 400);
    assert.equal((await fetch(`${base}/users`, { method: 'POST' })).status, 400);
    assert.equal((await fetch(`${base}/users/${user.id}`, {
      method: 'PATCH',
      headers: authHeaders(accessToken),
    })).status, 400);
  } finally {
    server.close();
  }
});

test('an overlong email is rejected with 400', async () => {
  const { server, base } = startServer();

  try {
    const email = `${'a'.repeat(250)}@example.com`;
    assert.equal((await postJson(`${base}/users`, { email, password: PASSWORD })).status, 400);
  } finally {
    server.close();
  }
});

test('unauthenticated requests to protected routes are rejected without writing audit rows', async () => {
  const { server, base } = startServer();

  try {
    const before = countLogs();

    for (const path of ['/auth/me', '/users', '/users/1', '/logs', '/logs/1']) {
      assert.equal((await fetch(`${base}${path}`)).status, 401, `${path} without a token`);
      assert.equal((await fetch(`${base}${path}`, { headers: authHeaders('not.a.token') })).status, 401, `${path} with a junk token`);
    }

    assert.equal(countLogs(), before);
  } finally {
    server.close();
  }
});

test('wrong password and unknown email get identical 401 responses', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('enum');
  await register(email, PASSWORD);

  try {
    const wrongPassword = await postJson(`${base}/auth/login`, { email, password: 'not-the-password' });
    const unknownEmail = await postJson(`${base}/auth/login`, { email: uniqueEmail('nobody'), password: PASSWORD });

    assert.equal(wrongPassword.status, 401);
    assert.equal(unknownEmail.status, 401);
    assert.deepEqual(await wrongPassword.json(), await unknownEmail.json());
  } finally {
    server.close();
  }
});

test('login is case-insensitive on email', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('casing');
  await register(email, PASSWORD);

  try {
    const res = await postJson(`${base}/auth/login`, { email: email.toUpperCase(), password: PASSWORD });
    assert.equal(res.status, 200);
  } finally {
    server.close();
  }
});
