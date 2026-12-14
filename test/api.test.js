import { test } from 'node:test';
import assert from 'node:assert/strict';
import { register, getById } from '../services/users.js';
import {
  PASSWORD, authHeaders, login, startServer, uniqueEmail,
} from './helpers.js';

const NEW_PASSWORD = 'a-different-strong-password';

function changePassword(base, accessToken, body) {
  return fetch(`${base}/auth/password`, {
    method: 'POST',
    headers: authHeaders(accessToken, { 'Content-Type': 'application/json' }),
    body: JSON.stringify(body),
  });
}

test('POST /users creates a user, with a Location header and no deprecation notice', async () => {
  const { server, base } = startServer();

  try {
    const email = uniqueEmail('rest-create');
    const res = await fetch(`${base}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: PASSWORD }),
    });
    const { user } = await res.json();

    assert.equal(res.status, 201);
    assert.equal(user.email, email);
    assert.equal(res.headers.get('location'), `/users/${user.id}`);
    assert.equal(res.headers.get('deprecation'), null);
  } finally {
    server.close();
  }
});

test('the legacy verb-in-path routes still work and announce their deprecation', async () => {
  const { server, base } = startServer();

  try {
    const email = uniqueEmail('legacy');
    const createRes = await fetch(`${base}/users/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: PASSWORD }),
    });
    assert.equal(createRes.status, 201);
    assert.equal(createRes.headers.get('deprecation'), '@1797206400');
    const { user } = await createRes.json();

    const { accessToken } = await login(base, email);
    const updateRes = await fetch(`${base}/users/update/${user.id}`, {
      method: 'PUT',
      headers: authHeaders(accessToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ email: uniqueEmail('legacy-new'), currentPassword: PASSWORD }),
    });
    assert.equal(updateRes.status, 200);
    assert.equal(updateRes.headers.get('deprecation'), '@1797206400');

    // The email change retired the old access token; log in again.
    const { accessToken: fresh } = await login(base, (await updateRes.json()).user.email);
    const deleteRes = await fetch(`${base}/users/delete/${user.id}`, {
      method: 'DELETE',
      headers: authHeaders(fresh),
    });
    assert.equal(deleteRes.status, 204);
    assert.equal(deleteRes.headers.get('deprecation'), '@1797206400');
  } finally {
    server.close();
  }
});

test('DELETE /users/:id deletes your own account', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('rest-delete');
  const user = await register(email, PASSWORD);

  try {
    const { accessToken } = await login(base, email);
    const res = await fetch(`${base}/users/${user.id}`, { method: 'DELETE', headers: authHeaders(accessToken) });

    assert.equal(res.status, 204);
    assert.equal(getById(user.id), undefined);
  } finally {
    server.close();
  }
});

test('changing password requires the current password and a valid new one', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('pw-validate');
  await register(email, PASSWORD);

  try {
    const { accessToken } = await login(base, email);

    assert.equal((await changePassword(base, accessToken, { newPassword: NEW_PASSWORD })).status, 400);
    assert.equal((await changePassword(base, accessToken, { currentPassword: PASSWORD, newPassword: 'short' })).status, 400);
    assert.equal((await changePassword(base, accessToken, { currentPassword: 'wrong-password', newPassword: NEW_PASSWORD })).status, 401);
  } finally {
    server.close();
  }
});

test('changing password swaps the credential and revokes every existing token', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('pw-change');
  await register(email, PASSWORD);

  try {
    const { accessToken, refreshToken } = await login(base, email);

    const res = await changePassword(base, accessToken, { currentPassword: PASSWORD, newPassword: NEW_PASSWORD });
    assert.equal(res.status, 204);

    // Old credential and old tokens are dead...
    const oldLogin = await fetch(`${base}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: PASSWORD }),
    });
    assert.equal(oldLogin.status, 401);
    assert.equal((await fetch(`${base}/auth/me`, { headers: authHeaders(accessToken) })).status, 401);
    assert.equal((await fetch(`${base}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: `refreshToken=${refreshToken}` },
    })).status, 401);

    // ...and the new password works.
    const { accessToken: fresh } = await login(base, email, NEW_PASSWORD);
    assert.ok(fresh);
  } finally {
    server.close();
  }
});

test('changing password requires authentication', async () => {
  const { server, base } = startServer();

  try {
    const res = await fetch(`${base}/auth/password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ currentPassword: PASSWORD, newPassword: NEW_PASSWORD }),
    });
    assert.equal(res.status, 401);
  } finally {
    server.close();
  }
});
