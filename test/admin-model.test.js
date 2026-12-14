import { test } from 'node:test';
import assert from 'node:assert/strict';
import { register, syncAdmins } from '../services/users.js';
import {
  PASSWORD, authHeaders, grantAdmin, login, setEnv, startServer, uniqueEmail,
} from './helpers.js';

async function me(base, accessToken) {
  const res = await fetch(`${base}/auth/me`, { headers: authHeaders(accessToken) });
  return res.json();
}

test('ADMIN_EMAILS alone does not grant admin until synced', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('unsynced-admin');
  await register(email, PASSWORD);
  const restoreEnv = setEnv('ADMIN_EMAILS', email);

  try {
    const { accessToken } = await login(base, email);
    assert.equal((await me(base, accessToken)).isAdmin, false);
  } finally {
    restoreEnv();
    server.close();
  }
});

test('syncAdmins promotes listed accounts and demotes unlisted ones', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('synced-admin');
  await register(email, PASSWORD);
  const revoke = grantAdmin(email);

  try {
    const { accessToken } = await login(base, email);
    assert.equal((await me(base, accessToken)).isAdmin, true);

    revoke();
    assert.equal((await me(base, accessToken)).isAdmin, false);
  } finally {
    revoke();
    server.close();
  }
});

test('nobody can register an address listed in ADMIN_EMAILS', async () => {
  const { server, base } = startServer();
  const adminEmail = uniqueEmail('unclaimed-admin');
  const restoreEnv = setEnv('ADMIN_EMAILS', adminEmail);

  try {
    const res = await fetch(`${base}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: adminEmail, password: PASSWORD }),
    });
    assert.equal(res.status, 403);
  } finally {
    restoreEnv();
    server.close();
  }
});

test('a non-admin cannot change their email to an ADMIN_EMAILS address, even after a resync', async () => {
  const { server, base } = startServer();
  const adminEmail = uniqueEmail('unclaimed-admin-2');
  const attackerEmail = uniqueEmail('escalator');
  const attacker = await register(attackerEmail, PASSWORD);
  const restoreEnv = setEnv('ADMIN_EMAILS', adminEmail);

  try {
    const { accessToken } = await login(base, attackerEmail);
    const res = await fetch(`${base}/users/${attacker.id}`, {
      method: 'PATCH',
      headers: authHeaders(accessToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ email: adminEmail, currentPassword: PASSWORD }),
    });
    assert.equal(res.status, 403);

    syncAdmins();
    const { accessToken: fresh } = await login(base, attackerEmail);
    assert.equal((await me(base, fresh)).isAdmin, false);
  } finally {
    restoreEnv();
    syncAdmins();
    server.close();
  }
});

test('changing your own email requires your current password', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('email-change');
  const user = await register(email, PASSWORD);

  try {
    const { accessToken } = await login(base, email);
    const patch = (body) => fetch(`${base}/users/${user.id}`, {
      method: 'PATCH',
      headers: authHeaders(accessToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify(body),
    });

    assert.equal((await patch({ email: uniqueEmail('new') })).status, 400);
    assert.equal((await patch({ email: uniqueEmail('new'), currentPassword: 'wrong-password' })).status, 401);
    assert.equal((await patch({ email: uniqueEmail('new'), currentPassword: PASSWORD })).status, 200);
  } finally {
    server.close();
  }
});

test('changing email revokes existing refresh tokens', async () => {
  const { server, base } = startServer();
  const email = uniqueEmail('email-change-revoke');
  const user = await register(email, PASSWORD);

  try {
    const { accessToken, refreshToken } = await login(base, email);
    const res = await fetch(`${base}/users/${user.id}`, {
      method: 'PATCH',
      headers: authHeaders(accessToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ email: uniqueEmail('changed'), currentPassword: PASSWORD }),
    });
    assert.equal(res.status, 200);

    const refreshRes = await fetch(`${base}/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: `refreshToken=${refreshToken}` },
    });
    assert.equal(refreshRes.status, 401);
  } finally {
    server.close();
  }
});

test("an admin can change another user's email without that user's password", async () => {
  const { server, base } = startServer();
  const adminEmail = uniqueEmail('admin-editor');
  await register(adminEmail, PASSWORD);
  const other = await register(uniqueEmail('edited'), PASSWORD);
  const revoke = grantAdmin(adminEmail);

  try {
    const { accessToken } = await login(base, adminEmail);
    const res = await fetch(`${base}/users/${other.id}`, {
      method: 'PATCH',
      headers: authHeaders(accessToken, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ email: uniqueEmail('edited-new') }),
    });
    assert.equal(res.status, 200);
  } finally {
    revoke();
    server.close();
  }
});
