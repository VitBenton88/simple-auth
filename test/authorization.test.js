import { test } from 'node:test';
import assert from 'node:assert/strict';
import { app } from '../app.js';
import { register, getById } from '../services/users.js';
import { grantAdmin } from './helpers.js';

function uniqueEmail(label) {
  return `${label}-${Date.now()}-${Math.random().toString(36).slice(2)}@example.com`;
}

async function startServer() {
  const server = app.listen(0);
  const { port } = server.address();
  return { server, base: `http://localhost:${port}` };
}

async function loginAs(base, email, password) {
  const res = await fetch(`${base}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const { accessToken } = await res.json();
  return accessToken;
}

test('a non-admin user cannot list all users', async () => {
  const { server, base } = await startServer();

  try {
    const email = uniqueEmail('non-admin-list');
    await register(email, 'a-strong-password');
    const token = await loginAs(base, email, 'a-strong-password');

    const res = await fetch(`${base}/users`, { headers: { Authorization: `Bearer ${token}` } });

    assert.equal(res.status, 403);
  } finally {
    server.close();
  }
});

test('a non-admin user cannot fetch another user by id', async () => {
  const { server, base } = await startServer();

  try {
    const victimEmail = uniqueEmail('victim');
    await register(victimEmail, 'a-strong-password');
    const victimToken = await loginAs(base, victimEmail, 'a-strong-password');
    const victimMe = await (await fetch(`${base}/auth/me`, {
      headers: { Authorization: `Bearer ${victimToken}` },
    })).json();

    const attackerEmail = uniqueEmail('attacker');
    await register(attackerEmail, 'a-strong-password');
    const attackerToken = await loginAs(base, attackerEmail, 'a-strong-password');

    const res = await fetch(`${base}/users/${victimMe.id}`, {
      headers: { Authorization: `Bearer ${attackerToken}` },
    });

    assert.equal(res.status, 403);
  } finally {
    server.close();
  }
});

test('an admin (per ADMIN_EMAILS) can list all users and view any user', async () => {
  const { server, base } = await startServer();
  let revokeAdmin = () => {};

  try {
    const adminEmail = uniqueEmail('admin');
    await register(adminEmail, 'a-strong-password');
    revokeAdmin = grantAdmin(adminEmail);
    const adminToken = await loginAs(base, adminEmail, 'a-strong-password');

    const listRes = await fetch(`${base}/users`, { headers: { Authorization: `Bearer ${adminToken}` } });
    assert.equal(listRes.status, 200);

    const otherEmail = uniqueEmail('other');
    const other = await register(otherEmail, 'a-strong-password');

    const getRes = await fetch(`${base}/users/${other.id}`, { headers: { Authorization: `Bearer ${adminToken}` } });
    assert.equal(getRes.status, 200);
  } finally {
    revokeAdmin();
    server.close();
  }
});

test('a non-admin user cannot update or delete another user', async () => {
  const { server, base } = await startServer();

  try {
    const victimEmail = uniqueEmail('victim-mod');
    const victim = await register(victimEmail, 'a-strong-password');

    const attackerEmail = uniqueEmail('attacker-mod');
    await register(attackerEmail, 'a-strong-password');
    const attackerToken = await loginAs(base, attackerEmail, 'a-strong-password');

    const updateRes = await fetch(`${base}/users/update/${victim.id}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${attackerToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: uniqueEmail('hijacked') }),
    });
    assert.equal(updateRes.status, 403);

    const deleteRes = await fetch(`${base}/users/delete/${victim.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${attackerToken}` },
    });
    assert.equal(deleteRes.status, 403);
  } finally {
    server.close();
  }
});

test("an admin (per ADMIN_EMAILS) can update and delete another user's account", async () => {
  const { server, base } = await startServer();
  let revokeAdmin = () => {};

  try {
    const adminEmail = uniqueEmail('admin-mod');
    await register(adminEmail, 'a-strong-password');
    revokeAdmin = grantAdmin(adminEmail);
    const adminToken = await loginAs(base, adminEmail, 'a-strong-password');

    const otherEmail = uniqueEmail('other-mod');
    const other = await register(otherEmail, 'a-strong-password');

    const newEmail = uniqueEmail('admin-updated');
    const updateRes = await fetch(`${base}/users/update/${other.id}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: newEmail }),
    });
    assert.equal(updateRes.status, 200);
    assert.equal((await updateRes.json()).user.email, newEmail);

    const deleteRes = await fetch(`${base}/users/delete/${other.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(deleteRes.status, 204);
    assert.equal(getById(other.id), undefined);
  } finally {
    revokeAdmin();
    server.close();
  }
});

test('a non-admin user cannot list or read logs', async () => {
  const { server, base } = await startServer();

  try {
    const email = uniqueEmail('non-admin-logs');
    await register(email, 'a-strong-password');
    const token = await loginAs(base, email, 'a-strong-password');

    const listRes = await fetch(`${base}/logs`, { headers: { Authorization: `Bearer ${token}` } });
    assert.equal(listRes.status, 403);

    const getRes = await fetch(`${base}/logs/1`, { headers: { Authorization: `Bearer ${token}` } });
    assert.equal(getRes.status, 403);
  } finally {
    server.close();
  }
});

test('a user can view their own record', async () => {
  const { server, base } = await startServer();

  try {
    const email = uniqueEmail('self-view');
    const user = await register(email, 'a-strong-password');
    const token = await loginAs(base, email, 'a-strong-password');

    const res = await fetch(`${base}/users/${user.id}`, { headers: { Authorization: `Bearer ${token}` } });

    assert.equal(res.status, 200);
    assert.deepEqual(Object.keys(await res.json()).sort(), ['created', 'email', 'id']);
  } finally {
    server.close();
  }
});

test('non-numeric ids are rejected with 400 on every /users/:id and /logs/:id route', async () => {
  const { server, base } = await startServer();
  const adminEmail = uniqueEmail('bad-id-admin');
  await register(adminEmail, 'a-strong-password');
  const revokeAdmin = grantAdmin(adminEmail);

  try {
    const token = await loginAs(base, adminEmail, 'a-strong-password');
    const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };

    for (const [method, path] of [['GET', '/users/abc'], ['PATCH', '/users/abc'], ['DELETE', '/users/abc'], ['GET', '/logs/abc']]) {
      const res = await fetch(`${base}${path}`, { method, headers, body: method === 'PATCH' ? '{}' : undefined });
      assert.equal(res.status, 400, `${method} ${path}`);
    }
  } finally {
    revokeAdmin();
    server.close();
  }
});

test('an admin gets 404 for users and logs that do not exist, and can read a log entry', async () => {
  const { server, base } = await startServer();
  const adminEmail = uniqueEmail('admin-404');
  await register(adminEmail, 'a-strong-password');
  const revokeAdmin = grantAdmin(adminEmail);

  try {
    const token = await loginAs(base, adminEmail, 'a-strong-password');
    const headers = { Authorization: `Bearer ${token}` };

    assert.equal((await fetch(`${base}/users/999999`, { headers })).status, 404);
    assert.equal((await fetch(`${base}/logs/999999`, { headers })).status, 404);

    // Logging in wrote at least one audit entry; read the newest back by id.
    const { data: [newest] } = await (await fetch(`${base}/logs?limit=1`, { headers })).json();
    const res = await fetch(`${base}/logs/${newest.id}`, { headers });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), newest);
  } finally {
    revokeAdmin();
    server.close();
  }
});
