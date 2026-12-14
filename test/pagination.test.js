import { test } from 'node:test';
import assert from 'node:assert/strict';
import { register, getAll as getAllUsers, count as countUsers } from '../services/users.js';
import { create as createLogEntry, getAll as getAllLogs, count as countLogs } from '../services/logging.js';
import { parsePagination } from '../routes/pagination.js';
import { app } from '../app.js';
import { grantAdmin } from './helpers.js';

function uniqueEmail(label) {
  return `${label}-${Date.now()}-${Math.random().toString(36).slice(2)}@example.com`;
}

async function startServer() {
  const server = app.listen(0);
  const { port } = server.address();
  return { server, base: `http://localhost:${port}` };
}

async function loginAsAdmin(base) {
  const email = uniqueEmail('page-admin');
  await register(email, 'a-strong-password');

  const restoreAdmins = grantAdmin(email);

  const res = await fetch(`${base}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password: 'a-strong-password' }),
  });
  const { accessToken } = await res.json();

  return { accessToken, restoreAdmins };
}

test('parsePagination defaults to limit 50, offset 0 when unspecified', () => {
  assert.deepEqual(parsePagination({}), { limit: 50, offset: 0 });
});

test('parsePagination clamps an excessive limit to the maximum of 200', () => {
  assert.deepEqual(parsePagination({ limit: '99999' }), { limit: 200, offset: 0 });
});

test('parsePagination falls back to defaults for non-numeric or non-positive input', () => {
  assert.deepEqual(parsePagination({ limit: 'abc', offset: '-5' }), { limit: 50, offset: 0 });
});

test('parsePagination passes through valid limit and offset', () => {
  assert.deepEqual(parsePagination({ limit: '10', offset: '20' }), { limit: 10, offset: 20 });
});

test('services/users getAll respects limit and offset', async () => {
  for (let i = 0; i < 5; i++) {
    await register(uniqueEmail(`page-user-${i}`), 'a-strong-password');
  }

  const firstPage = getAllUsers(2, 0);
  const secondPage = getAllUsers(2, 2);

  assert.equal(firstPage.length, 2);
  assert.equal(secondPage.length, 2);
  assert.notEqual(firstPage[0].id, secondPage[0].id);
});

test('services/logging getAll respects limit and offset', () => {
  for (let i = 0; i < 5; i++) {
    createLogEntry(uniqueEmail(`page-log-${i}`), 1, 'test entry');
  }

  const firstPage = getAllLogs(2, 0);
  const secondPage = getAllLogs(2, 2);

  assert.equal(firstPage.length, 2);
  assert.equal(secondPage.length, 2);
  assert.notEqual(firstPage[0].id, secondPage[0].id);
});

test('GET /users respects a ?limit= query param and returns a paginated envelope', async () => {
  const { server, base } = await startServer();
  const { accessToken, restoreAdmins } = await loginAsAdmin(base);

  try {
    for (let i = 0; i < 5; i++) {
      await register(uniqueEmail(`route-page-user-${i}`), 'a-strong-password');
    }

    const res = await fetch(`${base}/users?limit=2`, { headers: { Authorization: `Bearer ${accessToken}` } });
    const body = await res.json();

    assert.equal(body.data.length, 2);
    assert.equal(body.limit, 2);
    assert.equal(body.offset, 0);
    assert.equal(body.total, countUsers());
  } finally {
    restoreAdmins();
    server.close();
  }
});

test('GET /logs respects a ?limit= query param and returns a paginated envelope', async () => {
  const { server, base } = await startServer();
  const { accessToken, restoreAdmins } = await loginAsAdmin(base);

  try {
    for (let i = 0; i < 5; i++) {
      createLogEntry(uniqueEmail(`route-page-log-${i}`), 1, 'test entry');
    }

    const res = await fetch(`${base}/logs?limit=2`, { headers: { Authorization: `Bearer ${accessToken}` } });
    const body = await res.json();

    assert.equal(body.data.length, 2);
    assert.equal(body.limit, 2);
    assert.equal(body.offset, 0);
    assert.equal(body.total, countLogs());
  } finally {
    restoreAdmins();
    server.close();
  }
});

test('GET /users with an offset past the end returns empty data but the true total', async () => {
  const { server, base } = await startServer();
  const { accessToken, restoreAdmins } = await loginAsAdmin(base);

  try {
    const total = countUsers();
    const res = await fetch(`${base}/users?offset=${total + 10}`, { headers: { Authorization: `Bearer ${accessToken}` } });
    const body = await res.json();

    assert.equal(res.status, 200);
    assert.deepEqual(body.data, []);
    assert.equal(body.total, total);
    assert.equal(body.offset, total + 10);
  } finally {
    restoreAdmins();
    server.close();
  }
});

test('parsePagination treats limit=0 as unspecified', () => {
  assert.deepEqual(parsePagination({ limit: '0' }), { limit: 50, offset: 0 });
});
