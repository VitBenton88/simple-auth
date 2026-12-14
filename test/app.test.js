import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { app } from '../app.js';

test('exported app starts and responds to a request', async () => {
  const server = app.listen(0);
  const { port } = server.address();

  try {
    const res = await fetch(`http://localhost:${port}/users/create`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });

    assert.equal(res.status, 400);
  } finally {
    server.close();
  }
});

// app.js validates JWT_SECRET at import time, so check it in a child
// process that imports a fresh copy.
function importAppWithSecret(secret) {
  const env = { ...process.env };
  if (secret === undefined) delete env.JWT_SECRET; else env.JWT_SECRET = secret;

  return spawnSync(process.execPath, ['--input-type=module', '-e', "await import('./app.js')"], {
    env, encoding: 'utf8', cwd: new URL('..', import.meta.url),
  });
}

test('startup refuses a missing or short JWT_SECRET', () => {
  const missing = importAppWithSecret(undefined);
  assert.notEqual(missing.status, 0);
  assert.match(missing.stderr, /JWT_SECRET environment variable must be set/);

  const short = importAppWithSecret('too-short');
  assert.notEqual(short.status, 0);
  assert.match(short.stderr, /at least 32 characters/);

  assert.equal(importAppWithSecret('x'.repeat(32)).status, 0);
});
