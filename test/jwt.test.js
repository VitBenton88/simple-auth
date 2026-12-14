import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createToken, createTokenPair, verify } from '../services/jwt.js';
import { base64url } from '../services/helpers.js';

test('createToken throws if JWT_SECRET is unset', () => {
  const original = process.env.JWT_SECRET;
  delete process.env.JWT_SECRET;

  try {
    assert.throws(() => createToken(1, 900), /JWT_SECRET/);
  } finally {
    process.env.JWT_SECRET = original;
  }
});

test('createToken defaults to an access token and verify round-trips it', () => {
  const token = createToken(42, 900);
  const payload = verify(token);

  assert.equal(payload.sub, 42);
  assert.equal(payload.type, 'access');
});

test('createTokenPair tags access and refresh tokens with distinct types and carries the token version', () => {
  const { accessToken, refreshToken } = createTokenPair(7, 3);

  const accessPayload = verify(accessToken);
  const refreshPayload = verify(refreshToken);

  assert.equal(accessPayload.type, 'access');
  assert.equal(refreshPayload.type, 'refresh');
  assert.equal(refreshPayload.ver, 3);
});

test('verify rejects a token with a tampered signature', () => {
  const token = createToken(1, 900);
  const [header, payload] = token.split('.');
  const tampered = `${header}.${payload}.not-a-real-signature`;

  assert.equal(verify(tampered), null);
});

test('verify rejects a validly-signed token whose payload has a non-numeric exp', () => {
  const headerEncoded = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadEncoded = base64url(JSON.stringify({ sub: 1, type: 'access' })); // no exp at all
  const data = `${headerEncoded}.${payloadEncoded}`;
  const signature = createHmac('sha256', process.env.JWT_SECRET).update(data).digest('base64url');
  const token = `${data}.${signature}`;

  assert.equal(verify(token), null);
});

test('verify rejects a validly-signed token whose payload is not valid JSON, without throwing', () => {
  const headerEncoded = base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadEncoded = Buffer.from('not-json').toString('base64url');
  const data = `${headerEncoded}.${payloadEncoded}`;
  const signature = createHmac('sha256', process.env.JWT_SECRET).update(data).digest('base64url');
  const token = `${data}.${signature}`;

  assert.doesNotThrow(() => verify(token));
  assert.equal(verify(token), null);
});

function signRaw(header, payload) {
  const data = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;
  const signature = createHmac('sha256', process.env.JWT_SECRET).update(data).digest('base64url');
  return `${data}.${signature}`;
}

const inOneHour = () => Math.floor(Date.now() / 1000) + 3600;

test('verify rejects a token whose payload was changed but whose signature was kept', () => {
  const token = createToken(1, 900);
  const [header, , signature] = token.split('.');
  const forgedPayload = base64url(JSON.stringify({ sub: 2, type: 'access', exp: inOneHour() }));

  assert.equal(verify(`${header}.${forgedPayload}.${signature}`), null);
});

test('verify rejects an expired token', () => {
  const past = Math.floor(Date.now() / 1000) - 1;
  const token = signRaw({ alg: 'HS256', typ: 'JWT' }, { sub: 1, type: 'access', exp: past });

  assert.equal(verify(token), null);
});

test('verify rejects tokens without exactly three segments', () => {
  const token = createToken(1, 900);

  assert.equal(verify(token.split('.').slice(0, 2).join('.')), null);
  assert.equal(verify(`${token}.extra`), null);
});

test('verify rejects a validly-signed token whose header names a different algorithm', () => {
  const payload = { sub: 1, type: 'access', exp: inOneHour() };

  assert.equal(verify(signRaw({ alg: 'none', typ: 'JWT' }, payload)), null);
  assert.equal(verify(signRaw({ typ: 'JWT' }, payload)), null);
});

test('verify returns null for non-string input instead of throwing', () => {
  assert.equal(verify({ a: 1 }), null);
  assert.equal(verify(['a.b.c']), null);
  assert.equal(verify(42), null);
});

test('access tokens carry the token version too', () => {
  const { accessToken } = createTokenPair(7, 3);

  assert.equal(verify(accessToken).ver, 3);
});
