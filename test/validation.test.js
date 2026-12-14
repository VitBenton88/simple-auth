import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isValidEmail, isValidId, isValidPassword } from '../validation.js';

test('isValidPassword rejects passwords shorter than 8 characters', () => {
  assert.equal(isValidPassword('short'), false);
});

test('isValidPassword accepts passwords of 8 or more characters', () => {
  assert.equal(isValidPassword('longenough'), true);
});

test('isValidPassword rejects passwords longer than 128 characters', () => {
  assert.equal(isValidPassword('a'.repeat(129)), false);
});

test('isValidEmail accepts an ordinary address', () => {
  assert.equal(isValidEmail('someone@example.com'), true);
});

test('isValidEmail rejects non-strings, even ones that stringify to an address', () => {
  assert.equal(isValidEmail(['someone@example.com']), false);
  assert.equal(isValidEmail(undefined), false);
  assert.equal(isValidEmail({ toString: () => 'someone@example.com' }), false);
});

test('isValidEmail rejects malformed and overlong addresses', () => {
  assert.equal(isValidEmail('no-at-sign.example.com'), false);
  assert.equal(isValidEmail('two@@example.com'), false);
  assert.equal(isValidEmail(`${'a'.repeat(250)}@example.com`), false);
});

test('isValidPassword enforces the exact 8 and 128 character boundaries', () => {
  assert.equal(isValidPassword('a'.repeat(7)), false);
  assert.equal(isValidPassword('a'.repeat(8)), true);
  assert.equal(isValidPassword('a'.repeat(128)), true);
  assert.equal(isValidPassword(12345678), false);
});

test('isValidId accepts only strings of digits', () => {
  assert.equal(isValidId('42'), true);
  assert.equal(isValidId('4a'), false);
  assert.equal(isValidId('-1'), false);
  assert.equal(isValidId(42), false);
});
