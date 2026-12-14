import { randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);

export function base64url(str) {
  return Buffer.from(str).toString('base64url');
}

// Constant-time string comparison. The length check leaks only the
// length, which for signatures and hashes is fixed and public anyway.
export function safeEqual(a, b) {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);

  if (bufA.length !== bufB.length) return false;

  return timingSafeEqual(bufA, bufB);
}

// scrypt is both memory-hard and CPU-hard (unlike PBKDF2), and the async
// form runs on libuv's threadpool instead of blocking the event loop, so a
// burst of logins/registrations can't stall the whole process the way
// pbkdf2Sync did.
export async function hashPassword(password, salt = randomBytes(16).toString('hex')) {
  const hash = (await scrypt(password, salt, 64)).toString('hex');

  return { salt, hash };
}
