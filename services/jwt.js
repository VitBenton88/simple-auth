import { createHmac } from 'node:crypto';
import { base64url, safeEqual } from './helpers.js';

export const ACCESS_TOKEN_TTL_SEC = 15 * 60;
export const REFRESH_TOKEN_TTL_SEC = 7 * 24 * 60 * 60;

const HEADER = { alg: 'HS256', typ: 'JWT' };

function getSecret() {
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    throw new Error('JWT_SECRET environment variable must be set.');
  }

  return secret;
}

function computeSignature(data) {
  return createHmac('sha256', getSecret()).update(data).digest('base64url');
}

function decodeSegment(segment) {
  try {
    return JSON.parse(Buffer.from(segment, 'base64url').toString());
  } catch {
    return null;
  }
}

export function sign(header, payload) {
  const data = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;

  return `${data}.${computeSignature(data)}`;
}

export function createToken(id, expiresInSec = 3600, { type = 'access', ver } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    sub: id,
    iat: now,
    exp: now + expiresInSec,
    type,
    ...(ver !== undefined ? { ver } : {}),
  };

  return sign(HEADER, payload);
}

// Both tokens carry the user's token_version, so bumping it (logout,
// refresh rotation, email or password change) retires outstanding access
// tokens as well as refresh tokens.
export function createTokenPair(userId, tokenVersion = 0) {
  return {
    accessToken: createToken(userId, ACCESS_TOKEN_TTL_SEC, { type: 'access', ver: tokenVersion }),
    refreshToken: createToken(userId, REFRESH_TOKEN_TTL_SEC, { type: 'refresh', ver: tokenVersion }),
  };
}

// Returns the payload of a valid, unexpired token this service signed,
// or null for anything else. Never throws on malformed input: the
// refresh cookie in particular can arrive as a non-string (cookie-parser
// decodes "j:"-prefixed values into objects).
export function verify(token) {
  if (typeof token !== 'string') return null;

  const segments = token.split('.');

  if (segments.length !== 3) return null;

  const [headerEncoded, payloadEncoded, signature] = segments;

  if (!safeEqual(signature, computeSignature(`${headerEncoded}.${payloadEncoded}`))) return null;

  // The signature already proves we issued it, but checking the header
  // keeps verify() from ever accepting a token minted any other way.
  if (decodeSegment(headerEncoded)?.alg !== HEADER.alg) return null;

  const payload = decodeSegment(payloadEncoded);

  if (payload === null || typeof payload !== 'object') return null;

  // Reject explicitly rather than treat a missing/non-numeric exp as
  // "never expires": every token this service issues sets a numeric exp.
  if (typeof payload.exp !== 'number' || payload.exp < Math.floor(Date.now() / 1000)) return null;

  return payload;
}
