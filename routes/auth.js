import express from 'express';
import rateLimit from 'express-rate-limit';
import { login } from '../services/auth.js';
import { create as createLog } from '../services/logging.js';
import { REFRESH_TOKEN_TTL_SEC, createTokenPair, verify } from '../services/jwt.js';
import { requireAuth } from './middleware.js';
import { MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, isValidEmail, isValidPassword } from '../validation.js';
import {
  bumpTokenVersion, getById, getTokenVersion, updatePasswordById,
} from '../services/users.js';

const router = express.Router();

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  limit: 10,
  // Only failed attempts count, so users sharing an IP (an office NAT)
  // aren't locked out by each other's successful logins.
  skipSuccessfulRequests: true,
  message: { error: 'Too many login attempts. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const refreshLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  limit: 30,
  message: { error: 'Too many refresh attempts. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const passwordChangeLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  limit: 10,
  message: { error: 'Too many password change attempts. Please try again later.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const REFRESH_COOKIE = 'refreshToken';

function refreshCookieOptions() {
  return {
    httpOnly: true,
    // Secure by default (many deploy platforms never set NODE_ENV, which
    // would silently ship this cookie without Secure on an HTTPS
    // deployment). Opt out explicitly for local HTTP development.
    secure: process.env.COOKIE_SECURE !== 'false',
    sameSite: 'strict',
    // Only the /auth routes read it, so don't send it anywhere else.
    path: '/auth',
  };
}

function setRefreshCookie(res, refreshToken) {
  res.cookie(REFRESH_COOKIE, refreshToken, {
    ...refreshCookieOptions(),
    maxAge: REFRESH_TOKEN_TTL_SEC * 1000,
  });
}

function clearRefreshCookie(res) {
  res.clearCookie(REFRESH_COOKIE, refreshCookieOptions());
  // Versions before the cookie was scoped to /auth set it on path "/".
  res.clearCookie(REFRESH_COOKIE, { ...refreshCookieOptions(), path: '/' });
}

export async function loginHandler(req, res) {
  const { password } = req.body;
  // Normalized once here so it matches the casing services/auth.js stores
  // and looks up — otherwise audit-log entries and the DB record for the
  // same login attempt could show different casing for the same email.
  const email = typeof req.body.email === 'string' ? req.body.email.toLowerCase() : req.body.email;

  if (!isValidEmail(email)) {
    return res.status(400).json({ error: 'Invalid email format.' });
  }

  if (typeof password !== 'string') {
    return res.status(400).json({ error: 'Invalid password.' });
  }

  const user = await login(email, password);

  if (!user) {
    createLog(email, 0, 'Invalid credentials');
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const { accessToken, refreshToken } = createTokenPair(user.id, user.token_version);

  setRefreshCookie(res, refreshToken);

  createLog(email, 1, 'Login successful');
  res.json({ accessToken });
}

export function logoutHandler(req, res) {
  const payload = verify(req.cookies?.[REFRESH_COOKIE]);

  // Only the current refresh token can end the session: a stale one (e.g.
  // a stolen, already-rotated token) must not be a way to force-logout
  // the user everywhere.
  if (payload?.type === 'refresh' && payload.ver === getTokenVersion(payload.sub)) {
    bumpTokenVersion(payload.sub);
    const user = getById(payload.sub);
    createLog(user?.email ?? payload.sub, 1, 'User logged out');
  }

  clearRefreshCookie(res);
  return res.json({ message: 'Logged out successfully.' });
}

export function refreshHandler(req, res) {
  const payload = verify(req.cookies?.[REFRESH_COOKIE]);

  if (!payload || payload.type !== 'refresh') {
    return res.status(401).json({ error: 'Invalid or expired refresh token' });
  }

  const currentVersion = getTokenVersion(payload.sub);

  if (currentVersion === null) {
    return res.status(401).json({ error: 'Refresh token has been revoked' });
  }

  if (payload.ver !== currentVersion) {
    // A genuine, unexpired token from an older version is being replayed.
    // Each refresh token is single-use, so either it was stolen or the
    // client raced two refreshes. Assume theft: revoke every token the
    // user holds, so whoever got the newer one loses it too.
    if (typeof payload.ver === 'number' && payload.ver < currentVersion) {
      bumpTokenVersion(payload.sub);
      const user = getById(payload.sub);
      createLog(user?.email ?? payload.sub, 0, 'Refresh token reuse detected; all sessions revoked');
    }

    return res.status(401).json({ error: 'Refresh token has been revoked' });
  }

  // Rotate on every use: bumping the version immediately retires the
  // refresh token that was just spent (and the access token issued with
  // it), shrinking the window a stolen token stays useful in. Since
  // token_version is per-user rather than per-session, this also retires
  // any other token issued to this user (e.g. another device) — a
  // deliberate lean tradeoff over tracking sessions individually.
  const newVersion = bumpTokenVersion(payload.sub);
  const { accessToken, refreshToken } = createTokenPair(payload.sub, newVersion);

  setRefreshCookie(res, refreshToken);

  return res.json({ accessToken });
}

// Changing the password bumps token_version, which signs the user out
// everywhere, this session included: the client should log in again with
// the new password.
export async function changePasswordHandler(req, res) {
  const { currentPassword, newPassword } = req.body;

  if (typeof currentPassword !== 'string') {
    return res.status(400).json({ error: 'Current password is required.' });
  }

  if (!isValidPassword(newPassword)) {
    return res.status(400).json({
      error: `New password must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters.`,
    });
  }

  if (!(await login(req.user.email, currentPassword))) {
    createLog(req.user.email, 0, 'Password change refused: wrong current password');
    return res.status(401).json({ error: 'Current password is incorrect.' });
  }

  await updatePasswordById(req.user.id, newPassword);
  createLog(req.user.email, 1, 'Password changed; all sessions revoked');

  clearRefreshCookie(res);
  return res.status(204).end();
}

export function meHandler(req, res) {
  const { id, email, isAdmin, created } = req.user;
  res.json({ id, email, isAdmin, created });
}

router.post('/login', loginLimiter, loginHandler);
router.post('/logout', logoutHandler);
router.post('/refresh', refreshLimiter, refreshHandler);
router.post('/password', requireAuth, passwordChangeLimiter, changePasswordHandler);
router.get('/me', requireAuth, meHandler);

export default router;
